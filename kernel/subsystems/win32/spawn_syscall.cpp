/*
 * Win32 / Linux subprocess spawn — SYS_PROCESS_SPAWN.
 *
 * Backs kernel32.CreateProcessA / CreateProcessW and (eventually)
 * NtCreateUserProcess once ProcessParameters parsing lands. v0
 * takes a single path argument and spawns a fresh Process running
 * the named PE or ELF.
 *
 * Routing:
 *   - "/disk/<idx>/<rest>" → FAT32 read, autodetect PE / ELF by
 *     magic bytes, dispatch to SpawnPeFile / SpawnElfFile / SpawnElfLinux.
 *   - Anything else → -1 (no ramfs spawn path; ramfs PEs are
 *     baked-in arrays).
 *
 * Cap-gated on kCapSpawnThread (same threat class as a fresh
 * thread + the AS + the file read). Caller-inheritance flag
 * picks between caller's caps (default — fresh process inherits)
 * and trusted (only when caller already had trusted profile).
 *
 * Returns the new process's PID, or -1 on failure. Caller wraps
 * the PID via NtOpenProcess(PID) → process handle.
 */

#include "subsystems/win32/spawn_syscall.h"

#include "arch/x86_64/serial.h"
#include "fs/disk_path_policy.h"
#include "fs/fat32.h"
#include "fs/file_route.h"
#include "fs/ramfs.h"
#include "fs/vfs.h"
#include "ipc/pipe_pool.h"
#include "loader/elf_loader.h"
#include "mm/address_space.h"
#include "mm/kheap.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "proc/spawn.h"
#include "sched/sched.h"
#include "subsystems/win32/proc_env.h"
#include "syscall/cap_gate.h"
#include "syscall/syscall.h"

namespace duetos::subsystems::win32
{

namespace
{

constexpr u64 kSpawnHeapMaxBytes = 64ULL * 1024 * 1024;

// Default frame budget a Win32 spawn asks for; the child gets min(this, the
// caller's own AS frame budget).
constexpr u64 kWin32SpawnFrameRequest = 32768;

// Resolve FAT32 origin `(volume, in-volume subpath)` when `path` addresses
// `/disk/<idx>/<rest>` or the `/fat/<rest>` alias and the mount is visible
// from `root`. Non-FAT32 paths leave `out_rest = nullptr`. `out_incarnation`
// names the mount in the slot now; call this before the image is read, so that
// a later mount in the slot is refused rather than searched for DLLs.
void ResolveFat32Origin(const fs::RamfsNode* root, const char* path, u32* out_vol, const char** out_rest,
                        u64* out_incarnation)
{
    *out_vol = 0;
    *out_rest = nullptr;
    *out_incarnation = 0;
    if (root == nullptr || path == nullptr)
        return;

    u32 disk_idx = 0;
    const char* rest = nullptr;
    if (fs::ParseBoundedDiskPath(path, fs::fat32::kMaxVolumes, &disk_idx, &rest) && rest != nullptr && rest[0] == '/')
    {
        char mount_point[16] = {};
        if (fs::VfsFormatDiskMountPoint(disk_idx, mount_point, sizeof(mount_point)) &&
            fs::VfsMountVisibleFromRoot(root, mount_point))
        {
            *out_vol = disk_idx;
            *out_rest = rest;
            *out_incarnation = fs::fat32::Fat32VolumeMountIncarnation(fs::fat32::Fat32Volume(disk_idx));
        }
        return;
    }

    if (path[0] == '/' && path[1] == 'f' && path[2] == 'a' && path[3] == 't' && path[4] == '/' && path[5] != '\0' &&
        fs::VfsMountVisibleFromRoot(root, "/disk/0"))
    {
        *out_vol = 0;
        *out_rest = path + 4;
        *out_incarnation = fs::fat32::Fat32VolumeMountIncarnation(fs::fat32::Fat32Volume(0));
    }
}

// Read an executable image from any mount visible under `root` (ramfs `/bin/*`,
// FAT32 `/disk/<idx>/*` + `/fat/*`, RamVol `/tmp/*`, ext4) via the shared
// VFS-jailed `core::ReadLinuxElfFile` reader. Caller owns the returned KMalloc
// buffer and frees it via `mm::KFree`.
u8* ReadFileToHeap(const fs::RamfsNode* root, const char* path, u64& out_len)
{
    u8* buf = nullptr;
    u64 len = 0;
    if (!::duetos::core::ReadLinuxElfFile(root, path, &buf, &len, kSpawnHeapMaxBytes))
        return nullptr;
    out_len = len;
    return buf;
}

// Probe whether `(origin_vol, origin_rest)` names an oversized (> 64 MiB,
// <= 512 MiB) FAT32 PE image eligible for `SpawnPeFromFat32` streaming.
bool ProbeStreamingFat32Pe(u32 origin_vol, const char* origin_rest, u64 origin_incarnation)
{
    if (origin_rest == nullptr || origin_rest[0] != '/')
        return false;
    const auto* vol = fs::fat32::Fat32Volume(origin_vol);
    if (vol == nullptr)
        return false;
    fs::fat32::DirEntry entry{};
    if (!fs::fat32::Fat32LookupPath(vol, origin_rest, &entry) || entry.mount_incarnation != origin_incarnation)
        return false;
    if ((entry.attributes & 0x10) != 0)
        return false;
    if (entry.size_bytes <= kSpawnHeapMaxBytes || entry.size_bytes > ::duetos::core::kSpawnPeMaxFileBytes)
        return false;
    u8 magic[2] = {};
    if (fs::fat32::Fat32ReadAt(vol, &entry, 0, magic, sizeof(magic)) != 2)
        return false;
    return magic[0] == 'M' && magic[1] == 'Z';
}

// Detect PE vs ELF by magic. Returns:
//   1 = PE (MZ at offset 0)
//   2 = ELF (0x7F E L F at offset 0)
//   0 = unknown
i32 DetectFormat(const u8* bytes, u64 len)
{
    if (len < 4)
        return 0;
    if (bytes[0] == 'M' && bytes[1] == 'Z')
        return 1;
    if (bytes[0] == 0x7F && bytes[1] == 'E' && bytes[2] == 'L' && bytes[3] == 'F')
        return 2;
    return 0;
}

// Extract a leaf name from a path for the spawned process's
// `name` field. Caller-owned static buffer.
const char* LeafName(const char* path, char (&buf)[32])
{
    const char* leaf = path;
    for (const char* p = path; *p != '\0'; ++p)
        if (*p == '/' || *p == '\\')
            leaf = p + 1;
    u32 i = 0;
    for (; i < sizeof(buf) - 1 && leaf[i] != '\0'; ++i)
        buf[i] = leaf[i];
    buf[i] = '\0';
    return buf;
}

void BuildNormalizedExecPath(const char* path, char (&out)[256])
{
    u32 w = 0;
    if (path != nullptr && path[0] != '/')
        out[w++] = '/';
    if (path != nullptr)
    {
        for (u32 i = 0; path[i] != '\0' && w + 1 < sizeof(out); ++i)
            out[w++] = path[i];
    }
    out[w] = '\0';
}

// Split an optional command line into `argv[0..31]` in place, honouring simple
// single/double quotes for Linux ELF `argc`/`argv` stack construction.
u64 TokenizeCmdlineForElf(const char* cmdline, const char* fallback_arg0, char (&storage)[384],
                          const char* (&argv_out)[32])
{
    for (u32 i = 0; i < 32; ++i)
        argv_out[i] = nullptr;
    if (cmdline == nullptr || cmdline[0] == '\0')
    {
        argv_out[0] = fallback_arg0;
        return 1;
    }

    u32 r = 0;
    u32 w = 0;
    u64 argc = 0;
    while (cmdline[r] != '\0' && argc < 32 && w + 1 < sizeof(storage))
    {
        while (cmdline[r] == ' ' || cmdline[r] == '\t')
            ++r;
        if (cmdline[r] == '\0')
            break;

        argv_out[argc++] = &storage[w];
        char quote = '\0';
        while (cmdline[r] != '\0' && w + 1 < sizeof(storage))
        {
            const char c = cmdline[r++];
            if (quote != '\0')
            {
                if (c == quote)
                    quote = '\0';
                else
                    storage[w++] = c;
            }
            else if (c == '"' || c == '\'')
            {
                quote = c;
            }
            else if (c == ' ' || c == '\t')
            {
                break;
            }
            else
            {
                storage[w++] = c;
            }
        }
        storage[w++] = '\0';
    }

    if (argc == 0)
    {
        argv_out[0] = fallback_arg0;
        return 1;
    }
    return argc;
}

void ApplyLeastPrivilegeIfRequested(u64 flags, ::duetos::core::CapSet* caps, ::duetos::core::CapSet* ceiling)
{
    if ((flags & kProcessSpawnFlagLeastPriv) == 0)
        return;
    // Match the kernel's canonical untrusted disk-launch profile (SEC-008,
    // db:s66:00): withhold kCapFsWrite as well as kCapDebug/kCapDiag/kCapNet.
    const ::duetos::core::CapSet allowed = ::duetos::core::CapSetUserLaunch();
    caps->bits &= allowed.bits;
    ceiling->bits &= allowed.bits;
}

const fs::RamfsNode* SelectLeastPrivilegeChildRoot(u64 flags, const fs::RamfsNode* caller_root)
{
    if ((flags & kProcessSpawnFlagLeastPriv) != 0)
        return fs::RamfsSandboxRoot();
    return caller_root;
}

u64 SpawnDetectedExecutable(const char* name, const char* raw_path, const u8* bytes, u64 file_len, i32 fmt, u64 flags,
                            const ::duetos::core::CapSet& child_caps, const ::duetos::core::CapSet& child_ceiling,
                            const fs::RamfsNode* root, u64 frame_budget, u64 tick_budget, u32 origin_vol,
                            const char* origin_rest, u64 origin_incarnation,
                            ::duetos::core::SpawnPrepareCallback prepare, void* prepare_arg, const char* opt_cmdline,
                            u64* out_primary_tid)
{
    if (fmt == 1)
    {
        if ((flags & kProcessSpawnFlagLinuxAbi) != 0)
            return 0;
        return ::duetos::core::SpawnPeFile(name, bytes, file_len, child_caps, root, frame_budget, tick_budget,
                                           child_ceiling, origin_vol, origin_rest, origin_incarnation, prepare,
                                           prepare_arg, opt_cmdline, out_primary_tid);
    }

    // DuetOS Native ELFs (`usershell.lds`) link into a single R+X PT_LOAD
    // segment (`pt_loads == 1`, `ET_EXEC`, no `PT_INTERP`, `EI_OSABI == 0`).
    // Linux ELFs either request `kProcessSpawnFlagLinuxAbi` explicitly, carry
    // `EI_OSABI == 3` / `PT_INTERP` / `ET_DYN`, or emit multiple `PT_LOAD`s.
    const u32 pt_loads = (::duetos::core::ElfValidate(bytes, file_len) == ::duetos::core::ElfStatus::Ok)
                             ? ::duetos::core::ElfForEachPtLoad(
                                   bytes, file_len, [](const ::duetos::core::ElfSegment&, void*) {}, nullptr)
                             : 0;
    char interp_probe[::duetos::core::kElfInterpPathMax]{};
    const bool is_linux_elf = ((flags & kProcessSpawnFlagLinuxAbi) != 0) || (file_len > 7 && bytes[7] == 3) ||
                              ::duetos::core::ElfIsPie(bytes, file_len) || (pt_loads > 1) ||
                              ::duetos::core::ElfReadInterp(bytes, file_len, interp_probe, sizeof(interp_probe));
    char exec_path[256] = {};
    BuildNormalizedExecPath(raw_path, exec_path);
    char argv_storage[384] = {};
    const char* child_argv[32] = {};
    const u64 child_argc = TokenizeCmdlineForElf(opt_cmdline, exec_path, argv_storage, child_argv);
    if (is_linux_elf)
    {
        return ::duetos::core::SpawnElfLinux(name, bytes, file_len, child_caps, root, frame_budget, tick_budget,
                                             child_ceiling, exec_path, child_argv, child_argc, nullptr, 0, prepare,
                                             prepare_arg);
    }

    return ::duetos::core::SpawnElfFile(name, bytes, file_len, child_caps, root, frame_budget, tick_budget,
                                        child_ceiling, exec_path, child_argv, child_argc, nullptr, 0, prepare,
                                        prepare_arg);
}

struct ProcessSpawnThreadOut
{
    u64 thread_handle;
    u64 thread_id;
};

// Claims a free foreign-thread row for a child's primary thread. The tid is 0
// until PublishSpawnThreadOut fills it, and a 0 tid resolves to no thread.
// Returns kWin32ForeignThreadCap when the table is full. Task context; takes
// parent->win32_thread_lock.
u64 ReserveSpawnThreadRow(::duetos::core::Process* parent)
{
    using ::duetos::core::Process;
    u64 row = Process::kWin32ForeignThreadCap;
    const ::duetos::sync::IrqFlags lock_flags = ::duetos::sync::SpinLockAcquire(parent->win32_thread_lock);
    for (u64 i = 0; i < Process::kWin32ForeignThreadCap; ++i)
    {
        if (!parent->win32_foreign_threads[i].in_use)
        {
            row = i;
            parent->win32_foreign_threads[i].in_use = true;
            parent->win32_foreign_threads[i].spawned_child = true;
            parent->win32_foreign_threads[i].tid = 0;
            break;
        }
    }
    ::duetos::sync::SpinLockRelease(parent->win32_thread_lock, lock_flags);
    return row;
}

// Frees `row` if it still holds `tid`; an out-of-range row is ignored.
void ReleaseSpawnThreadRow(::duetos::core::Process* parent, u64 row, u64 tid)
{
    using ::duetos::core::Process;
    if (row >= Process::kWin32ForeignThreadCap)
        return;
    const ::duetos::sync::IrqFlags lock_flags = ::duetos::sync::SpinLockAcquire(parent->win32_thread_lock);
    auto& entry = parent->win32_foreign_threads[row];
    if (entry.in_use && entry.spawned_child && entry.tid == tid)
    {
        entry.in_use = false;
        entry.spawned_child = false;
        entry.tid = 0;
    }
    ::duetos::sync::SpinLockRelease(parent->win32_thread_lock, lock_flags);
}

// Publishes the new primary thread to the caller's foreign-thread table and
// copies {handle, tid} to `user_out`, followed by `*process_handle` when the
// caller asked for both handles. `reserved_row` is the row a suspended spawn
// claimed before publication. If the copy-out faults the row is released
// again, so a bad pointer neither leaks a slot nor leaves the caller holding
// a handle it was never told about; the caller then closes the process handle.
bool PublishSpawnThreadOut(::duetos::core::Process* caller, u64 primary_tid, u64 user_out, const u64* process_handle,
                           u64& reserved_row)
{
    using ::duetos::core::Process;
    struct
    {
        ProcessSpawnThreadOut thread;
        u64 process_handle;
    } out_info{{0, primary_tid}, process_handle != nullptr ? *process_handle : 0};
    const u64 out_len = process_handle != nullptr ? sizeof(out_info) : sizeof(out_info.thread);
    u64 idx = reserved_row;
    const bool had_reservation = idx < Process::kWin32ForeignThreadCap;
    // The reservation is this function's from here on: a row it gives back may
    // be another spawn's by the time the caller cleans up.
    reserved_row = Process::kWin32ForeignThreadCap;
    // GAP: a running (not suspended) spawn with a full table reports
    // thread_handle 0 - revisit when thread rows are reclaimed on thread exit.
    if (idx >= Process::kWin32ForeignThreadCap && primary_tid != 0)
        idx = ReserveSpawnThreadRow(caller);
    if (idx < Process::kWin32ForeignThreadCap)
    {
        const ::duetos::sync::IrqFlags lock_flags = ::duetos::sync::SpinLockAcquire(caller->win32_thread_lock);
        auto& entry = caller->win32_foreign_threads[idx];
        // tid 0 again: a sibling may have closed the reserved value.
        if (entry.in_use && entry.spawned_child && entry.tid == 0 && primary_tid != 0)
        {
            entry.tid = primary_tid;
            out_info.thread.thread_handle = Process::kWin32ForeignThreadBase + idx;
        }
        ::duetos::sync::SpinLockRelease(caller->win32_thread_lock, lock_flags);
    }
    if (had_reservation && primary_tid == 0)
        ReleaseSpawnThreadRow(caller, idx, 0); // nothing to fill it with
    if (::duetos::mm::CopyToUser(reinterpret_cast<void*>(user_out), &out_info, out_len))
        return true;
    if (out_info.thread.thread_handle != 0)
        ReleaseSpawnThreadRow(caller, idx, primary_tid);
    return false;
}

bool CopyOptionalCmdline(u64 flags, u64 user_cmdline, char (&cmdline)[384], const char** out_cmdline)
{
    cmdline[0] = '\0';
    *out_cmdline = nullptr;
    if ((flags & kProcessSpawnFlagHasCmdline) == 0 || user_cmdline == 0)
        return true;
    if (!mm::CopyUserCString(cmdline, sizeof(cmdline), reinterpret_cast<const void*>(user_cmdline)).ok())
        return false;
    if (cmdline[0] != '\0')
        *out_cmdline = cmdline;
    return true;
}

bool CopyOptionalCwd(u64 flags, u64 user_cwd, char (&cwd)[::duetos::win32::kProcEnvCwdCap])
{
    cwd[0] = '\0';
    if ((flags & kProcessSpawnFlagHasCwd) == 0 || user_cwd == 0)
        return true;
    if (!mm::CopyUserCString(cwd, sizeof(cwd), reinterpret_cast<const void*>(user_cwd)).ok())
        return false;
    return true;
}

} // namespace

i64 SysProcessSpawn(u64 user_path, u64 flags, u64 user_cmdline)
{
    using ::duetos::core::kCapFsRead;
    using ::duetos::core::kCapSpawnThread;
    core::Process* caller = core::CurrentProcess();
    if (caller == nullptr)
        return -1;
    core::CapSet child_caps = core::CapSetEmpty();
    core::CapSet child_ceiling = core::CapSetEmpty();
    core::CapSet spawn_authority = core::CapSetEmpty();
    const u64 required_caps = core::RequiredCapMask(core::SYS_PROCESS_SPAWN);
    if (!core::ProcessCaptureSpawnAuthority(caller, required_caps, &child_caps, &child_ceiling, &spawn_authority))
    {
        core::RecordSandboxDenial(core::CapSetHas(spawn_authority, kCapFsRead) ? kCapSpawnThread : kCapFsRead);
        return -1;
    }
    ApplyLeastPrivilegeIfRequested(flags, &child_caps, &child_ceiling);
    // Children never exceed the caller: frames clamp to its AS budget, ticks are
    // its remaining budget. Derived before any copy or handle pin so the
    // parent's runtime access is never taken under a pin.
    u64 child_frame_budget = 0;
    u64 child_tick_budget = 0;
    if (!core::ProcessDeriveSpawnBudgets(caller, kWin32SpawnFrameRequest, &child_frame_budget, &child_tick_budget))
        return -1;
    char path[256];
    if (!mm::CopyUserCString(path, sizeof(path), reinterpret_cast<const void*>(user_path)).ok())
        return -1;
    char cmdline[384];
    const char* opt_cmdline = nullptr;
    if (!CopyOptionalCmdline(flags, user_cmdline, cmdline, &opt_cmdline))
        return -1;

    u32 origin_vol = 0;
    const char* origin_rest = nullptr;
    u64 origin_incarnation = 0;
    ResolveFat32Origin(caller->root, path, &origin_vol, &origin_rest, &origin_incarnation);

    char namebuf[32];
    const char* name = LeafName(path, namebuf);

    const fs::RamfsNode* const child_root = SelectLeastPrivilegeChildRoot(flags, caller->root);
    u64 file_len = 0;
    u8* bytes = ReadFileToHeap(caller->root, path, file_len);
    u64 pid = 0;
    i32 fmt = 0;
    if (bytes == nullptr)
    {
        if ((flags & kProcessSpawnFlagLinuxAbi) != 0 ||
            !ProbeStreamingFat32Pe(origin_vol, origin_rest, origin_incarnation))
        {
            arch::SerialWrite("[win32/spawn] read failed path=\"");
            arch::SerialWriteUntrusted(path);
            arch::SerialWrite("\"\n");
            return -1;
        }
        fmt = 1;
        pid = core::SpawnPeFromFat32(name, origin_vol, origin_rest, origin_incarnation, child_caps, child_root,
                                     child_frame_budget, child_tick_budget, child_ceiling, nullptr, nullptr,
                                     opt_cmdline, nullptr);
    }
    else
    {
        fmt = DetectFormat(bytes, file_len);
        if (fmt == 0)
        {
            mm::KFree(bytes);
            return -1;
        }
        pid = SpawnDetectedExecutable(name, path, bytes, file_len, fmt, flags, child_caps, child_ceiling, child_root,
                                      child_frame_budget, child_tick_budget, origin_vol, origin_rest,
                                      origin_incarnation, nullptr, nullptr, opt_cmdline, nullptr);
        mm::KFree(bytes);
    }

    if (pid == 0 || pid == static_cast<u64>(-1))
        return -1;
    arch::SerialWrite("[win32/spawn] ok pid=");
    arch::SerialWriteHex(pid);
    arch::SerialWrite(" path=\"");
    arch::SerialWriteUntrusted(path);
    arch::SerialWrite("\" fmt=");
    arch::SerialWriteHex(static_cast<u64>(fmt));
    arch::SerialWrite("\n");
    return static_cast<i64>(pid);
}

namespace
{

// RAII pin on parent pipe ends borrowed across `SysProcessSpawnEx` so a
// concurrent `CloseHandle` in another parent thread cannot reclaim a pipe slot
// before `SpawnAttachPipeStdio` retains the child's own references.
struct BorrowedParentStdio
{
    ::duetos::core::SpawnStdioPipeConfig pipe_cfg{};
    u64 file_handles[3]{};
    bool has_pipe_stream = false;
    bool has_file_stream = false;

    BorrowedParentStdio() = default;
    BorrowedParentStdio(const BorrowedParentStdio&) = delete;
    BorrowedParentStdio& operator=(const BorrowedParentStdio&) = delete;

    ~BorrowedParentStdio()
    {
        for (u32 i = 0; i < 3; ++i)
        {
            const auto end = pipe_cfg.streams[i].end;
            if (end == ::duetos::core::StdioPipeEnd::Read)
                ::duetos::ipc::PipeReleaseRead(pipe_cfg.streams[i].pipe_idx);
            else if (end == ::duetos::core::StdioPipeEnd::Write)
                ::duetos::ipc::PipeReleaseWrite(pipe_cfg.streams[i].pipe_idx);
        }
    }
};

// Validate and pin the three optional parent stdio handles using the exact
// per-slot operation mutex -> identity spinlock -> pipe-pool retain lock order
// established by `fs::routing::HandleOperation`.
bool AcquireParentStdioBundle(::duetos::core::Process* parent, const ::duetos::core::ProcessSpawnStdio& bundle,
                              BorrowedParentStdio* out)
{
    using ::duetos::core::Process;
    if (parent == nullptr || out == nullptr)
        return false;

    const u64 candidates[3] = {bundle.stdin_handle, bundle.stdout_handle, bundle.stderr_handle};
    for (u32 i = 0; i < 3; ++i)
    {
        if (candidates[i] == 0)
            continue;

        Process::Win32FileHandleIdentity identity{};
        if (!::duetos::core::DecodeWin32FileHandle(candidates[i], &identity))
            return false;

        ::duetos::sched::MutexLock(&parent->win32_file_operation_locks[identity.slot]);
        Process::FsBackingKind kind = Process::FsBackingKind::None;
        u32 pipe_idx = 0;
        bool pipe_is_write = false;
        bool valid_row = false;
        {
            const sync::IrqFlags lock_flags = sync::SpinLockAcquire(parent->win32_file_lock);
            const Process::Win32FileHandle& row = parent->win32_handles[identity.slot];
            if (row.generation == identity.generation)
            {
                kind = row.kind;
                pipe_idx = row.pipe_pool_idx;
                pipe_is_write = row.pipe_is_write_end;
                valid_row = true;
            }
            sync::SpinLockRelease(parent->win32_file_lock, lock_flags);
        }

        bool stream_ok = false;
        if (valid_row)
        {
            if (kind == Process::FsBackingKind::Pipe)
            {
                const bool want_write = (i != 0);
                if (pipe_is_write == want_write)
                {
                    const bool retained =
                        want_write ? ::duetos::ipc::PipeRetainWrite(pipe_idx) : ::duetos::ipc::PipeRetainRead(pipe_idx);
                    if (retained)
                    {
                        out->pipe_cfg.streams[i].end =
                            want_write ? ::duetos::core::StdioPipeEnd::Write : ::duetos::core::StdioPipeEnd::Read;
                        out->pipe_cfg.streams[i].pipe_idx = pipe_idx;
                        out->has_pipe_stream = true;
                        stream_ok = true;
                    }
                }
            }
            else if (kind == Process::FsBackingKind::Fat32 || kind == Process::FsBackingKind::Ramfs ||
                     kind == Process::FsBackingKind::DuetFs || kind == Process::FsBackingKind::Ntfs ||
                     kind == Process::FsBackingKind::RamVol || kind == Process::FsBackingKind::DevPts ||
                     kind == Process::FsBackingKind::Exfat)
            {
                out->file_handles[i] = candidates[i];
                out->has_file_stream = true;
                stream_ok = true;
            }
        }
        ::duetos::sched::MutexUnlock(&parent->win32_file_operation_locks[identity.slot]);

        if (!stream_ok)
            return false;
    }
    return true;
}

// Duplicate a single non-pipe parent file row into the first free child slot.
u64 InheritOneStdHandle(::duetos::core::Process* parent, ::duetos::core::Process* child, u64 parent_handle)
{
    return ::duetos::fs::routing::DuplicateForChild(parent, parent_handle, child);
}

struct SpawnStdioPrepareContext
{
    ::duetos::core::Process* parent = nullptr;
    const BorrowedParentStdio* stdio = nullptr;
    bool have_bundle = false;
    bool start_suspended = false;
    bool want_process_handle = false;
    // A suspended child can only be started through hThread, so its row is
    // reserved before publication and a full table aborts the spawn.
    bool want_thread_row = false;
    const char* cwd = nullptr;
    // "X:\DIR\APP.EXE", empty = the page keeps the leaf name.
    char module_path[::duetos::win32::kProcEnvStringBudget] = {};
    // Handle installed in `parent` for the new child; 0 until prepare ran.
    u64 process_handle = 0;
    u64 thread_row = ::duetos::core::Process::kWin32ForeignThreadCap;
};

bool PrepareChildStdio(::duetos::core::Process* child, void* raw_context)
{
    using ::duetos::core::Process;
    auto* context = static_cast<SpawnStdioPrepareContext*>(raw_context);
    if (child == nullptr || context == nullptr || context->parent == nullptr)
        return false;

    if (context->have_bundle && context->stdio != nullptr)
    {
        if (child->abi_flavor == ::duetos::core::kAbiLinux)
        {
            // Linux ELF children accept kernel IPC pipe streams through
            // `SpawnAttachPipeStdio` (zero Win32<->Linux subsystem coupling).
            if (context->stdio->has_file_stream)
                return false;
            if (context->stdio->has_pipe_stream &&
                !::duetos::core::SpawnAttachPipeStdio(child, context->stdio->pipe_cfg))
                return false;
        }
        else
        {
            if (context->stdio->has_pipe_stream &&
                !::duetos::core::SpawnAttachPipeStdio(child, context->stdio->pipe_cfg))
                return false;

            if (context->stdio->has_file_stream)
            {
                u64 inherited_files[3] = {0, 0, 0};
                auto rollback_all_native_std = [&]() -> bool
                {
                    for (u32 k = 0; k < 3; ++k)
                    {
                        const u64 h = child->std_handles[k];
                        if (h == 0)
                            continue;
                        for (u32 m = k; m < 3; ++m)
                        {
                            if (child->std_handles[m] == h)
                                child->std_handles[m] = 0;
                        }
                        (void)::duetos::fs::routing::CloseForProcess(child, h);
                    }
                    return false;
                };

                for (u32 i = 0; i < 3; ++i)
                {
                    const u64 parent_h = context->stdio->file_handles[i];
                    if (parent_h == 0)
                        continue;
                    bool aliased = false;
                    for (u32 j = 0; j < i && !aliased; ++j)
                    {
                        if (context->stdio->file_handles[j] == parent_h)
                        {
                            inherited_files[i] = inherited_files[j];
                            aliased = true;
                        }
                    }
                    if (!aliased)
                    {
                        inherited_files[i] = InheritOneStdHandle(context->parent, child, parent_h);
                        if (inherited_files[i] == 0)
                            return rollback_all_native_std();
                    }
                    child->std_handles[i] = inherited_files[i];
                }
            }
        }
    }

    if (context->start_suspended)
        child->spawn_suspended = true;

    if (context->cwd != nullptr && context->cwd[0] != '\0' && child->as != nullptr &&
        child->abi_flavor != ::duetos::core::kAbiLinux)
    {
        u64 cwd_len = 0;
        while (cwd_len + 1 < ::duetos::win32::kProcEnvCwdCap && context->cwd[cwd_len] != '\0')
            ++cwd_len;
        // Best-effort write into the child's proc-env page; freestanding PEs
        // or ELFs without a proc-env page simply ignore it.
        (void)::duetos::mm::AddressSpaceWriteUserMemory(
            child->as, ::duetos::win32::kProcEnvVa + ::duetos::win32::kProcEnvCwdAOff, context->cwd, cwd_len + 1);
    }

    // Best effort as well: GetModuleFileName and the DLL search take the
    // program's directory from here.
    if (context->module_path[0] != '\0' && child->as != nullptr && child->abi_flavor != ::duetos::core::kAbiLinux)
    {
        u64 path_len = 0;
        while (path_len + 1 < sizeof(context->module_path) && context->module_path[path_len] != '\0')
            ++path_len;
        (void)::duetos::mm::AddressSpaceWriteUserMemory(
            child->as, ::duetos::win32::kProcEnvVa + ::duetos::win32::kProcEnvStringOff, context->module_path,
            path_len + 1);
    }

    // The caller releases the row if the spawn fails after this point.
    if (context->want_thread_row)
    {
        context->thread_row = ReserveSpawnThreadRow(context->parent);
        if (context->thread_row >= Process::kWin32ForeignThreadCap)
            return false;
    }

    // Install last, before the child is published: a full handle table aborts
    // the spawn, so the caller never gets a running child it cannot wait on.
    if (context->want_process_handle)
    {
        ::duetos::core::ProcessRetain(child);
        context->process_handle =
            ::duetos::core::ProcessInstallWin32ProcessHandle(context->parent, child, /*creator=*/true);
        if (context->process_handle == 0)
        {
            ::duetos::core::ProcessRelease(child);
            return false;
        }
    }
    return true;
}

} // namespace

i64 SysProcessSpawnEx(u64 user_path, u64 flags, u64 user_stdio_bundle, u64 user_cmdline, u64 user_cwd,
                      u64 user_out_thread)
{
    using ::duetos::core::kCapFsRead;
    using ::duetos::core::kCapSpawnThread;
    using ::duetos::core::Process;
    using ::duetos::core::ProcessSpawnStdio;

    Process* caller = ::duetos::core::CurrentProcess();
    if (caller == nullptr)
        return -1;
    const bool want_thread_out = (flags & kProcessSpawnFlagOutThread) != 0;
    const bool want_process_out = (flags & kProcessSpawnFlagOutProcess) != 0;
    if (want_process_out && user_out_thread == 0)
        return -1;
    // Out layout: {thread_handle, thread_id} for OutThread, {process_handle}
    // for OutProcess, {thread_handle, thread_id, process_handle} for both.
    // Probe it with zeros now so a bad pointer fails before a child exists.
    if ((want_thread_out || want_process_out) && user_out_thread != 0)
    {
        const u64 zeros[3] = {0, 0, 0};
        const u64 out_words = (want_thread_out ? 2U : 0U) + (want_process_out ? 1U : 0U);
        if (!::duetos::mm::CopyToUser(reinterpret_cast<void*>(user_out_thread), zeros, out_words * sizeof(u64)))
            return -1;
    }

    ::duetos::core::CapSet child_caps = ::duetos::core::CapSetEmpty();
    ::duetos::core::CapSet child_ceiling = ::duetos::core::CapSetEmpty();
    ::duetos::core::CapSet spawn_authority = ::duetos::core::CapSetEmpty();
    const u64 required_caps = ::duetos::core::RequiredCapMask(::duetos::core::SYS_PROCESS_SPAWN_EX);
    if (!::duetos::core::ProcessCaptureSpawnAuthority(caller, required_caps, &child_caps, &child_ceiling,
                                                      &spawn_authority))
    {
        ::duetos::core::RecordSandboxDenial(::duetos::core::CapSetHas(spawn_authority, kCapFsRead) ? kCapSpawnThread
                                                                                                   : kCapFsRead);
        return -1;
    }
    ApplyLeastPrivilegeIfRequested(flags, &child_caps, &child_ceiling);
    // Children never exceed the caller: frames clamp to its AS budget, ticks are
    // its remaining budget. Derived before any copy or handle pin so the
    // parent's runtime access is never taken under a pin.
    u64 child_frame_budget = 0;
    u64 child_tick_budget = 0;
    if (!::duetos::core::ProcessDeriveSpawnBudgets(caller, kWin32SpawnFrameRequest, &child_frame_budget,
                                                   &child_tick_budget))
        return -1;

    char path[256];
    if (!::duetos::mm::CopyUserCString(path, sizeof(path), reinterpret_cast<const void*>(user_path)).ok())
        return -1;
    char cmdline[384];
    const char* opt_cmdline = nullptr;
    if (!CopyOptionalCmdline(flags, user_cmdline, cmdline, &opt_cmdline))
        return -1;
    char cwd[::duetos::win32::kProcEnvCwdCap];
    if (!CopyOptionalCwd(flags, user_cwd, cwd))
        return -1;
    const bool start_suspended = (flags & kProcessSpawnFlagSuspended) != 0;

    // Optionally copy and pin the stdio bundle before spawning so a bad handle
    // or wrong pipe end direction aborts cleanly with zero partial child state.
    ProcessSpawnStdio bundle{};
    BorrowedParentStdio borrowed_stdio{};
    bool have_bundle = false;
    if (user_stdio_bundle != 0)
    {
        if (!::duetos::mm::CopyFromUser(&bundle, reinterpret_cast<const void*>(user_stdio_bundle), sizeof(bundle)))
            return -1;
        if (!AcquireParentStdioBundle(caller, bundle, &borrowed_stdio))
            return -1;
        have_bundle = true;
    }

    u32 origin_vol = 0;
    const char* origin_rest = nullptr;
    u64 origin_incarnation = 0;
    ResolveFat32Origin(caller->root, path, &origin_vol, &origin_rest, &origin_incarnation);

    char namebuf[32];
    const char* name = LeafName(path, namebuf);
    SpawnStdioPrepareContext prepare_context;
    prepare_context.parent = caller;
    prepare_context.stdio = have_bundle ? &borrowed_stdio : nullptr;
    prepare_context.have_bundle = have_bundle;
    prepare_context.start_suspended = start_suspended;
    prepare_context.want_process_handle = want_process_out;
    prepare_context.want_thread_row = start_suspended && want_thread_out && user_out_thread != 0;
    prepare_context.cwd = cwd[0] != '\0' ? cwd : nullptr;
    // A program of the kernel's own tree has no name with a drive.
    const bool has_drive = origin_rest != nullptr &&
                           ::duetos::win32::ProcEnvWin32Path(origin_vol, origin_rest, prepare_context.module_path,
                                                             sizeof(prepare_context.module_path));
    const bool need_prepare = have_bundle || start_suspended || cwd[0] != '\0' || want_process_out || has_drive;
    const ::duetos::core::SpawnPrepareCallback prepare = need_prepare ? &PrepareChildStdio : nullptr;
    void* const prepare_arg = need_prepare ? static_cast<void*>(&prepare_context) : nullptr;

    const fs::RamfsNode* const child_root = SelectLeastPrivilegeChildRoot(flags, caller->root);
    u64 file_len = 0;
    u8* bytes = ReadFileToHeap(caller->root, path, file_len);
    u64 pid = 0;
    u64 primary_tid = 0;
    if (bytes == nullptr)
    {
        if ((flags & kProcessSpawnFlagLinuxAbi) != 0 ||
            !ProbeStreamingFat32Pe(origin_vol, origin_rest, origin_incarnation))
        {
            arch::SerialWrite("[win32/spawn-ex] read failed path=\"");
            arch::SerialWriteUntrusted(path);
            arch::SerialWrite("\"\n");
            return -1;
        }
        pid = ::duetos::core::SpawnPeFromFat32(name, origin_vol, origin_rest, origin_incarnation, child_caps,
                                               child_root, child_frame_budget, child_tick_budget, child_ceiling,
                                               prepare, prepare_arg, opt_cmdline, &primary_tid);
    }
    else
    {
        const i32 fmt = DetectFormat(bytes, file_len);
        if (fmt == 0)
        {
            ::duetos::mm::KFree(bytes);
            return -1;
        }
        if (fmt != 1)
            prepare_context.module_path[0] = '\0'; // only a PE has the page
        pid = SpawnDetectedExecutable(name, path, bytes, file_len, fmt, flags, child_caps, child_ceiling, child_root,
                                      child_frame_budget, child_tick_budget, origin_vol, origin_rest,
                                      origin_incarnation, prepare, prepare_arg, opt_cmdline, &primary_tid);
        ::duetos::mm::KFree(bytes);
    }

    const u64 proc_handle = prepare_context.process_handle;
    u64 thread_row = prepare_context.thread_row;
    // Undoes what prepare installed; the row only while this function still
    // holds it (PublishSpawnThreadOut takes it over).
    const auto release_handles = [caller, proc_handle, &thread_row]()
    {
        if (proc_handle != 0)
            (void)::duetos::core::ProcessCloseWin32ProcessHandle(caller, proc_handle);
        ReleaseSpawnThreadRow(caller, thread_row, 0);
    };
    if (pid == 0 || pid == static_cast<u64>(-1) || (want_process_out && proc_handle == 0))
    {
        release_handles();
        return -1;
    }

    if (want_thread_out && user_out_thread != 0)
    {
        if (!PublishSpawnThreadOut(caller, primary_tid, user_out_thread, want_process_out ? &proc_handle : nullptr,
                                   thread_row))
        {
            release_handles();
            return -1;
        }
    }
    else if (want_process_out)
    {
        if (!::duetos::mm::CopyToUser(reinterpret_cast<void*>(user_out_thread), &proc_handle, sizeof(proc_handle)))
        {
            release_handles();
            return -1;
        }
    }

    arch::SerialWrite("[win32/spawn-ex] ok pid=");
    arch::SerialWriteHex(pid);
    arch::SerialWrite(" path=\"");
    arch::SerialWriteUntrusted(path);
    arch::SerialWrite("\" stdio=");
    arch::SerialWriteHex(have_bundle ? 1 : 0);
    arch::SerialWrite("\n");
    return static_cast<i64>(pid);
}

} // namespace duetos::subsystems::win32
