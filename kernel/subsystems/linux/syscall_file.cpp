/*
 * DuetOS — Linux ABI: file-table handlers.
 *
 * Sibling TU of syscall.cpp. Houses open / openat / openat2 / creat /
 * close / stat / fstat / lstat / newfstatat / access plus shared VFS
 * and virtual (/dev and /proc) read/write/stat/readlink helpers used
 * by syscall_io.cpp, syscall_mm.cpp, extra_syscalls.cpp, and
 * syscall_misc.cpp.
 *
 * Every open file is backed by core::Process::linux_fds (16-slot
 * table) with explicit generation-checked receipts (LinuxFdPrepare /
 * LinuxFdBindLowest / LinuxFdAcquire / LinuxFdUnbind). Path buffers
 * are 256 bytes and canonicalized root-jailed with bounded symlink
 * resolution across RamVol (/tmp, /run), FAT32 (/disk/N and legacy
 * vol-0 fallback), DuetFS, Ramfs, and virtual /dev + /proc namespaces.
 */

#include "subsystems/linux/syscall_internal.h"
#include "subsystems/linux/cgroup_linux.h"
#include "subsystems/linux/devpts_linux.h"
#include "subsystems/linux/fanotify.h"
#include "subsystems/linux/fs_modify_notify.h"
#include "subsystems/linux/inotify.h"
#include "subsystems/linux/linux_fd_claim.h"
#include "subsystems/linux/linux_file_id.h"
#include "subsystems/linux/linux_file_locks.h"
#include "subsystems/linux/linux_mount_gate.h"
#include "subsystems/linux/linux_stat_times.h"
#include "subsystems/linux/linux_tty_gate.h"
#include "subsystems/linux/syscall_async_io.h"
#include "subsystems/linux/syscall_pipe.h"
#include "subsystems/linux/syscall_socket.h"

#include "acpi/acpi.h"
#include "arch/x86_64/serial.h"
#include "diag/fix_journal.h"
#include "drivers/storage/block.h"
#include "fs/page_cache_identity.h"
#include "fs/dir_snapshot.h"
#include "fs/duetfs.h"
#include "fs/duetfs/include/duetfs.h"
#include "fs/exfat.h"
#include "fs/ext4.h"
#include "fs/fat32.h"
#include "fs/file_route.h"
#include "fs/fs_watch.h"
#include "fs/mount.h"
#include "fs/ntfs.h"
#include "fs/ramfs.h"
#include "fs/tmpfs.h"
#include "fs/vfs.h"
#include "ipc/kfile.h"
#include "log/klog.h"
#include "mm/address_space.h"
#include "mm/frame_allocator.h"
#include "mm/kheap.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "security/canary.h"
#include "util/nospec.h"
#include "util/random.h"

namespace duetos::subsystems::linux::internal
{

namespace
{

// Virtual /dev/* subkinds (LinuxFd::vfs_subkind when vfs_backing == VirtualDev).
constexpr u8 kDevNull = 1;
constexpr u8 kDevZero = 2;
constexpr u8 kDevUrandom = 3;
constexpr u8 kDevRandom = 4;
constexpr u8 kDevTty = 5;

// Virtual /proc/* subkinds (LinuxFd::vfs_subkind when vfs_backing == VirtualProc).
constexpr u8 kProcCpuinfo = 1;
constexpr u8 kProcMeminfo = 2;
constexpr u8 kProcUptime = 3;
constexpr u8 kProcSelfCmdline = 4;
constexpr u8 kProcSelfStatus = 5;
constexpr u8 kProcSelfStat = 6;
constexpr u8 kProcSelfMaps = 7;

constexpr u64 kO_ACCMODE = 0x3;
constexpr u64 kO_WRONLY = 0x1;
constexpr u64 kO_RDWR = 0x2;
constexpr u64 kO_CREAT = 0x40;
constexpr u64 kO_EXCL = 0x80;
constexpr u64 kO_TRUNC = 0x200;
constexpr u64 kO_DIRECTORY = 0x10000;
constexpr u64 kO_NOFOLLOW = 0x20000;
constexpr u64 kO_CLOEXEC = 0x80000;

constexpr u64 kAtSymlinkNofollow = 0x100;
constexpr u64 kAtEmptyPath = 0x1000;

constexpr u32 LinuxOpenStatusFlags(u64 flags)
{
    // F_GETFL-visible access/status bits. Creation, path-resolution, and
    // descriptor-only flags (notably O_CLOEXEC) never enter the shared OFD.
    constexpr u64 kStatusMask = 0x3 /* O_ACCMODE */ | 0x400 /* O_APPEND */ | 0x800 /* O_NONBLOCK */ |
                                0x1000 /* O_DSYNC */ | 0x2000 /* O_ASYNC */ | 0x4000 /* O_DIRECT */ |
                                0x8000 /* O_LARGEFILE */ | 0x40000 /* O_NOATIME */ | 0x100000 /* __O_SYNC */ |
                                0x200000; /* O_PATH */
    return static_cast<u32>(flags & kStatusMask);
}

bool StrEq(const char* a, const char* b)
{
    if (a == nullptr || b == nullptr)
        return false;
    u64 i = 0;
    while (a[i] != '\0' && b[i] != '\0')
    {
        if (a[i] != b[i])
            return false;
        ++i;
    }
    return a[i] == b[i];
}

bool StrStartsWith(const char* s, const char* prefix)
{
    if (s == nullptr || prefix == nullptr)
        return false;
    u64 i = 0;
    while (prefix[i] != '\0')
    {
        if (s[i] != prefix[i])
            return false;
        ++i;
    }
    return true;
}

u64 StrLen(const char* s)
{
    if (s == nullptr)
        return 0;
    u64 n = 0;
    while (s[n] != '\0')
        ++n;
    return n;
}

void CopyCStringBounded(char* dst, u64 cap, const char* src)
{
    if (dst == nullptr || cap == 0)
        return;
    u64 i = 0;
    if (src != nullptr)
    {
        while (src[i] != '\0' && i + 1 < cap)
        {
            dst[i] = src[i];
            ++i;
        }
    }
    dst[i] = '\0';
}

bool ParseUnsignedDecimal(const char* s, u64* out_val, const char** out_end = nullptr)
{
    if (s == nullptr || s[0] < '0' || s[0] > '9')
        return false;
    u64 val = 0;
    u64 i = 0;
    while (s[i] >= '0' && s[i] <= '9')
    {
        const u64 digit = static_cast<u64>(s[i] - '0');
        if (val > (~u64{0} - digit) / 10ull)
            return false;
        val = val * 10ull + digit;
        ++i;
    }
    if (out_val != nullptr)
        *out_val = val;
    if (out_end != nullptr)
        *out_end = s + i;
    return true;
}

struct StrBuilder
{
    char* buf;
    u64 cap;
    u64 len;

    void PutChar(char c)
    {
        if (len + 1 < cap)
            buf[len] = c;
        ++len;
    }

    void PutStr(const char* s)
    {
        if (s == nullptr)
            return;
        while (*s != '\0')
            PutChar(*s++);
    }

    void PutU64(u64 v)
    {
        char tmp[24];
        u32 n = 0;
        if (v == 0)
        {
            PutChar('0');
            return;
        }
        while (v > 0 && n < sizeof(tmp))
        {
            tmp[n++] = static_cast<char>('0' + (v % 10ull));
            v /= 10ull;
        }
        while (n > 0)
            PutChar(tmp[--n]);
    }

    void PutHex(u64 v, u32 min_digits)
    {
        static constexpr char kHex[] = "0123456789abcdef";
        char tmp[16];
        u32 n = 0;
        while (v > 0 && n < sizeof(tmp))
        {
            tmp[n++] = kHex[v & 0xFu];
            v >>= 4;
        }
        while (n < min_digits && n < sizeof(tmp))
            tmp[n++] = '0';
        while (n > 0)
            PutChar(tmp[--n]);
    }

    u64 Finish()
    {
        if (cap == 0)
            return 0;
        const u64 actual = (len < cap) ? len : (cap - 1);
        buf[actual] = '\0';
        return actual;
    }
};

static inline bool RequireFsRead(core::Process* p)
{
    if (p == nullptr || !core::ProcessHasCap(p, core::kCapFsRead))
    {
        core::RecordSandboxDenial(core::kCapFsRead);
        return false;
    }
    return true;
}

void DirfdReleaseOwnerAware(::duetos::core::Process* owner, u32 pool_index)
{
    ::duetos::fs::DirSnapshotClose(owner, pool_index);
}

void PutStatU64(u8* out_144, u64 off, u64 v)
{
    for (u64 i = 0; i < 8; ++i)
        out_144[off + i] = static_cast<u8>(v >> (i * 8));
}

void PutStatU32(u8* out_144, u64 off, u32 v)
{
    for (u64 i = 0; i < 4; ++i)
        out_144[off + i] = static_cast<u8>(v >> (i * 8));
}

void FillStatRaw(u8* out_144, u64 st_ino, u32 st_mode, u64 st_size, u64 st_rdev = 0, u64 st_dev = 0)
{
    for (u64 i = 0; i < 144; ++i)
        out_144[i] = 0;
    PutStatU64(out_144, 0, st_dev);
    PutStatU64(out_144, 8, st_ino);
    PutStatU64(out_144, 16, 1); // st_nlink
    PutStatU32(out_144, 24, st_mode);
    // st_uid (28) = 0, st_gid (32) = 0
    PutStatU64(out_144, 40, st_rdev);
    PutStatU64(out_144, 48, st_size);
    PutStatU64(out_144, 56, 4096); // st_blksize
    PutStatU64(out_144, 64, (st_size + 511ull) / 512ull);
}

void FillStatFromEntry(const fs::fat32::DirEntry& e, u8* out_144, u32 vol_idx = 0u)
{
    const u32 mode = (e.attributes & 0x10) ? 0x41EDu : 0x81A4u;
    const LinuxFileId id = LinuxFat32FileId(vol_idx, e);
    FillStatRaw(out_144, id.ino, mode, e.size_bytes, 0, id.dev);
    // The on-disk write time is the file's mtime (and, as FAT keeps no change
    // time, its ctime and atime).
    // GAP: ctime and atime mirror the FAT write time.
    const u64 ft = fs::file_times::FatDateTimeToFiletime(e.mtime_date, e.mtime_time);
    if (ft != 0)
        LinuxStatPutTimes(out_144, fs::file_times::FileTimes{ft, ft, ft});
}

u64 DevRdev(u8 dev_subkind)
{
    switch (dev_subkind)
    {
    case kDevNull:
        return (1ull << 8) | 3ull;
    case kDevZero:
        return (1ull << 8) | 5ull;
    case kDevRandom:
        return (1ull << 8) | 8ull;
    case kDevUrandom:
        return (1ull << 8) | 9ull;
    case kDevTty:
        return (5ull << 8) | 0ull;
    default:
        return 0;
    }
}

// Match /dev/* virtual devices. Returns 0 if not a virtual device.
u8 MatchVirtualDev(const char* canon)
{
    if (StrEq(canon, "/dev/null"))
        return kDevNull;
    if (StrEq(canon, "/dev/zero"))
        return kDevZero;
    if (StrEq(canon, "/dev/urandom"))
        return kDevUrandom;
    if (StrEq(canon, "/dev/random"))
        return kDevRandom;
    if (StrEq(canon, "/dev/tty"))
        return kDevTty;
    return 0;
}

// Match /proc/self/<tail> or /proc/<self_pid>/<tail>. Returns pointer to
// <tail> (or "" for exact /proc/self or /proc/<self_pid>), or nullptr.
const char* MatchProcSelfTail(const core::Process* p, const char* canon)
{
    if (p == nullptr || canon == nullptr)
        return nullptr;
    if (StrEq(canon, "/proc/self"))
        return "";
    if (StrStartsWith(canon, "/proc/self/"))
        return canon + 11;
    if (!StrStartsWith(canon, "/proc/"))
        return nullptr;
    u64 parsed_pid = 0;
    const char* end = nullptr;
    if (!ParseUnsignedDecimal(canon + 6, &parsed_pid, &end) || parsed_pid != p->pid)
        return nullptr;
    if (*end == '\0')
        return "";
    if (*end == '/')
        return end + 1;
    return nullptr;
}

// Match /proc/self/fd/<N>, /proc/<pid>/fd/<N>, or /dev/fd/<N>.
bool MatchProcFdIndex(const core::Process* p, const char* canon, u32* out_fd)
{
    const char* num = nullptr;
    if (StrStartsWith(canon, "/dev/fd/"))
    {
        num = canon + 8;
    }
    else
    {
        const char* tail = MatchProcSelfTail(p, canon);
        if (tail != nullptr && StrStartsWith(tail, "fd/"))
            num = tail + 3;
    }
    if (num == nullptr || *num == '\0')
        return false;
    u64 val = 0;
    const char* end = nullptr;
    if (!ParseUnsignedDecimal(num, &val, &end) || *end != '\0' || val >= 16ull)
        return false;
    if (out_fd != nullptr)
        *out_fd = static_cast<u32>(val);
    return true;
}

// Match synthetic /proc/* regular files. Leaves /proc/{dumps,boottrace,
// fixjournal,kstat} alone so they fall through to Ramfs with kCapDiag!
u8 MatchVirtualProcFile(const core::Process* p, const char* canon)
{
    if (StrEq(canon, "/proc/cpuinfo"))
        return kProcCpuinfo;
    if (StrEq(canon, "/proc/meminfo"))
        return kProcMeminfo;
    if (StrEq(canon, "/proc/uptime"))
        return kProcUptime;
    const char* tail = MatchProcSelfTail(p, canon);
    if (tail == nullptr)
        return 0;
    if (StrEq(tail, "cmdline"))
        return kProcSelfCmdline;
    if (StrEq(tail, "status"))
        return kProcSelfStatus;
    if (StrEq(tail, "stat"))
        return kProcSelfStat;
    if (StrEq(tail, "maps"))
        return kProcSelfMaps;
    return 0;
}

bool MatchVirtualDir(const core::Process* p, const char* canon)
{
    if (StrEq(canon, "/dev") || StrEq(canon, "/dev/fd") || StrEq(canon, "/proc"))
        return true;
    const char* tail = MatchProcSelfTail(p, canon);
    if (tail != nullptr && (tail[0] == '\0' || StrEq(tail, "fd")))
        return true;
    return false;
}

u64 RenderVirtualProcBytes(const core::Process* p, u8 subkind, char* buf, u64 cap)
{
    StrBuilder sb{buf, cap, 0};
    switch (subkind)
    {
    case kProcCpuinfo:
    {
        u64 ncpus = acpi::CpuCount();
        if (ncpus == 0)
            ncpus = 1;
        if (ncpus > 16)
            ncpus = 16;
        for (u64 i = 0; i < ncpus; ++i)
        {
            sb.PutStr("processor\t: ");
            sb.PutU64(i);
            sb.PutStr("\nvendor_id\t: GenuineIntel\nmodel name\t: DuetOS x86_64 Virtual CPU\n"
                      "cpu MHz\t\t: 2400.000\ncache size\t: 4096 KB\n"
                      "flags\t\t: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat "
                      "clflush mmx fxsr sse sse2 syscall nx lm sse4_1 sse4_2 x2apic\n\n");
        }
        return sb.Finish();
    }
    case kProcMeminfo:
    {
        const u64 total_kb = mm::TotalFrames() * 4ull;
        const u64 free_kb = mm::FreeFramesCount() * 4ull;
        sb.PutStr("MemTotal:       ");
        sb.PutU64(total_kb);
        sb.PutStr(" kB\nMemFree:        ");
        sb.PutU64(free_kb);
        sb.PutStr(" kB\nMemAvailable:   ");
        sb.PutU64(free_kb);
        sb.PutStr(" kB\nBuffers:               0 kB\nCached:                0 kB\nSwapTotal:             0 kB\n"
                  "SwapFree:              0 kB\n");
        return sb.Finish();
    }
    case kProcUptime:
    {
        const u64 ns = BoottimeNowNs();
        const u64 secs = ns / 1000000000ull;
        const u64 centis = (ns / 10000000ull) % 100ull;
        sb.PutU64(secs);
        sb.PutChar('.');
        if (centis < 10)
            sb.PutChar('0');
        sb.PutU64(centis);
        sb.PutChar(' ');
        sb.PutU64(secs);
        sb.PutChar('.');
        if (centis < 10)
            sb.PutChar('0');
        sb.PutU64(centis);
        sb.PutChar('\n');
        return sb.Finish();
    }
    case kProcSelfCmdline:
    {
        const char* label = (p != nullptr && p->linux_task_name[0] != '\0') ? p->linux_task_name
                                                                            : ((p != nullptr) ? p->name : "duetos");
        sb.PutStr(label);
        const u64 out_len = sb.Finish();
        // /proc/self/cmdline is NUL-terminated (length includes trailing NUL).
        return (out_len + 1 < cap) ? (out_len + 1) : out_len;
    }
    case kProcSelfStatus:
    {
        const char* label = (p != nullptr && p->linux_task_name[0] != '\0') ? p->linux_task_name
                                                                            : ((p != nullptr) ? p->name : "duetos");
        const u64 pid = (p != nullptr) ? p->pid : 0;
        const u64 ppid = (p != nullptr) ? p->linux_parent_pid : 0;
        const u64 rss_kb =
            (p != nullptr && p->as != nullptr) ? (static_cast<u64>(mm::AddressSpaceUserPageCount(p->as)) * 4ull) : 0;
        sb.PutStr("Name:\t");
        sb.PutStr(label);
        sb.PutStr("\nState:\tR (running)\nTgid:\t");
        sb.PutU64(pid);
        sb.PutStr("\nPid:\t");
        sb.PutU64(pid);
        sb.PutStr("\nPPid:\t");
        sb.PutU64(ppid);
        sb.PutStr("\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\nFDSize:\t16\nVmRSS:\t");
        sb.PutU64(rss_kb);
        sb.PutStr(" kB\nThreads:\t1\n");
        return sb.Finish();
    }
    case kProcSelfStat:
    {
        const char* label = (p != nullptr && p->linux_task_name[0] != '\0') ? p->linux_task_name
                                                                            : ((p != nullptr) ? p->name : "duetos");
        const u64 pid = (p != nullptr) ? p->pid : 0;
        const u64 ppid = (p != nullptr) ? p->linux_parent_pid : 0;
        const u64 pages =
            (p != nullptr && p->as != nullptr) ? static_cast<u64>(mm::AddressSpaceUserPageCount(p->as)) : 0;
        sb.PutU64(pid);
        sb.PutStr(" (");
        sb.PutStr(label);
        sb.PutStr(") R ");
        // Fields 4..17: ppid pgrp session tty_nr tpgid flags minflt cminflt
        // majflt cmajflt utime stime cutime cstime (clock ticks, USER_HZ=100
        // == scheduler tick).
        core::LinuxCpuTimes cpu{};
        core::ProcessLinuxCpuTimes(p, &cpu);
        sb.PutU64(ppid);
        sb.PutChar(' ');
        sb.PutU64(core::ProcessLinuxPgid(p));
        sb.PutChar(' ');
        sb.PutU64(core::ProcessLinuxSid(p));
        sb.PutStr(" 0 -1 0 0 0 0 0 ");
        sb.PutU64(cpu.utime_ticks);
        sb.PutChar(' ');
        sb.PutU64(cpu.stime_ticks);
        sb.PutChar(' ');
        sb.PutU64(cpu.cutime_ticks);
        sb.PutChar(' ');
        sb.PutU64(cpu.cstime_ticks);
        sb.PutStr(" 20 0 1 0 0 ");
        sb.PutU64(pages * 4096ull);
        sb.PutChar(' ');
        sb.PutU64(pages);
        sb.PutChar('\n');
        return sb.Finish();
    }
    case kProcSelfMaps:
    {
        mm::AddressSpaceUserRegionSummary summary{};
        if (p != nullptr && p->as != nullptr && mm::AddressSpaceTrySnapshotUserRegionSummary(p->as, &summary) &&
            summary.page_count > 0 && summary.min_vaddr < summary.max_vaddr_exclusive)
        {
            sb.PutHex(summary.min_vaddr, 8);
            sb.PutChar('-');
            sb.PutHex(summary.max_vaddr_exclusive, 8);
            sb.PutStr(" rw-p 00000000 00:00 0          [process]\n");
        }
        if (p != nullptr && p->linux_brk_base != 0 && p->linux_brk_current >= p->linux_brk_base)
        {
            const u64 brk_end = (p->linux_brk_current + 0xFFFull) & ~0xFFFull;
            sb.PutHex(p->linux_brk_base, 8);
            sb.PutChar('-');
            sb.PutHex(brk_end > p->linux_brk_base ? brk_end : (p->linux_brk_base + 4096ull), 8);
            sb.PutStr(" rw-p 00000000 00:00 0          [heap]\n");
        }
        return sb.Finish();
    }
    default:
        return 0;
    }
}

// fstat of a directory snapshot fd (state 11): what stat says about the
// directory, so both name the same (st_dev, st_ino). False when that path has
// no directory any more or the caller may not stat it.
// GAP: judged by the path the fd was opened with (directory snapshot fds
// carry no backend node, only the number they had at open, for file locks), so
// after a rename it reports whatever now holds that path -- revisit if
// directory fds gain a backend tag.
bool LinuxDirFdStat(core::Process* p, const char* dir_path, u8* out_stat_144)
{
    // A /proc/self/fd/N path is another descriptor's stat: never recurse.
    if (p == nullptr || dir_path[0] != '/' || !core::ProcessHasCap(p, core::kCapFsRead) ||
        MatchProcFdIndex(p, dir_path, nullptr))
        return false;
    constexpr u8 kModeTypeByteDir = 0x40; // S_IFDIR in st_mode's second byte
    return LinuxStatCanonicalPath(p, dir_path, true, out_stat_144) == 0 &&
           (out_stat_144[25] & 0xF0) == kModeTypeByteDir;
}

// `resolved` = the directory when the caller has looked it up (it is listed as
// found, not looked up again); nullptr = resolve `canonical_dir_path`.
i64 OpenDirSnapshotFd(core::Process* p, const fs::VfsNode* resolved, const char* canonical_dir_path, u64 flags)
{
    const i32 dslot_res = (resolved != nullptr) ? ::duetos::fs::DirSnapshotOpenFullNode(p, *resolved)
                                                : ::duetos::fs::DirSnapshotOpenFull(p, canonical_dir_path);
    if (dslot_res < 0)
        return kENOMEM;
    const u32 dslot = static_cast<u32>(dslot_res);
    auto kfile_result = ::duetos::ipc::KFileCreateWithOwner(::duetos::ipc::KFileKind::DirSnapshot, dslot,
                                                            &DirfdReleaseOwnerAware, p, nullptr, 0);
    if (!kfile_result.has_value())
    {
        ::duetos::fs::DirSnapshotClose(p, dslot);
        return kENOMEM;
    }

    core::Process::LinuxFd payload{};
    payload.state = 11;
    payload.first_cluster = dslot;
    CopyCStringBounded(payload.path, sizeof(payload.path), canonical_dir_path);
    // The directory's (st_dev, st_ino) and volume, for file locks (LockKeyOf).
    // Taken once: later the path may be gone or name another directory.
    u8 st[144];
    if (LinuxDirFdStat(p, payload.path, st))
    {
        __builtin_memcpy(&payload.vfs_generation, st, sizeof(u64));
        __builtin_memcpy(&payload.vfs_object, st + 8, sizeof(u64));
        fs::VfsBackendTarget target{};
        if (fs::VfsMapPathForProcess(p, payload.path, sizeof(payload.path), &target))
            payload.vfs_volume = target.handle;
    }

    core::LinuxFdPrepared prepared{};
    if (!core::LinuxFdPrepare(&prepared, payload, &kfile_result.value()->base, LinuxOpenStatusFlags(flags)))
    {
        ::duetos::ipc::KObjectRelease(&kfile_result.value()->base);
        return kENFILE;
    }
    const i32 fd = core::LinuxFdBindLowest(p, 3, &prepared, (flags & kO_CLOEXEC) != 0);
    if (fd < 0)
    {
        core::LinuxFdPreparedRelease(&prepared);
        return kEMFILE;
    }
    return static_cast<i64>(fd);
}

i64 BindSimpleRegularFd(core::Process* p, const core::Process::LinuxFd& payload, u64 flags)
{
    core::LinuxFdPrepared prepared{};
    if (!core::LinuxFdPrepare(&prepared, payload, nullptr, LinuxOpenStatusFlags(flags)))
        return kENFILE;
    const i32 fd = core::LinuxFdBindLowest(p, 3, &prepared, (flags & kO_CLOEXEC) != 0);
    if (fd < 0)
    {
        core::LinuxFdPreparedRelease(&prepared);
        return kEMFILE;
    }
    return static_cast<i64>(fd);
}

// One open attempt. Sets `*retry` (and returns 0) when `leaf` changed since
// the lookup at the start of this attempt: the O_TRUNC identity-checked
// truncate found another file there, or O_CREAT found that another task had
// created the name. Nothing was modified, so the caller can safely re-run the
// whole lookup. `expected_mount` is the mount incarnation the path was mapped
// to (0 = whatever is in the slot): once another volume took the slot, `leaf`
// names another file and the open fails.
i64 OpenOnFat32VolumeOnce(core::Process* p, u8 vol_idx, u64 expected_mount, const char* leaf, const char* canon,
                          u64 flags, bool* retry)
{
    *retry = false;
    const fs::fat32::Volume* v = fs::fat32::Fat32Volume(vol_idx);
    if (v == nullptr)
        return kENOENT;

    fs::fat32::DirEntry entry{};
    const bool is_vol_root = (leaf == nullptr || leaf[0] == '\0' || (leaf[0] == '/' && leaf[1] == '\0'));
    const bool exists = fs::fat32::Fat32LookupPath(v, is_vol_root ? "/" : leaf, &entry);
    if (is_vol_root && !exists)
        return kENOENT; // unmounted
    // A found entry says which mount it is from.
    const u64 mount = exists ? entry.mount_incarnation : fs::fat32::Fat32VolumeMountIncarnation(v);
    if (expected_mount != 0u && mount != expected_mount)
        return kENOENT;

    LinuxFdClaim claim;
    bool created = false;
    if (!exists)
    {
        if ((flags & kO_CREAT) == 0)
            return kENOENT;
        if (fs::fat32::Fat32VolumeIsReadOnly(v))
            return kEROFS;
        if (!core::ProcessHasCap(p, core::kCapFsWrite))
        {
            core::RecordSandboxDenial(core::kCapFsWrite);
            return kEACCES;
        }
        if (::duetos::security::CanaryCheck(leaf, "open-O_CREAT"))
            return kEACCES;
        if (::duetos::security::PersistenceCheck(leaf, "open-O_CREAT"))
            return kEACCES;
        if ((flags & kO_DIRECTORY) != 0)
            return kENOTDIR;
        if (const i64 err = claim.Take(p, core::Process::kLinuxFdBackingFat32, vol_idx, LinuxOpenStatusFlags(flags));
            err != 0)
            return err;
        // On the mount checked above: the volume stays locked over the create.
        const fs::fat32::Fat32PinnedVolumeGuard pin(v, ::duetos::drivers::storage::kBlockHandleInvalid, 0u, mount);
        if (!pin.Valid())
            return kENOENT;
        switch (fs::fat32::Fat32CreateEmptyAtPath(v, leaf, &entry))
        {
        case fs::fat32::Fat32CreateStatus::Created:
            break;
        case fs::fat32::Fat32CreateStatus::Exists:
            if ((flags & kO_EXCL) != 0)
                return kEEXIST;
            *retry = true;
            return 0;
        case fs::fat32::Fat32CreateStatus::NoParent:
            return kENOENT;
        case fs::fat32::Fat32CreateStatus::BadName:
            return kEINVAL;
        case fs::fat32::Fat32CreateStatus::NoSpace:
            return kENOSPC;
        case fs::fat32::Fat32CreateStatus::OverQuota:
            return -122; // -EDQUOT
        case fs::fat32::Fat32CreateStatus::ReadOnly:
            return kEROFS;
        case fs::fat32::Fat32CreateStatus::Refused:
            return kEACCES;
        case fs::fat32::Fat32CreateStatus::Io:
            return kEIO;
        }
        created = true;
        LinuxFileTimesNoteCreate(p, canon, LinuxNowFiletime());
        PublishFat32FileEvent(vol_idx, leaf, fs::FsWatchMask::kCreate);
    }
    else if ((flags & kO_EXCL) != 0 && (flags & kO_CREAT) != 0)
    {
        return kEEXIST;
    }

    if ((entry.attributes & 0x10) != 0)
    {
        const u64 acc = flags & kO_ACCMODE;
        if (acc == kO_WRONLY || acc == kO_RDWR)
            return kEISDIR;
        fs::VfsNode dir{};
        dir.backend = fs::VfsBackend::Fat32;
        dir.fat32_volume_idx = vol_idx;
        dir.fat32_entry = entry;
        dir.expected_mount_incarnation = entry.mount_incarnation;
        if (!fs::VfsJoinSubtreePath("/", is_vol_root ? "/" : leaf, sizeof(dir.backend_path), dir.backend_path,
                                    sizeof(dir.backend_path)))
            return kENAMETOOLONG;
        const i64 fd = OpenDirSnapshotFd(p, &dir, canon, flags);
        // Say "gone", not "no memory", when the volume left before the listing.
        if (fd == kENOMEM && fs::fat32::Fat32VolumeMountIncarnation(v) != entry.mount_incarnation)
            return kENOENT;
        return fd;
    }

    if ((flags & kO_DIRECTORY) != 0)
        return kENOTDIR;

    const bool open_canary = !created && ::duetos::security::CanaryMatchesPath(leaf);
    // GAP: an O_TRUNC open of an existing file publishes no FsWatchMask::kModify.
    const bool truncate = !created && (flags & kO_TRUNC) != 0;
    if (truncate)
    {
        if (fs::fat32::Fat32VolumeIsReadOnly(v))
            return kEROFS;
        if (open_canary)
        {
            ::duetos::security::CanaryTrip(leaf, "open-O_TRUNC");
            return kEACCES;
        }
        if (!core::ProcessHasCap(p, core::kCapFsWrite))
        {
            core::RecordSandboxDenial(core::kCapFsWrite);
            return kEACCES;
        }
        if (::duetos::security::PersistenceCheck(leaf, "open-O_TRUNC"))
            return kEACCES;
        if (const i64 err = claim.Take(p, core::Process::kLinuxFdBackingFat32, vol_idx, LinuxOpenStatusFlags(flags));
            err != 0)
            return err;
        // Truncate in place: the file keeps its directory slot and identity,
        // so other open descriptions and mappings of it keep working and see
        // size 0 (POSIX O_TRUNC). A clusterless entry grows on the next write
        // (WriteInDir -> AppendInDir). The truncate is identity-checked
        // against the entry looked up above under one volume-lock hold: a
        // concurrent rename / unlink / recreate makes it `Stale` (nothing
        // truncated -> retry the open), and a successful truncate always
        // yields the post-truncate entry (never "truncated, then EIO").
        fs::fat32::DirEntry truncated{};
        const auto st =
            fs::fat32::Fat32TruncateChecked(v, leaf, entry.slot_pos, entry.slot_gen, 0, nullptr, &truncated);
        if (st == fs::fat32::Fat32CheckedStatus::Stale)
        {
            *retry = true;
            return 0;
        }
        if (st != fs::fat32::Fat32CheckedStatus::Ok)
            return kEIO;
        fs::quota::QuotaHookRelease({fs::quota::QuotaHookBackend::Fat32, vol_idx, nullptr}, fs::quota::kQuotaCallerUid,
                                    0u, entry.size_bytes, 0u);
        fs::PageCacheNoteBackingTruncate(fs::BackingIdentityFat32(vol_idx, entry), leaf, 0);
        if (entry.size_bytes != 0)
            core::RecordFsChange(p, core::FsChange::ExistingFile, 1);
        entry = truncated;
    }

    // O_TRUNC on an existing file advances mtime and ctime and keeps atime.
    if (truncate)
        LinuxFileTimesNoteWrite(p, canon, LinuxNowFiletime());
    core::Process::LinuxFd payload{};
    payload.state = 2;
    payload.vfs_backing = core::Process::kLinuxFdBackingFat32;
    payload.vfs_volume = vol_idx;
    payload.flags = open_canary ? core::Process::kLinuxFdFlagCanary : u8{0};
    payload.first_cluster = entry.first_cluster;
    payload.size = entry.size_bytes;
    payload.vfs_object = entry.slot_pos;
    payload.vfs_generation = entry.slot_gen;
    CopyCStringBounded(payload.path, sizeof(payload.path), leaf);
    CopyCStringBounded(payload.times_path, sizeof(payload.times_path), canon);
    core::LinuxFdNoteOpenForGuard(p, &payload, (flags & kO_ACCMODE) != 0);
    return claim.Bind(p, payload, LinuxOpenStatusFlags(flags), (flags & kO_CLOEXEC) != 0);
}

i64 OpenOnFat32Volume(core::Process* p, u8 vol_idx, u64 expected_mount, const char* leaf, const char* canon, u64 flags)
{
    // A retry happens only when a concurrent create / rename / unlink of
    // `leaf` raced this open; nothing was modified by the failed attempt.
    constexpr u32 kMaxAttempts = 4;
    for (u32 attempt = 0; attempt < kMaxAttempts; ++attempt)
    {
        bool retry = false;
        const i64 rc = OpenOnFat32VolumeOnce(p, vol_idx, expected_mount, leaf, canon, flags, &retry);
        if (!retry)
            return rc;
    }
    return kEIO;
}

i64 StatFat32Path(u8 vol_idx, u64 expected_mount, const char* leaf, u8* out_stat_144)
{
    const fs::fat32::Volume* v = fs::fat32::Fat32Volume(vol_idx);
    if (v == nullptr)
        return kENOENT;
    const bool is_vol_root = (leaf == nullptr || leaf[0] == '\0' || (leaf[0] == '/' && leaf[1] == '\0'));
    fs::fat32::DirEntry entry{};
    if (!fs::fat32::Fat32LookupPath(v, is_vol_root ? "/" : leaf, &entry) ||
        (expected_mount != 0u && entry.mount_incarnation != expected_mount))
        return kENOENT;
    if (is_vol_root)
    {
        const LinuxFileId id = LinuxFat32RootId(vol_idx, entry.first_cluster);
        FillStatRaw(out_stat_144, id.ino, 0x41EDu, 0, 0, id.dev);
        return 0;
    }
    FillStatFromEntry(entry, out_stat_144, vol_idx);
    return 0;
}

} // namespace

// =====================================================================
// Cross-TU VFS & virtual (/dev/*, /proc/*) helpers
// =====================================================================

i64 LinuxResolveReadlink(core::Process* p, const char* path, char* out, u64 cap)
{
    if (p == nullptr || path == nullptr || out == nullptr || cap == 0)
        return kEINVAL;

    // A published Process's CWD is read only through the coherent snapshot
    // API (process.h): a raw read could see a sibling thread's chdir torn.
    char canon[256];
    core::LinuxCwdSnapshot cwd_snapshot{};
    const bool have_cwd = core::ProcessSnapshotLinuxCwd(p, &cwd_snapshot) && cwd_snapshot.path[0] == '/';
    const char* cwd = have_cwd ? cwd_snapshot.path : "/";
    if (!fs::VfsCanonicalizePath(cwd, path, canon, sizeof(canon)))
        return kENAMETOOLONG;

    // 1. /proc/self -> decimal PID
    if (StrEq(canon, "/proc/self"))
    {
        StrBuilder sb{out, cap, 0};
        sb.PutU64(p->pid);
        return static_cast<i64>(sb.Finish());
    }

    // 2. /proc/self/exe or /proc/<pid>/exe
    const char* proc_tail = MatchProcSelfTail(p, canon);
    if (proc_tail != nullptr && StrEq(proc_tail, "exe"))
    {
        const char* label = (p->linux_task_name[0] != '\0') ? p->linux_task_name : p->name;
        if (label == nullptr || label[0] == '\0')
            return kEINVAL;
        StrBuilder sb{out, cap, 0};
        if (label[0] != '/')
            sb.PutChar('/');
        sb.PutStr(label);
        return static_cast<i64>(sb.Finish());
    }

    // 3. /dev/stdin, /dev/stdout, /dev/stderr
    if (StrEq(canon, "/dev/stdin"))
    {
        CopyCStringBounded(out, cap, "/proc/self/fd/0");
        return static_cast<i64>(StrLen(out));
    }
    if (StrEq(canon, "/dev/stdout"))
    {
        CopyCStringBounded(out, cap, "/proc/self/fd/1");
        return static_cast<i64>(StrLen(out));
    }
    if (StrEq(canon, "/dev/stderr"))
    {
        CopyCStringBounded(out, cap, "/proc/self/fd/2");
        return static_cast<i64>(StrLen(out));
    }

    // 4. /proc/self/fd/<N>, /proc/<pid>/fd/<N>, /dev/fd/<N>
    u32 fd_idx = 0;
    if (MatchProcFdIndex(p, canon, &fd_idx))
    {
        core::LinuxFdAcquired acquired{};
        if (!core::LinuxFdAcquire(p, fd_idx, 0, &acquired))
            return kENOENT;
        const core::Process::LinuxFd snap = acquired.snapshot;
        core::LinuxFdAcquiredRelease(&acquired);

        StrBuilder sb{out, cap, 0};
        switch (snap.state)
        {
        case 1:
            sb.PutStr("/dev/tty");
            break;
        case 2:
            if (snap.path[0] == '/')
                sb.PutStr(snap.path);
            else if (snap.path[0] != '\0')
            {
                sb.PutChar('/');
                sb.PutStr(snap.path);
            }
            else
                sb.PutStr("/dev/null");
            break;
        case 3:
        case 4:
            sb.PutStr("pipe:[");
            sb.PutU64(snap.first_cluster);
            sb.PutChar(']');
            break;
        case 6:
            sb.PutStr("socket:[");
            sb.PutU64(snap.first_cluster);
            sb.PutChar(']');
            break;
        case 11:
            sb.PutStr(snap.path[0] == '/' ? snap.path : "/");
            break;
        case 14:
            sb.PutStr("/memfd:anon");
            break;
        default:
            sb.PutStr("anon_inode:[duetos]");
            break;
        }
        return static_cast<i64>(sb.Finish());
    }

    // The virtual /dev nodes, /proc pseudo files and virtual directories are
    // not links, whatever the caller's caps or VFS root: stat answers them
    // before any mount lookup, so readlink does too (a pivoted RamVol root
    // would otherwise call /dev/null missing).
    if (MatchVirtualDev(canon) != 0 || MatchVirtualProcFile(p, canon) != 0 || MatchVirtualDir(p, canon))
        return kEINVAL;

    // Reading a real filesystem link requires kCapFsRead, the same gate as
    // open/stat and the native SYS_FILE_READLINK (cap_table.def); the virtual
    // /proc and /dev links above describe the caller itself and stay ungated,
    // as in DoOpenat. The cap gates reading a link, not asking whether a path
    // is one: a caller without it gets -EACCES only for a path that IS a
    // RamVol / DuetFS symlink, and -EINVAL for everything else (a regular
    // file, a directory, /dev/null, a /proc pseudo file, and a path that does
    // not exist), so glibc realpath works for a capless process. -ENOENT is
    // reported only to a caller that could stat the path, so readlink is not
    // an existence oracle that stat would refuse.
    const bool may_read_fs = core::ProcessHasCap(p, core::kCapFsRead);

    // 5. Mounted or custom-rooted RamVol and DuetFS symlinks.
    fs::VfsBackendTarget mapped{};
    if (fs::VfsMapPathForProcess(p, canon, sizeof(canon), &mapped))
    {
        if (mapped.backend == fs::VfsBackend::RamVol)
        {
            // A kernel-private RamVol path is a wall, not a cap gate: -EACCES
            // for every caller, before any probe, so the answer says nothing
            // about whether it exists or is a link.
            if (fs::routing::IsKernelPrivateRamVolPath(canon) ||
                fs::routing::IsKernelPrivateRamVolPath(mapped.backend_path))
                return kEACCES;
            if (fs::RamVolIsSymlink(mapped.backend_path))
            {
                if (!may_read_fs)
                {
                    core::RecordSandboxDenial(core::kCapFsRead);
                    return kEACCES;
                }
                const i64 n = fs::RamVolReadlink(mapped.backend_path, out, cap);
                return (n >= 0) ? n : kEIO;
            }
            if (!may_read_fs)
                return kEINVAL;
            u64 sz = 0;
            bool is_dir = false;
            bool sealed = false;
            return fs::RamVolStat(mapped.backend_path, &sz, &is_dir, &sealed) ? kEINVAL : kENOENT;
        }
        if (mapped.backend == fs::VfsBackend::DuetFs)
        {
            const fs::VfsNode vnode = fs::VfsResolveForProcess(p, canon, sizeof(canon));
            if (vnode.backend != fs::VfsBackend::DuetFs)
                return may_read_fs ? kENOENT : kEINVAL;
            if (!may_read_fs)
            {
                if (vnode.duetfs_kind != fs::duetfs::kKindSymlink)
                    return kEINVAL;
                core::RecordSandboxDenial(core::kCapFsRead);
                return kEACCES;
            }
            if (vnode.duetfs_block_handle != fs::duetfs::kBootHandleSentinel && vnode.expected_block_generation == 0u)
                return kEIO;
            fs::duetfs::Device dev = fs::duetfs::DeviceForMountHandleForGeneration(vnode.duetfs_block_handle,
                                                                                   vnode.expected_block_generation);
            if (dev.read == nullptr)
                return kEIO;
            usize copied = 0;
            const u32 st = fs::duetfs::duetfs_readlink(&dev, vnode.duetfs_node_id, out, cap > 1 ? cap - 1 : 0, &copied);
            if (st == fs::duetfs::kStatusOk)
            {
                out[copied] = '\0';
                return static_cast<i64>(copied);
            }
            if (st == fs::duetfs::kStatusNotASymlink)
                return kEINVAL;
            return kENOENT;
        }
    }

    // This resolver reads only RamVol and DuetFS links; a path on any other
    // backend is answered as a non-link by the stat probe below, which a
    // capless caller must not run (it would tell -EINVAL from -ENOENT).
    // GAP: ext4 symlinks are not read here (answered -EINVAL) — revisit when ext4 readlink is wired.
    if (!may_read_fs)
        return kEINVAL;
    // Check if target exists as a non-symlink (Linux returns -EINVAL).
    u8 probe_stat[144];
    if (LinuxStatCanonicalPath(p, canon, false, probe_stat) == 0)
        return kEINVAL;
    return kENOENT;
}

i64 LinuxReadRegularVfsBytes(core::Process* p, const core::Process::LinuxFd& snap, u64 offset, void* kernel_dst,
                             u64 len)
{
    if (kernel_dst == nullptr)
        return kEINVAL;
    if (len == 0)
        return 0;

    switch (snap.vfs_backing)
    {
    case core::Process::kLinuxFdBackingVirtualDev:
        switch (snap.vfs_subkind)
        {
        case kDevNull:
        case kDevTty:
            return 0;
        case kDevZero:
        {
            auto* dst = static_cast<u8*>(kernel_dst);
            for (u64 i = 0; i < len; ++i)
                dst[i] = 0;
            return static_cast<i64>(len);
        }
        case kDevUrandom:
        case kDevRandom:
            core::RandomFillBytes(kernel_dst, len);
            return static_cast<i64>(len);
        default:
            return 0;
        }

    case core::Process::kLinuxFdBackingVirtualProc:
    {
        char rendered[2048];
        const u64 total = RenderVirtualProcBytes(p, snap.vfs_subkind, rendered, sizeof(rendered));
        if (offset >= total)
            return 0;
        u64 avail = total - offset;
        if (avail > len)
            avail = len;
        auto* dst = static_cast<u8*>(kernel_dst);
        for (u64 i = 0; i < avail; ++i)
            dst[i] = static_cast<u8>(rendered[offset + i]);
        return static_cast<i64>(avail);
    }

    case core::Process::kLinuxFdBackingCgroup:
        return LinuxCgroupReadKernel(snap, offset, kernel_dst, len);

    case core::Process::kLinuxFdBackingDevPts:
        return kENODEV;

    case core::Process::kLinuxFdBackingRamVol:
    {
        if (fs::routing::IsKernelPrivateRamVolPath(snap.path))
            return kEACCES;
        if (snap.vfs_object == 0)
            return kEIO;
        const i64 got = fs::RamVolReadNode(snap.path, snap.vfs_object, offset, kernel_dst, len);
        if (got == fs::kRamVolNodeGone)
            return kENOENT;
        return (got < 0) ? kEIO : got;
    }

    case core::Process::kLinuxFdBackingRamfs:
    {
        if (p == nullptr)
            return kEIO;
        const fs::VfsNode vn = fs::VfsResolveForProcess(p, snap.path, sizeof(snap.path));
        const fs::RamfsNode* rn = (vn.backend == fs::VfsBackend::Ramfs) ? vn.ramfs : nullptr;
        if (rn == nullptr || fs::RamfsIsDir(rn))
            return kEIO;
        if (fs::RamfsNodeRequiresDiagCap(rn) && !core::ProcessHasCap(p, core::kCapDiag))
        {
            core::RecordSandboxDenial(core::kCapDiag);
            return kEACCES;
        }
        const u64 copied = fs::RamfsCopyFileBytes(rn, offset, kernel_dst, len);
        return static_cast<i64>(copied);
    }

    case core::Process::kLinuxFdBackingDuetFs:
    {
        if (snap.vfs_volume != fs::duetfs::kBootHandleSentinel && snap.vfs_block_gen == 0u)
            return kEIO;
        const fs::duetfs::Device dev =
            fs::duetfs::DeviceForMountHandleForGeneration(snap.vfs_volume, snap.vfs_block_gen);
        if (dev.read == nullptr)
            return kEIO;
        // A retired node id may belong to another file now: never read it.
        if (fs::duetfs::DuetFsNodeGeneration(snap.vfs_volume, snap.first_cluster) != snap.vfs_generation)
            return kEIO;
        // DuetFS sizes are u32: an offset past 4 GiB - 1 is past EOF (read
        // returns 0). Narrowing it would read from offset - 4 GiB instead.
        if (offset > 0xFFFFFFFFull)
            return 0;
        usize copied = 0;
        const u32 st = fs::duetfs::duetfs_read_file(&dev, snap.first_cluster, static_cast<u32>(offset), kernel_dst,
                                                    static_cast<usize>(len), &copied);
        if (st != fs::duetfs::kStatusOk)
            return kEIO;
        return static_cast<i64>(copied);
    }

    case core::Process::kLinuxFdBackingExt4:
    {
        const fs::ext4::Volume* vol = fs::ext4::Ext4VolumeByHandle(snap.vfs_volume);
        if (vol == nullptr)
            return kEIO;
        fs::ext4::InodeInfo info{};
        if (!fs::ext4::Ext4ReadInode(*vol, snap.first_cluster, &info))
            return kEIO;
        if (snap.vfs_object != 0 && info.generation != snap.vfs_generation)
            return kEIO; // the inode number was reused by another file
        u64 got = 0;
        if (!fs::ext4::Ext4ReadFile(*vol, info, offset, kernel_dst, len, &got))
            return kEIO;
        return static_cast<i64>(got);
    }

    case core::Process::kLinuxFdBackingNtfs:
    {
        const fs::ntfs::Volume* vol = fs::ntfs::NtfsVolumeByHandle(snap.vfs_volume);
        if (vol == nullptr)
            return kEIO;
        // The full reference names one file; a record without a sequence is
        // accepted by the driver only where records are never reused.
        const u64 record = (snap.vfs_object != 0) ? (snap.vfs_object & 0x0000FFFFFFFFFFFFull) : snap.first_cluster;
        u64 got = 0;
        if (!fs::ntfs::NtfsReadByReference(*vol, record, static_cast<u16>(snap.vfs_object >> 48), offset, kernel_dst,
                                           len, &got))
            return kEIO;
        return static_cast<i64>(got);
    }

    case core::Process::kLinuxFdBackingExfat:
    {
        const i64 got =
            fs::exfat::ExfatReadPathPinned(snap.vfs_volume, snap.vfs_generation, snap.path, offset, kernel_dst, len);
        return (got < 0) ? kEIO : got;
    }

    case core::Process::kLinuxFdBackingFat32:
    default:
    {
        const fs::fat32::Volume* v = fs::fat32::Fat32Volume(snap.vfs_volume);
        if (v == nullptr)
            return kEIO;
        fs::fat32::DirEntry entry{};
        entry.first_cluster = snap.first_cluster;
        entry.size_bytes = snap.size;
        // Name the file by slot + generation, never by the first-cluster /
        // size mirrors: a truncate or regrow through another description
        // changes those (not the identity), so read the live chain and size.
        if (snap.vfs_object != 0 && !fs::Fat32LiveEntryFor(v, snap.path, snap.vfs_object, snap.vfs_generation, &entry))
            return kEIO;
        if (offset >= entry.size_bytes)
            return 0;
        const i64 got = fs::fat32::Fat32ReadAt(v, &entry, offset, kernel_dst, len);
        return (got < 0) ? kEIO : got;
    }
    }
}

i64 LinuxWriteVirtualFile(core::Process* p, const core::Process::LinuxFd& snap, const void* kernel_src, u64 len)
{
    if (snap.vfs_backing != core::Process::kLinuxFdBackingVirtualDev)
        return kEACCES;
    switch (snap.vfs_subkind)
    {
    case kDevNull:
    case kDevZero:
    case kDevUrandom:
    case kDevRandom:
        return static_cast<i64>(len);
    case kDevTty:
        // /dev/tty is COM1 here: same kCapSerialConsole gate as fd 1/2.
        if (!LinuxTtySerialWriteAllowed(p))
            return kEACCES;
        if (len > 0 && kernel_src != nullptr)
            arch::SerialWriteFromTask(static_cast<const char*>(kernel_src), len);
        return static_cast<i64>(len);
    default:
        return kEACCES;
    }
}

static bool FillStatFromSnapshotUntimed(core::Process* p, const core::Process::LinuxFd& snap, u8* out_stat_144)
{
    if (out_stat_144 == nullptr)
        return false;
    switch (snap.state)
    {
    case 1:
        FillStatRaw(out_stat_144, 1, 0x2180u /* S_IFCHR | 0600 */, 0, DevRdev(kDevTty), 0);
        return true;
    case 2:
        switch (snap.vfs_backing)
        {
        case core::Process::kLinuxFdBackingVirtualDev:
            FillStatRaw(out_stat_144, 0x100ull + snap.vfs_subkind, 0x21B6u /* S_IFCHR | 0666 */, 0,
                        DevRdev(snap.vfs_subkind), 0);
            return true;
        case core::Process::kLinuxFdBackingVirtualProc:
            FillStatRaw(out_stat_144, 0x200ull + snap.vfs_subkind, 0x8124u /* S_IFREG | 0444 */, 0, 0, 2);
            return true;
        case core::Process::kLinuxFdBackingRamVol:
        {
            if (snap.vfs_object == 0)
                return false;
            u64 live_size = snap.size;
            bool is_dir = false;
            bool sealed = false;
            u32 perm = fs::RamVolDefaultMode(false, false);
            if (!fs::RamVolStatNode(snap.vfs_object, &live_size, &is_dir, &sealed, &perm))
                return false;
            const LinuxFileId id = LinuxRamVolFileId(snap.vfs_object);
            FillStatRaw(out_stat_144, id.ino, (is_dir ? 0x4000u : 0x8000u) | perm, live_size, 0, id.dev);
            return true;
        }
        case core::Process::kLinuxFdBackingRamfs:
        {
            const LinuxFileId id = LinuxRamfsFileId(snap.path);
            FillStatRaw(out_stat_144, id.ino, 0x816Du /* S_IFREG | 0555 */, snap.size, 0, id.dev);
            return true;
        }
        case core::Process::kLinuxFdBackingDuetFs:
        {
            // The node's stored mode while the fd's node is still that file.
            // GAP: an fd whose file was unlinked (its node id retired)
            // reports the default 0644 -- DuetFS frees the node, so the mode
            // is gone; revisit with open-unlinked node retention.
            const bool pinned_ok = (snap.vfs_volume == fs::duetfs::kBootHandleSentinel) || (snap.vfs_block_gen != 0u);
            const bool live = pinned_ok && fs::duetfs::DuetFsNodeGeneration(snap.vfs_volume, snap.first_cluster) ==
                                               snap.vfs_generation;
            const u32 perm = live ? fs::duetfs::DuetFsNodeModeOr(snap.vfs_volume, snap.first_cluster,
                                                                 fs::duetfs::kModeDefaultFile, snap.vfs_block_gen)
                                  : fs::duetfs::kModeDefaultFile;
            FillStatRaw(out_stat_144, snap.first_cluster, 0x8000u | (perm & fs::duetfs::kModePermMask), snap.size, 0,
                        5);
            return true;
        }
        case core::Process::kLinuxFdBackingExt4:
            FillStatRaw(out_stat_144, snap.first_cluster, 0x8124u, snap.size, 0, 6);
            return true;
        case core::Process::kLinuxFdBackingNtfs:
            FillStatRaw(out_stat_144, snap.first_cluster, 0x8124u, snap.size, 0, 7);
            return true;
        case core::Process::kLinuxFdBackingExfat:
            FillStatRaw(out_stat_144, snap.first_cluster, 0x8124u, snap.size, 0, 8);
            return true;
        case core::Process::kLinuxFdBackingDevPts:
            return LinuxDevPtsFstatRaw(snap.vfs_subkind, LinuxDevPtsDecodeHandle(snap), out_stat_144) == 0;
        case core::Process::kLinuxFdBackingCgroup:
            return LinuxCgroupFstatToBuf(snap, out_stat_144) == 0;
        case core::Process::kLinuxFdBackingFat32:
        default:
        {
            fs::fat32::DirEntry e{};
            e.first_cluster = snap.first_cluster;
            e.size_bytes = snap.size;
            e.slot_pos = snap.vfs_object;
            e.slot_gen = snap.vfs_generation;
            // Live entry (size, chain, on-disk mtime_date / mtime_time and the
            // directory slot it has now) of a slot-identified FAT32 file so
            // fstat agrees with path stat, also after a rename.
            fs::fat32::DirEntry live{};
            if (snap.vfs_backing == core::Process::kLinuxFdBackingFat32 && snap.vfs_object != 0 &&
                fs::fat32::Fat32CurrentEntryAtSlot(fs::fat32::Fat32Volume(snap.vfs_volume), snap.vfs_object,
                                                   snap.vfs_generation, &live))
            {
                e = live;
            }
            FillStatFromEntry(e, out_stat_144, snap.vfs_volume);
            return true;
        }
        }
    case 3:
    case 4:
        FillStatRaw(out_stat_144, 0x5000ull + snap.first_cluster, 0x1180u /* S_IFIFO | 0600 */, 0, 0, 0);
        return true;
    case 6:
        FillStatRaw(out_stat_144, 0x6000ull + snap.first_cluster, 0xC1FFu /* S_IFSOCK | 0777 */, 0, 0, 0);
        return true;
    case 11:
        if (!LinuxDirFdStat(p, snap.path, out_stat_144))
            FillStatRaw(out_stat_144, 0xB000ull + snap.first_cluster, 0x41EDu /* S_IFDIR | 0755 */, 4096, 0, 0);
        return true;
    case 14:
        FillStatRaw(out_stat_144, 0xE000ull + snap.first_cluster, 0x81A4u /* S_IFREG | 0644 */,
                    MemfdSize(snap.first_cluster), 0, 0);
        return true;
    case 5:
    case 7:
    case 8:
    case 9:
    case 10:
    case 12:
    case 13:
    case 15:
        FillStatRaw(out_stat_144, 0xF000ull + snap.first_cluster, 0x8180u /* S_IFREG | 0600 */, 0, 0, 0);
        return true;
    default:
        return false;
    }
}

bool LinuxIsVirtualPath(const core::Process* p, const char* canon)
{
    if (canon == nullptr)
        return false;
    if (MatchVirtualDev(canon) != 0)
        return true;
    if (StrEq(canon, "/dev/stdin") || StrEq(canon, "/dev/stdout") || StrEq(canon, "/dev/stderr"))
        return true;
    if (StrEq(canon, "/proc/self"))
        return true;
    const char* proc_tail = MatchProcSelfTail(p, canon);
    if (proc_tail != nullptr && StrEq(proc_tail, "exe"))
        return true;
    if (MatchProcFdIndex(p, canon, nullptr))
        return true;
    if (MatchVirtualProcFile(p, canon) != 0)
        return true;
    if (MatchVirtualDir(p, canon))
        return true;
    if (LinuxDevPtsIsPath(canon) || LinuxCgroupIsPath(canon))
        return true;
    return false;
}

static i64 StatCanonicalPathUntimed(core::Process* p, const char* canon, bool follow_final_symlink, u8* out_stat_144)
{
    if (p == nullptr || canon == nullptr || out_stat_144 == nullptr)
        return kEINVAL;

    // 1. Virtual /dev/* devices.
    const u8 dev_kind = MatchVirtualDev(canon);
    if (dev_kind != 0)
    {
        FillStatRaw(out_stat_144, 0x100ull + dev_kind, 0x21B6u /* S_IFCHR | 0666 */, 0, DevRdev(dev_kind), 0);
        return 0;
    }
    if (StrEq(canon, "/dev/stdin") || StrEq(canon, "/dev/stdout") || StrEq(canon, "/dev/stderr"))
    {
        if (!follow_final_symlink)
        {
            FillStatRaw(out_stat_144, 0x110ull, 0xA1FFu /* S_IFLNK | 0777 */, 15, 0, 0);
            return 0;
        }
        const u32 stdio_fd = StrEq(canon, "/dev/stdin") ? 0u : (StrEq(canon, "/dev/stdout") ? 1u : 2u);
        core::LinuxFdAcquired acq{};
        if (!core::LinuxFdAcquire(p, stdio_fd, 0, &acq))
            return kENOENT;
        const bool ok = LinuxFillStatFromSnapshot(p, acq.snapshot, out_stat_144);
        core::LinuxFdAcquiredRelease(&acq);
        return ok ? 0 : kENOENT;
    }

    // 2. Virtual /proc/* symlinks, dirs, and files.
    if (!follow_final_symlink && StrEq(canon, "/proc/self"))
    {
        FillStatRaw(out_stat_144, 0x200ull, 0xA1FFu /* S_IFLNK | 0777 */, 4, 0, 2);
        return 0;
    }
    const char* proc_tail = MatchProcSelfTail(p, canon);
    if (proc_tail != nullptr && StrEq(proc_tail, "exe"))
    {
        FillStatRaw(out_stat_144, 0x208ull, follow_final_symlink ? 0x81EDu : 0xA1FFu, 0, 0, 2);
        return 0;
    }
    u32 proc_fd = 0;
    if (MatchProcFdIndex(p, canon, &proc_fd))
    {
        core::LinuxFdAcquired acq{};
        if (!core::LinuxFdAcquire(p, proc_fd, 0, &acq))
            return kENOENT;
        if (!follow_final_symlink)
        {
            core::LinuxFdAcquiredRelease(&acq);
            FillStatRaw(out_stat_144, 0x240ull + proc_fd, 0xA1FFu /* S_IFLNK | 0777 */, 16, 0, 2);
            return 0;
        }
        const bool ok = LinuxFillStatFromSnapshot(p, acq.snapshot, out_stat_144);
        core::LinuxFdAcquiredRelease(&acq);
        return ok ? 0 : kENOENT;
    }
    const u8 proc_kind = MatchVirtualProcFile(p, canon);
    if (proc_kind != 0)
    {
        FillStatRaw(out_stat_144, 0x200ull + proc_kind, 0x8124u /* S_IFREG | 0444 */, 0, 0, 2);
        return 0;
    }
    if (MatchVirtualDir(p, canon))
    {
        if (LinuxDevPtsIsPath(canon))
            return LinuxDevPtsStatRaw(canon, out_stat_144);
        FillStatRaw(out_stat_144, 0x280ull, 0x41EDu /* S_IFDIR | 0755 */, 0, 0, 2);
        return 0;
    }
    if (LinuxDevPtsIsPath(canon))
        return LinuxDevPtsStatRaw(canon, out_stat_144);
    if (LinuxCgroupIsPath(canon))
    {
        if (!core::ProcessHasCap(p, core::kCapFsRead) && !core::ProcessHasCap(p, core::kCapServiceControl))
        {
            core::RecordSandboxDenial(core::kCapFsRead);
            return kEACCES;
        }
        return LinuxCgroupStatToBuf(canon, out_stat_144);
    }

    // All real filesystem paths require kCapFsRead.
    if (!RequireFsRead(p))
        return kEACCES;

    // 3. Process-root-aware VFS dispatch (custom VfsNode roots, pivoted global
    //    root, and visible mounts across RamVol, FAT32, DuetFS, ext4, NTFS, exFAT).
    fs::VfsBackendTarget mapped{};
    if (fs::VfsMapPathForProcess(p, canon, 256, &mapped) && mapped.backend != fs::VfsBackend::Ramfs)
    {
        if (mapped.backend == fs::VfsBackend::RamVol)
        {
            if (fs::routing::IsKernelPrivateRamVolPath(canon) ||
                fs::routing::IsKernelPrivateRamVolPath(mapped.backend_path))
                return kEACCES;
            fs::RamVolNodeInfo info{};
            if (!fs::RamVolLstat(mapped.backend_path, &info))
                return kENOENT;
            const LinuxFileId id = LinuxRamVolFileId(info.id);
            const u32 mode = (!follow_final_symlink && info.is_symlink) ? 0xA1FFu /* S_IFLNK | 0777 */
                                                                        : (info.is_dir ? 0x4000u : 0x8000u) | info.mode;
            FillStatRaw(out_stat_144, id.ino, mode, info.size, 0, id.dev);
            return 0;
        }
        if (mapped.backend == fs::VfsBackend::Fat32)
        {
            const char* leaf = (mapped.backend_path[0] == '/') ? (mapped.backend_path + 1) : mapped.backend_path;
            return StatFat32Path(static_cast<u8>(mapped.handle), mapped.expected_mount_incarnation, leaf, out_stat_144);
        }
        if (mapped.backend == fs::VfsBackend::DuetFs)
        {
            const fs::VfsNode vnode = fs::VfsResolveForProcess(p, canon, 256);
            if (vnode.backend == fs::VfsBackend::DuetFs)
            {
                // DuetFS stores permission bits (owner decision 2026-12-13);
                // a node that never had one reports its kind's default. The
                // resolve's lookup carried the mode, so the stat opens the
                // volume once; only a node resolved without one (a jailed
                // walk ending on a file) is asked again by id.
                const bool is_dir = vnode.duetfs_kind == fs::duetfs::kKindDir;
                const u32 perm = vnode.duetfs_mode_known
                                     ? vnode.duetfs_mode
                                     : fs::duetfs::DuetFsNodeModeOr(vnode.duetfs_block_handle, vnode.duetfs_node_id,
                                                                    is_dir ? fs::duetfs::kModeDefaultDir
                                                                           : fs::duetfs::kModeDefaultFile,
                                                                    vnode.expected_block_generation);
                const u32 mode = (is_dir ? 0x4000u : 0x8000u) | (perm & fs::duetfs::kModePermMask);
                if (!follow_final_symlink && vnode.duetfs_kind == fs::duetfs::kKindSymlink)
                {
                    fs::duetfs::Device dev = fs::duetfs::DeviceForMountHandleForGeneration(
                        vnode.duetfs_block_handle, vnode.expected_block_generation);
                    char target[256];
                    usize copied = 0;
                    if (dev.read != nullptr &&
                        fs::duetfs::duetfs_readlink(&dev, vnode.duetfs_node_id, target, sizeof(target) - 1, &copied) ==
                            fs::duetfs::kStatusOk)
                    {
                        FillStatRaw(out_stat_144, vnode.duetfs_node_id, 0xA1FFu, copied, 0, 5);
                        return 0;
                    }
                }
                FillStatRaw(out_stat_144, vnode.duetfs_node_id, mode, vnode.duetfs_size_bytes, 0, 5);
                return 0;
            }
            if (vnode.backend != fs::VfsBackend::Ramfs)
                return kENOENT;
            // Explicit embedded-fallback on pivoted global root falls through to Step 4.
        }
        else if (mapped.backend == fs::VfsBackend::Ext4 || mapped.backend == fs::VfsBackend::Ntfs ||
                 mapped.backend == fs::VfsBackend::Exfat)
        {
            const fs::VfsNode vnode = fs::VfsResolveForProcess(p, canon, 256);
            if (!fs::VfsNodeIsValid(vnode))
                return kENOENT;
            const bool is_dir = fs::VfsNodeIsDir(vnode);
            const u64 sz = fs::VfsNodeSize(vnode);
            u64 ino = 1;
            u64 dev_id = 6;
            if (vnode.backend == fs::VfsBackend::Ext4)
            {
                ino = vnode.ext4_inode;
                dev_id = 6;
            }
            else if (vnode.backend == fs::VfsBackend::Ntfs)
            {
                ino = vnode.ntfs_mft_reference;
                dev_id = 7;
            }
            else if (vnode.backend == fs::VfsBackend::Exfat)
            {
                ino = vnode.exfat_entry.first_cluster;
                dev_id = 8;
            }
            FillStatRaw(out_stat_144, ino, is_dir ? 0x41EDu : 0x8124u, is_dir ? 0 : sz, 0, dev_id);
            return 0;
        }
        else if (mapped.backend == fs::VfsBackend::Smb2 || mapped.backend == fs::VfsBackend::Nfs3)
        {
            const fs::VfsNode vnode = fs::VfsResolveForProcess(p, canon, 256);
            if (vnode.backend != mapped.backend)
                return kENOENT;
            const bool is_dir = fs::VfsNodeIsDir(vnode);
            // The node carries no file id; st_ino is a hash of the path on the
            // share (FNV-1a), so a directory never looks like its own parent
            // (find and rm would report a directory loop).
            u64 ino = 0xCBF29CE484222325ULL;
            for (const char* c = mapped.backend_path; *c != '\0'; ++c)
                ino = (ino ^ static_cast<u8>(*c)) * 0x100000001B3ULL;
            FillStatRaw(out_stat_144, ino, is_dir ? 0x41EDu : 0x8124u, is_dir ? 0 : fs::VfsNodeSize(vnode), 0,
                        mapped.backend == fs::VfsBackend::Smb2 ? 11 : 12);
            return 0;
        }
    }

    // 4. Embedded Ramfs (enforce kCapDiag on diagnostic /proc/* nodes).
    const fs::VfsNode rnode = fs::VfsResolveForProcess(p, canon, 256);
    if (rnode.backend == fs::VfsBackend::Ramfs && rnode.ramfs != nullptr)
    {
        const fs::RamfsNode* rn = rnode.ramfs;
        if (fs::RamfsNodeRequiresDiagCap(rn) && !core::ProcessHasCap(p, core::kCapDiag))
        {
            core::RecordSandboxDenial(core::kCapDiag);
            return kEACCES;
        }
        const bool is_dir = fs::RamfsIsDir(rn);
        const LinuxFileId id = LinuxRamfsFileId(canon);
        FillStatRaw(out_stat_144, id.ino, is_dir ? 0x41EDu : 0x816Du, is_dir ? 0 : fs::RamfsFileSize(rn), 0, id.dev);
        return 0;
    }

    // 5. Fallback: FAT32 volume 0 (preserving legacy /HELLO.TXT and /fat/... paths;
    //    disabled when process has a custom VfsNode root or global root pivot).
    if (const i64 ferr = LinuxFat32FallbackError(p, canon); ferr != 0)
        return ferr;
    return StatFat32Path(0, 0u, StripFatPrefix(canon), out_stat_144);
}

// The stat entry points: the untimed fill above, then the timestamp overlay
// (utimensat / write / create stamps in fs::file_times, linux_stat_times.h)
// when the path has a row. A FAT32 file with no row keeps its on-disk write
// time (FillStatFromEntry); every other backend reports 0 until stamped.
bool LinuxFillStatFromSnapshot(core::Process* p, const core::Process::LinuxFd& snap, u8* out_stat_144)
{
    if (!FillStatFromSnapshotUntimed(p, snap, out_stat_144))
        return false;
    if (const char* tpath = LinuxFdTimesPath(snap); tpath != nullptr)
        (void)LinuxFileTimesApplyToStat(p, tpath, out_stat_144);
    return true;
}

i64 LinuxStatCanonicalPath(core::Process* p, const char* canon, bool follow_final_symlink, u8* out_stat_144)
{
    const i64 rc = StatCanonicalPathUntimed(p, canon, follow_final_symlink, out_stat_144);
    if (rc == 0)
        (void)LinuxFileTimesApplyToStat(p, canon, out_stat_144);
    return rc;
}

// =====================================================================
// Linux syscalls: openat / open / creat / openat2 / close / stat /
//                 fstat / lstat / newfstatat / access
// =====================================================================

namespace
{

// open(O_CREAT) of a DuetFS name that does not resolve: create it with
// LinuxCreateModeBits(mode) stored in the node before the name is published
// (owner decision 2026-12-13) and describe the new node in *vnode. 0 or the
// errno. Without O_CREAT the miss is ENOENT. A read-only mapping or device
// fails as lookup_open does: the parent walk's error first, then EROFS.
i64 LinuxDuetFsOpenCreate(core::Process* p, const fs::VfsBackendTarget& mapped, u64 flags, u64 mode, fs::VfsNode* vnode)
{
    if ((flags & kO_CREAT) == 0)
        return kENOENT;
    if ((flags & kO_DIRECTORY) != 0)
        return kENOTDIR;
    if (!core::ProcessHasCap(p, core::kCapFsWrite))
    {
        core::RecordSandboxDenial(core::kCapFsWrite);
        return kEACCES;
    }
    if (const i64 rorc = LinuxDuetFsReadOnlyCreateError(mapped.handle, mapped.backend_path, mapped.read_only, false,
                                                        mapped.expected_block_generation);
        rorc != 0)
        return rorc;
    if (::duetos::security::CanaryCheck(mapped.backend_path, "open-O_CREAT"))
        return kEACCES;
    if (::duetos::security::PersistenceCheck(mapped.backend_path, "open-O_CREAT"))
        return kEACCES;
    if (mapped.handle != fs::duetfs::kBootHandleSentinel && mapped.expected_block_generation == 0u)
        return kEIO;
    const auto dev = fs::duetfs::DeviceForMountHandleForGeneration(mapped.handle, mapped.expected_block_generation);
    if (dev.read == nullptr)
        return kEIO;
    u32 new_id = 0;
    const u64 blen = StrLen(mapped.backend_path);
    const u32 create_mode = LinuxCreateModeBits(mode, false, LinuxProcessUmask(p));
    const u32 cst =
        fs::duetfs::duetfs_create_path_mode(&dev, reinterpret_cast<const u8*>(mapped.backend_path),
                                            static_cast<usize>(blen + 1), fs::duetfs::kKindFile, create_mode, &new_id);
    if (cst == fs::duetfs::kStatusReadOnly)
        return kEROFS;
    if (cst == fs::duetfs::kStatusNotFound)
        return kENOENT;
    if (cst != fs::duetfs::kStatusOk)
        return kEIO;
    vnode->backend = fs::VfsBackend::DuetFs;
    vnode->duetfs_block_handle = mapped.handle;
    vnode->expected_block_generation = mapped.expected_block_generation;
    vnode->duetfs_node_id = new_id;
    vnode->duetfs_kind = fs::duetfs::kKindFile;
    vnode->duetfs_size_bytes = 0;
    vnode->duetfs_mode = create_mode;
    vnode->duetfs_mode_known = true;
    fs::FsWatchPublishOnVolume(fs::FsWatchVolume{static_cast<u32>(mapped.backend), mapped.handle}, mapped.backend_path,
                               fs::FsWatchMask::kCreate);
    return 0;
}

// Open an already-resolved canonical path (the body shared by openat and
// openat2). `canon` is a kernel buffer: openat2 validates its RESOLVE_*
// policy on exactly the string opened here, so there is no second fetch of
// the user path between the check and the open.
i64 OpenCanonicalPath(core::Process* p, const char* canon, u64 flags, bool follow_final, u64 mode)
{
    // 1. Virtual /dev/* devices.
    const u8 dev_kind = MatchVirtualDev(canon);
    if (dev_kind != 0)
    {
        if ((flags & kO_DIRECTORY) != 0)
            return kENOTDIR;
        core::Process::LinuxFd payload{};
        payload.state = 2;
        payload.vfs_backing = core::Process::kLinuxFdBackingVirtualDev;
        payload.vfs_subkind = dev_kind;
        CopyCStringBounded(payload.path, sizeof(payload.path), canon);
        return BindSimpleRegularFd(p, payload, flags);
    }
    if (StrEq(canon, "/dev/stdin") || StrEq(canon, "/dev/stdout") || StrEq(canon, "/dev/stderr"))
    {
        if (!follow_final)
            return kELOOP;
        const u32 target_fd = StrEq(canon, "/dev/stdin") ? 0u : (StrEq(canon, "/dev/stdout") ? 1u : 2u);
        const i32 dup = core::LinuxFdDuplicateLowest(p, target_fd, 3, (flags & kO_CLOEXEC) != 0);
        return (dup < 0) ? kEMFILE : static_cast<i64>(dup);
    }

    // 2. Virtual /proc/self/fd/<N> & /dev/fd/<N> (duplicate the referenced fd).
    u32 proc_fd = 0;
    if (MatchProcFdIndex(p, canon, &proc_fd))
    {
        if (!follow_final)
            return kELOOP;
        const i32 dup = core::LinuxFdDuplicateLowest(p, proc_fd, 3, (flags & kO_CLOEXEC) != 0);
        if (dup < 0)
            return kEBADF;
        return static_cast<i64>(dup);
    }

    // 3. Synthetic /proc/* regular files.
    const u8 proc_kind = MatchVirtualProcFile(p, canon);
    if (proc_kind != 0)
    {
        if ((flags & kO_DIRECTORY) != 0)
            return kENOTDIR;
        const u64 acc = flags & kO_ACCMODE;
        if (acc == kO_WRONLY || acc == kO_RDWR)
            return kEACCES;
        core::Process::LinuxFd payload{};
        payload.state = 2;
        payload.vfs_backing = core::Process::kLinuxFdBackingVirtualProc;
        payload.vfs_subkind = proc_kind;
        CopyCStringBounded(payload.path, sizeof(payload.path), canon);
        return BindSimpleRegularFd(p, payload, flags);
    }

    if (LinuxDevPtsIsPath(canon))
        return LinuxDevPtsOpen(p, canon, flags);
    if (LinuxCgroupIsPath(canon))
        return LinuxCgroupOpen(p, canon, flags);

    // 4. All real filesystem paths require kCapFsRead.
    if (!RequireFsRead(p))
        return kEACCES;

    // 5. Process-root-aware VFS backends (custom VfsNode roots, global pivot,
    //    and visible global mounts: RamVol, Fat32, DuetFS, ext4, NTFS, exFAT).
    fs::VfsBackendTarget mapped{};
    if (fs::VfsMapPathForProcess(p, canon, 256, &mapped) && mapped.backend != fs::VfsBackend::Ramfs)
    {
        if (mapped.backend == fs::VfsBackend::RamVol)
        {
            if (fs::routing::IsKernelPrivateRamVolPath(canon) ||
                fs::routing::IsKernelPrivateRamVolPath(mapped.backend_path))
                return kEACCES;
            if (!follow_final && fs::RamVolIsSymlink(mapped.backend_path))
                return kELOOP;

            u64 sz = 0;
            u64 ram_node_id = 0;
            bool is_dir = false;
            bool sealed = false;
            bool exists = fs::RamVolStatWithNode(mapped.backend_path, &sz, &is_dir, &sealed, &ram_node_id);
            // Hold the file from here until the descriptor has its own
            // reference (LinuxFdPrepare). Unlinked since the stat: no such file.
            struct NodeHold
            {
                u64 id = 0;
                bool Take(u64 node)
                {
                    id = fs::RamVolNodeAcquireById(node) ? node : 0;
                    return id != 0;
                }
                ~NodeHold()
                {
                    if (id != 0)
                        fs::RamVolNodeRelease(id);
                }
            } hold;
            if (exists && ram_node_id != 0 && !hold.Take(ram_node_id))
                exists = false;
            LinuxFdClaim claim;
            if (!exists)
            {
                if ((flags & kO_CREAT) == 0)
                    return kENOENT;
                if ((flags & kO_DIRECTORY) != 0)
                    return kENOTDIR;
                if (!core::ProcessHasCap(p, core::kCapFsWrite))
                {
                    core::RecordSandboxDenial(core::kCapFsWrite);
                    return kEACCES;
                }
                if (::duetos::security::CanaryCheck(mapped.backend_path, "open-O_CREAT"))
                    return kEACCES;
                if (::duetos::security::PersistenceCheck(mapped.backend_path, "open-O_CREAT"))
                    return kEACCES;
                if (const i64 err = claim.Take(p, core::Process::kLinuxFdBackingRamVol, 0, LinuxOpenStatusFlags(flags));
                    err != 0)
                    return err;
                // GAP: RamVol creates ignore the requested mode and umask — revisit when RamVol create takes a mode.
                if ((flags & kO_EXCL) != 0)
                {
                    // One RamVol lock hold: a file another task created since
                    // the RamVolStatWithNode above is EEXIST, never adopted.
                    const fs::RamVolCreateStatus cst = fs::RamVolCreateExclusive(mapped.backend_path, &ram_node_id);
                    if (cst == fs::RamVolCreateStatus::Exists)
                        return kEEXIST;
                    if (cst == fs::RamVolCreateStatus::NotFound)
                        return kENOENT;
                    if (cst != fs::RamVolCreateStatus::Created)
                        return kENOMEM;
                }
                else
                {
                    if (!fs::RamVolCreate(mapped.backend_path, &ram_node_id))
                        return kEIO;
                }
                sz = 0;
                is_dir = false;
                sealed = false;
                if (!hold.Take(ram_node_id))
                    return kENOENT; // created, and unlinked by another task already
                LinuxFileTimesNoteCreate(p, canon, LinuxNowFiletime());
                fs::FsWatchPublishOnVolume(fs::FsWatchVolume{static_cast<u32>(mapped.backend), mapped.handle},
                                           mapped.backend_path, fs::FsWatchMask::kCreate);
            }
            else if ((flags & kO_EXCL) != 0 && (flags & kO_CREAT) != 0)
            {
                return kEEXIST;
            }

            if (is_dir)
            {
                const u64 acc = flags & kO_ACCMODE;
                if (acc == kO_WRONLY || acc == kO_RDWR)
                    return kEISDIR;
                return OpenDirSnapshotFd(p, nullptr, canon, flags);
            }
            if ((flags & kO_DIRECTORY) != 0)
                return kENOTDIR;
            if (ram_node_id == 0)
                return kENOENT;

            const bool open_canary = ::duetos::security::CanaryMatchesPath(mapped.backend_path);
            if ((flags & kO_TRUNC) != 0)
            {
                if (open_canary)
                {
                    ::duetos::security::CanaryTrip(mapped.backend_path, "open-O_TRUNC");
                    return kEACCES;
                }
                if (!core::ProcessHasCap(p, core::kCapFsWrite))
                {
                    core::RecordSandboxDenial(core::kCapFsWrite);
                    return kEACCES;
                }
                if (::duetos::security::PersistenceCheck(mapped.backend_path, "open-O_TRUNC"))
                    return kEACCES;
                if (const i64 err = claim.Take(p, core::Process::kLinuxFdBackingRamVol, 0, LinuxOpenStatusFlags(flags));
                    err != 0)
                    return err;
                fs::VfsQuotaWriteGuard q_guard{};
                if (q_guard.Lock(fs::VfsBackend::RamVol, 0u))
                {
                    u64 q_old = 0;
                    bool q_dir = false;
                    bool q_sealed = false;
                    if (!fs::RamVolStatNode(ram_node_id, &q_old, &q_dir, &q_sealed))
                        return kENOENT;
                    if (const i64 q_err = q_guard.Reserve(p, q_old, 0u); q_err < 0)
                        return q_err;
                }
                i64 trunc_err = 0;
                u64 rv_old_sz = 0;
                if (!fs::RamVolTruncateNode(ram_node_id, 0, &trunc_err, &rv_old_sz))
                {
                    (void)q_guard.Abort();
                    return (trunc_err == fs::kRamVolNodeGone)     ? kENOENT
                           : (trunc_err == fs::kRamVolNodeSealed) ? kEROFS
                                                                  : kEIO;
                }
                (void)q_guard.Commit(0u, rv_old_sz);
                fs::PageCacheNoteBackingTruncate(
                    fs::BackingIdentityOf(core::Process::kLinuxFdBackingRamVol, 0, ram_node_id, 0), mapped.backend_path,
                    0);
                if (sz != 0)
                    core::RecordFsChange(p, core::FsChange::ExistingFile, 1);
                sz = 0;
                LinuxFileTimesNoteWrite(p, canon, LinuxNowFiletime());
            }

            core::Process::LinuxFd payload{};
            payload.state = 2;
            payload.vfs_backing = core::Process::kLinuxFdBackingRamVol;
            payload.vfs_object = ram_node_id;
            if (open_canary)
                payload.flags = core::Process::kLinuxFdFlagCanary;
            payload.size = static_cast<u32>(sz);
            CopyCStringBounded(payload.path, sizeof(payload.path), mapped.backend_path);
            CopyCStringBounded(payload.times_path, sizeof(payload.times_path), canon);
            core::LinuxFdNoteOpenForGuard(p, &payload, (flags & kO_ACCMODE) != 0);
            return claim.Bind(p, payload, LinuxOpenStatusFlags(flags), (flags & kO_CLOEXEC) != 0);
        }

        if (mapped.backend == fs::VfsBackend::Fat32)
        {
            const char* leaf = (mapped.backend_path[0] == '/') ? (mapped.backend_path + 1) : mapped.backend_path;
            if (mapped.read_only)
            {
                // Not "O_WRONLY or O_RDWR": write() refuses only O_RDONLY, so
                // access mode 3 would give a writable descriptor.
                if ((flags & kO_ACCMODE) != 0 || (flags & kO_TRUNC) != 0)
                    return kEROFS;
                // The create half of O_CREAT: an existing name opens.
                u8 sbuf[144];
                if ((flags & kO_CREAT) != 0 &&
                    StatFat32Path(static_cast<u8>(mapped.handle), mapped.expected_mount_incarnation, leaf, sbuf) != 0)
                    return kEROFS;
            }
            return OpenOnFat32Volume(p, static_cast<u8>(mapped.handle), mapped.expected_mount_incarnation, leaf, canon,
                                     flags);
        }

        if (mapped.backend == fs::VfsBackend::DuetFs)
        {
            fs::VfsNode vnode = fs::VfsResolveForProcess(p, canon, 256);
            if (vnode.backend == fs::VfsBackend::Ramfs)
            {
                // Explicit embedded-fallback on pivoted global root falls through to Step 6.
            }
            else
            {
                LinuxFdClaim claim;
                const auto take_fd = [&] {
                    return claim.Take(p, core::Process::kLinuxFdBackingDuetFs, mapped.handle,
                                      LinuxOpenStatusFlags(flags));
                };
                if (vnode.backend != fs::VfsBackend::DuetFs)
                {
                    if (const i64 err = (flags & kO_CREAT) != 0 ? take_fd() : 0; err != 0)
                        return err;
                    const i64 crc = LinuxDuetFsOpenCreate(p, mapped, flags, mode, &vnode);
                    if (crc != 0)
                        return crc;
                    LinuxFileTimesNoteCreate(p, canon, LinuxNowFiletime());
                }
                else
                {
                    // Reject remount / slot-replacement between VfsMapPathForProcess
                    // (`mapped`) and VfsResolveForProcess (`vnode`) before applying
                    // `mapped.read_only` / `mapped.backend_path` checks or O_TRUNC.
                    if (vnode.duetfs_block_handle != mapped.handle ||
                        vnode.expected_block_generation != mapped.expected_block_generation)
                        return kEIO;
                    if ((flags & kO_EXCL) != 0 && (flags & kO_CREAT) != 0)
                        return kEEXIST;
                }

                if (vnode.duetfs_kind == fs::duetfs::kKindDir)
                {
                    const u64 acc = flags & kO_ACCMODE;
                    if (acc == kO_WRONLY || acc == kO_RDWR)
                        return kEISDIR;
                    return OpenDirSnapshotFd(p, nullptr, canon, flags);
                }
                if ((flags & kO_DIRECTORY) != 0)
                    return kENOTDIR;
                // write() goes to the node and never sees the mount's flag.
                if (mapped.read_only && ((flags & kO_ACCMODE) != 0 || (flags & kO_TRUNC) != 0))
                    return kEROFS;
                const bool open_canary = ::duetos::security::CanaryMatchesPath(mapped.backend_path);
                if ((flags & kO_TRUNC) != 0)
                {
                    if (open_canary)
                    {
                        ::duetos::security::CanaryTrip(mapped.backend_path, "open-O_TRUNC");
                        return kEACCES;
                    }
                    if (!core::ProcessHasCap(p, core::kCapFsWrite))
                    {
                        core::RecordSandboxDenial(core::kCapFsWrite);
                        return kEACCES;
                    }
                    if (::duetos::security::PersistenceCheck(mapped.backend_path, "open-O_TRUNC"))
                        return kEACCES;
                    if (vnode.duetfs_block_handle != fs::duetfs::kBootHandleSentinel &&
                        vnode.expected_block_generation == 0u)
                        return kEIO;
                    const auto dev = fs::duetfs::DeviceForMountHandleForGeneration(vnode.duetfs_block_handle,
                                                                                   vnode.expected_block_generation);
                    if (dev.read == nullptr)
                        return kEIO;
                    if (dev.read_only != 0)
                        return kEROFS;
                    if (const i64 err = take_fd(); err != 0)
                        return err;
                    const u32 tst = fs::duetfs::duetfs_truncate(&dev, vnode.duetfs_node_id, 0);
                    if (tst != fs::duetfs::kStatusOk)
                    {
                        if (tst == fs::duetfs::kStatusReadOnly)
                            return kEROFS;
                        if (tst == fs::duetfs::kStatusNoSpaceExtents)
                            return kEFBIG;
                        if (tst == fs::duetfs::kStatusNoSpaceData)
                            return kENOSPC;
                        return kEIO;
                    }
                    fs::PageCacheNoteBackingTruncate(
                        fs::BackingIdentityOf(
                            core::Process::kLinuxFdBackingDuetFs, vnode.duetfs_block_handle, vnode.duetfs_node_id,
                            fs::duetfs::DuetFsNodeGeneration(vnode.duetfs_block_handle, vnode.duetfs_node_id),
                            vnode.expected_block_generation),
                        canon, 0);
                    if (vnode.duetfs_size_bytes != 0)
                        core::RecordFsChange(p, core::FsChange::ExistingFile, 1);
                    vnode.duetfs_size_bytes = 0;
                    LinuxFileTimesNoteWrite(p, canon, LinuxNowFiletime());
                }
                if (vnode.duetfs_block_handle != fs::duetfs::kBootHandleSentinel &&
                    vnode.expected_block_generation == 0u)
                    return kEIO;
                core::Process::LinuxFd payload{};
                payload.state = 2;
                payload.vfs_backing = core::Process::kLinuxFdBackingDuetFs;
                payload.vfs_volume = vnode.duetfs_block_handle;
                payload.vfs_block_gen = vnode.expected_block_generation;
                if (open_canary)
                    payload.flags = core::Process::kLinuxFdFlagCanary;
                payload.first_cluster = vnode.duetfs_node_id;
                // Node ids are reused: the fd names this incarnation.
                payload.vfs_generation =
                    fs::duetfs::DuetFsNodeGeneration(vnode.duetfs_block_handle, vnode.duetfs_node_id);
                payload.size = static_cast<u32>(vnode.duetfs_size_bytes);
                CopyCStringBounded(payload.path, sizeof(payload.path), canon);
                core::LinuxFdNoteOpenForGuard(p, &payload, (flags & kO_ACCMODE) != 0);
                return claim.Bind(p, payload, LinuxOpenStatusFlags(flags), (flags & kO_CLOEXEC) != 0);
            }
        }
        else if (mapped.backend == fs::VfsBackend::Ext4 || mapped.backend == fs::VfsBackend::Ntfs ||
                 mapped.backend == fs::VfsBackend::Exfat)
        {
            const fs::VfsNode vnode = fs::VfsResolveForProcess(p, canon, 256);
            if (!fs::VfsNodeIsValid(vnode))
            {
                return ((flags & kO_CREAT) != 0) ? kEROFS : kENOENT;
            }
            if ((flags & kO_EXCL) != 0 && (flags & kO_CREAT) != 0)
                return kEEXIST;
            if (fs::VfsNodeIsDir(vnode))
            {
                const u64 acc = flags & kO_ACCMODE;
                if (acc == kO_WRONLY || acc == kO_RDWR)
                    return kEISDIR;
                return OpenDirSnapshotFd(p, nullptr, canon, flags);
            }
            if ((flags & kO_DIRECTORY) != 0)
                return kENOTDIR;
            if ((flags & kO_ACCMODE) != 0 || (flags & kO_TRUNC) != 0)
                return kEROFS;
            core::Process::LinuxFd payload{};
            payload.state = 2;
            const u64 sz = fs::VfsNodeSize(vnode);
            payload.size = (sz > 0xFFFFFFFFull) ? 0xFFFFFFFFu : static_cast<u32>(sz);
            if (vnode.backend == fs::VfsBackend::Ext4)
            {
                payload.vfs_backing = core::Process::kLinuxFdBackingExt4;
                payload.vfs_volume = vnode.ext4_block_handle;
                payload.first_cluster = vnode.ext4_inode;
                // Identity = (inode, i_generation): a reused inode number is
                // another file.
                const fs::ext4::Volume* ev = fs::ext4::Ext4VolumeByHandle(vnode.ext4_block_handle);
                fs::ext4::InodeInfo info{};
                if (ev == nullptr || !fs::ext4::Ext4ReadInode(*ev, vnode.ext4_inode, &info))
                    return kEIO;
                payload.vfs_object = vnode.ext4_inode;
                payload.vfs_generation = info.generation;
            }
            else if (vnode.backend == fs::VfsBackend::Ntfs)
            {
                payload.vfs_backing = core::Process::kLinuxFdBackingNtfs;
                payload.vfs_volume = vnode.ntfs_block_handle;
                // Legacy u32 mirror (stat st_ino); the identity is the full
                // 64-bit MFT reference, sequence number included.
                payload.first_cluster = static_cast<u32>(vnode.ntfs_mft_reference & 0xFFFFFFFFull);
                payload.vfs_object = fs::NtfsFullMftReference(vnode.ntfs_mft_reference, vnode.ntfs_sequence);
                payload.vfs_generation = vnode.ntfs_sequence;
            }
            else
            {
                payload.vfs_backing = core::Process::kLinuxFdBackingExfat;
                payload.vfs_volume = vnode.exfat_volume_idx;
                payload.first_cluster = vnode.exfat_entry.first_cluster;
                // exFAT is path-keyed; the generation is the mount epoch the
                // path was resolved under. A mount that came in between the
                // two resolves is not the one the path below names.
                if (mapped.backend != fs::VfsBackend::Exfat || mapped.handle != vnode.exfat_volume_idx ||
                    (mapped.expected_mount_incarnation != 0u &&
                     mapped.expected_mount_incarnation != vnode.expected_mount_incarnation))
                    return kEIO;
                payload.vfs_generation = vnode.expected_mount_incarnation;
            }
            CopyCStringBounded(payload.path, sizeof(payload.path), mapped.backend_path);
            CopyCStringBounded(payload.times_path, sizeof(payload.times_path), canon);
            return BindSimpleRegularFd(p, payload, flags);
        }
        else if (mapped.backend == fs::VfsBackend::Smb2 || mapped.backend == fs::VfsBackend::Nfs3)
        {
            const fs::VfsNode vnode = fs::VfsResolveForProcess(p, canon, 256);
            if (vnode.backend != mapped.backend)
                return ((flags & kO_CREAT) != 0) ? LinuxUnroutedMutationError(mapped) : kENOENT;
            if ((flags & kO_EXCL) != 0 && (flags & kO_CREAT) != 0)
                return kEEXIST;
            if (fs::VfsNodeIsDir(vnode))
            {
                const u64 acc = flags & kO_ACCMODE;
                if (acc == kO_WRONLY || acc == kO_RDWR)
                    return kEISDIR;
                return OpenDirSnapshotFd(p, nullptr, canon, flags);
            }
            if ((flags & kO_DIRECTORY) != 0)
                return kENOTDIR;
            // GAP: no Linux fd backing for a file on a network share -- open is
            // refused until one exists (listing and stat work).
            return kEOPNOTSUPP;
        }
    }

    // 6. Embedded Ramfs (non-directory files take precedence; directories fall
    //    back to FAT32 volume 0 if FAT32 also has that directory, e.g. "/" or "/bin").
    const fs::VfsNode rnode = fs::VfsResolveForProcess(p, canon, 256);
    if (rnode.backend == fs::VfsBackend::Ramfs && rnode.ramfs != nullptr)
    {
        const fs::RamfsNode* rn = rnode.ramfs;
        if (fs::RamfsNodeRequiresDiagCap(rn) && !core::ProcessHasCap(p, core::kCapDiag))
        {
            core::RecordSandboxDenial(core::kCapDiag);
            return kEACCES;
        }
        if (!fs::RamfsIsDir(rn))
        {
            if ((flags & kO_EXCL) != 0 && (flags & kO_CREAT) != 0)
                return kEEXIST;
            if ((flags & kO_DIRECTORY) != 0)
                return kENOTDIR;
            const u64 acc = flags & kO_ACCMODE;
            if (acc == kO_WRONLY || acc == kO_RDWR || (flags & kO_TRUNC) != 0)
                return kEROFS;
            core::Process::LinuxFd payload{};
            payload.state = 2;
            payload.vfs_backing = core::Process::kLinuxFdBackingRamfs;
            payload.size = static_cast<u32>(fs::RamfsFileSize(rn));
            CopyCStringBounded(payload.path, sizeof(payload.path), canon);
            return BindSimpleRegularFd(p, payload, flags);
        }
        // Directory in Ramfs: if FAT32 vol 0 is mounted and has this directory
        // (including "/"), prefer the FAT32 directory snapshot so staged ELFs
        // and files are visible to `ls`. Otherwise open the Ramfs dir.
        if (LinuxFat32MountVisible(p))
        {
            const fs::fat32::Volume* v0 = fs::fat32::Fat32Volume(0);
            const char* leaf = StripFatPrefix(canon);
            if (v0 != nullptr)
            {
                fs::fat32::DirEntry probe{};
                const bool is_root = (leaf[0] == '\0');
                if (is_root || (fs::fat32::Fat32LookupPath(v0, leaf, &probe) && (probe.attributes & 0x10) != 0))
                    return OpenOnFat32Volume(p, 0, 0u, leaf, canon, flags);
            }
        }
        const u64 acc = flags & kO_ACCMODE;
        if (acc == kO_WRONLY || acc == kO_RDWR)
            return kEISDIR;
        return OpenDirSnapshotFd(p, nullptr, canon, flags);
    }

    // 7. Fallback: FAT32 volume 0 (handles "/HELLO.TXT", "/fat/...", "/lib64/...").
    if (const i64 ferr = LinuxFat32FallbackError(p, canon); ferr != 0)
        return ferr;
    return OpenOnFat32Volume(p, 0, 0u, StripFatPrefix(canon), canon, flags);
}

} // namespace

i64 DoOpenat(i64 dirfd, u64 user_path, u64 flags, u64 mode)
{
    dirfd = static_cast<i64>(static_cast<i32>(dirfd));
    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return kEIO;

    const bool follow_final = (flags & kO_NOFOLLOW) == 0;
    char canon[256];
    const i64 path_rc = CopyAndCanonicalizeLinuxPathAt(p, dirfd, user_path, canon, follow_final);
    if (path_rc < 0)
        return path_rc;
    return OpenCanonicalPath(p, canon, flags, follow_final, mode);
}

i64 DoOpen(u64 user_path, u64 flags, u64 mode)
{
    return DoOpenat(kAtFdCwd, user_path, flags, mode);
}

// Linux: close(fd). Centralised teardown detaches table ownership via
// LinuxFdUnbind and runs KFile callbacks outside the fd-table lock, then
// wakes poll/epoll/select waiters so EOF/HUP is observed immediately.
i64 DoClose(u64 fd)
{
    core::Process* p = core::CurrentProcess();
    if (p == nullptr || fd >= 16)
        return kEBADF;
    // Spectre v1 nospec — see DoWrite for the rationale.
    fd = util::MaskedIndex(fd, 16);
    if (fd < 3)
    {
        core::LinuxFdAcquired acquired{};
        if (!core::LinuxFdAcquire(p, static_cast<u32>(fd), 0, &acquired))
            return kEBADF;
        if (acquired.snapshot.state == 1)
        {
            // Keep default reserved stdio slot intact while returning 0 so
            // programs that close stdout/stderr on exit (e.g. mawk) succeed.
            core::LinuxFdAcquiredRelease(&acquired);
            return 0;
        }
        LinuxFileLocksOnClose(p, acquired);
        core::LinuxFdDetached detached{};
        const bool unbound = core::LinuxFdUnbindAcquired(p, static_cast<u32>(fd), &acquired, &detached);
        core::LinuxFdAcquiredRelease(&acquired);
        if (!unbound)
            return kEBADF;
        core::LinuxFdDetachedRelease(&detached);
        LinuxPollEventWake();
        return 0;
    }

    core::LinuxFdAcquired closing{};
    if (!core::LinuxFdAcquire(p, static_cast<u32>(fd), 0, &closing))
        return kEBADF;
    LinuxFileLocksOnClose(p, closing);
    core::LinuxFdDetached detached{};
    const bool unbound = core::LinuxFdUnbindAcquired(p, static_cast<u32>(fd), &closing, &detached);
    core::LinuxFdAcquiredRelease(&closing);
    if (!unbound)
        return kEBADF;
    // Dropping the last reference to a FAT32 description reaps its volume
    // (the chain of a file unlinked while open is freed) inside the release:
    // see linux_ofd::OfdReleaseAndReap. No lock is held here.
    core::LinuxFdDetachedRelease(&detached);
    LinuxPollEventWake();
    return 0;
}

i64 DoStat(u64 user_path, u64 user_buf)
{
    return DoNewFstatat(kAtFdCwd, user_path, user_buf, 0);
}

i64 DoLstat(u64 user_path, u64 user_buf)
{
    return DoNewFstatat(kAtFdCwd, user_path, user_buf, kAtSymlinkNofollow);
}

i64 DoFstat(u64 fd, u64 user_buf)
{
    core::Process* p = core::CurrentProcess();
    if (p == nullptr || fd >= 16)
        return kEBADF;
    // Spectre v1 nospec — see DoWrite for the rationale.
    fd = util::MaskedIndex(fd, 16);
    core::LinuxFdAcquired acquired{};
    if (!core::LinuxFdAcquire(p, static_cast<u32>(fd), 0, &acquired))
        return kEBADF;

    u8 sbuf[144];
    const bool ok = LinuxFillStatFromSnapshot(p, acquired.snapshot, sbuf);
    core::LinuxFdAcquiredRelease(&acquired);
    if (!ok)
        return kEBADF;
    if (!mm::CopyToUser(reinterpret_cast<void*>(user_buf), sbuf, sizeof(sbuf)))
        return kEFAULT;
    return 0;
}

i64 DoAccess(u64 user_path, u64 mode)
{
    (void)mode;
    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return kEIO;
    char canon[256];
    const i64 rc = CopyAndCanonicalizeLinuxPath(p, user_path, canon, true);
    if (rc < 0)
        return rc;
    u8 sbuf[144];
    return LinuxStatCanonicalPath(p, canon, true, sbuf);
}

i64 DoNewFstatat(i64 dirfd, u64 user_path, u64 user_buf, u64 flags)
{
    dirfd = static_cast<i64>(static_cast<i32>(dirfd));
    if ((flags & kAtEmptyPath) != 0)
    {
        // Linux: when AT_EMPTY_PATH is set and pathname is "", stat dirfd.
        char probe = '\0';
        if (user_path != 0)
        {
            if (!mm::CopyFromUser(&probe, reinterpret_cast<const void*>(user_path), 1))
                return kEFAULT;
        }
        if (probe == '\0')
        {
            if (dirfd == kAtFdCwd)
            {
                core::Process* p = core::CurrentProcess();
                if (p == nullptr)
                    return kEIO;
                core::LinuxCwdSnapshot cwd_snap{};
                const char* cwd_path =
                    (core::ProcessSnapshotLinuxCwd(p, &cwd_snap) && cwd_snap.path[0] == '/') ? cwd_snap.path : "/";
                u8 sbuf[144];
                const i64 stat_rc = LinuxStatCanonicalPath(p, cwd_path, true, sbuf);
                if (stat_rc < 0)
                    return stat_rc;
                if (!mm::CopyToUser(reinterpret_cast<void*>(user_buf), sbuf, sizeof(sbuf)))
                    return kEFAULT;
                return 0;
            }
            if (dirfd < 0)
                return kEBADF;
            return DoFstat(static_cast<u64>(dirfd), user_buf);
        }
    }
    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return kEIO;
    const bool follow_final = (flags & kAtSymlinkNofollow) == 0;
    char canon[256];
    const i64 path_rc = CopyAndCanonicalizeLinuxPathAt(p, dirfd, user_path, canon, follow_final);
    if (path_rc < 0)
        return path_rc;
    u8 sbuf[144];
    const i64 stat_rc = LinuxStatCanonicalPath(p, canon, follow_final, sbuf);
    if (stat_rc < 0)
        return stat_rc;
    if (!mm::CopyToUser(reinterpret_cast<void*>(user_buf), sbuf, sizeof(sbuf)))
        return kEFAULT;
    return 0;
}

i64 DoCreat(u64 user_path, u64 mode)
{
    return DoOpenat(kAtFdCwd, user_path, kO_CREAT | kO_WRONLY | kO_TRUNC, mode);
}

namespace
{

// openat2(2) ABI: struct open_how and RESOLVE_* (include/uapi/linux/openat2.h).
constexpr u64 kOpenHowSizeVer0 = 24;  // OPEN_HOW_SIZE_VER0: {flags, mode, resolve}
constexpr u64 kOpenHowSizeMax = 4096; // larger than PAGE_SIZE -> E2BIG
constexpr u64 kResolveNoXdev = 0x01;
constexpr u64 kResolveNoMagiclinks = 0x02;
constexpr u64 kResolveNoSymlinks = 0x04;
constexpr u64 kResolveBeneath = 0x08;
constexpr u64 kResolveInRoot = 0x10;
constexpr u64 kResolveCached = 0x20;
constexpr u64 kResolveValid = 0x3F;
// VALID_OPEN_FLAGS on x86_64 (O_ACCMODE plus bits 6..22, O_CREAT through
// __O_TMPFILE). openat2 refuses anything else; open/openat silently ignore it.
constexpr u64 kValidOpenFlags = 0x7FFFC3;
constexpr u64 kO_TMPFILE_BIT = 0x400000; // __O_TMPFILE
constexpr u64 kSIallugo = 07777;
constexpr i64 kE2BIG = -7;
constexpr u32 kOpenat2MaxSymlinkHops = 8; // the VFS resolver's own hop bound

// The directory a relative openat2 path starts from: the dirfd's recorded
// canonical path, or the CWD for AT_FDCWD. Mirrors the base selection in
// CopyAndCanonicalizeLinuxPathAt (syscall_pathutil.cpp), which only takes a
// user pointer; openat2 must resolve the one kernel copy it validated.
i64 Openat2BaseDir(core::Process* p, i64 dirfd, char (&out)[256])
{
    char raw[256] = {'/', '\0'};
    if (dirfd == kAtFdCwd)
    {
        core::LinuxCwdSnapshot cwd{};
        if (core::ProcessSnapshotLinuxCwd(p, &cwd) && cwd.length > 0 && cwd.length < sizeof(raw))
        {
            for (u64 i = 0; i <= cwd.length; ++i)
                raw[i] = cwd.path[i];
        }
    }
    else
    {
        if (dirfd < 0 || dirfd >= 16)
            return kEBADF;
        const u64 masked_fd = util::MaskedIndex(static_cast<u64>(dirfd), 16);
        core::LinuxFdAcquired acquired{};
        if (!core::LinuxFdAcquire(p, static_cast<u32>(masked_fd), 0, &acquired))
            return kEBADF;
        const core::Process::LinuxFd& snap = acquired.snapshot;
        const bool is_virtual_dir =
            snap.state == 2 &&
            ((snap.vfs_backing == core::Process::kLinuxFdBackingDevPts && snap.vfs_subkind == kDevPtsSubkindDir) ||
             LinuxCgroupIsDirFd(snap));
        if (snap.state != 11 && !is_virtual_dir)
        {
            core::LinuxFdAcquiredRelease(&acquired);
            return kENOTDIR;
        }
        u64 len = 0;
        while (len + 1 < sizeof(raw) && len < sizeof(snap.path) && snap.path[len] != '\0')
        {
            raw[len] = snap.path[len];
            ++len;
        }
        raw[len] = '\0';
        core::LinuxFdAcquiredRelease(&acquired);
        if (len == 0)
        {
            raw[0] = '/';
            raw[1] = '\0';
        }
    }
    return fs::VfsCanonicalizePath("/", raw, out, sizeof(out)) ? 0 : kENAMETOOLONG;
}

// A link the Linux ABI synthesises without touching a filesystem:
// /proc/self, /proc/<pid>/exe, /dev/std{in,out,err}, /proc/self/fd/<N>.
bool Openat2IsVirtualLink(const core::Process* p, const char* path)
{
    if (StrEq(path, "/proc/self") || StrEq(path, "/dev/stdin") || StrEq(path, "/dev/stdout") ||
        StrEq(path, "/dev/stderr"))
        return true;
    const char* tail = MatchProcSelfTail(p, path);
    return (tail != nullptr && StrEq(tail, "exe")) || MatchProcFdIndex(p, path, nullptr);
}

// Magic links: the per-process fd and exe links (procfs magic links in Linux).
bool Openat2IsMagicLink(const core::Process* p, const char* path)
{
    const char* tail = MatchProcSelfTail(p, path);
    return (tail != nullptr && StrEq(tail, "exe")) || MatchProcFdIndex(p, path, nullptr);
}

// Pop the last component of `path`, never above `root`.
void Openat2PopComponent(char* path, const char* root)
{
    if (StrEq(path, root) || StrEq(path, "/"))
        return;
    u64 len = StrLen(path);
    while (len > 1 && path[len - 1] != '/')
        --len;
    path[(len > 1) ? len - 1 : 1] = '\0';
    if (StrLen(path) < StrLen(root))
        CopyCStringBounded(path, 256, root);
}

// Component-by-component openat2 walk for the scoped RESOLVE_* flags. `cur`
// is always a resolved directory path, so ".." is physical (it pops the
// directory a symlink led to, not the link's lexical parent):
//   BENEATH     an absolute path or symlink, or ".." at the base -> EXDEV
//   IN_ROOT     "/" (path or symlink target) is the base; ".." clamps there
//   NO_SYMLINKS any symlink -> ELOOP
//   magic links (fd / exe) -> ELOOP under NO_MAGICLINKS, NO_SYMLINKS,
//               BENEATH and IN_ROOT (the Linux behaviour for all four)
// Filesystem symlinks are probed through LinuxResolveReadlink, the same
// RamVol / DuetFS set the VFS resolver expands. A caller without kCapFsRead
// cannot read them; those components stay unexpanded (no denial is counted)
// and OpenCanonicalPath refuses the real path anyway.
i64 Openat2Walk(core::Process* p, const char* base, const char* raw, u64 resolve, bool follow_final, char (&out)[256])
{
    const bool beneath = (resolve & kResolveBeneath) != 0;
    const bool in_root = (resolve & kResolveInRoot) != 0;
    const bool no_symlinks = (resolve & kResolveNoSymlinks) != 0;
    const bool no_magic = no_symlinks || beneath || in_root || (resolve & kResolveNoMagiclinks) != 0;
    const bool can_read_fs_links = core::ProcessHasCap(p, core::kCapFsRead);
    const char* root = in_root ? base : "/";

    char cur[256];
    char rest[512];
    CopyCStringBounded(rest, sizeof(rest), raw);
    if (rest[0] == '/')
    {
        if (beneath)
            return kEXDEV;
        CopyCStringBounded(cur, sizeof(cur), root);
    }
    else
    {
        CopyCStringBounded(cur, sizeof(cur), base);
    }

    u32 hops = 0;
    u64 pos = 0;
    while (true)
    {
        while (rest[pos] == '/')
            ++pos;
        if (rest[pos] == '\0')
            break;
        const u64 comp = pos;
        while (rest[pos] != '\0' && rest[pos] != '/')
            ++pos;
        const u64 comp_len = pos - comp;
        u64 after = pos;
        while (rest[after] == '/')
            ++after;
        const bool last = rest[after] == '\0';

        if (comp_len == 1 && rest[comp] == '.')
            continue;
        if (comp_len == 2 && rest[comp] == '.' && rest[comp + 1] == '.')
        {
            if (beneath && StrEq(cur, base))
                return kEXDEV;
            Openat2PopComponent(cur, root);
            continue;
        }

        char cand[256];
        const u64 cur_len = StrLen(cur);
        const u64 sep = (cur_len == 1) ? 0 : 1; // cur "/" needs no extra '/'
        if (cur_len + sep + comp_len + 1 > sizeof(cand))
            return kENAMETOOLONG;
        for (u64 i = 0; i < cur_len; ++i)
            cand[i] = cur[i];
        if (sep != 0)
            cand[cur_len] = '/';
        for (u64 i = 0; i < comp_len; ++i)
            cand[cur_len + sep + i] = rest[comp + i];
        cand[cur_len + sep + comp_len] = '\0';

        if (last && !follow_final)
        {
            CopyCStringBounded(cur, sizeof(cur), cand);
            continue;
        }
        if (no_magic && Openat2IsMagicLink(p, cand))
            return kELOOP;
        if (!can_read_fs_links && !Openat2IsVirtualLink(p, cand))
        {
            CopyCStringBounded(cur, sizeof(cur), cand);
            continue;
        }
        char target[256];
        const i64 n = LinuxResolveReadlink(p, cand, target, sizeof(target));
        if (n == kEINVAL || n == kENOENT)
        {
            CopyCStringBounded(cur, sizeof(cur), cand); // not a symlink, or not there (yet)
            continue;
        }
        if (n < 0)
            return n;
        if (no_symlinks || ++hops > kOpenat2MaxSymlinkHops)
            return kELOOP;
        if (target[0] == '/')
        {
            if (beneath)
                return kEXDEV;
            CopyCStringBounded(cur, sizeof(cur), root);
        }
        // Splice: rest = target + "/" + the components after this one. `cur`
        // stays the link's directory, so a relative target resolves there.
        char spliced[512];
        const u64 target_len = StrLen(target);
        const u64 tail_len = StrLen(rest + pos);
        if (target_len + 1 + tail_len + 1 > sizeof(spliced))
            return kENAMETOOLONG;
        for (u64 i = 0; i < target_len; ++i)
            spliced[i] = target[i];
        spliced[target_len] = '/';
        for (u64 i = 0; i <= tail_len; ++i)
            spliced[target_len + 1 + i] = rest[pos + i];
        CopyCStringBounded(rest, sizeof(rest), spliced);
        pos = 0;
    }
    CopyCStringBounded(out, sizeof(out), cur);
    return 0;
}

} // namespace

// Linux: openat2(dirfd, path, how, size). Unlike open/openat, every field of
// struct open_how is validated (unknown flags, a mode without O_CREAT /
// O_TMPFILE, unknown resolve bits, nonzero bytes past the known struct).
i64 DoOpenat2(i64 dirfd, u64 user_path, u64 user_how, u64 how_size)
{
    dirfd = static_cast<i64>(static_cast<i32>(dirfd));
    if (how_size < kOpenHowSizeVer0)
        return kEINVAL;
    if (how_size > kOpenHowSizeMax)
        return kE2BIG;
    struct OpenHow
    {
        u64 flags;
        u64 mode;
        u64 resolve;
    } how = {};
    if (!mm::CopyFromUser(&how, reinterpret_cast<const void*>(user_how), sizeof(how)))
        return kEFAULT;
    // A newer userspace struct is accepted only if every byte this kernel
    // does not know is zero (copy_struct_from_user): E2BIG otherwise.
    for (u64 off = sizeof(how); off < how_size;)
    {
        u8 chunk[64];
        const u64 n = (how_size - off < sizeof(chunk)) ? (how_size - off) : sizeof(chunk);
        if (!mm::CopyFromUser(chunk, reinterpret_cast<const void*>(user_how + off), n))
            return kEFAULT;
        for (u64 i = 0; i < n; ++i)
        {
            if (chunk[i] != 0)
                return kE2BIG;
        }
        off += n;
    }

    if ((how.flags & ~kValidOpenFlags) != 0)
        return kEINVAL;
    if ((how.resolve & ~kResolveValid) != 0)
        return kEINVAL;
    if ((how.resolve & kResolveBeneath) != 0 && (how.resolve & kResolveInRoot) != 0)
        return kEINVAL;
    const bool will_create = (how.flags & (kO_CREAT | kO_TMPFILE_BIT)) != 0;
    if (will_create ? (how.mode & ~kSIallugo) != 0 : how.mode != 0)
        return kEINVAL;
    // GAP: RESOLVE_NO_XDEV (refuse mount crossings) is not implemented and is
    // refused with EINVAL, the answer of a kernel that predates the flag —
    // revisit when the VFS exposes a mount identity per path component.
    if ((how.resolve & kResolveNoXdev) != 0)
        return kEINVAL;
    // RESOLVE_CACHED promises no blocking I/O during lookup; the walk may read
    // a disk, so this is always the documented "not cached, retry without
    // RESOLVE_CACHED" answer.
    if ((how.resolve & kResolveCached) != 0)
        return kEAGAIN;

    if (how.resolve == 0)
        return DoOpenat(dirfd, user_path, how.flags, how.mode);

    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return kEIO;
    char raw[256];
    const auto copy = mm::CopyUserCString(raw, sizeof(raw), reinterpret_cast<const void*>(user_path));
    if (copy.status == mm::UserStringCopyStatus::Fault || copy.status == mm::UserStringCopyStatus::BadArgument)
        return kEFAULT;
    if (copy.status == mm::UserStringCopyStatus::NoTerminator)
        return kENAMETOOLONG;
    if (raw[0] == '\0')
        return kENOENT;

    char base[256];
    const i64 base_rc = Openat2BaseDir(p, dirfd, base);
    if (base_rc < 0)
        return base_rc;
    const bool follow_final = (how.flags & kO_NOFOLLOW) == 0;
    char canon[256];
    const i64 walk_rc = Openat2Walk(p, base, raw, how.resolve, follow_final, canon);
    if (walk_rc < 0)
        return walk_rc;
    return OpenCanonicalPath(p, canon, how.flags, follow_final, how.mode);
}

} // namespace duetos::subsystems::linux::internal
