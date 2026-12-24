/*
 * DuetOS — canonical ring-3 process spawn API: implementation.
 *
 * Companion to spawn.h — see there for the contract and the
 * rationale for living outside `proc/ring3_smoke.{h,cpp}`. The
 * four entry points (`Ring3UserEntry`, `SpawnElfFile`,
 * `SpawnElfLinux`, `SpawnPeFile`) are the kernel's only
 * loader-bridging surface for turning in-RAM image bytes into a
 * running ring-3 process. Every non-probe caller — shell `exec`,
 * SYS_SPAWN, the desktop /APPS launcher, init's user-shell
 * launch, live-update's reload, the Linux smoke fixtures — goes
 * through this TU.
 */

#include "proc/spawn.h"

#include "proc/linux_interp_fallback.h"

#include "arch/x86_64/hypervisor.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/usermode.h"
#include "core/init.h"
#include "core/panic.h"
#include "debug/inspect.h"
#include "diag/kstat.h"
#include "fs/duetfs.h"
#include "fs/duetfs/include/duetfs.h"
#include "fs/exfat.h"
#include "fs/ext4.h"
#include "fs/fat32.h"
#include "fs/file_route.h"
#include "fs/ntfs.h"
#include "fs/ramfs.h"
#include "fs/tmpfs.h"
#include "fs/vfs.h"
#include "ipc/kfile.h"
#include "ipc/pipe_pool.h"
#include "mm/kheap.h"
#include "loader/apiset_static.h"
#include "loader/builtin_image.h"
#include "loader/dll_loader.h"
#include "loader/elf_loader.h"
#include "loader/loader_trace.h"
#include "loader/manifest.h"
#include "loader/pe_loader.h"
#include "loader/sxs_dll.h"
#include "log/klog.h"
#include "mm/address_space.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "mm/paging.h"
#include "mm/reclaim.h"
#include "mm/uaccess_bounds.h"
#include "mm/vdso_vvar.h"
#include "proc/cgroup.h"
#include "proc/dll_preload_policy.h"
#include "proc/launch_timing.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "security/guard_exploit_load.h"
#include "subsystems/win32/dpi_awareness_policy.h"
#include "subsystems/win32/heap.h"
#include "subsystems/win32/thunk_retirement_policy.h"
#include "sync/spinlock.h"
#include "test/smoke_profile.h"
#include "time/timekeeper.h"
#include "util/build_config.h"
#include "util/cmdline.h"
#include "util/random.h"

// Embedded Linux vDSO blob — kernel/subsystems/linux/vdso/vdso.S
// assembled and stripped to raw bytes by build-linux-vdso.sh.
// Currently 64 bytes: __kernel_rt_sigreturn at offset 0 plus
// reserved slot. Mapped into every Linux ELF process at spawn.
#include "generated_linux_vdso.h"

// The built-in Win32 DLLs. A launch maps the essential ones and
// those the program needs into its AS BEFORE PeLoad runs so
// ResolveImports can walk their EATs; LoadLibrary finds the rest.
// The list is authoritative; adding a new DLL is a one-line append
// once the blob is embedded via CMake.
#include "generated_advapi32_dll.h"
#include "generated_advapi32_32_dll.h"
#include "generated_msi_dll.h"
#include "generated_avrt_dll.h"
#include "generated_bcrypt_dll.h"
#include "generated_bcrypt_32_dll.h"
#include "generated_bcryptprimitives_dll.h"
#include "generated_comctl32_dll.h"
#include "generated_comctl32_32_dll.h"
#include "generated_comdlg32_dll.h"
#include "generated_comdlg32_32_dll.h"
#include "generated_comtest_dll.h"
#include "generated_crypt32_dll.h"
#include "generated_crypt32_32_dll.h"
#include "generated_customdll.h"
#include "generated_customdll2.h"
#include "generated_d2d1_dll.h"
#include "generated_d3d11_dll.h"
#include "generated_d3d12_dll.h"
#include "generated_d3d9_dll.h"
#include "generated_d3dcompiler_dll.h"
#include "generated_d3dcompiler_47_dll.h"
#include "generated_dnsapi_dll.h"
#include "generated_vulkan_1_dll.h"
#include "generated_dbghelp_dll.h"
#include "generated_ddraw_dll.h"
#include "generated_dinput8_dll.h"
#include "generated_dsound_dll.h"
#include "generated_dwmapi_dll.h"
#include "generated_dwrite_dll.h"
#include "generated_dxgi_dll.h"
#include "generated_faultrep_dll.h"
#include "generated_gdi32_dll.h"
#include "generated_gdi32_32_dll.h"
#include "generated_gdiplus_dll.h"
#include "generated_hid_dll.h"
#include "generated_imm32_dll.h"
#include "generated_imm32_32_dll.h"
#include "generated_iphlpapi_dll.h"
#include "generated_iphlpapi_32_dll.h"
#include "generated_kernel32_dll.h"
#include "generated_kernel32_32_dll.h"
#include "generated_kernelbase_dll.h"
#include "generated_mmdevapi_dll.h"
#include "generated_msimg32_dll.h"
#include "generated_msvcp140_dll.h"
#include "generated_msvcrt_dll.h"
#include "generated_mpr_dll.h"
#include "generated_msvcrt_32_dll.h"
#include "generated_ntdll_dll.h"
#include "generated_ntdll_32_dll.h"
#include "generated_ole32_dll.h"
#include "generated_ole32_32_dll.h"
#include "generated_oleaut32_dll.h"
#include "generated_opengl32_dll.h"
#include "generated_opengl32_32_dll.h"
#include "generated_powrprof_dll.h"
#include "generated_psapi_dll.h"
#include "generated_riched32_dll.h"
#include "generated_rpcrt4_dll.h"
#include "generated_rpcrt4_32_dll.h"
#include "generated_secur32_dll.h"
#include "generated_setupapi_dll.h"
#include "generated_shcore_dll.h"
#include "generated_shell32_dll.h"
#include "generated_shell32_32_dll.h"
#include "generated_shlwapi_dll.h"
#include "generated_shlwapi_32_dll.h"
#include "generated_steam_api64_dll.h"
#include "generated_steam_api_32_dll.h"
#include "generated_ucrtbase_dll.h"
#include "generated_ucrtbase_32_dll.h"
#include "generated_uiautomationcore_dll.h"
#include "generated_user32_dll.h"
#include "generated_user32_32_dll.h"
#include "generated_userenv_dll.h"
#include "generated_uxtheme_dll.h"
#include "generated_vcruntime140_dll.h"
#include "generated_vcruntime140_1_dll.h"
#include "generated_vcruntime140_32_dll.h"
#include "generated_version_dll.h"
#include "generated_version_32_dll.h"
#include "generated_winhttp_dll.h"
#include "generated_wininet_dll.h"
#include "generated_wininet_32_dll.h"
#include "generated_winmm_dll.h"
#include "generated_winmm_32_dll.h"
#include "generated_wldap32_dll.h"
#include "generated_ws2_32_dll.h"
#include "generated_ws2_32_32_dll.h"
#include "generated_wtsapi32_dll.h"
#include "generated_xaudio2_8_dll.h"
#include "generated_xinput1_3_dll.h"
#include "generated_xinput1_4_dll.h"

namespace duetos::core
{

// Entry point for every ring-3 task created via SchedCreateUser.
// Runs in ring 0 on a fresh kernel stack with the task's own AS
// already loaded in CR3 (Schedule() flipped it on first switch-in).
// Reads user_code_va / user_stack_va from CurrentProcess() so a
// caller-configured layout (ASLR'd smoke tasks, ELF-loaded tasks
// at 0x400000 / 0x7FFFE000, etc.) is picked up automatically.
//
// Exposed via spawn.h so non-ring3 callers (syscall dispatch,
// shell `exec`, the desktop launcher) can hand it to
// SchedCreateUser too.
namespace
{

// Launch bookkeeping between publication and the first ring-3 entry. The
// spawning task fills a slot before the child is runnable; the child's first
// kernel instruction stream takes it out again. A child that never runs just
// leaves a slot to be overwritten, so nothing can leak.
struct PendingLaunch
{
    u64 pid = 0;
    LaunchTiming timing;
    u64 serial_start = 0;
    u64 lookups = 0;
    u64 slots = 0;
    u64 misses = 0;
    u32 dlls = 0;
    char name[48] = {};
};

constexpr u32 kPendingLaunches = 16;
constinit PendingLaunch g_pending_launches[kPendingLaunches] = {};
constinit u32 g_pending_next = 0;
constinit sync::SpinLock g_pending_lock{};

// Boot options, written once by ConfigureLaunchFromCmdline before any launch.
constinit bool g_dll_preload_full = false; // dll-preload=full
constinit u32 g_launch_slot_dump = 0;      // 1: digest per image, 2: every slot too
constinit LaunchPhase g_launch_delay_phase = LaunchPhase::Count;

void PublishPendingLaunch(const PendingLaunch& launch)
{
    sync::SpinLockGuard guard(g_pending_lock);
    g_pending_launches[g_pending_next] = launch;
    g_pending_next = (g_pending_next + 1) % kPendingLaunches;
}

bool TakePendingLaunch(u64 pid, PendingLaunch& out)
{
    sync::SpinLockGuard guard(g_pending_lock);
    for (PendingLaunch& slot : g_pending_launches)
    {
        if (slot.pid == pid && pid != 0)
        {
            out = slot;
            slot.pid = 0;
            return true;
        }
    }
    return false;
}

struct LaunchLine
{
    char text[400];
    u32 used = 0;

    void Text(const char* value)
    {
        while (*value != '\0' && used + 1 < sizeof(text))
            text[used++] = *value++;
    }
    // A name off a disk: any bytes, so none may end the field or the line.
    void Untrusted(const char* value)
    {
        while (*value != '\0' && used + 1 < sizeof(text))
            text[used++] = arch::SerialUntrustedChar(*value++);
    }
    void Number(const char* key, u64 value)
    {
        char digits[20];
        u32 count = 0;
        do
        {
            digits[count++] = static_cast<char>('0' + value % 10);
            value /= 10;
        } while (value != 0);
        Text(" ");
        Text(key);
        Text("=");
        while (count != 0 && used + 1 < sizeof(text))
            text[used++] = digits[--count];
    }
};

// One line per launch, printed at the first ring-3 entry. tools/qemu/lat-bench.sh
// parses it. Counters taken from kernel-wide totals (lookups, bound, misses,
// serial_bytes) include whatever another CPU did in the same window.
void ReportFirstRing3Entry(u64 pid)
{
    PendingLaunch launch;
    if (!TakePendingLaunch(pid, launch))
        return;
    (void)launch.timing.Switch(LaunchPhase::Other); // charges Enter
    const u64 serial_bytes = arch::SerialBytesWritten() - launch.serial_start;
    LaunchLine line;
    line.Text("[launch] name=\"");
    line.Untrusted(launch.name);
    line.Text("\"");
    line.Number("pid", pid);
    line.Number("total_us", launch.timing.TotalNs() / 1000);
    for (u32 i = 0; i < kLaunchPhaseCount; ++i)
    {
        const auto phase = static_cast<LaunchPhase>(i);
        line.Number(LaunchPhaseName(phase), launch.timing.Ns(phase) / 1000);
    }
    line.Number("dlls", launch.dlls);
    line.Number("bound", launch.slots);
    line.Number("misses", launch.misses);
    line.Number("lookups", launch.lookups);
    line.Number("bytes_read", launch.timing.counters.bytes_read);
    line.Number("bytes_hashed", launch.timing.counters.bytes_hashed);
    line.Number("serial_bytes", serial_bytes);
    line.Text("\n");
    line.text[line.used] = '\0';
    arch::SerialLineGuard guard;
    arch::SerialWrite(line.text);
}

// The bound import slots of one image of a launch (launch-slots=).
void ReportLaunchSlots(const char* program, const char* image, u32 slots, u64 digest)
{
    arch::SerialLineGuard guard;
    arch::SerialWrite("[launch-slots] name=\"");
    arch::SerialWriteUntrusted(program);
    arch::SerialWrite("\" image=\"");
    arch::SerialWriteUntrusted(image);
    arch::SerialWrite("\" slots=");
    arch::SerialWriteHex(slots);
    arch::SerialWrite(" digest=");
    arch::SerialWriteHex(digest);
    arch::SerialWrite("\n");
}

} // namespace

void ConfigureLaunchFromCmdline(const char* cmdline)
{
    using diag::KstatKind;
    (void)diag::KstatRegister(
        "loader", "export_lookups", KstatKind::Counter, [](void*) -> u64 { return PeExportLookupNameCount(); },
        nullptr);
    (void)diag::KstatRegister(
        "loader", "imports_bound", KstatKind::Counter, [](void*) -> u64 { return PeBindTotalsRead().slots; }, nullptr);
    (void)diag::KstatRegister(
        "loader", "imports_missed", KstatKind::Counter, [](void*) -> u64 { return PeBindTotalsRead().misses; },
        nullptr);
    char value[16];
    g_loader_trace = ::duetos::test::SmokeProfileGet() != ::duetos::test::SmokeProfile::None ||
                     (CmdlineGet(cmdline, "launch-trace", value, sizeof(value)) && value[0] == '1');
    g_dll_preload_full = CmdlineGet(cmdline, "dll-preload", value, sizeof(value)) && value[0] == 'f' &&
                         value[1] == 'u' && value[2] == 'l' && value[3] == 'l' && value[4] == '\0';
    if (CmdlineGet(cmdline, "launch-slots", value, sizeof(value)))
        g_launch_slot_dump = value[0] == '2' ? 2 : (value[0] == '1' ? 1 : 0);
    // Slows every launch down on purpose: test kernels only.
    if (kLabBuild && CmdlineGet(cmdline, "launch-delay", value, sizeof(value)))
    {
        for (u32 i = 0; i < kLaunchPhaseCount; ++i)
        {
            const char* want = LaunchPhaseName(static_cast<LaunchPhase>(i));
            u32 k = 0;
            while (want[k] != '\0' && want[k] == value[k])
                ++k;
            if (want[k] == '\0' && value[k] == '\0')
                g_launch_delay_phase = static_cast<LaunchPhase>(i);
        }
    }
}

[[noreturn]] void Ring3UserEntry(void*)
{
    using arch::SerialWrite;
    using arch::SerialWriteHex;

    // TSS.RSP0 + the per-CPU slot the Linux-ABI syscall entry stub reads,
    // published with IRQs masked across the read and both stores (this
    // runs with IF=1 after the trampoline's sti). See sched.h.
    const u64 kstack_top = sched::SchedPublishCurrentKernelStackTop();
    if (kstack_top == 0)
    {
        Panic("core/ring3", "SchedPublishCurrentKernelStackTop returned 0");
    }

    Process* proc = CurrentProcess();
    if (proc == nullptr)
    {
        Panic("core/ring3", "Ring3UserEntry without a Process");
    }
    const u64 code_va = proc->user_code_va;
    // Both SysV and Microsoft x64 ABIs expect rsp % 16 == 8 on
    // function entry — i.e., the caller has already pushed an
    // 8-byte return address before the call. When we iretq
    // into user code, no return address has been pushed, so
    // rsp would be exactly page-aligned (%16 == 0) without
    // this adjustment and any movaps against rsp-relative
    // offsets inside the function prologue would #GP. Bias
    // rsp by -8 once, up front, so the ring-3 entry point
    // sees the same layout it would on a CALL.
    //
    // Linux-ABI tasks override this via proc->user_rsp_init —
    // the loader has pre-populated argc/argv/envp/auxv at the
    // top of the stack page and picked an rsp that lands user
    // _start on `argc` (which satisfies its own 16-alignment
    // requirement without the -8 bias, since the Linux initial
    // stack shape has argc at a 16-aligned boundary).
    const u64 stack_top = (proc->user_rsp_init != 0) ? proc->user_rsp_init : (proc->user_stack_va + mm::kPageSize - 8);

    {
        arch::SerialLineGuard guard;
        SerialWrite("[ring3] task pid=");
        SerialWriteHex(sched::CurrentTaskId());
        SerialWrite(" entering ring 3 rip=");
        SerialWriteHex(code_va);
        SerialWrite(" rsp=");
        SerialWriteHex(stack_top);
        if (proc->user_is_pe32)
            SerialWrite(" mode=pe32");
        if (proc->user_gs_base != 0)
        {
            SerialWrite(" gs_base=");
            SerialWriteHex(proc->user_gs_base);
        }
        SerialWrite("\n");
    }
    ReportFirstRing3Entry(proc->pid);

    if (proc->user_is_pe32)
    {
        // PE32 (i386) task: enter compat mode via the 32-bit user
        // CS (0x3B). FSBASE = TEB VA so fs:[0x18] (Self) /
        // fs:[0x30] (PEB) reads in compat mode hit the TEB page
        // the loader mapped at proc->user_gs_base. Pass via rdx
        // (third arg).
        arch::EnterUserMode32(code_va, stack_top, proc->user_gs_base);
    }
    arch::EnterUserModeWithGs(code_va, stack_top, proc->user_gs_base);
}

namespace
{

constinit bool g_steam_shim_preferred = false;

struct PrimaryUserStackPrepareContext
{
    UserStackRange stack;
    mm::AddressSpaceReservationToken reservation;
    bool start_suspended;
    u64 primary_tid;
};

void PreparePrimaryUserStackTask(sched::Task* task, void* raw_context)
{
    auto* context = static_cast<PrimaryUserStackPrepareContext*>(raw_context);
    KASSERT(task != nullptr && context != nullptr, "proc/spawn", "invalid primary-stack prepare context");
    sched::SchedPrepareOwnedUserStack(task, context->stack, context->reservation);
    if (context->start_suspended)
        sched::SchedPrepareInitialSuspend(task);
    context->primary_tid = sched::TaskId(task);
}

// A process started with SYS_SPAWN / SYS_PROCESS_SPAWN* stays in the cgroup of
// the process that asked for it, as a fork child does. Otherwise one spawn
// leaves pids.max, cpu.max, memory.max and io.max behind. Boot, the shell and
// the service manager spawn from kernel threads: no creator, nothing placed.
// Checked before the image is loaded so a full cgroup costs no load.
bool SpawnCallerCgroupAllowsChild()
{
    const Process* creator = CurrentProcess();
    return creator == nullptr || ::duetos::proc::cgroup::CgroupCanForkPid(static_cast<u32>(creator->pid));
}

// Last step of every spawn path: the child joins its creator's cgroup while
// it is still private, then its first task is published. A refusal consumes
// the caller's Process reference, as a failed task creation does.
sched::TaskCreateResult SpawnPublishPrimaryTask(Process* proc, sched::TaskPrepareFn prepare, void* prepare_context)
{
    using ::duetos::proc::cgroup::CgroupStatus;
    const Process* creator = CurrentProcess();
    const u32 child_pid = static_cast<u32>(proc->pid);
    // NotFound: the creator is in no cgroup, so the child is in none.
    const CgroupStatus joined = creator == nullptr
                                    ? CgroupStatus::NotFound
                                    : ::duetos::proc::cgroup::CgroupForkPid(static_cast<u32>(creator->pid), child_pid);
    if (joined != CgroupStatus::Ok && joined != CgroupStatus::NotFound)
    {
        // GAP: a refusal here is counted in the cgroup table's pids_limit_rejects but not in
        // pids.events "max", which the Linux cgroup layer keeps - revisit when the event
        // counters move into proc/cgroup. No log line: a program can repeat this at will.
        ProcessRelease(proc);
        return sched::TaskCreateResult{false, 0};
    }
    const sched::TaskCreateResult result =
        prepare != nullptr
            ? sched::SchedCreateUserPrepared(&Ring3UserEntry, nullptr, proc->name, proc, prepare, prepare_context)
            : sched::SchedCreateUser(&Ring3UserEntry, nullptr, proc->name, proc);
    // A Private teardown skips the exit hooks, so take the row back here.
    if (!result.created && joined == CgroupStatus::Ok)
        (void)::duetos::proc::cgroup::CgroupDetachPid(child_pid);
    return result;
}

bool WriteUserRangeToAddressSpace(mm::AddressSpace* as, u64 user_va, const u8* src, u64 len)
{
    u64 off = 0;
    while (off < len)
    {
        const u64 cur_va = user_va + off;
        const u64 page_rem = mm::kPageSize - (cur_va & (mm::kPageSize - 1));
        const u64 chunk = (len - off < page_rem) ? (len - off) : page_rem;
        if (!mm::AddressSpaceWriteUserMemory(as, cur_va, src + off, chunk))
            return false;
        off += chunk;
    }
    return true;
}

bool StrStartsWith(const char* s, const char* prefix)
{
    if (s == nullptr || prefix == nullptr)
        return false;
    while (*prefix != '\0')
    {
        if (*s != *prefix)
            return false;
        ++s;
        ++prefix;
    }
    return true;
}

bool ReadResolvedVfsFile(const fs::VfsNode& v, u8** out_buf, u64* out_len, u64 max_bytes)
{
    using fs::VfsBackend;
    if (!fs::VfsNodeIsValid(v) || !fs::VfsNodeIsFile(v))
        return false;
    const u64 sz = fs::VfsNodeSize(v);
    if (sz == 0 || sz > max_bytes)
        return false;
    u8* buf = static_cast<u8*>(mm::KMallocReclaim(sz));
    if (buf == nullptr)
        return false;

    bool ok = false;
    if (v.backend == VfsBackend::Ramfs)
    {
        if (v.ramfs != nullptr && v.ramfs->file_bytes != nullptr)
        {
            for (u64 i = 0; i < sz; ++i)
                buf[i] = v.ramfs->file_bytes[i];
            ok = true;
        }
    }
    else if (v.backend == VfsBackend::Fat32)
    {
        const fs::fat32::Volume* vol = fs::fat32::Fat32Volume(v.fat32_volume_idx);
        if (vol != nullptr)
        {
            ok = (fs::fat32::Fat32ReadFile(vol, &v.fat32_entry, buf, sz) == static_cast<i64>(sz));
        }
    }
    else if (v.backend == VfsBackend::RamVol)
    {
        ok = (fs::RamVolRead(v.ramvol_path, 0, buf, sz) == static_cast<i64>(sz));
    }
    else if (v.backend == VfsBackend::Ext4)
    {
        const fs::ext4::Volume* vol = fs::ext4::Ext4VolumeByHandle(v.ext4_block_handle);
        if (vol != nullptr)
        {
            fs::ext4::InodeInfo info{};
            u64 got = 0;
            // Another disk in the slot since the lookup: not this file.
            if (fs::ext4::Ext4ReadInode(*vol, v.ext4_inode, &info) &&
                fs::ext4::Ext4ReadFile(*vol, info, 0, buf, sz, &got) && got == sz &&
                vol->block_generation == v.expected_block_generation)
            {
                ok = true;
            }
        }
    }
    else if (v.backend == VfsBackend::DuetFs)
    {
        const auto dev =
            fs::duetfs::DeviceForMountHandleForGeneration(v.duetfs_block_handle, v.expected_block_generation);
        if (dev.read != nullptr)
        {
            usize got = 0;
            if (fs::duetfs::duetfs_read_file(&dev, v.duetfs_node_id, 0, buf, static_cast<usize>(sz), &got) ==
                    fs::duetfs::kStatusOk &&
                got == sz)
            {
                ok = true;
            }
        }
    }
    else if (v.backend == VfsBackend::Ntfs)
    {
        const fs::ntfs::Volume* vol = fs::ntfs::NtfsVolumeByHandle(v.ntfs_block_handle);
        u64 got = 0;
        // The record must still hold the file that was looked up.
        if (vol != nullptr &&
            fs::ntfs::NtfsReadByReference(*vol, v.ntfs_mft_reference, v.ntfs_sequence, 0, buf, sz, &got) && got == sz &&
            vol->block_generation == v.expected_block_generation)
        {
            ok = true;
        }
    }
    else if (v.backend == VfsBackend::Exfat)
    {
        ok = (fs::exfat::ExfatReadAtPinned(v.exfat_volume_idx, v.expected_mount_incarnation, &v.exfat_entry, 0, buf,
                                           sz) == static_cast<i64>(sz));
    }

    if (!ok)
    {
        mm::KFree(buf);
        return false;
    }
    *out_buf = buf;
    *out_len = sz;
    return true;
}

} // namespace

// Map the embedded Linux vDSO blob (one page) into `as` at
// `base_va`, copy the blob bytes into the freshly-allocated
// frame, and record both the base and the absolute VA of
// __kernel_rt_sigreturn into `proc`. Returns false on failure
// (frame OOM or AS region table full); proc->linux_vdso_*
// remain zero in that case and the signal-delivery path falls
// back to dropping signals without a restorer, same as before.
//
// The kernel write happens via PhysToVirt — `as` does NOT need
// to be the active AS (it isn't yet; we're still in the spawning
// task's context). The page is mapped R-X user (no write); the
// blob is read-only at runtime.
bool MapLinuxVdso(::duetos::mm::AddressSpace* as, Process* proc, u64 base_va)
{
    using namespace ::duetos::mm;
    namespace vdso_gen = ::duetos::subsystems::linux::vdso::generated;
    using vdso_gen::kBinLinuxVdsoBytes;

    static_assert(sizeof(kBinLinuxVdsoBytes) <= kPageSize, "Linux vDSO blob must fit in one 4 KiB page");

    auto frame_r = AllocateUserFrame();
    if (!frame_r)
        return false;
    const PhysAddr frame = frame_r.value();

    auto* dst = static_cast<u8*>(PhysToVirt(frame));
    for (u64 i = 0; i < kPageSize; ++i)
        dst[i] = 0;
    for (u64 i = 0; i < sizeof(kBinLinuxVdsoBytes); ++i)
        dst[i] = kBinLinuxVdsoBytes[i];

    // vvar data page one page below the image (vdso.S reads it at
    // __ehdr_start - 4096): the kernel-global seqlocked clock page,
    // shared read-only + NX. If it is unavailable a private zero page
    // (mode 0 = "use the syscall") keeps every vDSO entry correct.
    const u64 vvar_va = base_va - kPageSize;
    constexpr u64 kVvarFlags = kPagePresent | kPageUser | kPageNoExecute;
    bool vvar_mapped = AddressSpaceMapSharedUserFrame(as, vvar_va, VvarFrame(), kVvarFlags);
    if (!vvar_mapped)
    {
        auto zero_r = AllocateUserFrame();
        if (zero_r)
        {
            auto* z = static_cast<u8*>(PhysToVirt(zero_r.value()));
            for (u64 i = 0; i < kPageSize; ++i)
                z[i] = 0;
            vvar_mapped = AddressSpaceMapUserPage(as, vvar_va, zero_r.value(), kVvarFlags);
            if (!vvar_mapped)
                FreeFrame(zero_r.value());
        }
    }
    if (!vvar_mapped)
    {
        FreeFrame(frame);
        KLOG_WARN_AV(::duetos::core::LogArea::Loader, "proc/spawn", "vDSO vvar map refused", vvar_va);
        return false;
    }

    // R-X user mapping. No write — the blob is read-only at
    // runtime. No kPageGlobal — per-process mapping.
    const u64 flags = kPagePresent | kPageUser;
    if (!AddressSpaceMapUserPage(as, base_va, frame, flags))
    {
        FreeFrame(frame);
        (void)AddressSpaceUnmapUserPage(as, vvar_va);
        KLOG_WARN_AV(::duetos::core::LogArea::Loader, "proc/spawn", "vDSO map refused", base_va);
        return false;
    }

    proc->linux_vdso_base = base_va;
    proc->linux_vdso_rt_sigreturn_va = base_va + vdso_gen::kOffLinuxVdsoRtSigreturn;
    proc->linux_vdso_clock_gettime_va = base_va + vdso_gen::kOffLinuxVdsoClockGettime;
    proc->linux_vdso_gettimeofday_va = base_va + vdso_gen::kOffLinuxVdsoGettimeofday;
    proc->linux_vdso_time_va = base_va + vdso_gen::kOffLinuxVdsoTime;
    proc->linux_vdso_getcpu_va = base_va + vdso_gen::kOffLinuxVdsoGetcpu;
    return true;
}

bool ReadLinuxElfFile(const fs::RamfsNode* root, const char* path, u8** out_buf, u64* out_len, u64 max_bytes)
{
    if (root == nullptr || path == nullptr || path[0] == '\0' || out_buf == nullptr || out_len == nullptr ||
        max_bytes == 0)
    {
        return false;
    }
    *out_buf = nullptr;
    *out_len = 0;

    const Process* cur_proc = CurrentProcess();
    const bool use_custom_proc_root =
        (cur_proc != nullptr && root == cur_proc->root && ProcessHasCustomVfsRoot(cur_proc));
    const bool use_proc_symlink_resolve =
        use_custom_proc_root || (cur_proc != nullptr && root == cur_proc->root && root == fs::RamfsTrustedRoot() &&
                                 fs::VfsHasGlobalRootOverride());

    char normalized[256]{};
    bool sym_loop = false;
    const bool resolved_sym =
        use_proc_symlink_resolve
            ? fs::VfsResolvePathFollowingSymlinksForProcess(cur_proc, "/", path, normalized, sizeof(normalized), true,
                                                            8, &sym_loop)
            : fs::VfsResolvePathFollowingSymlinks(root, "/", path, normalized, sizeof(normalized), true, 8, &sym_loop);
    if (!resolved_sym || sym_loop)
    {
        if (!fs::VfsCanonicalizePath("/", path, normalized, sizeof(normalized)))
            return false;
    }

    if (use_custom_proc_root)
    {
        const fs::VfsNode jailed = fs::VfsResolveForProcess(cur_proc, normalized, sizeof(normalized));
        return ReadResolvedVfsFile(jailed, out_buf, out_len, max_bytes);
    }

    // Rewrite legacy /fat/<rest> alias to /disk/0/<rest>.
    char candidate[256]{};
    if (StrStartsWith(normalized, "/fat/"))
    {
        const char* prefix = "/disk/0/";
        u64 w = 0;
        for (u64 i = 0; prefix[i] != '\0' && w + 1 < sizeof(candidate); ++i)
            candidate[w++] = prefix[i];
        const char* rest = normalized + 5;
        for (u64 i = 0; rest[i] != '\0' && w + 1 < sizeof(candidate); ++i)
            candidate[w++] = rest[i];
        candidate[w] = '\0';
    }
    else
    {
        u64 w = 0;
        for (u64 i = 0; normalized[i] != '\0' && w + 1 < sizeof(candidate); ++i)
            candidate[w++] = normalized[i];
        candidate[w] = '\0';
    }

    // Primary cross-mount resolve (ramfs, RamVol /tmp & /run, /disk/<idx>, ext4).
    const fs::VfsNode primary = fs::VfsResolve(root, candidate, sizeof(candidate));
    if (ReadResolvedVfsFile(primary, out_buf, out_len, max_bytes))
        return true;

    // Fallback for root-mounted Linux hierarchies stored on FAT32 vol 0
    // (e.g. /lib64/ld-linux-x86-64.so.2, /usr/bin/python3, /bin/busybox)
    // strictly gated on /disk/0 visibility from `root` to preserve jail bounds.
    if (!StrStartsWith(candidate, "/disk/") && fs::VfsMountVisibleFromRoot(root, "/disk/0"))
    {
        char disk_path[256]{};
        const char* prefix = "/disk/0";
        u64 w = 0;
        for (u64 i = 0; prefix[i] != '\0' && w + 1 < sizeof(disk_path); ++i)
            disk_path[w++] = prefix[i];
        if (candidate[0] != '/' && w + 1 < sizeof(disk_path))
            disk_path[w++] = '/';
        for (u64 i = 0; candidate[i] != '\0' && w + 1 < sizeof(disk_path); ++i)
            disk_path[w++] = candidate[i];
        disk_path[w] = '\0';
        const fs::VfsNode disk_node = fs::VfsResolve(root, disk_path, sizeof(disk_path));
        if (ReadResolvedVfsFile(disk_node, out_buf, out_len, max_bytes))
            return true;
    }

    return false;
}

bool LoadLinuxInterpElf(const fs::RamfsNode* root, const char* interp_path, u8** out_buf, u64* out_len)
{
    constexpr u64 kMaxInterpBytes = 8ULL << 20; // 8 MiB ceiling for ld-linux/ld-musl
    if (ReadLinuxElfFile(root, interp_path, out_buf, out_len, kMaxInterpBytes))
        return true;

    // Multiarch fallback locations for Debian/Ubuntu/Alpine sysroots hosted on disk.
    const char* const* fallbacks = nullptr;
    u64 fallback_count = 0;
    if (LinuxInterpFallbacksFor(interp_path, &fallbacks, &fallback_count))
    {
        for (u64 i = 0; i < fallback_count; ++i)
        {
            if (ReadLinuxElfFile(root, fallbacks[i], out_buf, out_len, kMaxInterpBytes))
                return true;
        }
    }
    return false;
}

u64 ComputeNativeStackPagesForBudget(u64 frame_budget)
{
    if (frame_budget >= 64)
        return 4; // 16 KiB for native apps (argv/envp + shell/duet-pkg stack frames)
    return 1;     // 4 KiB for tight sandbox budgets (e.g. kFrameBudgetSandbox = 8)
}

u64 ComputeLinuxStackPagesForBudget(u64 frame_budget)
{
    if (frame_budget >= 512)
        return kElfLinuxStackPages; // 512 KiB for real Linux apps
    if (frame_budget >= 128)
        return 16; // 64 KiB
    if (frame_budget >= 64)
        return 4; // 16 KiB (synfull)
    return 1;     // 4 KiB (tight-budget boot smokes: linux-elf-smoke, synxtest, synfs, synet)
}

u64 ComputeLinuxBrkBase(const ElfLoadResult& r)
{
    constexpr u64 kDefaultStaticBrkBase = 0x0000'0000'1000'0000ULL; // 256 MiB
    constexpr u64 kBrkAlign = 0x0000'0000'0010'0000ULL;             // 1 MiB
    constexpr u64 kUserTopExclusive = ::duetos::mm::kUserVaTopExclusive;
    u64 brk = kDefaultStaticBrkBase;
    if (r.max_vaddr_end != 0 && r.max_vaddr_end < kUserTopExclusive - kBrkAlign)
    {
        const u64 aligned_end = (r.max_vaddr_end + (kBrkAlign - 1)) & ~(kBrkAlign - 1);
        if (r.load_bias != 0 || aligned_end > brk)
            brk = aligned_end;
    }
    return brk;
}

bool PopulateLinuxInitialStack(mm::AddressSpace* as, const ElfLoadResult& r, const char* exec_path,
                               const char* const* argv, u64 argc, const char* const* envp, u64 envc, u64* out_rsp_init)
{
    if (as == nullptr || !r.ok || r.stack_top <= r.stack_va || out_rsp_init == nullptr)
        return false;

    const u64 stack_span = r.stack_top - r.stack_va;
    constexpr u64 kMaxStageCap = 64ULL * 1024;
    const u64 stage_cap = (stack_span < kMaxStageCap) ? stack_span : kMaxStageCap;
    u8* stage = static_cast<u8*>(mm::KMalloc(stage_cap));
    if (stage == nullptr)
        return false;

    ElfLinuxStackSpec spec{};
    spec.stack_va = r.stack_va;
    spec.stack_top = r.stack_top;
    spec.phdr_va = r.phdr_va;
    spec.phentsize = r.phentsize;
    spec.phnum = r.phnum;
    spec.interp_base = r.interp_base;
    spec.main_entry_va = r.main_entry_va;
    spec.clktck = 100;
    // Callers map the vDSO (MapLinuxVdso) before building the stack; only
    // advertise it when the image page is really there.
    if ((mm::AddressSpaceProbePteRaw(as, kLinuxVdsoBaseVa) & mm::kPagePresent) != 0)
        spec.sysinfo_ehdr = kLinuxVdsoBaseVa;
    spec.execfn = exec_path;
    spec.argv = argv;
    spec.argc = argc;
    spec.envp = envp;
    spec.envc = envc;
    RandomFillBytes(spec.random_bytes, sizeof(spec.random_bytes));

    u64 rsp_init = 0;
    u64 bytes_used = 0;
    const bool built = ElfBuildLinuxInitialStack(spec, stage, stage_cap, &rsp_init, &bytes_used);
    bool written = false;
    if (built)
    {
        written = WriteUserRangeToAddressSpace(as, rsp_init, stage + (stage_cap - bytes_used), bytes_used);
    }
    mm::KFree(stage);
    if (!written)
        return false;
    *out_rsp_init = rsp_init;
    return true;
}

bool PopulateNativeInitialStack(mm::AddressSpace* as, const ElfLoadResult& r, const char* const* argv, u64 argc,
                                const char* const* envp, u64 envc, u64* out_rsp_init)
{
    if (as == nullptr || !r.ok || r.stack_top <= r.stack_va || out_rsp_init == nullptr)
        return false;

    const u64 stack_span = r.stack_top - r.stack_va;
    constexpr u64 kMaxStageCap = 16ULL * 1024;
    const u64 stage_cap = (stack_span < kMaxStageCap) ? stack_span : kMaxStageCap;
    u8* stage = static_cast<u8*>(mm::KMalloc(stage_cap));
    if (stage == nullptr)
        return false;

    ElfNativeStackSpec spec{};
    spec.stack_va = r.stack_va;
    spec.stack_top = r.stack_top;
    spec.argv = argv;
    spec.argc = argc;
    spec.envp = envp;
    spec.envc = envc;

    u64 rsp_init = 0;
    u64 bytes_used = 0;
    const bool built = ElfBuildNativeInitialStack(spec, stage, stage_cap, &rsp_init, &bytes_used);
    bool written = false;
    if (built)
    {
        written = WriteUserRangeToAddressSpace(as, rsp_init, stage + (stage_cap - bytes_used), bytes_used);
    }
    mm::KFree(stage);
    if (!written)
        return false;
    *out_rsp_init = rsp_init;
    return true;
}

u64 SpawnElfFile(const char* name, const u8* elf_bytes, u64 elf_len, CapSet caps, const fs::RamfsNode* root,
                 u64 frame_budget, u64 tick_budget)
{
    return SpawnElfFile(name, elf_bytes, elf_len, caps, root, frame_budget, tick_budget, caps);
}

u64 SpawnElfFile(const char* name, const u8* elf_bytes, u64 elf_len, CapSet caps, const fs::RamfsNode* root,
                 u64 frame_budget, u64 tick_budget, CapSet cap_ceiling, SpawnPrepareCallback prepare,
                 void* prepare_context)
{
    return SpawnElfFile(name, elf_bytes, elf_len, caps, root, frame_budget, tick_budget, cap_ceiling,
                        /*exec_path=*/nullptr, /*argv=*/nullptr, /*argc=*/0, /*envp=*/nullptr, /*envc=*/0, prepare,
                        prepare_context);
}

u64 SpawnElfFile(const char* name, const u8* elf_bytes, u64 elf_len, CapSet caps, const fs::RamfsNode* root,
                 u64 frame_budget, u64 tick_budget, CapSet cap_ceiling, const char* exec_path, const char* const* argv,
                 u64 argc, const char* const* envp, u64 envc, SpawnPrepareCallback prepare, void* prepare_context)
{
    using arch::SerialWrite;
    using arch::SerialWriteHex;
    using namespace duetos::mm;

    if (elf_bytes == nullptr || elf_len == 0 || root == nullptr || !SpawnCallerCgroupAllowsChild())
    {
        return 0;
    }
    // Auto-detect Linux-ABI binaries by EI_OSABI == ELFOSABI_LINUX (3)
    // OR the presence of a PT_INTERP dynamic linker segment (most gcc/clang
    // Linux ELFs emit EI_OSABI == ELFOSABI_SYSV (0) with PT_INTERP).
    char interp_probe[kElfInterpPathMax]{};
    if ((elf_len > 7 && elf_bytes[7] == 3) || ElfReadInterp(elf_bytes, elf_len, interp_probe, sizeof(interp_probe)))
    {
        return SpawnElfLinux(name, elf_bytes, elf_len, caps, root, frame_budget, tick_budget, cap_ceiling, exec_path,
                             argv, argc, envp, envc, prepare, prepare_context);
    }
    // Fire the `inspect arm` latch if the operator armed it
    // before spawning. No-op when unarmed; one-shot when armed.
    duetos::debug::InspectOnSpawn(name, elf_bytes, elf_len);
    auto as_r = AddressSpaceCreate(frame_budget);
    AddressSpace* as = as_r.has_value() ? as_r.value() : nullptr;
    if (as == nullptr)
    {
        return 0;
    }
    ElfLoadOptions load_opts{};
    load_opts.stack_pages = ComputeNativeStackPagesForBudget(frame_budget);
    load_opts.image_name = name;
    const ElfLoadResult r = ElfLoadEx(elf_bytes, elf_len, as, load_opts);
    if (!r.ok)
    {
        // ElfLoad may have installed partial mappings; Release
        // walks the AS's user-region table and frees whatever
        // landed.
        AddressSpaceRelease(as);
        return 0;
    }
    Process* proc = ProcessCreate(name, as, caps, root, r.entry_va, r.stack_va, tick_budget, cap_ceiling);
    if (proc == nullptr)
    {
        AddressSpaceRelease(as);
        return 0;
    }

    // Populate SysV AMD64 native initial stack (argc, argv[], NULL, envp[],
    // NULL, strings) so crt0.S delivers real argc/argv/envp to main().
    const char* eff_exec_path = (exec_path != nullptr && exec_path[0] != '\0')
                                    ? exec_path
                                    : ((name != nullptr && name[0] != '\0') ? name : "/native");
    const char* default_argv[1] = {eff_exec_path};
    const char* const* eff_argv = (argc > 0 && argv != nullptr) ? argv : default_argv;
    const u64 eff_argc = (argc > 0 && argv != nullptr) ? argc : 1;

    u64 rsp_init = 0;
    if (!PopulateNativeInitialStack(as, r, eff_argv, eff_argc, envp, envc, &rsp_init))
    {
        ProcessRelease(proc);
        return 0;
    }
    proc->user_rsp_init = rsp_init;

    if (prepare != nullptr && !prepare(proc, prepare_context))
    {
        ProcessRelease(proc);
        return 0;
    }
    {
        arch::SerialLineGuard guard;
        SerialWrite("[ring3] elf spawn name=\"");
        arch::SerialWriteUntrusted(name);
        SerialWrite("\" pid=");
        SerialWriteHex(proc->pid);
        SerialWrite(" entry=");
        SerialWriteHex(r.entry_va);
        SerialWrite(" stack_top=");
        SerialWriteHex(r.stack_top);
        SerialWrite("\n");
    }
    const u64 pid = proc->pid;
    if (SpawnPublishPrimaryTask(proc, nullptr, nullptr) == nullptr)
        return 0;
    return pid;
}

u64 SpawnElfLinux(const char* name, const u8* elf_bytes, u64 elf_len, CapSet caps, const fs::RamfsNode* root,
                  u64 frame_budget, u64 tick_budget)
{
    return SpawnElfLinux(name, elf_bytes, elf_len, caps, root, frame_budget, tick_budget, caps);
}

u64 SpawnElfLinux(const char* name, const u8* elf_bytes, u64 elf_len, CapSet caps, const fs::RamfsNode* root,
                  u64 frame_budget, u64 tick_budget, CapSet cap_ceiling, SpawnPrepareCallback prepare,
                  void* prepare_context)
{
    return SpawnElfLinux(name, elf_bytes, elf_len, caps, root, frame_budget, tick_budget, cap_ceiling,
                         /*exec_path=*/nullptr, /*argv=*/nullptr, /*argc=*/0, /*envp=*/nullptr, /*envc=*/0, prepare,
                         prepare_context);
}

u64 SpawnElfLinux(const char* name, const u8* elf_bytes, u64 elf_len, CapSet caps, const fs::RamfsNode* root,
                  u64 frame_budget, u64 tick_budget, CapSet cap_ceiling, const char* exec_path, const char* const* argv,
                  u64 argc, const char* const* envp, u64 envc, SpawnPrepareCallback prepare, void* prepare_context)
{
    using arch::SerialWrite;
    using arch::SerialWriteHex;
    using namespace duetos::mm;

    if (elf_bytes == nullptr || elf_len == 0 || root == nullptr || !SpawnCallerCgroupAllowsChild())
    {
        return 0;
    }
    duetos::debug::InspectOnSpawn(name, elf_bytes, elf_len);

    // If the ELF requests a dynamic linker (PT_INTERP), load the interpreter
    // image before creating the address space so a missing ld-linux fails
    // early and cleanly.
    char interp_path[kElfInterpPathMax]{};
    u8* interp_buf = nullptr;
    u64 interp_len = 0;
    if (ElfReadInterp(elf_bytes, elf_len, interp_path, sizeof(interp_path)))
    {
        if (!LoadLinuxInterpElf(root, interp_path, &interp_buf, &interp_len))
        {
            KLOG_WARN_S("proc/spawn", "linux ELF PT_INTERP not found", "interp", interp_path);
            return 0;
        }
    }

    auto as_r = AddressSpaceCreate(frame_budget);
    AddressSpace* as = as_r.has_value() ? as_r.value() : nullptr;
    if (as == nullptr)
    {
        if (interp_buf != nullptr)
            KFree(interp_buf);
        return 0;
    }

    ElfLoadOptions load_opts{};
    load_opts.stack_pages = ComputeLinuxStackPagesForBudget(frame_budget);
    load_opts.pie_base = kElfPieDefaultBase;
    load_opts.interp_bytes = interp_buf;
    load_opts.interp_len = interp_len;
    load_opts.interp_base = kElfInterpDefaultBase;
    load_opts.image_name = name;
    load_opts.interp_name = interp_path;

    const ElfLoadResult r = ElfLoadEx(elf_bytes, elf_len, as, load_opts);
    if (interp_buf != nullptr)
        KFree(interp_buf);
    if (!r.ok)
    {
        AddressSpaceRelease(as);
        return 0;
    }
    Process* proc = ProcessCreate(name, as, caps, root, r.entry_va, r.stack_va, tick_budget, cap_ceiling);
    if (proc == nullptr)
    {
        AddressSpaceRelease(as);
        return 0;
    }

    // Flip the ABI flavor + seed Linux heap/mmap anchors.
    proc->abi_flavor = kAbiLinux;
    proc->linux_brk_base = ComputeLinuxBrkBase(r);
    proc->linux_brk_current = proc->linux_brk_base;
    proc->linux_mmap_cursor = 0x0000'7000'0000'0000ull;

    // Populate linux_task_name from basename of exec_path (or name).
    const char* task_label = (exec_path != nullptr && exec_path[0] != '\0') ? exec_path : name;
    if (task_label != nullptr)
    {
        const char* base = task_label;
        for (const char* q = task_label; *q != '\0'; ++q)
        {
            if (*q == '/' && q[1] != '\0')
                base = q + 1;
        }
        u64 w = 0;
        while (w + 1 < Process::kLinuxTaskNameCap && base[w] != '\0')
        {
            proc->linux_task_name[w] = base[w];
            ++w;
        }
        proc->linux_task_name[w] = '\0';
    }

    if (!MapLinuxVdso(as, proc, kLinuxVdsoBaseVa))
    {
        // Frame OOM during vDSO mapping is non-fatal — the process
        // still launches, signal delivery still works for tasks
        // that supply SA_RESTORER. Log the miss so an operator can
        // spot a tight-budget regression.
        KLOG_WARN("ring3", "linux: vdso mapping failed (frame budget?)");
    }

    // Populate full SysV AMD64 initial stack (argc, argv[], NULL, envp[],
    // NULL, auxv: AT_PHDR..AT_EXECFN, AT_NULL, AT_RANDOM).
    const char* eff_exec_path = (exec_path != nullptr && exec_path[0] != '\0')
                                    ? exec_path
                                    : ((name != nullptr && name[0] != '\0') ? name : "/linux");
    const char* default_argv[1] = {eff_exec_path};
    const char* const* eff_argv = (argc > 0 && argv != nullptr) ? argv : default_argv;
    const u64 eff_argc = (argc > 0 && argv != nullptr) ? argc : 1;

    static constexpr const char* kDefaultLinuxEnvp[] = {
        "PATH=/usr/local/bin:/usr/bin:/bin",
        "HOME=/root",
        "TERM=xterm-256color",
        "LANG=C.UTF-8",
    };
    const char* const* eff_envp = envp;
    u64 eff_envc = envc;
    if (envp == nullptr && envc == 0 && frame_budget >= 128)
    {
        eff_envp = kDefaultLinuxEnvp;
        eff_envc = sizeof(kDefaultLinuxEnvp) / sizeof(kDefaultLinuxEnvp[0]);
    }

    u64 rsp_init = 0;
    if (!PopulateLinuxInitialStack(as, r, eff_exec_path, eff_argv, eff_argc, eff_envp, eff_envc, &rsp_init))
    {
        ProcessRelease(proc);
        return 0;
    }
    proc->user_rsp_init = rsp_init;

    if (prepare != nullptr && !prepare(proc, prepare_context))
    {
        ProcessRelease(proc);
        return 0;
    }

    {
        arch::SerialLineGuard guard;
        SerialWrite("[ring3] linux elf spawn name=\"");
        arch::SerialWriteUntrusted(name);
        SerialWrite("\" pid=");
        SerialWriteHex(proc->pid);
        SerialWrite(" entry=");
        SerialWriteHex(r.entry_va);
        SerialWrite(" stack_top=");
        SerialWriteHex(r.stack_top);
        if (r.interp_base != 0)
        {
            SerialWrite(" interp_base=");
            SerialWriteHex(r.interp_base);
        }
        SerialWrite("\n");
    }
    const u64 pid = proc->pid;
    if (SpawnPublishPrimaryTask(proc, nullptr, nullptr) == nullptr)
        return 0;
    return pid;
}


// PE64 preload table -- the authoritative list of the built-in 64-bit
// DLLs. `essential` rows are mapped into every PE with imports, the rest
// when something needs them (dll_preload_policy.h). Adding a new DLL is
// a one-line append once the blob is embedded via CMake. Exposed via
// spawn.h so ramfs /lib/ population stays in sync automatically.
const PreloadEntry kPreloadTable[] = {
    // customdll{,2}.dll: fixtures for ring3-customdll-test and
    // ring3-module-smoke; nothing else imports them.
    {"customdll.dll", fs::generated::kBinCustomDllBytes, fs::generated::kBinCustomDllBytes_len,
     /*essential=*/false},
    {"customdll2.dll", fs::generated::kBinCustomDll2Bytes, fs::generated::kBinCustomDll2Bytes_len,
     /*essential=*/false},
    // kernel32.dll — 32 exports covering process/thread
    // identity, pseudo-handles, last-error, terminators,
    // safe-ignore shims, GetStdHandle, Sleep /
    // SwitchToThread / GetTickCount(64), and the full
    // Interlocked* family (32 + 64-bit). The via-DLL path in
    // ResolveImports matches kernel32.dll BEFORE falling
    // through to the hand-assembled stubs page. Stubs stay
    // as dead-code fallback; sweep later.
    {"kernel32.dll", fs::generated::kBinKernel32DllBytes, fs::generated::kBinKernel32DllBytes_len,
     /*essential=*/true},
    // vcruntime140.dll — memset / memcpy / memmove. Every
    // MSVC-built PE calls these for struct copy / zero-init
    // / CRT startup. The via-DLL path now fires for each.
    {"vcruntime140.dll", fs::generated::kBinVcruntime140DllBytes, fs::generated::kBinVcruntime140DllBytes_len,
     /*essential=*/true},
    // msvcrt.dll — string intrinsics
    // (strlen / strcmp / strcpy / strchr + wide variants).
    // Retires the corresponding flat stubs.
    {"msvcrt.dll", fs::generated::kBinMsvcrtDllBytes, fs::generated::kBinMsvcrtDllBytes_len,
     /*essential=*/true},
    // ucrtbase.dll — UCRT runtime: heap
    // (malloc/free/calloc/realloc/_aligned_*), terminators
    // (exit/_exit), CRT startup shims (_initterm,
    // _set_app_type, ...), string intrinsics. Retires the
    // corresponding flat stubs.
    {"ucrtbase.dll", fs::generated::kBinUcrtbaseDllBytes, fs::generated::kBinUcrtbaseDllBytes_len,
     /*essential=*/true},
    // ntdll.dll — Nt* / Zw* / Rtl* / Ldr* / __chkstk.
    // 108 exports. Retires the prior ntdll flat stubs.
    // Zw* are same-DLL forwarders to Nt*;
    // STATUS_NOT_IMPLEMENTED aliases centralise on
    // NtReturnNotImpl.
    {"ntdll.dll", fs::generated::kBinNtdllDllBytes, fs::generated::kBinNtdllDllBytes_len,
     /*essential=*/true},
    // dbghelp.dll — 11 Sym* / StackWalk / MiniDumpWriteDump
    // no-ops. Callers check returns; v0 has no PDB parser
    // or stack walker.
    {"dbghelp.dll", fs::generated::kBinDbghelpDllBytes, fs::generated::kBinDbghelpDllBytes_len,
     /*essential=*/true},
    // msvcp140.dll — 17 C++ std:: throw helpers + ostream
    // stubs via mangled-name .def aliases. Throw paths
    // terminate with SYS_EXIT(3).
    {"msvcp140.dll", fs::generated::kBinMsvcp140DllBytes, fs::generated::kBinMsvcp140DllBytes_len,
     /*essential=*/true},
    // kernelbase.dll — pure forwarders to kernel32.dll
    // (44 entries). Resolved at IAT-patch time via the
    // forwarder chaser.
    {"kernelbase.dll", fs::generated::kBinKernelbaseDllBytes, fs::generated::kBinKernelbaseDllBytes_len,
     /*essential=*/true},
    // advapi32.dll — Reg* (not-found),
    // token/privilege (success), GetUserName* (constant),
    // SystemFunction036 (deterministic RNG). 25 exports.
    {"advapi32.dll", fs::generated::kBinAdvapi32DllBytes, fs::generated::kBinAdvapi32DllBytes_len,
     /*essential=*/true},
    // Small stub DLLs for misc support surface. Most
    // return "not found" / success sentinels;
    // CoTaskMem* + SysAllocString alias the process heap.
    {"shlwapi.dll", fs::generated::kBinShlwapiDllBytes, fs::generated::kBinShlwapiDllBytes_len,
     /*essential=*/true},
    {"shell32.dll", fs::generated::kBinShell32DllBytes, fs::generated::kBinShell32DllBytes_len,
     /*essential=*/true},
    {"ole32.dll", fs::generated::kBinOle32DllBytes, fs::generated::kBinOle32DllBytes_len,
     /*essential=*/true},
    {"oleaut32.dll", fs::generated::kBinOleaut32DllBytes, fs::generated::kBinOleaut32DllBytes_len,
     /*essential=*/false},
    // winmm.dll — perf-counter / GetTickCount routes for
    // hello-winapi's [perf-counter] required-signature line.
    {"winmm.dll", fs::generated::kBinWinmmDllBytes, fs::generated::kBinWinmmDllBytes_len,
     /*essential=*/true},
    {"bcrypt.dll", fs::generated::kBinBcryptDllBytes, fs::generated::kBinBcryptDllBytes_len,
     /*essential=*/true},
    {"bcryptprimitives.dll", fs::generated::kBinBcryptprimitivesDllBytes,
     fs::generated::kBinBcryptprimitivesDllBytes_len, /*essential=*/false},
    {"psapi.dll", fs::generated::kBinPsapiDllBytes, fs::generated::kBinPsapiDllBytes_len,
     /*essential=*/true},
    // DirectX v0 — d3d9/d3d11/d3d12/dxgi all carry real
    // COM-vtable implementations of the Clear-and-Present
    // pipeline (see userland/libs/d3d*/). Marked essential so
    // the d3d{9,11,12}_smoke + dxgi_smoke PEs find their
    // exports under the preload trim. SYS_GFX_TRACE
    // counters tick from inside each Present.
    {"d3d9.dll", fs::generated::kBinD3d9DllBytes, fs::generated::kBinD3d9DllBytes_len,
     /*essential=*/true},
    {"d3d11.dll", fs::generated::kBinD3d11DllBytes, fs::generated::kBinD3d11DllBytes_len,
     /*essential=*/true},
    {"d3d12.dll", fs::generated::kBinD3d12DllBytes, fs::generated::kBinD3d12DllBytes_len,
     /*essential=*/true},
    {"dxgi.dll", fs::generated::kBinDxgiDllBytes, fs::generated::kBinDxgiDllBytes_len,
     /*essential=*/true},
    {"d3dcompiler.dll", fs::generated::kBinD3dcompilerDllBytes, fs::generated::kBinD3dcompilerDllBytes_len,
     /*essential=*/false},
    // vulkan-1.dll — Win32 PE library that any Vulkan-using
    // game / app imports. Thunks to the in-kernel ICD via
    // SYS_VK_CALL (syscall 211). v0 only covers the lifecycle
    // subset; binders that need buffer / image / submit will
    // see VK_ERROR_INITIALIZATION_FAILED until the follow-on
    // slice extends the op-code dispatch. Marked non-
    // essential — most boots don't spawn a Vulkan PE.
    {"vulkan-1.dll", fs::generated::kBinVulkan_1DllBytes, fs::generated::kBinVulkan_1DllBytes_len,
     /*essential=*/false},
    {"user32.dll", fs::generated::kBinUser32DllBytes, fs::generated::kBinUser32DllBytes_len,
     /*essential=*/true},
    {"gdi32.dll", fs::generated::kBinGdi32DllBytes, fs::generated::kBinGdi32DllBytes_len,
     /*essential=*/true},
    // Networking / crypto / common UI / version / setup.
    // ws2_32 is essential because mini_browser.exe imports it
    // and we exercise WSAStartup / gethostbyname / socket /
    // connect / send / recv / closesocket / WSACleanup as a
    // live HTTP probe to www.google.com.
    {"ws2_32.dll", fs::generated::kBinWs2_32DllBytes, fs::generated::kBinWs2_32DllBytes_len,
     /*essential=*/true},
    {"wininet.dll", fs::generated::kBinWininetDllBytes, fs::generated::kBinWininetDllBytes_len,
     /*essential=*/true},
    {"winhttp.dll", fs::generated::kBinWinhttpDllBytes, fs::generated::kBinWinhttpDllBytes_len,
     /*essential=*/true},
    {"crypt32.dll", fs::generated::kBinCrypt32DllBytes, fs::generated::kBinCrypt32DllBytes_len,
     /*essential=*/false},
    {"comctl32.dll", fs::generated::kBinComctl32DllBytes, fs::generated::kBinComctl32DllBytes_len,
     /*essential=*/false},
    {"comdlg32.dll", fs::generated::kBinComdlg32DllBytes, fs::generated::kBinComdlg32DllBytes_len,
     /*essential=*/false},
    {"version.dll", fs::generated::kBinVersionDllBytes, fs::generated::kBinVersionDllBytes_len,
     /*essential=*/true},
    {"setupapi.dll", fs::generated::kBinSetupapiDllBytes, fs::generated::kBinSetupapiDllBytes_len,
     /*essential=*/true},
    // Six more support DLLs — IP helper, user env,
    // terminal services, DWM, theming, SSPI.
    {"iphlpapi.dll", fs::generated::kBinIphlpapiDllBytes, fs::generated::kBinIphlpapiDllBytes_len,
     /*essential=*/true},
    {"userenv.dll", fs::generated::kBinUserenvDllBytes, fs::generated::kBinUserenvDllBytes_len,
     /*essential=*/true},
    {"wtsapi32.dll", fs::generated::kBinWtsapi32DllBytes, fs::generated::kBinWtsapi32DllBytes_len,
     /*essential=*/true},
    {"dwmapi.dll", fs::generated::kBinDwmapiDllBytes, fs::generated::kBinDwmapiDllBytes_len,
     /*essential=*/true},
    {"uxtheme.dll", fs::generated::kBinUxthemeDllBytes, fs::generated::kBinUxthemeDllBytes_len,
     /*essential=*/true},
    {"secur32.dll", fs::generated::kBinSecur32DllBytes, fs::generated::kBinSecur32DllBytes_len,
     /*essential=*/false},
    {"mpr.dll", fs::generated::kBinMprDllBytes, fs::generated::kBinMprDllBytes_len,
     /*essential=*/false},
    {"riched32.dll", fs::generated::kBinRiched32DllBytes, fs::generated::kBinRiched32DllBytes_len,
     /*essential=*/false},
    // DirectX peripheral DLLs v0 — input/audio/2D-blit/Direct2D/
    // DirectWrite. Marked essential so the matching smoke PEs find
    // their exports under the preload trim.
    {"dinput8.dll", fs::generated::kBinDinput8DllBytes, fs::generated::kBinDinput8DllBytes_len,
     /*essential=*/true},
    {"xinput1_4.dll", fs::generated::kBinXinput1_4DllBytes, fs::generated::kBinXinput1_4DllBytes_len,
     /*essential=*/true},
    {"xaudio2_8.dll", fs::generated::kBinXaudio2_8DllBytes, fs::generated::kBinXaudio2_8DllBytes_len,
     /*essential=*/true},
    {"dsound.dll", fs::generated::kBinDsoundDllBytes, fs::generated::kBinDsoundDllBytes_len,
     /*essential=*/true},
    {"ddraw.dll", fs::generated::kBinDdrawDllBytes, fs::generated::kBinDdrawDllBytes_len,
     /*essential=*/true},
    {"d2d1.dll", fs::generated::kBinD2d1DllBytes, fs::generated::kBinD2d1DllBytes_len,
     /*essential=*/true},
    {"dwrite.dll", fs::generated::kBinDwriteDllBytes, fs::generated::kBinDwriteDllBytes_len,
     /*essential=*/true},
    // Real-world Win32 app & game support DLLs (OpenGL/WGL, HID, IME, GDI+,
    // MSImg, Power, XInput 1.3, LDAP, FaultRep). Marked non-essential so boot
    // smokes stay lean; loaded on demand when imported by the EXE or any SxS DLL.
    {"opengl32.dll", fs::generated::kBinOpengl32DllBytes, fs::generated::kBinOpengl32DllBytes_len,
     /*essential=*/false},
    {"hid.dll", fs::generated::kBinHidDllBytes, fs::generated::kBinHidDllBytes_len,
     /*essential=*/false},
    {"imm32.dll", fs::generated::kBinImm32DllBytes, fs::generated::kBinImm32DllBytes_len,
     /*essential=*/false},
    {"msimg32.dll", fs::generated::kBinMsimg32DllBytes, fs::generated::kBinMsimg32DllBytes_len,
     /*essential=*/false},
    {"powrprof.dll", fs::generated::kBinPowrprofDllBytes, fs::generated::kBinPowrprofDllBytes_len,
     /*essential=*/false},
    {"xinput1_3.dll", fs::generated::kBinXinput1_3DllBytes, fs::generated::kBinXinput1_3DllBytes_len,
     /*essential=*/false},
    {"gdiplus.dll", fs::generated::kBinGdiplusDllBytes, fs::generated::kBinGdiplusDllBytes_len,
     /*essential=*/false},
    {"wldap32.dll", fs::generated::kBinWldap32DllBytes, fs::generated::kBinWldap32DllBytes_len,
     /*essential=*/false},
    {"faultrep.dll", fs::generated::kBinFaultrepDllBytes, fs::generated::kBinFaultrepDllBytes_len,
     /*essential=*/false},
    {"vcruntime140_1.dll", fs::generated::kBinVcruntime140_1DllBytes, fs::generated::kBinVcruntime140_1DllBytes_len,
     /*essential=*/false},
    {"rpcrt4.dll", fs::generated::kBinRpcrt4DllBytes, fs::generated::kBinRpcrt4DllBytes_len,
     /*essential=*/false},
    {"d3dcompiler_47.dll", fs::generated::kBinD3dcompiler47DllBytes, fs::generated::kBinD3dcompiler47DllBytes_len,
     /*essential=*/false},
    // comtest.dll: in-proc COM server for com3_smoke (CLSID_ComTest in ole32
    // CLSID-to-DLL table). Demand-loaded by LoadLibrary: no other PE imports it.
    {"comtest.dll", fs::generated::kBinComtestDllBytes, fs::generated::kBinComtestDllBytes_len,
     /*essential=*/false},
    {"mmdevapi.dll", fs::generated::kBinMmdevapiDllBytes, fs::generated::kBinMmdevapiDllBytes_len,
     /*essential=*/false},
    {"dnsapi.dll", fs::generated::kBinDnsapiDllBytes, fs::generated::kBinDnsapiDllBytes_len,
     /*essential=*/false},
    // Wave-5 engine support DLLs (Godot 4 DPI scaling, multimedia thread class,
    // UI Automation accessibility). Demand-loaded when imported directly or via
    // api-ms-win-shcore-scaling-l1*.
    {"shcore.dll", fs::generated::kBinShcoreDllBytes, fs::generated::kBinShcoreDllBytes_len,
     /*essential=*/false},
    {"msi.dll", fs::generated::kBinMsiDllBytes, fs::generated::kBinMsiDllBytes_len,
     /*essential=*/false},
    {"avrt.dll", fs::generated::kBinAvrtDllBytes, fs::generated::kBinAvrtDllBytes_len,
     /*essential=*/false},
    {"uiautomationcore.dll", fs::generated::kBinUiautomationcoreDllBytes,
     fs::generated::kBinUiautomationcoreDllBytes_len, /*essential=*/false},
    // Clean-room offline Steamworks shim (PE64). Marked non-essential and
    // governed by SteamShimPreferred() (`steam_shim=1`): skipped before SxS by
    // default (fallback-only if imported and absent on disk), or eagerly
    // preloaded before SxS when `steam_shim=1` is set on the kernel cmdline.
    {"steam_api64.dll", fs::generated::kBinSteamApi64DllBytes, fs::generated::kBinSteamApi64DllBytes_len,
     /*essential=*/false},
};
const u64 kPreloadTableCount = sizeof(kPreloadTable) / sizeof(kPreloadTable[0]);

// 32-bit (PE32) preload set — the companion DLLs, each mapped at
// the same ImageBase it was built with (low 4 GiB).
const PreloadEntry kPreloadTablePe32[] = {
    {"kernel32.dll", fs::generated::kBinKernel32_32DllBytes, fs::generated::kBinKernel32_32DllBytes_len,
     /*essential=*/true},
    {"msvcrt.dll", fs::generated::kBinMsvcrt_32DllBytes, fs::generated::kBinMsvcrt_32DllBytes_len,
     /*essential=*/true},
    {"user32.dll", fs::generated::kBinUser32_32DllBytes, fs::generated::kBinUser32_32DllBytes_len,
     /*essential=*/true},
    {"gdi32.dll", fs::generated::kBinGdi32_32DllBytes, fs::generated::kBinGdi32_32DllBytes_len,
     /*essential=*/true},
    /* All PE32 system companions marked essential so PE32 IAT & api-ms-win-*
     * resolution always sees the full 32-bit surface. */
    {"advapi32.dll", fs::generated::kBinAdvapi32_32DllBytes, fs::generated::kBinAdvapi32_32DllBytes_len,
     /*essential=*/true},
    {"comctl32.dll", fs::generated::kBinComctl32_32DllBytes, fs::generated::kBinComctl32_32DllBytes_len,
     /*essential=*/true},
    {"comdlg32.dll", fs::generated::kBinComdlg32_32DllBytes, fs::generated::kBinComdlg32_32DllBytes_len,
     /*essential=*/true},
    {"crypt32.dll", fs::generated::kBinCrypt32_32DllBytes, fs::generated::kBinCrypt32_32DllBytes_len,
     /*essential=*/true},
    {"iphlpapi.dll", fs::generated::kBinIphlpapi_32DllBytes, fs::generated::kBinIphlpapi_32DllBytes_len,
     /*essential=*/true},
    {"shell32.dll", fs::generated::kBinShell32_32DllBytes, fs::generated::kBinShell32_32DllBytes_len,
     /*essential=*/true},
    {"shlwapi.dll", fs::generated::kBinShlwapi_32DllBytes, fs::generated::kBinShlwapi_32DllBytes_len,
     /*essential=*/true},
    {"ws2_32.dll", fs::generated::kBinWs2_32_32DllBytes, fs::generated::kBinWs2_32_32DllBytes_len,
     /*essential=*/true},
    {"bcrypt.dll", fs::generated::kBinBcrypt_32DllBytes, fs::generated::kBinBcrypt_32DllBytes_len,
     /*essential=*/true},
    {"ntdll.dll", fs::generated::kBinNtdll_32DllBytes, fs::generated::kBinNtdll_32DllBytes_len,
     /*essential=*/true},
    {"vcruntime140.dll", fs::generated::kBinVcruntime140_32DllBytes, fs::generated::kBinVcruntime140_32DllBytes_len,
     /*essential=*/true},
    {"ole32.dll", fs::generated::kBinOle32_32DllBytes, fs::generated::kBinOle32_32DllBytes_len,
     /*essential=*/true},
    {"winmm.dll", fs::generated::kBinWinmm_32DllBytes, fs::generated::kBinWinmm_32DllBytes_len,
     /*essential=*/true},
    {"version.dll", fs::generated::kBinVersion_32DllBytes, fs::generated::kBinVersion_32DllBytes_len,
     /*essential=*/true},
    {"opengl32.dll", fs::generated::kBinOpengl32_32DllBytes, fs::generated::kBinOpengl32_32DllBytes_len,
     /*essential=*/true},
    {"ucrtbase.dll", fs::generated::kBinUcrtbase_32DllBytes, fs::generated::kBinUcrtbase_32DllBytes_len,
     /*essential=*/true},
    {"imm32.dll", fs::generated::kBinImm32_32DllBytes, fs::generated::kBinImm32_32DllBytes_len,
     /*essential=*/true},
    {"wininet.dll", fs::generated::kBinWininet_32DllBytes, fs::generated::kBinWininet_32DllBytes_len,
     /*essential=*/true},
    // DCOM transport for ole32.dll (string bindings, NDR, ncacn_ip_tcp).
    // Essential because the 32-bit LoadLibrary only finds mapped DLLs, so a
    // row left out here would be out of reach for the life of the process.
    {"rpcrt4.dll", fs::generated::kBinRpcrt4_32DllBytes, fs::generated::kBinRpcrt4_32DllBytes_len,
     /*essential=*/true},
    // Clean-room offline Steamworks shim (PE32). Same `steam_shim=1` policy
    // as PE64 `steam_api64.dll` above.
    {"steam_api.dll", fs::generated::kBinSteamApi_32DllBytes, fs::generated::kBinSteamApi_32DllBytes_len,
     /*essential=*/false},
};
const u64 kPreloadTablePe32Count = sizeof(kPreloadTablePe32) / sizeof(kPreloadTablePe32[0]);

void SetSteamShimPreferred(bool enabled)
{
    __atomic_store_n(&g_steam_shim_preferred, enabled, __ATOMIC_RELEASE);
}

bool SteamShimPreferred()
{
    return __atomic_load_n(&g_steam_shim_preferred, __ATOMIC_ACQUIRE);
}

// PE twin of SpawnElfFile. Parses a PE/COFF image with the
// v0 loader, maps its sections + a stack page into a fresh
// AddressSpace, and enqueues a ring-3 task to enter it. The
// process-level glue (Process / Ring3UserEntry / EnterUserMode)
// does NOT care whether the image came from an ELF or a PE —
// once the entry_va + stack_top are set, the ring-3 transition
// is identical.
namespace
{

u64 SpawnPeCommon(const char* name, const u8* pe_bytes, u64 pe_len, const PeByteSource* stream_src, CapSet caps,
                  const fs::RamfsNode* root, u64 frame_budget, u64 tick_budget, CapSet cap_ceiling, u32 origin_volume,
                  const char* origin_path, u64 origin_incarnation, SpawnPrepareCallback prepare, void* prepare_context,
                  const char* cmdline, u64* out_primary_tid, LaunchTiming& timing)
{
    using arch::SerialWrite;
    using arch::SerialWriteHex;
    using namespace duetos::mm;

    const bool streaming = (stream_src != nullptr);
    const u64 total_file_len = streaming ? stream_src->file_len : pe_len;
    if (pe_bytes == nullptr || pe_len == 0 || root == nullptr || total_file_len < pe_len ||
        !SpawnCallerCgroupAllowsChild())
    {
        return 0;
    }

    // Phase breadcrumbs for the intermittent CI boot-wedge (seen on
    // bad runner instances: a smoke boot hangs inside SpawnPeFile
    // before the `[ring3] pe spawn name=...` line below, serial goes
    // silent, the job hits the 480s wall). SpawnPeFile has three heavy
    // phases — AddressSpaceCreate, the ~44-DLL preload, and PeLoad —
    // and until now nothing marked which one we were in, so a wedge
    // log just stopped with no locus. These emit one line per phase so
    // the LAST breadcrumb before silence pins the hung phase. Gated to
    // an active smoke profile: the wedge only reproduces under
    // `smoke=<profile>` (CI), and gating keeps the bare-metal full boot
    // (profile=None, ~12 PE spawns) quiet. SerialLineGuard keeps each
    // multi-call line atomic against concurrent writers.
    const auto spawn_trace = [&](const char* step)
    {
        if (::duetos::test::SmokeProfileGet() == ::duetos::test::SmokeProfile::None)
        {
            return;
        }
        arch::SerialLineGuard line;
        SerialWrite("[ring3] spawn-trace name=\"");
        arch::SerialWriteUntrusted(name);
        SerialWrite("\" step=");
        SerialWrite(step);
        SerialWrite("\n");
    };
    const u64 serial_start = arch::SerialBytesWritten();
    const u64 lookups_start = PeExportLookupNameCount();
    const PeBindTotals bind_start = PeBindTotalsRead();
    spawn_trace("begin");

    duetos::debug::InspectOnSpawn(name, pe_bytes, pe_len);
    // Diagnostic pre-pass — sections, imports, relocs, TLS. Skip
    // under a hypervisor and under streaming mode (which holds only
    // the <= 64 KiB header prefix rather than a full contiguous buffer).
    static constinit u32 s_pe_reports = 0;
    if (!streaming && !::duetos::arch::IsEmulator() && s_pe_reports < 3)
    {
        ++s_pe_reports;
        {
            arch::SerialLineGuard guard;
            SerialWrite("[ring3] pe report name=\"");
            arch::SerialWriteUntrusted(name);
            SerialWrite("\"\n");
        }
        PeReport(pe_bytes, pe_len);
    }

    // PeLoad handles both Ok and ImportsPresent (the latter
    // by walking the IAT and patching via the Win32 stub
    // table). Any other non-Ok status is fatal — log and
    // bail. For ImportsPresent we don't bail here; PeLoad may
    // still fail if a specific import isn't in the stub
    // table, at which point ok=false and we fall through to
    // the generic "load failed" cleanup below.
    const PeStatus vs = streaming ? PeStreamValidate(pe_bytes, pe_len, total_file_len) : PeValidate(pe_bytes, pe_len);
    if (vs != PeStatus::Ok && vs != PeStatus::ImportsPresent && vs != PeStatus::TlsPresent)
    {
        {
            arch::SerialLineGuard guard;
            SerialWrite("[ring3] pe reject name=\"");
            arch::SerialWriteUntrusted(name);
            SerialWrite("\" reason=");
            SerialWrite(PeStatusName(vs));
            SerialWrite("\n");
            if (vs == PeStatus::ManagedClrImage)
                SerialWrite("[ring3] managed .NET image (CLR header, directory 14): no CLR is hosted\n");
        }
        return 0;
    }
    // Bitness probe: drives the preload-set pick below. PE32 (i386)
    // images get the i386 DLL set; PE32+ images get the 64-bit preload list.
    const bool pe_is_pe32 = streaming ? duetos::core::PeStreamIsPe32(pe_bytes, pe_len, total_file_len)
                                      : duetos::core::PeIsPe32(pe_bytes, pe_len);
    const bool has_imports = vs == PeStatus::ImportsPresent; // ordinary or delay imports
    // Where this image came from, if anywhere. Callers that spawn an
    // embedded blob pass no origin and `sxs_src.valid` stays false —
    // no side-by-side search happens for them. Derived once here and
    // copied onto the Process below so the runtime LoadLibraryW path
    // searches the same directory the import binder did.
    ::duetos::loader::SxsSource sxs_src{};
    (void)::duetos::loader::SxsSourceFromPath(origin_volume, origin_path, &sxs_src);
    sxs_src.mount_incarnation = origin_incarnation;
    auto as_r = AddressSpaceCreate(frame_budget);
    AddressSpace* as = as_r.has_value() ? as_r.value() : nullptr;
    if (as == nullptr)
    {
        return 0;
    }
    spawn_trace("as-ok");
    // Per-process ASLR: pick a 64 KiB-aligned delta in [0, 64 MiB).
    // 10 bits of entropy × 64 KiB = 1024 possible positions. Kept
    // modest so the shifted ImageBase can't collide with the
    // fixed-VA subsystem regions (win32 heap at 0x50000000, stubs
    // at 0x60000000, proc-env at 0x65000000, TEB at 0x70000000,
    // stack ending at 0x80000000). A PE's preferred base is
    // typically 0x140000000 — well above those — so adding up to
    // ~64 MiB keeps us safely in the 0x140000000..0x144000000
    // band.
    //
    // ASLR is gated on IMAGE_DLL_CHARACTERISTICS_DYNAMIC_BASE
    // (Win32 PEs without `/DYNAMICBASE` load at their preferred
    // base — the assumption being that they may have hard-coded
    // addresses they expect to find populated). PEs built with
    // modern MSVC defaults all set this flag.
    const bool dynamic_base = streaming ? duetos::core::PeStreamIsDynamicBase(pe_bytes, pe_len, total_file_len)
                                        : duetos::core::PeIsDynamicBase(pe_bytes, pe_len);
    const u64 entropy = duetos::core::RandomU64();
    const u64 aslr_delta = dynamic_base ? (entropy & 0x3FF) * (64ULL * 1024) : 0ULL;
    const u64 pe_pref_base = streaming ? duetos::core::PeStreamPreferredBaseOf(pe_bytes, pe_len, total_file_len)
                                       : duetos::core::PePreferredBaseOf(pe_bytes, pe_len);
    const u64 pe_img_size = streaming ? duetos::core::PeStreamImageSizeOf(pe_bytes, pe_len, total_file_len)
                                      : duetos::core::PeImageSizeOf(pe_bytes, pe_len);
    const u64 pe_base_va = (pe_pref_base != 0) ? (pe_pref_base + aslr_delta) : 0ULL;

    // When streaming a large PE, collect its imported DLL names once via
    // PeStreamEnumImportDlls (~15 KiB transient kheap) so pre-SxS demand-load,
    // SxS lookup, and post-SxS Steamworks fallback do not re-walk FAT32.
    constexpr u32 kMaxStreamImports = 160;
    constexpr u32 kMaxStreamImportName = 96;
    struct StreamImportList
    {
        u32 count = 0;
        char names[kMaxStreamImports][kMaxStreamImportName]{};
    };
    struct ScopedImportList
    {
        StreamImportList* ptr;
        ~ScopedImportList()
        {
            if (ptr != nullptr)
                mm::KFree(ptr);
        }
    };
    ScopedImportList stream_imports_guard{nullptr};
    if (streaming && has_imports)
    {
        stream_imports_guard.ptr = static_cast<StreamImportList*>(mm::KMalloc(sizeof(StreamImportList)));
        if (stream_imports_guard.ptr == nullptr)
        {
            AddressSpaceRelease(as);
            return 0;
        }
        stream_imports_guard.ptr->count = 0;
        auto collect_cb = [](const char* dll_name, void* raw_ctx) -> bool
        {
            auto* list = static_cast<StreamImportList*>(raw_ctx);
            if (list == nullptr || dll_name == nullptr || list->count >= kMaxStreamImports)
                return false;
            for (u32 idx = 0; idx < list->count; ++idx)
            {
                if (detail::DllNameStemEqCi(list->names[idx], dll_name))
                    return true;
            }
            u32 w = 0;
            while (dll_name[w] != '\0' && w + 1 < kMaxStreamImportName)
            {
                list->names[list->count][w] = dll_name[w];
                ++w;
            }
            list->names[list->count][w] = '\0';
            ++list->count;
            return true;
        };
        (void)PeStreamEnumImportDlls(*stream_src, pe_bytes, pe_len, collect_cb, stream_imports_guard.ptr);
    }

    // Pre-load the per-spawn DLL set into
    // `as` BEFORE PeLoad runs so ResolveImports can consult
    // their EATs. The DllImages live in an array owned by this
    // call for the duration of PeLoad; after ProcessCreate we copy them
    // into the Process's permanent dll_images[] table. Only
    // preload when the PE has imports (vs == ImportsPresent) —
    // freestanding PEs don't need DLLs and would pay the frame
    // cost for nothing.
    //
    // `kPreloadTable` lists the built-in DLLs. A launch maps the
    // essential rows and those that an image it maps needs
    // (dll_preload_policy.h); LoadLibrary maps the others. Adding
    // a DLL is a one-line append to the table once the blob is
    // embedded via CMake. `kPreloadSlotCap` caps the array; bump
    // it if the list grows past it.
    constexpr u64 kPreloadSlotCap = 96;
    static_assert(kPreloadSlotCap <= Process::kDllImageCap, "Preload slot cap exceeds Process::kDllImageCap");
    static_assert(kPreloadTableCount <= kPreloadSlotCap, "Preload DLL list exceeds slot cap");
    static_assert(kPreloadTableCount <= kPreloadRowCap && kPreloadTablePe32Count <= kPreloadRowCap,
                  "preload list exceeds the PreloadRows flags");
    static_assert(kPreloadTablePe32Count <= kPreloadSlotCap, "PE32 preload list exceeds cap");
    // The DLL picker's keep-out windows (loader/dll_base_picker.h) are this layout.
    static_assert(::duetos::loader::kDllBaseLowArenas.base == Process::kCompatAutoVmBase &&
                      ::duetos::loader::kDllBaseLowArenas.base + ::duetos::loader::kDllBaseLowArenas.size ==
                          Process::kWin32VmapBase + Process::kWin32VmapCapPages * mm::kPageSize &&
                      ::duetos::loader::kDllBaseHighArena.base == Process::kWin32VmapHighVa &&
                      ::duetos::loader::kDllBaseHighArena.size == Process::kWin32VmapHighCapPages * mm::kPageSize,
                  "DLL placement must keep out of the mapping arenas");
    static_assert(::duetos::loader::kDllBaseSubsystemBlock.base == ::duetos::win32::kWin32HeapVa &&
                      ::duetos::loader::kDllBaseSubsystemBlock.base + ::duetos::loader::kDllBaseSubsystemBlock.size >=
                          kUserStackTopVa,
                  "DLL placement must keep out of the Win32 subsystem block");

    // Pick the bitness-correct list.
    const PreloadEntry* active_set = pe_is_pe32 ? kPreloadTablePe32 : kPreloadTable;
    const u64 active_count = pe_is_pe32 ? kPreloadTablePe32Count : kPreloadTableCount;
    const bool trim_dlls = DllPreloadTrims(g_dll_preload_full);

    // Which table rows the EXE imports, and which any image mapped so far
    // needs (see the closure loop after the side-by-side scan).
    struct PreloadWants
    {
        const PreloadEntry* table;
        u64 count;
        PreloadRows rows;
    };
    const PeImportDllFn mark_import = [](const char* dll_name, void* raw_ctx) -> bool
    {
        auto* wants = static_cast<PreloadWants*>(raw_ctx);
        (void)MarkPreloadRowsForImport(wants->table, wants->count, dll_name, wants->rows.wanted);
        return true;
    };
    PreloadWants exe_wants{active_set, active_count, {}};
    if (!streaming)
    {
        (void)PeEnumImportDlls(pe_bytes, pe_len, mark_import, &exe_wants);
    }
    else if (stream_imports_guard.ptr != nullptr)
    {
        for (u32 idx = 0; idx < stream_imports_guard.ptr->count; ++idx)
            (void)mark_import(stream_imports_guard.ptr->names[idx], &exe_wants);
    }

    // Heap-allocate the preload ledger so raising kPreloadSlotCap to 96
    // (~11.5 KiB) does not eat into the kernel boot/syscall stack.
    // Rows from `handed_over` on still belong to this function: on every way
    // out they give back their reference on a side-by-side file copy.
    struct ScopedPreloadArray
    {
        DllImage* ptr;
        u64 count = 0;
        u64 handed_over = 0;
        explicit ScopedPreloadArray(DllImage* images) : ptr(images) {}
        ScopedPreloadArray(const ScopedPreloadArray&) = delete;
        ScopedPreloadArray& operator=(const ScopedPreloadArray&) = delete;
        ~ScopedPreloadArray()
        {
            if (ptr == nullptr)
                return;
            for (u64 i = handed_over; i < count; ++i)
                ::duetos::loader::SxsCacheRelease(ptr[i].file);
            mm::KFree(ptr);
        }
    };
    ScopedPreloadArray preloaded_guard{static_cast<DllImage*>(mm::KMalloc(sizeof(DllImage) * kPreloadSlotCap))};
    if (preloaded_guard.ptr == nullptr)
    {
        AddressSpaceRelease(as);
        return 0;
    }
    DllImage* preloaded_dlls = preloaded_guard.ptr;
    u64& preloaded_count = preloaded_guard.count;

    auto load_curated_entry = [&](const PreloadEntry& entry) -> u64
    {
        LaunchPhaseScope dll_phase(&timing, LaunchPhase::Dll);
        if (preloaded_count >= kPreloadSlotCap)
            return 0;
        if (::duetos::test::SmokeProfileGet() != ::duetos::test::SmokeProfile::None)
        {
            arch::SerialLineGuard line;
            SerialWrite("[ring3] spawn-trace name=\"");
            arch::SerialWriteUntrusted(name);
            SerialWrite("\" step=dll-attempt label=");
            SerialWrite(entry.name);
            SerialWrite("\n");
        }
        const duetos::core::DllPlacement placed =
            duetos::core::DllLoadAtFreeBase(entry.data, entry.size, as, preloaded_dlls, preloaded_count,
                                            {pe_base_va, pe_img_size}, ::duetos::loader::kDllRollBuiltin);
        const DllLoadResult& dll = placed.load;
        if (dll.status == DllLoadStatus::Ok)
        {
            preloaded_dlls[preloaded_count] = dll.image;
            ++preloaded_count;
            if (g_loader_trace)
            {
                arch::SerialLineGuard guard;
                arch::SerialWrite("[ring3] pre-loaded ");
                arch::SerialWrite(entry.name);
                arch::SerialWrite(" base=");
                arch::SerialWriteHex(dll.image.base_va);
                arch::SerialWrite(" aslr_delta=");
                arch::SerialWriteHex(placed.delta);
                arch::SerialWrite(" (pre-PeLoad — visible to ResolveImports)\n");
            }
            return dll.image.base_va;
        }
        else
        {
            arch::SerialLineGuard guard;
            SerialWrite("[ring3] ");
            SerialWrite(entry.name);
            SerialWrite(" DllLoad failed for \"");
            arch::SerialWriteUntrusted(name);
            SerialWrite("\" status=");
            SerialWrite(DllLoadStatusName(dll.status));
            SerialWrite(" — this DLL's exports won't be resolvable via-DLL\n");
            return 0;
        }
    };

    const bool steam_shim_preferred = SteamShimPreferred();
    if (has_imports)
    {
        for (u64 i = 0; i < active_count; ++i)
        {
            // Trimmed: only entries marked essential and entries the EXE
            // imports; what other images import is added by the closure loop
            // after SxsResolveImports below. Steamworks shims follow the explicit
            // `steam_shim=1` toggle: preloaded before SxS when preferred, or
            // deferred to post-SxS fallback by default.
            const bool is_steam = IsSteamShimDllName(active_set[i].name);
            if (!ShouldPreloadCuratedEntryBeforeSxs(active_set[i].name, active_set[i].essential, trim_dlls,
                                                    steam_shim_preferred, exe_wants.rows.wanted[i]))
            {
                continue;
            }
            const u64 loaded_base = load_curated_entry(active_set[i]);
            if (is_steam && loaded_base != 0)
            {
                arch::SerialLineGuard guard;
                SerialWrite("[steam-shim] preloaded built-in ");
                SerialWrite(active_set[i].name);
                SerialWrite(" (preferred over SxS) base=");
                SerialWriteHex(loaded_base);
                SerialWrite("\n");
            }
        }
    }

    // ----------------------------------------------------------
    // /lib/ ramfs DLL fallback. After the curated preload_set
    // above, walk the trusted `/lib/` directory and dynamically
    // load any *.dll file that isn't already in the preloaded
    // set. Mirrors what SYS_DLL_LOAD_FROM_PATH does at runtime
    // for LoadLibraryW callers — but here at PE-load time so
    // *statically*-imported DLLs not in the curated preload
    // also resolve via-DLL.
    //
    // The motivating case: a user drops a vendored Win32 DLL
    // (UnityPlayer.dll, a third-party plugin, etc.) into /lib/
    // and the loader picks it up without needing a CMake / embed
    // dance. The DLL still has to be a well-formed PE the
    // existing DllLoad understands.
    //
    // Skip:
    //   - the firmware directory entry (not a DLL)
    //   - any file whose name doesn't end in ".dll"
    //   - any DLL whose name already matches a preloaded entry
    //     (case-insensitive, suffix-tolerant — mirrors the
    //     match used in ResolveImports via-DLL path)
    if (preloaded_count < kPreloadSlotCap)
    {
        const fs::RamfsNode* lib_dir = fs::VfsLookup(fs::RamfsTrustedRoot(), "/lib", 8);
        if (lib_dir != nullptr && lib_dir->children != nullptr)
        {
            auto ends_with_dll_ci = [](const char* name)
            {
                u32 n = 0;
                while (name[n] != '\0')
                    ++n;
                if (n < 4)
                    return false;
                const char* t = name + n - 4;
                auto lo = [](char c) -> char { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : c; };
                return t[0] == '.' && lo(t[1]) == 'd' && lo(t[2]) == 'l' && lo(t[3]) == 'l';
            };
            auto base_name_ci_eq = [](const char* a, const char* b) -> bool
            {
                u32 i = 0;
                auto lo = [](char c) -> char { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : c; };
                while (a[i] != '\0' && b[i] != '\0')
                {
                    if (lo(a[i]) != lo(b[i]))
                        return false;
                    ++i;
                }
                return a[i] == b[i];
            };

            for (u64 k = 0; lib_dir->children[k] != nullptr && preloaded_count < kPreloadSlotCap; ++k)
            {
                const fs::RamfsNode* child = lib_dir->children[k];
                if (child->type != fs::RamfsNodeType::kFile)
                    continue;
                if (child->name == nullptr || child->file_bytes == nullptr || child->file_size == 0)
                    continue;
                if (!ends_with_dll_ci(child->name))
                    continue;
                // The ramfs `/lib` directory also contains every baked-in
                // curated DLL. Do not let this generic fallback undo the
                // preload policy above: a non-essential entry nothing imports
                // stays unmapped until LoadLibrary asks for it, while essential
                // entries were already handled by the curated loop. The fallback is for genuinely
                // additional DLLs, not a second pass over either bitness's
                // built-in table.
                bool curated_ramfs_entry = false;
                for (u64 j = 0; j < kPreloadTableCount && !curated_ramfs_entry; ++j)
                    curated_ramfs_entry = base_name_ci_eq(kPreloadTable[j].name, child->name);
                for (u64 j = 0; j < kPreloadTablePe32Count && !curated_ramfs_entry; ++j)
                    curated_ramfs_entry = base_name_ci_eq(kPreloadTablePe32[j].name, child->name);
                if (curated_ramfs_entry)
                    continue;
                // Skip if a DLL with this name is already preloaded.
                bool already = false;
                for (u64 j = 0; j < preloaded_count; ++j)
                {
                    if (!preloaded_dlls[j].has_exports)
                        continue;
                    const char* ename = PeExportsDllName(preloaded_dlls[j].exports);
                    if (ename != nullptr && base_name_ci_eq(ename, child->name))
                    {
                        already = true;
                        break;
                    }
                }
                if (already)
                    continue;
                const duetos::core::DllPlacement lib_placed = duetos::core::DllLoadAtFreeBase(
                    child->file_bytes, child->file_size, as, preloaded_dlls, preloaded_count, {pe_base_va, pe_img_size},
                    ::duetos::loader::kDllRollBuiltin);
                const DllLoadResult& dyn = lib_placed.load;
                if (dyn.status == DllLoadStatus::Ok)
                {
                    preloaded_dlls[preloaded_count] = dyn.image;
                    ++preloaded_count;
                    if (g_loader_trace)
                    {
                        arch::SerialLineGuard guard;
                        arch::SerialWrite("[ring3] /lib auto-preload ");
                        arch::SerialWriteUntrusted(child->name);
                        arch::SerialWrite(" base=");
                        arch::SerialWriteHex(dyn.image.base_va);
                        arch::SerialWrite(" (pre-PeLoad — visible to ResolveImports)\n");
                    }
                }
                else
                {
                    arch::SerialLineGuard guard;
                    SerialWrite("[ring3] /lib skip ");
                    arch::SerialWriteUntrusted(child->name);
                    SerialWrite(" DllLoad failed: ");
                    SerialWrite(DllLoadStatusName(dyn.status));
                    SerialWrite("\n");
                }
            }
        }
    }

    // ----------------------------------------------------------
    // On-disk DLL resolution. Two shapes, one implementation
    // (`loader/sxs_dll.h`) so a DLL read off a volume is read,
    // budgeted, security-gated and mapped exactly one way:
    //
    //   1. FAT32 `/LIB` on volume 0 — the curated drop-in
    //      directory. Speculative (every *.dll there is loaded
    //      unless a built-in DLL has its name),
    //      which is only defensible because an operator owns that
    //      directory. Lets a vendored Windows DLL be installed with
    //      plain shell commands, no kernel rebuild.
    //
    //   2. The image's OWN directory — side-by-side DLLs, i.e. how
    //      essentially all real software ships. Import-name driven
    //      and recursive: only DLLs the image (or one of its
    //      dependencies) actually names get read, so pointing this
    //      at a game folder does not drag the whole folder in.
    //
    // Both run BEFORE PeLoad so `ResolveImports` sees the new EATs
    // through the same `preloaded_dlls` array as the embedded set,
    // and both go through the security guard on the way in — those
    // bytes are guest-writable and end up executing with the
    // process's authority.
    {
        LaunchPhaseScope sxs_phase(&timing, LaunchPhase::Sxs);
        const BuiltinDllNames builtin_names{active_set, active_count, steam_shim_preferred};
        const ::duetos::loader::DllSet dll_set{
            preloaded_dlls,      &preloaded_count,     kPreloadSlotCap, {pe_base_va, pe_img_size},
            /*failure=*/nullptr, BuiltinDllComesFirst, &builtin_names};
        if (preloaded_count < kPreloadSlotCap)
        {
            (void)::duetos::loader::SxsLoadDirectory(/*volume=*/0, "/LIB", as, dll_set);
        }
        if (sxs_src.valid && has_imports && preloaded_count < kPreloadSlotCap)
        {
            u32 n = 0;
            if (!streaming)
            {
                n = ::duetos::loader::SxsResolveImports(sxs_src, pe_bytes, pe_len, as, dll_set, /*depth=*/0);
            }
            else if (stream_imports_guard.ptr != nullptr)
            {
                const StreamImportList* list = stream_imports_guard.ptr;
                for (u32 idx = 0; idx < list->count && preloaded_count < kPreloadSlotCap; ++idx)
                {
                    const u64 before = preloaded_count;
                    const u64 base = ::duetos::loader::SxsLoadNamed(sxs_src, list->names[idx], as, dll_set);
                    if (base != 0 && preloaded_count > before)
                    {
                        ++n;
                        const DllImage& loaded_img = preloaded_dlls[before];
                        if (loaded_img.file != nullptr && loaded_img.file_len > 0)
                        {
                            n += ::duetos::loader::SxsResolveImports(sxs_src, loaded_img.file, loaded_img.file_len, as,
                                                                     dll_set, /*depth=*/1);
                        }
                    }
                }
            }
            if (g_loader_trace)
            {
                arch::SerialLineGuard guard;
                arch::SerialWrite("[ring3] side-by-side scan dir=\"");
                arch::SerialWrite(sxs_src.dir);
                arch::SerialWrite("\" loaded=");
                arch::SerialWriteHex(n);
                arch::SerialWrite("\n");
            }
        }
    }

    // Map what the images mapped so far need, and what that adds. Also the
    // built-in Steamworks fallback (`steam_api64.dll` / `steam_api.dll`) when
    // `steam_shim=0` (default) and no on-disk copy was loaded.
    if (has_imports)
    {
        PreloadRows rows = exe_wants.rows;
        (void)MapNeededBuiltinDlls(
            active_set, active_count, preloaded_dlls, preloaded_count, /*first=*/0, rows,
            [&](u64 row) -> bool
            {
                const PreloadEntry& entry = active_set[row];
                if (!ShouldDemandLoadCuratedEntryPostSxs(entry.name, entry.essential, trim_dlls, steam_shim_preferred,
                                                         /*already_loaded=*/false, exe_wants.rows.wanted[row],
                                                         /*imported_by_sxs=*/true))
                {
                    return true;
                }
                const u64 loaded_base = load_curated_entry(entry);
                if (IsSteamShimDllName(entry.name) && loaded_base != 0)
                {
                    arch::SerialLineGuard guard;
                    SerialWrite("[steam-shim] fallback-loaded built-in ");
                    SerialWrite(entry.name);
                    SerialWrite(" (absent from SxS) base=");
                    SerialWriteHex(loaded_base);
                    SerialWrite("\n");
                }
                return true; // a DLL that did not map was reported; its imports stay unbound
            });
    }

    // ----------------------------------------------------------
    // Bind every mapped DLL once, against the complete set.
    //
    // Binding each DLL as it was mapped only saw the DLLs mapped before it, so
    // an import from a later one went to a catch-all NO-OP and had to be bound
    // again here (T6-05: vcruntime140 imports ntdll!NtRaiseException, and every
    // C++ throw was a no-op). Nothing runs in this address space before the
    // process is published, so one pass after the last DLL is enough and does
    // not depend on the order of the table.
    {
        LaunchPhaseScope bind_phase(&timing, LaunchPhase::Bind);
        for (u64 i = 0; i < preloaded_count; ++i)
        {
            const DllImage& img = preloaded_dlls[i];
            if (img.file == nullptr || img.file_len == 0)
                continue;
            (void)duetos::core::PeResolveImportsForLoadedImage(img.file, img.file_len, as, img.base_va, preloaded_dlls,
                                                               preloaded_count);
        }
    }
    // Import-free and TLS-only PEs do not preload any DLLs and remain
    // valid freestanding executables. Imported PE32+ images must prove
    // that every retired thunk is callable through the real kernel32
    // EAT before the main image can bind its IAT.
    if (has_imports && !pe_is_pe32)
    {
        // The answer depends only on the bytes and order of the mapped images,
        // so a set made of built-in images alone needs the proof once. Any
        // image read from a volume, or a different set, is checked again.
        static constinit u64 s_proven_set = 0;
        u64 set_key = 14695981039346656037ULL;
        for (u64 i = 0; i < preloaded_count && set_key != 0; ++i)
        {
            const DllImage& image = preloaded_dlls[i];
            set_key = IsBuiltinImage(image.file, image.file_len)
                          ? (set_key ^ reinterpret_cast<u64>(image.file)) * 1099511628211ULL
                          : 0;
        }
        const bool proven = set_key != 0 && __atomic_load_n(&s_proven_set, __ATOMIC_ACQUIRE) == set_key;
        for (const char* retired : win32::kRetiredKernel32Imports)
        {
            if (proven)
                break;
            u64 export_va = 0;
            if (!duetos::core::PeResolveViaDlls("kernel32.dll", retired, preloaded_dlls, preloaded_count, &export_va))
            {
                arch::SerialLineGuard guard;
                SerialWrite("[ring3] FAIL retired kernel32 export unavailable: ");
                SerialWrite(retired);
                SerialWrite("\n");
                AddressSpaceRelease(as);
                return 0;
            }
        }
        if (set_key != 0)
            __atomic_store_n(&s_proven_set, set_key, __ATOMIC_RELEASE);
    }
    if (g_loader_trace)
    {
        arch::SerialLineGuard guard;
        arch::SerialWrite("[ring3] preload cross-reconcile complete count=");
        arch::SerialWriteHex(preloaded_count);
        arch::SerialWrite("\n");
    }

    const DllImage* dll_array = preloaded_count > 0 ? preloaded_dlls : nullptr;
    spawn_trace("dll-preloaded");
    // One Exploit Guard host name per process: origin_path (null for
    // embedded blobs) keys the rule on the real file name rather than the
    // launcher's display label. PeLoad checks the image set against it and
    // the Process records its identity below for runtime LoadLibrary.
    const char* const eg_host = ::duetos::security::ExploitGuardHostName(origin_path, name);
    // This load's own list of unresolved imports (two spawns may run at once).
    // Without memory for it the program runs, and its misses have no names.
    struct IatMissList
    {
        PeIatMissTable* table;
        ~IatMissList()
        {
            if (table != nullptr)
                mm::KFree(table);
        }
    } iat_misses{static_cast<PeIatMissTable*>(mm::KMalloc(sizeof(PeIatMissTable)))};
    const PeLoadResult r = streaming ? PeLoadStream(*stream_src, pe_bytes, pe_len, as, name, aslr_delta, dll_array,
                                                    preloaded_count, cmdline, eg_host, iat_misses.table, &timing)
                                     : PeLoad(pe_bytes, pe_len, as, name, aslr_delta, dll_array, preloaded_count,
                                              cmdline, eg_host, iat_misses.table, &timing);
    spawn_trace("pe-loaded");
    if (!r.ok)
    {
        // PeLoad rejected the image. Without surfacing this, a
        // failing spawn vanishes silently — there's no log line
        // between "starting spawn" and the next process's banner.
        // KLOG_WARN so it always shows in any sensible loglevel
        // and respects production demotion; the verbose detail
        // (entry/stack/image_base) goes to KLOG_DEBUG so it only
        // surfaces in debug builds when an operator's hunting.
        KLOG_WARN("ring3", "PeLoad failed");
        KLOG_DEBUG_S("ring3", "  failing image", "name", name);
        KLOG_DEBUG_V("ring3", "  observed entry_va", r.entry_va);
        KLOG_DEBUG_V("ring3", "  observed stack_va", r.stack_va);
        KLOG_DEBUG_V("ring3", "  observed image_base", r.image_base);
        AddressSpaceRelease(as);
        return 0;
    }
    if (!UserStackRangeIsValid(r.stack) || !r.stack_reservation.IsValid())
    {
        KLOG_WARN("ring3", "PeLoad returned success without a valid stack reservation");
        if (r.cfg_rvas != nullptr)
            mm::KFree(r.cfg_rvas);
        AddressSpaceRelease(as);
        return 0;
    }
    Process* proc = ProcessCreate(name, as, caps, root, r.entry_va, r.stack_va, tick_budget, cap_ceiling);
    if (proc == nullptr)
    {
        if (r.cfg_rvas != nullptr)
            mm::KFree(r.cfg_rvas);
        AddressSpaceRelease(as);
        return 0;
    }
    // PE loader now maps a multi-page stack; Ring3UserEntry's
    // default rsp = user_stack_va + PAGE - 8 would land at the
    // BOTTOM of that range. Override with a Windows-ABI rsp
    // near the top: the x64 Win64 ABI says at function entry
    // rsp is of form `16n + 8` and [rsp] holds the return
    // address with [rsp+8..rsp+0x28] being 32 bytes of caller-
    // reserved shadow space the callee is free to spill argN
    // into. MSVC's entry prolog does exactly that, so an rsp
    // of stack_top - 8 faults immediately because rsp+8 is
    // one byte above the mapped stack. Start at stack_top-0x48
    // (72 bytes = 64 slack + 8) so the whole prolog window fits
    // comfortably inside the top stack page. 0x48 mod 16 = 8,
    // satisfying the 16n+8 rule.
    // Hand the side-by-side search directory to the process so a
    // runtime LoadLibraryW resolves against the SAME directory the
    // import binder just used. One search path per process, set once.
    if (sxs_src.valid)
    {
        proc->sxs_volume = sxs_src.volume;
        proc->sxs_mount_incarnation = sxs_src.mount_incarnation;
        u64 i = 0;
        for (; sxs_src.dir[i] != '\0' && i + 1 < sizeof(proc->sxs_dir); ++i)
            proc->sxs_dir[i] = sxs_src.dir[i];
        proc->sxs_dir[i] = '\0';
    }
    // The Exploit Guard identity of the host name PeLoad just checked, so a
    // runtime LoadLibrary resolves the same rule (Process::exploit_guard_host).
    static_assert(sizeof(proc->exploit_guard_host) == ::duetos::security::kMaxImagePolicyNameLen);
    (void)::duetos::security::RecordExploitGuardHostIdentity(eg_host, proc->exploit_guard_host);
    // L08: spawn-time snapshot of the host's Exploit Guard CFG / stack-pivot enforcement. PeLoad
    // published the GuardCF table only when the rule enforced CFG and the image has one;
    // ownership of the array moves to the Process here (freed at teardown).
    {
        const ::duetos::security::ExploitGuardPolicy eg_policy =
            ::duetos::security::GuardGetExploitPolicy(::duetos::security::ExploitGuardHostIdentity(eg_host),
                                                      r.guard_host_sha256_valid ? r.guard_host_sha256 : nullptr);
        proc->eg_cfg_rvas = r.cfg_rvas;
        proc->eg_cfg_count = r.cfg_count;
        proc->eg_cfg_base = r.image_base;
        proc->eg_cfg_size = r.image_size;
        proc->eg_cfg_enforce = eg_policy.cfg_bitmap_enforce && r.cfg_rvas != nullptr && r.cfg_count != 0;
        proc->eg_system_default = r.eg_system_image && !eg_policy.stack_pivot_enforce;
        proc->eg_stack_pivot_enforce = eg_policy.stack_pivot_enforce || proc->eg_system_default;
    }
    proc->exploit_guard_host_sha256_valid = r.guard_host_sha256_valid;
    for (u32 i = 0; i < sizeof(proc->exploit_guard_host_sha256); ++i)
        proc->exploit_guard_host_sha256[i] = r.guard_host_sha256_valid ? r.guard_host_sha256[i] : 0;
    proc->user_rsp_init = r.stack_top - 0x48;
    proc->user_gs_base = r.teb_va;
    proc->user_is_pe32 = r.is_pe32;
    // Compatibility snapshot for process inspection and Win32 metadata.
    // Mapping authority is not inferred from this field: the scheduler
    // prepare callback below transfers the loader's opaque AS token into
    // the private Task before publication.
    proc->stack = r.stack;
    // T6-01 per-thread half: stash the static-TLS template so
    // SYS_THREAD_CREATE can give each new thread its own TEB +
    // TLS block + DLL_THREAD_ATTACH.
    if (r.tls_present)
    {
        proc->tls_present = true;
        proc->tls_tmpl_src_va = r.tls_tmpl_src_va;
        proc->tls_tmpl_raw = r.tls_tmpl_raw;
        proc->tls_tmpl_zerofill = r.tls_tmpl_zerofill;
        proc->tls_index_va = r.tls_index_va;
        proc->tls_cb_count = r.tls_cb_count;
        for (u32 i = 0; i < r.tls_cb_count && i < Process::kTlsMaxCallbacks; ++i)
            proc->tls_callbacks[i] = r.tls_callbacks[i];
        proc->tls_thread_region_cursor = 0;
        const u32 mod_count = r.tls_module_count <= Process::kTlsMaxModules ? r.tls_module_count
                                                                            : static_cast<u32>(Process::kTlsMaxModules);
        proc->tls_module_count = mod_count;
        for (u32 m = 0; m < mod_count; ++m)
            proc->tls_modules[m] = r.tls_modules[m];
    }
    /* Record the post-ASLR EXE base so SYS_DLL_BASE_BY_NAME
     * with an empty / NULL name can return it for
     * GetModuleHandleW(NULL). */
    proc->pe_image_base = r.image_base;
    proc->pe_image_size = r.image_size;
    // Transfer any catch-all IAT miss (slot_va -> name) entries
    // the loader queued during ResolveImports. This arms the
    // runtime miss-logger: on the first call to an unstubbed
    // import, SYS_WIN32_MISS_LOG can decode the IAT slot VA back
    // to the function name via this table.
    PeLoadDrainIatMisses(proc, iat_misses.table);
    // Apply the per-PE app-compat sidecar, if any. Looks for
    // `<name>.duetcompat` next to the PE under the process's
    // ramfs root. No-op when the file is absent — the default
    // policy is "every override flag off, kernel acts as it did
    // before app-compat existed."
    duetos::core::compat::ApplySidecar(proc, root, name);
    // Parse the RT_MANIFEST resource from the raw PE bytes (still
    // in kernel memory). In streaming mode only the <= 64 KiB header
    // prefix is buffered, so leave the default ManifestInfo (AsInvoker,
    // DPI-unaware, no SxS deps).
    if (!streaming)
    {
        proc->manifest = duetos::core::ParseManifestFromPe(pe_bytes, pe_len);
        // The process is not published yet, so a plain store is safe. user32 /
        // shcore read it back through SYS_WIN32_DPI_AWARENESS (dpi_syscall.cpp).
        proc->win32_dpi_state =
            ::duetos::subsystems::win32::DpiStateFromManifest(static_cast<u8>(proc->manifest.dpi_awareness));
    }
    // Per-process Win32 heap. Only initialised for PEs that
    // actually imported anything — a freestanding PE like
    // /bin/hello.exe doesn't call HeapAlloc and shouldn't burn
    // the 16 frames the heap region costs.
    if (r.imports_resolved)
    {
        if (!win32::Win32HeapInit(proc))
        {
            {
                arch::SerialLineGuard guard;
                SerialWrite("[ring3] win32 heap init failed for \"");
                arch::SerialWriteUntrusted(name);
                SerialWrite("\"\n");
            }
            ProcessRelease(proc);
            return 0;
        }
        // The DLLs were pre-loaded BEFORE PeLoad so
        // ResolveImports could consult their EATs. Now
        // that the Process exists, copy each DllImage into its
        // permanent `dll_images[]` table so
        // SYS_DLL_PROC_ADDRESS / ProcessResolveDllExportByBase
        // can reach them too. The preload array ends with this
        // call; the per-Process copies are the long-lived record.
        for (u64 i = 0; i < preloaded_count; ++i)
        {
            if (!ProcessRegisterDllImage(proc, preloaded_dlls[i]))
            {
                arch::SerialLineGuard guard;
                SerialWrite("[ring3] DLL register failed for \"");
                arch::SerialWriteUntrusted(name);
                SerialWrite("\" (table full?)\n");
                break;
            }
            preloaded_guard.handed_over = i + 1;
        }
        if (preloaded_count > 0)
        {
            if (g_loader_trace)
            {
                arch::SerialLineGuard guard;
                arch::SerialWrite("[ring3] registered ");
                arch::SerialWriteHex(preloaded_count);
                arch::SerialWrite(" DLL(s) pid=");
                arch::SerialWriteHex(proc->pid);
                arch::SerialWrite("\n");
            }
        }
    }
    if (prepare != nullptr && !prepare(proc, prepare_context))
    {
        ProcessRelease(proc);
        return 0;
    }
    {
        // Atomic line — see the matching guard in SpawnRing3Task.
        // Required for the qemu-smoke pe-* signature
        // `pe spawn name="ring3-..."` to remain a single substring.
        arch::SerialLineGuard guard;
        SerialWrite("[ring3] pe spawn name=\"");
        arch::SerialWriteUntrusted(name);
        SerialWrite("\" pid=");
        SerialWriteHex(proc->pid);
        SerialWrite(" entry=");
        SerialWriteHex(r.entry_va);
        SerialWrite(" image_base=");
        SerialWriteHex(r.image_base);
        SerialWrite(" stack_top=");
        SerialWriteHex(r.stack_top);
        SerialWrite("\n");
    }
    if (g_launch_slot_dump != 0)
    {
        const auto dump = [&](const char* image, const u8* file, u64 file_len, u64 base)
        {
            u64 digest = 0;
            const u32 slots = PeDigestImportSlots(file, file_len, as, base, dll_array, preloaded_count,
                                                  g_launch_slot_dump == 2, &digest);
            ReportLaunchSlots(name, image, slots, digest);
        };
        for (u64 i = 0; i < preloaded_count; ++i)
        {
            const DllImage& img = preloaded_dlls[i];
            const char* image = img.has_exports ? PeExportsDllName(img.exports) : nullptr;
            dump(image != nullptr ? image : "<unnamed>", img.file, img.file_len, img.base_va);
        }
        if (!streaming)
            dump("<exe>", pe_bytes, pe_len, r.image_base);
    }
    const u64 pid = proc->pid;
    {
        const PeBindTotals bound = PeBindTotalsRead();
        PendingLaunch launch;
        launch.pid = pid;
        launch.serial_start = serial_start;
        launch.lookups = PeExportLookupNameCount() - lookups_start;
        launch.slots = bound.slots - bind_start.slots;
        launch.misses = bound.misses - bind_start.misses;
        launch.dlls = static_cast<u32>(preloaded_count);
        for (u32 i = 0; name != nullptr && name[i] != '\0' && i + 1 < sizeof(launch.name); ++i)
            launch.name[i] = name[i];
        (void)timing.Switch(LaunchPhase::Enter);
        launch.timing = timing;
        PublishPendingLaunch(launch);
    }
    PrimaryUserStackPrepareContext stack_context{r.stack, r.stack_reservation, proc->spawn_suspended, 0};
    if (SpawnPublishPrimaryTask(proc, &PreparePrimaryUserStackTask, &stack_context) == nullptr)
        return 0;
    if (out_primary_tid != nullptr)
        *out_primary_tid = stack_context.primary_tid;
    return pid;
}

// The TSC is cheap but has no rate on a machine without an invariant one;
// the monotonic clock is always right but may cost a device read.
u64 LaunchClockNs()
{
    return time::TscCalibrated() ? time::TscToNanos(time::ReadTsc()) : time::MonotonicNs();
}

LaunchTiming StartLaunchTiming()
{
    LaunchTiming timing(&LaunchClockNs);
    if (g_launch_delay_phase != LaunchPhase::Count)
        timing.InjectDelay(g_launch_delay_phase, 1'000'000); // 1 ms
    return timing;
}

} // namespace

u64 SpawnPeFile(const char* name, const u8* pe_bytes, u64 pe_len, CapSet caps, const fs::RamfsNode* root,
                u64 frame_budget, u64 tick_budget)
{
    return SpawnPeFile(name, pe_bytes, pe_len, caps, root, frame_budget, tick_budget, caps);
}

u64 SpawnPeFile(const char* name, const u8* pe_bytes, u64 pe_len, CapSet caps, const fs::RamfsNode* root,
                u64 frame_budget, u64 tick_budget, CapSet cap_ceiling)
{
    return SpawnPeFile(name, pe_bytes, pe_len, caps, root, frame_budget, tick_budget, cap_ceiling,
                       /*origin_volume=*/0, /*origin_path=*/nullptr, /*origin_incarnation=*/0);
}

u64 SpawnPeFile(const char* name, const u8* pe_bytes, u64 pe_len, CapSet caps, const fs::RamfsNode* root,
                u64 frame_budget, u64 tick_budget, CapSet cap_ceiling, u32 origin_volume, const char* origin_path,
                u64 origin_incarnation, SpawnPrepareCallback prepare, void* prepare_context, const char* cmdline,
                u64* out_primary_tid)
{
    LaunchTiming timing = StartLaunchTiming();
    return SpawnPeCommon(name, pe_bytes, pe_len, /*stream_src=*/nullptr, caps, root, frame_budget, tick_budget,
                         cap_ceiling, origin_volume, origin_path, origin_incarnation, prepare, prepare_context, cmdline,
                         out_primary_tid, timing);
}

u64 SpawnPeFromFat32(const char* name, u32 origin_volume, const char* origin_path, u64 origin_incarnation, CapSet caps,
                     const fs::RamfsNode* root, u64 frame_budget, u64 tick_budget, CapSet cap_ceiling,
                     SpawnPrepareCallback prepare, void* prepare_context, const char* cmdline, u64* out_primary_tid)
{
    namespace fat = fs::fat32;
    if (name == nullptr || origin_path == nullptr || origin_path[0] == '\0' || root == nullptr)
        return 0;
    LaunchTiming timing = StartLaunchTiming();

    const fat::Volume* vol = fat::Fat32Volume(origin_volume);
    if (vol == nullptr)
        return 0;

    fat::DirEntry entry{};
    if (!fat::Fat32LookupPath(vol, origin_path, &entry))
        return 0;
    // The entry names the mount it was read from, and so do its reads below.
    if (origin_incarnation != 0u && entry.mount_incarnation != origin_incarnation)
        return 0; // another volume took the slot
    if ((entry.attributes & 0x10) != 0)
        return 0; // directory

    const u64 file_bytes = entry.size_bytes;
    if (file_bytes == 0 || file_bytes > kSpawnPeMaxFileBytes)
    {
        KLOG_WARN_AV(LogArea::Loader, "proc/spawn", "FAT32 PE size out of bounds", file_bytes);
        return 0;
    }

    // Small/medium PEs (<= 16 MiB): prefer in-RAM read so PeReport and
    // RT_MANIFEST parsing stay active; transparently fall back to streaming
    // if kheap is pressured.
    if (!ShouldStreamPeFromFat32(file_bytes))
    {
        auto* buf = static_cast<u8*>(mm::KMallocReclaim(file_bytes));
        if (buf != nullptr)
        {
            i64 got = 0;
            {
                LaunchPhaseScope read_phase(&timing, LaunchPhase::Read);
                got = fat::Fat32ReadFile(vol, &entry, buf, file_bytes);
            }
            if (got > 0)
                timing.counters.bytes_read += static_cast<u64>(got);
            if (got == static_cast<i64>(file_bytes))
            {
                const u64 pid =
                    SpawnPeCommon(name, buf, file_bytes, /*stream_src=*/nullptr, caps, root, frame_budget, tick_budget,
                                  cap_ceiling, origin_volume, origin_path, entry.mount_incarnation, prepare,
                                  prepare_context, cmdline, out_primary_tid, timing);
                mm::KFree(buf);
                return pid;
            }
            mm::KFree(buf);
            // A short read on a small file indicates an underlying storage/FAT
            // error rather than kheap pressure; fail closed instead of streaming
            // a torn file.
            return 0;
        }
        // KMalloc OOM under heap pressure -> fall through to streaming path.
    }

    // Streaming path (> 16 MiB, or KMalloc fallback): read only the PE header
    // prefix (<= 64 KiB) and stream sections directly from FAT32 into mapped
    // user frames via Fat32ReadFileStream (<320 KiB peak kheap).
    const u64 hdr_len = (file_bytes < kPeStreamHeaderMaxBytes) ? file_bytes : kPeStreamHeaderMaxBytes;
    auto* hdr_buf = static_cast<u8*>(mm::KMalloc(hdr_len));
    if (hdr_buf == nullptr)
        return 0;

    i64 hdr_got = 0;
    {
        LaunchPhaseScope read_phase(&timing, LaunchPhase::Read);
        hdr_got = fat::Fat32ReadAt(vol, &entry, 0, hdr_buf, hdr_len);
    }
    if (hdr_got != static_cast<i64>(hdr_len))
    {
        mm::KFree(hdr_buf);
        return 0;
    }

    struct Fat32StreamCtx
    {
        const fat::Volume* vol;
        fat::DirEntry entry;
        LaunchTiming* timing;
    };
    Fat32StreamCtx fctx{vol, entry, &timing};
    timing.counters.bytes_read += hdr_len;

    PeByteSource src{};
    src.file_len = file_bytes;
    src.ctx = &fctx;
    src.timing = &timing;
    src.read_at = [](void* raw_ctx, u64 offset, void* dst, u64 len) -> bool
    {
        const auto* c = static_cast<const Fat32StreamCtx*>(raw_ctx);
        if (c == nullptr || c->vol == nullptr || dst == nullptr)
            return false;
        if (len == 0)
            return true;
        LaunchPhaseScope read_phase(c->timing, LaunchPhase::Read);
        c->timing->counters.bytes_read += len;
        const i64 n = fat::Fat32ReadAt(c->vol, &c->entry, offset, dst, len);
        return n == static_cast<i64>(len);
    };
    src.stream_file = [](void* raw_ctx, bool (*cb)(const u8* data, u64 len, void* cb_ctx), void* cb_ctx) -> bool
    {
        const auto* c = static_cast<const Fat32StreamCtx*>(raw_ctx);
        if (c == nullptr || c->vol == nullptr || cb == nullptr)
            return false;
        // Volume time is Read; each chunk handed over is the consumer's (Map).
        struct Relay
        {
            bool (*cb)(const u8* data, u64 len, void* cb_ctx);
            void* cb_ctx;
            LaunchTiming* timing;
        } relay{cb, cb_ctx, c->timing};
        LaunchPhaseScope read_phase(c->timing, LaunchPhase::Read);
        return fat::Fat32ReadFileStream(
            c->vol, &c->entry,
            [](const u8* data, u64 len, void* raw) -> bool
            {
                auto* r = static_cast<Relay*>(raw);
                LaunchPhaseScope map_phase(r->timing, LaunchPhase::Map);
                r->timing->counters.bytes_read += len;
                return r->cb(data, len, r->cb_ctx);
            },
            &relay);
    };

    {
        arch::SerialLineGuard guard;
        arch::SerialWrite("[ring3] pe stream-spawn name=\"");
        arch::SerialWriteUntrusted(name);
        arch::SerialWrite("\" file_bytes=");
        arch::SerialWriteHex(file_bytes);
        arch::SerialWrite("\n");
    }

    const u64 pid =
        SpawnPeCommon(name, hdr_buf, hdr_len, &src, caps, root, frame_budget, tick_budget, cap_ceiling, origin_volume,
                      origin_path, entry.mount_incarnation, prepare, prepare_context, cmdline, out_primary_tid, timing);
    mm::KFree(hdr_buf);
    return pid;
}

bool SpawnAttachPipeStdio(Process* child, const SpawnStdioPipeConfig& config)
{
    if (child == nullptr || ProcessLifecycleLoad(child) != ProcessLifecycleState::Private)
        return false;

    for (u32 i = 0; i < 3; ++i)
    {
        const StdioPipeEnd end = config.streams[i].end;
        if (end == StdioPipeEnd::None)
            continue;
        if (end != StdioPipeEnd::Read && end != StdioPipeEnd::Write)
            return false;
        if (::duetos::ipc::PipeSlotOf(config.streams[i].pipe_idx) >= ::duetos::ipc::kPipePoolCap)
            return false;
    }

    if (child->abi_flavor == kAbiLinux)
    {
        bool installed[3] = {false, false, false};
        auto rollback_linux = [&]() -> bool
        {
            for (u32 i = 0; i < 3; ++i)
            {
                if (installed[i])
                    LinuxFdClose(child, i);
            }
            return false;
        };

        for (u32 i = 0; i < 3; ++i)
        {
            const StdioPipeEnd end = config.streams[i].end;
            if (end == StdioPipeEnd::None)
                continue;

            const bool is_write = (end == StdioPipeEnd::Write);
            const u32 pipe_idx = config.streams[i].pipe_idx;
            const bool retained =
                is_write ? ::duetos::ipc::PipeRetainWrite(pipe_idx) : ::duetos::ipc::PipeRetainRead(pipe_idx);
            if (!retained)
                return rollback_linux();

            auto kfile_res = ::duetos::ipc::KFileCreate(
                is_write ? ::duetos::ipc::KFileKind::PipeWrite : ::duetos::ipc::KFileKind::PipeRead, pipe_idx,
                is_write ? &::duetos::ipc::PipeReleaseWrite : &::duetos::ipc::PipeReleaseRead, nullptr,
                is_write ? ::duetos::ipc::kFileWritable : ::duetos::ipc::kFileReadable);
            if (!kfile_res.has_value())
            {
                if (is_write)
                    ::duetos::ipc::PipeReleaseWrite(pipe_idx);
                else
                    ::duetos::ipc::PipeReleaseRead(pipe_idx);
                return rollback_linux();
            }

            Process::LinuxFd payload{};
            payload.state = is_write ? 4 : 3;
            payload.first_cluster = pipe_idx;
            payload.kf_handle = ::duetos::ipc::kHandleInvalid;

            LinuxFdPrepared prepared{};
            constexpr u32 kO_RDONLY = 0;
            constexpr u32 kO_WRONLY = 1;
            if (!LinuxFdPrepare(&prepared, payload, &kfile_res.value()->base, is_write ? kO_WRONLY : kO_RDONLY))
            {
                ::duetos::ipc::KObjectRelease(&kfile_res.value()->base);
                return rollback_linux();
            }

            // Replace the default reserved-tty slot `i` with the pipe fd.
            LinuxFdDetached displaced{};
            if (LinuxFdUnbind(child, i, &displaced))
                LinuxFdDetachedRelease(&displaced);

            const i32 bound = LinuxFdBindLowest(child, i, &prepared, /*cloexec=*/false);
            if (bound != static_cast<i32>(i))
            {
                if (bound < 0)
                    LinuxFdPreparedRelease(&prepared);
                else
                    LinuxFdClose(child, static_cast<u32>(bound));
                return rollback_linux();
            }
            installed[i] = true;
        }
        return true;
    }

    u64 installed_handles[3] = {0, 0, 0};
    auto rollback_win32 = [&]() -> bool
    {
        for (u32 i = 0; i < 3; ++i)
        {
            if (installed_handles[i] != 0)
            {
                (void)::duetos::fs::routing::CloseForProcess(child, installed_handles[i]);
                child->std_handles[i] = 0;
            }
        }
        return false;
    };

    for (u32 i = 0; i < 3; ++i)
    {
        const StdioPipeEnd end = config.streams[i].end;
        if (end == StdioPipeEnd::None)
            continue;

        const bool is_write = (end == StdioPipeEnd::Write);
        const u32 pipe_idx = config.streams[i].pipe_idx;

        Process::Win32FileReservation reservation{};
        if (!ProcessReserveWin32FileHandle(child, &reservation))
            return rollback_win32();

        const bool retained =
            is_write ? ::duetos::ipc::PipeRetainWrite(pipe_idx) : ::duetos::ipc::PipeRetainRead(pipe_idx);
        if (!retained)
        {
            ProcessAbortWin32FileHandle(child, reservation);
            return rollback_win32();
        }

        Process::Win32FileHandle candidate{};
        candidate.kind = Process::FsBackingKind::Pipe;
        candidate.ramfs_node = nullptr;
        candidate.fat32_volume_idx = 0;
        candidate.duetfs_block_handle = 0;
        candidate.duetfs_node_id = 0;
        candidate.duetfs_size_bytes = 0;
        candidate.cursor = 0;
        candidate.is_canary = false;
        candidate.fat32_path[0] = '\0';
        candidate.ramvol_path[0] = '\0';
        candidate.pipe_pool_idx = pipe_idx;
        candidate.pipe_is_write_end = is_write;
        candidate.named_pipe_registry_slot = -1;
        candidate.named_pipe_registry_gen = 0;

        u64 handle = 0;
        if (!ProcessPublishWin32FileHandle(child, reservation, candidate, &handle))
        {
            ProcessAbortWin32FileHandle(child, reservation);
            if (is_write)
                ::duetos::ipc::PipeReleaseWrite(pipe_idx);
            else
                ::duetos::ipc::PipeReleaseRead(pipe_idx);
            return rollback_win32();
        }

        installed_handles[i] = handle;
        child->std_handles[i] = handle;
    }

    return true;
}

} // namespace duetos::core
