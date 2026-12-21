/*
 * DuetOS - opt-in runtime probe for compat-mode SYSCALL (IA32_CSTAR, x86_64).
 * See cstar_compat_probe.h and cstar_compat_probe.S.
 *
 * Ownership: AddressSpace and frames transfer to ProcessCreate and are torn
 * down when the probe task exits; setup failures return every owned frame.
 *
 * Thread affinity: CstarCompatProbeRunIfRequested runs on the boot task (task
 * context, may sleep). ProbeTaskEntry runs on the probe task's kernel stack.
 */

#include "arch/x86_64/cstar_compat_probe.h"

#include "arch/x86_64/cpu.h"
#include "arch/x86_64/cpu_info.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/usermode.h"
#include "core/boot_cmdline.h"
#include "core/panic.h"
#include "debug/probes.h"
#include "fs/ramfs.h"
#include "mm/address_space.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "util/string.h"

extern "C"
{
    extern const duetos::u8 cstar_probe_user_code_start[];
    extern const duetos::u8 cstar_probe_user_code_end[];
}

namespace duetos::arch
{

namespace
{

constexpr u32 kMsrIa32Cstar = 0xC0000083u;
constexpr u64 kProbeCodeVa = 0x0000000000400000ULL;
constexpr u64 kProbeStackVa = 0x0000000000800000ULL;
constexpr u64 kProbeGsOffset = 0x100ULL;
constexpr u64 kProbeGsSentinel = 0xCAFEBABE12345678ULL;
constexpr u64 kProbeStackPages = 4ULL;
constexpr u64 kProbeFrameBudget = 16ULL;
constexpr u64 kTimeoutTicks = 1000ULL;
constexpr u64 kPollTicks = 5ULL;

constinit bool g_started = false;

bool VendorIsHygon(const char* vendor)
{
    return vendor != nullptr && core::StrEqual(vendor, "HygonGenuine");
}

bool MapFreshPage(mm::AddressSpace* as, u64 va, u64 flags, u8** out_direct)
{
    const mm::PhysAddr frame = mm::AllocateFrame().value_or(mm::kNullFrame);
    if (frame == mm::kNullFrame)
    {
        return false;
    }
    auto* direct = static_cast<u8*>(mm::PhysToVirt(frame));
    memset(direct, 0, mm::kPageSize);
    if (out_direct != nullptr)
    {
        *out_direct = direct;
    }
    if (!mm::AddressSpaceMapUserPage(as, va, frame, flags))
    {
        mm::FreeFrame(frame);
        return false;
    }
    return true;
}

[[noreturn]] void ProbeTaskEntry(void*)
{
    if (sched::SchedPublishCurrentKernelStackTop() == 0)
    {
        core::Panic("arch/cstar-probe", "compat probe without a kernel stack");
    }
    EnterUserModeWithGs(kProbeCodeVa, kProbeStackVa + kProbeStackPages * mm::kPageSize - 64ULL,
                        kProbeStackVa + kProbeGsOffset);
}

bool WaitProcessGone(u64 pid)
{
    const u64 deadline = sched::SchedNowTicks() + kTimeoutTicks;
    while (sched::SchedProcessExists(pid))
    {
        if (sched::SchedNowTicks() >= deadline)
        {
            return false;
        }
        sched::SchedSleepTicks(kPollTicks);
    }
    return true;
}

u64 SpawnCompatProbe()
{
    auto as_r = mm::AddressSpaceCreate(kProbeFrameBudget);
    if (!as_r.has_value())
    {
        SerialWrite("[cstar-probe] FAIL address space create\n");
        return 0;
    }
    mm::AddressSpace* as = as_r.value();

    u8* code = nullptr;
    bool mapped = MapFreshPage(as, kProbeCodeVa, mm::kPagePresent | mm::kPageUser, &code);
    if (mapped)
    {
        const u64 len = static_cast<u64>(cstar_probe_user_code_end - cstar_probe_user_code_start);
        if (len > mm::kPageSize)
        {
            core::Panic("arch/cstar-probe", "probe payload exceeds one page");
        }
        memcpy(code, cstar_probe_user_code_start, len);
    }
    u8* stack0 = nullptr;
    for (u64 i = 0; mapped && i < kProbeStackPages; ++i)
    {
        u8** dst = (i == 0) ? &stack0 : nullptr;
        mapped = MapFreshPage(as, kProbeStackVa + i * mm::kPageSize,
                              mm::kPagePresent | mm::kPageWritable | mm::kPageUser | mm::kPageNoExecute, dst);
    }
    if (!mapped || stack0 == nullptr)
    {
        mm::AddressSpaceRelease(as);
        SerialWrite("[cstar-probe] FAIL map probe pages\n");
        return 0;
    }
    const u64 sentinel = kProbeGsSentinel;
    memcpy(stack0 + kProbeGsOffset, &sentinel, sizeof(sentinel));

    core::CapSet caps = core::CapSetEmpty();
    core::CapSetAdd(caps, core::kCapSerialConsole);
    core::Process* proc = core::ProcessCreate("cstar-compat-probe", as, caps, fs::RamfsSandboxRoot(), kProbeCodeVa,
                                              kProbeStackVa, core::kTickBudgetSandbox);
    if (proc == nullptr)
    {
        SerialWrite("[cstar-probe] FAIL process create\n");
        return 0;
    }
    proc->abi_flavor = core::kAbiLinux;
    proc->user_gs_base = kProbeStackVa + kProbeGsOffset;
    const u64 pid = proc->pid;
    if (!sched::SchedCreateUser(&ProbeTaskEntry, nullptr, "cstar-compat-probe", proc).created)
    {
        SerialWrite("[cstar-probe] FAIL task create\n");
        return 0;
    }
    return pid;
}

} // namespace

void CstarCompatProbeRunIfRequested()
{
    char value[16] = {};
    const char* cmdline = core::FindBootCmdline(0);
    if (!core::CmdlineValue(cmdline, "cstar_probe", value, sizeof(value)) || !core::StrEqual(value, "compat"))
    {
        return;
    }
    if (__atomic_exchange_n(&g_started, true, __ATOMIC_ACQ_REL))
    {
        return;
    }

    const u64 cstar = ReadMsr(kMsrIa32Cstar);
    const CpuInfo& info = CpuInfoGet();
    const bool is_amd = CpuVendorIsAmd() || VendorIsHygon(info.vendor);
    {
        SerialLineGuard line;
        SerialWrite("[cstar-probe] bsp cstar=");
        SerialWriteHex(cstar);
        SerialWrite(" vendor=");
        SerialWrite(info.vendor[0] != '\0' ? info.vendor : "unknown");
        SerialWrite("\n");
    }

    const bool msr_ok = (cstar != 0ULL) && ((cstar >> 47) == 0x1FFFFULL);
    if (!msr_ok)
    {
        SerialWrite("[cstar-probe] FAIL cstar-msr-invalid\n");
        KBP_PROBE_V(debug::ProbeId::kBootSelftestFail, 0x63730001ULL);
    }

    if (!is_amd)
    {
        if (msr_ok)
        {
            SerialWrite("[cstar-probe] PASS non-amd-skip (IA32_CSTAR canonical; compat SYSCALL #UDs on non-AMD)\n");
        }
        return;
    }

    // Even when msr_ok is false, run the ring-3 compat SYSCALL on AMD so an
    // unpatched kernel reproduces the live fault/crash rather than stopping at RDMSR.
    const u64 pid = SpawnCompatProbe();
    if (pid == 0 || !WaitProcessGone(pid))
    {
        SerialWrite("[cstar-probe] FAIL probe process did not exit\n");
        KBP_PROBE_V(debug::ProbeId::kBootSelftestFail, 0x63730002ULL);
        return;
    }
    {
        SerialLineGuard line;
        SerialWrite("[cstar-probe] done pid=");
        SerialWriteHex(pid);
        SerialWrite(" (process gone)\n");
    }
}

} // namespace duetos::arch
