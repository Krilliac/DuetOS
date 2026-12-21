/*
 * DuetOS - opt-in runtime probes of the user VA ceiling and the ring-3
 * return-RIP gate (x86_64). See va_ceiling_probe.h for the legs and
 * va_ceiling_probe.S for the fault injection.
 *
 * Why opt-in: leg 1 ends with a deliberate ring-3 #PF, whose [task-kill]
 * line the default boot verdicts treat as a failure. The dedicated verdict
 * (tools/test/top-page-verdict.py) accepts that one kill and nothing else.
 *
 * Ownership: each leg's AddressSpace and frames pass to its Process
 * (ProcessCreate) and are torn down when the probe task exits; on a setup
 * failure this file returns every frame it still owns. No state outlives the
 * call except the once-per-boot latch.
 *
 * Thread affinity: VaCeilingProbeRunIfRequested runs on the boot task (task
 * context, may sleep). GateLegTaskEntry runs on each probe task's own kernel
 * stack and never returns.
 */

#include "arch/x86_64/va_ceiling_probe.h"

#include "arch/x86_64/cstar_compat_probe.h"
#include "arch/x86_64/serial.h"
#include "core/boot_cmdline.h"
#include "core/panic.h"
#include "debug/probes.h"
#include "fs/ramfs.h"
#include "generated_top_page_probe_elf.h"
#include "mm/address_space.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "mm/paging.h"
#include "mm/uaccess_bounds.h"
#include "proc/process.h"
#include "proc/spawn.h"
#include "sched/sched.h"
#include "subsystems/linux/signal_deliver.h"
#include "util/string.h"

extern "C"
{
    // va_ceiling_probe.S: build a ring-3 TrapFrame with frame->rip =
    // user_rip at kernel_stack_top and jump to the Linux syscall stub's
    // or shared IDT (`isr_common`) return gate.
    [[noreturn]] void VaProbeEnterLinuxReturnGate(duetos::u64 user_rip, duetos::u64 user_rsp,
                                                  duetos::u64 kernel_stack_top);
    [[noreturn]] void VaProbeEnterNativeReturnGate(duetos::u64 user_rip, duetos::u64 user_rsp,
                                                   duetos::u64 kernel_stack_top);
    // Ring-3 handler + restorer bytes for the Linux leg (.rodata).
    extern const duetos::u8 va_probe_gate_user_code_start[];
    extern const duetos::u8 va_probe_gate_user_restorer[];
    extern const duetos::u8 va_probe_gate_user_code_end[];
}

namespace duetos::arch
{

namespace
{

namespace lx = ::duetos::subsystems::linux::internal;

constexpr u64 kGateCodeVa = 0x0000000000400000ULL;
constexpr u64 kGateStackVa = 0x0000000000800000ULL;
constexpr u64 kGateStackPages = 4; // room for a Linux signal frame with XSAVE state
constexpr u64 kGateFrameBudget = 16;
constexpr u64 kTopPageFrameBudget = 32;
constexpr u64 kLegTimeoutTicks = 1000; // 10 s at 100 Hz
constexpr u64 kPollTicks = 5;

enum class GateLeg : u64
{
    Linux = 1,
    Native = 2,
};

constinit bool g_started = false;

void ProbeFail(const char* what, u64 value)
{
    {
        SerialLineGuard line;
        SerialWrite("[va-probe] FAIL ");
        SerialWrite(what);
        SerialWrite(" value=");
        SerialWriteHex(value);
        SerialWrite("\n");
    }
    KBP_PROBE_V(debug::ProbeId::kBootSelftestFail, 0x76610000ULL | (value & 0xFFFFULL));
}

void ProbeNote(const char* text, u64 value)
{
    SerialLineGuard line;
    SerialWrite("[va-probe] ");
    SerialWrite(text);
    SerialWriteHex(value);
    SerialWrite("\n");
}

// Poll until no task of `pid` is registered any more. Bounded.
bool WaitProcessGone(u64 pid)
{
    const u64 deadline = sched::SchedNowTicks() + kLegTimeoutTicks;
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

bool PrepareTopPageProbe(core::Process* child, void*)
{
    if (child == nullptr)
    {
        return false;
    }
    // Temporal W^X: the probe needs one page it may write and then execute
    // (MAP_JIT, RW+NX then RX, never W+X). Same opt-in as `jit=1` spawns.
    child->jit_wx_enabled = true;
    return true;
}

// Leg 1: the ring-3 ELF probe. Returns its pid, or 0.
u64 SpawnTopPageElf()
{
    core::CapSet caps = core::CapSetEmpty();
    core::CapSetAdd(caps, core::kCapSerialConsole); // its report lines reach COM1
    core::CapSetAdd(caps, core::kCapJitCode);       // MAP_JIT for the code page at the ceiling
    return core::SpawnElfLinux("top-page-probe", fs::generated::kBinTopPageProbeElfBytes,
                               fs::generated::kBinTopPageProbeElfBytes_len, caps, fs::RamfsSandboxRoot(),
                               kTopPageFrameBudget, core::kTickBudgetSandbox, caps, &PrepareTopPageProbe, nullptr);
}

// Ring-0 entry of a gate-leg task (same prologue as proc/spawn.cpp's
// Ring3UserEntry), then the injected return.
[[noreturn]] void GateLegTaskEntry(void* arg)
{
    const u64 kstack_top = sched::SchedPublishCurrentKernelStackTop();
    if (kstack_top == 0)
    {
        core::Panic("arch/va-probe", "gate probe without a kernel stack");
    }
    sched::SchedUserBootstrapComplete();
    const u64 user_rsp = kGateStackVa + kGateStackPages * mm::kPageSize - 64;
    if (static_cast<GateLeg>(reinterpret_cast<uptr>(arg)) == GateLeg::Linux)
    {
        VaProbeEnterLinuxReturnGate(mm::kUserCanonicalTopExclusive, user_rsp, kstack_top);
    }
    VaProbeEnterNativeReturnGate(mm::kUserCanonicalTopExclusive, user_rsp, kstack_top);
}

// Map one fresh frame at `va` in `as`. On failure the frame is returned.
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
        mm::FreeFrame(frame); // ownership stays with the caller on false
        return false;
    }
    return true;
}

// Legs 2 and 3: build the process and queue its task. Returns the pid, or 0.
u64 LaunchGateLeg(GateLeg leg)
{
    const bool linux_abi = (leg == GateLeg::Linux);
    auto as_r = mm::AddressSpaceCreate(kGateFrameBudget);
    if (!as_r.has_value())
    {
        ProbeFail("gate-leg address space", static_cast<u64>(leg));
        return 0;
    }
    mm::AddressSpace* as = as_r.value();

    u8* code = nullptr;
    bool mapped = MapFreshPage(as, kGateCodeVa, mm::kPagePresent | mm::kPageUser, &code);
    if (mapped)
    {
        // ud2 everywhere: the native leg never reaches ring 3, and the Linux
        // leg runs only the handler copied below.
        for (u64 i = 0; i + 1 < mm::kPageSize; i += 2)
        {
            code[i] = 0x0F;
            code[i + 1] = 0x0B;
        }
        if (linux_abi)
        {
            const u64 len = static_cast<u64>(va_probe_gate_user_code_end - va_probe_gate_user_code_start);
            if (len > mm::kPageSize)
            {
                core::Panic("arch/va-probe", "gate handler blob exceeds one page");
            }
            memcpy(code, va_probe_gate_user_code_start, len);
        }
    }
    for (u64 i = 0; mapped && i < kGateStackPages; ++i)
    {
        mapped = MapFreshPage(as, kGateStackVa + i * mm::kPageSize,
                              mm::kPagePresent | mm::kPageWritable | mm::kPageUser | mm::kPageNoExecute, nullptr);
    }
    if (!mapped)
    {
        mm::AddressSpaceRelease(as); // returns every frame already mapped
        ProbeFail("gate-leg mapping", static_cast<u64>(leg));
        return 0;
    }

    core::CapSet caps = core::CapSetEmpty();
    if (linux_abi)
    {
        core::CapSetAdd(caps, core::kCapSerialConsole); // the handler's report line
    }
    const char* name = linux_abi ? "va-gate-linux" : "va-gate-native";
    core::Process* proc = core::ProcessCreate(name, as, caps, fs::RamfsSandboxRoot(), kGateCodeVa, kGateStackVa,
                                              core::kTickBudgetSandbox);
    if (proc == nullptr)
    {
        ProbeFail("gate-leg process", static_cast<u64>(leg)); // ProcessCreate dropped the AS reference
        return 0;
    }
    if (linux_abi)
    {
        // Not yet published to the scheduler: no other context can see it.
        proc->abi_flavor = core::kAbiLinux;
        const u64 restorer_off = static_cast<u64>(va_probe_gate_user_restorer - va_probe_gate_user_code_start);
        auto& act = proc->linux_sigactions[lx::kLinuxSigsegv];
        act.handler_va = kGateCodeVa;
        act.flags = lx::kLinuxSaSiginfoFlag | lx::kLinuxSaRestorerFlag;
        act.restorer_va = kGateCodeVa + restorer_off;
        act.mask = 0;
    }
    const u64 pid = proc->pid;
    ProbeNote(linux_abi ? "rip-gate linux leg queued (expect SIGSEGV SI_KERNEL) pid="
                        : "rip-gate native leg queued (expect cancel reason=UserFault) pid=",
              pid);
    if (!sched::SchedCreateUser(&GateLegTaskEntry, reinterpret_cast<void*>(static_cast<uptr>(leg)), name, proc).created)
    {
        ProbeFail("gate-leg task", static_cast<u64>(leg)); // SchedCreateUser released the Process
        return 0;
    }
    return pid;
}

bool RunLeg(const char* label, u64 pid)
{
    if (pid == 0)
    {
        return false;
    }
    if (!WaitProcessGone(pid))
    {
        ProbeFail(label, pid);
        return false;
    }
    {
        SerialLineGuard line;
        SerialWrite("[va-probe] ");
        SerialWrite(label);
        SerialWrite(" done pid=");
        SerialWriteHex(pid);
        SerialWrite(" (process gone)\n");
    }
    return true;
}

} // namespace

void VaCeilingProbeRunIfRequested()
{
    CstarCompatProbeRunIfRequested();
    char value[16] = {};
    const char* cmdline = core::FindBootCmdline(0);
    if (!core::CmdlineValue(cmdline, "va_probe", value, sizeof(value)) || !core::StrEqual(value, "top-page"))
    {
        return;
    }
    if (__atomic_exchange_n(&g_started, true, __ATOMIC_ACQ_REL))
    {
        return;
    }
    SerialWrite("[va-probe] start va_probe=top-page\n");

    const u64 top_pid = SpawnTopPageElf();
    if (top_pid == 0)
    {
        ProbeFail("top-page ELF spawn", 0);
    }
    const bool top_ok = RunLeg("top-page leg", top_pid);
    const bool linux_ok = RunLeg("rip-gate linux leg", LaunchGateLeg(GateLeg::Linux));
    const bool native_ok = RunLeg("rip-gate native leg", LaunchGateLeg(GateLeg::Native));

    // Process-level completion only. The ring-3 verdicts (`[smoke]
    // top-page-syscall OK`, the linux leg's handler line, the gate refusal
    // lines, the one tolerated kill) are graded by the smoke's verdict tool.
    if (top_ok && linux_ok && native_ok)
    {
        SerialWrite("[va-probe] all legs finished\n");
    }
    else
    {
        ProbeFail("legs unfinished", (top_ok ? 0 : 1) | (linux_ok ? 0 : 2) | (native_ok ? 0 : 4));
    }
}

} // namespace duetos::arch
