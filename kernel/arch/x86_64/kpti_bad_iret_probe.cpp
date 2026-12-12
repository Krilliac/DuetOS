/*
 * DuetOS - KPTI bad-iret fault injection (x86_64), opt-in boot self-test.
 *
 * kpti_entry.S converts a #NP/#SS/#GP raised by kpti_return_to_user's
 * iretq (CPL0, user root + user GS live, trampoline stack) into a ring-3
 * fault on the task's own kernel stack. No well-formed boot reaches that
 * path, so this probe forces it: a sandboxed native process (no caps)
 * "returns" to ring 3 through kpti_return_to_user with a null SS selector.
 * iretq to CPL3 with SS = 0 raises #GP(0) at CPL0 on the exit path's
 * iretq. Expected outcome:
 *   - the conversion runs exactly once (g_kpti_bad_iret_entries + 1);
 *   - TrapDispatch sees a ring-3 #GP, logs [task-kill], and the task exits
 *     (no SEH: not a PE), so its AddressSpace is torn down;
 *   - no CPL0 panic, no #DF, no re-delivery loop (a loop would bump the
 *     counter repeatedly and the AS would never be torn down).
 * The teardown hook (KptiSelfTestOnRoot -> KptiBadIretProbeOnTeardown)
 * prints `[kpti-selftest] bad-iret probe PASS` or FAIL.
 *
 * Opt-in (cmdline `kpti_probe=bad-iret`) because the deliberate kill emits
 * a [task-kill] line, which the default boot verdicts treat as a failure.
 *
 * Thread affinity: KptiBadIretProbeMaybeStart runs once, from the first
 * KptiSelfTestOnRoot PASS (task context, may sleep). The launcher is an
 * ordinary kernel task. State is three atomics; at most one probe per boot.
 */

#include "arch/x86_64/kpti.h"

#include "arch/x86_64/gdt.h"
#include "arch/x86_64/serial.h"
#include "core/boot_cmdline.h"
#include "core/panic.h"
#include "cpu/percpu.h"
#include "debug/probes.h"
#include "fs/ramfs.h"
#include "log/klog.h"
#include "mm/address_space.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "util/string.h"

extern "C"
{
    extern duetos::u64 g_kpti_bad_iret_entries;
    // kpti_entry.S: builds {rip, cs=0x2B, rflags=0x202, rsp, ss=0} and jumps to
    // kpti_return_to_user with IF=0 and the kernel GS live.
    [[noreturn]] void KptiBadIretProbeEnter(duetos::u64 user_rip, duetos::u64 user_rsp);
}

namespace duetos::arch
{

namespace
{

constexpr u64 kProbeCodeVa = 0x0000000000400000ULL;
constexpr u64 kProbeStackVa = 0x0000000000800000ULL;

constinit bool g_probe_started = false;
constinit const u64* g_probe_pml4 = nullptr; // published before the probe task is runnable
constinit u64 g_probe_baseline = 0;

void ProbeFail(u64 code, u64 value)
{
    KLOG_WARN_V("arch/kpti", "bad-iret probe FAIL code", code);
    SerialWrite("[kpti-selftest] FAIL bad-iret-probe code=");
    SerialWriteHex(code);
    SerialWrite(" value=");
    SerialWriteHex(value);
    SerialWrite("\n");
    KBP_PROBE_V(debug::ProbeId::kBootSelftestFail, 0x6B710000ULL | code);
}

// Ring-0 entry of the probe task (same prologue as proc/spawn.cpp's
// Ring3UserEntry), then the poisoned return to ring 3.
[[noreturn]] void ProbeTaskEntry(void*)
{
    const u64 kstack_top = sched::SchedCurrentKernelStackTop();
    if (kstack_top == 0)
    {
        core::Panic("arch/kpti", "bad-iret probe without a kernel stack");
    }
    TssSetRsp0(kstack_top);
    cpu::CurrentCpu()->kernel_rsp = kstack_top;
    sched::SchedUserBootstrapComplete();
    KptiBadIretProbeEnter(kProbeCodeVa, kProbeStackVa + mm::kPageSize - 8);
}

// Kernel task: builds the probe process outside any AddressSpace mutation
// guard (KptiSelfTestOnRoot runs inside one).
void ProbeLaunch(void*)
{
    auto as_r = mm::AddressSpaceCreate(mm::kFrameBudgetSandbox);
    if (!as_r.has_value())
    {
        ProbeFail(1, 0);
        return;
    }
    mm::AddressSpace* as = as_r.value();
    const mm::PhysAddr code_frame = mm::AllocateFrame().value_or(mm::kNullFrame);
    const mm::PhysAddr stack_frame = mm::AllocateFrame().value_or(mm::kNullFrame);
    if (code_frame == mm::kNullFrame || stack_frame == mm::kNullFrame)
    {
        // The AS has no owner yet; the frames are returned to the allocator.
        if (code_frame != mm::kNullFrame)
        {
            mm::FreeFrame(code_frame);
        }
        if (stack_frame != mm::kNullFrame)
        {
            mm::FreeFrame(stack_frame);
        }
        mm::AddressSpaceRelease(as);
        ProbeFail(2, 0);
        return;
    }
    // ud2-filled: never executed (the iretq faults first), but never benign.
    auto* code = static_cast<u8*>(mm::PhysToVirt(code_frame));
    for (u64 i = 0; i < mm::kPageSize; i += 2)
    {
        code[i] = 0x0F;
        code[i + 1] = 0x0B;
    }
    memset(mm::PhysToVirt(stack_frame), 0, mm::kPageSize);
    mm::AddressSpaceMapUserPage(as, kProbeCodeVa, code_frame, mm::kPagePresent | mm::kPageUser);
    mm::AddressSpaceMapUserPage(as, kProbeStackVa, stack_frame,
                                mm::kPagePresent | mm::kPageWritable | mm::kPageUser | mm::kPageNoExecute);

    const u64* pml4 = as->pml4_virt;
    core::Process* proc = core::ProcessCreate("kpti-bad-iret-probe", as, core::CapSetEmpty(), fs::RamfsSandboxRoot(),
                                              kProbeCodeVa, kProbeStackVa, core::kTickBudgetSandbox);
    if (proc == nullptr)
    {
        ProbeFail(3, 0); // ProcessCreate dropped the AS reference
        return;
    }
    __atomic_store_n(&g_probe_baseline, __atomic_load_n(&g_kpti_bad_iret_entries, __ATOMIC_RELAXED), __ATOMIC_RELAXED);
    __atomic_store_n(&g_probe_pml4, pml4, __ATOMIC_RELEASE);
    SerialWrite("[kpti-selftest] bad-iret probe queued pid=");
    SerialWriteHex(proc->pid);
    SerialWrite(" (expect one ring-3 #GP + task-kill)\n");
    if (!sched::SchedCreateUser(&ProbeTaskEntry, nullptr, "kpti-bad-iret-probe", proc).created)
    {
        // SchedCreateUser released the Process. If that already tore the AS
        // down, the teardown hook consumed g_probe_pml4 and printed FAIL
        // code=6 (zero conversions); otherwise retire the probe here.
        if (__atomic_exchange_n(&g_probe_pml4, static_cast<const u64*>(nullptr), __ATOMIC_ACQ_REL) != nullptr)
        {
            ProbeFail(4, 0);
        }
    }
}

} // namespace

void KptiBadIretProbeMaybeStart()
{
    char value[16] = {};
    const char* cmdline = core::FindBootCmdline(0);
    if (!core::CmdlineValue(cmdline, "kpti_probe", value, sizeof(value)) || !core::StrEqual(value, "bad-iret"))
    {
        return;
    }
    if (__atomic_exchange_n(&g_probe_started, true, __ATOMIC_ACQ_REL))
    {
        return;
    }
    if (!sched::SchedCreate(&ProbeLaunch, nullptr, "kpti-probe-launch").created)
    {
        ProbeFail(5, 0);
    }
}

bool KptiBadIretProbeOnTeardown(const u64* kernel_pml4)
{
    const u64* probe = __atomic_load_n(&g_probe_pml4, __ATOMIC_ACQUIRE);
    if (probe == nullptr || probe != kernel_pml4)
    {
        return false;
    }
    if (__atomic_exchange_n(&g_probe_pml4, static_cast<const u64*>(nullptr), __ATOMIC_ACQ_REL) != probe)
    {
        return true; // retired concurrently by the launcher's failure path
    }
    const u64 conversions = __atomic_load_n(&g_kpti_bad_iret_entries, __ATOMIC_RELAXED) -
                            __atomic_load_n(&g_probe_baseline, __ATOMIC_RELAXED);
    if (conversions != 1)
    {
        ProbeFail(6, conversions);
        return true;
    }
    SerialWrite("[kpti-selftest] bad-iret probe PASS conversions=1 (CPL0 iretq #GP -> ring-3 #GP, task killed)\n");
    return true;
}

} // namespace duetos::arch
