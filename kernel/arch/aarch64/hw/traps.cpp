#include "arch/aarch64/hw/traps.h"

#include "arch/aarch64/exc_dispatch.h"
#include "arch/aarch64/hw/console.h"
#include "arch/aarch64/hw/gic.h"
#include "arch/aarch64/hw/hw.h"
#include "arch/aarch64/hw/nmi.h"
#include "arch/aarch64/hw/sched.h"
#include "arch/aarch64/hw/user.h"
#include "core/panic.h"

/*
 * DuetOS - AArch64 exception handlers (see traps.h).
 */

namespace duetos::arch::aarch64::hw
{

namespace
{

constexpr u16 kSelfTestBrkImm = 0xD0E7;

enum class Expect : u8
{
    kNone = 0,
    kBrk,
    kDataAbort,
    kWriteAbort, // data abort caused by a write (ESR ISS.WnR)
};

volatile Expect g_expect = Expect::kNone;
volatile bool g_caught = false;
u64 g_sync_count = 0;

void PrintSyndrome(const char* origin, const Arm64TrapFrame* f)
{
    const EsrEl1 esr{f->esr_el1};
    ConsoleWrite("[trap] ");
    ConsoleWrite(origin);
    ConsoleWrite(": EC=");
    ConsoleWriteHex(esr.EcRaw());
    ConsoleWrite(" (");
    ConsoleWrite(ExceptionClassName(esr.Ec()));
    ConsoleWrite(") ESR=");
    ConsoleWriteHex(f->esr_el1);
    ConsoleWrite(" FAR=");
    ConsoleWriteHex(f->far_el1);
    ConsoleWrite(" ELR=");
    ConsoleWriteHex(f->elr_el1);
    ConsoleWrite(" SPSR=");
    ConsoleWriteHex(f->spsr_el1);
    ConsoleWrite("\n");

    const ExceptionClass ec = esr.Ec();
    const bool is_abort = ec == ExceptionClass::kDataAbortCurr || ec == ExceptionClass::kDataAbortLower ||
                          ec == ExceptionClass::kInstAbortCurr || ec == ExceptionClass::kInstAbortLower;
    if (is_abort)
    {
        const bool is_insn = ec == ExceptionClass::kInstAbortCurr || ec == ExceptionClass::kInstAbortLower;
        const bool from_el0 = ec == ExceptionClass::kDataAbortLower || ec == ExceptionClass::kInstAbortLower;
        const FaultStatusInfo fi = DecodeFaultStatus(esr, is_insn, from_el0);
        ConsoleWrite("[trap]   fault: ");
        ConsoleWrite(FaultStatusName(fi.kind));
        if (fi.has_level)
        {
            ConsoleWrite(" level ");
            ConsoleWriteDec(fi.level);
        }
        ConsoleWrite(is_insn ? " (instruction fetch)" : (fi.is_write ? " (write)" : " (read)"));
        ConsoleWrite(fi.far_valid ? "" : " FAR not valid");
        ConsoleWrite("\n");
    }
}

void DumpRegisters(const Arm64TrapFrame* f)
{
    for (u32 i = 0; i < 31; ++i)
    {
        ConsoleWrite((i % 4u) == 0u ? "[trap]   " : "  ");
        ConsoleWrite("x");
        ConsoleWriteDec(i);
        ConsoleWrite(i < 10 ? "  = " : " = ");
        ConsoleWriteHex(f->x[i]);
        if ((i % 4u) == 3u || i == 30u)
        {
            ConsoleWrite("\n");
        }
    }
    ConsoleWrite("[trap]   sp  = ");
    ConsoleWriteHex(f->sp_el0);
    ConsoleWrite("\n");
}

[[noreturn]] void Fatal(const char* origin, const Arm64TrapFrame* f, const char* why)
{
    PrintSyndrome(origin, f);
    DumpRegisters(f);
    core::PanicWithValue("arch/aarch64/trap", why, f->esr_el1);
}

} // namespace

bool TrapSelfTest(u64 unmapped_va, u64 readonly_va)
{
    bool ok = true;

    g_caught = false;
    g_expect = Expect::kBrk;
    // x0 carries a marker into the trap: AArch64KernelSyncEntry parks the
    // interrupted x0 in TPIDRRO_EL0, which EL0 can read, so it must be cleared
    // again before the handler runs (no kernel register value may outlive the
    // entry stub).
    constexpr u64 kTpidrroMarker = 0xD0E75EED7EA10001ULL;
    asm volatile("mov x0, %0\n\t"
                 "brk #0xD0E7"
                 :
                 : "r"(kTpidrroMarker)
                 : "x0", "memory");
    ok = ok && g_caught;
    u64 tpidrro = ~0ULL;
    asm volatile("mrs %0, tpidrro_el0" : "=r"(tpidrro));
    if (tpidrro == 0)
    {
        ConsoleWrite("[trap] tpidrro_el0 clear after EL1 sync PASS (no kernel x0 left in the EL0-readable register)\n");
    }
    else
    {
        ConsoleWrite("[trap] tpidrro_el0 clear after EL1 sync FAIL: kernel x0 left in the EL0-readable register: ");
        ConsoleWriteHex(tpidrro);
        ConsoleWrite("\n");
        ok = false;
    }

    g_caught = false;
    g_expect = Expect::kDataAbort;
    u64 sink = 0;
    asm volatile("ldr %0, [%1]" : "=r"(sink) : "r"(unmapped_va) : "memory");
    (void)sink;
    ok = ok && g_caught;

    // Store the value the read-only page already holds: if the mapping
    // were (wrongly) writable the store is harmless.
    g_caught = false;
    const u64 same = *reinterpret_cast<volatile const u64*>(readonly_va);
    g_expect = Expect::kWriteAbort;
    asm volatile("str %0, [%1]" ::"r"(same), "r"(readonly_va) : "memory");
    ok = ok && g_caught;

    g_expect = Expect::kNone;
    return ok;
}

void TrapPrintSyndrome(const char* origin, const Arm64TrapFrame* frame)
{
    PrintSyndrome(origin, frame);
}

u64 TrapSyncCount()
{
    return g_sync_count;
}

} // namespace duetos::arch::aarch64::hw

// ---------------------------------------------------------------------------
// Entry points called by exceptions.S (C linkage, frame on the SP_EL1 stack).
// ---------------------------------------------------------------------------
namespace hw = ::duetos::arch::aarch64::hw;
using ::duetos::arch::aarch64::Arm64TrapFrame;
using ::duetos::arch::aarch64::EsrEl1;
using ::duetos::arch::aarch64::ExceptionClass;

extern "C"
{

    void AArch64KernelSyncException(Arm64TrapFrame* frame);
    void AArch64KernelIrq(Arm64TrapFrame* frame);
    void AArch64KernelFiq(Arm64TrapFrame* frame);
    void AArch64KernelSError(Arm64TrapFrame* frame);
    void AArch64UserSyncException(Arm64TrapFrame* frame);
    void AArch64UserIrq(Arm64TrapFrame* frame);
    void AArch64UserFiq(Arm64TrapFrame* frame);
    void AArch64UserSError(Arm64TrapFrame* frame);
    void AArch64UnhandledException(Arm64TrapFrame* frame);
    [[noreturn]] void AArch64KernelStackOverflow(Arm64TrapFrame* frame);

    // exceptions.S AArch64KernelStackOverflowStub, on this CPU's overflow
    // stack; frame->sp_el0 holds the SP that ran into the guard.
    [[noreturn]] void AArch64KernelStackOverflow(Arm64TrapFrame* frame)
    {
        ++hw::g_sync_count;
        hw::PrintSyndrome("EL1 sync on a kernel stack that hit its guard page", frame);
        (void)hw::NmiWindowOpen(); // the kill path takes rq_locks: stay reachable by the panic stop
        hw::SchedKillOnStackOverflow(frame->sp_el0 - sizeof(Arm64TrapFrame), frame->far_el1, frame->elr_el1);
    }

    void AArch64KernelSyncException(Arm64TrapFrame* frame)
    {
        ++hw::g_sync_count;
        const EsrEl1 esr{frame->esr_el1};
        const ExceptionClass ec = esr.Ec();
        const hw::Expect expect = hw::g_expect;
        const bool brk_hit =
            expect == hw::Expect::kBrk && ec == ExceptionClass::kBrk && esr.SvcImm16() == hw::kSelfTestBrkImm;
        const bool is_write = (esr.Iss() & (1u << 6)) != 0; // ISS.WnR
        const bool abort_hit = (expect == hw::Expect::kDataAbort && ec == ExceptionClass::kDataAbortCurr) ||
                               (expect == hw::Expect::kWriteAbort && ec == ExceptionClass::kDataAbortCurr && is_write);
        if (brk_hit || abort_hit)
        {
            hw::PrintSyndrome("EL1 sync (expected, boot self-check)", frame);
            hw::g_caught = true;
            hw::g_expect = hw::Expect::kNone;
            frame->elr_el1 += 4; // skip the faulting instruction (A64: fixed 4 bytes)
            return;
        }
        hw::Fatal("EL1 sync", frame, "unhandled EL1 synchronous exception");
    }

    void AArch64KernelIrq(Arm64TrapFrame* /*frame*/)
    {
        // Pseudo-NMI: an NMI-class interrupt taken inside a PMR-masked
        // section must not reschedule (the section may hold rq_lock or any
        // other lock); its handler is lock-free and leaves the PMR as is.
        const bool pmr_mode = hw::IrqPmrMasking();
        const ::duetos::u64 pmr_in = pmr_mode ? DUETOS_A64_READ_SYSREG(icc_pmr_el1) : 0;
        (void)hw::GicHandlePendingIrqs();
        if (pmr_mode && pmr_in <= hw::kPmrIrqMasked)
        {
            hw::NmiNoteMaskedEntry();
            return;
        }
        // The preemption point runs NMI-able too (it spins on rq_locks). On
        // return, back to the entry state whatever PMR mask the thread we
        // switched from left behind.
        (void)hw::NmiWindowOpen();
        hw::SchedIrqExit(); // preemption point: may switch threads and return later
        hw::NmiWindowClose(pmr_in);
    }

    void AArch64KernelFiq(Arm64TrapFrame* frame)
    {
        hw::Fatal("EL1 FIQ", frame, "unexpected FIQ (no group-0 secure sources configured)");
    }

    void AArch64KernelSError(Arm64TrapFrame* frame)
    {
        hw::Fatal("EL1 SError", frame, "asynchronous SError");
    }

    void AArch64UserSyncException(Arm64TrapFrame* frame)
    {
        // Syscalls run with normal IRQs masked; with the pseudo-NMI that is
        // the PMR, so an NMI (panic stop) still reaches a blocked syscall.
        (void)hw::NmiWindowOpen();
        hw::UserSyncException(frame); // SVC dispatch; any fault kills the process, not the kernel
        hw::IrqMaskForEret();         // EL0 runs with the PMR open
    }

    void AArch64UserIrq(Arm64TrapFrame* /*frame*/)
    {
        (void)hw::GicHandlePendingIrqs();
        (void)hw::NmiWindowOpen(); // the preemption point runs NMI-able (see AArch64KernelIrq)
        hw::SchedIrqExit();
        hw::UserReturnToEl0Check(); // exit_group / fatal fault in a sibling thread
        hw::IrqMaskForEret();       // EL0 runs with the PMR open whatever the last switch left
    }

    void AArch64UserFiq(Arm64TrapFrame* frame)
    {
        hw::Fatal("EL0 FIQ", frame, "unexpected FIQ from EL0");
    }

    void AArch64UserSError(Arm64TrapFrame* frame)
    {
        hw::Fatal("EL0 SError", frame, "asynchronous SError from EL0");
    }

    void AArch64UnhandledException(Arm64TrapFrame* frame)
    {
        hw::Fatal("unexpected vector (SP0 or AArch32)", frame, "exception through an unused vector slot");
    }

} // extern "C"
