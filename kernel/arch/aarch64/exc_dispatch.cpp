#include "arch/aarch64/exc_dispatch.h"

#include "arch/aarch64/gicv3.h"
#include "arch/aarch64/pl011_uart.h"
#include "arch/aarch64/psci_virt.h"
#include "arch/x86_64/serial.h"
#include "debug/probes.h"

namespace duetos::arch::aarch64
{

namespace
{

u32 SynthReadIar1(void* ctx)
{
    return static_cast<SyntheticGicCpuInterface*>(ctx)->ReadIar1();
}

void SynthWriteEoir1(void* ctx, u32 intid)
{
    static_cast<SyntheticGicCpuInterface*>(ctx)->WriteEoir1(intid);
}

bool SynthOnIrq(void* ctx, u32 intid, Arm64TrapFrame* frame)
{
    return static_cast<SyntheticGicCpuInterface*>(ctx)->HandleIrq(intid, frame);
}

// ---------------------------------------------------------------------------
// Self-test support (file-scope BSS so stack frames stay well below 2 KiB)
// ---------------------------------------------------------------------------

struct SelfTestGicStub
{
    u64 dist_base;
    u64 redist_base;
    u32 gicd_ctlr;
    u32 gicd_typer;
    u32 gicr_ctlr;
    u32 gicr_waker;
};

SyntheticPl011Uart s_selftest_pl011{};
Pl011Uart s_selftest_uart{};
SyntheticPsciConduit s_selftest_psci{};
PsciCpuTable s_selftest_cpu_table{};
SyntheticGicCpuInterface s_selftest_gic_cpu_if{};
SelfTestGicStub s_selftest_gic_mmio{};

u32 SelfTestGicStubRead32(void* ctx, u64 base, u32 off)
{
    const auto* m = static_cast<const SelfTestGicStub*>(ctx);
    if (base == m->dist_base)
    {
        if (off == gicd::kCtlr)
        {
            return m->gicd_ctlr;
        }
        if (off == gicd::kTyper)
        {
            return m->gicd_typer;
        }
        return 0u;
    }
    if (base == m->redist_base)
    {
        if (off == gicr::kCtlr)
        {
            return m->gicr_ctlr;
        }
        if (off == gicr::kWaker)
        {
            return m->gicr_waker;
        }
        return 0u;
    }
    return 0u;
}

void SelfTestGicStubWrite32(void* ctx, u64 base, u32 off, u32 val)
{
    auto* m = static_cast<SelfTestGicStub*>(ctx);
    if (base == m->dist_base && off == gicd::kCtlr)
    {
        m->gicd_ctlr = val & ~gicd::kCtlrRwp;
        return;
    }
    if (base == m->redist_base && off == gicr::kWaker)
    {
        m->gicr_waker = val & gicr::kWakerProcessorSleep;
    }
}

struct SelfTestSyncTracker
{
    u64 last_syscall_nr = 0u;
    u64 last_arg0 = 0u;
    u64 last_arg1 = 0u;
    u32 syscall_calls = 0u;
    u32 abort_calls = 0u;
    bool resolve_abort = false;
};

i64 SelfTestSyscallHandler(void* ctx, Arm64TrapFrame* /*frame*/, u64 syscall_nr, u64 a0, u64 a1, u64 /*a2*/, u64 /*a3*/,
                           u64 /*a4*/, u64 /*a5*/)
{
    auto* t = static_cast<SelfTestSyncTracker*>(ctx);
    ++t->syscall_calls;
    t->last_syscall_nr = syscall_nr;
    t->last_arg0 = a0;
    t->last_arg1 = a1;
    return static_cast<i64>(a0 + a1);
}

bool SelfTestAbortHandler(void* ctx, Arm64TrapFrame* /*frame*/, const FaultStatusInfo& /*fault*/, u64 /*far_el1*/)
{
    auto* t = static_cast<SelfTestSyncTracker*>(ctx);
    ++t->abort_calls;
    return t->resolve_abort;
}

bool RunPl011SelfTest()
{
    // 1. Baud divisor math: 24 MHz @ 115200 -> IBRD=13, FBRD=1.
    Pl011BaudDivisor div{};
    if (ComputePl011BaudDivisor(kQemuVirtPl011ClockHz, kPl011DefaultBaud, &div) != Pl011Status::kOk)
    {
        return false;
    }
    if (static_cast<u32>(div.ibrd) != 13u || static_cast<u32>(div.fbrd) != 1u)
    {
        return false;
    }

    // 2. 0xFFFFFFFF absent-hardware guard.
    s_selftest_pl011.Reset(kQemuVirtPl011Base);
    s_selftest_pl011.SetAbsent(true);
    const Pl011RegOps ops = MakeSyntheticPl011Ops(&s_selftest_pl011);
    if (s_selftest_uart.Init(ops, kQemuVirtPl011Base) != Pl011Status::kHardwareAbsent)
    {
        return false;
    }

    // 3. Normal init, TX with bounded FIFO poll, RX nonblocking read.
    s_selftest_pl011.Reset(kQemuVirtPl011Base);
    s_selftest_pl011.SetTxFullStallPolls(2u);
    if (s_selftest_uart.Init(ops, kQemuVirtPl011Base, kQemuVirtPl011ClockHz, kPl011DefaultBaud, 32u) !=
        Pl011Status::kOk)
    {
        return false;
    }
    u32 written = 0u;
    if (s_selftest_uart.WriteString("OK", &written) != Pl011Status::kOk || written != 2u)
    {
        return false;
    }
    u8 ch0 = 0u;
    u8 ch1 = 0u;
    if (!s_selftest_pl011.PopTxByte(&ch0) || !s_selftest_pl011.PopTxByte(&ch1) || ch0 != static_cast<u8>('O') ||
        ch1 != static_cast<u8>('K'))
    {
        return false;
    }

    if (!s_selftest_pl011.InjectRxByte(static_cast<u8>('A')))
    {
        return false;
    }
    u8 rx_ch = 0u;
    if (s_selftest_uart.ReadByteNonblocking(&rx_ch) != Pl011Status::kOk || rx_ch != static_cast<u8>('A'))
    {
        return false;
    }
    return s_selftest_uart.ReadByteNonblocking(&rx_ch) == Pl011Status::kRxEmpty;
}

bool RunPsciSelfTest()
{
    s_selftest_psci.Reset(4u, 0u);
    const PsciCallOps ops = MakeSyntheticPsciOps(&s_selftest_psci, PsciConduitType::kHvc);

    PsciClient client{};
    if (client.Init(ops) != PsciReturn::kSuccess)
    {
        return false;
    }
    if (static_cast<u32>(client.VersionMajor()) != 1u || static_cast<u32>(client.VersionMinor()) != 0u ||
        !client.has_cpu_on)
    {
        return false;
    }

    // Bring up 3 secondary CPUs (MPIDRs 1, 2, 3).
    if (!s_selftest_cpu_table.InitUniformCluster(4u, 0u))
    {
        return false;
    }
    u32 started = 0u;
    if (client.BringUpSecondaries(&s_selftest_cpu_table, 0x40080000ULL, &started) != PsciReturn::kSuccess ||
        started != 3u)
    {
        return false;
    }

    // Already-on and invalid MPIDR checks.
    if (client.CpuOn(1ULL, 0x40080000ULL, 1ULL) != PsciReturn::kAlreadyOn)
    {
        return false;
    }
    if (client.CpuOn(99ULL, 0x40080000ULL, 0ULL) != PsciReturn::kInvalidParameters)
    {
        return false;
    }

    // AFFINITY_INFO reports CPU 2 ON; SYSTEM_RESET succeeds.
    PsciAffinityState aff_st = PsciAffinityState::kOff;
    if (client.AffinityInfo(2ULL, 0u, &aff_st) != PsciReturn::kSuccess || aff_st != PsciAffinityState::kOn)
    {
        return false;
    }
    return client.SystemReset() == PsciReturn::kSuccess && s_selftest_psci.system_reset_requested;
}

bool RunExcDispatchSelfTest()
{
    // 1. EL0 SVC #0 routing with return value written into x[0].
    Arm64TrapFrame frame{};
    frame.x[0] = 17ULL;
    frame.x[1] = 25ULL;
    frame.x[8] = 64ULL; // syscall nr
    frame.esr_el1 = MakeEsrEl1(ExceptionClass::kSvc64, true, 0u);

    SelfTestSyncTracker tracker{};
    Arm64SyncCallbacks cbs{};
    cbs.ctx = &tracker;
    cbs.on_syscall = &SelfTestSyscallHandler;
    cbs.on_abort = &SelfTestAbortHandler;

    const Arm64SyncDispatchResult svc_res = DispatchArm64SyncException(&frame, true, cbs);
    if (svc_res.action != Arm64TrapAction::kResume || !svc_res.handled || svc_res.syscall_ret != 42 ||
        frame.x[0] != 42ULL || tracker.syscall_calls != 1u || tracker.last_syscall_nr != 64ULL)
    {
        return false;
    }

    // 2. Unhandled EL0 data abort terminates task cleanly without crashing.
    frame = Arm64TrapFrame{};
    frame.esr_el1 = MakeEsrEl1(ExceptionClass::kDataAbortLower, true, 0x47u); // Translation L3, WnR=1.
    frame.far_el1 = 0x0000000012345000ULL;
    const Arm64SyncDispatchResult da_res = DispatchArm64SyncException(&frame, true, cbs);
    if (da_res.action != Arm64TrapAction::kTerminateTask || da_res.fault.kind != FaultStatusKind::kTranslation ||
        static_cast<u32>(da_res.fault.level) != 3u || !da_res.fault.is_write || da_res.far_el1 != 0x0000000012345000ULL)
    {
        return false;
    }

    // 3. IRQ dispatch with GicV3State + spurious INTID 1023 safety.
    s_selftest_gic_mmio = SelfTestGicStub{};
    s_selftest_gic_mmio.dist_base = 0x08000000ULL;
    s_selftest_gic_mmio.redist_base = 0x080A0000ULL;
    s_selftest_gic_mmio.gicd_typer = 1u; // SPIs 32..63

    GicRegOps gic_ops{};
    gic_ops.ctx = &s_selftest_gic_mmio;
    gic_ops.read32 = &SelfTestGicStubRead32;
    gic_ops.write32 = &SelfTestGicStubWrite32;

    GicV3State gic{};
    if (gic.InitDistributor(gic_ops, s_selftest_gic_mmio.dist_base, 16u) != GicStatus::kOk ||
        gic.InitRedistributor(s_selftest_gic_mmio.redist_base) != GicStatus::kOk)
    {
        return false;
    }

    s_selftest_gic_cpu_if.Reset();
    if (!s_selftest_gic_cpu_if.EnqueueIntId(kQemuVirtPl011IntId))
    {
        return false;
    }
    const Arm64IrqOps irq_ops = MakeSyntheticIrqOps(&s_selftest_gic_cpu_if);

    const Arm64IrqDispatchResult irq_res = DispatchArm64Irq(&frame, &gic, irq_ops);
    if (irq_res.spurious || !irq_res.handled || !irq_res.eoi_written || !irq_res.valid_for_gic ||
        irq_res.intid != kQemuVirtPl011IntId || s_selftest_gic_cpu_if.eoi_writes != 1u)
    {
        return false;
    }

    // Empty queue returns spurious INTID 1023 -> MUST NOT write EOIR1.
    const Arm64IrqDispatchResult spur_res = DispatchArm64Irq(&frame, &gic, irq_ops);
    return spur_res.spurious && spur_res.intid == kIntIdSpurious && !spur_res.eoi_written &&
           s_selftest_gic_cpu_if.eoi_writes == 1u;
}

void EmitPlatformFail(const char* detail)
{
    arch::SerialWrite("[aarch64-platform-selftest] FAIL (");
    arch::SerialWrite(detail);
    arch::SerialWrite(")\n");
    KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x210Du);
}

} // namespace

FaultStatusInfo DecodeFaultStatus(EsrEl1 esr, bool is_instruction, bool is_from_el0)
{
    FaultStatusInfo info{};
    const u32 fsc = static_cast<u32>(esr.Fsc());
    info.raw_fsc = static_cast<u8>(fsc);
    info.is_instruction = is_instruction;
    info.is_from_el0 = is_from_el0;
    info.is_write = (!is_instruction) && esr.WnR();
    info.far_valid = !esr.FnV();

    if (fsc <= 0x03u)
    {
        info.kind = FaultStatusKind::kAddressSize;
        info.level = static_cast<u8>(fsc & 0x03u);
        info.has_level = true;
    }
    else if (fsc >= 0x04u && fsc <= 0x07u)
    {
        info.kind = FaultStatusKind::kTranslation;
        info.level = static_cast<u8>(fsc & 0x03u);
        info.has_level = true;
    }
    else if (fsc >= 0x08u && fsc <= 0x0Bu)
    {
        info.kind = FaultStatusKind::kAccessFlag;
        info.level = static_cast<u8>(fsc & 0x03u);
        info.has_level = true;
    }
    else if (fsc >= 0x0Cu && fsc <= 0x0Fu)
    {
        info.kind = FaultStatusKind::kPermission;
        info.level = static_cast<u8>(fsc & 0x03u);
        info.has_level = true;
    }
    else if (fsc == 0x10u)
    {
        info.kind = FaultStatusKind::kSyncExternal;
        info.has_level = false;
    }
    else if (fsc >= 0x14u && fsc <= 0x17u)
    {
        info.kind = FaultStatusKind::kSyncExternal;
        info.level = static_cast<u8>(fsc & 0x03u);
        info.has_level = true;
    }
    else if (fsc == 0x21u)
    {
        info.kind = FaultStatusKind::kAlignment;
        info.has_level = false;
    }
    else if (fsc == 0x30u)
    {
        info.kind = FaultStatusKind::kTlbConflict;
        info.has_level = false;
    }
    else
    {
        info.kind = FaultStatusKind::kUnknown;
        info.has_level = false;
    }

    return info;
}

const char* ExceptionClassName(ExceptionClass ec)
{
    switch (ec)
    {
    case ExceptionClass::kUnknown:
        return "UNKNOWN";
    case ExceptionClass::kWfiWfe:
        return "WFI_WFE";
    case ExceptionClass::kFpSimdAccess:
        return "FP_SIMD_ACCESS";
    case ExceptionClass::kIllegalExecState:
        return "ILLEGAL_EXEC_STATE";
    case ExceptionClass::kSvc32:
        return "SVC32";
    case ExceptionClass::kSvc64:
        return "SVC64";
    case ExceptionClass::kHvc64:
        return "HVC64";
    case ExceptionClass::kSmc64:
        return "SMC64";
    case ExceptionClass::kMsrMrsTrap:
        return "MSR_MRS_TRAP";
    case ExceptionClass::kInstAbortLower:
        return "INST_ABORT_LOWER";
    case ExceptionClass::kInstAbortCurr:
        return "INST_ABORT_CURR";
    case ExceptionClass::kPcAlignment:
        return "PC_ALIGNMENT";
    case ExceptionClass::kDataAbortLower:
        return "DATA_ABORT_LOWER";
    case ExceptionClass::kDataAbortCurr:
        return "DATA_ABORT_CURR";
    case ExceptionClass::kSpAlignment:
        return "SP_ALIGNMENT";
    case ExceptionClass::kFpException64:
        return "FP_EXCEPTION64";
    case ExceptionClass::kSError:
        return "SERROR";
    case ExceptionClass::kBreakpointLower:
        return "BREAKPOINT_LOWER";
    case ExceptionClass::kBreakpointCurr:
        return "BREAKPOINT_CURR";
    case ExceptionClass::kSoftStepLower:
        return "SOFTSTEP_LOWER";
    case ExceptionClass::kSoftStepCurr:
        return "SOFTSTEP_CURR";
    case ExceptionClass::kWatchpointLower:
        return "WATCHPOINT_LOWER";
    case ExceptionClass::kWatchpointCurr:
        return "WATCHPOINT_CURR";
    case ExceptionClass::kBrk:
        return "BRK";
    default:
        return "OTHER";
    }
}

const char* FaultStatusName(FaultStatusKind kind)
{
    switch (kind)
    {
    case FaultStatusKind::kAddressSize:
        return "ADDRESS_SIZE";
    case FaultStatusKind::kTranslation:
        return "TRANSLATION";
    case FaultStatusKind::kAccessFlag:
        return "ACCESS_FLAG";
    case FaultStatusKind::kPermission:
        return "PERMISSION";
    case FaultStatusKind::kSyncExternal:
        return "SYNC_EXTERNAL";
    case FaultStatusKind::kAlignment:
        return "ALIGNMENT";
    case FaultStatusKind::kTlbConflict:
        return "TLB_CONFLICT";
    case FaultStatusKind::kUnknown:
    default:
        return "UNKNOWN";
    }
}

Arm64SyncDispatchResult DispatchArm64SyncException(Arm64TrapFrame* frame, bool from_el0,
                                                   const Arm64SyncCallbacks& callbacks)
{
    Arm64SyncDispatchResult res{};
    res.from_el0 = from_el0;
    if (frame == nullptr)
    {
        res.action = Arm64TrapAction::kUnhandled;
        return res;
    }

    const EsrEl1 esr{frame->esr_el1};
    res.ec = esr.Ec();
    res.iss = esr.Iss();

    switch (res.ec)
    {
    case ExceptionClass::kSvc64:
    {
        res.imm16 = esr.SvcImm16();
        if (!from_el0)
        {
            // EL1 executing SVC is never a user syscall.
            res.action = Arm64TrapAction::kKernelFault;
            res.handled = false;
            return res;
        }
        if (static_cast<u32>(res.imm16) != 0u)
        {
            // DuetOS AArch64 syscall ABI uses `svc #0` with syscall number in x8.
            res.syscall_ret = kArm64SyscallEnosys;
            frame->x[0] = static_cast<u64>(kArm64SyscallEnosys);
            res.action = Arm64TrapAction::kTerminateTask;
            res.handled = false;
            return res;
        }
        if (callbacks.on_syscall != nullptr)
        {
            const i64 ret = callbacks.on_syscall(callbacks.ctx, frame, frame->x[8], frame->x[0], frame->x[1],
                                                 frame->x[2], frame->x[3], frame->x[4], frame->x[5]);
            frame->x[0] = static_cast<u64>(ret);
            res.syscall_ret = ret;
            res.action = Arm64TrapAction::kResume;
            res.handled = true;
            return res;
        }
        res.syscall_ret = kArm64SyscallEnosys;
        frame->x[0] = static_cast<u64>(kArm64SyscallEnosys);
        res.action = Arm64TrapAction::kResume;
        res.handled = false;
        return res;
    }
    case ExceptionClass::kDataAbortLower:
    case ExceptionClass::kDataAbortCurr:
    {
        const bool abort_from_el0 = (res.ec == ExceptionClass::kDataAbortLower);
        res.from_el0 = abort_from_el0;
        res.fault = DecodeFaultStatus(esr, false, abort_from_el0);
        res.far_el1 = res.fault.far_valid ? frame->far_el1 : 0ULL;
        if (callbacks.on_abort != nullptr && callbacks.on_abort(callbacks.ctx, frame, res.fault, res.far_el1))
        {
            res.action = Arm64TrapAction::kResume;
            res.handled = true;
            return res;
        }
        res.action = abort_from_el0 ? Arm64TrapAction::kTerminateTask : Arm64TrapAction::kKernelFault;
        res.handled = false;
        return res;
    }
    case ExceptionClass::kInstAbortLower:
    case ExceptionClass::kInstAbortCurr:
    {
        const bool abort_from_el0 = (res.ec == ExceptionClass::kInstAbortLower);
        res.from_el0 = abort_from_el0;
        res.fault = DecodeFaultStatus(esr, true, abort_from_el0);
        res.far_el1 = res.fault.far_valid ? frame->far_el1 : 0ULL;
        if (callbacks.on_abort != nullptr && callbacks.on_abort(callbacks.ctx, frame, res.fault, res.far_el1))
        {
            res.action = Arm64TrapAction::kResume;
            res.handled = true;
            return res;
        }
        res.action = abort_from_el0 ? Arm64TrapAction::kTerminateTask : Arm64TrapAction::kKernelFault;
        res.handled = false;
        return res;
    }
    case ExceptionClass::kBrk:
    {
        res.imm16 = esr.SvcImm16();
        if (callbacks.on_brk != nullptr && callbacks.on_brk(callbacks.ctx, frame, res.imm16, from_el0))
        {
            res.action = Arm64TrapAction::kResume;
            res.handled = true;
            return res;
        }
        res.action = from_el0 ? Arm64TrapAction::kTerminateTask : Arm64TrapAction::kKernelFault;
        res.handled = false;
        return res;
    }
    case ExceptionClass::kUnknown:
    case ExceptionClass::kIllegalExecState:
    case ExceptionClass::kPcAlignment:
    case ExceptionClass::kSpAlignment:
    case ExceptionClass::kFpSimdAccess:
    case ExceptionClass::kMsrMrsTrap:
    case ExceptionClass::kSError:
        res.action = from_el0 ? Arm64TrapAction::kTerminateTask : Arm64TrapAction::kKernelFault;
        res.handled = false;
        return res;
    default:
        res.action = from_el0 ? Arm64TrapAction::kTerminateTask : Arm64TrapAction::kUnhandled;
        res.handled = false;
        return res;
    }
}

Arm64IrqDispatchResult DispatchArm64Irq(Arm64TrapFrame* frame, const GicV3State* gic, const Arm64IrqOps& ops)
{
    Arm64IrqDispatchResult res{};
    if (ops.read_iar1 == nullptr)
    {
        res.intid = kIntIdSpurious;
        res.intid_class = IntIdClass::kSpecial;
        res.spurious = true;
        res.eoi_written = false;
        res.handled = false;
        return res;
    }

    const u32 intid = ops.read_iar1(ops.ctx);
    const IntIdClass cls = ClassifyIntId(intid);
    res.intid = intid;
    res.intid_class = cls;

    // ARM GICv3 Architecture Specification: special/spurious INTIDs 1020..1023
    // MUST NOT be acknowledged via ICC_EOIR1_EL1.
    if (cls == IntIdClass::kSpecial)
    {
        res.spurious = true;
        res.eoi_written = false;
        res.handled = true;
        res.valid_for_gic = false;
        return res;
    }

    if (cls == IntIdClass::kInvalid)
    {
        res.spurious = true;
        res.eoi_written = false;
        res.handled = false;
        res.valid_for_gic = false;
        return res;
    }

    bool valid = true;
    if (gic != nullptr)
    {
        if (cls == IntIdClass::kSgi || cls == IntIdClass::kPpi)
        {
            valid = gic->redist_initialized;
        }
        else
        {
            valid = gic->dist_initialized && IsValidInterruptIntId(intid, gic->max_spi_intid);
        }
    }
    res.valid_for_gic = valid;

    if (valid && ops.on_irq != nullptr)
    {
        res.handled = ops.on_irq(ops.ctx, intid, frame);
    }

    if (ops.write_eoir1 != nullptr)
    {
        ops.write_eoir1(ops.ctx, intid);
        res.eoi_written = true;
    }
    return res;
}

void SyntheticGicCpuInterface::Reset()
{
    for (u32 i = 0u; i < kQueueCap; ++i)
    {
        pending_queue[i] = kIntIdSpurious;
    }
    queue_head = 0u;
    queue_tail = 0u;
    queue_count = 0u;
    iar_reads = 0u;
    eoi_writes = 0u;
    last_eoi_intid = kIntIdSpurious;
    dispatched_count = 0u;
    last_dispatched_intid = kIntIdSpurious;
    default_handle_result = true;
    handler_ctx = nullptr;
    irq_handler = nullptr;
}

bool SyntheticGicCpuInterface::EnqueueIntId(u32 intid)
{
    if (queue_count >= kQueueCap)
    {
        return false;
    }
    pending_queue[queue_tail] = intid;
    queue_tail = (queue_tail + 1u) % kQueueCap;
    ++queue_count;
    return true;
}

u32 SyntheticGicCpuInterface::ReadIar1()
{
    ++iar_reads;
    if (queue_count == 0u)
    {
        return kIntIdSpurious;
    }
    const u32 intid = pending_queue[queue_head];
    queue_head = (queue_head + 1u) % kQueueCap;
    --queue_count;
    return intid;
}

void SyntheticGicCpuInterface::WriteEoir1(u32 intid)
{
    ++eoi_writes;
    last_eoi_intid = intid;
}

bool SyntheticGicCpuInterface::HandleIrq(u32 intid, Arm64TrapFrame* frame)
{
    ++dispatched_count;
    last_dispatched_intid = intid;
    if (irq_handler != nullptr)
    {
        return irq_handler(handler_ctx, intid, frame);
    }
    return default_handle_result;
}

Arm64IrqOps MakeSyntheticIrqOps(SyntheticGicCpuInterface* cpu_if)
{
    Arm64IrqOps ops{};
    if (cpu_if == nullptr)
    {
        return ops;
    }
    ops.ctx = cpu_if;
    ops.read_iar1 = &SynthReadIar1;
    ops.write_eoir1 = &SynthWriteEoir1;
    ops.on_irq = &SynthOnIrq;
    return ops;
}

void Aarch64PlatformSelfTest()
{
    if (!RunPl011SelfTest())
    {
        EmitPlatformFail("pl011_uart");
        return;
    }
    if (!RunPsciSelfTest())
    {
        EmitPlatformFail("psci_virt");
        return;
    }
    if (!RunExcDispatchSelfTest())
    {
        EmitPlatformFail("exc_dispatch");
        return;
    }

    arch::SerialWrite("[aarch64-platform-selftest] PASS (pl011_uart + psci_virt + exc_dispatch)\n");
}

} // namespace duetos::arch::aarch64
