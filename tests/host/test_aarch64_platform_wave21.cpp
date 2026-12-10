// Hosted unit tests for Wave 21 Track 13: AArch64 Platform Bringup
// (PL011 UART, PSCI v1.0 / SMCCC Virt SMP, Exception/IRQ Dispatch, and
// Aarch64PlatformSelfTest).
//
// Linked production kernel TUs:
//   - kernel/arch/aarch64/gicv3.cpp
//   - kernel/arch/aarch64/pl011_uart.cpp
//   - kernel/arch/aarch64/psci_virt.cpp
//   - kernel/arch/aarch64/exc_dispatch.cpp

#include "host_test_helper.h"
#include "crypto_host_shims.h"

#include "arch/aarch64/exc_dispatch.h"
#include "arch/aarch64/gicv3.h"
#include "arch/aarch64/pl011_uart.h"
#include "arch/aarch64/psci_virt.h"

namespace
{

using namespace duetos;
using namespace duetos::arch::aarch64;

// ---------------------------------------------------------------------------
// 1. PL011 UART Tests
// ---------------------------------------------------------------------------

void TestPl011RegistersAndBaudMath()
{
    EXPECT_EQ(kQemuVirtPl011Base, 0x09000000ULL);
    EXPECT_EQ(pl011::kUartDr, 0x000u);
    EXPECT_EQ(pl011::kUartRsr, 0x004u);
    EXPECT_EQ(pl011::kUartFr, 0x018u);
    EXPECT_EQ(pl011::kUartIbrd, 0x024u);
    EXPECT_EQ(pl011::kUartFbrd, 0x028u);
    EXPECT_EQ(pl011::kUartLcrH, 0x02Cu);
    EXPECT_EQ(pl011::kUartCr, 0x030u);
    EXPECT_EQ(pl011::kUartImsc, 0x038u);
    EXPECT_EQ(pl011::kUartMis, 0x040u);
    EXPECT_EQ(pl011::kUartIcr, 0x044u);
    EXPECT_EQ(pl011::kUartPeriphId0, 0xFE0u);
    EXPECT_EQ(pl011::kUartPeriphId1, 0xFE4u);
    EXPECT_EQ(pl011::kUartPeriphId2, 0xFE8u);
    EXPECT_EQ(pl011::kUartPeriphId3, 0xFECu);

    // 24 MHz @ 115200 baud (QEMU virt default): BAUDDIV = 13.020833... -> IBRD=13, FBRD=1.
    Pl011BaudDivisor div{};
    EXPECT_EQ(ComputePl011BaudDivisor(24000000u, 115200u, &div), Pl011Status::kOk);
    EXPECT_EQ(div.ibrd, static_cast<u16>(13u));
    EXPECT_EQ(div.fbrd, static_cast<u8>(1u));

    // ARM PL011 TRM Section 3.3.6 example: 4 MHz @ 230400 baud -> IBRD=1, FBRD=5.
    EXPECT_EQ(ComputePl011BaudDivisor(4000000u, 230400u, &div), Pl011Status::kOk);
    EXPECT_EQ(div.ibrd, static_cast<u16>(1u));
    EXPECT_EQ(div.fbrd, static_cast<u8>(5u));

    // 48 MHz @ 921600 baud: BAUDDIV = 3.2552... -> IBRD=3, FBRD=16.
    EXPECT_EQ(ComputePl011BaudDivisor(48000000u, 921600u, &div), Pl011Status::kOk);
    EXPECT_EQ(div.ibrd, static_cast<u16>(3u));
    EXPECT_EQ(div.fbrd, static_cast<u8>(16u));

    // Invalid and out-of-range inputs rejected cleanly.
    EXPECT_EQ(ComputePl011BaudDivisor(0u, 115200u, &div), Pl011Status::kInvalidArg);
    EXPECT_EQ(ComputePl011BaudDivisor(24000000u, 0u, &div), Pl011Status::kInvalidArg);
    EXPECT_EQ(ComputePl011BaudDivisor(24000000u, 115200u, nullptr), Pl011Status::kInvalidArg);
    EXPECT_EQ(ComputePl011BaudDivisor(1000000u, 2000000u, &div), Pl011Status::kBaudOutOfRange);
    EXPECT_EQ(ComputePl011BaudDivisor(4000000000u, 100u, &div), Pl011Status::kBaudOutOfRange);
}

void TestPl011AbsentGuardFifoTxRx()
{
    SyntheticPl011Uart hw{};
    hw.Reset(kQemuVirtPl011Base);
    const Pl011RegOps ops = MakeSyntheticPl011Ops(&hw);

    // Null synthetic pointer returns inert ops rejected cleanly without dereference.
    const Pl011RegOps null_ops = MakeSyntheticPl011Ops(nullptr);
    EXPECT_EQ(ProbePl011(null_ops, kQemuVirtPl011Base, nullptr), Pl011Status::kInvalidArg);
    Pl011Uart null_uart{};
    EXPECT_EQ(null_uart.Init(null_ops, kQemuVirtPl011Base), Pl011Status::kInvalidArg);

    // 0xFFFFFFFF absent-hardware guard on Probe & Init.
    hw.SetAbsent(true);
    u8 pid[4] = {};
    EXPECT_EQ(ProbePl011(ops, kQemuVirtPl011Base, pid), Pl011Status::kHardwareAbsent);
    Pl011Uart uart{};
    EXPECT_EQ(uart.Init(ops, kQemuVirtPl011Base), Pl011Status::kHardwareAbsent);
    EXPECT_FALSE(uart.initialized);

    // Bad peripheral ID signature rejected cleanly.
    hw.Reset(kQemuVirtPl011Base);
    hw.periph_id[0] = 0x99u;
    EXPECT_EQ(ProbePl011(ops, kQemuVirtPl011Base, pid), Pl011Status::kInvalidPeriphId);
    EXPECT_EQ(uart.Init(ops, kQemuVirtPl011Base), Pl011Status::kInvalidPeriphId);

    // Valid peripheral ID (0x11, 0x10, 0x14, 0x00) succeeds.
    hw.Reset(kQemuVirtPl011Base);
    EXPECT_EQ(ProbePl011(ops, kQemuVirtPl011Base, pid), Pl011Status::kOk);
    EXPECT_EQ(pid[0], static_cast<u8>(0x11u));
    EXPECT_EQ(pid[1], static_cast<u8>(0x10u));
    EXPECT_EQ(static_cast<u8>(static_cast<u32>(pid[2]) & 0x0Fu), static_cast<u8>(0x04u));
    EXPECT_EQ(pid[3], static_cast<u8>(0x00u));

    // Stuck BUSY during init times out cleanly.
    hw.SetBusyStuck(true);
    EXPECT_EQ(uart.Init(ops, kQemuVirtPl011Base, kQemuVirtPl011ClockHz, kPl011DefaultBaud, 8u),
              Pl011Status::kBusyTimeout);

    // Transient BUSY + TXFF stall succeed within poll budget.
    hw.Reset(kQemuVirtPl011Base);
    hw.SetBusyStallPolls(3u);
    EXPECT_EQ(uart.Init(ops, kQemuVirtPl011Base, kQemuVirtPl011ClockHz, kPl011DefaultBaud, 16u), Pl011Status::kOk);
    EXPECT_TRUE(uart.initialized);
    EXPECT_EQ(hw.ibrd, 13u);
    EXPECT_EQ(hw.fbrd, 1u);
    EXPECT_EQ(hw.lcr_h, (pl011::kLcrHWlen8 | pl011::kLcrHFen));
    EXPECT_EQ(hw.cr, (pl011::kCrUarten | pl011::kCrTxe | pl011::kCrRxe));

    hw.SetTxFullStallPolls(4u);
    u32 written = 0u;
    EXPECT_EQ(uart.WriteString("DuetOS!", &written), Pl011Status::kOk);
    EXPECT_EQ(written, 7u);
    EXPECT_EQ(uart.TxBytes(), 7u);
    EXPECT_EQ(hw.TxCount(), 7u);

    const char* expected = "DuetOS!";
    for (u32 i = 0u; i < 7u; ++i)
    {
        u8 ch = 0u;
        EXPECT_TRUE(hw.PopTxByte(&ch));
        EXPECT_EQ(ch, static_cast<u8>(expected[i]));
    }

    // Stuck TXFF returns bounded kTxTimeout.
    hw.SetTxFullStuck(true);
    EXPECT_EQ(uart.WriteByte(static_cast<u8>('X')), Pl011Status::kTxTimeout);
    hw.SetTxFullStuck(false);

    // RX injection, IRQ handling, error counting, and nonblocking read.
    EXPECT_EQ(uart.SetIrqMask(pl011::kIntRx | pl011::kIntRt), Pl011Status::kOk);
    const u8 rx_payload[4] = {'A', 'R', 'M', '6'};
    EXPECT_EQ(hw.InjectRxBytes(rx_payload, 4u), 4u);
    EXPECT_TRUE(hw.InjectRxByte(static_cast<u8>('4'), pl011::kDrPe));

    u32 mis = 0u;
    EXPECT_EQ(uart.HandleIrq(&mis), Pl011Status::kOk);
    EXPECT_EQ((mis & pl011::kIntRx), pl011::kIntRx);
    EXPECT_EQ(uart.RxAvailable(), 5u);
    EXPECT_EQ(uart.RxBytes(), 5u);
    EXPECT_EQ(uart.RxErrors(), 1u);

    const char* rx_expected = "ARM64";
    for (u32 i = 0u; i < 5u; ++i)
    {
        u8 ch = 0u;
        EXPECT_EQ(uart.ReadByteNonblocking(&ch), Pl011Status::kOk);
        EXPECT_EQ(ch, static_cast<u8>(rx_expected[i]));
    }
    u8 empty_ch = 0u;
    EXPECT_EQ(uart.ReadByteNonblocking(&empty_ch), Pl011Status::kRxEmpty);

    // Runtime hot-unplug / bus-fault returning 0xFFFFFFFF caught cleanly.
    hw.SetAbsent(true);
    EXPECT_EQ(uart.WriteByte(static_cast<u8>('Z')), Pl011Status::kHardwareAbsent);
    EXPECT_EQ(uart.ReadByteNonblocking(&empty_ch), Pl011Status::kHardwareAbsent);
    EXPECT_EQ(uart.Flush(), Pl011Status::kHardwareAbsent);
    EXPECT_EQ(uart.HandleIrq(&mis), Pl011Status::kHardwareAbsent);
}

// ---------------------------------------------------------------------------
// 2. PSCI v1.0 / SMCCC Virt Tests
// ---------------------------------------------------------------------------

struct WakeLog
{
    u32 count = 0u;
    u64 last_mpidr = 0u;
    u64 last_entry = 0u;
    u64 last_ctx = 0u;
};

void OnSecondaryWake(void* ctx, u64 mpidr, u64 entry_point, u64 context_id)
{
    auto* log = static_cast<WakeLog*>(ctx);
    ++log->count;
    log->last_mpidr = mpidr;
    log->last_entry = entry_point;
    log->last_ctx = context_id;
}

void TestPsciAbiAndSmpBringup()
{
    // Exact SMCCC / PSCI v1.0 Function IDs.
    EXPECT_EQ(psci::kPsciVersion, 0x84000000u);
    EXPECT_EQ(psci::kCpuSuspend, 0xC4000001u);
    EXPECT_EQ(psci::kCpuOff, 0x84000002u);
    EXPECT_EQ(psci::kCpuOn, 0xC4000003u);
    EXPECT_EQ(psci::kAffinityInfo, 0xC4000004u);
    EXPECT_EQ(psci::kSystemOff, 0x84000008u);
    EXPECT_EQ(psci::kSystemReset, 0x84000009u);
    EXPECT_EQ(psci::kPsciFeatures, 0x8400000Au);

    const SmcccFuncIdParts on_parts = DecodeSmcccFuncId(psci::kCpuOn);
    EXPECT_TRUE(on_parts.is_fast);
    EXPECT_TRUE(on_parts.is_smc64);
    EXPECT_EQ(on_parts.owner, static_cast<u8>(psci::kSmcccOwnerStandard));
    EXPECT_EQ(on_parts.func_num, static_cast<u16>(3u));
    EXPECT_EQ(EncodeSmcccFuncId(true, true, psci::kSmcccOwnerStandard, 3u), psci::kCpuOn);

    // Return code codec.
    EXPECT_EQ(DecodePsciReturn(0), PsciReturn::kSuccess);
    EXPECT_EQ(DecodePsciReturn(-1), PsciReturn::kNotSupported);
    EXPECT_EQ(DecodePsciReturn(-2), PsciReturn::kInvalidParameters);
    EXPECT_EQ(DecodePsciReturn(-3), PsciReturn::kDenied);
    EXPECT_EQ(DecodePsciReturn(-4), PsciReturn::kAlreadyOn);
    EXPECT_EQ(DecodePsciReturn(-5), PsciReturn::kOnPending);
    EXPECT_EQ(DecodePsciReturn(-9), PsciReturn::kInvalidAddress);
    EXPECT_EQ(DecodePsciReturn(static_cast<i64>(0xFFFFFFFCULL)), PsciReturn::kAlreadyOn);

    // Synthetic QEMU virt 4-CPU SMP bringup.
    SyntheticPsciConduit conduit{};
    conduit.Reset(4u, 0u);
    WakeLog wake_log{};
    conduit.wake_ctx = &wake_log;
    conduit.on_cpu_wake = &OnSecondaryWake;

    const PsciCallOps ops = MakeSyntheticPsciOps(&conduit, PsciConduitType::kHvc);
    PsciClient client{};
    EXPECT_EQ(client.Init(PsciCallOps{}), PsciReturn::kInvalidParameters);
    EXPECT_EQ(client.Init(ops), PsciReturn::kSuccess);
    EXPECT_EQ(client.Version(), kPsciVersion1_0);
    EXPECT_EQ(client.VersionMajor(), static_cast<u16>(1u));
    EXPECT_EQ(client.VersionMinor(), static_cast<u16>(0u));
    EXPECT_TRUE(client.has_cpu_on);
    EXPECT_TRUE(client.has_affinity_info);
    EXPECT_TRUE(client.has_system_reset);
    EXPECT_FALSE(client.SupportsFeature(0x840000FFu));

    // Boot CPU 0 is already ON; CPU 1 is OFF.
    PsciAffinityState aff_st = PsciAffinityState::kOff;
    EXPECT_EQ(client.AffinityInfo(0ULL, 0u, &aff_st), PsciReturn::kSuccess);
    EXPECT_EQ(aff_st, PsciAffinityState::kOn);
    EXPECT_EQ(client.AffinityInfo(1ULL, 0u, &aff_st), PsciReturn::kSuccess);
    EXPECT_EQ(aff_st, PsciAffinityState::kOff);

    // CPU_ON on already-online boot CPU -> ALREADY_ON.
    EXPECT_EQ(client.CpuOn(0ULL, 0x40080000ULL, 0ULL), PsciReturn::kAlreadyOn);

    // CPU_ON with invalid MPIDR -> INVALID_PARAMETERS; misaligned/zero entry -> INVALID_ADDRESS.
    EXPECT_EQ(client.CpuOn(15ULL, 0x40080000ULL, 0ULL), PsciReturn::kInvalidParameters);
    EXPECT_EQ(client.CpuOn(0x0000FF0000000001ULL, 0x40080000ULL, 0ULL), PsciReturn::kInvalidParameters);
    EXPECT_EQ(client.CpuOn(1ULL, 0ULL, 1ULL), PsciReturn::kInvalidAddress);
    EXPECT_EQ(client.CpuOn(1ULL, 0x40080002ULL, 1ULL), PsciReturn::kInvalidAddress);

    // Deferred wake tests ON_PENDING state and AFFINITY_INFO -> ON_PENDING.
    conduit.SetDeferSecondaryWake(true);
    EXPECT_EQ(client.CpuOn(1ULL, 0x40080000ULL, 0xCAFE1ULL), PsciReturn::kSuccess);
    EXPECT_EQ(client.CpuOn(1ULL, 0x40080000ULL, 0xCAFE1ULL), PsciReturn::kOnPending);
    EXPECT_EQ(client.AffinityInfo(1ULL, 0u, &aff_st), PsciReturn::kSuccess);
    EXPECT_EQ(aff_st, PsciAffinityState::kOnPending);
    EXPECT_EQ(wake_log.count, 0u);

    EXPECT_TRUE(conduit.CompleteSecondaryWake(1ULL));
    EXPECT_EQ(wake_log.count, 1u);
    EXPECT_EQ(wake_log.last_mpidr, 1ULL);
    EXPECT_EQ(wake_log.last_entry, 0x40080000ULL);
    EXPECT_EQ(wake_log.last_ctx, 0xCAFE1ULL);
    EXPECT_EQ(client.AffinityInfo(1ULL, 0u, &aff_st), PsciReturn::kSuccess);
    EXPECT_EQ(aff_st, PsciAffinityState::kOn);
    EXPECT_EQ(client.CpuOn(1ULL, 0x40080000ULL, 0xCAFE1ULL), PsciReturn::kAlreadyOn);

    // Bring up remaining secondaries immediately (CPUs 2 and 3).
    conduit.SetDeferSecondaryWake(false);
    PsciCpuTable local_table{};
    EXPECT_TRUE(local_table.InitUniformCluster(4u, 0u));
    local_table.SlotMut(1u)->state = PsciCpuPowerState::kOn; // CPU 1 already started above
    u32 started = 0u;
    EXPECT_EQ(client.BringUpSecondaries(&local_table, 0x40080100ULL, &started), PsciReturn::kSuccess);
    EXPECT_EQ(started, 2u);
    EXPECT_EQ(conduit.table.OnlineCount(), 4u);
    EXPECT_EQ(wake_log.count, 3u);

    // Null synthetic conduit returns inert ops rejected cleanly without dereference.
    PsciClient null_client{};
    EXPECT_EQ(null_client.Init(MakeSyntheticPsciOps(nullptr)), PsciReturn::kInvalidParameters);

    // CPU_SUSPEND powerdown on secondary CPU 2 -> CPU_ON returns ALREADY_ON per PSCI DEN 0022D.
    conduit.SetCallerCpu(2u);
    EXPECT_EQ(client.CpuSuspend(psci::kPowerStateTypePowerdown, 0x40080200ULL, 0x22ULL), PsciReturn::kSuccess);
    EXPECT_EQ(client.CpuOn(2ULL, 0x40080200ULL, 0x22ULL), PsciReturn::kAlreadyOn);

    // CPU_SUSPEND standby + CPU_OFF on secondary CPU 3.
    conduit.SetCallerCpu(3u);
    EXPECT_EQ(client.CpuSuspend(0u, 0u, 0u), PsciReturn::kSuccess);
    EXPECT_EQ(client.CpuOff(), PsciReturn::kSuccess);
    EXPECT_EQ(conduit.table.OnlineCount(), 2u);

    // SYSTEM_RESET resets online count back to boot CPU and latches flag.
    conduit.SetCallerCpu(0u);
    EXPECT_EQ(client.SystemReset(), PsciReturn::kSuccess);
    EXPECT_TRUE(conduit.system_reset_requested);
    EXPECT_EQ(conduit.table.OnlineCount(), 1u);

    // Last online CPU cannot call CPU_OFF.
    EXPECT_EQ(client.CpuOff(), PsciReturn::kDenied);

    // SYSTEM_OFF powers down all CPUs.
    EXPECT_EQ(client.SystemOff(), PsciReturn::kSuccess);
    EXPECT_TRUE(conduit.system_off_requested);
    EXPECT_EQ(conduit.table.OnlineCount(), 0u);

    // 16-CPU table capacity check.
    PsciCpuTable max_table{};
    EXPECT_TRUE(max_table.InitUniformCluster(kPsciMaxCpus, 0u));
    EXPECT_EQ(max_table.PresentCount(), kPsciMaxCpus);
    EXPECT_FALSE(max_table.RegisterCpu(EncodeMpidrAffinity(0u, 0u, 1u, 0u), false));
}

// ---------------------------------------------------------------------------
// 3. Exception & IRQ Dispatch Tests
// ---------------------------------------------------------------------------

struct MockSyncEnv
{
    u32 syscall_count = 0u;
    u64 syscall_nr = 0u;
    u64 args[6] = {};
    u32 abort_count = 0u;
    u64 abort_far = 0u;
    FaultStatusInfo last_fault{};
    bool resolve_abort = false;
    u32 brk_count = 0u;
    u16 last_brk_imm = 0u;
    bool handle_brk = false;
};

i64 MockSyscall(void* ctx, Arm64TrapFrame* /*frame*/, u64 nr, u64 a0, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5)
{
    auto* env = static_cast<MockSyncEnv*>(ctx);
    ++env->syscall_count;
    env->syscall_nr = nr;
    env->args[0] = a0;
    env->args[1] = a1;
    env->args[2] = a2;
    env->args[3] = a3;
    env->args[4] = a4;
    env->args[5] = a5;
    return static_cast<i64>(a0 + a1 + a2 + a3 + a4 + a5);
}

bool MockAbort(void* ctx, Arm64TrapFrame* /*frame*/, const FaultStatusInfo& fault, u64 far_el1)
{
    auto* env = static_cast<MockSyncEnv*>(ctx);
    ++env->abort_count;
    env->abort_far = far_el1;
    env->last_fault = fault;
    return env->resolve_abort;
}

bool MockBrk(void* ctx, Arm64TrapFrame* /*frame*/, u16 imm16, bool /*from_el0*/)
{
    auto* env = static_cast<MockSyncEnv*>(ctx);
    ++env->brk_count;
    env->last_brk_imm = imm16;
    return env->handle_brk;
}

void TestTrapFrameEsrAndSyncDispatch()
{
    // Compile-time & runtime verification of exact 288-byte exceptions.S layout.
    static_assert(sizeof(Arm64TrapFrame) == 288u, "Arm64TrapFrame must be 288 bytes");
    EXPECT_EQ(static_cast<usize>(sizeof(Arm64TrapFrame)), static_cast<usize>(288u));
    EXPECT_EQ(static_cast<usize>(__builtin_offsetof(Arm64TrapFrame, sp_el0)), static_cast<usize>(0xF8u));
    EXPECT_EQ(static_cast<usize>(__builtin_offsetof(Arm64TrapFrame, elr_el1)), static_cast<usize>(0x100u));
    EXPECT_EQ(static_cast<usize>(__builtin_offsetof(Arm64TrapFrame, spsr_el1)), static_cast<usize>(0x108u));
    EXPECT_EQ(static_cast<usize>(__builtin_offsetof(Arm64TrapFrame, esr_el1)), static_cast<usize>(0x110u));
    EXPECT_EQ(static_cast<usize>(__builtin_offsetof(Arm64TrapFrame, far_el1)), static_cast<usize>(0x118u));

    // ESR_EL1 bitfield decoding.
    const u64 svc_raw = MakeEsrEl1(ExceptionClass::kSvc64, true, 0u);
    const EsrEl1 svc_esr{svc_raw};
    EXPECT_EQ(svc_esr.Ec(), ExceptionClass::kSvc64);
    EXPECT_TRUE(svc_esr.Il());
    EXPECT_EQ(svc_esr.Iss(), 0u);
    EXPECT_EQ(svc_esr.SvcImm16(), static_cast<u16>(0u));

    // DFSC/IFSC decoding: Permission L2 write vs Alignment vs Translation L3 with FnV.
    const EsrEl1 perm_esr{MakeEsrEl1(ExceptionClass::kDataAbortLower, true, (1u << 6u) | 0x0Eu)};
    const FaultStatusInfo perm_info = DecodeFaultStatus(perm_esr, false, true);
    EXPECT_EQ(perm_info.kind, FaultStatusKind::kPermission);
    EXPECT_TRUE(perm_info.has_level);
    EXPECT_EQ(perm_info.level, static_cast<u8>(2u));
    EXPECT_TRUE(perm_info.is_write);
    EXPECT_TRUE(perm_info.far_valid);
    EXPECT_FALSE(perm_info.is_instruction);

    const EsrEl1 align_esr{MakeEsrEl1(ExceptionClass::kDataAbortCurr, true, 0x21u)};
    const FaultStatusInfo align_info = DecodeFaultStatus(align_esr, false, false);
    EXPECT_EQ(align_info.kind, FaultStatusKind::kAlignment);
    EXPECT_FALSE(align_info.has_level);
    EXPECT_FALSE(align_info.is_write);

    const EsrEl1 fnv_esr{MakeEsrEl1(ExceptionClass::kInstAbortLower, true, (1u << 10u) | 0x07u)};
    const FaultStatusInfo fnv_info = DecodeFaultStatus(fnv_esr, true, true);
    EXPECT_EQ(fnv_info.kind, FaultStatusKind::kTranslation);
    EXPECT_EQ(fnv_info.level, static_cast<u8>(3u));
    EXPECT_FALSE(fnv_info.far_valid);
    EXPECT_TRUE(fnv_info.is_instruction);

    // EL0 SVC #0 dispatch with all 6 args and return value in x[0].
    MockSyncEnv env{};
    Arm64SyncCallbacks cbs{};
    cbs.ctx = &env;
    cbs.on_syscall = &MockSyscall;
    cbs.on_abort = &MockAbort;
    cbs.on_brk = &MockBrk;

    Arm64TrapFrame frame{};
    frame.x[0] = 1u;
    frame.x[1] = 2u;
    frame.x[2] = 3u;
    frame.x[3] = 4u;
    frame.x[4] = 5u;
    frame.x[5] = 6u;
    frame.x[8] = 93u;
    frame.esr_el1 = MakeEsrEl1(ExceptionClass::kSvc64, true, 0u);

    const Arm64SyncDispatchResult r_svc = DispatchArm64SyncException(&frame, true, cbs);
    EXPECT_EQ(r_svc.action, Arm64TrapAction::kResume);
    EXPECT_TRUE(r_svc.handled);
    EXPECT_EQ(r_svc.syscall_ret, static_cast<i64>(21));
    EXPECT_EQ(frame.x[0], 21ULL);
    EXPECT_EQ(env.syscall_count, 1u);
    EXPECT_EQ(env.syscall_nr, 93ULL);

    // Non-zero SVC immediate from EL0 rejected cleanly.
    frame.esr_el1 = MakeEsrEl1(ExceptionClass::kSvc64, true, 0x12u);
    const Arm64SyncDispatchResult r_bad_svc = DispatchArm64SyncException(&frame, true, cbs);
    EXPECT_EQ(r_bad_svc.action, Arm64TrapAction::kTerminateTask);
    EXPECT_FALSE(r_bad_svc.handled);
    EXPECT_EQ(r_bad_svc.imm16, static_cast<u16>(0x12u));
    EXPECT_EQ(r_bad_svc.syscall_ret, kArm64SyscallEnosys);

    // SVC from EL1 classified as kernel fault cleanly.
    frame.esr_el1 = MakeEsrEl1(ExceptionClass::kSvc64, true, 0u);
    const Arm64SyncDispatchResult r_ksvc = DispatchArm64SyncException(&frame, false, cbs);
    EXPECT_EQ(r_ksvc.action, Arm64TrapAction::kKernelFault);
    EXPECT_FALSE(r_ksvc.handled);

    // EL0 Data Abort: unresolved -> kTerminateTask; resolved (demand page) -> kResume.
    frame = Arm64TrapFrame{};
    frame.esr_el1 = MakeEsrEl1(ExceptionClass::kDataAbortLower, true, (1u << 6u) | 0x07u);
    frame.far_el1 = 0x0000000000804000ULL;
    env.resolve_abort = false;
    const Arm64SyncDispatchResult r_da_kill = DispatchArm64SyncException(&frame, true, cbs);
    EXPECT_EQ(r_da_kill.action, Arm64TrapAction::kTerminateTask);
    EXPECT_FALSE(r_da_kill.handled);
    EXPECT_EQ(env.abort_far, 0x0000000000804000ULL);
    EXPECT_EQ(env.last_fault.kind, FaultStatusKind::kTranslation);
    EXPECT_TRUE(env.last_fault.is_write);

    env.resolve_abort = true;
    const Arm64SyncDispatchResult r_da_ok = DispatchArm64SyncException(&frame, true, cbs);
    EXPECT_EQ(r_da_ok.action, Arm64TrapAction::kResume);
    EXPECT_TRUE(r_da_ok.handled);

    // EL1 Data Abort & Inst Abort handled cleanly without crashing kernel.
    env.resolve_abort = false;
    frame.esr_el1 = MakeEsrEl1(ExceptionClass::kDataAbortCurr, true, 0x0Fu); // Permission L3
    frame.far_el1 = 0xFFFF0000DEAD0000ULL;
    const Arm64SyncDispatchResult r_kda = DispatchArm64SyncException(&frame, false, cbs);
    EXPECT_EQ(r_kda.action, Arm64TrapAction::kKernelFault);
    EXPECT_FALSE(r_kda.from_el0);
    EXPECT_EQ(r_kda.fault.kind, FaultStatusKind::kPermission);

    frame.esr_el1 = MakeEsrEl1(ExceptionClass::kInstAbortCurr, true, (1u << 10u) | 0x06u); // FnV=1, Trans L2
    frame.far_el1 = 0xDEADBEEFULL;
    const Arm64SyncDispatchResult r_kia = DispatchArm64SyncException(&frame, false, cbs);
    EXPECT_EQ(r_kia.action, Arm64TrapAction::kKernelFault);
    EXPECT_EQ(r_kia.far_el1, 0ULL); // FnV=1 suppresses invalid FAR

    // BRK instruction routing.
    frame.esr_el1 = MakeEsrEl1(ExceptionClass::kBrk, true, 0x42u);
    env.handle_brk = true;
    const Arm64SyncDispatchResult r_brk = DispatchArm64SyncException(&frame, true, cbs);
    EXPECT_EQ(r_brk.action, Arm64TrapAction::kResume);
    EXPECT_TRUE(r_brk.handled);
    EXPECT_EQ(env.last_brk_imm, static_cast<u16>(0x42u));
}

struct MiniGicRegs
{
    u64 dist_base = 0x08000000ULL;
    u64 redist_base = 0x080A0000ULL;
    u32 gicd_ctlr = 0u;
    u32 gicd_typer = 1u; // SPIs 32..63
    u32 gicr_waker = 0u;
};

u32 MiniGicRead32(void* ctx, u64 base, u32 off)
{
    const auto* m = static_cast<const MiniGicRegs*>(ctx);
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
    }
    if (base == m->redist_base && off == gicr::kWaker)
    {
        return m->gicr_waker;
    }
    return 0u;
}

void MiniGicWrite32(void* ctx, u64 base, u32 off, u32 val)
{
    auto* m = static_cast<MiniGicRegs*>(ctx);
    if (base == m->dist_base && off == gicd::kCtlr)
    {
        m->gicd_ctlr = val & ~gicd::kCtlrRwp;
    }
    if (base == m->redist_base && off == gicr::kWaker)
    {
        m->gicr_waker = val & gicr::kWakerProcessorSleep;
    }
}

void TestIrqDispatchAndSpuriousHandling()
{
    MiniGicRegs gic_regs{};
    GicRegOps gic_ops{};
    gic_ops.ctx = &gic_regs;
    gic_ops.read32 = &MiniGicRead32;
    gic_ops.write32 = &MiniGicWrite32;

    GicV3State gic{};
    EXPECT_EQ(gic.InitDistributor(gic_ops, gic_regs.dist_base, 16u), GicStatus::kOk);
    EXPECT_EQ(gic.InitRedistributor(gic_regs.redist_base), GicStatus::kOk);
    EXPECT_EQ(gic.max_spi_intid, 63u);

    SyntheticGicCpuInterface cpu_if{};
    cpu_if.Reset();
    EXPECT_TRUE(cpu_if.EnqueueIntId(30u));                 // PPI 30 (timer)
    EXPECT_TRUE(cpu_if.EnqueueIntId(kQemuVirtPl011IntId)); // SPI 33 (PL011)
    EXPECT_TRUE(cpu_if.EnqueueIntId(100u));                // Out-of-range SPI (> 63)
    EXPECT_TRUE(cpu_if.EnqueueIntId(1020u));               // Special
    EXPECT_TRUE(cpu_if.EnqueueIntId(1021u));               // Special
    EXPECT_TRUE(cpu_if.EnqueueIntId(1022u));               // Special
    EXPECT_TRUE(cpu_if.EnqueueIntId(1023u));               // Spurious
    EXPECT_TRUE(cpu_if.EnqueueIntId(0xFFFFFFFFu));         // Invalid bus read

    const Arm64IrqOps irq_ops = MakeSyntheticIrqOps(&cpu_if);
    Arm64TrapFrame frame{};

    // PPI 30: valid, handled, EOI written.
    const Arm64IrqDispatchResult r_ppi = DispatchArm64Irq(&frame, &gic, irq_ops);
    EXPECT_FALSE(r_ppi.spurious);
    EXPECT_EQ(r_ppi.intid, 30u);
    EXPECT_EQ(r_ppi.intid_class, IntIdClass::kPpi);
    EXPECT_TRUE(r_ppi.valid_for_gic);
    EXPECT_TRUE(r_ppi.handled);
    EXPECT_TRUE(r_ppi.eoi_written);
    EXPECT_EQ(cpu_if.eoi_writes, 1u);
    EXPECT_EQ(cpu_if.last_eoi_intid, 30u);

    // SPI 33: valid, handled, EOI written.
    const Arm64IrqDispatchResult r_spi = DispatchArm64Irq(&frame, &gic, irq_ops);
    EXPECT_FALSE(r_spi.spurious);
    EXPECT_EQ(r_spi.intid, kQemuVirtPl011IntId);
    EXPECT_EQ(r_spi.intid_class, IntIdClass::kSpi);
    EXPECT_TRUE(r_spi.valid_for_gic);
    EXPECT_TRUE(r_spi.handled);
    EXPECT_TRUE(r_spi.eoi_written);
    EXPECT_EQ(cpu_if.eoi_writes, 2u);

    // SPI 100 (> max_spi_intid 63): invalid for GIC, handler NOT invoked, EOI still written.
    const u32 prev_dispatched = cpu_if.dispatched_count;
    const Arm64IrqDispatchResult r_oob = DispatchArm64Irq(&frame, &gic, irq_ops);
    EXPECT_FALSE(r_oob.spurious);
    EXPECT_EQ(r_oob.intid, 100u);
    EXPECT_FALSE(r_oob.valid_for_gic);
    EXPECT_FALSE(r_oob.handled);
    EXPECT_TRUE(r_oob.eoi_written);
    EXPECT_EQ(cpu_if.dispatched_count, prev_dispatched);
    EXPECT_EQ(cpu_if.eoi_writes, 3u);

    // Special / spurious INTIDs 1020..1023 MUST NOT write EOIR1.
    for (u32 expected_id = 1020u; expected_id <= 1023u; ++expected_id)
    {
        const Arm64IrqDispatchResult r_sp = DispatchArm64Irq(&frame, &gic, irq_ops);
        EXPECT_TRUE(r_sp.spurious);
        EXPECT_EQ(r_sp.intid, expected_id);
        EXPECT_EQ(r_sp.intid_class, IntIdClass::kSpecial);
        EXPECT_FALSE(r_sp.eoi_written);
        EXPECT_TRUE(r_sp.handled);
    }
    EXPECT_EQ(cpu_if.eoi_writes, 3u);

    // Invalid 0xFFFFFFFF INTID: no EOI written, handled=false.
    const Arm64IrqDispatchResult r_inv = DispatchArm64Irq(&frame, &gic, irq_ops);
    EXPECT_TRUE(r_inv.spurious);
    EXPECT_EQ(r_inv.intid_class, IntIdClass::kInvalid);
    EXPECT_FALSE(r_inv.eoi_written);
    EXPECT_FALSE(r_inv.handled);
    EXPECT_EQ(cpu_if.eoi_writes, 3u);

    // Empty queue returns spurious 1023 cleanly.
    const Arm64IrqDispatchResult r_empty = DispatchArm64Irq(&frame, &gic, irq_ops);
    EXPECT_TRUE(r_empty.spurious);
    EXPECT_EQ(r_empty.intid, kIntIdSpurious);
    EXPECT_FALSE(r_empty.eoi_written);
    EXPECT_EQ(cpu_if.eoi_writes, 3u);

    // Null synthetic CPU interface returns inert ops handled safely without dereference.
    const Arm64IrqDispatchResult r_null = DispatchArm64Irq(&frame, &gic, MakeSyntheticIrqOps(nullptr));
    EXPECT_TRUE(r_null.spurious);
    EXPECT_EQ(r_null.intid, kIntIdSpurious);
    EXPECT_FALSE(r_null.eoi_written);
    EXPECT_FALSE(r_null.handled);
}

// ---------------------------------------------------------------------------
// 4. Kernel Self-Test Entry Point Verification
// ---------------------------------------------------------------------------

void TestAarch64PlatformSelfTest()
{
    g_crypto_serial.clear();
    Aarch64PlatformSelfTest();
    EXPECT_TRUE(g_crypto_serial.find("[aarch64-platform-selftest] PASS") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("FAIL") == std::string::npos);
}

} // namespace

int main()
{
    TestPl011RegistersAndBaudMath();
    TestPl011AbsentGuardFifoTxRx();
    TestPsciAbiAndSmpBringup();
    TestTrapFrameEsrAndSyncDispatch();
    TestIrqDispatchAndSpuriousHandling();
    TestAarch64PlatformSelfTest();
    return ::duetos_host_test::finish_main("test_aarch64_platform_wave21");
}
