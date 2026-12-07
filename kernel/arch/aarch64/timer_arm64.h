#pragma once

#include "util/types.h"

/*
 * DuetOS — ARMv8 Generic Timer (EL1 Physical Timer, portable contract).
 *
 * Models CNTFRQ_EL0, CNTPCT_EL0, CNTP_CTL_EL0 (ENABLE / IMASK / ISTATUS),
 * CNTP_CVAL_EL0, and CNTP_TVAL_EL0 without inline assembly, alongside
 * overflow-safe 128-bit NsToTicks / TicksToNs conversion and one-shot
 * deadline programming & IRQ simulation.
 */

namespace duetos::arch::aarch64
{

inline constexpr u64 kNsPerSec = 1000000000ULL;
inline constexpr u64 kUsPerSec = 1000000ULL;
inline constexpr u64 kMsPerSec = 1000ULL;

// Standard QEMU virt / SBSA PPI INTIDs for ARMv8 Generic Timers.
inline constexpr u32 kEl1VirtTimerPpi = 27u;
inline constexpr u32 kEl1PhysTimerPpi = 30u;

// CNTP_CTL_EL0 control/status bits.
inline constexpr u32 kCntpCtlEnable = 1u << 0u;
inline constexpr u32 kCntpCtlImask = 1u << 1u;
inline constexpr u32 kCntpCtlIstatus = 1u << 2u;

enum class TimerStatus : u8
{
    kOk = 0,
    kInvalidArg = 1,
    kInvalidFrequency = 2,
    kNotInitialized = 3,
    kDeadlineOverflow = 4,
};

// Portable overflow-safe floor((a * b) / denom) using exact 128-bit math.
// Returns false on denom == 0 (*out_quot = 0) or u64 quotient overflow
// (*out_quot = UINT64_MAX).
bool MulDivU64(u64 a, u64 b, u64 denom, u64* out_quot, u64* out_rem = nullptr);

// Overflow-safe conversions between nanoseconds and counter ticks.
// Return 0 when cntfrq == 0 and saturate to UINT64_MAX on u64 overflow.
u64 NsToTicks(u64 ns, u64 cntfrq);
u64 TicksToNs(u64 ticks, u64 cntfrq);

struct TimerRegOps
{
    void* ctx = nullptr;
    u64 (*read_cntfrq)(void* ctx) = nullptr;
    u64 (*read_cntpct)(void* ctx) = nullptr;
    u32 (*read_cntp_ctl)(void* ctx) = nullptr;
    void (*write_cntp_ctl)(void* ctx, u32 value) = nullptr;
    u64 (*read_cntp_cval)(void* ctx) = nullptr;
    void (*write_cntp_cval)(void* ctx, u64 value) = nullptr;
    i32 (*read_cntp_tval)(void* ctx) = nullptr;
    void (*write_cntp_tval)(void* ctx, i32 value) = nullptr;
};

// Pure-software register model for hosted tests and kernel boot selftest.
struct SyntheticArm64TimerRegs
{
    u64 cntfrq_el0 = 0u;
    u64 cntpct_el0 = 0u;
    u64 cntp_cval_el0 = 0u;
    u32 cntp_ctl_el0 = 0u;

    void Reset(u64 freq_hz, u64 initial_cnt = 0u);
    void AdvanceTicks(u64 delta_ticks);
    void AdvanceNs(u64 delta_ns);
    bool IsConditionMet() const;
    bool IsIrqAsserted() const;
    u32 ReadCtlWithStatus() const;
};

TimerRegOps MakeSyntheticTimerOps(SyntheticArm64TimerRegs* regs);

struct Arm64GenericTimer
{
    TimerRegOps ops{};
    u64 freq_hz = 0u;
    u64 last_deadline_ticks = 0u;
    u64 irq_count = 0u;
    bool initialized = false;

    TimerStatus Init(const TimerRegOps& reg_ops);
    u64 FrequencyHz() const;
    u64 NowTicks() const;
    u64 NowNs() const;

    TimerStatus ArmOneShotTicks(u64 delta_ticks);
    TimerStatus ArmOneShotNs(u64 delta_ns);
    TimerStatus ArmOneShotTval(i32 tval);
    TimerStatus Disarm();
    TimerStatus MaskIrq(bool mask);

    bool PollExpired() const;
    bool IsIrqPending() const;
    bool HandleIrq(u64* out_now_ticks = nullptr);
    u64 IrqCount() const;
};

void Aarch64CoreSelfTest();

} // namespace duetos::arch::aarch64
