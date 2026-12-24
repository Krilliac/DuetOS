#pragma once

#include "util/types.h"

/*
 * DuetOS -- register sequences of two chipset watchdog timers.
 *
 *   i6300ESB   PCI 8086:25AB. Enable and config in PCI config space, timers
 *              and reload in BAR0. Every BAR0 write needs the 0x80, 0x86 unlock
 *              first. Checked against QEMU hw/watchdog/wdt_i6300esb.c.
 *   ICH9 TCO   I/O block at PMBASE + 0x60, plus the NO_REBOOT bit in the
 *              chipset's GCS register. Checked against QEMU hw/acpi/ich9_tco.c
 *              and the register names in Linux iTCO_wdt.c.
 *
 * Both count down twice and reset the machine at the end of the second stage.
 *
 * Pure: all access goes through WatchdogIo, so the sequences are host-tested
 * against a fake chipset. WatchdogStart/Stop/Release: one thread at a time.
 * WatchdogReload may race them (it never starts a stopped timer).
 * WatchdogHold: any context, with the other CPUs stopped, also in the middle
 * of any other sequence here; the caller repeats a start it interrupted.
 */

// GAP: chipsets after ICH9 (their NO_REBOOT bit moved to other registers) and AMD's SP5100 TCO are not supported --
// revisit when such a PC is in the hardware lab.

namespace duetos::drivers::watchdog
{

enum class WatchdogKind : u8
{
    None = 0,
    I6300Esb,
    Ich9Tco,
};

enum class WatchdogSpace : u8
{
    EsbConfig, // PCI config space of the i6300ESB
    EsbMmio,   // its BAR0
    TcoIo,     // I/O ports from TCOBASE
    Gcs,       // the one 32-bit GCS register; offset 0
};

/// Accesses must have exactly the width asked for: the i6300ESB ignores a
/// 32-bit config write that covers its 8- and 16-bit registers.
struct WatchdogIo
{
    void* ctx;
    u32 (*read)(void* ctx, WatchdogSpace space, u16 reg, u8 width);
    void (*write)(void* ctx, WatchdogSpace space, u16 reg, u8 width, u32 value);
};

inline constexpr u16 kEsbConfigReg = 0x60;
inline constexpr u32 kEsbConfigRebootOn1Khz = 0x0003; // reset on expiry, 1 kHz clock, no stage 1 interrupt
inline constexpr u16 kEsbLockReg = 0x68;
inline constexpr u32 kEsbLocked = 1u << 0;
inline constexpr u32 kEsbEnable = 1u << 1;
inline constexpr u16 kEsbTimer1 = 0x00;
inline constexpr u16 kEsbTimer2 = 0x04;
inline constexpr u16 kEsbReload = 0x0C;
inline constexpr u32 kEsbReloadPing = 1u << 8;
inline constexpr u32 kEsbTicks32s = 32u << 10; // one tick is 2^15 PCI clocks, 0.98 ms
inline constexpr u32 kEsbTicksMax = 0xFFFFF;   // 17 minutes per stage

inline constexpr u16 kTcoReload = 0x00;
inline constexpr u16 kTcoStatus1 = 0x04;
inline constexpr u32 kTcoStatus1Timeout = 1u << 3;
inline constexpr u16 kTcoStatus2 = 0x06;
inline constexpr u32 kTcoStatus2SecondTimeout = 1u << 1;
inline constexpr u16 kTcoControl1 = 0x08;
inline constexpr u32 kTcoHalt = 1u << 11;
inline constexpr u16 kTcoTimer = 0x12;
inline constexpr u32 kTcoTimerMask = 0x3FF;
inline constexpr u32 kTcoTicks32s = 54; // 0.6 s each
inline constexpr u32 kGcsNoReboot = 1u << 5;

/// Which watchdog a PCI function provides. For the TCO this is the ICH9 LPC
/// bridge; newer bridges are left out on purpose (see the GAP above).
inline constexpr WatchdogKind WatchdogKindForPci(u16 vendor, u16 device)
{
    if (vendor != 0x8086u)
        return WatchdogKind::None;
    if (device == 0x25ABu)
        return WatchdogKind::I6300Esb;
    const bool ich9 = device == 0x2912u || device == 0x2914u || (device >= 0x2916u && device <= 0x2919u);
    return ich9 ? WatchdogKind::Ich9Tco : WatchdogKind::None;
}

/// Are the bases the LPC bridge reports believable? MapTco takes I/O ports
/// and a physical address from them. PMBASE must be where the FADT puts the
/// PM1a event block (the block starts at PMBASE on ICH9), and the root complex
/// block must lie in the chipset's window below the local APIC, which is
/// never RAM (QEMU and real boards put it at 0xFED1C000).
inline constexpr bool TcoBasesPlausible(u32 pm_base, u32 fadt_pm1a_event_port, u32 rcba_base)
{
    return pm_base != 0u && pm_base == fadt_pm1a_event_port && rcba_base >= 0xFED00000u && rcba_base < 0xFEE00000u;
}

inline constexpr void EsbWriteUnlocked(const WatchdogIo& io, u16 reg, u8 width, u32 value)
{
    io.write(io.ctx, WatchdogSpace::EsbMmio, kEsbReload, 2, 0x80);
    io.write(io.ctx, WatchdogSpace::EsbMmio, kEsbReload, 2, 0x86);
    io.write(io.ctx, WatchdogSpace::EsbMmio, reg, width, value);
}

inline constexpr void EsbSetTimers(const WatchdogIo& io, u32 ticks)
{
    EsbWriteUnlocked(io, kEsbTimer1, 4, ticks);
    EsbWriteUnlocked(io, kEsbTimer2, 4, ticks);
    EsbWriteUnlocked(io, kEsbReload, 2, kEsbReloadPing);
}

inline constexpr void TcoSetHalt(const WatchdogIo& io, bool halt)
{
    const u32 now = io.read(io.ctx, WatchdogSpace::TcoIo, kTcoControl1, 2);
    io.write(io.ctx, WatchdogSpace::TcoIo, kTcoControl1, 2, halt ? (now | kTcoHalt) : (now & ~kTcoHalt));
}

inline constexpr void TcoSetTimer(const WatchdogIo& io)
{
    const u32 timer = io.read(io.ctx, WatchdogSpace::TcoIo, kTcoTimer, 2);
    io.write(io.ctx, WatchdogSpace::TcoIo, kTcoTimer, 2, (timer & ~kTcoTimerMask) | kTcoTicks32s);
}

inline constexpr void TcoSetNoReboot(const WatchdogIo& io, bool no_reboot)
{
    const u32 now = io.read(io.ctx, WatchdogSpace::Gcs, 0, 4);
    io.write(io.ctx, WatchdogSpace::Gcs, 0, 4, no_reboot ? (now | kGcsNoReboot) : (now & ~kGcsNoReboot));
}

/// khungtask reports every 500 scheduler ticks. While its last report is at
/// most this old, the tick interrupt reloads the timer for it.
inline constexpr u64 kWatchdogAliveTicks = 1500;
/// One reload per this many ticks is enough (160 ms at the nominal rate).
inline constexpr u64 kWatchdogTickReloadEvery = 16;

/// May the tick interrupt reload the timer now? Counting in ticks on both
/// sides keeps the answer the same on a machine whose ticks come late, where
/// 500 ticks can be a minute. Ticks that go on while no task runs must not
/// feed the timer, hence the limit on khungtask's age.
inline constexpr bool WatchdogTickMayReload(u64 now_ticks, u64 alive_tick, u64 last_reload_tick)
{
    if (now_ticks < alive_tick || now_ticks - alive_tick > kWatchdogAliveTicks)
        return false;
    return now_ticks < last_reload_tick || now_ticks - last_reload_tick >= kWatchdogTickReloadEvery;
}

/// Restart the countdown. Does nothing to a stopped timer.
inline constexpr void WatchdogReload(WatchdogKind kind, const WatchdogIo& io)
{
    if (kind == WatchdogKind::I6300Esb)
        EsbWriteUnlocked(io, kEsbReload, 2, kEsbReloadPing);
    else if (kind == WatchdogKind::Ich9Tco)
        io.write(io.ctx, WatchdogSpace::TcoIo, kTcoReload, 2, 1);
}

/// Stop the timer.
inline constexpr void WatchdogStop(WatchdogKind kind, const WatchdogIo& io)
{
    if (kind == WatchdogKind::I6300Esb)
    {
        io.write(io.ctx, WatchdogSpace::EsbConfig, kEsbLockReg, 1, 0);
    }
    else if (kind == WatchdogKind::Ich9Tco)
    {
        TcoSetHalt(io, true);
        TcoSetNoReboot(io, true);
    }
}

/// Reset the machine 64 s after the last reload. False when the hardware
/// refuses: locked off by firmware, strapped to never reset, or its registers
/// do not answer (reads of all ones).
inline constexpr bool WatchdogStart(WatchdogKind kind, const WatchdogIo& io)
{
    if (kind == WatchdogKind::I6300Esb)
    {
        // The enable bit is in PCI config space and would stick while BAR0 is
        // not decoded (after S3): a running timer that no reload reaches.
        if ((io.read(io.ctx, WatchdogSpace::EsbMmio, kEsbReload, 2) & 0xFFFFu) == 0xFFFFu)
            return false;
        io.write(io.ctx, WatchdogSpace::EsbConfig, kEsbConfigReg, 2, kEsbConfigRebootOn1Khz);
        EsbSetTimers(io, kEsbTicks32s);
        io.write(io.ctx, WatchdogSpace::EsbConfig, kEsbLockReg, 1, kEsbEnable);
        return (io.read(io.ctx, WatchdogSpace::EsbConfig, kEsbLockReg, 1) & kEsbEnable) != 0u;
    }
    if (kind != WatchdogKind::Ich9Tco)
        return false;

    TcoSetHalt(io, true);
    TcoSetNoReboot(io, false);
    if ((io.read(io.ctx, WatchdogSpace::Gcs, 0, 4) & kGcsNoReboot) != 0u)
        return false;
    TcoSetTimer(io);
    // Left over from an earlier expiry; the second-stage bit would count.
    io.write(io.ctx, WatchdogSpace::TcoIo, kTcoStatus1, 2, kTcoStatus1Timeout);
    io.write(io.ctx, WatchdogSpace::TcoIo, kTcoStatus2, 2, kTcoStatus2SecondTimeout);
    WatchdogReload(kind, io);
    TcoSetHalt(io, false);
    if ((io.read(io.ctx, WatchdogSpace::TcoIo, kTcoControl1, 2) & kTcoHalt) == 0u)
        return true;
    TcoSetNoReboot(io, true);
    return false;
}

/// Keep the timer from firing while a debugger or a crash dump has the
/// machine. The i6300ESB's off switch is in PCI config space, whose lock a
/// stopped CPU may hold, so its timers go to the maximum (34 minutes) instead.
inline constexpr void WatchdogHold(WatchdogKind kind, const WatchdogIo& io)
{
    if (kind == WatchdogKind::I6300Esb)
        EsbSetTimers(io, kEsbTicksMax);
    else if (kind == WatchdogKind::Ich9Tco)
        TcoSetHalt(io, true);
}

/// Undo WatchdogHold and start a full countdown: 64 s, also when the hold
/// came before a start had set the timers.
inline constexpr void WatchdogRelease(WatchdogKind kind, const WatchdogIo& io)
{
    if (kind == WatchdogKind::I6300Esb)
    {
        EsbSetTimers(io, kEsbTicks32s);
    }
    else if (kind == WatchdogKind::Ich9Tco)
    {
        TcoSetTimer(io);
        WatchdogReload(kind, io);
        TcoSetHalt(io, false);
    }
}

} // namespace duetos::drivers::watchdog
