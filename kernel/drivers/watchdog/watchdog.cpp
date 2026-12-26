/*
 * DuetOS -- hardware watchdog glue (watchdog.h): finds the timer on the PCI
 * bus, does the register accesses and follows the machine's power state.
 *
 * Register writes: the watchdog's own registers, the i6300ESB's memory-decode
 * bit, and the NO_REBOOT bit of the ICH9 GCS register. Nothing else, and
 * nothing at all without `watchdog=1` (wiki/security/Hardware-Safety.md).
 */

#include "drivers/watchdog/watchdog.h"

#include "acpi/acpi.h"
#include "arch/x86_64/cpu.h"
#include "arch/x86_64/nmi_watchdog.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/smp.h"
#include "arch/x86_64/timer.h"
#include "arch/x86_64/traps.h"
#include "core/boot_cmdline.h"
#include "core/panic.h"
#include "diag/kstat.h"
#include "diag/panic_wait.h"
#include "diag/soft_lockup.h"
#include "drivers/pci/pci.h"
#include "drivers/watchdog/chipset_watchdog.h"
#include "log/klog.h"
#include "mm/paging.h"
#include "power/suspend.h"
#include "sync/spinlock.h"
#include "time/timekeeper.h"

namespace duetos::drivers::watchdog
{

namespace
{

constexpr u8 kPciCommand = 0x04;
constexpr u32 kPciCommandMemory = 1u << 1;
constexpr u8 kLpcPmBase = 0x40;
constexpr u8 kLpcAcpiControl = 0x44;
constexpr u32 kLpcAcpiEnable = 1u << 7;
constexpr u8 kLpcRcba = 0xF0;
constexpr u32 kRcbaEnable = 1u << 0;
constexpr u32 kRcbaBaseMask = 0xFFFFC000u;
constexpr u32 kRcbaGcs = 0x3410;
constexpr u16 kTcoOffset = 0x60; // from PMBASE

// kOff is the only state in which the timer is known to be stopped. A panic or
// a debugger stop can come between any two register accesses, so a start says
// kBusy before its first write and a stop says kOff after its last one.
enum State : u32
{
    kOff = 0,
    kBusy,   // being started or stopped; nobody reloads it
    kArmed,  // counting; WatchdogPet reloads it
    kPaused, // held by WatchdogPause; the next pet starts a full countdown
};

// Written once by WatchdogInit before g_state leaves kOff, read-only after.
struct Hardware
{
    WatchdogKind kind;
    pci::DeviceAddress addr;
    volatile u8* mmio; // i6300ESB BAR0 or the ICH9 GCS register
    u16 tco_base;
};
constinit Hardware g_hw = {};
constinit u32 g_state = kOff;

u32 Read(void*, WatchdogSpace space, u16 reg, u8 width)
{
    switch (space)
    {
    case WatchdogSpace::EsbConfig:
        return pci::PciConfigReadSized(g_hw.addr, static_cast<u8>(reg), width);
    case WatchdogSpace::TcoIo:
        return arch::Inw(static_cast<u16>(g_hw.tco_base + reg));
    case WatchdogSpace::EsbMmio:
    case WatchdogSpace::Gcs:
        return *reinterpret_cast<volatile u32*>(g_hw.mmio + reg);
    }
    return 0;
}

void Write(void*, WatchdogSpace space, u16 reg, u8 width, u32 value)
{
    switch (space)
    {
    case WatchdogSpace::EsbConfig:
        pci::PciConfigWriteSized(g_hw.addr, static_cast<u8>(reg), width, value);
        break;
    case WatchdogSpace::TcoIo:
        arch::Outw(static_cast<u16>(g_hw.tco_base + reg), static_cast<u16>(value));
        break;
    case WatchdogSpace::EsbMmio:
    case WatchdogSpace::Gcs:
        if (width == 2u)
            *reinterpret_cast<volatile u16*>(g_hw.mmio + reg) = static_cast<u16>(value);
        else
            *reinterpret_cast<volatile u32*>(g_hw.mmio + reg) = value;
        break;
    }
}

constexpr WatchdogIo kIo = {nullptr, &Read, &Write};

bool MapEsb(const pci::Device& dev)
{
    const pci::Bar bar = pci::PciReadBar(dev.addr, 0);
    if (bar.is_io || bar.address == 0u || bar.size < 0x10u)
        return false;
    const u32 command = pci::PciConfigRead16(dev.addr, kPciCommand);
    if ((command & kPciCommandMemory) == 0u)
        pci::PciConfigWriteSized(dev.addr, kPciCommand, 2, command | kPciCommandMemory);
    g_hw.mmio = static_cast<volatile u8*>(mm::MapMmio(bar.address, 0x10));
    return g_hw.mmio != nullptr;
}

bool MapTco(const pci::Device& dev)
{
    const u32 pm_base = pci::PciConfigRead32(dev.addr, kLpcPmBase) & 0xFF80u;
    const u32 rcba = pci::PciConfigRead32(dev.addr, kLpcRcba);
    if ((pci::PciConfigRead8(dev.addr, kLpcAcpiControl) & kLpcAcpiEnable) == 0u || (rcba & kRcbaEnable) == 0u ||
        !TcoBasesPlausible(pm_base, acpi::Pm1aEventPort(), rcba & kRcbaBaseMask))
        return false;
    g_hw.tco_base = static_cast<u16>(pm_base + kTcoOffset);
    g_hw.mmio = static_cast<volatile u8*>(mm::MapMmio((rcba & kRcbaBaseMask) + kRcbaGcs, 4));
    return g_hw.mmio != nullptr;
}

// The add-on i6300ESB wins over the TCO every ICH9 board has.
bool FindHardware()
{
    constexpr WatchdogKind kOrder[] = {WatchdogKind::I6300Esb, WatchdogKind::Ich9Tco};
    for (const WatchdogKind want : kOrder)
    {
        for (u64 i = 0; i < pci::PciDeviceCount(); ++i)
        {
            pci::Device dev{};
            if (!pci::PciDeviceSnapshot(i, &dev) || WatchdogKindForPci(dev.vendor_id, dev.device_id) != want)
                continue;
            // The LPC bridge is part of the chipset at 00:1f.0. MapTco takes
            // I/O ports and a physical address from its config space, so a
            // device elsewhere that shows the same id is not asked.
            if (want == WatchdogKind::Ich9Tco &&
                (dev.addr.bus != 0u || dev.addr.device != 31u || dev.addr.function != 0u || dev.class_code != 0x06u ||
                 dev.subclass != 0x01u))
                continue;
            g_hw.addr = dev.addr;
            if (want == WatchdogKind::I6300Esb ? MapEsb(dev) : MapTco(dev))
            {
                g_hw.kind = want;
                return true;
            }
        }
    }
    return false;
}

constinit bool g_resume_arms = false; // suspend path only (one thread)

// Reloads come from khungtask and from the tick interrupt of every CPU. One
// at a time (g_reload_lock): the i6300ESB's unlock sequence must not be
// interleaved. Interrupts are off inside, so khungtask is not preempted
// while it holds the lock; the tick interrupt only tries, and the panic and
// debugger paths do not take it. The rest is read and written with atomics.
constinit sync::SpinLock g_reload_lock = {};
constinit u64 g_alive_tick = 0;       // khungtask's last report
constinit u64 g_last_reload_tick = 0; // rate limit for the tick interrupt
constinit u64 g_last_reload_ns = 0;   // 0 = no reload since the timer started
constinit u64 g_max_gap_ns = 0;       // longest time between two reloads (kstat)

// Holder of g_reload_lock. `fresh`: the countdown was started, not reloaded,
// so the time since the last reload is not a gap.
void ReloadNote(u64 now_ticks, bool fresh)
{
    const u64 now_ns = time::MonotonicNs();
    const u64 last_ns = __atomic_load_n(&g_last_reload_ns, __ATOMIC_RELAXED);
    if (!fresh && last_ns != 0 && now_ns > last_ns &&
        now_ns - last_ns > __atomic_load_n(&g_max_gap_ns, __ATOMIC_RELAXED))
        __atomic_store_n(&g_max_gap_ns, now_ns - last_ns, __ATOMIC_RELAXED);
    __atomic_store_n(&g_last_reload_ns, now_ns, __ATOMIC_RELAXED);
    __atomic_store_n(&g_last_reload_tick, now_ticks, __ATOMIC_RELAXED);
}

u64 ReadMaxReloadGapMs(void*)
{
    return __atomic_load_n(&g_max_gap_ns, __ATOMIC_RELAXED) / 1000000ULL;
}

// Start the timer. Heartbeat thread at boot, suspend path on wake.
bool Arm()
{
    for (;;)
    {
        __atomic_store_n(&g_state, static_cast<u32>(kBusy), __ATOMIC_RELEASE);
        const bool started = WatchdogStart(g_hw.kind, kIo);
        u32 seen = kBusy;
        if (started)
        {
            // khungtask counts as alive from here; its first report is due.
            __atomic_store_n(&g_alive_tick, arch::TimerTicks(), __ATOMIC_RELEASE);
            __atomic_store_n(&g_last_reload_ns, 0, __ATOMIC_RELAXED);
        }
        if (__atomic_compare_exchange_n(&g_state, &seen, static_cast<u32>(started ? kArmed : kOff), false,
                                        __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            return started;
        if (seen == kOff)
        {
            // Switched off by another task meanwhile (shutdown).
            WatchdogStop(g_hw.kind, kIo);
            return false;
        }
        // A debugger stop held the timer in the middle of the sequence, and
        // khungtask may have ended that hold since (kArmed). Neither the
        // registers nor the result can be trusted: once more.
    }
}

power::SuspendVerdict SuspendPrepare()
{
    g_resume_arms = __atomic_load_n(&g_state, __ATOMIC_ACQUIRE) != kOff;
    WatchdogDisarm();
    return power::SuspendVerdict::Ready;
}

void SuspendResume()
{
    if (!g_resume_arms)
        return;
    g_resume_arms = false;
    // GAP: nothing restores the i6300ESB's memory decode after S3, so there
    // the start is refused and the watchdog stays off -- revisit with the
    // Roadmap's "S3 resume participants" (PCI config restore).
    if (!Arm())
        KLOG_WARN("drivers/watchdog", "timer did not start again after sleep; watchdog is off");
}

} // namespace

bool WatchdogRequested()
{
    return core::CmdlineMatches(core::FindBootCmdline(0), "watchdog", "1");
}

void WatchdogInit()
{
    if (!WatchdogRequested())
        return;
    if (!FindHardware())
    {
        arch::SerialWrite("[watchdog] off: no supported timer\n");
        return;
    }
    // Before the timer runs: counting through a sleep, it would reset the
    // machine. The hooks do nothing while it is off.
    if (!power::PowerSuspendRegister("watchdog", &SuspendPrepare, &SuspendResume))
    {
        arch::SerialWrite("[watchdog] off: no suspend slot\n");
        return;
    }
    if (!Arm())
    {
        arch::SerialWrite("[watchdog] off: the timer is locked, strapped off or does not answer\n");
        return;
    }
    // For a soak: how close a working machine came to the 64 s.
    (void)diag::KstatRegister("watchdog", "max_reload_gap_ms", diag::KstatKind::Gauge, &ReadMaxReloadGapMs, nullptr);
    arch::SerialWrite(g_hw.kind == WatchdogKind::I6300Esb ? "[watchdog] armed i6300esb timeout=64s\n"
                                                          : "[watchdog] armed ich9-tco timeout=64s\n");
}

void WatchdogPet()
{
    if (__atomic_load_n(&g_state, __ATOMIC_ACQUIRE) == kOff)
        return;
    const u64 now_ticks = arch::TimerTicks();
    __atomic_store_n(&g_alive_tick, now_ticks, __ATOMIC_RELEASE);
    sync::SpinLockGuard guard(g_reload_lock);
    u32 state = __atomic_load_n(&g_state, __ATOMIC_ACQUIRE);
    if (state == kArmed)
    {
        WatchdogReload(g_hw.kind, kIo);
        ReloadNote(now_ticks, /*fresh=*/false);
    }
    else if (state == kPaused && __atomic_compare_exchange_n(&g_state, &state, static_cast<u32>(kArmed), false,
                                                             __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
    {
        WatchdogRelease(g_hw.kind, kIo);
        ReloadNote(now_ticks, /*fresh=*/true);
    }
}

void WatchdogTick()
{
    if (__atomic_load_n(&g_state, __ATOMIC_ACQUIRE) != kArmed)
        return;
    const u64 now_ticks = arch::TimerTicks();
    if (!WatchdogTickMayReload(now_ticks, __atomic_load_n(&g_alive_tick, __ATOMIC_ACQUIRE),
                               __atomic_load_n(&g_last_reload_tick, __ATOMIC_RELAXED)))
        return;
    // Never waits: khungtask, or another CPU's tick, is reloading.
    sync::SpinLockTryGuard guard(g_reload_lock);
    if (guard.held() && __atomic_load_n(&g_state, __ATOMIC_ACQUIRE) == kArmed)
    {
        WatchdogReload(g_hw.kind, kIo);
        ReloadNote(now_ticks, /*fresh=*/false);
    }
}

void WatchdogDisarm()
{
    if (__atomic_load_n(&g_state, __ATOMIC_ACQUIRE) == kOff)
        return;
    // Not kOff until the timer is stopped: a panic in between holds it.
    __atomic_store_n(&g_state, static_cast<u32>(kBusy), __ATOMIC_RELEASE);
    WatchdogStop(g_hw.kind, kIo);
    __atomic_store_n(&g_state, static_cast<u32>(kOff), __ATOMIC_RELEASE);
    arch::SerialWrite("[watchdog] disarmed\n");
}

void WatchdogPause()
{
    if (__atomic_load_n(&g_state, __ATOMIC_ACQUIRE) == kOff)
        return;
    // Also when it is held already: an i6300ESB hold lasts 34 minutes.
    __atomic_store_n(&g_state, static_cast<u32>(kPaused), __ATOMIC_RELEASE);
    WatchdogHold(g_hw.kind, kIo);
}

void WatchdogPanicDone()
{
    // Another CPU still writes its dump: this one panicked, or faulted, on the
    // side. Or the operator asked to wait for a debugger. The timer stays held.
    if (!arch::PanicOwnedByThisCpu() || diag::PanicWaitArmed())
        return;
    u32 state = kPaused;
    if (__atomic_compare_exchange_n(&g_state, &state, static_cast<u32>(kArmed), false, __ATOMIC_ACQ_REL,
                                    __ATOMIC_ACQUIRE))
        WatchdogRelease(g_hw.kind, kIo);
}

bool WatchdogResetsAfterPanic()
{
    return __atomic_load_n(&g_state, __ATOMIC_ACQUIRE) == kPaused && !diag::PanicWaitArmed();
}

void WatchdogTestHang()
{
    const char* cmdline = core::FindBootCmdline(0);
    if (core::CmdlineMatches(cmdline, "watchdog_test", "panic"))
    {
        arch::SerialWrite("[watchdog] test panic: the kernel panics now\n");
        core::Panic("drivers/watchdog", "watchdog_test=panic");
    }
    if (core::CmdlineMatches(cmdline, "watchdog_test", "spin"))
    {
        // A hang the kernel may notice: the lockup detectors stay on. With a
        // PMU the NMI watchdog panics first, and the panic path lets the
        // timer run; without one this is a plain hang of this CPU.
        arch::SerialWrite("[watchdog] test spin: this CPU stops taking interrupts\n");
        arch::Cli();
        for (;;)
            asm volatile("pause" ::: "memory");
    }
    if (!core::CmdlineMatches(cmdline, "watchdog_test", "hang"))
        return;
    arch::SerialWrite("[watchdog] test hang: every CPU stops now\n");
    // The software lockup detectors would panic first; this test is about a
    // machine on which nothing runs any more.
    arch::NmiWatchdogDisable();
    diag::SoftLockupDisable();
    arch::Cli();
    // Marked, the other CPUs halt quietly on the NMI. Unmarked, they would
    // report a hardware error and pause the timer this test waits for.
    arch::PanicInProgressMark();
    arch::PanicBroadcastNmi();
    for (;;)
        asm volatile("hlt");
}

} // namespace duetos::drivers::watchdog
