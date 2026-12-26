#pragma once

#include "util/types.h"

/*
 * DuetOS -- hardware watchdog: resets a machine that stopped working.
 *
 * Off unless the boot command line has `watchdog=1`. Then the heartbeat thread
 * arms the chipset timer (chipset_watchdog.h) when it starts, before its first
 * sleep. The timer resets the machine 64 s after its last reload, and the
 * boot loader's A/B counter can fall back to the old slot.
 *
 * Who reloads: khungtask reports every 500 scheduler ticks (WatchdogPet), and
 * while its last report is at most 1500 ticks old the tick interrupt reloads
 * the timer (WatchdogTick, every 16 ticks, any CPU). So the machine is reset
 *   - 64 s after the last tick interrupt, when no CPU takes interrupts;
 *   - 64 s after khungtask's report became 1500 ticks old, when interrupts
 *     go on but no task runs;
 *   - 64 s after a panic finished its dump and its screen, unless
 *     `panic_wait=gdb` asked to wait for a debugger (WatchdogPanicDone). A
 *     hang that the kernel notices itself ends in such a panic.
 * The heartbeat does not report: it reads block devices, and a read that
 * never returns is not a machine that stopped working.
 *
 * Off during shutdown and sleep. Held from the start of a panic to the end of
 * its dump, and during a debugger stop. A hold can come in the middle of any
 * of the calls below (State in watchdog.cpp).
 *
 * Locks: g_reload_lock (spinlock, leaf, interrupts off inside) lets one
 * reload sequence run at a time. The panic and debugger paths take no lock.
 * The state is one atomic word; the PCI config lock is taken by Init and
 * Disarm for the i6300ESB.
 */

// GAP: a panic whose dump never ends keeps an ICH9 TCO halted for good (an i6300ESB resets after 34 minutes), and
// with panic_wait=gdb an i6300ESB still resets after 34 minutes -- revisit with a bounded hold for the TCO.

namespace duetos::drivers::watchdog
{

/// `watchdog=1` on the boot command line.
bool WatchdogRequested();

/// Find the timer, register the sleep hooks and start it. No-op unless
/// requested. Heartbeat thread, once.
void WatchdogInit();

/// khungtask is alive: reload the timer; ends a hold. khungtask only. A few
/// register writes; never blocks.
void WatchdogPet();

/// Timer interrupt, every CPU, every tick: reloads for khungtask while its
/// last report is fresh. One load when the watchdog is off.
void WatchdogTick();

/// Stop the timer for good (shutdown hook). Process context.
void WatchdogDisarm();

/// Stop the countdown while a debugger or the panic path owns the machine.
/// Any context, lock-free; call with the other CPUs stopped. The i6300ESB is
/// held for 34 minutes per call, so a debugger calls it again while it waits.
void WatchdogPause();

/// This CPU is about to halt for good on the panic path: its dump is written
/// and the screen drawn, or a fault cut the dump short. Starts one full
/// countdown, so the machine is reset 64 s from now. Every such ending calls
/// it. Does nothing on a CPU that does not own the panic (the owner may still
/// be writing), with `panic_wait=gdb`, or when the timer was not held. Any
/// context, no lock.
void WatchdogPanicDone();

/// While a panic holds the timer: will the machine be reset 64 s after
/// WatchdogPanicDone? For the panic screen.
bool WatchdogResetsAfterPanic();

/// For tools/test/watchdog-smoke.sh; no-op without the option.
/// `watchdog_test=hang`: every CPU stops with interrupts off and the lockup
/// detectors are switched off first. `watchdog_test=spin`: this CPU stops
/// taking interrupts and the detectors stay on. `watchdog_test=panic`: the
/// kernel panics.
void WatchdogTestHang();

} // namespace duetos::drivers::watchdog
