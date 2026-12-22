#pragma once

#include "util/types.h"

/*
 * DuetOS -- orderly shutdown preparation (reboot / power-off) and the
 * storage flush shared with suspend.
 *
 * One kernel-owned, phase-ordered hook table. Drivers and subsystems
 * register a hook in exactly one phase; the terminal power primitives
 * run the table themselves, so no reboot / power-off entry point can
 * skip it:
 *
 *   Filesystem     land in-RAM state on disk (session file, klog ring)
 *   BlockFlush     commit every block device's volatile write cache
 *                  (BlockOps.flush: NVMe, AHCI, virtio-blk, USB MSC, RAID)
 *   ControllerOff  reboot / power-off only: mark FAT32 volumes clean and
 *                  freeze them, then NVMe CC.SHN, ATA STANDBY IMMEDIATE,
 *                  port stop. Storage refuses I/O afterwards.
 *
 * Phases run in that order; hooks within a phase run in registration
 * order.
 *
 * PowerShutdownPrepare(kind) runs all three phases. It is called first
 * thing by core::KernelReboot / core::KernelHalt and by the shell `halt`
 * path. It is a three-state latch (idle -> running -> done): the first
 * caller runs the hooks; a concurrent or later caller WAITS until the
 * first caller's hooks have finished and then returns 0 without
 * re-running them, so nobody writes the chipset reset in the middle of
 * a flush.
 *
 * PowerFlushStorage() runs Filesystem + BlockFlush only. It is
 * repeatable and is what S3 / S0ix entry calls before any driver
 * `prepare` takes its device offline. It does nothing once a shutdown
 * has started.
 *
 * Both entry points skip every hook (WARN + raw serial sentinel, return
 * 0) while a kernel panic is in progress or when called with RFLAGS.IF
 * clear: the hooks sleep on driver mutexes, and a panic / NMI / trap
 * context must not. The machine still resets or halts afterwards.
 *
 * Context: process context, interrupts enabled. Hooks must bound every
 * wait (no unbounded sleep) so a wedged device cannot hang reboot.
 * Registration happens once at boot (single-threaded bring-up); the
 * table is read-only afterwards.
 */

namespace duetos::power
{

enum class ShutdownKind : u8
{
    Reboot = 0,   // warm reset follows; media stays powered
    PowerOff = 1, // S5 / soft-off (or a CPU park) follows; media loses power
};

enum class ShutdownPhase : u8
{
    Filesystem = 0,    // writes data through the block layer
    BlockFlush = 1,    // flushes device write caches; devices stay online
    ControllerOff = 2, // shutdown only: notify controllers, go offline
};

using ShutdownHook = void (*)(ShutdownKind kind);

inline constexpr u32 kPowerShutdownMaxHooks = 16;

/// Register a hook. Returns false on nullptr arguments or a full table
/// (a build-time sizing bug, logged at error level: a dropped hook is a
/// silently skipped flush at power-off).
bool PowerShutdownRegister(const char* name, ShutdownPhase phase, ShutdownHook hook);

/// Run every phase (see the header comment). Returns the number of hooks
/// run; 0 when skipped (panic / interrupts off) or when another caller
/// already ran (or is running) them.
u32 PowerShutdownPrepare(ShutdownKind kind);

/// Run the Filesystem and BlockFlush phases (kind = PowerOff is passed to
/// the hooks: the caller may lose power). Repeatable. Returns the number
/// of hooks run; 0 when skipped or once a shutdown has started.
u32 PowerFlushStorage();

/// Kernel only: register the platform's shutdown hooks (session restore,
/// klog persist, block-layer flush, NVMe normal shutdown, AHCI standby)
/// and install PowerFlushStorage as the suspend paths' pre-prepare flush.
/// Called once from boot bring-up after the storage drivers attach.
void PowerShutdownInit();

#if defined(DUETOS_HOST_TEST)
void PowerShutdownResetForHostTest();
void PowerShutdownSetPanicForHostTest(bool panicking);
void PowerShutdownSetIrqsOffForHostTest(bool off);
/// Called once per wait iteration by a caller that lost the latch race.
void PowerShutdownSetYieldForHostTest(void (*yield)());
#endif

} // namespace duetos::power
