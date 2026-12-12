#pragma once

/*
 * DuetOS — kernel stats heartbeat thread.
 *
 * A minimal observability primitive. Spawns a kernel thread that wakes
 * every N timer ticks and dumps scheduler + heap + frame-allocator
 * counters via klog at Info level. The thread name is "kheartbeat".
 *
 * Why land this now: boot logs show a healthy one-shot startup, but
 * silent issues (slow task leak, heap fragmentation creep, IRQ storm
 * on some pin) only surface if we have eyes on the counters. The
 * heartbeat is the kernel's "I'm alive and this is what I've been
 * doing" signal for any long-running debugging session.
 *
 * Not a metrics pipeline. Future work: structured event stream to a
 * userspace collector, ring-buffer so the last N heartbeats survive
 * a panic, rate-limiting when log volume becomes a problem. For v0
 * it's just printf-style lines every few seconds.
 *
 * Context: kernel. Spawned once from kernel_main after SchedInit.
 */

namespace duetos::core
{

/// Start the kernel heartbeat thread. Exactly once. Panics if called
/// a second time (double-init = two threads emitting interleaved
/// stats, which is both wasteful and log-spammy).
void StartHeartbeatThread();

/// Charge this boot's A/B attempt as soon as storage is mounted: called by
/// BootBringupDevices right after the FAT32 probe, before the rest of
/// driver init and the desktop, so a pending kernel that panics or hangs
/// later in boot has already spent a try. Same charge-once semantics as
/// the heartbeat: a persist failure is retried by the heartbeat thread by
/// re-persisting the charged record, never by charging again. Cmdline
/// `bootslot_crash=after_charge` panics right after the charge (test hook
/// for tools/test/bootslot-early-charge-smoke.sh). Boot thread only.
void BootSlotChargeEarly();

/// Test hook for tools/test/bootslot-grubenv-smoke.sh: cmdline
/// `bootslot_crash=before_storage` panics here, before the FAT32 probe, so
/// the kernel cannot charge the attempt and only GRUB's grubenv counter
/// sees it. No-op otherwise. Boot thread only.
void BootSlotCrashHookBeforeStorage();

} // namespace duetos::core
