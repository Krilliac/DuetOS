#pragma once

/*
 * DuetOS - memory-reclaim boot probe.
 *
 * Opt-in with `reclaim-probe=1` on the kernel command line. Fills the page
 * cache, lets a program that uses a DLL from disk run and end, stops background
 * reclaim, takes almost every free frame, then starts a program that needs more
 * memory than is left. It can only start if its own allocations make the caches
 * give memory back. Writes one file to /LIB on the first FAT32 volume and
 * removes it again. Graded by tools/test/reclaim-smoke.sh.
 */

namespace duetos::diag
{

/// Start the probe task if the command line asks for it. Call once, after the
/// scheduler, the VFS and the user-mode preload set are up. No-op otherwise.
void ReclaimProbeStartIfRequested();

} // namespace duetos::diag
