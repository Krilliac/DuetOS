#pragma once

/*
 * DuetOS - high-memory boot probe (opt-in, `high-memory-probe=<MiB>`).
 *
 * Commits <MiB> of user pages across several address spaces, writes a pattern
 * that names each page, reads it back through the page tables, frees it all
 * and checks that every frame came back. It proves that RAM above the 1 GiB
 * low map is usable, which no boot at the default 512 MiB can show.
 *
 * Driven by tools/test/high-memory-smoke.sh. Without the token a boot pays
 * one command-line lookup.
 */

namespace duetos::diag
{

/// Start the probe task if the command line asks for it. Call once, in task
/// context, after the boot self-tests: the probe holds the one frame-accounting
/// window (mm::FrameAllocatorTaskAccountingBegin) while it runs.
void HighMemoryProbeStartIfRequested();

} // namespace duetos::diag
