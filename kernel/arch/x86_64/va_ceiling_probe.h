#pragma once

/*
 * DuetOS - opt-in runtime probes of the user VA ceiling and the ring-3
 * return-RIP gate (x86_64). Boot cmdline `va_probe=top-page`.
 *
 * Three legs, run one after another:
 *   1. top-page ELF (userland/apps/top_page_probe): the Linux mmap/mremap
 *      ceiling checks from ring 3, a `syscall` ending exactly at the ceiling,
 *      then one deliberate fall-through ring-3 #PF (an expected [task-kill]).
 *   2. rip-gate Linux leg: the Linux syscall stub's return gate meets an
 *      injected frame->rip = 2^47 and delivers SIGSEGV (SI_KERNEL) to a
 *      handler, which reports from ring 3.
 *   3. rip-gate native leg: the shared IDT (`isr_common` / `int 0x80`)
 *      return gate meets the same RIP in a native process with no signal
 *      handler; the task is cancelled, never iretq'd.
 *
 * tools/test/top-page-syscall-smoke.sh boots with the flag and grades the
 * log with tools/test/top-page-verdict.py, which tolerates exactly the
 * leg-1 kill and nothing else. A default boot never runs any leg.
 */

namespace duetos::arch
{

/// Run every leg when the cmdline asks for it; return at once otherwise.
/// Synchronous: returns after each probe process has gone away or a leg
/// timed out (`[va-probe] FAIL ...`). Thread affinity: the boot task, after
/// the scheduler, ramfs and SMP are up; may sleep. Runs at most once per
/// boot (later calls return at once).
void VaCeilingProbeRunIfRequested();

} // namespace duetos::arch
