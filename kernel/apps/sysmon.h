#pragma once

#include "drivers/video/widget.h"
#include "util/types.h"

/*
 * DuetOS System Monitor — v0.
 *
 * Rolling-window readout of the things About shows as a snapshot:
 * kernel-heap usage, free-run / fragmentation, alive window count,
 * uptime. The point is the *time series* — About answers "what is
 * the heap right now"; Sysmon answers "is the heap leaking" because
 * the operator can watch the trace shift over the last ~64 samples.
 *
 * v0 surface:
 *   - Header line: live CPU-busy % + uptime + alive windows + heap pool
 *   - Three stacked sparkline panels:
 *       1. CPU-busy (% of ticks, 0..100; instantaneous per-sample delta
 *          of the scheduler's total/idle tick accounting — the same
 *          source the taskbar tray pill reads, differenced for the live
 *          rate instead of the since-boot average)
 *       2. Heap-used (% of pool, 0..100)
 *       3. Heap-fragmentation proxy (free_chunk_count / 32 clamped)
 *   - Footer hint: F5 force-refresh, C clear ring
 *
 * Pass D chrome: AppToolbar with two AppButtons (SAMPLE, CLEAR)
 * plus three AppLabels (header summary, heap-usage detail, footer
 * hint). The two sparkline panels stay raw paint (carve-out) —
 * AppPanel has no time-series / per-sample bar model and the
 * trace colour varies (green for heap-used, amber for frag).
 *
 * Why two panels — heap-used + fragmentation are the two failure
 * modes a long-running kernel cares about; tying them to the same
 * x-axis lets an operator correlate "alloc storm" against "heap
 * fragments getting shorter".
 *
 * Storage: a fixed-size ring of `kSysmonRingDepth` samples; the
 * ui-ticker thread writes one sample per 1 Hz tick and the draw
 * path reads the ring. No per-sample timestamp — samples are
 * uniform 1 Hz so the ring index IS the time axis.
 *
 * Context: kernel. Sample-collection is wired to the existing
 * ui-ticker (see `core/main.cpp`); DrawFn runs under the
 * compositor lock from WindowDrawAllOrdered.
 */

namespace duetos::apps::sysmon
{

/// How many samples the rolling ring retains. 64 is wide enough
/// to see "the last minute" at the 1 Hz sample rate, narrow enough
/// to fit the typical 360 px content area at 4 px per sample.
inline constexpr duetos::u32 kSysmonRingDepth = 64;

/// Install Sysmon state on `handle`. Registers the content-draw
/// + key handlers; no widgets, no scrollbar.
void SysmonInit(duetos::drivers::video::WindowHandle handle);

/// Handle of the Sysmon window, or `kWindowInvalid` until Init.
duetos::drivers::video::WindowHandle SysmonWindow();

/// Sample the live system state and append to the ring. Called
/// by the ui-ticker once per second; safe to call more often
/// (each call simply pushes a new sample). No-op if Init hasn't
/// run yet.
void SysmonTick();

/// Keyboard handler. 'R' / 'r' forces an immediate sample push, 'C' / 'c'
/// clears the ring, Enter expands/restores the focused panel, '/' or
/// '0'..'3' filters panels (ALL/CPU/HEAP/FRAG). Returns true iff consumed.
bool SysmonFeedChar(char c);

/// Non-printable key handler (Up/Down select panel, Left/Right/PgUp/PgDn/
/// Home/End scroll sample history, Enter zooms focused panel, F5 forces
/// sample, Esc resets filter & history view). Returns true iff consumed.
bool SysmonFeedKey(duetos::u16 keycode);

/// Mouse-wheel handler registered at SysmonInit. Smoothly pans across
/// the 64-sample history ring (3 samples per notch; 1 with Shift).
void SysmonOnWheel(duetos::i32 dz, duetos::u8 modifiers);

/// Boot-time self-test. Round-trips ring-push / ring-read /
/// ring-clear with a synthetic sample sequence and asserts
/// monotone newest-first order, then drives a synthetic click
/// through the Pass D toolbar (SAMPLE / CLEAR are both safe ring
/// mutations — saved + restored around the click). Pure compute;
/// runs unconditionally. Emits `[sysmon-selftest] PASS` / `FAIL`.
void SysmonSelfTest();

/// Pass D umbrella accessor — true iff the most recent
/// SysmonSelfTest() invocation ran every check (including the
/// synthetic toolbar button click) without error.
bool SysmonSelfTestPassed();

/// Mouse-event entry point for the Pass D toolbar + labels.
/// Called from the boot-time mouse-reader thread on every
/// motion packet. Edge-detects left-button press / release
/// internally and dispatches MouseMove / MouseDown / MouseUp
/// into the WidgetGroup so AppButton hover state tracks the
/// cursor on tactility themes. The two sparkline panels stay
/// raw paint (carve-out) and have no per-bar click semantics.
/// No-op before SysmonInit has wired a window.
void SysmonMouseInput(duetos::u32 cursor_x, duetos::u32 cursor_y, duetos::u8 button_mask);

} // namespace duetos::apps::sysmon
