#pragma once

#include "util/types.h"

/*
 * DuetOS console: per-task output capture (ConsoleBeginCapture backing).
 *
 * Capture diverts shell-console writes into a caller buffer (shell pipes,
 * `tee`, the windowed-shell runner, and drsh, which sends the captured
 * text to its remote client). It used to be one global slot, so while
 * drsh captured a remote command, any local command writing at the same
 * moment landed in the remote client's buffer (and a pipe inside the drsh
 * command ended drsh's capture early). Capture is now keyed by task: a
 * write is captured only into the capture the WRITING task began. Each
 * task has a small stack of nested captures (a pipe inside a drsh command
 * captures into the pipe buffer, then drsh's capture resumes).
 *
 * Context: task context (writes may come from any task; only the owning
 * task touches its slot's frames). Slot ownership is claimed / released
 * with acquire / release atomics; frames need no lock. The capture buffer
 * and length are owned by the Begin caller and must outlive the matching
 * End. A task killed between Begin and End never runs End; its slot is
 * reclaimed by the next Begin that finds no free slot (owner lookup by
 * task id, see CaptureTaskAlive). Hot path (every shell-console byte):
 * one relaxed load when no
 * capture is active; otherwise a scan of kCaptureSlots owner words.
 */

namespace duetos::drivers::video::capture
{

inline constexpr u32 kCaptureSlots = 8;  // tasks capturing at once
inline constexpr u32 kCaptureDepth = 16; // nested captures per task

/// Begin capturing the calling task's shell-console writes into `buf`
/// (`cap` bytes incl. room kept for a NUL; `*len_out` reset to 0).
/// Returns false when no slot or nesting level is free; the matching End
/// must still be called (it is then a no-op).
/// Context: task context only, never from an IRQ and never while holding
/// g_sched_lock. A full table's dead-owner reclaim calls
/// SchedGetAffinityMaskByTid, which takes g_sched_lock (irqsave).
bool Begin(char* buf, u32 cap, u32* len_out);

/// End the calling task's innermost capture.
void End();

/// If the calling task is capturing, append `c` to its innermost capture
/// (dropping it when full) and return true; else return false.
bool CaptureChar(char c);

/// True when the calling task is capturing and its innermost capture takes
/// no more bytes: whatever it prints now is dropped.
bool Full();

/// Key of the calling task (never 0). Kernel: from sched::CurrentTaskId();
/// hosted tests provide their own definition.
u64 CaptureTaskKey();

/// True while the task with `key` exists and is not Dead. Called only
/// from Begin when every slot is taken (never on the write path).
/// Kernel: sched::SchedGetAffinityMaskByTid; hosted tests define it.
bool CaptureTaskAlive(u64 key);

/// Number of claimed slots, including any still held by a killed task
/// until reclaimed (diagnostics / tests).
u32 ActiveCaptures();

} // namespace duetos::drivers::video::capture
