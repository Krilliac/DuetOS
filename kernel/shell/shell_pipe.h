#pragma once

#include "util/types.h"

/*
 * DuetOS kernel shell: the builtin pipe stage (`A | B`).
 *
 * Dispatch splits a line at its first `|` and hands the halves here: the
 * left half runs with its console output captured, the output is published
 * as a tmpfs file, and the right half runs with that file's path appended
 * as its last argument (`cat`, `grep`, `head`, `wc`, ... read a path last).
 * A multi-stage line recurses through the right half.
 *
 * Dispatch runs on several tasks at once (keyboard / serial / terminal /
 * OSK ShellSubmit, drsh, scripts). The stage therefore shares nothing
 * between invocation chains: the capture buffer lives on the calling
 * frame (console capture is per task), and the tmpfs file is named after
 * the caller's DispatchChain slot (shell_depth.h), so two chains piping at
 * once never read or overwrite each other's output. Nested stages of ONE
 * chain reuse its file name; they run one after another on one task.
 *
 * Context: task context only (never IRQ), on the task that owns the
 * DispatchChain slot `chain_index`. Stack: kTmpFsContentMax (512) +
 * kInputMax (256) bytes per stage, both wiped before return. The captured
 * output is truncated at kTmpFsContentMax, as tmpfs files are.
 */

namespace duetos::core::shell::internal
{

inline constexpr u32 kPipeFileNameMax = 16; // "__pipeNN__" + NUL

/// The tmpfs leaf name of the pipe file of DispatchChain slot `chain_index`.
void PipeFileName(u32 chain_index, char (&out)[kPipeFileNameMax]);

enum class PipeStageResult : u8
{
    Ran,           // both halves ran
    LineTooLong,   // right half + pipe path exceed kInputMax: nothing ran
    CaptureBusy,   // no console capture level free: nothing ran
    PublishFailed, // left half ran, its output could not be stored: right half not run
};

/// Command runner (Dispatch in the kernel; the line is tokenised in place).
using ShellRunFn = void (*)(char* line);

/// Run `left` (caller-owned, written by `run`) under capture, publish its
/// output as /tmp/<PipeFileName(chain_index)>, run `right` with that path
/// appended, then unlink the file.
PipeStageResult RunBuiltinPipeStage(char* left, const char* right, u32 chain_index, ShellRunFn run);

} // namespace duetos::core::shell::internal
