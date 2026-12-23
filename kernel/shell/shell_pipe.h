#pragma once

#include "util/types.h"

/*
 * DuetOS kernel shell: the builtin pipe stage (`A | B`).
 *
 * Dispatch splits a line at its first `|` outside quotes and hands the
 * halves here: the left half runs with its console output captured, the
 * output is published
 * as a tmpfs file, and the first command of the right half runs with that
 * file's path as its last argument (`cat`, `grep`, `head`, `wc`, ... read
 * a path last). For `a | b | c` the right half becomes
 * `b /tmp/<file> | c`, whose own stage hands b's output on to c.
 *
 * Dispatch runs on several tasks at once (keyboard / serial / terminal /
 * OSK ShellSubmit, drsh, scripts). The stage therefore shares nothing
 * between invocation chains: the capture buffer lives on the calling
 * frame (console capture is per task), and the file is a PRIVATE tmpfs
 * file (TmpFsWritePrivate, keyed by the calling task's ShellChainKey,
 * registered in ShellInit): no other chain or user path can read, list,
 * overwrite, unlink or pre-create it. Its `__pipeNN__` name (the
 * DispatchChain slot) only keeps live chains' files apart. Nested stages
 * of ONE chain reuse the file; they run one after another on one task.
 *
 * Context: task context only (never IRQ), on the task that owns the
 * DispatchChain slot `chain_index`. A stage captures into a heap buffer
 * that is wiped and freed before the right half runs; the stack holds
 * kInputMax (256) bytes per stage. A pipe carries up to
 * kTmpFsPrivateContentMax (256 KiB); a left half that prints more is
 * refused (OutputTooLarge), never cut. A task killed inside a pipe leaves
 * its buffer and pipe file allocated (nothing reclaims them).
 */

namespace duetos::core::shell::internal
{

inline constexpr u32 kPipeFileNameMax = 16; // "__pipeNN__" + NUL

/// The tmpfs leaf name of the pipe file of DispatchChain slot `chain_index`.
void PipeFileName(u32 chain_index, char (&out)[kPipeFileNameMax]);

enum class PipeStageResult : u8
{
    Ran,            // both halves ran
    LineTooLong,    // right half + pipe path exceed kInputMax: nothing ran
    CaptureBusy,    // no console capture level free: nothing ran
    PublishFailed,  // left half ran, its output could not be stored: right half not run
    OutputTooLarge, // left half printed more than a pipe carries: right half not run
    TooManyArgs,    // right half's first command already has kMaxArgs tokens: nothing ran
    Stopped,        // Ctrl+C in the left half: right half not run, "^C" printed, `$?` is 130
    OutOfMemory,    // no heap for the capture buffer: nothing ran
};

/// Tokens in text[0..len) (stops early at a NUL), counted the way the shell
/// tokenizer splits them (shell_tokenize.h): blanks separate, a quoted span
/// never ends a token.
u32 CountShellTokens(const char* text, u32 len);

/// Command runner (Dispatch in the kernel; the line is tokenised in place).
using ShellRunFn = void (*)(char* line);

/// Run `left` (caller-owned, written by `run`) under capture, publish its
/// output as /tmp/<PipeFileName(chain_index)>, run `right` with that path
/// appended to its first command, then unlink the file. Refuses (runs
/// nothing) when the path would not fit the line (LineTooLong) or would be
/// argument kMaxArgs + 1, which Dispatch would refuse (TooManyArgs). A Ctrl+C
/// during `left` ends the pipe: its cut-off output reaches no other command.
PipeStageResult RunBuiltinPipeStage(char* left, const char* right, u32 chain_index, ShellRunFn run);

} // namespace duetos::core::shell::internal
