#pragma once

#include "util/types.h"

/*
 * DuetOS - Ctrl+C for shell commands.
 *
 * A command asks ShellInterruptRequested() (shell/shell.h) in its loop. Two
 * ways lead there:
 *
 *   - ShellInterrupt() sets a flag. The keyboard reader and the COM1 pump call
 *     it when they read a Ctrl+C, which stops a command that runs on another
 *     task.
 *   - A line typed at the machine or on COM1 runs on the very task that reads
 *     that input (ShellSubmit -> Dispatch), so while it runs nobody reads the
 *     Ctrl+C. Such a task registers a poll, and the check then looks at the
 *     input that waits. The poll keeps everything else for the reader.
 *
 * Between ShellInterruptLineBegin and ShellInterruptLineEnd (ShellSubmit) one
 * press ends the whole line: every later check of that task answers true, so
 * `repeat 1000 cat FILE`, `cat FILE | wc` and a script end with the command
 * that saw the key. A press older than the line does not count. On any other
 * task (drsh) one check takes the press, and the rest of the line goes on.
 *
 * Context: task context, no lock needed or taken here. A poll may run under a
 * file system's volume lock (a stream callback), so it must not block and must
 * not take the compositor lock.
 */

namespace duetos::core
{

/// Looks at input the calling task has not read yet. True when a Ctrl+C (or
/// something else that has to end the command) is there. Runs only on the task
/// that registered it.
using ShellInterruptPollFn = bool (*)();

/// Register the calling task as one that runs the lines it reads. For the life
/// of the task; false when both places are taken (its commands then see only
/// ShellInterrupt).
bool ShellInterruptRegisterReader(ShellInterruptPollFn poll);

/// Bracket one submitted line on the calling task. Not nested.
void ShellInterruptLineBegin();
void ShellInterruptLineEnd();

/// The press the calling task's last check found had a meaning of its own
/// (`pause`) and does not end the line.
void ShellInterruptTaken();

} // namespace duetos::core
