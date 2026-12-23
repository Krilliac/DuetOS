/*
 * DuetOS kernel shell: the builtin pipe stage. See shell_pipe.h.
 */

#include "shell/shell_pipe.h"

#include "crypto/wipe.h"
#include "drivers/video/console.h"
#include "fs/tmpfs.h"
#include "shell/shell_depth.h"
#include "shell/shell_internal.h"
#include "shell/shell_tokenize.h"

namespace duetos::core::shell::internal
{

static_assert(kDispatchChainSlots <= 100, "PipeFileName formats the chain index as two digits");
static_assert(kPipeFileNameMax <= duetos::fs::kTmpFsNameMax, "pipe file name must fit a tmpfs name");
static_assert(kPipeFileNameMax >= sizeof("__pipe00__"), "PipeFileName writes 10 chars + NUL");

void PipeFileName(u32 chain_index, char (&out)[kPipeFileNameMax])
{
    const char prefix[] = "__pipe";
    u32 n = 0;
    for (u32 i = 0; prefix[i] != '\0'; ++i)
    {
        out[n++] = prefix[i];
    }
    const u32 idx = chain_index % 100u;
    out[n++] = static_cast<char>('0' + idx / 10u);
    out[n++] = static_cast<char>('0' + idx % 10u);
    out[n++] = '_';
    out[n++] = '_';
    out[n] = '\0';
}

u32 CountShellTokens(const char* text, u32 len)
{
    return ShellCountTokens(text, len);
}

PipeStageResult RunBuiltinPipeStage(char* left, const char* right, u32 chain_index, ShellRunFn run)
{
    // Captured output may hold anything a command prints (keys included):
    // wipe this frame's copies on every exit.
    // A capture keeps one byte free, so this takes one byte more than a pipe
    // file holds: that byte says the output does not fit.
    char captured_buf[duetos::fs::kTmpFsContentMax + 2];
    char combined[kInputMax];
    duetos::crypto::ScopeWipe wipe_captured{captured_buf, sizeof(captured_buf)};
    duetos::crypto::ScopeWipe wipe_combined{combined, sizeof(combined)};

    // Build the right half with the path as the last arg of its FIRST
    // command: "<b> /tmp/<name>" or, for `b | c`, "<b> /tmp/<name> | c", so
    // b reads this stage's output and its own stage then hands b's output
    // to c. Built before anything runs: a line that cannot hold the whole
    // path is refused, never run with a cut-off path.
    char name[kPipeFileNameMax];
    PipeFileName(chain_index, name);
    // The first command ends at the first '|' outside quotes (the same
    // rule Dispatch splits by): `grep 'a|b'` keeps its pattern whole.
    u32 cut = 0;
    if (const i32 bar = ShellFindUnquoted(right, '|'); bar >= 0)
    {
        cut = static_cast<u32>(bar);
    }
    else
    {
        while (right[cut] != '\0')
        {
            ++cut;
        }
    }
    u32 head = cut;
    while (head > 0 && (right[head - 1] == ' ' || right[head - 1] == '\t'))
    {
        --head;
    }
    // The path becomes one more argument of the first command; Dispatch
    // takes at most kMaxArgs, so a command that already has them all
    // would be refused (or, before, run without the path).
    if (CountShellTokens(right, head) >= kMaxArgs)
    {
        return PipeStageResult::TooManyArgs;
    }
    const char path_prefix[] = " /tmp/";
    const char rest_sep[] = " ";
    const char* const parts[] = {path_prefix, name, right[cut] != '\0' ? rest_sep : "", right + cut};
    u32 ci = 0;
    for (u32 i = 0; i < head; ++i)
    {
        if (ci + 1 >= sizeof(combined))
        {
            return PipeStageResult::LineTooLong;
        }
        combined[ci++] = right[i];
    }
    for (const char* part : parts)
    {
        for (u32 i = 0; part[i] != '\0'; ++i)
        {
            if (ci + 1 >= sizeof(combined))
            {
                return PipeStageResult::LineTooLong;
            }
            combined[ci++] = part[i];
        }
    }
    combined[ci] = '\0';

    u32 captured = 0;
    const bool capturing = duetos::drivers::video::ConsoleBeginCapture(captured_buf, sizeof(captured_buf), &captured);
    if (capturing)
    {
        run(left);
    }
    duetos::drivers::video::ConsoleEndCapture();
    if (!capturing)
    {
        // Running the left half uncaptured would print its output to the
        // console (or another capture) and feed the right half nothing.
        return PipeStageResult::CaptureBusy;
    }
    // After the capture: the "^C" the left half printed went into it.
    if (ShellStopRequested())
    {
        return PipeStageResult::Stopped;
    }

    // The right half must not run on a part of the output.
    if (captured > duetos::fs::kTmpFsContentMax)
    {
        return PipeStageResult::OutputTooLarge;
    }

    if (!duetos::fs::TmpFsWritePrivate(name, captured_buf, captured))
    {
        return PipeStageResult::PublishFailed;
    }

    // The right half may itself be a pipe: its own stage runs b (which
    // reads this file to the end first), then overwrites the same file
    // with b's output for c and unlinks it; the unlink below then finds
    // nothing, which is fine.
    run(combined);

    // Drop the temp file (and wipe its slot) so `ls /tmp` stays clean.
    (void)duetos::fs::TmpFsUnlink(name);
    return PipeStageResult::Ran;
}

} // namespace duetos::core::shell::internal
