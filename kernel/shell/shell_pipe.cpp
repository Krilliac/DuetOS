/*
 * DuetOS kernel shell: the builtin pipe stage. See shell_pipe.h.
 */

#include "shell/shell_pipe.h"

#include "crypto/wipe.h"
#include "drivers/video/console.h"
#include "fs/tmpfs.h"
#include "mm/kheap.h"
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

namespace
{

// The heap buffer one stage captures into: wiped (it may hold anything a
// command prints, keys included) and freed when the stage is published. One
// byte past the pipe limit says the output does not fit, and a capture keeps
// one byte free.
struct StageCapture
{
    static constexpr u32 kBytes = duetos::fs::kTmpFsPrivateContentMax + 2;

    char* data = static_cast<char*>(duetos::mm::KMalloc(kBytes));
    u32 length = 0;

    StageCapture() = default;
    StageCapture(const StageCapture&) = delete;
    StageCapture& operator=(const StageCapture&) = delete;
    ~StageCapture()
    {
        duetos::crypto::VolatileZero(data, length);
        duetos::mm::KFree(data);
    }
};

// Run `left` under capture and publish its output as the pipe file `name`.
// Ran means the file is there for the right half.
PipeStageResult CaptureAndPublish(char* left, const char* name, ShellRunFn run)
{
    StageCapture out;
    if (out.data == nullptr)
    {
        return PipeStageResult::OutOfMemory;
    }
    const bool capturing = duetos::drivers::video::ConsoleBeginCapture(out.data, out.kBytes, &out.length);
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
    if (out.length > duetos::fs::kTmpFsPrivateContentMax)
    {
        return PipeStageResult::OutputTooLarge;
    }
    if (!duetos::fs::TmpFsWritePrivate(name, out.data, out.length))
    {
        return PipeStageResult::PublishFailed;
    }
    return PipeStageResult::Ran;
}

} // namespace

u32 CountShellTokens(const char* text, u32 len)
{
    return ShellCountTokens(text, len);
}

PipeStageResult RunBuiltinPipeStage(char* left, const char* right, u32 chain_index, ShellRunFn run)
{
    // The line may hold secrets: wipe this frame's copy on every exit.
    char combined[kInputMax];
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

    // The capture buffer is freed before the right half runs, so a chain
    // does not hold one per stage.
    if (const PipeStageResult r = CaptureAndPublish(left, name, run); r != PipeStageResult::Ran)
    {
        return r;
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
