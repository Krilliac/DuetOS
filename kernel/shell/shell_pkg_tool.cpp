#include "shell/shell_pkg_tool.h"

#include "drivers/video/console.h"
#include "fs/ramfs.h"
#include "ipc/pipe_pool.h"
#include "mm/address_space.h"
#include "proc/process.h"
#include "proc/spawn.h"
#include "shell/shell.h"
#include "shell/shell_internal.h"

namespace duetos::core::shell::internal
{

namespace
{

struct PkgToolPrepareContext
{
    const duetos::core::SpawnStdioPipeConfig* stdio = nullptr;
    duetos::core::ScopedProcessRef child;
};

// Runs before the child is scheduled: stdout goes to the pipe, and the extra
// reference keeps the Process readable after it exits.
bool PreparePkgTool(duetos::core::Process* child, void* raw_context)
{
    auto* ctx = static_cast<PkgToolPrepareContext*>(raw_context);
    if (!duetos::core::SpawnAttachPipeStdio(child, *ctx->stdio))
    {
        return false;
    }
    duetos::core::ProcessRetain(child);
    ctx->child.Reset(child);
    return true;
}

} // namespace

i32 ShellRunDuetPkg(u32 argc, const char* const* argv, bool writes_files)
{
    static constexpr char kToolPath[] = "/bin/duet-pkg";

    duetos::core::CapSet caps = duetos::core::CapSetEmpty();
    duetos::core::CapSetAdd(caps, duetos::core::kCapSerialConsole);
    duetos::core::CapSetAdd(caps, duetos::core::kCapFsRead);
    if (writes_files)
    {
        duetos::core::CapSetAdd(caps, duetos::core::kCapFsWrite);
    }

    // A Ctrl+C nobody has taken yet is older than this command (typed at an
    // idle prompt, or while the last command was ending): drop it, or the
    // drain below takes it for its own and kills the tool at once.
    (void)duetos::core::ShellInterruptRequested();

    const i32 pipe = duetos::ipc::PipeAlloc();
    if (pipe < 0)
    {
        duetos::drivers::video::ConsoleWriteln("PKG: no free pipe for the package tool");
        return 1;
    }
    const u32 pipe_idx = static_cast<u32>(pipe);
    duetos::core::SpawnStdioPipeConfig stdio{};
    stdio.streams[1] = duetos::core::SpawnStdioPipeSlot{duetos::core::StdioPipeEnd::Write, pipe_idx};
    PkgToolPrepareContext ctx;
    ctx.stdio = &stdio;

    // Trusted root: an absolute path names the same file here as in the kernel
    // shell, except under /tmp, which the caller refuses (it has also resolved
    // that shell's /fat alias). Trusted tick budget: the sandbox one kills a
    // program after 10 s of CPU time, which would cut off a large package half
    // way.
    const u64 pid = duetos::core::SpawnElfFile(kToolPath, duetos::fs::RamfsDuetPkgBytes(),
                                               duetos::fs::RamfsDuetPkgSize(), caps, duetos::fs::RamfsTrustedRoot(),
                                               duetos::mm::kFrameBudgetTrusted, duetos::core::kTickBudgetTrusted, caps,
                                               kToolPath, argv, argc, nullptr, 0, &PreparePkgTool, &ctx);
    // The child holds its own write end; dropping ours makes its exit the end
    // of the stream.
    duetos::ipc::PipeReleaseWrite(pipe_idx);
    if (pid == 0 || !ctx.child)
    {
        duetos::ipc::PipeReleaseRead(pipe_idx);
        duetos::drivers::video::ConsoleWriteln("PKG: the package tool could not be started");
        return 1;
    }
    return ShellDrainAndWaitChild(pipe_idx, ctx.child, pid);
}

} // namespace duetos::core::shell::internal
