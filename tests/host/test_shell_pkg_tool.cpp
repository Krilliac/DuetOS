// tests/host/test_shell_pkg_tool.cpp
//
// ShellRunDuetPkg (kernel/shell/shell_pkg_tool.cpp, compiled as is) against a
// recording process layer: what authority the package tool gets, that it runs
// the image compiled into the kernel, and that no pipe end or process
// reference is left behind when it runs, cannot be started, or is refused a
// pipe.

#include "host_test_helper.h"

#include "drivers/video/console.h"
#include "fs/ramfs.h"
#include "ipc/pipe_pool.h"
#include "mm/address_space.h"
#include "proc/process.h"
#include "proc/spawn.h"
#include "shell/shell.h"
#include "shell/shell_internal.h"
#include "shell/shell_pkg_tool.h"

#include <string>
#include <vector>

namespace
{

using namespace duetos;
using core::CapSet;

constexpr u8 kImage[4] = {0x7F, 'E', 'L', 'F'};
duetos::fs::RamfsNode g_trusted_root{};
alignas(16) unsigned char g_child_storage[64];
duetos::core::Process* const g_child = reinterpret_cast<duetos::core::Process*>(g_child_storage);

struct World
{
    bool pipe_available = true;
    bool spawn_works = true;
    i32 child_exit = 0;
    bool interrupt = false; // a Ctrl+C nobody has asked about yet

    int read_refs = 0;
    int write_refs = 0;
    int child_refs = 0;
    int spawns = 0;
    int waits = 0;
    CapSet caps{};
    CapSet ceiling{};
    const u8* image = nullptr;
    const duetos::fs::RamfsNode* root = nullptr;
    std::vector<std::string> argv;
    std::string console;
} g_world;

} // namespace

namespace duetos::drivers::video
{
void ConsoleWriteln(const char* s)
{
    g_world.console += s;
}
} // namespace duetos::drivers::video

namespace duetos::fs
{
const u8* RamfsDuetPkgBytes()
{
    return kImage;
}
u64 RamfsDuetPkgSize()
{
    return sizeof(kImage);
}
const RamfsNode* RamfsTrustedRoot()
{
    return &g_trusted_root;
}
} // namespace duetos::fs

namespace duetos::ipc
{
i32 PipeAlloc()
{
    if (!g_world.pipe_available)
        return -1;
    g_world.read_refs = 1;
    g_world.write_refs = 1;
    return 5;
}
void PipeReleaseRead(u32 idx)
{
    EXPECT_EQ(idx, 5u);
    --g_world.read_refs;
}
void PipeReleaseWrite(u32 idx)
{
    EXPECT_EQ(idx, 5u);
    --g_world.write_refs;
}
} // namespace duetos::ipc

namespace duetos::core
{
bool ShellInterruptRequested()
{
    const bool requested = g_world.interrupt;
    g_world.interrupt = false;
    return requested;
}
void ProcessRetain(Process* p)
{
    if (p != nullptr)
        ++g_world.child_refs;
}
void ProcessRelease(Process* p)
{
    if (p != nullptr)
        --g_world.child_refs;
}
bool SpawnAttachPipeStdio(Process*, const SpawnStdioPipeConfig& config)
{
    EXPECT_TRUE(config.streams[0].end == StdioPipeEnd::None);
    EXPECT_TRUE(config.streams[1].end == StdioPipeEnd::Write && config.streams[1].pipe_idx == 5u);
    return true;
}
u64 SpawnElfFile(const char*, const u8* elf_bytes, u64, CapSet caps, const fs::RamfsNode* root, u64, u64,
                 CapSet cap_ceiling, const char*, const char* const* argv, u64 argc, const char* const*, u64,
                 SpawnPrepareCallback prepare, void* prepare_context)
{
    ++g_world.spawns;
    g_world.image = elf_bytes;
    g_world.caps = caps;
    g_world.ceiling = cap_ceiling;
    g_world.root = root;
    g_world.argv.assign(argv, argv + argc);
    if (!prepare(g_child, prepare_context))
        return 0;
    return g_world.spawn_works ? 77u : 0u;
}
} // namespace duetos::core

namespace duetos::core::shell::internal
{
i32 ShellDrainAndWaitChild(u32 read_pipe, ScopedProcessRef& child, u64 pid)
{
    EXPECT_EQ(g_world.write_refs, 0); // else the drain never sees the end of the stream
    EXPECT_TRUE(child.Get() == g_child);
    EXPECT_EQ(pid, 77u);
    ++g_world.waits;
    ipc::PipeReleaseRead(read_pipe);
    return ShellInterruptRequested() ? 130 : g_world.child_exit;
}
} // namespace duetos::core::shell::internal

namespace
{

using duetos::core::shell::internal::ShellRunDuetPkg;

u64 Bit(core::Cap cap)
{
    return 1ULL << static_cast<u32>(cap);
}

void ExpectNothingHeld()
{
    EXPECT_EQ(g_world.read_refs, 0);
    EXPECT_EQ(g_world.write_refs, 0);
    EXPECT_EQ(g_world.child_refs, 0);
}

void TestInstallAuthority()
{
    g_world = World{};
    g_world.child_exit = 1;
    const char* argv[] = {"duet-pkg", "install", "/a", "00", "/b"};
    EXPECT_EQ(ShellRunDuetPkg(5u, argv, true), 1);
    const u64 want =
        Bit(duetos::core::kCapSerialConsole) | Bit(duetos::core::kCapFsRead) | Bit(duetos::core::kCapFsWrite);
    EXPECT_EQ(g_world.caps.bits, want);
    EXPECT_EQ(g_world.ceiling.bits, want);
    EXPECT_TRUE(g_world.image == kImage);
    EXPECT_TRUE(g_world.root == &g_trusted_root);
    EXPECT_TRUE((g_world.argv == std::vector<std::string>{"duet-pkg", "install", "/a", "00", "/b"}));
    EXPECT_EQ(g_world.waits, 1);
    ExpectNothingHeld();
}

void TestVerifyCannotWrite()
{
    g_world = World{};
    const char* argv[] = {"duet-pkg", "verify", "/a", "00"};
    EXPECT_EQ(ShellRunDuetPkg(4u, argv, false), 0);
    const u64 want = Bit(duetos::core::kCapSerialConsole) | Bit(duetos::core::kCapFsRead);
    EXPECT_EQ(g_world.caps.bits, want);
    EXPECT_EQ(g_world.ceiling.bits, want);
    ExpectNothingHeld();
}

// A Ctrl+C typed at the prompt belongs to the past: it must not cancel the
// install that is typed after it.
void TestOldInterruptDoesNotStopTheTool()
{
    g_world = World{};
    g_world.interrupt = true;
    g_world.child_exit = 3;
    const char* argv[] = {"duet-pkg", "install", "/a", "00", "/b"};
    EXPECT_EQ(ShellRunDuetPkg(5u, argv, true), 3);
    ExpectNothingHeld();
}

void TestFailuresHoldNothing()
{
    const char* argv[] = {"duet-pkg", "verify", "/a", "00"};
    g_world = World{};
    g_world.spawn_works = false;
    EXPECT_EQ(ShellRunDuetPkg(4u, argv, false), 1);
    EXPECT_EQ(g_world.waits, 0);
    EXPECT_NE(g_world.console.find("could not be started"), std::string::npos);
    ExpectNothingHeld();

    g_world = World{};
    g_world.pipe_available = false;
    EXPECT_EQ(ShellRunDuetPkg(4u, argv, false), 1);
    EXPECT_EQ(g_world.spawns, 0);
    ExpectNothingHeld();
}

} // namespace

int main()
{
    TestInstallAuthority();
    TestVerifyCannotWrite();
    TestOldInterruptDoesNotStopTheTool();
    TestFailuresHoldNothing();
    return duetos_host_test::finish_main("shell_pkg_tool");
}
