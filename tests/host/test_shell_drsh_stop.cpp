/*
 * Hosted test for ending a remote shell command: drsh installs a stop hook on
 * its Dispatch chain (kernel/shell/shell_depth.cpp) and ShellStopRequested
 * (extracted from shell_interrupt.cpp) asks it, so a command that streams
 * without end stops once the server stops the session or the peer closes.
 * Extracted verbatim: the drsh transport struct and hook. Run under TSan too.
 */

#include "host_test_helper.h"

#include "shell/shell_depth.h"

#include <atomic>
#include <memory>
#include <thread>
#include <vector>

using namespace duetos;

namespace
{
thread_local u64 t_key = 1;
thread_local i32 t_exit = 0;
thread_local bool t_ctrl_c = false;
thread_local bool t_peer_closed = false;
} // namespace

namespace duetos::core::shell::internal
{
u64 ShellChainKey()
{
    return t_key;
}
void ShellSetExit(i32 code)
{
    t_exit = code;
}
} // namespace duetos::core::shell::internal

namespace duetos::drivers::video
{
void ConsoleWriteln(const char*) {}
} // namespace duetos::drivers::video

namespace duetos::time
{
u64 MonotonicNs()
{
    return 0;
}
} // namespace duetos::time

namespace duetos::core
{
bool ShellInterruptRequested()
{
    return t_ctrl_c;
}
namespace shell::internal
{
#include "sds_stop_requested.inc"
} // namespace shell::internal
} // namespace duetos::core

namespace
{
namespace sh = core::shell::internal;

// The hook probes a peer that has sent its FIN (test_drsh_fin_probe.cpp);
// these transports have no PeerFinished, so it never gets that far.
struct DrshSession;
bool SendEmptyDataSoon(struct DrshTransport&, DrshSession&, u8)
{
    return false;
}

#include "sds_transport.inc"
#include "sds_remote_stop.inc"
#include "sds_remote_stop_fn.inc"

bool PeerClosed(void*)
{
    return t_peer_closed;
}

void TestStopAndClose()
{
    std::atomic<int> bad{0};
    auto session = [&bad](u64 key)
    {
        t_key = key;
        volatile bool stop = false;
        DrshTransport transport{};
        transport.PeerClosed = &PeerClosed;
        RemoteStop remote{&stop, &transport, nullptr, 0, 0};
        for (int i = 0; i < 200; ++i)
        {
            sh::DispatchChain command;
            {
                const sh::DispatchStopHook hook(&RemoteStopRequested, &remote);
                bad += !command.Ok() || command.Nesting() != 1u ? 1 : 0; // the hook is not a nesting level
                stop = false;
                t_peer_closed = false;
                t_exit = 0;
                bad += sh::ShellStopRequested() || t_exit != 0 ? 1 : 0;
                stop = true;
                bad += !sh::ShellStopRequested() || t_exit != 130 ? 1 : 0;
                stop = false;
                t_peer_closed = true;
                bad += !sh::ShellStopRequested() ? 1 : 0;
            }
            bad += sh::ShellStopRequested() ? 1 : 0; // gone with the hook
        }
    };
    std::thread a(session, 11);
    std::thread b(session, 12);
    a.join();
    b.join();
    EXPECT_EQ(bad.load(), 0);
    EXPECT_EQ(sh::DispatchChainSlotsInUse(), 0u);
}

// With every chain slot taken nothing is installed, and the hook says so.
void TestNoFreeSlot()
{
    {
        const sh::DispatchStopHook hook(&RemoteStopRequested, nullptr);
        EXPECT_TRUE(hook.Installed());
    }
    std::vector<std::unique_ptr<sh::DispatchChain>> others;
    for (u64 key = 100; key < 100 + sh::kDispatchChainSlots; ++key)
    {
        t_key = key;
        others.push_back(std::make_unique<sh::DispatchChain>());
    }
    t_key = 99;
    {
        const sh::DispatchStopHook hook(&RemoteStopRequested, nullptr);
        EXPECT_FALSE(hook.Installed());
    }
    while (!others.empty())
    {
        t_key = 100 + others.size() - 1;
        others.pop_back();
    }
    EXPECT_EQ(sh::DispatchChainSlotsInUse(), 0u);
}

// A task with no hook (the local console) only sees Ctrl+C.
void TestLocalUnaffected()
{
    t_key = 7;
    t_ctrl_c = false;
    EXPECT_FALSE(sh::ShellStopRequested());
    t_ctrl_c = true;
    EXPECT_TRUE(sh::ShellStopRequested());
    t_ctrl_c = false;
}
} // namespace

int main()
{
    TestStopAndClose();
    TestLocalUnaffected();
    TestNoFreeSlot();
    return ::duetos_host_test::finish_main("shell_drsh_stop");
}
