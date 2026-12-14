// SPDX-License-Identifier: MIT
//
// Hosted regression test for deep-pass finding B22 (kernel/diag/gdb_server.cpp):
// RouteToStopLoop copied the trapping CPU's registers into the shared
// g_trap_snapshot BEFORE the stop generation was claimed (inside
// GdbServerEnterAndWait). Two CPUs trapping at once both wrote it; the one
// that lost the claim then wrote g_trap_snapshot — the winner's registers —
// back into its own trap frame.
//
// RouteToStopLoop, TrapFrameToSnapshot and SnapshotToTrapFrame are compiled
// verbatim from the kernel source (host_kernel_function). The fake
// GdbServerEnterAndWait models the other CPU: on a lost claim it overwrites
// the shared snapshot with the winner's registers, exactly what the winning
// CPU's own capture does.

#include "host_test_helper.h"

#include "diag/gdb_server.h"
#include "util/types.h"

namespace
{
bool g_claim_wins = true;
[[maybe_unused]] bool g_last_keep_tf = true; // read only by the post-fix plumbing test
int g_enter_calls = 0;
duetos::u64 g_generation = 0;
} // namespace

namespace duetos::arch
{
struct TrapFrame
{
    u64 rax, rbx, rcx, rdx, rsi, rdi, rbp, rsp;
    u64 r8, r9, r10, r11, r12, r13, r14, r15;
    u64 rip, rflags, cs, ss;
};
u64 SmpGdbStopGeneration()
{
    return g_generation;
}
void SerialWriteNRecursiveFault(const char*, u64) {}
} // namespace duetos::arch

namespace duetos::cpu
{
struct PerCpu
{
    u32 cpu_id;
};
PerCpu g_cpu{2};
bool BspInstalled()
{
    return true;
}
PerCpu* CurrentCpu()
{
    return &g_cpu;
}
} // namespace duetos::cpu

namespace duetos::diag::gdb
{
void FakeSink(u8) {}
static GdbServerRegSnapshot g_trap_snapshot{};
// Read only by the pre-fix RouteToStopLoop body.
[[maybe_unused]] static u32 g_running_thread_id = 1;
[[maybe_unused]] static u32 g_current_thread_id = 1;
static const GdbServerRegSnapshot* g_published = nullptr;

void GdbServerPublishRegisters(const GdbServerRegSnapshot* snap)
{
    g_published = snap;
}
void GdbServerPublishWritableRegisters(GdbServerRegSnapshot*) {}

// The other CPU's registers, as its own capture would store them.
GdbServerRegSnapshot WinnerSnapshot()
{
    GdbServerRegSnapshot w{};
    w.rax = 0xBAD0;
    w.rbx = 0xBAD1;
    w.rip = 0xFFFFFFFF80BAD000ull;
    w.rsp = 0xFFFF8000BAD00000ull;
    w.rflags = 0x2;
    return w;
}

bool GdbServerEnterAndWait(StopReason, GdbServerRegSnapshot& stop_regs, bool keep_tf_on_continue)
{
    ++g_enter_calls;
    g_last_keep_tf = keep_tf_on_continue;
    if (!g_claim_wins)
    {
        g_trap_snapshot = WinnerSnapshot(); // the winner owns the session state
        return false;
    }
    stop_regs.rax = 0x600D; // the debugger edits RAX with `G`
    return true;
}

namespace
{
constinit GdbServerWriteByte g_sink = &FakeSink;
#include "w3eg3_gdb_trap_to_snapshot.inc"
#include "w3eg3_gdb_snapshot_to_trap.inc"
#include "w3eg3_gdb_route_to_stop_loop.inc"
} // namespace
} // namespace duetos::diag::gdb

namespace
{
using namespace duetos;
using namespace duetos::diag::gdb;

arch::TrapFrame MyFrame()
{
    arch::TrapFrame f{};
    f.rax = 0x1111;
    f.rbx = 0x2222;
    f.rip = 0xFFFFFFFF80001000ull;
    f.rsp = 0xFFFF800000100000ull;
    f.rflags = 0x202;
    return f;
}

bool Route(arch::TrapFrame* f)
{
    return RouteToStopLoop(f, StopReason::SoftBreak, false, false);
}

void TestLostClaimLeavesFrameUntouched()
{
    g_claim_wins = false;
    g_enter_calls = 0;
    arch::TrapFrame f = MyFrame();
    EXPECT_TRUE(Route(&f));
    EXPECT_EQ(g_enter_calls, 1);
    // This CPU did not own the stop: it must resume exactly as it trapped,
    // never with the winning CPU's registers.
    EXPECT_EQ(f.rax, 0x1111u);
    EXPECT_EQ(f.rbx, 0x2222u);
    EXPECT_EQ(f.rip, 0xFFFFFFFF80001000ull);
    EXPECT_EQ(f.rsp, 0xFFFF800000100000ull);
    EXPECT_EQ(f.rflags, 0x202u);
}

void TestOwnedStopAppliesDebuggerEdits()
{
    g_claim_wins = true;
    g_enter_calls = 0;
    arch::TrapFrame f = MyFrame();
    EXPECT_TRUE(Route(&f));
    EXPECT_EQ(f.rax, 0x600Du); // G edit written back
    EXPECT_EQ(f.rbx, 0x2222u); // untouched registers survive the round trip
    EXPECT_EQ(f.rip, 0xFFFFFFFF80001000ull);
}

void TestNestedStopConsumed()
{
    g_generation = 7; // a stop is already active on this CPU
    g_enter_calls = 0;
    arch::TrapFrame f = MyFrame();
    EXPECT_TRUE(Route(&f));
    EXPECT_EQ(g_enter_calls, 0);
    EXPECT_EQ(f.rax, 0x1111u);
    g_generation = 0;
}

// B55 plumbing: the caller's reinsert-TF request reaches EnterAndWait.
void TestKeepTfPlumbed()
{
    g_claim_wins = true;
    arch::TrapFrame f = MyFrame();
    EXPECT_TRUE(RouteToStopLoop(&f, StopReason::SoftBreak, false, true));
    EXPECT_TRUE(g_last_keep_tf);
    EXPECT_TRUE(RouteToStopLoop(&f, StopReason::SingleStep, false, false));
    EXPECT_FALSE(g_last_keep_tf);
}

} // namespace

int main()
{
    TestLostClaimLeavesFrameUntouched();
    TestOwnedStopAppliesDebuggerEdits();
    TestNestedStopConsumed();
    TestKeepTfPlumbed();
    return duetos_host_test::finish_main("diag_gdb_stop_owner_g3");
}
