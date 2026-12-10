// SPDX-License-Identifier: MIT
//
// Hosted regression test for review r1 IMPORTANT 3: kernel/diag/minidump.cpp
// builds every dump into one static buffer (g_buf) and then persists it to
// disk. Two CPUs crashing in ring 3 at once must not rebuild g_buf while the
// first dump is still being persisted: the second dump is skipped (with a log
// line). Only a real kernel panic takes the buffer over, because the panic CPU
// has NMI-halted every other CPU by then.
//
// EmitMinidump, EmitMinidumpFromTrapFrame and the claim helpers are compiled
// verbatim from kernel/diag/minidump.cpp (host_kernel_function). The dump
// builder, register capture, debugcon and disk persist are recording fakes;
// the fake PersistToDisk re-enters EmitMinidumpFromTrapFrame to model a second
// CPU's ring-3 crash arriving while the first dump is being written.

#include "host_test_helper.h"

#include "util/types.h"

#include <cstring>

namespace
{
bool g_panic_in_progress = false;
int g_builds = 0;
int g_persists = 0;
int g_skip_lines = 0;
int g_nested_left = 0;
} // namespace

namespace duetos::arch
{
struct TrapFrame
{
    u64 rip;
};
void SerialWrite(const char* s)
{
    if (std::strstr(s, "another dump is in progress") != nullptr)
        ++g_skip_lines;
}
void SerialWriteHex(u64) {}
u64 ReadRsp()
{
    return 0;
}
u64 ReadRbp()
{
    return 0;
}
// Production: arch/x86_64/traps.cpp, set by core::Panic / the trap panic path
// before the NMI broadcast; never set by the ring-3 crash minidump path.
bool PanicInProgress()
{
    return g_panic_in_progress;
}
} // namespace duetos::arch

namespace duetos::diag::debugcon
{
void Write(const u8*, u64) {}
} // namespace duetos::diag::debugcon

namespace duetos::diag::minidump
{
void EmitMinidumpFromTrapFrame(const arch::TrapFrame* frame, u32 exception_code);

namespace
{
// ---- mirrored / faked file-local pieces of minidump.cpp ---------------------
struct ContextRegs
{
    u64 rip;
};
constexpr u64 kFakeBufBytes = 64;
u8 g_buf[kFakeBufBytes];
constinit u64 g_last_dump_bytes = 0;
constinit bool g_emit_busy = false;

ContextRegs RegsFromSoftPanic(u64 rip, u64, u64)
{
    return ContextRegs{rip};
}
ContextRegs RegsFromTrapFrame(const arch::TrapFrame* f)
{
    return ContextRegs{f->rip};
}
// Records each build; stamps the buffer with the dump's RIP so a rebuild
// during a persist is visible.
u64 BuildMinidumpInto(const ContextRegs& regs, u32)
{
    ++g_builds;
    std::memset(g_buf, static_cast<int>(regs.rip & 0xFFu), sizeof(g_buf));
    return sizeof(g_buf);
}
arch::TrapFrame g_second_cpu_frame{0x22};
u8 g_persisted_stamp = 0;
void PersistToDisk(u64)
{
    ++g_persists;
    if (g_nested_left > 0)
    {
        // A second CPU's ring-3 crash arrives while this dump is persisted.
        --g_nested_left;
        EmitMinidumpFromTrapFrame(&g_second_cpu_frame, 0xC0000005u);
    }
    if (g_persisted_stamp == 0)
        g_persisted_stamp = g_buf[0];
}

// Production code, verbatim. The claim helpers are empty before review r1.
#include "mde_emit_claim.inc"
#include "mde_emit_release.inc"
} // namespace

#include "mde_emit_minidump.inc"
#include "mde_emit_from_trap_frame.inc"
} // namespace duetos::diag::minidump

namespace
{
using namespace duetos;
using namespace duetos::diag::minidump;

void Reset()
{
    g_panic_in_progress = false;
    g_builds = 0;
    g_persists = 0;
    g_skip_lines = 0;
    g_nested_left = 0;
    g_persisted_stamp = 0;
    g_emit_busy = false;
    g_last_dump_bytes = 0;
}

// Ring-3 crash on CPU A; CPU B crashes in ring 3 while A's dump is being
// persisted. B's dump is skipped: g_buf is built once and A persists its own
// bytes (stamp 0x11), not B's.
void TestConcurrentRing3DumpSkipped()
{
    Reset();
    g_nested_left = 1;
    arch::TrapFrame a{0x11};
    EmitMinidumpFromTrapFrame(&a, 0xC0000005u);
    EXPECT_EQ(g_builds, 1);
    EXPECT_EQ(g_persists, 1);
    EXPECT_EQ(g_skip_lines, 1);
    EXPECT_EQ(static_cast<u32>(g_persisted_stamp), 0x11u);
    EXPECT_FALSE(g_emit_busy);
}

// The soft-panic-shaped entry point is serialised the same way.
void TestConcurrentDumpDuringSoftEmitSkipped()
{
    Reset();
    g_nested_left = 1;
    EmitMinidump(0x33u, 0u, 0u, 0x80000003u);
    EXPECT_EQ(g_builds, 1);
    EXPECT_EQ(g_skip_lines, 1);
    EXPECT_EQ(static_cast<u32>(g_persisted_stamp), 0x33u);
    EXPECT_FALSE(g_emit_busy);
}

// The claim is released after each dump: back-to-back crashes both dump.
void TestSequentialDumpsBothRun()
{
    Reset();
    arch::TrapFrame a{0x11};
    EmitMinidumpFromTrapFrame(&a, 0xC0000005u);
    EmitMinidumpFromTrapFrame(&a, 0xC0000005u);
    EXPECT_EQ(g_builds, 2);
    EXPECT_EQ(g_persists, 2);
    EXPECT_EQ(g_skip_lines, 0);
}

// A real kernel panic (other CPUs NMI-halted) takes the buffer over even
// while a ring-3 dump holds the claim, so the panic dump is never lost.
void TestRealPanicTakesBufferOver()
{
    Reset();
    g_emit_busy = true; // a halted CPU was mid-dump
    g_panic_in_progress = true;
    arch::TrapFrame p{0x44};
    EmitMinidumpFromTrapFrame(&p, 0xC0000005u);
    EXPECT_EQ(g_builds, 1);
    EXPECT_EQ(g_persists, 1);
    EXPECT_EQ(g_skip_lines, 0);
    EXPECT_TRUE(g_emit_busy); // not the owner: the halted CPU's claim stays
}
} // namespace

int main()
{
    TestConcurrentRing3DumpSkipped();
    TestConcurrentDumpDuringSoftEmitSkipped();
    TestSequentialDumpsBothRun();
    TestRealPanicTakesBufferOver();
    return ::duetos_host_test::finish_main("diag_minidump_emit_serialise");
}
