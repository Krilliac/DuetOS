// w3u-a6 (deep-pass B4/U8, U6): hosted ASan + UBSan tests for the real
// kernel/cpu/ipi_call.cpp broadcast admission and bounded wait, and for
// arch::ApicIdToDestination8 (kernel/arch/x86_64/ioapic.h).
//
// B4: a failed S3 resume (smp.cpp SmpResumeApsAfterS3) leaves an AP's PerCpu
// allocated with `online == false`. IpiCallEach used to admit every non-null
// PerCpu and SpinForCompletion never gave up, so a broadcast posted to such a
// CPU spun forever. The same hang hit a peer that went offline AFTER
// admission (S3 park race). The fix admits only `online` peers and cancels a
// still-unclaimed posting once an offline peer has ignored a re-kick; a
// cancelled slot is later drained WITHOUT running fn or touching the dead
// stack completion word.
//
// The fixture compiles the production ipi_call.cpp against a two-CPU model:
// SmpSendIpi to the peer runs the captured IPI vector handler "as CPU 1"
// (live), does nothing (silent / offline), or flips the peer offline.
//
// RED: build against HEAD-before-w3u-a6 ipi_call.cpp (with only the
// DUETOS_HOST_TEST cli/sti guard backported) and -DW3U_A6_RED_BASELINE:
// the offline-admission case never returns and the watchdog fails the test.

#ifndef DUETOS_HOST_TEST
#define DUETOS_HOST_TEST 1
#endif

#include "host_test_helper.h"

#include "arch/x86_64/smp.h"
#include "arch/x86_64/traps.h"
#include "core/panic.h"
#include "cpu/critical.h"
#include "cpu/ipi_call.h"
#include "cpu/percpu.h"
#include "log/klog.h"
#ifndef W3U_A6_RED_BASELINE
#include "arch/x86_64/ioapic.h"
#endif

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <thread>

using namespace duetos;

namespace
{

enum class PeerMode
{
    Live,                    // services the IPI vector immediately
    Silent,                  // accepts nothing (halted / never resumed)
    GoesOfflineSilently,     // first IPI: flagged offline, never services
    GoesOfflineThenServices, // first IPI: flagged offline; a re-kick is serviced
};

cpu::PerCpu g_cpus[2] = {};
cpu::PerCpu* g_current = &g_cpus[0];
arch::IrqHandler g_ipi_handler = nullptr;
PeerMode g_mode = PeerMode::Live;
u32 g_sends_to_peer = 0;
u32 g_hits[2] = {};

void RunAsPeer()
{
    cpu::PerCpu* saved = g_current;
    g_current = &g_cpus[1];
    if (g_ipi_handler != nullptr)
    {
        g_ipi_handler();
    }
    g_current = saved;
}

void Bump(void*)
{
    ++g_hits[g_current->cpu_id];
}

void SetPeer(bool online, PeerMode mode)
{
    __atomic_store_n(&g_cpus[1].online, online, __ATOMIC_RELEASE);
    g_mode = mode;
    g_sends_to_peer = 0;
    g_hits[0] = 0;
    g_hits[1] = 0;
}

} // namespace

namespace duetos::arch
{
cpu::PerCpu* SmpGetPercpu(u32 cpu_id)
{
    return cpu_id < 2 ? &g_cpus[cpu_id] : nullptr;
}
u32 SmpCpuIdLimit()
{
    return 2;
}
void SmpSendIpi(u32 target_apic_id, u32 /*icr_low*/)
{
    if (target_apic_id != g_cpus[1].lapic_id)
    {
        return;
    }
    ++g_sends_to_peer;
    switch (g_mode)
    {
    case PeerMode::Live:
        RunAsPeer();
        break;
    case PeerMode::Silent:
        break;
    case PeerMode::GoesOfflineSilently:
        __atomic_store_n(&g_cpus[1].online, false, __ATOMIC_RELEASE);
        break;
    case PeerMode::GoesOfflineThenServices:
        if (g_sends_to_peer == 1)
        {
            __atomic_store_n(&g_cpus[1].online, false, __ATOMIC_RELEASE);
        }
        else
        {
            RunAsPeer();
        }
        break;
    }
}
void IrqInstall(u8 /*vector*/, IrqHandler handler)
{
    g_ipi_handler = handler;
}
void SerialWrite(const char*) {}
u64 HardIrqNestDepth()
{
    return 0;
}
} // namespace duetos::arch

namespace duetos::cpu
{
PerCpu* CurrentCpu()
{
    return g_current;
}
bool BspInstalled()
{
    return false;
}
void CriticalEnter() {}
void CriticalExit() {}
} // namespace duetos::cpu

namespace duetos::core
{
[[noreturn]] void Panic(const char* subsystem, const char* message)
{
    std::fprintf(stderr, "PANIC [%s] %s\n", subsystem, message);
    std::abort();
}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
} // namespace duetos::core

namespace
{

void TestLivePeer()
{
    SetPeer(true, PeerMode::Live);
    EXPECT_EQ(cpu::IpiCallEach(&Bump, nullptr, /*wait=*/true), 2u);
    EXPECT_EQ(g_hits[0], 1u);
    EXPECT_EQ(g_hits[1], 1u);

    SetPeer(true, PeerMode::Live);
    EXPECT_TRUE(cpu::IpiCallOne(1, &Bump, nullptr, /*wait=*/true));
    EXPECT_EQ(g_hits[1], 1u);
}

// B4 exactly: the AP failed S3 resume, its PerCpu stays allocated offline.
void TestOfflinePeerNotAdmitted()
{
    SetPeer(false, PeerMode::Silent);
    EXPECT_EQ(cpu::IpiCallEach(&Bump, nullptr, /*wait=*/true), 1u);
    EXPECT_EQ(g_hits[0], 1u);
    EXPECT_EQ(g_hits[1], 0u);
    EXPECT_EQ(g_sends_to_peer, 0u);

    // Nothing was queued: a later revival drains no stale call.
    SetPeer(true, PeerMode::Live);
    RunAsPeer();
    EXPECT_EQ(g_hits[1], 0u);
}

// The S3 park race: admitted online, offline before it serviced the call.
void TestPeerGoesOfflineAfterAdmission()
{
    SetPeer(true, PeerMode::GoesOfflineSilently);
#ifndef W3U_A6_RED_BASELINE
    const u64 cancelled_before = cpu::IpiCallStatsRead().wait_cancelled_count;
#endif
    const u64 invocations_before = cpu::IpiCallStatsRead().invocations_received;
    EXPECT_EQ(cpu::IpiCallEach(&Bump, nullptr, /*wait=*/true), 1u);
    EXPECT_EQ(g_hits[1], 0u);
    EXPECT_TRUE(g_sends_to_peer >= 2u); // one admission IPI + at least one re-kick before cancelling
#ifndef W3U_A6_RED_BASELINE
    EXPECT_EQ(cpu::IpiCallStatsRead().wait_cancelled_count, cancelled_before + 1u);
#endif

    // The AP comes back and drains its ring: the cancelled call must not run
    // (its completion word lived in IpiCallEach's dead frame).
    SetPeer(true, PeerMode::Live);
    RunAsPeer();
    EXPECT_EQ(g_hits[1], 0u);
    EXPECT_EQ(cpu::IpiCallStatsRead().invocations_received, invocations_before + 1u);

    // The ring is healthy afterwards.
    EXPECT_EQ(cpu::IpiCallEach(&Bump, nullptr, /*wait=*/true), 2u);
    EXPECT_EQ(g_hits[1], 1u);
}

// Flagged offline but still alive (rollback window): a serviced re-kick wins.
void TestOfflineFlagButServicedReKick()
{
    SetPeer(true, PeerMode::GoesOfflineThenServices);
    EXPECT_EQ(cpu::IpiCallEach(&Bump, nullptr, /*wait=*/true), 2u);
    EXPECT_EQ(g_hits[1], 1u);
}

#ifndef W3U_A6_RED_BASELINE
// U6: an x2APIC ID that does not fit 8 bits is refused, never truncated.
void TestApicIdToDestination8()
{
    static_assert(
        []
        {
            u8 d = 0;
            return arch::ApicIdToDestination8(0x7Fu, &d) && d == 0x7Fu;
        }());
    u8 dest = 0xAAu;
    EXPECT_TRUE(arch::ApicIdToDestination8(0u, &dest));
    EXPECT_EQ(dest, 0u);
    EXPECT_TRUE(arch::ApicIdToDestination8(0xFFu, &dest));
    EXPECT_EQ(dest, 0xFFu);
    dest = 0xAAu;
    EXPECT_FALSE(arch::ApicIdToDestination8(0x100u, &dest)); // would truncate to 0
    EXPECT_FALSE(arch::ApicIdToDestination8(0x101u, &dest)); // would truncate to 1
    EXPECT_FALSE(arch::ApicIdToDestination8(0xFFFFFFFFu, &dest));
    EXPECT_EQ(dest, 0xAAu);
    EXPECT_FALSE(arch::ApicIdToDestination8(1u, nullptr));
}
#endif

} // namespace

int main()
{
    // A regression here is a hang, not a failed expectation: fail loudly.
    std::thread(
        []
        {
            std::this_thread::sleep_for(std::chrono::seconds(60));
            std::fprintf(stderr, "FAIL: ipi_call_offline_w3u_a6 watchdog: an IPI-call wait never returned\n");
            std::fflush(stderr);
            std::_Exit(1);
        })
        .detach();

    g_cpus[0].cpu_id = 0;
    g_cpus[0].lapic_id = 0;
    g_cpus[0].online = true;
    g_cpus[1].cpu_id = 1;
    g_cpus[1].lapic_id = 1;
    cpu::IpiCallInstall();

    TestLivePeer();
    TestOfflinePeerNotAdmitted();
    TestPeerGoesOfflineAfterAdmission();
    TestOfflineFlagButServicedReKick();
#ifndef W3U_A6_RED_BASELINE
    TestApicIdToDestination8();
#endif
    return duetos_host_test::finish_main("ipi_call_offline_w3u_a6");
}
