// SPDX-License-Identifier: MIT
//
// Hosted regression test for deep-pass finding B67 (kernel/diag/selfthink*,
// fault_react.cpp, runtime_checker.cpp). The selfthink causal chain has
// FaultReact and Heal channels, but nothing ever wrote them, so the
// narrative always printed fault_react=0 and heals=0; CausalRecord also
// claimed its slot with a plain ++ on the head, so two CPUs could share a
// slot and lose a count.
//
// Compiled verbatim (host_kernel_function): CopyTag, CausalRecord,
// CausalRingWalk and CausalRingTotal from selfthink.cpp; Stricter and
// FaultReactDispatch from fault_react.cpp; AttemptHeal from
// runtime_checker.cpp. The real producers feed the real ring and the
// test walks it the way the narrative's CountCb does.

#include "host_test_helper.h"

#include "diag/fault_react.h"
#include "diag/fix_journal.h"
#include "diag/runtime_checker.h"
#include "diag/selfthink.h"
#include "log/klog.h"
#include "security/fault_domain.h"
#include "util/saturating.h"

#include <cstdlib>
#include <cstring>
#include <set>
#include <thread>
#include <vector>

namespace
{
bool g_heal_ok = true;
int g_heal_calls = 0;
duetos::diag::FaultReaction g_policy_choice = duetos::diag::FaultReaction::Continue;
} // namespace

namespace duetos::util
{
void SatLogClamp(const char*, u64, u64, void*) {}
} // namespace duetos::util

namespace duetos::time
{
u64 TickCount()
{
    return 42;
}
} // namespace duetos::time

namespace duetos::cpu
{
u32 CurrentCpuIdOrBsp()
{
    return 0;
}
} // namespace duetos::cpu

namespace duetos::core
{
struct Process
{
    u64 pid;
};
Process g_proc{77};
Process* CurrentProcess()
{
    return &g_proc;
}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void FaultDomainMarkRestart(FaultDomainId) {}
[[noreturn]] void PanicWithValue(const char*, const char*, u64)
{
    std::abort();
}
} // namespace duetos::core

namespace duetos::sched
{
enum class KillReason : u8
{
    UserKill,
};
void FlagCurrentForKill(KillReason, u32 = 1) {}
} // namespace duetos::sched

namespace duetos::diag
{
::duetos::core::Result<void> FixJournalRecordSev(FixDetector, const char*, const char*, u64, u64, u16)
{
    return {};
}
} // namespace duetos::diag

// ---- selfthink.cpp ----
namespace duetos::diag::selfthink
{
namespace
{
CausalEntry g_causal_ring[kCausalRingCap] = {};
u64 g_causal_head = 0;
u64 g_causal_total = 0;
#include "w3eg3_st_copy_tag.inc"
} // namespace
#include "w3eg3_st_causal_record.inc"
#include "w3eg3_st_causal_walk.inc"
#include "w3eg3_st_causal_total.inc"
} // namespace duetos::diag::selfthink

// ---- fault_react.cpp ----
namespace duetos::diag
{
namespace
{
util::SatAtomicU64 g_dispatch_count = 0;
util::SatAtomicU64 g_reaction_counts[5] = {};
#include "w3eg3_fr_stricter.inc"
FaultReaction TestPolicy(const FaultEvidence&)
{
    return g_policy_choice;
}
} // namespace
FaultReactionFn FaultReactGetPolicy(::duetos::core::FaultDomainId)
{
    return &TestPolicy;
}
FaultReaction FaultReactPolicyFloor(const FaultEvidence&)
{
    return FaultReaction::Continue;
}
const char* FaultKindName(FaultKind)
{
    return "kind";
}
#include "w3eg3_fr_dispatch.inc"
} // namespace duetos::diag

// ---- runtime_checker.cpp ----
namespace duetos::core
{
namespace
{
u64 g_heal_success_count = 0;
u64 g_heal_failure_count = 0;
bool FakeHeal()
{
    ++g_heal_calls;
    return g_heal_ok;
}
bool HealIdt()
{
    return FakeHeal();
}
bool HealGdt()
{
    return FakeHeal();
}
bool HealSyscallMsrs()
{
    return FakeHeal();
}
bool HealControlRegisters()
{
    return FakeHeal();
}
#include "w3eg3_rc_attempt_heal.inc"
} // namespace
} // namespace duetos::core

namespace
{
using namespace duetos;
using namespace duetos::diag::selfthink;

struct Counts
{
    u32 fault_react = 0;
    u32 heal = 0;
    CausalEntry last_fault{};
    CausalEntry last_heal{};
};

bool CountCb(const CausalEntry& e, void* ctx)
{
    auto* c = static_cast<Counts*>(ctx);
    if (e.kind == static_cast<u16>(CausalKind::FaultReact))
    {
        if (c->fault_react++ == 0)
            c->last_fault = e;
    }
    else if (e.kind == static_cast<u16>(CausalKind::Heal))
    {
        if (c->heal++ == 0)
            c->last_heal = e;
    }
    return true;
}

Counts Walk()
{
    Counts c;
    (void)CausalRingWalk(&CountCb, &c);
    return c;
}

void TestFaultReactFeedsCausalChain()
{
    const u64 total_before = CausalRingTotal();
    diag::FaultEvidence ev{};
    ev.source = "drivers/test";
    ev.kind = static_cast<diag::FaultKind>(2);
    ev.faulting_rip = 0xFFFFFFFF80004000ull;
    g_policy_choice = diag::FaultReaction::RetryNow;
    EXPECT_TRUE(diag::FaultReactDispatch(5, ev) == diag::FaultReaction::RetryNow);
    EXPECT_EQ(CausalRingTotal(), total_before + 1);
    const Counts c = Walk();
    EXPECT_EQ(c.fault_react, 1u);
    EXPECT_EQ(c.last_fault.source_id, u16{5});
    EXPECT_EQ(c.last_fault.value, (u64{2} << 32) | u64{1}); // (kind << 32) | reaction
    EXPECT_EQ(c.last_fault.caller_rip, 0xFFFFFFFF80004000ull);
    EXPECT_EQ(std::strcmp(c.last_fault.tag, "fault-react"), 0);
}

void TestSuccessfulHealFeedsCausalChain()
{
    const u64 total_before = CausalRingTotal();
    g_heal_ok = true;
    EXPECT_TRUE(core::AttemptHeal(core::HealthIssue::IdtModified));
    Counts c = Walk();
    EXPECT_EQ(c.heal, 1u);
    EXPECT_EQ(c.last_heal.source_id, static_cast<u16>(core::HealthIssue::IdtModified));
    EXPECT_EQ(std::strcmp(c.last_heal.tag, "heal"), 0);
    EXPECT_EQ(CausalRingTotal(), total_before + 1);

    // A failed heal and an issue with no heal path record nothing.
    g_heal_ok = false;
    EXPECT_FALSE(core::AttemptHeal(core::HealthIssue::GdtModified));
    EXPECT_FALSE(core::AttemptHeal(core::HealthIssue::None));
    c = Walk();
    EXPECT_EQ(c.heal, 1u);
    EXPECT_EQ(CausalRingTotal(), total_before + 1);
    EXPECT_EQ(core::g_heal_success_count, 1u);
    EXPECT_EQ(core::g_heal_failure_count, 1u);
}

// Every concurrent record claims its own slot and is counted once.
void TestConcurrentRecordsClaimDistinctSlots()
{
    g_causal_head = 0;
    g_causal_total = 0;
    std::memset(g_causal_ring, 0, sizeof(g_causal_ring));
    constexpr u32 kThreads = 4;
    constexpr u32 kPerThread = kCausalRingCap / kThreads;
    std::vector<std::thread> threads;
    for (u32 t = 0; t < kThreads; ++t)
    {
        threads.emplace_back(
            [t]
            {
                for (u32 i = 0; i < kPerThread; ++i)
                    CausalRecord(CausalKind::Annotation, static_cast<u16>(t), (u64{t} << 32) | i, 0, "mt");
            });
    }
    for (auto& th : threads)
        th.join();
    EXPECT_EQ(CausalRingTotal(), u64{kCausalRingCap});
    EXPECT_EQ(g_causal_head, u64{kCausalRingCap});
    std::set<u64> seen;
    for (const auto& e : g_causal_ring)
        seen.insert(e.value);
    EXPECT_EQ(seen.size(), static_cast<usize>(kCausalRingCap)); // no slot written twice
}

} // namespace

int main()
{
    TestFaultReactFeedsCausalChain();
    TestSuccessfulHealFeedsCausalChain();
    TestConcurrentRecordsClaimDistinctSlots();
    return duetos_host_test::finish_main("diag_causal_producers_g3");
}
