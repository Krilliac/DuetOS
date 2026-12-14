// SPDX-License-Identifier: MIT
//
// Hosted regression test for deep-pass finding B44 (kernel/diag/fma/ereport.cpp):
// EreportPost advanced the ring head before filling the slot, and EreportWalk
// read live slots, so a walk racing a post handed the callback a half-written
// (here: never-written) event.
//
// EreportPost and EreportWalk are compiled verbatim from the kernel source
// (host_kernel_function). The fake sched::SchedNowTicks — which EreportPost
// calls after claiming its ticket and before the event is published — runs
// an EreportWalk at that exact point, modelling a walker on another CPU. The
// walk must only ever see complete, really-posted events.

#include "host_test_helper.h"

#include "diag/fma/ereport.h"
#include "diag/trap_mailbox.h"
#include "util/types.h"

#include <cstring>

namespace
{
int g_walk_in_post = 0; // >0: SchedNowTicks runs a walk this many times
int g_bad_events = 0;
int g_events_seen = 0;
} // namespace

namespace duetos::diag::fma
{
void EreportWalk(u32 max, EreportWalkCb cb, void* cookie);
}

namespace
{
void CheckEvent(const duetos::diag::fma::Ereport& ev, void*)
{
    ++g_events_seen;
    // Every posted event has target_id == aux0 == aux1 - 1 and a non-empty
    // detector; a slot read before its event was written fails this.
    if (ev.target_id == 0 || ev.aux0 != ev.target_id || ev.aux1 != ev.target_id + 1 || ev.detector[0] == '\0')
        ++g_bad_events;
}
} // namespace

namespace duetos::sched
{
u64 SchedNowTicks()
{
    if (g_walk_in_post > 0)
    {
        --g_walk_in_post;
        duetos::diag::fma::EreportWalk(16, &CheckEvent, nullptr);
    }
    return 1234;
}
} // namespace duetos::sched

namespace duetos::cpu
{
u32 CurrentCpuIdOrBsp()
{
    return 0;
}
} // namespace duetos::cpu

namespace duetos::diag::fma
{
namespace
{
struct RingEntry
{
    u64 ticket;
    Ereport ev;
};
constinit diag::TrapMailbox<RingEntry> g_ring[kEreportRingSize] = {};
constinit u64 g_head = 0;
constinit u64 g_events_total = 0;
constinit u64 g_events_dropped = 0;

void CopyDetector(char* dst, u32 cap, const char* src)
{
    if (cap == 0)
        return;
    u32 i = 0;
    if (src != nullptr)
    {
        for (; i + 1 < cap && src[i] != '\0'; ++i)
            dst[i] = src[i];
    }
    dst[i] = '\0';
}
} // namespace

#include "w3eg3_ereport_post.inc"
#include "w3eg3_ereport_walk.inc"
} // namespace duetos::diag::fma

namespace
{
using namespace duetos;
using namespace duetos::diag::fma;

void Post(u64 id)
{
    EreportPost(EreportClass{}, EreportSeverity{}, id, id, id + 1, "test.det");
}

// First lap: a walk during post #2 must not see slot 1 (still all zero).
void TestWalkDuringPostSeesOnlyCompleteEvents()
{
    g_bad_events = 0;
    g_events_seen = 0;
    Post(1);
    g_walk_in_post = 1;
    Post(2);
    EXPECT_EQ(g_bad_events, 0);
    EXPECT_EQ(g_events_seen, 1); // only event 1 was complete at that point

    // After both posts complete, a walk sees both, newest first.
    g_bad_events = 0;
    g_events_seen = 0;
    EreportWalk(16, &CheckEvent, nullptr);
    EXPECT_EQ(g_bad_events, 0);
    EXPECT_EQ(g_events_seen, 2);
}

// Wrapped ring: a walk during a post that reuses a slot must not see the
// previous lap's event in it as if it were the new ticket.
void TestWalkDuringWrappingPost()
{
    for (u64 id = 3; id <= kEreportRingSize + 1; ++id)
        Post(id);
    struct Ctx
    {
        u64 newest;
    } ctx{0};
    EreportWalk(1, [](const Ereport& ev, void* c) { static_cast<Ctx*>(c)->newest = ev.target_id; }, &ctx);
    EXPECT_EQ(ctx.newest, static_cast<u64>(kEreportRingSize + 1));

    g_bad_events = 0;
    g_events_seen = 0;
    g_walk_in_post = 1;
    Post(kEreportRingSize + 2); // reuses the slot of ticket 2
    EXPECT_EQ(g_bad_events, 0);
    // The walk looked at 16 tickets; the in-flight one must be skipped, the
    // 15 older ones are complete.
    EXPECT_EQ(g_events_seen, 15);
}

} // namespace

int main()
{
    TestWalkDuringPostSeesOnlyCompleteEvents();
    TestWalkDuringWrappingPost();
    return duetos_host_test::finish_main("diag_ereport_seq_g3");
}
