// Hosted unit tests for userland/libs/vcruntime140/cxx_rethrow.h:
//
//  * thrown-object ownership (cxr_pop_to_collect / cxr_pop_below_collect /
//    cxr_object_active): which popped catch records hand their object to
//    ThrowInfo.pmfnUnwind, mirroring MSVC's _IsExceptionObjectToBeDestroyed
//    rule that vcruntime140.c applies on catch exit and during pass 2;
//  * dead-thread slot reclamation (cxr_reclaim_dead /
//    cxr_slot_find_reclaiming) behind the SYS_WIN32_EXT_OP ThreadAlive
//    probe.
//
// Stack addresses follow the physical DuetOS layout: a catch funclet runs
// NESTED below the frames its dispatch unwound, so invoke_sp < target_frame
// and newer (deeper) records have smaller invoke_sp.

#include "host_test_helper.h"

#include "../../userland/libs/vcruntime140/cxx_rethrow.h"

#include <cstring>

namespace
{

CxrTable g_table;

CxrActiveCatch Rec(cxr_u64 object, cxr_u64 throw_info, cxr_u64 invoke_sp, cxr_u64 target_frame)
{
    CxrActiveCatch r;
    std::memset(&r, 0, sizeof(r));
    r.object = object;
    r.throw_info = throw_info;
    r.throw_base = 0x140000000ull;
    r.target_frame = target_frame;
    r.parent_frame = target_frame;
    r.invoke_sp = invoke_sp;
    r.image_base = 0x140000000ull;
    r.handler_rva = 0x1000u;
    r.try_low = 0;
    r.try_high = 0;
    r.catch_high = 1;
    r.exc_record = invoke_sp + 0x100u;
    r.exc_context = invoke_sp + 0x200u;
    return r;
}

void Reset()
{
    std::memset(&g_table, 0, sizeof(g_table));
}

// Normal exit of the only catch: its object dies.
void TestNormalExitDestroys()
{
    Reset();
    CxrThreadSlot* s = cxr_slot_find(&g_table, 7u, 1);
    EXPECT_TRUE(s != nullptr);
    CxrActiveCatch r = Rec(0xA000u, 0xB000u, 0x5000u, 0x9000u);
    const int idx = cxr_push(s, &r);
    EXPECT_EQ(idx, 0);
    EXPECT_TRUE(cxr_object_active(s, 0xA000u));
    // The copied record keeps the exception record / context for
    // __current_exception.
    EXPECT_EQ(cxr_top(s)->exc_record, 0x5100ull);
    EXPECT_EQ(cxr_top(s)->exc_context, 0x5200ull);

    CxrDestroy out[CXR_MAX_DEPTH];
    const cxr_u32 n = cxr_pop_to_collect(s, idx, out, CXR_MAX_DEPTH);
    EXPECT_EQ(n, 1u);
    EXPECT_EQ(out[0].object, 0xA000ull);
    EXPECT_EQ(out[0].throw_info, 0xB000ull);
    EXPECT_EQ(out[0].throw_base, 0x140000000ull);
    EXPECT_EQ(s->depth, 0u);
    EXPECT_FALSE(cxr_object_active(s, 0xA000u));
    cxr_slot_release_if_empty(&g_table, s);
    EXPECT_EQ(g_table.live, 0u);
}

// Trivially destructible / foreign: throw_info 0 or object 0 never reported.
void TestNoThrowInfoNoDestroy()
{
    Reset();
    CxrThreadSlot* s = cxr_slot_find(&g_table, 7u, 1);
    CxrActiveCatch foreign = Rec(0u, 0u, 0x5000u, 0x9000u);
    const int idx = cxr_push(s, &foreign);
    CxrDestroy out[CXR_MAX_DEPTH];
    EXPECT_EQ(cxr_pop_to_collect(s, idx, out, CXR_MAX_DEPTH), 0u);
    EXPECT_EQ(s->depth, 0u);
}

// `throw;` caught INSIDE the catch body of the same exception: the inner
// catch's normal exit must not destroy (the outer catch still holds it);
// the outer catch's exit then destroys exactly once.
void TestNestedSameObjectDestroyedOnce()
{
    Reset();
    CxrThreadSlot* s = cxr_slot_find(&g_table, 7u, 1);
    CxrActiveCatch outer = Rec(0xA000u, 0xB000u, 0x7000u, 0x9000u);
    CxrActiveCatch inner = Rec(0xA000u, 0xB000u, 0x4000u, 0x6400u);
    const int io = cxr_push(s, &outer);
    const int ii = cxr_push(s, &inner);
    EXPECT_EQ(io, 0);
    EXPECT_EQ(ii, 1);
    CxrDestroy out[CXR_MAX_DEPTH];
    EXPECT_EQ(cxr_pop_to_collect(s, ii, out, CXR_MAX_DEPTH), 0u);
    EXPECT_EQ(s->depth, 1u);
    EXPECT_TRUE(cxr_object_active(s, 0xA000u));
    EXPECT_EQ(cxr_pop_to_collect(s, io, out, CXR_MAX_DEPTH), 1u);
    EXPECT_EQ(out[0].object, 0xA000ull);
}

// `throw;` leaving the catch: pass 2 retires the record while the SAME
// object is in flight -> not destroyed (the next catch owns it).
void TestRethrowInFlightNotDestroyed()
{
    Reset();
    CxrThreadSlot* s = cxr_slot_find(&g_table, 7u, 1);
    CxrActiveCatch r = Rec(0xA000u, 0xB000u, 0x5000u, 0x9000u);
    (void)cxr_push(s, &r);
    CxrDestroy out[CXR_MAX_DEPTH];
    // Crossing the catch's continuation frame (0x9000 > invoke_sp).
    EXPECT_EQ(cxr_pop_below_collect(s, 0x9000u, 0xA000u, out, CXR_MAX_DEPTH), 0u);
    EXPECT_EQ(s->depth, 0u);
}

// A NEW exception leaving the catch: the old object is destroyed while
// the unwind leaves it (before the new catch runs).
void TestNewThrowDestroysOld()
{
    Reset();
    CxrThreadSlot* s = cxr_slot_find(&g_table, 7u, 1);
    CxrActiveCatch r = Rec(0xA000u, 0xB000u, 0x5000u, 0x9000u);
    (void)cxr_push(s, &r);
    CxrDestroy out[CXR_MAX_DEPTH];
    // A frame below the invocation (e.g. the funclet itself) retires nothing.
    EXPECT_EQ(cxr_pop_below_collect(s, 0x4800u, 0xC000u, out, CXR_MAX_DEPTH), 0u);
    EXPECT_EQ(s->depth, 1u);
    EXPECT_EQ(cxr_pop_below_collect(s, 0x9000u, 0xC000u, out, CXR_MAX_DEPTH), 1u);
    EXPECT_EQ(out[0].object, 0xA000ull);
    EXPECT_EQ(s->depth, 0u);
}

// Two popped records sharing one object (rethrow chain) plus a distinct
// one: each distinct object is reported exactly once, an object still
// held by a surviving older record is not reported at all.
void TestMultiPopDedup()
{
    Reset();
    CxrThreadSlot* s = cxr_slot_find(&g_table, 7u, 1);
    CxrActiveCatch keep = Rec(0xD000u, 0xB000u, 0x8800u, 0xA000u); // survives (invoke above frame)
    CxrActiveCatch a1 = Rec(0xA000u, 0xB000u, 0x6000u, 0x8000u);
    CxrActiveCatch a2 = Rec(0xA000u, 0xB000u, 0x5000u, 0x5800u);
    CxrActiveCatch d2 = Rec(0xD000u, 0xB000u, 0x4000u, 0x4800u); // same object as `keep`
    CxrActiveCatch e = Rec(0xE000u, 0xB000u, 0x3000u, 0x3800u);
    (void)cxr_push(s, &keep);
    (void)cxr_push(s, &a1);
    (void)cxr_push(s, &a2);
    (void)cxr_push(s, &d2);
    (void)cxr_push(s, &e);
    EXPECT_EQ(s->depth, 5u);
    CxrDestroy out[CXR_MAX_DEPTH];
    const cxr_u32 n = cxr_pop_below_collect(s, 0x8400u, 0x1234u, out, CXR_MAX_DEPTH);
    EXPECT_EQ(s->depth, 1u);
    EXPECT_EQ(n, 2u);
    // Newest first: E, then A (reported by the OLDEST popped holder, a1).
    EXPECT_EQ(out[0].object, 0xE000ull);
    EXPECT_EQ(out[1].object, 0xA000ull);
    EXPECT_TRUE(cxr_object_active(s, 0xD000u));
}

// Capacity limit is honoured (never writes past `cap`).
void TestCollectCap()
{
    Reset();
    CxrThreadSlot* s = cxr_slot_find(&g_table, 7u, 1);
    CxrActiveCatch a = Rec(0xA000u, 0xB000u, 0x6000u, 0x8000u);
    CxrActiveCatch b = Rec(0xC000u, 0xB000u, 0x5000u, 0x5800u);
    (void)cxr_push(s, &a);
    (void)cxr_push(s, &b);
    CxrDestroy out[1];
    EXPECT_EQ(cxr_pop_to_collect(s, 0, out, 1u), 1u);
    EXPECT_EQ(out[0].object, 0xC000ull);
    EXPECT_EQ(s->depth, 0u);
}

// Dead-thread reclamation.
cxr_u64 g_dead_tid = 0;
int g_probes = 0;
int AliveExcept(cxr_u64 tid)
{
    ++g_probes;
    return tid != g_dead_tid;
}

void TestReclaimDead()
{
    Reset();
    for (cxr_u64 t = 1; t <= CXR_MAX_THREADS; ++t)
        EXPECT_TRUE(cxr_slot_find(&g_table, t, 1) != nullptr);
    EXPECT_EQ(g_table.live, CXR_MAX_THREADS);
    // Table full: a plain create fails.
    EXPECT_TRUE(cxr_slot_find(&g_table, 1000u, 1) == nullptr);

    // Every owner alive: reclaiming lookup still fails, frees nothing,
    // and never probes the caller itself.
    g_dead_tid = 0;
    g_probes = 0;
    EXPECT_TRUE(cxr_slot_find_reclaiming(&g_table, 1000u, AliveExcept) == nullptr);
    EXPECT_EQ(g_probes, (int)CXR_MAX_THREADS);
    EXPECT_EQ(g_table.live, CXR_MAX_THREADS);

    // Thread 17 died inside a catch: its slot comes back.
    g_dead_tid = 17u;
    CxrThreadSlot* s = cxr_slot_find_reclaiming(&g_table, 1000u, AliveExcept);
    EXPECT_TRUE(s != nullptr);
    EXPECT_EQ(s->tid, 1000ull);
    EXPECT_EQ(s->depth, 0u);
    EXPECT_EQ(g_table.live, CXR_MAX_THREADS);
    EXPECT_TRUE(cxr_slot_find(&g_table, 17u, 0) == nullptr);

    // The caller's own TID is never reported dead even if the probe says so.
    g_dead_tid = 1000u;
    EXPECT_EQ(cxr_reclaim_dead(&g_table, 1000u, AliveExcept), 0u);
    EXPECT_TRUE(cxr_slot_find(&g_table, 1000u, 0) == s);

    // Null probe / null table are inert.
    EXPECT_EQ(cxr_reclaim_dead(&g_table, 1u, nullptr), 0u);
    EXPECT_EQ(cxr_reclaim_dead(nullptr, 1u, AliveExcept), 0u);
    EXPECT_TRUE(cxr_slot_find_reclaiming(&g_table, 0u, AliveExcept) == nullptr);
}

} // namespace

int main()
{
    TestNormalExitDestroys();
    TestNoThrowInfoNoDestroy();
    TestNestedSameObjectDestroyedOnce();
    TestRethrowInFlightNotDestroyed();
    TestNewThrowDestroysOld();
    TestMultiPopDedup();
    TestCollectCap();
    TestReclaimDead();
    return duetos_host_test::finish_main("cxxeh_ownership");
}
