// Hosted unit tests for userland/libs/vcruntime140/cxx_rethrow.h — the
// per-thread active-catch model behind MSVC x64 C++ `throw;` and
// throw-from-catch in vcruntime140.dll.
//
// The personality logic is mirrored here ON TOP OF the header's pure
// helpers (classify / effective state / try eligibility / unwind floor
// / pop_below / push), with the try maps, unwind maps and ip2state
// values clang-cl actually emits for the cxxeh_pe subtests (checked
// against `clang --target=x86_64-pc-windows-msvc -S` output). Each
// scenario builds the physical stack DuetOS really has at the moment of
// the throw — a catch funclet runs NESTED below the frames the entering
// dispatch unwound — and asserts which frame/try is selected, which
// destructors run (once, against the right frame), and how the
// active-catch stack evolves.

#include "host_test_helper.h"

#include "../../userland/libs/vcruntime140/cxx_rethrow.h"

#include <cstdint>
#include <cstring>
#include <vector>

namespace
{

using namespace duetos_host_test;

constexpr cxr_u64 kImage = 0x140000000ull;
constexpr int kTypeAny = 0; // catch(...)
constexpr int kTypeInt = 1;
constexpr int kTypeOops = 2;
constexpr int kTypeDouble = 3;

struct Handler
{
    int type;
    cxr_u32 rva; // catch funclet RVA == its RUNTIME_FUNCTION.BeginAddress
};

struct TryEntry
{
    int low;
    int high;
    int catch_high;
    std::vector<Handler> handlers;
};

struct UnwindEntry
{
    int to_state;
    int action; // 0 = none, else a destructor id
};

struct Func
{
    std::vector<TryEntry> tries;
    std::vector<UnwindEntry> unwind;
};

// One physical frame. `func == nullptr` = no C++ personality (vcruntime /
// ntdll / asm thunks). For a C++ frame `begin_rva` is the begin of the
// RUNTIME_FUNCTION containing ControlPc (the function or one of its
// funclets) and `ip_state` the ip2state lookup at ControlPc.
struct Frame
{
    cxr_u64 E;
    const Func* func;
    cxr_u32 begin_rva;
    int ip_state;
};

struct DtorRun
{
    int id;
    cxr_u64 frame;
    bool operator==(const DtorRun& o) const { return id == o.id && frame == o.frame; }
};

CxrTable g_table;
constexpr cxr_u64 kTid = 0x42;
std::vector<DtorRun> g_dtors;

void ResetSim()
{
    std::memset(&g_table, 0, sizeof(g_table));
    g_dtors.clear();
}

CxrThreadSlot* Slot(int create)
{
    return cxr_slot_find(&g_table, kTid, create);
}

// cxx_local_unwind: run every state's action strictly above `target`.
void LocalUnwind(const Func& f, cxr_u64 frame, int cur, int target)
{
    for (size_t steps = 0; steps < f.unwind.size(); ++steps)
    {
        if (cur <= target || cur < 0 || cur >= static_cast<int>(f.unwind.size()))
            break;
        const UnwindEntry& e = f.unwind[static_cast<size_t>(cur)];
        if (e.action != 0)
            g_dtors.push_back({e.action, frame});
        cur = e.to_state;
    }
}

CxrFrameView Classify(const Frame& fr)
{
    CxrFrameView v;
    cxr_classify(Slot(0), fr.E, kImage, fr.begin_rva, &v);
    return v;
}

struct Selection
{
    int frame_index = -1;
    int try_index = -1;
    int handler_index = -1;
};

// Search pass (stack[0] = innermost = lowest address), mirroring
// cxx_frame_handler's non-unwinding branch.
Selection SearchPass(const std::vector<Frame>& stack, int type)
{
    Selection sel;
    for (size_t i = 0; i < stack.size(); ++i)
    {
        const Frame& fr = stack[i];
        if (fr.func == nullptr)
            continue;
        const CxrFrameView v = Classify(fr);
        if (v.dead)
            continue;
        const int state = cxr_effective_state(&v, fr.ip_state);
        for (size_t t = 0; t < fr.func->tries.size(); ++t)
        {
            const TryEntry& tb = fr.func->tries[t];
            if (!cxr_try_covers(&v, state, tb.low, tb.high, tb.catch_high))
                continue;
            for (size_t h = 0; h < tb.handlers.size(); ++h)
            {
                if (tb.handlers[h].type == kTypeAny || tb.handlers[h].type == type)
                {
                    sel.frame_index = static_cast<int>(i);
                    sel.try_index = static_cast<int>(t);
                    sel.handler_index = static_cast<int>(h);
                    return sel;
                }
            }
        }
    }
    return sel;
}

struct Entered
{
    int record_index = -1;
    cxr_u64 target_frame = 0;
    cxr_u64 data_frame = 0;
    cxr_u32 handler_rva = 0;
};

// Pass 2 + catch entry, mirroring cxx_frame_handler's unwinding branch,
// its TARGET_UNWIND branch and cxx_invoke_catch. `invoke_sp` is where
// cxx_invoke_catch's frame lands (below every frame of this dispatch).
Entered UnwindPassAndEnter(const std::vector<Frame>& stack, const Selection& sel, cxr_u64 invoke_sp, cxr_u64 object,
                           cxr_u64 throw_info)
{
    Entered out;
    if (sel.frame_index < 0)
        return out;
    for (int i = 0; i < sel.frame_index; ++i)
    {
        const Frame& fr = stack[static_cast<size_t>(i)];
        if (fr.func == nullptr)
            continue;
        const CxrFrameView v = Classify(fr);
        if (v.dead)
            continue;
        const int state = cxr_effective_state(&v, fr.ip_state);
        LocalUnwind(*fr.func, cxr_data_frame(&v, fr.E), state, cxr_unwind_floor(&v));
        CxrThreadSlot* s = Slot(0);
        cxr_pop_below(s, fr.E);
        cxr_slot_release_if_empty(&g_table, s);
    }

    const Frame& tgt = stack[static_cast<size_t>(sel.frame_index)];
    const CxrFrameView v = Classify(tgt);
    const int state = cxr_effective_state(&v, tgt.ip_state);
    const TryEntry& tb = tgt.func->tries[static_cast<size_t>(sel.try_index)];
    const cxr_u64 data = cxr_data_frame(&v, tgt.E);
    LocalUnwind(*tgt.func, data, state, tb.low - 1);

    CxrThreadSlot* s = Slot(1);
    EXPECT_TRUE(s != nullptr);
    if (s == nullptr)
        return out;
    cxr_pop_below(s, tgt.E);
    CxrActiveCatch r{};
    r.object = object;
    r.throw_info = throw_info;
    r.throw_base = kImage;
    r.target_frame = tgt.E;
    r.parent_frame = data;
    r.invoke_sp = invoke_sp;
    r.image_base = kImage;
    r.handler_rva = tb.handlers[static_cast<size_t>(sel.handler_index)].rva;
    r.try_low = tb.low;
    r.try_high = tb.high;
    r.catch_high = tb.catch_high;
    out.record_index = cxr_push(s, &r);
    out.target_frame = tgt.E;
    out.data_frame = data;
    out.handler_rva = r.handler_rva;
    return out;
}

// The catch funclet returned normally (cxx_invoke_catch epilogue).
void CatchReturns(const Entered& e)
{
    CxrThreadSlot* s = Slot(0);
    EXPECT_TRUE(s != nullptr);
    cxr_pop_to(s, e.record_index);
    cxr_slot_release_if_empty(&g_table, s);
}

cxr_u32 Depth()
{
    const CxrThreadSlot* s = Slot(0);
    return s ? s->depth : 0u;
}

// ---------------------------------------------------------------------------
// 1. Same-function nested rethrow, plus a C++ frame with a destructor
//    between the throw site and the catching function (it must run once).
//    Tables: clang test_nested_rethrow (T1{1,1,2} inner catch(...),
//    T0{0,2,3} outer catch(int); inner first).
// ---------------------------------------------------------------------------
void TestSameFunctionNestedRethrow()
{
    ResetSim();
    Func f;
    f.tries = {{1, 1, 2, {{kTypeAny, 0x1100}}}, {0, 2, 3, {{kTypeInt, 0x1200}}}};
    f.unwind = {{-1, 0}, {0, 0}, {0, 0}, {-1, 0}};
    Func mid; // a callee of f's inner try holding a Guard (state 0 dtor 9)
    mid.unwind = {{-1, 9}};

    std::vector<Frame> original = {
        {0x7000, nullptr, 0, -1},  // _CxxThrowException
        {0x7800, &mid, 0x1800, 0}, // mid(): Guard alive
        {0x8000, &f, 0x1000, 1},   // f: inside inner try
        {0x9000, nullptr, 0, -1},  // mainCRTStartup
    };
    const Selection s1 = SearchPass(original, kTypeInt);
    EXPECT_EQ(s1.frame_index, 2);
    EXPECT_EQ(s1.try_index, 0); // inner catch(...)
    const Entered e1 = UnwindPassAndEnter(original, s1, 0x6800, 0xAAA0, 0xBBB0);
    EXPECT_EQ(e1.record_index, 0);
    EXPECT_EQ(e1.data_frame, 0x8000ull);
    EXPECT_TRUE(g_dtors == (std::vector<DtorRun>{{9, 0x7800}}));

    // `throw;` inside the inner catch funclet: what does it re-raise?
    const CxrActiveCatch* top = cxr_top(Slot(0));
    EXPECT_TRUE(top != nullptr);
    EXPECT_EQ(top->object, 0xAAA0ull);
    EXPECT_EQ(top->throw_info, 0xBBB0ull);

    std::vector<Frame> rethrow = {
        {0x6000, nullptr, 0, -1},  // _CxxThrowException (rethrow)
        {0x6400, &f, 0x1100, 2},   // the inner catch funclet, catch-base state
        {0x6600, nullptr, 0, -1},  // cxx_call_funclet
        {0x6900, nullptr, 0, -1},  // RtlUnwindEx / dispatcher of the first throw
        {0x7000, nullptr, 0, -1},  // first _CxxThrowException
        {0x7800, &mid, 0x1800, 0}, // DEAD: already unwound
        {0x8000, &f, 0x1000, 1},   // f: ControlPc STILL inside the inner try
        {0x9000, nullptr, 0, -1},
    };
    EXPECT_TRUE(Classify(rethrow[5]).dead);
    const CxrFrameView fv = Classify(rethrow[1]);
    EXPECT_TRUE(fv.is_funclet);
    EXPECT_EQ(fv.parent_frame, 0x8000ull);
    const CxrFrameView tv = Classify(rethrow[6]);
    EXPECT_TRUE(tv.has_override);
    EXPECT_EQ(tv.override_state, 2);

    const Selection s2 = SearchPass(rethrow, kTypeInt);
    EXPECT_EQ(s2.frame_index, 6); // the parent frame, never the funclet frame
    EXPECT_EQ(s2.try_index, 1);   // the ENCLOSING try, never the catch being left
    g_dtors.clear();
    const Entered e2 = UnwindPassAndEnter(rethrow, s2, 0x5800, top->object, top->throw_info);
    EXPECT_TRUE(g_dtors.empty());  // mid's Guard is not destroyed a second time
    EXPECT_EQ(e2.record_index, 0); // the left catch was retired before the push
    EXPECT_EQ(e2.target_frame, 0x8000ull);
    EXPECT_EQ(Depth(), 1u);
    CatchReturns(e2);
    EXPECT_EQ(Depth(), 0u);
    EXPECT_EQ(g_table.live, 0u);
}

// ---------------------------------------------------------------------------
// 2. Cross-function rethrow with destructor unwind (clang rethrow_inner:
//    Guard state 0, T1{1,1,2}).
// ---------------------------------------------------------------------------
void TestCrossFunctionRethrow()
{
    ResetSim();
    Func inner;
    inner.tries = {{1, 1, 2, {{kTypeInt, 0x2100}}}};
    inner.unwind = {{-1, 5}, {0, 0}, {0, 0}};
    Func outer;
    outer.tries = {{0, 0, 1, {{kTypeInt, 0x3100}}}};
    outer.unwind = {{-1, 0}, {-1, 0}};

    std::vector<Frame> original = {
        {0x7000, nullptr, 0, -1},
        {0x8000, &inner, 0x2000, 1},
        {0x9000, &outer, 0x3000, 0},
        {0xA000, nullptr, 0, -1},
    };
    const Selection s1 = SearchPass(original, kTypeInt);
    EXPECT_EQ(s1.frame_index, 1);
    const Entered e1 = UnwindPassAndEnter(original, s1, 0x6800, 0x1111, 0x2222);
    EXPECT_TRUE(g_dtors.empty()); // the Guard is alive inside the catch body
    EXPECT_EQ(e1.record_index, 0);

    std::vector<Frame> rethrow = {
        {0x6000, nullptr, 0, -1},    {0x6400, &inner, 0x2100, 2}, // inner's catch funclet
        {0x6600, nullptr, 0, -1},    {0x7000, nullptr, 0, -1},
        {0x8000, &inner, 0x2000, 1}, // inner, ip still in the try
        {0x9000, &outer, 0x3000, 0}, {0xA000, nullptr, 0, -1},
    };
    const Selection s2 = SearchPass(rethrow, kTypeInt);
    EXPECT_EQ(s2.frame_index, 5); // outer — inner's own catch is not re-entered
    const Entered e2 = UnwindPassAndEnter(rethrow, s2, 0x5800, 0x1111, 0x2222);
    // Exactly one Guard destruction, against inner's frame (not the funclet's).
    EXPECT_TRUE(g_dtors == (std::vector<DtorRun>{{5, 0x8000}}));
    EXPECT_EQ(e2.target_frame, 0x9000ull);
    EXPECT_EQ(Depth(), 1u);
    EXPECT_EQ(cxr_top(Slot(0))->object, 0x1111ull);
    CatchReturns(e2);
    EXPECT_EQ(g_table.live, 0u);
}

// ---------------------------------------------------------------------------
// 3. A NEW exception thrown from a catch body (clang test_throw_from_catch:
//    T1{1,1,2} catch(int), T0{0,2,3} catch(Oops&) + catch(...)).
// ---------------------------------------------------------------------------
void TestThrowNewFromCatch()
{
    ResetSim();
    Func f;
    f.tries = {{1, 1, 2, {{kTypeInt, 0x1100}}}, {0, 2, 3, {{kTypeOops, 0x1200}, {kTypeAny, 0x1300}}}};
    f.unwind = {{-1, 0}, {0, 0}, {0, 0}, {-1, 0}};
    std::vector<Frame> original = {{0x7000, nullptr, 0, -1}, {0x8000, &f, 0x1000, 1}, {0x9000, nullptr, 0, -1}};
    const Selection s1 = SearchPass(original, kTypeInt);
    EXPECT_EQ(s1.try_index, 0);
    UnwindPassAndEnter(original, s1, 0x6800, 1, 1);

    std::vector<Frame> thrown = {
        {0x6000, nullptr, 0, -1}, {0x6400, &f, 0x1100, 2}, {0x6600, nullptr, 0, -1},
        {0x7000, nullptr, 0, -1}, {0x8000, &f, 0x1000, 1}, {0x9000, nullptr, 0, -1},
    };
    const Selection s2 = SearchPass(thrown, kTypeOops);
    EXPECT_EQ(s2.frame_index, 4);
    EXPECT_EQ(s2.try_index, 1);
    EXPECT_EQ(s2.handler_index, 0); // catch(Oops&), not catch(...)
    // Even an exception the inner catch WOULD match never goes back to it.
    const Selection s3 = SearchPass(thrown, kTypeInt);
    EXPECT_EQ(s3.frame_index, 4);
    EXPECT_EQ(s3.try_index, 1);
    EXPECT_EQ(s3.handler_index, 1); // catch(...)

    // Without the catch(...), a type nobody in f takes escapes f entirely
    // and an outer function catches it.
    ResetSim();
    Func g;
    g.tries = {{1, 1, 2, {{kTypeInt, 0x1100}}}, {0, 2, 3, {{kTypeOops, 0x1200}}}};
    g.unwind = f.unwind;
    Func outer;
    outer.tries = {{0, 0, 1, {{kTypeDouble, 0x3100}}}};
    outer.unwind = {{-1, 0}, {-1, 0}};
    std::vector<Frame> g_original = {{0x7000, nullptr, 0, -1}, {0x8000, &g, 0x1000, 1}, {0x9000, &outer, 0x3000, 0}};
    UnwindPassAndEnter(g_original, SearchPass(g_original, kTypeInt), 0x6800, 1, 1);
    std::vector<Frame> g_thrown = {
        {0x6000, nullptr, 0, -1}, {0x6400, &g, 0x1100, 2}, {0x6600, nullptr, 0, -1},
        {0x7000, nullptr, 0, -1}, {0x8000, &g, 0x1000, 1}, {0x9000, &outer, 0x3000, 0},
    };
    EXPECT_EQ(SearchPass(g_thrown, kTypeDouble).frame_index, 5);
    EXPECT_EQ(SearchPass(g_thrown, kTypeInt).frame_index, -1); // unhandled, not a re-entry
}

// ---------------------------------------------------------------------------
// 4. Rethrow caught INSIDE the catch body (clang
//    test_rethrow_caught_in_catch_body: T0{0,0,3} outer, T1{2,2,3} nested
//    in T0's catch body, pre-order). The handler continues in the funclet.
// ---------------------------------------------------------------------------
void TestRethrowCaughtInsideCatchBody()
{
    ResetSim();
    Func f;
    f.tries = {{0, 0, 3, {{kTypeInt, 0x4100}}}, {2, 2, 3, {{kTypeInt, 0x4200}}}};
    f.unwind = {{-1, 0}, {-1, 0}, {1, 0}, {1, 0}};
    std::vector<Frame> original = {{0x7000, nullptr, 0, -1}, {0x8000, &f, 0x4000, 0}, {0x9000, nullptr, 0, -1}};
    const Selection s1 = SearchPass(original, kTypeInt);
    EXPECT_EQ(s1.try_index, 0);
    const Entered e1 = UnwindPassAndEnter(original, s1, 0x6800, 0x88, 0x99);

    std::vector<Frame> rethrow = {
        {0x6000, nullptr, 0, -1}, {0x6400, &f, 0x4100, 2}, // outer catch funclet, inside nested try T1
        {0x6600, nullptr, 0, -1}, {0x7000, nullptr, 0, -1}, {0x8000, &f, 0x4000, 0}, {0x9000, nullptr, 0, -1},
    };
    const Selection s2 = SearchPass(rethrow, kTypeInt);
    EXPECT_EQ(s2.frame_index, 1); // the funclet frame itself is the target
    EXPECT_EQ(s2.try_index, 1);
    const Entered e2 = UnwindPassAndEnter(rethrow, s2, 0x5800, 0x88, 0x99);
    EXPECT_EQ(e2.target_frame, 0x6400ull); // continuation restores the funclet context
    EXPECT_EQ(e2.data_frame, 0x8000ull);   // catch object + funclet arg use the parent frame
    EXPECT_EQ(e2.record_index, 1);         // the outer catch is still running
    EXPECT_EQ(Depth(), 2u);
    CatchReturns(e2);
    EXPECT_EQ(Depth(), 1u);
    EXPECT_EQ(cxr_top(Slot(0))->handler_rva, 0x4100u);
    CatchReturns(e1);
    EXPECT_EQ(Depth(), 0u);
    EXPECT_EQ(g_table.live, 0u);
}

// ---------------------------------------------------------------------------
// 5. Three-level nested rethrow in one function:
//    try{ try{ try{throw 1;} catch(int){throw;} } catch(int){throw;} } catch(int){}
//    clang numbering: T2{2,2,3}, T1{1,3,4}, T0{0,4,5} (innermost first).
// ---------------------------------------------------------------------------
void TestThreeLevelNestedRethrow()
{
    ResetSim();
    Func f;
    f.tries = {{2, 2, 3, {{kTypeInt, 0x1300}}}, {1, 3, 4, {{kTypeInt, 0x1200}}}, {0, 4, 5, {{kTypeInt, 0x1100}}}};
    f.unwind = {{-1, 0}, {0, 0}, {1, 0}, {1, 0}, {0, 0}, {-1, 0}};
    std::vector<Frame> st0 = {{0x7000, nullptr, 0, -1}, {0x8000, &f, 0x1000, 2}, {0x9000, nullptr, 0, -1}};
    const Selection s0 = SearchPass(st0, kTypeInt);
    EXPECT_EQ(s0.try_index, 0);
    UnwindPassAndEnter(st0, s0, 0x6800, 7, 8);

    // Level 1 rethrow from catch(T2) (state 3).
    std::vector<Frame> st1 = {
        {0x6000, nullptr, 0, -1}, {0x6400, &f, 0x1300, 3}, {0x6600, nullptr, 0, -1},
        {0x7000, nullptr, 0, -1}, {0x8000, &f, 0x1000, 2}, {0x9000, nullptr, 0, -1},
    };
    const Selection s1 = SearchPass(st1, kTypeInt);
    EXPECT_EQ(s1.frame_index, 4);
    EXPECT_EQ(s1.try_index, 1); // T1, not T2 again
    const Entered e1 = UnwindPassAndEnter(st1, s1, 0x5800, 7, 8);
    EXPECT_EQ(e1.record_index, 0);
    EXPECT_EQ(Depth(), 1u);

    // Level 2 rethrow from catch(T1) (state 4). catch(T2)'s funclet frame
    // is still physically on the stack but was left by the level-1
    // rethrow: it is DEAD now.
    std::vector<Frame> st2 = {
        {0x5000, nullptr, 0, -1}, {0x5400, &f, 0x1200, 4}, {0x5600, nullptr, 0, -1},
        {0x6000, nullptr, 0, -1}, {0x6400, &f, 0x1300, 3}, {0x6600, nullptr, 0, -1},
        {0x7000, nullptr, 0, -1}, {0x8000, &f, 0x1000, 2}, {0x9000, nullptr, 0, -1},
    };
    EXPECT_TRUE(Classify(st2[4]).dead);
    EXPECT_TRUE(Classify(st2[1]).is_funclet);
    const Selection s2 = SearchPass(st2, kTypeInt);
    EXPECT_EQ(s2.frame_index, 7);
    EXPECT_EQ(s2.try_index, 2); // T0
    const Entered e2 = UnwindPassAndEnter(st2, s2, 0x4800, 7, 8);
    EXPECT_EQ(e2.record_index, 0);
    EXPECT_EQ(cxr_top(Slot(0))->try_low, 0);
    CatchReturns(e2);
    EXPECT_EQ(g_table.live, 0u);
}

// ---------------------------------------------------------------------------
// 6. Rethrow with no active catch; slot table bookkeeping.
// ---------------------------------------------------------------------------
void TestNoActiveCatchAndSlots()
{
    ResetSim();
    EXPECT_TRUE(cxr_top(Slot(0)) == nullptr); // `throw;` here => std::terminate
    EXPECT_TRUE(cxr_slot_find(&g_table, 0, 1) == nullptr);
    EXPECT_TRUE(cxr_slot_find(nullptr, kTid, 1) == nullptr);

    for (cxr_u64 t = 1; t <= CXR_MAX_THREADS; ++t)
        EXPECT_TRUE(cxr_slot_find(&g_table, 1000 + t, 1) != nullptr);
    EXPECT_EQ(g_table.live, CXR_MAX_THREADS);
    EXPECT_TRUE(cxr_slot_find(&g_table, 5000, 1) == nullptr); // table full: caller fails closed
    CxrThreadSlot* s = cxr_slot_find(&g_table, 1001, 0);
    EXPECT_TRUE(s != nullptr);
    cxr_slot_release_if_empty(&g_table, s);
    EXPECT_EQ(g_table.live, CXR_MAX_THREADS - 1u);
    cxr_slot_release_if_empty(&g_table, s); // idempotent
    EXPECT_EQ(g_table.live, CXR_MAX_THREADS - 1u);
    EXPECT_TRUE(cxr_slot_find(&g_table, 5000, 1) == s); // freed slot is reusable
}

// ---------------------------------------------------------------------------
// 7. Push/pop cleanup: overflow, stale pruning, pop_below, bad input, and an
//    exception escaping a running catch to a target above its frame.
// ---------------------------------------------------------------------------
void TestPushPopCleanup()
{
    ResetSim();
    CxrThreadSlot* s = Slot(1);
    CxrActiveCatch r{};
    r.try_low = 1;
    r.try_high = 1;
    r.catch_high = 2;
    r.target_frame = 0x100000;
    for (cxr_u32 i = 0; i < CXR_MAX_DEPTH; ++i)
    {
        r.invoke_sp = 0x80000 - i * 0x1000; // each nested catch deeper
        EXPECT_EQ(cxr_push(s, &r), static_cast<int>(i));
    }
    r.invoke_sp = 0x80000 - CXR_MAX_DEPTH * 0x1000;
    EXPECT_EQ(cxr_push(s, &r), -1); // overflow fails closed
    EXPECT_EQ(s->depth, CXR_MAX_DEPTH);

    // A push at or above stale records prunes them (they cannot run).
    r.invoke_sp = 0x7C800;
    EXPECT_EQ(cxr_push(s, &r), 4);
    EXPECT_EQ(s->depth, 5u);

    cxr_pop_below(s, 0x7E000); // records invoked below 0x7E000 are over
    EXPECT_EQ(s->depth, 3u);
    cxr_pop_to(s, 5); // index past depth: no-op
    EXPECT_EQ(s->depth, 3u);
    cxr_pop_to(s, 1);
    EXPECT_EQ(s->depth, 1u);
    cxr_pop_to(s, -1);
    EXPECT_EQ(s->depth, 1u);

    CxrActiveCatch bad = r;
    bad.invoke_sp = 0;
    EXPECT_EQ(cxr_push(s, &bad), -1);
    bad = r;
    bad.try_low = 3; // try_low > try_high
    EXPECT_EQ(cxr_push(s, &bad), -1);
    bad = r;
    bad.catch_high = bad.try_high; // empty catch state range (try_high >= catch_high)
    EXPECT_EQ(cxr_push(s, &bad), -1);
    bad = r;
    bad.invoke_sp = bad.target_frame; // invocation not below the target
    EXPECT_EQ(cxr_push(s, &bad), -1);

    // Escape to a frame above the catch's continuation frame (e.g. an SEH
    // __except further out): crossing the continuation frame retires it.
    ResetSim();
    Func inner;
    inner.tries = {{1, 1, 2, {{kTypeInt, 0x2100}}}};
    inner.unwind = {{-1, 5}, {0, 0}, {0, 0}};
    Func catcher;
    catcher.tries = {{0, 0, 1, {{kTypeAny, 0x3100}}}};
    catcher.unwind = {{-1, 0}, {-1, 0}};
    std::vector<Frame> original = {{0x7000, nullptr, 0, -1}, {0x8000, &inner, 0x2000, 1}, {0xA000, nullptr, 0, -1}};
    UnwindPassAndEnter(original, SearchPass(original, kTypeInt), 0x6800, 1, 1);
    std::vector<Frame> escape = {
        {0x6000, nullptr, 0, -1}, {0x6400, &inner, 0x2100, 2}, {0x6600, nullptr, 0, -1},
        {0x7000, nullptr, 0, -1}, {0x8000, &inner, 0x2000, 1}, {0x9000, &catcher, 0x3000, 0},
    };
    const Selection sel = SearchPass(escape, kTypeOops);
    EXPECT_EQ(sel.frame_index, 5);
    g_dtors.clear();
    // Run pass 2 over the crossed frames only and check the record is gone
    // BEFORE any target-side bookkeeping.
    for (int i = 0; i < sel.frame_index; ++i)
    {
        const Frame& fr = escape[static_cast<size_t>(i)];
        if (fr.func == nullptr)
            continue;
        const CxrFrameView v = Classify(fr);
        if (v.dead)
            continue;
        LocalUnwind(*fr.func, cxr_data_frame(&v, fr.E), cxr_effective_state(&v, fr.ip_state), cxr_unwind_floor(&v));
        CxrThreadSlot* cs = Slot(0);
        cxr_pop_below(cs, fr.E);
        cxr_slot_release_if_empty(&g_table, cs);
    }
    EXPECT_TRUE(g_dtors == (std::vector<DtorRun>{{5, 0x8000}}));
    EXPECT_EQ(g_table.live, 0u);
    EXPECT_TRUE(Slot(0) == nullptr);
}

// ---------------------------------------------------------------------------
// 8. Raw FH3 / FH4 state-range rules of the matcher.
// ---------------------------------------------------------------------------
void TestStateRangeRules()
{
    ResetSim();
    CxrThreadSlot* s = Slot(1);
    CxrActiveCatch r{};
    r.target_frame = 0x9000;
    r.parent_frame = 0x9000;
    r.invoke_sp = 0x6000;
    r.image_base = kImage;
    r.handler_rva = 0x1180;
    r.try_low = 2;
    r.try_high = 4;
    r.catch_high = 9;
    r.is_fh4 = 1;
    EXPECT_EQ(cxr_push(s, &r), 0);

    CxrFrameView v;
    cxr_classify(s, 0x5000, kImage, 0x1180, &v); // the funclet
    EXPECT_TRUE(v.is_funclet && !v.dead && !v.has_override);
    EXPECT_EQ(cxr_unwind_floor(&v), 5);
    EXPECT_EQ(cxr_data_frame(&v, 0x5000), 0x9000ull);
    EXPECT_TRUE(cxr_try_covers(&v, 6, 6, 7, 8));   // nested in the catch body
    EXPECT_FALSE(cxr_try_covers(&v, 6, 1, 7, 9));  // encloses the owner try
    EXPECT_FALSE(cxr_try_covers(&v, 6, 4, 7, 8));  // starts inside the owner try
    EXPECT_FALSE(cxr_try_covers(&v, 6, 6, 7, 10)); // catches spill past the catch body
    EXPECT_FALSE(cxr_try_covers(&v, 9, 6, 7, 8));  // state outside [low, high]

    cxr_classify(s, 0x5000, kImage, 0x1190, &v); // a callee of the funclet
    EXPECT_FALSE(v.is_funclet);
    EXPECT_EQ(cxr_unwind_floor(&v), -1);
    cxr_classify(s, 0x5000, kImage + 0x10000, 0x1180, &v); // same RVA, other module
    EXPECT_FALSE(v.is_funclet);
    cxr_classify(s, 0x7000, kImage, 0x1000, &v); // dead span
    EXPECT_TRUE(v.dead);
    cxr_classify(s, 0x9000, kImage, 0x1000, &v); // continuation frame
    EXPECT_TRUE(v.has_override && !v.dead);
    EXPECT_EQ(cxr_effective_state(&v, 3), 5);
    EXPECT_TRUE(cxr_try_covers(&v, 5, 0, 9, 10)); // an enclosing try takes it
    EXPECT_FALSE(cxr_try_covers(&v, 5, 2, 4, 9)); // the owner try never does
    cxr_classify(s, 0xA000, kImage, 0x1000, &v);  // above everything
    EXPECT_TRUE(!v.dead && !v.has_override && !v.is_funclet);
    EXPECT_EQ(cxr_effective_state(&v, 3), 3);
    cxr_classify(nullptr, 0x9000, kImage, 0x1000, &v);
    EXPECT_TRUE(!v.dead && !v.has_override && !v.is_funclet);
}

// ---------------------------------------------------------------------------
// 9. longjmp escape out of a catch body: pruning stale active-catch records
//    at throw entry before consulting cxr_top or running Pass 1.
// ---------------------------------------------------------------------------
void TestLongjmpStalePruning()
{
    ResetSim();
    Func f;
    f.tries = {{1, 1, 2, {{kTypeInt, 0x1100}}}, {0, 2, 3, {{kTypeInt, 0x1200}}}};
    f.unwind = {{-1, 0}, {0, 0}, {0, 0}, {-1, 0}};

    // Enter inner catch(int) at invoke_sp = 0x6800 (target_frame = 0x8000).
    std::vector<Frame> st0 = {{0x7000, nullptr, 0, -1}, {0x8000, &f, 0x1000, 1}, {0x9000, nullptr, 0, -1}};
    UnwindPassAndEnter(st0, SearchPass(st0, kTypeInt), 0x6800, 0xCAFE, 0xBEEF);
    EXPECT_EQ(Depth(), 1u);

    // Suppose the catch body escaped via longjmp back into f (SP = 0x8000),
    // and then f executes either `throw;` or a fresh `throw 42;` inside the
    // inner try. _CxxThrowExceptionImpl prunes stale records with caller_rsp.
    CxrThreadSlot* s = Slot(0);
    EXPECT_TRUE(s != nullptr);
    cxr_prune_stale(s, 0x8000);
    cxr_slot_release_if_empty(&g_table, s);
    EXPECT_EQ(g_table.live, 0u);
    EXPECT_TRUE(cxr_top(Slot(0)) == nullptr); // bare `throw;` now terminates cleanly

    // A fresh throw inside f's inner try must NOT see stale dead/override state.
    const Selection after_longjmp = SearchPass(st0, kTypeInt);
    EXPECT_EQ(after_longjmp.frame_index, 1);
    EXPECT_EQ(after_longjmp.try_index, 0); // inner try is live again

    // Nested case: longjmp from an inner catch (invoke_sp = 0x5800) back into
    // an enclosing running catch (invoke_sp = 0x6800, funclet SP = 0x6400).
    // Pruning at caller_rsp = 0x6400 drops only the inner catch.
    ResetSim();
    CxrThreadSlot* ns = Slot(1);
    CxrActiveCatch outer_rec{};
    outer_rec.object = 0x1111;
    outer_rec.throw_info = 0x2222;
    outer_rec.target_frame = 0x9000;
    outer_rec.parent_frame = 0x9000;
    outer_rec.invoke_sp = 0x6800;
    outer_rec.image_base = kImage;
    outer_rec.handler_rva = 0x4100;
    outer_rec.try_low = 0;
    outer_rec.try_high = 0;
    outer_rec.catch_high = 3;
    EXPECT_EQ(cxr_push(ns, &outer_rec), 0);

    CxrActiveCatch inner_rec = outer_rec;
    inner_rec.object = 0x3333;
    inner_rec.throw_info = 0x4444;
    inner_rec.target_frame = 0x6400;
    inner_rec.invoke_sp = 0x5800;
    inner_rec.handler_rva = 0x4200;
    inner_rec.try_low = 2;
    inner_rec.try_high = 2;
    inner_rec.catch_high = 3;
    EXPECT_EQ(cxr_push(ns, &inner_rec), 1);
    EXPECT_EQ(ns->depth, 2u);

    cxr_prune_stale(ns, 0x6400);
    cxr_slot_release_if_empty(&g_table, ns);
    EXPECT_EQ(ns->depth, 1u);
    EXPECT_EQ(g_table.live, 1u);
    EXPECT_EQ(cxr_top(ns)->object, 0x1111ull);
}

} // namespace

int main()
{
    TestSameFunctionNestedRethrow();
    TestCrossFunctionRethrow();
    TestThrowNewFromCatch();
    TestRethrowCaughtInsideCatchBody();
    TestThreeLevelNestedRethrow();
    TestNoActiveCatchAndSlots();
    TestPushPopCleanup();
    TestStateRangeRules();
    TestLongjmpStalePruning();
    return finish_main("cxxeh_rethrow");
}
