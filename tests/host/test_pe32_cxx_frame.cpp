/*
 * tests/host/test_pe32_cxx_frame.cpp
 *
 * The PE32 (i386) C++ exception personality, duet_cxx_frame32.h, on
 * hand-built FuncInfo / ThrowInfo tables.
 *
 * Each simulated function is a HostFrame: the words an x86 C++ function keeps
 * around its EBP. The saved-esp word holds the jmp_buf to continue at, so
 * "continue after the catch" is a longjmp and a runtime that forgets to put
 * that word back continues at the wrong place, as it would on i386. Catch
 * bodies and cleanup actions are host functions that take the frame's EBP.
 */

#include "host_test_helper.h"

#include <csetjmp>
#include <cstdint>
#include <cstring>
#include <iterator>

#ifndef DUETOS_HOST_TEST
#define DUETOS_HOST_TEST 1
#endif

#include "../../userland/libs/common/duet_cxx_frame32.h"

namespace
{

using namespace duetos_host_test;

/* ---------------------------------------------------------------- frames */

struct HostFrame
{
    duet32_uintptr saved_esp; /* jmp_buf* here */
    DUET32_CXX_REGISTRATION node;
    void* locals[4];
};

constexpr duet32_i32 disp_of(int local)
{
    return static_cast<duet32_i32>(local * static_cast<int>(sizeof(void*)));
}

HostFrame* frame_of(duet32_uintptr ebp)
{
    return reinterpret_cast<HostFrame*>(ebp - offsetof(HostFrame, locals));
}

char g_trace[64];
void note(char c)
{
    const std::size_t n = std::strlen(g_trace);
    if (n + 1 < sizeof(g_trace))
    {
        g_trace[n] = c;
        g_trace[n + 1] = '\0';
    }
}
bool trace_is(const char* want)
{
    if (std::strcmp(g_trace, want) == 0)
        return true;
    std::fprintf(stderr, "trace: got '%s', want '%s'\n", g_trace, want);
    return false;
}

enum Outcome : int
{
    kReturned = 0, /* nothing took control: the call came back */
    kContinued = 1,
    kTerminated = 2,
};

std::jmp_buf* g_on_terminate;
duet32_u32 g_terminate_code;
duet32_uintptr g_resume;

void on_continue(duet32_uintptr target, DUET32_CXX_REGISTRATION* node)
{
    g_resume = target;
    auto* frame = reinterpret_cast<HostFrame*>(reinterpret_cast<duet32_u8*>(node) - offsetof(HostFrame, node));
    std::longjmp(*reinterpret_cast<std::jmp_buf*>(frame->saved_esp), kContinued);
}

void on_terminate(duet32_u32 code)
{
    g_terminate_code = code;
    std::longjmp(*g_on_terminate, kTerminated);
}

/* Records carry 32-bit pointers; give back the host object they came from. */
const void* g_known[16];
std::size_t g_known_count;
void known(const void* p)
{
    if (g_known_count < std::size(g_known))
        g_known[g_known_count++] = p;
}
void* widen(duet32_u32 value)
{
    for (std::size_t i = 0; i < g_known_count; ++i)
        if (static_cast<duet32_u32>(reinterpret_cast<std::uintptr_t>(g_known[i])) == value)
            return const_cast<void*>(g_known[i]);
    return nullptr;
}

void reset()
{
    duet_seh32_host_reset();
    duet_seh32_host_env()->on_terminate = &on_terminate;
    *duet_cxx32_host_env() = DUET32_CXX_HOST_ENV{};
    duet_cxx32_host_env()->on_continue = &on_continue;
    duet_cxx32_host_env()->widen = &widen;
    g_trace[0] = '\0';
    g_terminate_code = 0;
    g_resume = 0;
    g_known_count = 0;
}

void push_frame(HostFrame& f, DUET32_SEH_HANDLER handler, duet32_i32 state)
{
    f = HostFrame{};
    f.node.Reg.Next = duet_seh32_get_chain_head();
    f.node.Reg.Handler = handler;
    f.node.State = state;
    duet_seh32_set_chain_head(&f.node.Reg);
}

/* Run `body` as the code of `f`: a catch in `f` continues here. */
template <class Body> Outcome run_in(HostFrame& f, Body body)
{
    std::jmp_buf here;
    f.saved_esp = reinterpret_cast<duet32_uintptr>(&here);
    const int r = setjmp(here);
    if (r != 0)
        return static_cast<Outcome>(r);
    body();
    return kReturned;
}

/* The same, for a frame at the bottom of the stack: termination ends here. */
template <class Body> Outcome run_top(HostFrame& f, Body body)
{
    std::jmp_buf fatal;
    g_on_terminate = &fatal;
    const int r = setjmp(fatal);
    if (r != 0)
        return static_cast<Outcome>(r);
    return run_in(f, body);
}

/* The compiler's per-function handler thunk. */
template <const DUET32_CXX_FUNC_INFO* Info>
int thunk(DUET32_EXCEPTION_RECORD* rec, void* frame, DUET32_CONTEXT* ctx, void*)
{
    return duet_cxx32_frame_handler(rec, frame, ctx, Info);
}

template <class F> duet32_uintptr fn(F* f)
{
    return reinterpret_cast<duet32_uintptr>(f);
}

/* ---------------------------------------------------------------- types */

struct TypeName
{
    const void* vftable;
    void* spare;
    char name[16];
};
#define TYPE(var, text)                                                                                                \
    const TypeName var##_storage = {nullptr, nullptr, text};                                                           \
    const DUET32_CXX_TYPE_DESCRIPTOR* const var = reinterpret_cast<const DUET32_CXX_TYPE_DESCRIPTOR*>(&var##_storage)

TYPE(kInt, ".H");
TYPE(kIntOtherModule, ".H"); /* same type, another module's descriptor */
TYPE(kChar, ".D");
TYPE(kBase, ".?AUBase@@");
TYPE(kDerived, ".?AUDerived@@");
TYPE(kBasePtr, ".PAUBase@@");
TYPE(kEllipsis, "");

struct Base
{
    int b;
};
struct Pad
{
    int pad;
};
struct Derived : Pad, Base
{
    int d;
};

int g_copies;
int g_most_derived;
void* g_destroyed;
int g_destroy_calls;
void copy_base(void* self, void* from)
{
    ++g_copies;
    std::memcpy(self, from, sizeof(Base));
}
void copy_base_vb(void* self, void* from, int most_derived)
{
    g_most_derived = most_derived;
    copy_base(self, from);
}
void destroy_object(void* self)
{
    note('-');
    g_destroyed = self;
    ++g_destroy_calls;
}

struct TypeArray2
{
    duet32_i32 count;
    const DUET32_CXX_CATCHABLE_TYPE* types[2];
};

const DUET32_CXX_CATCHABLE_TYPE kCtInt = {DUET32_CXX_CT_SIMPLE, kIntOtherModule, 0, -1, 0, 4, 0};
const TypeArray2 kIntTypes = {1, {&kCtInt, nullptr}};
const DUET32_CXX_THROW_INFO kThrowInt = {0, fn(&destroy_object), 0,
                                         reinterpret_cast<const DUET32_CXX_CATCHABLE_TYPE_ARRAY*>(&kIntTypes)};

const DUET32_CXX_CATCHABLE_TYPE kCtDerived = {0, kDerived, 0, -1, 0, sizeof(Derived), 0};
const DUET32_CXX_CATCHABLE_TYPE kCtBase = {0, kBase, 4, -1, 0, sizeof(Base), fn(&copy_base)};
const TypeArray2 kDerivedTypes = {2, {&kCtDerived, &kCtBase}};
const DUET32_CXX_THROW_INFO kThrowDerived = {0, fn(&destroy_object), 0,
                                             reinterpret_cast<const DUET32_CXX_CATCHABLE_TYPE_ARRAY*>(&kDerivedTypes)};

/* ---------------------------------------------------------------- one try */

/* try { state 1 } catch at states 2..3; state 0 is the try itself. */
int cleanup_calls;
duet32_uintptr cleanup(duet32_uintptr ebp)
{
    ++cleanup_calls;
    note(static_cast<char>('A' + frame_of(ebp)->node.State + 1));
    return 0;
}

void* g_caught;
duet32_uintptr catch_body(duet32_uintptr ebp)
{
    note('c');
    g_caught = frame_of(ebp)->locals[1];
    return 0x1111;
}
duet32_uintptr catch_other(duet32_uintptr)
{
    note('?');
    return 0x2222;
}

const DUET32_CXX_UNWIND_ENTRY kOneUnwind[] = {{-1, 0}, {0, fn(&cleanup)}, {-1, 0}, {2, fn(&cleanup)}};

/* The handlers under test are filled in per case. */
DUET32_CXX_HANDLER_TYPE g_handlers[2];
const DUET32_CXX_TRY_BLOCK kOneTry[] = {{0, 1, 3, 2, g_handlers}};
DUET32_CXX_FUNC_INFO g_one = {DUET32_CXX_MAGIC_VC8, 4, kOneUnwind, 1, kOneTry, 0, nullptr, nullptr, DUET32_CXX_FI_EHS};

int g_object_int;
Derived g_object_derived;

Outcome throw_at_one_try(void* object, const DUET32_CXX_THROW_INFO* ti, DUET32_CXX_HANDLER_TYPE first,
                         DUET32_CXX_HANDLER_TYPE second, HostFrame& f)
{
    reset();
    known(object);
    known(ti);
    cleanup_calls = 0;
    g_caught = nullptr;
    g_copies = 0;
    g_most_derived = -1;
    g_destroyed = nullptr;
    g_destroy_calls = 0;
    g_handlers[0] = first;
    g_handlers[1] = second;
    push_frame(f, &thunk<&g_one>, 1);
    return run_top(f, [&] { duet_cxx_throw32(object, ti); });
}

const DUET32_CXX_HANDLER_TYPE kCatchChar = {0, kChar, disp_of(1), fn(&catch_other)};
const DUET32_CXX_HANDLER_TYPE kCatchAll = {0, nullptr, 0, fn(&catch_body)};

void test_int_by_value()
{
    HostFrame f;
    g_object_int = 0x2A;
    const DUET32_CXX_HANDLER_TYPE catch_int = {0, kInt, disp_of(1), fn(&catch_body)};
    EXPECT_EQ(throw_at_one_try(&g_object_int, &kThrowInt, kCatchChar, catch_int, f), kContinued);
    EXPECT_EQ(g_resume, 0x1111u);
    int got = 0;
    std::memcpy(&got, &g_caught, sizeof(got));
    EXPECT_EQ(got, 0x2A);
    /* Try-block destructor, catch body, exception object. */
    EXPECT_TRUE(trace_is("Bc-"));
    EXPECT_EQ(g_destroyed, static_cast<void*>(&g_object_int));
    EXPECT_EQ(f.node.State, 2); /* tryHigh + 1 */
    EXPECT_EQ(duet_seh32_get_chain_head(), &f.node.Reg);
}

void test_base_class()
{
    HostFrame f;
    g_object_derived.b = 7;
    const DUET32_CXX_HANDLER_TYPE by_ref = {DUET32_CXX_HT_REFERENCE, kBase, disp_of(1), fn(&catch_body)};
    EXPECT_EQ(throw_at_one_try(&g_object_derived, &kThrowDerived, kCatchChar, by_ref, f), kContinued);
    EXPECT_EQ(g_caught, static_cast<void*>(static_cast<Base*>(&g_object_derived)));
    EXPECT_EQ(g_copies, 0);

    const DUET32_CXX_HANDLER_TYPE by_value = {0, kBase, disp_of(1), fn(&catch_body)};
    EXPECT_EQ(throw_at_one_try(&g_object_derived, &kThrowDerived, kCatchChar, by_value, f), kContinued);
    int got = 0;
    std::memcpy(&got, &g_caught, sizeof(got));
    EXPECT_EQ(got, 7);
    EXPECT_EQ(g_copies, 1);
}

void test_catch_all()
{
    HostFrame f;
    EXPECT_EQ(throw_at_one_try(&g_object_int, &kThrowInt, kCatchChar, kCatchAll, f), kContinued);
    EXPECT_TRUE(trace_is("Bc-"));
    /* Older compilers name an empty type instead of none. */
    const DUET32_CXX_HANDLER_TYPE empty_name = {0, kEllipsis, 0, fn(&catch_body)};
    EXPECT_EQ(throw_at_one_try(&g_object_int, &kThrowInt, kCatchChar, empty_name, f), kContinued);
}

void test_virtual_base()
{
    /* Object: vbtable pointer, then the virtual base 24 bytes in. */
    struct Object
    {
        const duet32_i32* vbtable;
        int own;
        int pad[3];
        Base base;
    };
    static const duet32_i32 vbtable[] = {0, static_cast<duet32_i32>(offsetof(Object, base))};
    static Object object;
    object.vbtable = vbtable;
    object.base.b = 0x51;
    static const DUET32_CXX_CATCHABLE_TYPE type = {DUET32_CXX_CT_VIRTUAL_BASE, kBase, 0, 0, 4, sizeof(Base),
                                                   fn(&copy_base_vb)};
    static const TypeArray2 types = {1, {&type, nullptr}};
    static const DUET32_CXX_THROW_INFO ti = {0, 0, 0, reinterpret_cast<const DUET32_CXX_CATCHABLE_TYPE_ARRAY*>(&types)};
    HostFrame f;
    const DUET32_CXX_HANDLER_TYPE by_value = {0, kBase, disp_of(1), fn(&catch_body)};
    EXPECT_EQ(throw_at_one_try(&object, &ti, kCatchChar, by_value, f), kContinued);
    int got = 0;
    std::memcpy(&got, &g_caught, sizeof(got));
    EXPECT_EQ(got, 0x51);
    EXPECT_EQ(g_most_derived, 1);
}

void test_pointer()
{
    static Derived target;
    static Derived* thrown;
    thrown = &target;
    static const DUET32_CXX_CATCHABLE_TYPE type = {DUET32_CXX_CT_SIMPLE, kBasePtr, 4, -1, 0, sizeof(void*), 0};
    static const TypeArray2 types = {1, {&type, nullptr}};
    static const DUET32_CXX_THROW_INFO to_const = {DUET32_CXX_CONST, 0, 0,
                                                   reinterpret_cast<const DUET32_CXX_CATCHABLE_TYPE_ARRAY*>(&types)};
    HostFrame f;
    /* catch (Base*) must not take a thrown const Derived*. */
    const DUET32_CXX_HANDLER_TYPE plain = {0, kBasePtr, disp_of(1), fn(&catch_other)};
    const DUET32_CXX_HANDLER_TYPE keeps_const = {DUET32_CXX_CONST, kBasePtr, disp_of(1), fn(&catch_body)};
    EXPECT_EQ(throw_at_one_try(&thrown, &to_const, plain, keeps_const, f), kContinued);
    EXPECT_TRUE(trace_is("Bc"));
    EXPECT_EQ(g_caught, static_cast<void*>(static_cast<Base*>(&target)));
}

void test_by_reference_only_type()
{
    static const DUET32_CXX_CATCHABLE_TYPE type = {DUET32_CXX_CT_BY_REF_ONLY, kBase, 0, -1, 0, sizeof(Base), 0};
    static const TypeArray2 types = {1, {&type, nullptr}};
    static const DUET32_CXX_THROW_INFO ti = {0, 0, 0, reinterpret_cast<const DUET32_CXX_CATCHABLE_TYPE_ARRAY*>(&types)};
    HostFrame f;
    const DUET32_CXX_HANDLER_TYPE by_value = {0, kBase, disp_of(1), fn(&catch_other)};
    const DUET32_CXX_HANDLER_TYPE by_ref = {DUET32_CXX_HT_REFERENCE, kBase, disp_of(1), fn(&catch_body)};
    EXPECT_EQ(throw_at_one_try(&g_object_derived, &ti, by_value, by_ref, f), kContinued);
    EXPECT_TRUE(trace_is("Bc"));
}

/* ---------------------------------------------------------------- no match */

void test_unhandled()
{
    HostFrame f;
    EXPECT_EQ(throw_at_one_try(&g_object_int, &kThrowInt, kCatchChar, kCatchChar, f), kTerminated);
    EXPECT_EQ(g_terminate_code, DUET32_CXX_EXCEPTION_CODE);
    EXPECT_TRUE(trace_is("")); /* the search runs nothing */

    /* Outside the try block's states. */
    reset();
    known(&g_object_int);
    known(&kThrowInt);
    g_handlers[0] = kCatchAll;
    push_frame(f, &thunk<&g_one>, -1);
    EXPECT_EQ(run_top(f, [] { duet_cxx_throw32(&g_object_int, &kThrowInt); }), kTerminated);
    EXPECT_EQ(g_terminate_code, DUET32_CXX_EXCEPTION_CODE);
}

void test_noexcept_function()
{
    HostFrame f;
    g_one.EhFlags = DUET32_CXX_FI_EHS | DUET32_CXX_FI_EHNOEXCEPT;
    EXPECT_EQ(throw_at_one_try(&g_object_int, &kThrowInt, kCatchChar, kCatchChar, f), kTerminated);
    EXPECT_EQ(g_terminate_code, DUET32_CXX_TERMINATE_CODE);
    EXPECT_EQ(throw_at_one_try(&g_object_int, &kThrowInt, kCatchChar, kCatchAll, f), kContinued);
    g_one.EhFlags = DUET32_CXX_FI_EHS;
}

Outcome raise_foreign(duet32_u32 code, duet32_i32 eh_flags, duet32_u32 adjectives, HostFrame& f)
{
    reset();
    g_one.EhFlags = eh_flags;
    g_handlers[0] = kCatchAll;
    g_handlers[0].Adjectives = adjectives;
    g_handlers[1] = kCatchChar;
    push_frame(f, &thunk<&g_one>, 1);
    static DUET32_EXCEPTION_RECORD rec;
    static DUET32_CONTEXT ctx;
    rec = DUET32_EXCEPTION_RECORD{};
    rec.ExceptionCode = code;
    const Outcome r = run_top(f, [] { (void)duet_seh32_dispatch(&rec, &ctx); });
    g_one.EhFlags = DUET32_CXX_FI_EHS;
    return r;
}

void test_foreign_exceptions()
{
    HostFrame f;
    EXPECT_EQ(raise_foreign(0xC0000005u, 0, 0, f), kContinued); /* /EHa */
    EXPECT_TRUE(trace_is("Bc"));
    EXPECT_EQ(raise_foreign(0xC0000005u, DUET32_CXX_FI_EHS, 0, f), kReturned);
    EXPECT_EQ(raise_foreign(0xC0000005u, 0, DUET32_CXX_HT_STD_DOTDOT, f), kReturned);
    EXPECT_EQ(raise_foreign(DUET32_CXX_STATUS_BREAKPOINT, 0, 0, f), kReturned);
}

/* ---------------------------------------------------------------- nesting */

/*
 * outer()
 *   try {                                      states 0..4   catch 5..6
 *     inner():  one local, no try
 *   } catch (...) { ... }
 *
 * twice()
 *   try {                                                    state 0
 *     Local (1)
 *     try { Local (3) }                                      state 2..3
 *     catch (...) {                                          state 4..7
 *       Local (5)
 *       try { } catch (...) { }                              6, 7
 *     }
 *   } catch (...) { }                                        8
 */
extern const DUET32_CXX_FUNC_INFO kInner;
extern const DUET32_CXX_FUNC_INFO kTwice;

const DUET32_CXX_UNWIND_ENTRY kInnerUnwind[] = {{-1, fn(&cleanup)}, {0, fn(&cleanup)}};
const DUET32_CXX_FUNC_INFO kInner = {DUET32_CXX_MAGIC_VC8, 2, kInnerUnwind, 0, nullptr, 0, nullptr, nullptr,
                                     DUET32_CXX_FI_EHS};

using Body = void (*)(HostFrame&);
Body g_middle_body;
int g_middle_entries;

duet32_uintptr middle_catch(duet32_uintptr ebp)
{
    HostFrame* f = frame_of(ebp);
    note('m');
    ++g_middle_entries;
    f->node.State = 5;
    if (g_middle_body)
        g_middle_body(*f);
    f->node.State = 4;
    return 0x3333;
}
duet32_uintptr innermost_catch(duet32_uintptr)
{
    note('i');
    return 0x4444;
}
duet32_uintptr outer_catch(duet32_uintptr)
{
    note('o');
    return 0x5555;
}

const DUET32_CXX_UNWIND_ENTRY kTwiceUnwind[] = {
    {-1, 0},           /* 0 outer try */
    {0, fn(&cleanup)}, /* 1 */
    {1, 0},            /* 2 middle try */
    {2, fn(&cleanup)}, /* 3 */
    {1, 0},            /* 4 middle catch */
    {4, fn(&cleanup)}, /* 5 */
    {5, 0},            /* 6 innermost try */
    {5, 0},            /* 7 innermost catch */
    {-1, 0},           /* 8 outer catch */
};
const DUET32_CXX_HANDLER_TYPE kInnermostHandlers[] = {{0, nullptr, 0, fn(&innermost_catch)}};
const DUET32_CXX_HANDLER_TYPE kMiddleHandlers[] = {{0, nullptr, 0, fn(&middle_catch)}};
const DUET32_CXX_HANDLER_TYPE kOuterHandlers[] = {{0, nullptr, 0, fn(&outer_catch)}};
const DUET32_CXX_TRY_BLOCK kTwiceTries[] = {
    {6, 6, 7, 1, kInnermostHandlers},
    {2, 3, 7, 1, kMiddleHandlers},
    {0, 7, 8, 1, kOuterHandlers},
};
const DUET32_CXX_FUNC_INFO kTwice = {DUET32_CXX_MAGIC_VC8, 9, kTwiceUnwind, 3, kTwiceTries, 0, nullptr, nullptr,
                                     DUET32_CXX_FI_EHS};

int g_first;
int g_second;

Outcome run_twice(HostFrame& f, Body middle_body)
{
    reset();
    known(&g_first);
    known(&g_second);
    known(&kThrowInt);
    g_destroy_calls = 0;
    g_middle_entries = 0;
    g_middle_body = middle_body;
    push_frame(f, &thunk<&kTwice>, 3);
    return run_top(f, [] { duet_cxx_throw32(&g_first, &kThrowInt); });
}

void test_crossed_frame_destructors()
{
    reset();
    known(&g_first);
    known(&kThrowInt);
    g_middle_body = nullptr;
    HostFrame outer;
    HostFrame inner;
    push_frame(outer, &thunk<&kTwice>, 3);
    push_frame(inner, &thunk<&kInner>, 1);
    EXPECT_EQ(run_top(outer, [] { duet_cxx_throw32(&g_first, &kThrowInt); }), kContinued);
    EXPECT_EQ(g_resume, 0x3333u);
    /* inner's two locals (states 1, 0), the try's local (3), catch, object */
    EXPECT_TRUE(trace_is("BADm-"));
    EXPECT_EQ(duet_seh32_get_chain_head(), &outer.node.Reg);
}

void test_rethrow()
{
    HostFrame f;
    EXPECT_EQ(run_twice(f, [](HostFrame&) { duet_cxx32_rethrow(); }), kContinued);
    EXPECT_EQ(g_resume, 0x5555u);
    EXPECT_EQ(g_middle_entries, 1); /* never back into the catch it leaves */
    /* try local (3), middle catch, its local (5), local 1, outer catch; the
     * object lives until the outer catch is done. */
    EXPECT_TRUE(trace_is("DmFBo-"));
    EXPECT_EQ(g_destroy_calls, 1);
}

void test_new_throw_from_catch()
{
    HostFrame f;
    EXPECT_EQ(run_twice(f, [](HostFrame&) { duet_cxx_throw32(&g_second, &kThrowInt); }), kContinued);
    EXPECT_EQ(g_resume, 0x5555u);
    EXPECT_TRUE(trace_is("Dm-FBo-")); /* the old object first, the new one last */
    EXPECT_EQ(g_destroyed, static_cast<void*>(&g_second));
}

/* The catch body's own try block, on the catch body's own stack. */
void throw_and_catch_inside(HostFrame& f)
{
    f.node.State = 6;
    DUET32_SEH_REGISTRATION* const head = duet_seh32_get_chain_head();
    void* const object = duet_cxx32_current_catch() ? duet_cxx32_current_catch()->Object : nullptr;
    EXPECT_EQ(object, static_cast<void*>(&g_first));
    EXPECT_EQ(run_in(f, [] { duet_cxx32_rethrow(); }), kContinued);
    EXPECT_EQ(g_resume, 0x4444u);
    /* Still inside the middle catch. */
    EXPECT_EQ(duet_seh32_get_chain_head(), head);
    EXPECT_TRUE(duet_cxx32_current_catch() != nullptr);
    EXPECT_EQ(g_destroy_calls, 0);
    note('r');
}

void test_rethrow_caught_inside_the_catch()
{
    HostFrame f;
    EXPECT_EQ(run_twice(f, &throw_and_catch_inside), kContinued);
    EXPECT_EQ(g_resume, 0x3333u);
    EXPECT_TRUE(trace_is("Dmir-"));
    EXPECT_EQ(g_destroy_calls, 1);
    EXPECT_EQ(duet_seh32_get_chain_head(), &f.node.Reg);
    EXPECT_TRUE(duet_cxx32_current_catch() == nullptr);
}

/* ... and leaving after that must reach the function's own stack again. */
void test_leave_after_nested_catch()
{
    HostFrame f;
    EXPECT_EQ(run_twice(f,
                        [](HostFrame& frame)
                        {
                            throw_and_catch_inside(frame);
                            frame.node.State = 5;
                            duet_cxx_throw32(&g_second, &kThrowInt);
                        }),
              kContinued);
    EXPECT_EQ(g_resume, 0x5555u);
    EXPECT_TRUE(trace_is("Dmir-FBo-"));
}

void test_rethrow_without_a_catch()
{
    HostFrame f;
    reset();
    push_frame(f, &thunk<&kTwice>, 3);
    EXPECT_EQ(run_top(f, [] { duet_cxx32_rethrow(); }), kTerminated);
    EXPECT_EQ(g_terminate_code, DUET32_CXX_TERMINATE_CODE);
}

/* `throw;` from a module with its own C++ runtime carries no parameters. */
void test_rethrow_from_another_runtime()
{
    HostFrame f;
    EXPECT_EQ(run_twice(f,
                        [](HostFrame&)
                        {
                            DUET32_EXCEPTION_RECORD rec{};
                            DUET32_CONTEXT ctx{};
                            rec.ExceptionCode = DUET32_CXX_EXCEPTION_CODE;
                            rec.NumberParameters = 3;
                            rec.ExceptionInformation[0] = DUET32_CXX_EH_MAGIC;
                            (void)duet_seh32_dispatch(&rec, &ctx);
                        }),
              kContinued);
    EXPECT_TRUE(trace_is("DmFBo-"));
    EXPECT_EQ(g_destroy_calls, 1);
}

/* ---------------------------------------------------------------- unwinding */

int g_uncaught;
duet32_uintptr counting_cleanup(duet32_uintptr)
{
    g_uncaught = duet_cxx32_uncaught_exceptions();
    return 0;
}
duet32_uintptr throwing_cleanup(duet32_uintptr)
{
    duet_cxx_throw32(&g_second, &kThrowInt);
    return 0;
}
duet32_uintptr self_catching_cleanup(duet32_uintptr)
{
    HostFrame f;
    push_frame(f, &thunk<&kTwice>, 3);
    EXPECT_EQ(run_in(f, [] { duet_cxx_throw32(&g_second, &kThrowInt); }), kContinued);
    duet_seh32_set_chain_head(f.node.Reg.Next);
    return 0;
}

DUET32_CXX_UNWIND_ENTRY g_special_unwind[2];
const DUET32_CXX_FUNC_INFO kSpecial = {DUET32_CXX_MAGIC_VC8, 2, g_special_unwind, 0, nullptr, 0, nullptr, nullptr,
                                       DUET32_CXX_FI_EHS};

Outcome unwind_through(duet32_i32 to_state, duet32_uintptr action, duet32_i32 state)
{
    reset();
    known(&g_first);
    known(&g_second);
    known(&kThrowInt);
    g_middle_body = nullptr;
    g_uncaught = -1;
    cleanup_calls = 0;
    g_special_unwind[0] = {-1, 0};
    g_special_unwind[1] = {to_state, action};
    static HostFrame outer;
    static HostFrame special;
    push_frame(outer, &thunk<&kTwice>, 3);
    push_frame(special, &thunk<&kSpecial>, state);
    return run_top(outer, [] { duet_cxx_throw32(&g_first, &kThrowInt); });
}

void test_destructors_during_unwind()
{
    EXPECT_EQ(unwind_through(0, fn(&counting_cleanup), 1), kContinued);
    EXPECT_EQ(g_uncaught, 1);
    EXPECT_EQ(duet_cxx32_uncaught_exceptions(), 0);

    /* An exception that stays inside the destructor is fine ... */
    EXPECT_EQ(unwind_through(0, fn(&self_catching_cleanup), 1), kContinued);
    EXPECT_TRUE(trace_is("Dm-Dm-"));
    /* ... one that would leave it is std::terminate. */
    EXPECT_EQ(unwind_through(0, fn(&throwing_cleanup), 1), kTerminated);
    EXPECT_EQ(g_terminate_code, DUET32_CXX_TERMINATE_CODE);
}

void test_state_encoding_and_damaged_maps()
{
    /* Small functions store only the low byte of the state. */
    EXPECT_EQ(unwind_through(0, fn(&cleanup), 0x5A5A5A01), kContinued);
    EXPECT_EQ(cleanup_calls, 2); /* this one and the outer try's local */

    /* A map that loops must not run the destructor forever. */
    EXPECT_EQ(unwind_through(1, fn(&cleanup), 1), kContinued);
    EXPECT_EQ(cleanup_calls, 3);

    /* A state past the end of the map reads nothing. */
    EXPECT_EQ(unwind_through(0, fn(&cleanup), 9), kTerminated);
    EXPECT_EQ(cleanup_calls, 0);
}

void test_unknown_tables_are_left_alone()
{
    HostFrame f;
    g_one.Magic = 0x12345678u;
    EXPECT_EQ(throw_at_one_try(&g_object_int, &kThrowInt, kCatchAll, kCatchAll, f), kTerminated);
    EXPECT_EQ(g_terminate_code, DUET32_CXX_EXCEPTION_CODE);
    g_one.Magic = DUET32_CXX_MAGIC_VC6; /* no EHFlags field */
    EXPECT_EQ(throw_at_one_try(&g_object_int, &kThrowInt, kCatchAll, kCatchAll, f), kContinued);
    g_one.Magic = DUET32_CXX_MAGIC_VC8;
}

} // namespace

int main()
{
    test_int_by_value();
    test_base_class();
    test_catch_all();
    test_virtual_base();
    test_pointer();
    test_by_reference_only_type();
    test_unhandled();
    test_noexcept_function();
    test_foreign_exceptions();
    test_crossed_frame_destructors();
    test_rethrow();
    test_new_throw_from_catch();
    test_rethrow_caught_inside_the_catch();
    test_leave_after_nested_catch();
    test_rethrow_without_a_catch();
    test_rethrow_from_another_runtime();
    test_destructors_during_unwind();
    test_state_encoding_and_damaged_maps();
    test_unknown_tables_are_left_alone();
    return finish_main("pe32_cxx_frame");
}
