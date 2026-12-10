/*
 * cxxeh_pe - real MSVC C++ exception handling smoke.
 *
 * Freestanding clang-windows-msvc PE (no CRT, entry =
 * mainCRTStartup). Exercises the vcruntime140 C++ EH personality
 * (__CxxFrameHandler3 + _CxxThrowException) wired onto the ntdll
 * two-pass dispatch/unwind engine:
 *
 *   1. throw / catch an `int`            - scalar catch-by-value
 *   2. throw / catch a class by `&`      - type match across the
 *                                          CatchableTypeArray
 *   3. a stack object's destructor must  - in-frame unwind funclet
 *      run while the exception unwinds
 *   4. catch (...)                       - catch-all
 *   5. same-function nested `throw;`     - rethrow never re-enters the
 *                                          catch it is leaving
 *   6. cross-function `throw;`           - inner frame's destructor runs
 *                                          once, after the catch body
 *   7. new throw from a catch body       - enclosing handler takes it
 *   8. `throw;` caught inside the catch  - continuation inside the
 *      body                                running catch funclet
 *   9. thrown-object destructor runs once, after the catch body
 *  10. `throw;` hands the object on (destroyed once, by the last catch)
 *  11. a throw leaving a catch destroys the old object first
 *  12. a thrown Derived* caught as Base2* (multiple inheritance) is
 *      the Base2 sub-object pointer (MSVC __BuildCatchObjectHelper
 *      __AdjustPointer on pointer-sized simple types)
 *
 * Prints `[cxxeh] RESULT PASS` and exits 0 only if all twelve hold;
 * any miss prints FAIL and exits 1.
 */

typedef unsigned long DWORD;
typedef int BOOL;
typedef void* HANDLE;

extern "C"
{
    __declspec(dllimport) HANDLE __stdcall GetStdHandle(DWORD nStdHandle);
    __declspec(dllimport) BOOL __stdcall WriteConsoleA(HANDLE h, const void* buf, DWORD len, DWORD* written,
                                                       void* resv);
    __declspec(dllimport) void __stdcall ExitProcess(unsigned int code);
}

static void put(const char* s)
{
    DWORD n = 0;
    const char* p = s;
    while (*p)
        ++p;
    WriteConsoleA(GetStdHandle((DWORD)-11), s, (DWORD)(p - s), &n, 0);
}

struct Oops
{
    int code;
};

static int g_dtor_ran = 0;

struct Guard
{
    ~Guard() { g_dtor_ran = 1; }
};

static int test_int_throw()
{
    try
    {
        throw 0x2A;
    }
    catch (int v)
    {
        return v == 0x2A ? 1 : 0;
    }
    return 0;
}

static int test_class_throw()
{
    try
    {
        Oops o;
        o.code = 7;
        throw o;
    }
    catch (Oops& e)
    {
        return e.code == 7 ? 1 : 0;
    }
    catch (...)
    {
        return 0;
    }
}

static int throws_through_dtor()
{
    Guard g; /* dtor must fire as the exception unwinds this frame */
    throw 1;
    (void)g;
    return 0;
}

static int test_unwind_dtor()
{
    g_dtor_ran = 0;
    try
    {
        throws_through_dtor();
    }
    catch (int)
    {
        return g_dtor_ran == 1 ? 1 : 0;
    }
    return 0;
}

static int test_catch_all()
{
    try
    {
        throw 3.14;
    }
    catch (...)
    {
        return 1;
    }
    return 0;
}

/* 5. Same-function nested rethrow: the inner catch(...) re-raises with a
 *    bare `throw;` (= _CxxThrowException(NULL, NULL)). The re-raise walk
 *    comes back to THIS frame with ControlPc still inside the inner try;
 *    only the enclosing try may take it, never the inner catch again. */
static int g_inner_catch_runs = 0;

static int test_nested_rethrow()
{
    g_inner_catch_runs = 0;
    try
    {
        try
        {
            throw 0x55;
        }
        catch (...)
        {
            ++g_inner_catch_runs;
            throw;
        }
    }
    catch (int v)
    {
        return (v == 0x55 && g_inner_catch_runs == 1) ? 1 : 0;
    }
    return 0;
}

/* 6. Cross-function rethrow with destructor unwind: the rethrow leaves
 *    rethrow_inner() entirely, so its Guard must be destroyed exactly
 *    once - after the catch body, before the outer handler runs - and
 *    the outer catch must see the ORIGINAL object. */
static int g_cross_dtor_runs = 0;
static int g_cross_dtor_before_catch = 0;

struct CrossGuard
{
    ~CrossGuard() { ++g_cross_dtor_runs; }
};

static void rethrow_inner()
{
    CrossGuard g;
    try
    {
        throw 0x66;
    }
    catch (int v)
    {
        /* The guard is still alive inside the catch body. */
        if (v == 0x66 && g_cross_dtor_runs == 0)
            g_cross_dtor_before_catch = 1;
        throw;
    }
    (void)g;
}

static int test_cross_function_rethrow()
{
    g_cross_dtor_runs = 0;
    g_cross_dtor_before_catch = 0;
    try
    {
        rethrow_inner();
    }
    catch (int v)
    {
        return (v == 0x66 && g_cross_dtor_runs == 1 && g_cross_dtor_before_catch == 1) ? 1 : 0;
    }
    return 0;
}

/* 7. A NEW exception thrown from inside a catch body, same function:
 *    the enclosing catch(Oops&) takes it; the inner catch(int) must not
 *    be re-entered. */
static int g_throw_from_catch_runs = 0;

static int test_throw_from_catch()
{
    g_throw_from_catch_runs = 0;
    try
    {
        try
        {
            throw 0x77;
        }
        catch (int v)
        {
            ++g_throw_from_catch_runs;
            Oops o;
            o.code = v + 1;
            throw o;
        }
    }
    catch (Oops& e)
    {
        return (e.code == 0x78 && g_throw_from_catch_runs == 1) ? 1 : 0;
    }
    catch (...)
    {
        return 0;
    }
    return 0;
}

/* 8. Rethrow caught INSIDE the catch body: the handler is a try nested
 *    in the running catch funclet, so control must continue inside that
 *    funclet (its own register context) and the outer catch then
 *    finishes normally. */
static int test_rethrow_caught_in_catch_body()
{
    int stage = 0;
    try
    {
        throw 0x88;
    }
    catch (int a)
    {
        try
        {
            throw;
        }
        catch (int b)
        {
            stage = (a == 0x88 && b == 0x88) ? 1 : 0;
        }
        if (stage == 1)
            stage = 2;
    }
    return stage == 2 ? 1 : 0;
}

/* 9. The runtime owns the thrown object: its destructor (ThrowInfo
 *    pmfnUnwind) must run exactly once, AFTER the catch body (the
 *    reference is still live inside it), before the continuation. */
static int g_tracked_live = 0;
static int g_tracked_dtors = 0;

struct Tracked
{
    int code;
    explicit Tracked(int c) : code(c) { ++g_tracked_live; }
    Tracked(const Tracked& o) : code(o.code) { ++g_tracked_live; }
    ~Tracked()
    {
        --g_tracked_live;
        ++g_tracked_dtors;
    }
};

static int test_exception_object_dtor()
{
    g_tracked_live = 0;
    g_tracked_dtors = 0;
    int seen_in_catch = -1;
    try
    {
        throw Tracked(0x91);
    }
    catch (Tracked& t)
    {
        /* Still alive while the handler runs. */
        seen_in_catch = (t.code == 0x91 && g_tracked_live == 1) ? 1 : 0;
    }
    return (seen_in_catch == 1 && g_tracked_live == 0) ? 1 : 0;
}

/* 10. `throw;` hands the object on: the inner catch's exit must not
 *     destroy it; the outer catch sees it alive and destroys it once. */
static int test_rethrow_object_dtor_once()
{
    g_tracked_live = 0;
    g_tracked_dtors = 0;
    int outer_ok = 0;
    try
    {
        try
        {
            throw Tracked(0xA1);
        }
        catch (Tracked&)
        {
            throw;
        }
    }
    catch (Tracked& t)
    {
        outer_ok = (t.code == 0xA1 && g_tracked_live == 1 && g_tracked_dtors == 0) ? 1 : 0;
    }
    return (outer_ok == 1 && g_tracked_live == 0) ? 1 : 0;
}

/* 11. A new exception leaving a catch body ends that catch: the OLD
 *     object is destroyed before the new handler's body runs, and the
 *     new one after it. A by-value catch's copy is destroyed by the
 *     catch itself, so every construction is matched by one destructor. */
static int test_throw_from_catch_object_order()
{
    g_tracked_live = 0;
    g_tracked_dtors = 0;
    int order_ok = 0;
    try
    {
        try
        {
            throw Tracked(0xB1);
        }
        catch (Tracked old_copy)
        {
            (void)old_copy;
            throw Tracked(0xB2);
        }
    }
    catch (Tracked& t)
    {
        /* Only the new object is alive: the old one and the by-value copy
         * died while the unwind left the inner catch. */
        order_ok = (t.code == 0xB2 && g_tracked_live == 1) ? 1 : 0;
    }
    return (order_ok == 1 && g_tracked_live == 0) ? 1 : 0;
}

/* 12. Pointer catch base adjustment: Base2 lives at a non-zero offset
 *     inside PtrDerived, so catch(PtrBase2*) must receive the adjusted
 *     pointer, and catch(PtrBase1*) the unadjusted one. */
struct PtrBase1
{
    int a;
};
struct PtrBase2
{
    int b;
};
struct PtrDerived : PtrBase1, PtrBase2
{
    int c;
};
static PtrDerived g_ptr_derived;

static int test_pointer_base_adjust()
{
    g_ptr_derived.a = 0x1A;
    g_ptr_derived.b = 0x2B;
    g_ptr_derived.c = 0x3C;
    int ok2 = 0;
    int ok1 = 0;
    try
    {
        throw &g_ptr_derived;
    }
    catch (PtrBase2* p)
    {
        ok2 = (p == static_cast<PtrBase2*>(&g_ptr_derived) && p->b == 0x2B) ? 1 : 0;
    }
    catch (...)
    {
    }
    try
    {
        throw &g_ptr_derived;
    }
    catch (PtrBase1* p)
    {
        ok1 = (p == static_cast<PtrBase1*>(&g_ptr_derived) && p->a == 0x1A) ? 1 : 0;
    }
    catch (...)
    {
    }
    return ok1 & ok2;
}

extern "C" int mainCRTStartup(void)
{
    const int int_ok = test_int_throw();
    put(int_ok ? "[cxxeh] int-catch: PASS\n" : "[cxxeh] int-catch: FAIL\n");
    const int class_ok = test_class_throw();
    put(class_ok ? "[cxxeh] class-ref-catch: PASS\n" : "[cxxeh] class-ref-catch: FAIL\n");
    const int dtor_ok = test_unwind_dtor();
    put(dtor_ok ? "[cxxeh] destructor-unwind: PASS\n" : "[cxxeh] destructor-unwind: FAIL\n");
    const int catch_all_ok = test_catch_all();
    put(catch_all_ok ? "[cxxeh] catch-all: PASS\n" : "[cxxeh] catch-all: FAIL\n");
    const int nested_ok = test_nested_rethrow();
    put(nested_ok ? "[cxxeh] nested-rethrow: PASS\n" : "[cxxeh] nested-rethrow: FAIL\n");
    const int cross_ok = test_cross_function_rethrow();
    put(cross_ok ? "[cxxeh] cross-function-rethrow: PASS\n" : "[cxxeh] cross-function-rethrow: FAIL\n");
    const int from_catch_ok = test_throw_from_catch();
    put(from_catch_ok ? "[cxxeh] throw-from-catch: PASS\n" : "[cxxeh] throw-from-catch: FAIL\n");
    const int in_body_ok = test_rethrow_caught_in_catch_body();
    put(in_body_ok ? "[cxxeh] rethrow-caught-in-catch: PASS\n" : "[cxxeh] rethrow-caught-in-catch: FAIL\n");
    const int obj_dtor_ok = test_exception_object_dtor();
    put(obj_dtor_ok ? "[cxxeh] exception-object-dtor: PASS\n" : "[cxxeh] exception-object-dtor: FAIL\n");
    const int rethrow_obj_ok = test_rethrow_object_dtor_once();
    put(rethrow_obj_ok ? "[cxxeh] rethrow-object-dtor-once: PASS\n" : "[cxxeh] rethrow-object-dtor-once: FAIL\n");
    const int order_obj_ok = test_throw_from_catch_object_order();
    put(order_obj_ok ? "[cxxeh] throw-from-catch-object-order: PASS\n"
                     : "[cxxeh] throw-from-catch-object-order: FAIL\n");
    const int ptr_adjust_ok = test_pointer_base_adjust();
    put(ptr_adjust_ok ? "[cxxeh] pointer-base-adjust: PASS\n" : "[cxxeh] pointer-base-adjust: FAIL\n");
    const int ok = int_ok & class_ok & dtor_ok & catch_all_ok & nested_ok & cross_ok & from_catch_ok & in_body_ok &
                   obj_dtor_ok & rethrow_obj_ok & order_obj_ok & ptr_adjust_ok;

    if (ok)
    {
        put("[cxxeh] RESULT PASS\n");
        ExitProcess(0);
    }
    put("[cxxeh] RESULT FAIL\n");
    ExitProcess(1);
    return ok ? 0 : 1;
}
