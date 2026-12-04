/*
 * cxxeh_pe — real MSVC C++ exception handling smoke.
 *
 * Freestanding clang-windows-msvc PE (no CRT, entry =
 * mainCRTStartup). Exercises the vcruntime140 C++ EH personality
 * (__CxxFrameHandler3 + _CxxThrowException) wired onto the ntdll
 * two-pass dispatch/unwind engine:
 *
 *   1. throw / catch an `int`            — scalar catch-by-value
 *   2. throw / catch a class by `&`      — type match across the
 *                                          CatchableTypeArray
 *   3. a stack object's destructor must  — in-frame unwind funclet
 *      run while the exception unwinds
 *   4. catch (...)                       — catch-all
 *   5. same-function nested `throw;`     — rethrow never re-enters the
 *                                          catch it is leaving
 *   6. cross-function `throw;`           — inner frame's destructor runs
 *                                          once, after the catch body
 *   7. new throw from a catch body       — enclosing handler takes it
 *   8. `throw;` caught inside the catch  — continuation inside the
 *      body                                running catch funclet
 *
 * Prints `[cxxeh] RESULT PASS` and exits 0 only if all eight hold;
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
 *    once — after the catch body, before the outer handler runs — and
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
    const int ok = int_ok & class_ok & dtor_ok & catch_all_ok & nested_ok & cross_ok & from_catch_ok & in_body_ok;

    if (ok)
    {
        put("[cxxeh] RESULT PASS\n");
        ExitProcess(0);
    }
    put("[cxxeh] RESULT FAIL\n");
    ExitProcess(1);
    return ok ? 0 : 1;
}
