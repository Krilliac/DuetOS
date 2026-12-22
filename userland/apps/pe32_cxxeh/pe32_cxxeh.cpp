/*
 * pe32_cxxeh - C++ exceptions in a 32-bit (i386) Windows program.
 *
 * Freestanding clang i686-pc-windows-msvc PE (no CRT, entry =
 * mainCRTStartup) on DuetOS's kernel32 and vcruntime140. The x86 counterpart
 * of cxxeh_pe: __CxxFrameHandler3 finds the frames on the fs:[0] chain and
 * the state in the registration node, where x64 uses unwind tables.
 *
 * Every expected value and the order strings were checked against Windows
 * 11's own 32-bit vcruntime140.dll, with this file built by MSVC 19.44
 * (/O2 and /Od) and by clang.
 *
 * Prints one `[pe32_cxxeh] <case>: PASS` line per case, then
 * `[pe32_cxxeh] RESULT PASS`, and exits 0; a miss prints FAIL and exits 1.
 */

typedef unsigned long DWORD;
typedef int BOOL;
typedef void* HANDLE;

extern "C"
{
    __declspec(dllimport) HANDLE __stdcall GetStdHandle(DWORD nStdHandle);
    __declspec(dllimport) BOOL __stdcall WriteFile(HANDLE h, const void* buf, DWORD len, DWORD* written,
                                                   void* overlapped);
    __declspec(dllimport) void __stdcall ExitProcess(unsigned int code);
    __declspec(dllimport) int __cdecl __uncaught_exceptions(void);
    __declspec(dllimport) void** __cdecl __current_exception(void);
}

/* Type descriptors point at type_info's vtable, which the CRT's static part
 * provides. Nothing here calls through it. */
extern "C" const void* const g_type_info_vftable[1] = {0};
#pragma comment(linker, "/alternatename:??_7type_info@@6B@=_g_type_info_vftable")

#define NOINLINE __declspec(noinline)

namespace
{

/* One write per line: other programs print to the same console. */
NOINLINE void put_line(const char* a, const char* b = "", const char* c = "")
{
    char line[96];
    DWORD n = 0;
    const char* const parts[] = {a, b, c, "\n"};
    for (const char* p : parts)
    {
        while (*p && n < sizeof(line))
            line[n++] = *p++;
    }
    DWORD written = 0;
    WriteFile(GetStdHandle((DWORD)-11), line, n, &written, 0);
}

/* What happened, one character per event. */
char g_trace[64];
unsigned g_trace_len;

NOINLINE void note(char c)
{
    if (g_trace_len + 1u < sizeof(g_trace))
        g_trace[g_trace_len++] = c;
    g_trace[g_trace_len] = '\0';
}

NOINLINE bool trace_is(const char* want)
{
    const char* a = g_trace;
    while (*a && *a == *want)
    {
        ++a;
        ++want;
    }
    return *a == *want;
}

void trace_reset()
{
    g_trace_len = 0u;
    g_trace[0] = '\0';
}

/* A stack object: 'x' when built, 'X' when destroyed. */
struct Local
{
    char name;
    explicit Local(char c) : name(c) { note(c); }
    ~Local() { note((char)(name - 'a' + 'A')); }
};

/* A thrown object: '+' for every construction, '-' for every destruction. */
struct Thrown
{
    int code;
    explicit Thrown(int c) : code(c) { note('+'); }
    Thrown(const Thrown& o) : code(o.code) { note('+'); }
    ~Thrown() { note('-'); }
};

struct Plain
{
    int code;
};

NOINLINE void throw_int(int v)
{
    throw v;
}

NOINLINE void throw_thrown(int v)
{
    throw Thrown(v);
}

/* ------------------------------------------------------------------ */

NOINLINE bool test_int()
{
    volatile int before = 0x1234;
    int got = 0;
    try
    {
        throw_int(0x2A);
        got = -1;
    }
    catch (char)
    {
        got = -2;
    }
    catch (int v)
    {
        got = v;
    }
    return got == 0x2A && before == 0x1234;
}

NOINLINE bool test_same_function()
{
    int got = 0;
    try
    {
        throw 7;
    }
    catch (int v)
    {
        got = v;
    }
    /* The registration node must still be good for a second throw. */
    try
    {
        throw 8;
    }
    catch (int v)
    {
        got = got * 10 + v;
    }
    return got == 78;
}

NOINLINE bool test_class_ref()
{
    try
    {
        Plain p;
        p.code = 7;
        throw p;
    }
    catch (int)
    {
        return false;
    }
    catch (const Plain& e)
    {
        return e.code == 7;
    }
    return false;
}

NOINLINE bool test_catch_all()
{
    int got = 0;
    try
    {
        throw 3ll;
    }
    catch (int)
    {
        got = 1;
    }
    catch (...)
    {
        got = 2;
    }
    return got == 2;
}

/* Base classes: by reference and by value, at a non-zero offset, and through
 * a virtual base. */
struct Left
{
    int left;
};
struct Right
{
    int right;
};
struct Both : Left, Right
{
    int own;
};
struct Shared
{
    int shared;
    Shared() : shared(0x51) {}
    Shared(const Shared& o) : shared(o.shared + 1) {}
};
struct Diamond : virtual Shared
{
    int own;
    Diamond() : own(0x52) {}
};

NOINLINE bool test_base_class()
{
    Both b;
    b.left = 1;
    b.right = 2;
    b.own = 3;
    int got = 0;
    try
    {
        throw b;
    }
    catch (Right& r)
    {
        got = r.right;
    }
    try
    {
        throw b;
    }
    catch (Right r)
    {
        got = got * 10 + r.right;
    }
    return got == 22;
}

NOINLINE bool test_virtual_base()
{
    int by_ref = 0;
    int by_value = 0;
    int whole = 0;
    try
    {
        throw Diamond();
    }
    catch (Shared& s)
    {
        by_ref = s.shared;
    }
    try
    {
        throw Diamond();
    }
    catch (Shared s) /* one copy: the constructor adds 1 */
    {
        by_value = s.shared;
    }
    try
    {
        throw Diamond();
    }
    catch (Diamond d) /* the copy builds its own virtual base */
    {
        whole = d.own;
    }
    return by_ref == 0x51 && by_value == 0x52 && whole == 0x52;
}

Both g_both;

NOINLINE bool test_pointers()
{
    g_both.right = 0x2B;
    int got = 0;
    try
    {
        throw &g_both;
    }
    catch (Right* p)
    {
        got = (p == static_cast<Right*>(&g_both) && p->right == 0x2B) ? 1 : 0;
    }
    /* A pointer to const is not a pointer to non-const. */
    try
    {
        const Both* cp = &g_both;
        throw cp;
    }
    catch (Both*)
    {
        got = 0;
    }
    catch (const Left* p)
    {
        got += (p == static_cast<const Left*>(&g_both)) ? 1 : 0;
    }
    return got == 2;
}

/* ------------------------------------------------------------------ */

NOINLINE void order_inner()
{
    Local a('a');
    try
    {
        Local b('b');
        throw_thrown(5);
        note('?');
    }
    catch (int)
    {
        note('?');
    }
}

NOINLINE void order_outer()
{
    Local o('o');
    try
    {
        Local m('m');
        try
        {
            Local n('n');
            order_inner();
            note('?');
        }
        catch (Plain&)
        {
            note('?');
        }
        note('?');
    }
    catch (Thrown& t)
    {
        Local h('h');
        note((char)('0' + t.code));
        try
        {
            Local k('k');
            throw 6;
        }
        catch (int v)
        {
            note((char)('0' + v));
        }
        note('7');
    }
    note('8');
}

NOINLINE bool test_order()
{
    trace_reset();
    order_outer();
    put_line("[pe32_cxxeh] order ", g_trace);
    return trace_is("omnab+BANMh5kK67H-8O");
}

/* `throw;`: never back into the same catch, the object is handed on and
 * destroyed once, locals of the left catch and function are destroyed. */
NOINLINE void rethrow_inner()
{
    Local a('a');
    try
    {
        throw_thrown(1);
    }
    catch (Thrown&)
    {
        Local b('b');
        note('1');
        throw;
    }
    note('?');
}

NOINLINE bool test_rethrow()
{
    trace_reset();
    try
    {
        try
        {
            rethrow_inner();
        }
        catch (Thrown&)
        {
            note('2');
            throw;
        }
        note('?');
    }
    catch (Thrown& t)
    {
        note((char)('2' + t.code));
    }
    note('4');
    return trace_is("a+b1BA23-4");
}

/* A new exception ends the catch it leaves, and with it the old object. */
NOINLINE bool test_throw_from_catch()
{
    trace_reset();
    try
    {
        try
        {
            throw_thrown(1);
        }
        catch (Thrown old_copy)
        {
            note((char)('0' + old_copy.code));
            throw 2;
        }
        note('?');
    }
    catch (int v)
    {
        note((char)('0' + v));
    }
    return trace_is("++1--2");
}

/* The handler lies inside the running catch body: control continues there,
 * on the catch body's own stack, and the outer catch then ends normally. */
NOINLINE bool test_rethrow_inside_catch()
{
    trace_reset();
    for (int round = 0; round < 3; ++round)
    {
        try
        {
            throw_thrown(1);
        }
        catch (Thrown& a)
        {
            try
            {
                try
                {
                    throw;
                }
                catch (Thrown& b)
                {
                    note((char)('0' + b.code));
                    throw_int(a.code + 1);
                }
            }
            catch (int v)
            {
                note((char)('0' + v));
            }
            note('3');
        }
        note('4');
    }
    return trace_is("+123-4+123-4+123-4");
}

/* ------------------------------------------------------------------ */

int g_deep_dtors;
struct DeepGuard
{
    ~DeepGuard() { ++g_deep_dtors; }
};

NOINLINE int deep(int n)
{
    DeepGuard g;
    if (n == 0)
    {
        throw_int(99);
        return 0;
    }
    return deep(n - 1) + 1;
}

NOINLINE bool test_deep_unwind()
{
    g_deep_dtors = 0;
    int got = 0;
    try
    {
        got = deep(499);
    }
    catch (int v)
    {
        got = v;
    }
    return got == 99 && g_deep_dtors == 500;
}

/* The caller's registers and the catching function's locals survive. */
NOINLINE int noisy(int i)
{
    int a = i * 3;
    int b = i + 5;
    try
    {
        throw_int(i);
    }
    catch (int v)
    {
        a += v;
    }
    return a * b;
}

NOINLINE bool test_registers()
{
    volatile int seed = 1;
    int a = seed, b = seed + 1, c = seed + 2, sum = 0;
    for (int i = 1; i <= 20; ++i)
    {
        sum += noisy(i) + a * b - c;
        a += b;
        b ^= c;
        c += i;
    }
    int want = 0;
    a = seed;
    b = seed + 1;
    c = seed + 2;
    for (int i = 1; i <= 20; ++i)
    {
        want += (i * 4) * (i + 5) + a * b - c;
        a += b;
        b ^= c;
        c += i;
    }
    return sum == want;
}

/* An over-aligned local makes the compiler use a realigned frame. */
struct alignas(32) Wide
{
    int v[8];
};
NOINLINE void fill(Wide* w, int v)
{
    for (int i = 0; i < 8; ++i)
        w->v[i] = v + i;
}

NOINLINE bool test_aligned_frame(int arg)
{
    Wide w;
    fill(&w, arg);
    int got = 0;
    try
    {
        throw_int(arg);
    }
    catch (int v)
    {
        got = v + w.v[7];
    }
    return got == 2 * arg + 7 && ((DWORD)&w & 31u) == 0u && w.v[0] == arg;
}

/* std::uncaught_exceptions() and std::current_exception() read these. */
int g_uncaught_in_dtor;
int g_nested_ok;
struct Asker
{
    ~Asker()
    {
        g_uncaught_in_dtor = __uncaught_exceptions();
        /* A destructor may use exceptions of its own while one unwinds. */
        try
        {
            throw_int(3);
        }
        catch (int v)
        {
            g_nested_ok = (v == 3 && __uncaught_exceptions() == g_uncaught_in_dtor) ? 1 : 0;
        }
    }
};

NOINLINE void ask()
{
    Asker a;
    throw_int(4);
}

NOINLINE bool test_queries()
{
    g_uncaught_in_dtor = -1;
    g_nested_ok = 0;
    bool in_catch = false;
    int inner = 0;
    if (__uncaught_exceptions() != 0 || *__current_exception() != 0)
        return false;
    try
    {
        ask();
    }
    catch (int v)
    {
        void* const outer_record = *__current_exception();
        in_catch = v == 4 && __uncaught_exceptions() == 0 && outer_record != 0;
        try
        {
            throw_int(5);
        }
        catch (int w)
        {
            inner = (w == 5 && *__current_exception() != 0 && *__current_exception() != outer_record) ? 1 : 0;
        }
        in_catch = in_catch && *__current_exception() == outer_record;
    }
    return in_catch && inner == 1 && g_uncaught_in_dtor == 1 && g_nested_ok == 1 && *__current_exception() == 0;
}

int g_failures;

void report(const char* name, bool ok)
{
    put_line("[pe32_cxxeh] ", name, ok ? ": PASS" : ": FAIL");
    if (!ok)
        ++g_failures;
}

} // namespace

extern "C" void __cdecl mainCRTStartup(void)
{
    report("int-catch", test_int());
    report("same-function", test_same_function());
    report("class-ref-catch", test_class_ref());
    report("catch-all", test_catch_all());
    report("base-class", test_base_class());
    report("virtual-base", test_virtual_base());
    report("pointer-catch", test_pointers());
    report("destructor-order", test_order());
    report("rethrow", test_rethrow());
    report("throw-from-catch", test_throw_from_catch());
    report("rethrow-inside-catch", test_rethrow_inside_catch());
    report("deep-unwind", test_deep_unwind());
    report("registers", test_registers());
    report("aligned-frame", test_aligned_frame(11));
    report("queries", test_queries());

    if (g_failures == 0)
    {
        put_line("[pe32_cxxeh] RESULT PASS");
        put_line("[ring3-pe32-cxxeh] PASS");
        ExitProcess(0);
    }
    put_line("[pe32_cxxeh] RESULT FAIL");
    put_line("[ring3-pe32-cxxeh] FAIL");
    ExitProcess(1);
}
