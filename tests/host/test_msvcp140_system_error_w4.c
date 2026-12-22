/* W4-4: msvcp140 std::system_error, std::error_category (generic/system/iostream),
 * _Syserror_map / _Winerror_map / _Winerror_message / __std_system_error_* ABI,
 * and _Throw_C_error / _Throw_Cpp_error EH metadata & thrown object verification.
 *
 * Includes the shipping userland/libs/msvcp140/msvcp140_throw.c verbatim with a
 * mock _CxxThrowException + msvcp_terminate (via setjmp/longjmp) and leak-checked
 * heap wrappers. */
#include <setjmp.h>
#include <stddef.h>
#include <stdlib.h>

#define DUETOS_MSVCP140_HOST_TEST 1
#pragma push_macro("__declspec")
#undef __declspec
#define __declspec(x)
#include "../../userland/libs/msvcp140/msvcp140_throw.c"
#pragma pop_macro("__declspec")

#include "w2a_c_check.h"

/* ---- Mock runtime hooks required by msvcp140_throw.c -------------------- */

static int g_alloc_live = 0;
static int g_fail_alloc = 0;

void* msvcp_alloc(unsigned long long bytes)
{
    if (g_fail_alloc)
    {
        return (void*)0;
    }
    void* p = malloc((size_t)(bytes ? bytes : 1u));
    if (p)
    {
        ++g_alloc_live;
    }
    return p;
}

void msvcp_free(void* p)
{
    if (p)
    {
        --g_alloc_live;
        free(p);
    }
}

void msvcp_yield(void) {}

int _Mtx_lock(struct DuetMtxImp* mtx)
{
    (void)mtx;
    return 0;
}

int _Mtx_unlock(struct DuetMtxImp* mtx)
{
    (void)mtx;
    return 0;
}

static void* g_current_exc = (void*)0;

static void** __current_exception(void)
{
    return &g_current_exc;
}

static void* RtlLookupFunctionEntry(u64 pc, u64* image_base, void* history)
{
    (void)pc;
    (void)history;
    if (image_base)
    {
        *image_base = (u64)&__ImageBase;
    }
    return (void*)0;
}

/* Mock kernel32!FormatMessageA / LocalFree matching Windows system text
 * (including trailing "\r\n" to exercise whitespace trimming). */
static int g_local_live = 0;

static u32 FormatMessageA(u32 flags, const void* source, u32 msg_id, u32 lang_id, char* buf, u32 size, void* args)
{
    (void)source;
    (void)lang_id;
    (void)args;
    if (!buf)
    {
        return 0u;
    }
    const char* msg = (const char*)0;
    if (msg_id == 0u)
    {
        msg = "The operation completed successfully.\r\n";
    }
    else if (msg_id == 2u)
    {
        msg = "The system cannot find the file specified.\r\n";
    }
    else if (msg_id == 5u)
    {
        msg = "Access is denied.\r\n";
    }
    if (!msg)
    {
        return 0u;
    }
    const u32 len = (u32)strlen(msg);
    if ((flags & MSVC_FORMAT_MESSAGE_ALLOCATE_BUFFER) != 0u)
    {
        char* p = (char*)malloc(len + 1u);
        if (!p)
        {
            return 0u;
        }
        ++g_local_live;
        memcpy(p, msg, len + 1u);
        *(char**)buf = p;
        return len;
    }
    if (size == 0u)
    {
        return 0u;
    }
    u32 n = len;
    if (n >= size)
    {
        n = size - 1u;
    }
    memcpy(buf, msg, n);
    buf[n] = '\0';
    return n;
}

static void* LocalFree(void* h)
{
    if (h)
    {
        --g_local_live;
        free(h);
    }
    return (void*)0;
}

static jmp_buf g_jmp;
static int g_caught_kind = 0; /* 1 = throw, 2 = terminate */
static ExcObj g_thrown_obj;
static const ThrowInfo* g_thrown_ti = (const ThrowInfo*)0;

static NORETURN void _CxxThrowException(void* object, const void* throw_info)
{
    if (object)
    {
        memcpy(&g_thrown_obj, object, sizeof(ExcObj));
    }
    else
    {
        memset(&g_thrown_obj, 0, sizeof(ExcObj));
    }
    g_thrown_ti = (const ThrowInfo*)throw_info;
    g_caught_kind = 1;
    longjmp(g_jmp, 1);
}

NORETURN void msvcp_terminate(void)
{
    g_caught_kind = 2;
    longjmp(g_jmp, 2);
}

/* ---- Helpers to inspect vtables and MSVC EH tables ---------------------- */

static const char* msvc_str_data(const MsvcString* s)
{
    return (s->res > 15u) ? s->bx.ptr : s->bx.buf;
}

static void msvc_str_free(MsvcString* s)
{
    if (s->res > 15u && s->bx.ptr)
    {
        msvcp_free(s->bx.ptr);
        s->bx.ptr = (char*)0;
        s->res = 15u;
        s->size = 0;
    }
}

static const char* cat_vcall_name(const MsvcErrorCategory* cat)
{
    typedef const char* (*NameFn)(const MsvcErrorCategory*);
    const void* const* vt = (const void* const*)cat->vptr;
    return ((NameFn)vt[1])(cat);
}

static MsvcString cat_vcall_message(const MsvcErrorCategory* cat, int errval)
{
    typedef MsvcString* (*MsgFn)(const MsvcErrorCategory*, MsvcString*, int);
    const void* const* vt = (const void* const*)cat->vptr;
    MsvcString out;
    memset(&out, 0, sizeof(out));
    MsvcString* r = ((MsgFn)vt[2])(cat, &out, errval);
    W2A_EXPECT(r == &out);
    return out;
}

static MsvcErrorCondition cat_vcall_default_cond(const MsvcErrorCategory* cat, int errval)
{
    typedef MsvcErrorCondition* (*DefFn)(const MsvcErrorCategory*, MsvcErrorCondition*, int);
    const void* const* vt = (const void* const*)cat->vptr;
    MsvcErrorCondition out;
    memset(&out, 0, sizeof(out));
    MsvcErrorCondition* r = ((DefFn)vt[3])(cat, &out, errval);
    W2A_EXPECT(r == &out);
    return out;
}

static u8 cat_vcall_equiv_code(const MsvcErrorCategory* cat, const MsvcErrorCode* code, int errval)
{
    typedef u8 (*EqCodeFn)(const MsvcErrorCategory*, const MsvcErrorCode*, int);
    const void* const* vt = (const void* const*)cat->vptr;
    return ((EqCodeFn)vt[4])(cat, code, errval);
}

static u8 cat_vcall_equiv_cond(const MsvcErrorCategory* cat, int errval, const MsvcErrorCondition* cond)
{
    typedef u8 (*EqCondFn)(const MsvcErrorCategory*, int, const MsvcErrorCondition*);
    const void* const* vt = (const void* const*)cat->vptr;
    return ((EqCondFn)vt[5])(cat, errval, cond);
}

static const void* from_rva(i32 rva)
{
    return (const void*)(&__ImageBase + (ptrdiff_t)rva);
}

static const char* exc_vcall_what(const ExcObj* obj)
{
    typedef const char* (*WhatFn)(const ExcObj*);
    const void* const* vt = (const void* const*)obj->vptr;
    return ((WhatFn)vt[1])(obj);
}

/* ---- Tests -------------------------------------------------------------- */

static void test_err_maps_and_messages(void)
{
    W2A_EXPECT(strcmp(msvcp_syserror_map(0), "success") == 0);
    W2A_EXPECT(strcmp(msvcp_syserror_map(1), "operation not permitted") == 0);
    W2A_EXPECT(strcmp(msvcp_syserror_map(2), "no such file or directory") == 0);
    W2A_EXPECT(strcmp(msvcp_syserror_map(11), "resource unavailable try again") == 0);
    W2A_EXPECT(strcmp(msvcp_syserror_map(12), "not enough memory") == 0);
    W2A_EXPECT(strcmp(msvcp_syserror_map(16), "device or resource busy") == 0);
    W2A_EXPECT(strcmp(msvcp_syserror_map(22), "invalid argument") == 0);
    W2A_EXPECT(strcmp(msvcp_syserror_map(36), "resource deadlock would occur") == 0);
    W2A_EXPECT(strcmp(msvcp_syserror_map(138), "timed out") == 0);
    W2A_EXPECT(strcmp(msvcp_syserror_map(99999), "unknown error") == 0);

    W2A_EXPECT(msvcp_winerror_map(0) == 0);
    W2A_EXPECT(msvcp_winerror_map(2) == 2);       /* ERROR_FILE_NOT_FOUND -> ENOENT */
    W2A_EXPECT(msvcp_winerror_map(5) == 13);      /* ERROR_ACCESS_DENIED -> EACCES */
    W2A_EXPECT(msvcp_winerror_map(87) == 22);     /* ERROR_INVALID_PARAMETER -> EINVAL */
    W2A_EXPECT(msvcp_winerror_map(258) == 138);   /* WAIT_TIMEOUT -> ETIMEDOUT */
    W2A_EXPECT(msvcp_winerror_map(10061) == 107); /* WSAECONNREFUSED -> ECONNREFUSED */
    W2A_EXPECT(msvcp_winerror_map(99999) == 0);

    char buf[64];
    u32 n = msvcp_winerror_message(0, buf, sizeof(buf));
    W2A_EXPECT(n == 37u);
    W2A_EXPECT(strcmp(buf, "The operation completed successfully.") == 0);

    n = msvcp_winerror_message(2, buf, sizeof(buf));
    W2A_EXPECT(n == 42u);
    W2A_EXPECT(strcmp(buf, "The system cannot find the file specified.") == 0);

    /* Truncation preserves NUL termination and returns exact trimmed char count. */
    char tiny[12];
    n = msvcp_winerror_message(2, tiny, sizeof(tiny));
    W2A_EXPECT(n == 10u); /* "The system " -> trimmed trailing space -> "The system" */
    W2A_EXPECT(strcmp(tiny, "The system") == 0);

    /* Unknown error code or zero/null buffer returns 0. */
    W2A_EXPECT(msvcp_winerror_message(99999, buf, sizeof(buf)) == 0u);
    W2A_EXPECT(msvcp_winerror_message(2, (char*)0, 16) == 0u);
    W2A_EXPECT(msvcp_winerror_message(2, buf, 0) == 0u);

    /* __std_get_string_size_without_trailing_whitespace */
    const char ws[] = "hello world \r\n\t ";
    W2A_EXPECT(__std_get_string_size_without_trailing_whitespace(ws, sizeof(ws)) == 11u);
    W2A_EXPECT(__std_get_string_size_without_trailing_whitespace((const char*)0, 5u) == 0u);

    /* __std_system_error_allocate_message / deallocate_message via FormatMessageA + LocalFree */
    char* allocated = (char*)0x1;
    u64 alen = __std_system_error_allocate_message(5u, &allocated);
    W2A_EXPECT(allocated != (char*)0);
    W2A_EXPECT(alen == 17u);
    if (allocated)
    {
        W2A_EXPECT(strncmp(allocated, "Access is denied.", alen) == 0);
        __std_system_error_deallocate_message(allocated);
    }

    allocated = (char*)0x1;
    W2A_EXPECT(__std_system_error_allocate_message(99999u, &allocated) == 0u);
    W2A_EXPECT(allocated == (char*)0);
}

static void test_error_categories(void)
{
    const MsvcErrorCategory* gen = msvcp_generic_category();
    const MsvcErrorCategory* sys = msvcp_system_category();
    const MsvcErrorCategory* ios = msvcp_iostream_category();

    W2A_EXPECT(gen != (const MsvcErrorCategory*)0);
    W2A_EXPECT(sys != (const MsvcErrorCategory*)0);
    W2A_EXPECT(ios != (const MsvcErrorCategory*)0);
    W2A_EXPECT(gen->addr == 3u); /* MSVC _Generic_addr */
    W2A_EXPECT(ios->addr == 5u); /* MSVC _Iostream_addr */
    W2A_EXPECT(sys->addr == 7u); /* MSVC _System_addr */

    W2A_EXPECT(strcmp(cat_vcall_name(gen), "generic") == 0);
    W2A_EXPECT(strcmp(cat_vcall_name(sys), "system") == 0);
    W2A_EXPECT(strcmp(cat_vcall_name(ios), "iostream") == 0);

    /* Short SSO message (<= 15 chars): res == 15, no heap allocation. */
    MsvcString s = cat_vcall_message(gen, 5);
    W2A_EXPECT(s.size == 8u && s.res == 15u);
    W2A_EXPECT(strcmp(msvc_str_data(&s), "io error") == 0);
    msvc_str_free(&s);

    /* Long heap message (> 15 chars): res > 15, allocated & freed cleanly. */
    s = cat_vcall_message(gen, 16);
    W2A_EXPECT(s.size == 23u && s.res > 15u);
    W2A_EXPECT(strcmp(msvc_str_data(&s), "device or resource busy") == 0);
    msvc_str_free(&s);

    s = cat_vcall_message(sys, 0);
    W2A_EXPECT(strcmp(msvc_str_data(&s), "The operation completed successfully.") == 0);
    msvc_str_free(&s);

    s = cat_vcall_message(sys, 2);
    W2A_EXPECT(strcmp(msvc_str_data(&s), "The system cannot find the file specified.") == 0);
    msvc_str_free(&s);

    s = cat_vcall_message(sys, 99999);
    W2A_EXPECT(strcmp(msvc_str_data(&s), "unknown error") == 0);
    msvc_str_free(&s);

    s = cat_vcall_message(ios, 1);
    W2A_EXPECT(strcmp(msvc_str_data(&s), "iostream stream error") == 0);
    msvc_str_free(&s);

    /* default_error_condition */
    MsvcErrorCondition c = cat_vcall_default_cond(gen, 22);
    W2A_EXPECT(c.val == 22 && c.cat == gen);

    c = cat_vcall_default_cond(sys, 0);
    W2A_EXPECT(c.val == 0 && c.cat == gen);

    c = cat_vcall_default_cond(sys, 5); /* ERROR_ACCESS_DENIED -> EACCES (13), generic */
    W2A_EXPECT(c.val == 13 && c.cat == gen);

    c = cat_vcall_default_cond(sys, 99999); /* unmapped stays in system_category */
    W2A_EXPECT(c.val == 99999 && c.cat == sys);

    /* Slot 4: equivalent(const error_code&, int) compares _Addr across modules. */
    const MsvcErrorCategory foreign_gen = {gen->vptr, 3u};
    MsvcErrorCode ec_gen = {22, 0, &foreign_gen};
    W2A_EXPECT(cat_vcall_equiv_code(gen, &ec_gen, 22) == 1u);
    W2A_EXPECT(cat_vcall_equiv_code(gen, &ec_gen, 16) == 0u);
    W2A_EXPECT(cat_vcall_equiv_code(sys, &ec_gen, 22) == 0u);

    /* Slot 5: equivalent(int, const error_condition&) maps Win32 -> generic errc. */
    MsvcErrorCondition cond_eacces = {13, 0, &foreign_gen};
    MsvcErrorCondition cond_einval = {22, 0, gen};
    MsvcErrorCondition cond_unmapped = {99999, 0, sys};
    W2A_EXPECT(cat_vcall_equiv_cond(sys, 5, &cond_eacces) == 1u);
    W2A_EXPECT(cat_vcall_equiv_cond(sys, 5, &cond_einval) == 0u);
    W2A_EXPECT(cat_vcall_equiv_cond(sys, 99999, &cond_unmapped) == 1u);
    W2A_EXPECT(cat_vcall_equiv_cond(gen, 22, &cond_einval) == 1u);
}

static void expect_system_error_throw(void (*fn)(int), int arg, int want_posix, const char* want_what)
{
    g_caught_kind = 0;
    g_thrown_ti = (const ThrowInfo*)0;
    memset(&g_thrown_obj, 0, sizeof(g_thrown_obj));
    if (setjmp(g_jmp) == 0)
    {
        fn(arg);
    }
    W2A_EXPECT(g_caught_kind == 1);
    W2A_EXPECT(g_thrown_ti != (const ThrowInfo*)0);
    if (g_caught_kind != 1 || !g_thrown_ti)
    {
        return;
    }

    /* Verify 4-class MSVC EH catchable hierarchy:
     * system_error (40) -> _System_error (40) -> runtime_error (24) -> exception (24). */
    const CatchableArray* ca = (const CatchableArray*)from_rva(g_thrown_ti->catchable_array);
    W2A_EXPECT(ca->count == 4);
    static const char* const kWantChain[4] = {
        ".?AVsystem_error@std@@",
        ".?AV_System_error@std@@",
        ".?AVruntime_error@std@@",
        ".?AVexception@std@@",
    };
    static const i32 kWantSize[4] = {40, 40, 24, 24};
    for (int i = 0; i < 4; ++i)
    {
        const CatchableType* ct = (const CatchableType*)from_rva(ca->types[i]);
        const TypeDesc* td = (const TypeDesc*)from_rva(ct->type_descriptor);
        W2A_EXPECT(strcmp(td->name, kWantChain[i]) == 0);
        W2A_EXPECT(ct->size_or_offset == kWantSize[i]);
        W2A_EXPECT(ct->copy_function != 0);
    }

    /* Verify error_code fields (+24 val, +32 cat) and what() text. */
    W2A_EXPECT(g_thrown_obj.err == want_posix);
    W2A_EXPECT(g_thrown_obj.cat == msvcp_generic_category());
    W2A_EXPECT(g_thrown_obj.cat && g_thrown_obj.cat->addr == 3u);
    W2A_EXPECT(strcmp(exc_vcall_what(&g_thrown_obj), want_what) == 0);

    /* Verify catch-by-value copy function (exc_copy40) preserves err, cat, and what(). */
    const CatchableType* ct0 = (const CatchableType*)from_rva(ca->types[0]);
    typedef void* (*CopyFn)(void*, const void*);
    ExcObj copy;
    memset(&copy, 0xA5, sizeof(copy));
    ((CopyFn)from_rva(ct0->copy_function))(&copy, &g_thrown_obj);
    W2A_EXPECT(copy.err == want_posix);
    W2A_EXPECT(copy.cat == msvcp_generic_category());
    W2A_EXPECT(strcmp(exc_vcall_what(&copy), want_what) == 0);
    exc_dtor(&copy);
    exc_dtor(&g_thrown_obj);
}

static void expect_terminate(void (*fn)(int), int arg)
{
    g_caught_kind = 0;
    if (setjmp(g_jmp) == 0)
    {
        fn(arg);
    }
    W2A_EXPECT(g_caught_kind == 2);
}

static void test_throw_c_and_cpp_errors(void)
{
    expect_system_error_throw(msvcp_throw_cpp_error, 0, 16, "device or resource busy: device or resource busy");
    expect_system_error_throw(msvcp_throw_cpp_error, 1, 22, "invalid argument: invalid argument");
    expect_system_error_throw(msvcp_throw_cpp_error, 2, 3, "no such process: no such process");
    expect_system_error_throw(msvcp_throw_cpp_error, 3, 12, "not enough memory: not enough memory");
    expect_system_error_throw(msvcp_throw_cpp_error, 4, 1, "operation not permitted: operation not permitted");
    expect_system_error_throw(msvcp_throw_cpp_error, 5, 36,
                              "resource deadlock would occur: resource deadlock would occur");
    expect_system_error_throw(msvcp_throw_cpp_error, 6, 11,
                              "resource unavailable try again: resource unavailable try again");

    /* _Throw_C_error maps _Thrd_* results into std::system_error. */
    expect_system_error_throw(msvcp_throw_c_error, 1, 11,
                              "resource unavailable try again: resource unavailable try again");
    expect_system_error_throw(msvcp_throw_c_error, 2, 11,
                              "resource unavailable try again: resource unavailable try again");
    expect_system_error_throw(msvcp_throw_c_error, 3, 16, "device or resource busy: device or resource busy");
    expect_system_error_throw(msvcp_throw_c_error, 4, 22, "invalid argument: invalid argument");

    /* Out-of-range / _Thrd_success terminate instead of throwing garbage. */
    expect_terminate(msvcp_throw_cpp_error, -1);
    expect_terminate(msvcp_throw_cpp_error, 7);
    expect_terminate(msvcp_throw_c_error, 0);
    expect_terminate(msvcp_throw_c_error, 99);
}

static void expect_cat_rtti(const MsvcErrorCategory* cat, const char* want_derived)
{
    const void* const* vt = (const void* const*)cat->vptr;
    const CompleteObjectLocator* col = (const CompleteObjectLocator*)vt[-1];
    W2A_EXPECT(col != (const CompleteObjectLocator*)0);
    if (!col)
    {
        return;
    }
    W2A_EXPECT(col->signature == 1u);
    W2A_EXPECT(from_rva(col->self) == (const void*)col);
    const TypeDesc* td = (const TypeDesc*)from_rva(col->type_descriptor);
    W2A_EXPECT(strcmp(td->name, want_derived) == 0);

    const ClassHierarchy* chd = (const ClassHierarchy*)from_rva(col->hierarchy);
    W2A_EXPECT(chd->base_count == 2u);
    const BaseClassArray* bca = (const BaseClassArray*)from_rva(chd->base_array);
    const BaseClassDesc* bd0 = (const BaseClassDesc*)from_rva(bca->bases[0]);
    const BaseClassDesc* bd1 = (const BaseClassDesc*)from_rva(bca->bases[1]);
    W2A_EXPECT(strcmp(((const TypeDesc*)from_rva(bd0->type_descriptor))->name, want_derived) == 0);
    W2A_EXPECT(strcmp(((const TypeDesc*)from_rva(bd1->type_descriptor))->name, ".?AVerror_category@std@@") == 0);
}

static void test_category_rtti(void)
{
    expect_cat_rtti(msvcp_generic_category(), ".?AV_Generic_error_category@std@@");
    expect_cat_rtti(msvcp_iostream_category(), ".?AV_Iostream_error_category2@std@@");
    expect_cat_rtti(msvcp_system_category(), ".?AV_System_error_category@std@@");
}

/* W4-6 / W4-6b: msvcp_xregex_error emits exact MSVC STL v143 per-error_type
 * diagnostic messages for all 15 codes (0..14), plus "regex_error" fallback. */
static void test_regex_error_messages(void)
{
    static const char* const k_want[15] = {
        "regex_error(error_collate): The expression contained an invalid collating element name.",
        "regex_error(error_ctype): The expression contained an invalid character class name.",
        "regex_error(error_escape): The expression contained an invalid escaped character, or a trailing escape.",
        "regex_error(error_backref): The expression contained an invalid back reference.",
        "regex_error(error_brack): The expression contained mismatched [ and ].",
        "regex_error(error_paren): The expression contained mismatched ( and ).",
        "regex_error(error_brace): The expression contained mismatched { and }.",
        "regex_error(error_badbrace): The expression contained an invalid range in a {} expression.",
        "regex_error(error_range): The expression contained an invalid character range, such as [b-a] in most "
        "encodings.",
        "regex_error(error_space): There was insufficient memory to convert the expression into a finite state "
        "machine.",
        "regex_error(error_badrepeat): One of *?+{ was not preceded by a valid regular expression.",
        "regex_error(error_complexity): The complexity of an attempted match against a regular expression exceeded a "
        "pre-set level.",
        "regex_error(error_stack): There was insufficient memory to determine whether the regular expression could "
        "match the specified character sequence.",
        "regex_error(error_parse)",
        "regex_error(error_syntax)",
    };
    for (int code = 0; code < 15; ++code)
    {
        g_caught_kind = 0;
        if (setjmp(g_jmp) == 0)
        {
            msvcp_xregex_error(code);
        }
        W2A_EXPECT(g_caught_kind == 1);
        W2A_EXPECT(g_thrown_ti == &g_ti[CLS_REGEX_ERROR]);
        W2A_EXPECT(g_thrown_obj.err == code);
        W2A_EXPECT(g_thrown_obj.what != (const char*)0);
        if (g_thrown_obj.what)
        {
            W2A_EXPECT(strcmp(g_thrown_obj.what, k_want[code]) == 0);
        }
        exc_dtor(&g_thrown_obj);
    }

    /* Out-of-range error_type falls back cleanly to "regex_error". */
    const int bad_codes[2] = {-1, 15};
    for (int i = 0; i < 2; ++i)
    {
        g_caught_kind = 0;
        if (setjmp(g_jmp) == 0)
        {
            msvcp_xregex_error(bad_codes[i]);
        }
        W2A_EXPECT(g_caught_kind == 1);
        W2A_EXPECT(g_thrown_ti == &g_ti[CLS_REGEX_ERROR]);
        W2A_EXPECT(g_thrown_obj.what != (const char*)0 && strcmp(g_thrown_obj.what, "regex_error") == 0);
        exc_dtor(&g_thrown_obj);
    }
}

/* W4-6 GAP #5: eptr_capture returns a pre-built immortal std::bad_alloc
 * exception_ptr on heap exhaustion instead of a null exception_ptr. */
static void test_eptr_oom_bad_alloc(void)
{
    eh_ensure();
    ExcObj sample;
    sample.vptr = &g_vt[CLS_RUNTIME_ERROR][1];
    sample.what = "orig";
    sample.do_free = 0;
    sample.pad = 0;
    sample.err = 0;
    sample.pad2 = 0;
    sample.cat = (const MsvcErrorCategory*)0;

    ExRecord rec;
    memset(&rec, 0, sizeof(rec));
    rec.code = CXX_EXCEPTION_CODE;
    rec.flags = 1;
    rec.num_params = 4;
    rec.info[0] = 0x19930522u;
    rec.info[1] = (u64)&sample;
    rec.info[2] = (u64)&g_ti[CLS_RUNTIME_ERROR];
    rec.info[3] = (u64)&__ImageBase;
    g_current_exc = &rec;

    u64 ep1[2] = {0, 0};
    u64 ep2[2] = {0, 0};
    u64 ep3[2] = {0, 0};

    g_fail_alloc = 1;
    msvcp_eptr_current(ep1);
    g_fail_alloc = 0;

    W2A_EXPECT(msvcp_eptr_to_bool(ep1) == 1);
    /* Copying, assigning, and destroying the immortal bad_alloc block must
     * never touch the heap or corrupt refcounts. */
    msvcp_eptr_copy(ep2, ep1);
    W2A_EXPECT(msvcp_eptr_compare(ep1, ep2) == 1);
    msvcp_eptr_create(ep3);
    msvcp_eptr_assign(ep3, ep2);
    W2A_EXPECT(msvcp_eptr_compare(ep1, ep3) == 1);

    /* Rethrowing the OOM exception_ptr throws std::bad_alloc ("bad allocation"). */
    g_caught_kind = 0;
    if (setjmp(g_jmp) == 0)
    {
        msvcp_eptr_rethrow(ep1);
    }
    W2A_EXPECT(g_caught_kind == 1);
    W2A_EXPECT(g_thrown_ti == &g_ti[CLS_BAD_ALLOC]);
    W2A_EXPECT(g_thrown_obj.what != (const char*)0 && strcmp(g_thrown_obj.what, "bad allocation") == 0);
    exc_dtor(&g_thrown_obj);

    msvcp_eptr_destroy(ep1);
    msvcp_eptr_destroy(ep2);
    msvcp_eptr_destroy(ep3);
    W2A_EXPECT(msvcp_eptr_to_bool(ep1) == 0);
    g_current_exc = (void*)0;
}

/* current_exception() on a live C++ throw copy-constructs the object into the
 * control block and runs ~T() on the last release, both through the ThrowInfo
 * RVAs. UBSan checks each call against the function's real type. */
static void fill_cxx_record(ExRecord* rec, const void* object, const ThrowInfo* ti)
{
    memset(rec, 0, sizeof(*rec));
    rec->code = CXX_EXCEPTION_CODE;
    rec->flags = 1;
    rec->num_params = 4;
    rec->info[0] = 0x19930522u;
    rec->info[1] = (u64)object;
    rec->info[2] = (u64)ti;
    rec->info[3] = (u64)&__ImageBase;
}

static void test_eptr_copies_and_destroys_the_thrown_object(void)
{
    eh_ensure();
    ExcObj sample;
    memset(&sample, 0, sizeof(sample));
    sample.vptr = &g_vt[CLS_RUNTIME_ERROR][1];
    sample.what = dup_cstr("heap message");
    sample.do_free = 1;

    ExRecord rec;
    fill_cxx_record(&rec, &sample, &g_ti[CLS_RUNTIME_ERROR]);
    g_current_exc = &rec;

    u64 ep[2] = {0, 0};
    msvcp_eptr_current(ep);
    g_current_exc = (void*)0;
    W2A_EXPECT(msvcp_eptr_to_bool(ep) == 1);
    const ExcObj* copy = (const ExcObj*)eptr_block_object((EptrBlock*)ep[1]);
    W2A_EXPECT(copy != &sample);
    W2A_EXPECT(copy->what != sample.what && strcmp(copy->what, "heap message") == 0);
    exc_dtor(&sample);
    msvcp_eptr_destroy(ep); /* ~T() frees the copy's message, then the block */
    W2A_EXPECT(g_alloc_live == 0);
}

/* A compiler-generated copy constructor takes the hidden "most derived" flag
 * only when CatchableType says the class has virtual bases (ehdata_values.h
 * CT_HasVirtualBase 0x4). */
static int g_vbase_flag = -1;
static int g_plain_copies = 0;

static void* copy_with_vbases(void* self, const void* src, int most_derived)
{
    g_vbase_flag = most_derived;
    memcpy(self, src, sizeof(u64));
    return self;
}

static void* copy_without_vbases(void* self, const void* src)
{
    ++g_plain_copies;
    memcpy(self, src, sizeof(u64));
    return self;
}

static void capture_and_drop(u32 properties, void* copy_fn)
{
    static CatchableType ct;
    static CatchableArray ca;
    static ThrowInfo ti;
    memset(&ct, 0, sizeof(ct));
    ct.properties = properties;
    ct.pdisp = -1;
    ct.size_or_offset = (i32)sizeof(u64);
    ct.copy_function = rva_of(copy_fn);
    ca.count = 1;
    ca.types[0] = rva_of(&ct);
    memset(&ti, 0, sizeof(ti));
    ti.catchable_array = rva_of(&ca);

    u64 object = 0x1122334455667788ull;
    ExRecord rec;
    fill_cxx_record(&rec, &object, &ti);
    g_current_exc = &rec;
    u64 ep[2] = {0, 0};
    msvcp_eptr_current(ep);
    g_current_exc = (void*)0;
    W2A_EXPECT(msvcp_eptr_to_bool(ep) == 1);
    W2A_EXPECT(*(const u64*)eptr_block_object((EptrBlock*)ep[1]) == object);
    msvcp_eptr_destroy(ep);
}

static void test_eptr_copy_constructor_arguments(void)
{
    capture_and_drop(0x4u, (void*)copy_with_vbases);
    W2A_EXPECT(g_vbase_flag == 1);
    W2A_EXPECT(g_plain_copies == 0);
    capture_and_drop(0u, (void*)copy_without_vbases);
    W2A_EXPECT(g_plain_copies == 1);
}

int main(void)
{
    test_err_maps_and_messages();
    test_error_categories();
    test_category_rtti();
    test_throw_c_and_cpp_errors();
    test_regex_error_messages();
    test_eptr_oom_bad_alloc();
    test_eptr_copies_and_destroys_the_thrown_object();
    test_eptr_copy_constructor_arguments();
    W2A_EXPECT(g_alloc_live == 0);
    W2A_EXPECT(g_local_live == 0);
    return w2a_finish("msvcp140_system_error_w4");
}
