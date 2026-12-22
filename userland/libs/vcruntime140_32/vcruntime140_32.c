/*
 * userland/libs/vcruntime140_32/vcruntime140_32.c
 *
 * Freestanding DuetOS vcruntime140.dll (i386 / PE32 companion) —
 * MSVC 2015-2022 32-bit memory/string intrinsics, SEH3/SEH4 frame
 * handlers, and C++ exception / RTTI runtime helpers.
 */

#include "../common/duet32_syscall.h"
#include "../common/duet_cxx_frame32.h"
#include "../common/duet_cxx_throw32.h"
#include "../common/duet_seh32.h"

typedef unsigned int size_t;
typedef unsigned short wchar_t16;
typedef unsigned int ULONG;

__declspec(dllexport) void* memcpy(void* dst, const void* src, size_t n)
{
    unsigned char* d = (unsigned char*)dst;
    const unsigned char* s = (const unsigned char*)src;
    for (size_t i = 0; i < n; ++i)
        d[i] = s[i];
    return dst;
}

__declspec(dllexport) void* memmove(void* dst, const void* src, size_t n)
{
    unsigned char* d = (unsigned char*)dst;
    const unsigned char* s = (const unsigned char*)src;
    if (d < s)
    {
        for (size_t i = 0; i < n; ++i)
            d[i] = s[i];
    }
    else
    {
        for (size_t i = n; i > 0; --i)
            d[i - 1] = s[i - 1];
    }
    return dst;
}

__declspec(dllexport) void* memset(void* dst, int v, size_t n)
{
    unsigned char* d = (unsigned char*)dst;
    for (size_t i = 0; i < n; ++i)
        d[i] = (unsigned char)v;
    return dst;
}

__declspec(dllexport) int memcmp(const void* a, const void* b, size_t n)
{
    const unsigned char* x = (const unsigned char*)a;
    const unsigned char* y = (const unsigned char*)b;
    for (size_t i = 0; i < n; ++i)
    {
        if (x[i] != y[i])
            return (int)x[i] - (int)y[i];
    }
    return 0;
}

__declspec(dllexport) void* memchr(const void* ptr, int value, size_t n)
{
    const unsigned char* p = (const unsigned char*)ptr;
    unsigned char v = (unsigned char)value;
    for (size_t i = 0; i < n; ++i)
    {
        if (p[i] == v)
            return (void*)(p + i);
    }
    return (void*)0;
}

__declspec(dllexport) char* strchr(const char* s, int c)
{
    char target = (char)c;
    while (*s)
    {
        if (*s == target)
            return (char*)s;
        ++s;
    }
    return target == 0 ? (char*)s : (char*)0;
}

__declspec(dllexport) char* strrchr(const char* s, int c)
{
    char target = (char)c;
    const char* last = (const char*)0;
    while (*s)
    {
        if (*s == target)
            last = s;
        ++s;
    }
    return target == 0 ? (char*)s : (char*)last;
}

__declspec(dllexport) char* strstr(const char* hay, const char* needle)
{
    if (!*needle)
        return (char*)hay;
    for (; *hay; ++hay)
    {
        const char* h = hay;
        const char* n = needle;
        while (*h && *n && *h == *n)
        {
            ++h;
            ++n;
        }
        if (!*n)
            return (char*)hay;
    }
    return (char*)0;
}

__declspec(dllexport) wchar_t16* wcschr(const wchar_t16* s, wchar_t16 c)
{
    while (*s)
    {
        if (*s == c)
            return (wchar_t16*)s;
        ++s;
    }
    return c == 0 ? (wchar_t16*)s : (wchar_t16*)0;
}

__declspec(dllexport) wchar_t16* wcsrchr(const wchar_t16* s, wchar_t16 c)
{
    const wchar_t16* last = (const wchar_t16*)0;
    while (*s)
    {
        if (*s == c)
            last = s;
        ++s;
    }
    return c == 0 ? (wchar_t16*)s : (wchar_t16*)last;
}

__declspec(dllexport) wchar_t16* wcsstr(const wchar_t16* hay, const wchar_t16* needle)
{
    if (!*needle)
        return (wchar_t16*)hay;
    for (; *hay; ++hay)
    {
        const wchar_t16* h = hay;
        const wchar_t16* n = needle;
        while (*h && *n && *h == *n)
        {
            ++h;
            ++n;
        }
        if (!*n)
            return (wchar_t16*)hay;
    }
    return (wchar_t16*)0;
}

/* ------------------------------------------------------------------
 * SEH3 / SEH4 / C++ exception runtime helpers
 * ------------------------------------------------------------------ */

__declspec(dllexport) int _except_handler3(void* rec, void* frame, void* ctx, void* disp)
{
    return duet_seh32_except_handler3((DUET32_EXCEPTION_RECORD*)rec, frame, (DUET32_CONTEXT*)ctx, disp);
}

__declspec(dllexport) int _except_handler4_common(ULONG* cookie, void* check_fn, void* rec, void* frame, void* ctx,
                                                  void* disp)
{
    return duet_seh32_except_handler4_common((duet32_u32*)cookie, check_fn, (DUET32_EXCEPTION_RECORD*)rec, frame,
                                             (DUET32_CONTEXT*)ctx, disp);
}

__attribute__((used)) int __cdecl vcrt32_cxx_frame_handler(DUET32_EXCEPTION_RECORD* rec, void* frame,
                                                           DUET32_CONTEXT* ctx, void* disp,
                                                           const DUET32_CXX_FUNC_INFO* func_info)
{
    (void)disp;
    return duet_cxx32_frame_handler(rec, frame, ctx, func_info);
}

/* C++ frame personality. The per-function thunk the compiler emits passes
 * FuncInfo* in EAX, next to the four ordinary SEH handler arguments. */
__attribute__((naked)) __declspec(dllexport) int __CxxFrameHandler3(void* rec, void* frame, void* ctx, void* disp)
{
    __asm__("cld\n\t"
            "pushl %eax\n\t"
            "pushl 20(%esp)\n\t"
            "pushl 20(%esp)\n\t"
            "pushl 20(%esp)\n\t"
            "pushl 20(%esp)\n\t"
            "call _vcrt32_cxx_frame_handler\n\t"
            "addl $20, %esp\n\t"
            "ret");
}

__declspec(dllexport) void __stdcall _CxxThrowException(void* obj, const void* throw_info)
{
    if (!obj && !throw_info)
        duet_cxx32_rethrow(); /* `throw;` */
    duet_cxx_throw32(obj, throw_info);
    __asm__ volatile("ud2" ::: "memory");
    __builtin_unreachable();
}

/* std::terminate for compiler-generated code (noexcept functions). */
__declspec(dllexport) __attribute__((noreturn)) void __std_terminate(void)
{
    duet_seh32_terminate(DUET32_CXX_TERMINATE_CODE);
}

__declspec(dllexport) int _purecall(void)
{
    duet_syscall1(0 /* SYS_EXIT */, 3u);
    __asm__ volatile("ud2" ::: "memory");
    __builtin_unreachable();
}

__declspec(dllexport) void __report_gsfailure(void)
{
    duet_syscall1(0 /* SYS_EXIT */, 0xC0000409u);
    __asm__ volatile("ud2" ::: "memory");
    __builtin_unreachable();
}

struct __std_exception_data32
{
    const char* _What;
    unsigned char _DoFree;
};

__declspec(dllexport) void __std_exception_copy(const struct __std_exception_data32* from,
                                                struct __std_exception_data32* to)
{
    if (!from || !to)
        return;
    to->_What = (const char*)0;
    to->_DoFree = 0;
    if (!from->_What)
        return;
    if (!from->_DoFree)
    {
        to->_What = from->_What;
        return;
    }
    size_t n = 0;
    while (from->_What[n])
        ++n;
    char* copy = (char*)(ULONG)duet_syscall2(194 /* SYS_HEAPEX_ALLOC */, 0x50000000u, n + 1u);
    if (!copy)
        return;
    memcpy(copy, from->_What, n + 1u);
    to->_What = copy;
    to->_DoFree = 1;
}

__declspec(dllexport) void __std_exception_destroy(struct __std_exception_data32* data)
{
    if (data && data->_DoFree && data->_What)
        duet_syscall2(195 /* SYS_HEAPEX_FREE */, 0x50000000u, (ULONG)data->_What);
    if (data)
    {
        data->_What = (const char*)0;
        data->_DoFree = 0;
    }
}

__declspec(dllexport) void __std_type_info_destroy_list(void* root)
{
    (void)root;
}

__declspec(dllexport) int __std_type_info_compare(const void* lhs, const void* rhs)
{
    if (lhs == rhs)
        return 0;
    const char* a = (const char*)lhs + 4;
    const char* b = (const char*)rhs + 4;
    while (*a && *a == *b)
    {
        ++a;
        ++b;
    }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

__declspec(dllexport) const char* __std_type_info_name(void* data, void* list)
{
    (void)list;
    if (!data)
        return "";
    return (const char*)data + 4;
}

/* What the innermost running catch handles. Outside a catch both return a
 * cell that reads as null; it is reset on every call because the caller may
 * write through the pointer. */
__declspec(dllexport) void** __current_exception(void)
{
    static void* none;
    DUET32_CXX_CATCH_GUARD* current = duet_cxx32_current_catch();
    if (current)
        return &current->Record;
    none = (void*)0;
    return &none;
}

__declspec(dllexport) void** __current_exception_context(void)
{
    static void* none;
    DUET32_CXX_CATCH_GUARD* current = duet_cxx32_current_catch();
    if (current)
        return &current->Context;
    none = (void*)0;
    return &none;
}

__declspec(dllexport) int __uncaught_exceptions(void)
{
    return duet_cxx32_uncaught_exceptions();
}

__declspec(dllexport) int __stdcall __vcrt_InitializeCriticalSectionEx(void* cs, ULONG spin, ULONG flags)
{
    (void)spin;
    (void)flags;
    if (cs)
        memset(cs, 0, 24);
    return 1;
}
