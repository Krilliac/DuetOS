/*
 * userland/libs/ucrtbase/ucrtbase.c
 *
 * Freestanding DuetOS ucrtbase.dll. Retires the prior
 * UCRT runtime stubs in kernel/subsystems/win32/thunks.cpp.
 *
 * Covers:
 *   - Heap allocation: malloc, free, calloc, realloc,
 *     _aligned_malloc, _aligned_free.
 *   - Terminators: exit, _exit.
 *   - CRT startup shims: _initterm, _initterm_e, _cexit,
 *     _c_exit, _set_app_type, __setusermatherr,
 *     _configthreadlocale.
 *   - String intrinsics (aliased from msvcrt — ucrtbase
 *     exports them too in real Windows).
 *
 * Native syscalls used:
 *   SYS_EXIT = 0, SYS_HEAP_ALLOC = 11, SYS_HEAP_FREE = 12,
 *   SYS_HEAP_REALLOC = 15.
 *
 * Build: tools/build/build-ucrtbase-dll.sh at /base:0x10050000.
 */

typedef unsigned int UINT;
typedef unsigned long long size_t;

#include "../kernel32/kernel32_wpath.h"

#define UCRT_NORETURN __attribute__((noreturn))
#define DUET_USER_TRAP_UNREACHABLE()                                                                                   \
    do                                                                                                                 \
    {                                                                                                                  \
        __asm__ volatile("ud2" ::: "memory");                                                                          \
        __builtin_unreachable();                                                                                       \
    } while (0)

#define NO_BUILTIN_STR __attribute__((no_builtin("strlen", "strcmp", "strcpy", "strchr")))
#define NO_BUILTIN_MEM __attribute__((no_builtin("memset", "memcpy")))

/* Process-local errno / _doserrno slots shared across fopen/_open/_stat. */
static int g_errno = 0;
static unsigned long g_doserrno = 0;

static inline void ucrt_set_errno(int err, unsigned long dos_err)
{
    g_errno = err;
    g_doserrno = dos_err;
}

/* ------------------------------------------------------------------
 * Heap allocation
 * ------------------------------------------------------------------ */

__declspec(dllexport) void* malloc(size_t size)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)11) /* SYS_HEAP_ALLOC */, "D"((long long)size) : "memory");
    return (void*)rv;
}

__declspec(dllexport) void free(void* ptr)
{
    if (ptr == (void*)0)
        return;
    long long discard;
    __asm__ volatile("int $0x80"
                     : "=a"(discard)
                     : "a"((long long)12) /* SYS_HEAP_FREE */, "D"((long long)ptr)
                     : "memory");
}

__declspec(dllexport) NO_BUILTIN_MEM void* calloc(size_t n, size_t size)
{
    /* Overflow guard: `n * size` is the textbook calloc footgun.
     * Without this check, calloc(0x100000000, 0x100000000) wraps to
     * total=0, malloc returns a near-empty block, and the caller
     * writes off the end. Reject before the multiply. */
    if (n != 0 && size > (size_t)-1 / n)
        return (void*)0;
    const size_t total = n * size;
    void* p = malloc(total);
    if (p == (void*)0)
        return (void*)0;
    /* Zero-fill the returned region. Byte loop keeps clang
     * from recognising this as memset and calling itself. */
    unsigned char* b = (unsigned char*)p;
    for (size_t i = 0; i < total; ++i)
        b[i] = 0;
    return p;
}

__declspec(dllexport) void* realloc(void* ptr, size_t size)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)15) /* SYS_HEAP_REALLOC */, "D"((long long)ptr), "S"((long long)size)
                     : "memory");
    return (void*)rv;
}

/* _aligned_malloc / _aligned_free — v0 ignores the alignment
 * argument and treats them as plain malloc/free. Our heap
 * returns 8-byte-aligned blocks anyway, which covers every
 * caller today (CRT callers that ask for 16 or 32 get 8, but
 * no existing PE has tripped on that yet). A follow-up can
 * add real alignment by over-allocating + storing a back-
 * pointer. */
__declspec(dllexport) void* _aligned_malloc(size_t size, size_t alignment)
{
    (void)alignment;
    return malloc(size);
}

__declspec(dllexport) void _aligned_free(void* ptr)
{
    free(ptr);
}

/* ------------------------------------------------------------------
 * Terminators (noreturn)
 * ------------------------------------------------------------------ */

#ifndef DUETOS_UCRTBASE_HOST_TEST
#include "../common/duet_process_exit.h"

/* SYS_PROCESS_TERMINATE on the current process: ends every thread and makes
 * `code` the process exit code. SYS_EXIT would end only the calling thread. */
static UCRT_NORETURN void ucrt_sys_process_exit(unsigned int code)
{
    duet_process_fatal_exit(code);
}
#endif /* !DUETOS_UCRTBASE_HOST_TEST */

__declspec(dllexport) UCRT_NORETURN void exit(int code)
{
    ucrt_sys_process_exit((unsigned int)code);
}

__declspec(dllexport) UCRT_NORETURN void _exit(int code)
{
    ucrt_sys_process_exit((unsigned int)code);
}

/* ------------------------------------------------------------------
 * CRT startup no-ops
 *
 * These are called by the MSVC CRT's entry glue during
 * process init. Real implementations iterate function-pointer
 * tables (_initterm) or install error handlers. Our PEs have
 * been running with flat-stub return-zero versions of these
 * — preserving that behaviour keeps every existing PE
 * stable.
 * ------------------------------------------------------------------ */

/* void _initterm(PVPFV first, PVPFV last); — iterate the
 * [first, last) range of void(*)(void) function pointers and
 * call each. Real Windows does this; our flat stub skipped
 * it. Preserve the flat-stub behaviour (no-op) for now. */
__declspec(dllexport) void _initterm(void** first, void** last)
{
    if (!first || !last)
        return;
    for (void** p = first; p < last; ++p)
    {
        if (*p)
            ((void (*)(void))(*p))();
    }
}

/* int _initterm_e(PVFV first, PVFV last); — like _initterm
 * but each callback returns int; stop on first non-zero.
 * Return 0 (success). */
__declspec(dllexport) int _initterm_e(void** first, void** last)
{
    if (!first || !last)
        return 0;
    for (void** p = first; p < last; ++p)
    {
        if (*p)
        {
            int rc = ((int (*)(void))(*p))();
            if (rc != 0)
                return rc;
        }
    }
    return 0;
}

__declspec(dllexport) void _cexit(void) {}
__declspec(dllexport) void _c_exit(void) {}
__declspec(dllexport) void _set_app_type(int t)
{
    (void)t;
}
__declspec(dllexport) int __setusermatherr(void* handler)
{
    (void)handler;
    return 0;
}
__declspec(dllexport) int _configthreadlocale(int per_thread)
{
    (void)per_thread;
    return 0;
}

/* ------------------------------------------------------------------
 * Thread creation — _beginthread + _beginthreadex.
 *
 * Both wrap SYS_THREAD_CREATE (syscall 45) which spawns a new Task
 * sharing the caller's Process / AddressSpace / cap set. The kernel
 * returns a Win32 pseudo-handle (kWin32ThreadBase + slot, i.e.
 * 0x400..0x417) on success or a negative errno on failure
 * (cap denied, slot-table full, etc.). _beginthread's "auto-close" semantic is
 * a no-op here because the kernel reclaims slots on thread exit
 * regardless of CloseHandle calls.
 *
 * The MSVC CRT signature differences:
 *   _beginthread(start, stack, arg) — start returns void
 *   _beginthreadex(security, stack, start, arg, initflag, *thrdid)
 *                                 — start returns unsigned int
 * The kernel doesn't care about the start function's return type
 * (a thread that returns from its entry function lands in the
 * kernel-side teardown either way), so both signatures route to
 * the same syscall. stack_size is forwarded in rdx (0 = default
 * 64 KiB; clamped to [64 KiB, 4 MiB]).
 *
 * SYS_THREAD_CREATE = 45 takes:
 *   rdi = user-mode start VA
 *   rsi = user-mode arg
 *   rdx = requested stack reserve in bytes
 * and returns the handle in rax.
 * ------------------------------------------------------------------ */

typedef unsigned long long uintptr_t;

static inline long long ucrt_thread_create(void* start, void* arg, unsigned stack_size)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)45) /* SYS_THREAD_CREATE */, "D"((long long)(unsigned long long)start),
                       "S"((long long)(unsigned long long)arg), "d"((long long)(unsigned long long)stack_size)
                     : "memory");
    return rv;
}

__declspec(dllexport) uintptr_t _beginthread(void (*start)(void*), unsigned stack_size, void* arg)
{
    if (start == 0)
    {
        return (uintptr_t)-1L;
    }
    const long long handle = ucrt_thread_create((void*)start, arg, stack_size);
    return handle < 0 ? (uintptr_t)-1L : (uintptr_t)handle;
}

__declspec(dllexport) uintptr_t _beginthreadex(void* security, unsigned stack_size, unsigned (*start)(void*), void* arg,
                                               unsigned initflag, unsigned* thrdaddr)
{
    (void)security;
    (void)initflag;
    if (start == 0)
    {
        return 0;
    }
    const long long handle = ucrt_thread_create((void*)start, arg, stack_size);
    if (handle < 0)
    {
        if (thrdaddr != 0)
        {
            *thrdaddr = 0;
        }
        return 0;
    }
    if (thrdaddr != 0)
    {
        // Use the low bits of the handle as the thread-id surrogate.
        // Win32 thread IDs are u32; the handle base 0x400 fits.
        *thrdaddr = (unsigned)((uintptr_t)handle & 0xFFFFFFFFu);
    }
    return (uintptr_t)handle;
}

__declspec(dllexport) void _endthread(void)
{
    // Thread exit is reached either by returning from the start
    // function (kernel-side teardown handles that) or by an
    // explicit ExitThread / SYS_EXIT. _endthread is the legacy
    // "I'm done" marker; route to SYS_EXIT(0) so the calling
    // thread cleanly leaves.
    long long discard;
    __asm__ volatile("int $0x80" : "=a"(discard) : "a"((long long)0) /* SYS_EXIT */, "D"((long long)0) : "memory");
    (void)discard;
}

__declspec(dllexport) void _endthreadex(unsigned retval)
{
    (void)retval;
    long long discard;
    __asm__ volatile("int $0x80" : "=a"(discard) : "a"((long long)0) /* SYS_EXIT */, "D"((long long)retval) : "memory");
    (void)discard;
}

/* ------------------------------------------------------------------
 * String intrinsics — duplicated from msvcrt so PEs that import
 * `ucrtbase.dll!strlen` resolve via this DLL instead of the
 * flat stubs. Real Windows exports these from both msvcrt and
 * ucrtbase; we follow the convention.
 * ------------------------------------------------------------------ */

__declspec(dllexport) NO_BUILTIN_STR size_t strlen(const char* s)
{
    size_t n = 0;
    while (s[n])
        ++n;
    return n;
}

__declspec(dllexport) NO_BUILTIN_STR int strcmp(const char* a, const char* b)
{
    while (*a && *a == *b)
    {
        ++a;
        ++b;
    }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

__declspec(dllexport) NO_BUILTIN_STR char* strcpy(char* dst, const char* src)
{
    char* d = dst;
    while ((*d++ = *src++) != 0)
    { /* copy including NUL */
    }
    return dst;
}

__declspec(dllexport) NO_BUILTIN_STR char* strchr(const char* s, int c)
{
    const char ch = (char)c;
    for (;; ++s)
    {
        if (*s == ch)
            return (char*)s;
        if (*s == 0)
            return (char*)0;
    }
}

/* ------------------------------------------------------------------
 * Number conversion
 *
 * Retires the api-ms-win-crt-convert atoi / atol / strtol /
 * strtoul aliases. Small loops, well-defined semantics, no
 * syscall needed.
 *
 * MSVC-ABI sizes (LLP64):
 *   int           = 32-bit
 *   long          = 32-bit  <- not 64, unlike Unix!
 *   long long     = 64-bit
 * ------------------------------------------------------------------ */

typedef int atoi_int;
typedef long atoi_long; /* MSVC long = 32-bit */
typedef unsigned long atoi_ulong;

static int is_space(int c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v';
}

static int digit_value(int c, int base)
{
    int v;
    if (c >= '0' && c <= '9')
        v = c - '0';
    else if (c >= 'a' && c <= 'z')
        v = c - 'a' + 10;
    else if (c >= 'A' && c <= 'Z')
        v = c - 'A' + 10;
    else
        return -1;
    return v < base ? v : -1;
}

__declspec(dllexport) atoi_int atoi(const char* s)
{
    while (is_space(*s))
        ++s;
    int neg = 0;
    if (*s == '-')
    {
        neg = 1;
        ++s;
    }
    else if (*s == '+')
        ++s;
    atoi_int v = 0;
    while (*s >= '0' && *s <= '9')
    {
        v = v * 10 + (*s - '0');
        ++s;
    }
    return neg ? -v : v;
}

__declspec(dllexport) atoi_long atol(const char* s)
{
    /* atol returns long (32-bit on MSVC); reuse atoi body. */
    return (atoi_long)atoi(s);
}

__declspec(dllexport) atoi_long strtol(const char* s, char** endptr, int base)
{
    const char* p = s;
    while (is_space(*p))
        ++p;
    int neg = 0;
    if (*p == '-')
    {
        neg = 1;
        ++p;
    }
    else if (*p == '+')
        ++p;
    /* Auto-detect base when caller passes 0. */
    if (base == 0)
    {
        if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X'))
        {
            p += 2;
            base = 16;
        }
        else if (p[0] == '0')
        {
            ++p;
            base = 8;
        }
        else
            base = 10;
    }
    else if (base == 16 && p[0] == '0' && (p[1] == 'x' || p[1] == 'X'))
        p += 2;

    atoi_long v = 0;
    int dv;
    while ((dv = digit_value(*p, base)) >= 0)
    {
        v = v * base + dv;
        ++p;
    }
    if (endptr != (char**)0)
        *endptr = (char*)p;
    return neg ? -v : v;
}

__declspec(dllexport) atoi_ulong strtoul(const char* s, char** endptr, int base)
{
    /* Same parse as strtol but no sign handling on the
     * output — however we still accept a leading sign as
     * MSVC does (negation wraps modulo 2^32). */
    const char* p = s;
    while (is_space(*p))
        ++p;
    int neg = 0;
    if (*p == '-')
    {
        neg = 1;
        ++p;
    }
    else if (*p == '+')
        ++p;
    if (base == 0)
    {
        if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X'))
        {
            p += 2;
            base = 16;
        }
        else if (p[0] == '0')
        {
            ++p;
            base = 8;
        }
        else
            base = 10;
    }
    else if (base == 16 && p[0] == '0' && (p[1] == 'x' || p[1] == 'X'))
        p += 2;

    atoi_ulong v = 0;
    int dv;
    while ((dv = digit_value(*p, base)) >= 0)
    {
        v = v * (atoi_ulong)base + (atoi_ulong)dv;
        ++p;
    }
    if (endptr != (char**)0)
        *endptr = (char*)p;
    return neg ? (atoi_ulong)(-(atoi_long)v) : v;
}

/* ------------------------------------------------------------------
 * C++ runtime helpers
 *
 * terminate() / _invalid_parameter_noinfo_noreturn() — the
 * C++ runtime's abort paths. Both end the whole process with a
 * distinguishing exit code.
 * ------------------------------------------------------------------ */

__declspec(dllexport) UCRT_NORETURN void terminate(void)
{
    /* MSVC's convention: exit code 3 after abort-signal. */
    ucrt_sys_process_exit(3u);
}

__declspec(dllexport) UCRT_NORETURN void _invalid_parameter_noinfo_noreturn(void)
{
    ucrt_sys_process_exit(0xC000000Du); /* STATUS_INVALID_PARAMETER */
}

/* ------------------------------------------------------------------
 * Minimal printf family
 *
 * Supports: %d, %i, %u, %x, %X, %p, %s, %c, %%, with optional
 * width (unpadded or 0-padded) and long/long-long modifiers
 * (l, ll, z). Enough for ~95% of real programs' format strings.
 *
 * No floating-point (%f, %g). No %n (security). No locale.
 * vsnprintf is the base; others forward to it.
 * ------------------------------------------------------------------ */

typedef unsigned long long va_list_slot;

static int emit_char(char* buf, size_t cap, size_t* pos, char c)
{
    if (buf && *pos + 1 < cap)
        buf[*pos] = c;
    (*pos)++;
    return 1;
}

static void emit_str(char* buf, size_t cap, size_t* pos, const char* s, size_t n)
{
    for (size_t i = 0; i < n; ++i)
        emit_char(buf, cap, pos, s[i]);
}

static void emit_pad(char* buf, size_t cap, size_t* pos, int width, int printed, char fill)
{
    while (printed < width)
    {
        emit_char(buf, cap, pos, fill);
        ++printed;
    }
}

static int fmt_int(char* tmp, unsigned long long v, int base, int upper)
{
    /* Writes digits backward into tmp[32], returns length. */
    int n = 0;
    const char* digits = upper ? "0123456789ABCDEF" : "0123456789abcdef";
    if (v == 0)
    {
        tmp[n++] = '0';
        return n;
    }
    while (v)
    {
        tmp[n++] = digits[v % (unsigned)base];
        v /= (unsigned)base;
    }
    return n;
}

/* __builtin_va_list integrates with SysV ABI va_args; on
 * Windows x64 ABI the compiler handles the register<->memory
 * shuffle itself. We just read through the built-in macros. */
#define va_list __builtin_va_list
#define va_start __builtin_va_start
#define va_end __builtin_va_end
#define va_arg_ptr(ap, type) (__builtin_va_arg(ap, type))

static void emit_wstr(char* buf, size_t cap, size_t* pos, const unsigned short* ws, size_t n)
{
    for (size_t i = 0; i < n; ++i)
    {
        unsigned short wc = ws[i];
        if (wc < 0x80u)
            emit_char(buf, cap, pos, (char)wc);
        else if (wc < 0x800u)
        {
            emit_char(buf, cap, pos, (char)(0xC0u | (wc >> 6)));
            emit_char(buf, cap, pos, (char)(0x80u | (wc & 0x3Fu)));
        }
        else
        {
            emit_char(buf, cap, pos, (char)(0xE0u | (wc >> 12)));
            emit_char(buf, cap, pos, (char)(0x80u | ((wc >> 6) & 0x3Fu)));
            emit_char(buf, cap, pos, (char)(0x80u | (wc & 0x3Fu)));
        }
    }
}

static void fmt_float_emit(char* buf, size_t cap, size_t* pos, double val, char spec, int width, int prec, int left,
                           char pad, int plus_sign, int space_sign, int alt_form)
{
    union
    {
        double d;
        unsigned long long u;
    } fb;
    fb.d = val;
    int neg = (int)((fb.u >> 63) & 1ULL);
    unsigned long long abs_u = fb.u & 0x7FFFFFFFFFFFFFFFULL;
    char sign_ch = neg ? '-' : (plus_sign ? '+' : (space_sign ? ' ' : 0));
    int upper = (spec == 'F' || spec == 'E' || spec == 'G');

    if ((abs_u >> 52) == 0x7FFULL)
    {
        const char* tag = ((abs_u & 0xFFFFFFFFFFFFFULL) != 0ULL) ? (upper ? "NAN" : "nan") : (upper ? "INF" : "inf");
        int total = 3 + (sign_ch ? 1 : 0);
        if (!left)
            emit_pad(buf, cap, pos, width, total, ' ');
        if (sign_ch)
            emit_char(buf, cap, pos, sign_ch);
        emit_str(buf, cap, pos, tag, 3);
        if (left)
            emit_pad(buf, cap, pos, width, total, ' ');
        return;
    }

    if (neg)
        val = -val;
    if (prec < 0)
        prec = 6;
    if (prec > 18)
        prec = 18;

    int use_exp = (spec == 'e' || spec == 'E');
    int is_g = (spec == 'g' || spec == 'G');
    int exp10 = 0;
    double scaled = val;
    if (val > 0.0 && (use_exp || is_g || val >= 1e18))
    {
        while (scaled >= 10.0)
        {
            scaled *= 0.1;
            ++exp10;
        }
        while (scaled > 0.0 && scaled < 1.0)
        {
            scaled *= 10.0;
            --exp10;
        }
    }
    if (is_g)
    {
        int p = (prec == 0) ? 1 : prec;
        if (val == 0.0)
        {
            use_exp = 0;
            prec = alt_form ? (p - 1) : 0;
        }
        else if (exp10 < -4 || exp10 >= p)
        {
            use_exp = 1;
            prec = p - 1;
        }
        else
        {
            use_exp = 0;
            prec = p - 1 - exp10;
            if (prec < 0)
                prec = 0;
        }
    }

    char out[96];
    int oi = 0;
    if (sign_ch)
        out[oi++] = sign_ch;

    double work = use_exp ? scaled : val;
    double round_inc = 0.5;
    for (int i = 0; i < prec; ++i)
        round_inc *= 0.1;
    work += round_inc;
    if (use_exp && work >= 10.0)
    {
        work *= 0.1;
        ++exp10;
    }

    unsigned long long ipart = (unsigned long long)work;
    double fpart = work - (double)ipart;
    char itmp[32];
    int in = fmt_int(itmp, ipart, 10, 0);
    for (int i = in - 1; i >= 0 && oi < 70; --i)
        out[oi++] = itmp[i];

    int frac_start = oi;
    if (prec > 0 || alt_form)
    {
        out[oi++] = '.';
        for (int i = 0; i < prec && oi < 84; ++i)
        {
            fpart *= 10.0;
            int d = (int)fpart;
            if (d < 0)
                d = 0;
            if (d > 9)
                d = 9;
            out[oi++] = (char)('0' + d);
            fpart -= (double)d;
        }
        if (is_g && !alt_form)
        {
            while (oi > frac_start + 1 && out[oi - 1] == '0')
                --oi;
            if (oi == frac_start + 1 && out[oi - 1] == '.')
                --oi;
        }
    }

    if (use_exp && oi < 88)
    {
        out[oi++] = upper ? 'E' : 'e';
        int ae = exp10;
        if (ae < 0)
        {
            out[oi++] = '-';
            ae = -ae;
        }
        else
        {
            out[oi++] = '+';
        }
        if (ae < 10)
            out[oi++] = '0';
        char etmp[16];
        int en = fmt_int(etmp, (unsigned long long)ae, 10, 0);
        for (int i = en - 1; i >= 0 && oi < 95; --i)
            out[oi++] = etmp[i];
    }

    if (!left)
        emit_pad(buf, cap, pos, width, oi, pad);
    emit_str(buf, cap, pos, out, (size_t)oi);
    if (left)
        emit_pad(buf, cap, pos, width, oi, ' ');
}

static int vfmt_ex(char* buf, size_t cap, const char* fmt, va_list ap, int wide_fmt)
{
    size_t pos = 0;
    if (!fmt)
    {
        if (buf && cap > 0)
            buf[0] = 0;
        return 0;
    }
    while (*fmt)
    {
        if (*fmt != '%')
        {
            emit_char(buf, cap, &pos, *fmt++);
            continue;
        }
        ++fmt;
        /* Flags */
        int left = 0;
        int plus_sign = 0;
        int space_sign = 0;
        int alt_form = 0;
        char pad = ' ';
        while (*fmt == '-' || *fmt == '0' || *fmt == '+' || *fmt == ' ' || *fmt == '#')
        {
            if (*fmt == '-')
                left = 1;
            else if (*fmt == '0')
                pad = '0';
            else if (*fmt == '+')
                plus_sign = 1;
            else if (*fmt == ' ')
                space_sign = 1;
            else if (*fmt == '#')
                alt_form = 1;
            ++fmt;
        }
        if (left)
            pad = ' ';
        /* Width (decimal or '*'). */
        int width = 0;
        if (*fmt == '*')
        {
            width = va_arg_ptr(ap, int);
            if (width < 0)
            {
                left = 1;
                width = -width;
            }
            ++fmt;
        }
        else
        {
            while (*fmt >= '0' && *fmt <= '9')
                width = width * 10 + (*fmt++ - '0');
        }
        /* Precision (optional '.N' or '.*'). */
        int prec = -1;
        if (*fmt == '.')
        {
            ++fmt;
            if (*fmt == '*')
            {
                prec = va_arg_ptr(ap, int);
                ++fmt;
            }
            else
            {
                prec = 0;
                while (*fmt >= '0' && *fmt <= '9')
                    prec = prec * 10 + (*fmt++ - '0');
            }
        }
        /* Length modifier:
         * 0 = default, 1 = l, 2 = ll / I64 / j, 3 = z / t / I, 4 = h / hh */
        int mod = 0;
        if (*fmt == 'I')
        {
            ++fmt;
            if (fmt[0] == '6' && fmt[1] == '4')
            {
                mod = 2;
                fmt += 2;
            }
            else if (fmt[0] == '3' && fmt[1] == '2')
            {
                mod = 0;
                fmt += 2;
            }
            else
            {
                mod = 3;
            }
        }
        else if (*fmt == 'l')
        {
            mod = 1;
            ++fmt;
            if (*fmt == 'l')
            {
                mod = 2;
                ++fmt;
            }
        }
        else if (*fmt == 'h')
        {
            mod = 4;
            ++fmt;
            if (*fmt == 'h')
                ++fmt;
        }
        else if (*fmt == 'z' || *fmt == 't')
        {
            mod = 3;
            ++fmt;
        }
        else if (*fmt == 'j')
        {
            mod = 2;
            ++fmt;
        }
        else if (*fmt == 'L')
        {
            ++fmt;
        }
        char spec = *fmt++;
        if (spec == 0)
            break;
        char tmp[32];
        switch (spec)
        {
        case 'c':
        case 'C':
        {
            int c = va_arg_ptr(ap, int);
            char ch = (char)(c & 0xFF);
            if (!left)
                emit_pad(buf, cap, &pos, width, 1, pad);
            emit_char(buf, cap, &pos, ch);
            if (left)
                emit_pad(buf, cap, &pos, width, 1, ' ');
            break;
        }
        case 's':
        case 'S':
        {
            /* Windows printf convention:
             *   narrow fmt: %s/%hs = char*, %ls/%S = wchar_t*
             *   wide fmt:   %s/%ls = wchar_t*, %hs/%S = char* */
            int is_wide_arg = 0;
            if (spec == 'S')
                is_wide_arg = !wide_fmt;
            else if (mod == 1)
                is_wide_arg = 1;
            else if (mod == 4)
                is_wide_arg = 0;
            else
                is_wide_arg = wide_fmt;

            if (is_wide_arg)
            {
                const unsigned short* ws = va_arg_ptr(ap, const unsigned short*);
                if (!ws)
                {
                    const char* null_s = "(null)";
                    size_t n = 6;
                    if (prec >= 0 && (size_t)prec < n)
                        n = (size_t)prec;
                    if (!left)
                        emit_pad(buf, cap, &pos, width, (int)n, pad);
                    emit_str(buf, cap, &pos, null_s, n);
                    if (left)
                        emit_pad(buf, cap, &pos, width, (int)n, ' ');
                }
                else
                {
                    size_t n = 0;
                    while (ws[n] && (prec < 0 || (int)n < prec))
                        ++n;
                    if (!left)
                        emit_pad(buf, cap, &pos, width, (int)n, pad);
                    emit_wstr(buf, cap, &pos, ws, n);
                    if (left)
                        emit_pad(buf, cap, &pos, width, (int)n, ' ');
                }
            }
            else
            {
                const char* s = va_arg_ptr(ap, const char*);
                if (!s)
                    s = "(null)";
                size_t n = 0;
                while (s[n] && (prec < 0 || (int)n < prec))
                    ++n;
                if (!left)
                    emit_pad(buf, cap, &pos, width, (int)n, pad);
                emit_str(buf, cap, &pos, s, n);
                if (left)
                    emit_pad(buf, cap, &pos, width, (int)n, ' ');
            }
            break;
        }
        case 'd':
        case 'i':
        {
            long long v;
            if (mod == 2)
                v = va_arg_ptr(ap, long long);
            else if (mod == 3)
                v = (long long)va_arg_ptr(ap, size_t);
            else if (mod == 1)
                v = va_arg_ptr(ap, long);
            else
                v = va_arg_ptr(ap, int);
            int neg = 0;
            unsigned long long u;
            if (v < 0)
            {
                neg = 1;
                u = 0ULL - (unsigned long long)v;
            }
            else
                u = (unsigned long long)v;
            char sign_ch = neg ? '-' : (plus_sign ? '+' : (space_sign ? ' ' : 0));
            int n = fmt_int(tmp, u, 10, 0);
            if (prec == 0 && u == 0)
                n = 0;
            int zpad = (prec > n) ? (prec - n) : 0;
            int total = n + zpad + (sign_ch ? 1 : 0);
            char use_pad = (prec >= 0) ? ' ' : pad;
            if (!left && use_pad == ' ')
                emit_pad(buf, cap, &pos, width, total, ' ');
            if (sign_ch)
                emit_char(buf, cap, &pos, sign_ch);
            if (!left && use_pad == '0')
                emit_pad(buf, cap, &pos, width, total, '0');
            for (int i = 0; i < zpad; ++i)
                emit_char(buf, cap, &pos, '0');
            for (int i = n - 1; i >= 0; --i)
                emit_char(buf, cap, &pos, tmp[i]);
            if (left)
                emit_pad(buf, cap, &pos, width, total, ' ');
            break;
        }
        case 'u':
        case 'o':
        case 'x':
        case 'X':
        {
            unsigned long long v;
            if (mod == 2)
                v = va_arg_ptr(ap, unsigned long long);
            else if (mod == 3)
                v = va_arg_ptr(ap, size_t);
            else if (mod == 1)
                v = va_arg_ptr(ap, unsigned long);
            else
                v = va_arg_ptr(ap, unsigned int);
            int base = (spec == 'u') ? 10 : (spec == 'o' ? 8 : 16);
            int upper = (spec == 'X');
            int n = fmt_int(tmp, v, base, upper);
            if (prec == 0 && v == 0)
                n = 0;
            int zpad = (prec > n) ? (prec - n) : 0;
            const char* pfx = "";
            int pfx_len = 0;
            if (alt_form && v != 0)
            {
                if (spec == 'x')
                {
                    pfx = "0x";
                    pfx_len = 2;
                }
                else if (spec == 'X')
                {
                    pfx = "0X";
                    pfx_len = 2;
                }
                else if (spec == 'o' && zpad == 0)
                {
                    pfx = "0";
                    pfx_len = 1;
                }
            }
            int total = pfx_len + zpad + n;
            char use_pad = (prec >= 0) ? ' ' : pad;
            if (!left && use_pad == ' ')
                emit_pad(buf, cap, &pos, width, total, ' ');
            if (pfx_len)
                emit_str(buf, cap, &pos, pfx, (size_t)pfx_len);
            if (!left && use_pad == '0')
                emit_pad(buf, cap, &pos, width, total, '0');
            for (int i = 0; i < zpad; ++i)
                emit_char(buf, cap, &pos, '0');
            for (int i = n - 1; i >= 0; --i)
                emit_char(buf, cap, &pos, tmp[i]);
            if (left)
                emit_pad(buf, cap, &pos, width, total, ' ');
            break;
        }
        case 'p':
        {
            unsigned long long v = (unsigned long long)va_arg_ptr(ap, void*);
            int n = fmt_int(tmp, v, 16, 0);
            int total = 2 + n;
            if (!left)
                emit_pad(buf, cap, &pos, width, total, ' ');
            emit_str(buf, cap, &pos, "0x", 2);
            for (int i = n - 1; i >= 0; --i)
                emit_char(buf, cap, &pos, tmp[i]);
            if (left)
                emit_pad(buf, cap, &pos, width, total, ' ');
            break;
        }
        case 'f':
        case 'F':
        case 'e':
        case 'E':
        case 'g':
        case 'G':
        {
            double fv = va_arg_ptr(ap, double);
            fmt_float_emit(buf, cap, &pos, fv, spec, width, prec, left, pad, plus_sign, space_sign, alt_form);
            break;
        }
        case 'n':
        {
            int* np = va_arg_ptr(ap, int*);
            if (np)
                *np = (int)pos;
            break;
        }
        case '%':
            emit_char(buf, cap, &pos, '%');
            break;
        default:
            /* Unknown spec — emit literally for visibility. */
            emit_char(buf, cap, &pos, '%');
            emit_char(buf, cap, &pos, spec);
            break;
        }
    }
    if (buf && cap > 0)
        buf[pos < cap ? pos : cap - 1] = 0;
    return (int)pos;
}

static int vfmt(char* buf, size_t cap, const char* fmt, va_list ap)
{
    return vfmt_ex(buf, cap, fmt, ap, 0);
}

__declspec(dllexport) int vsnprintf(char* buf, size_t cap, const char* fmt, va_list ap)
{
    return vfmt(buf, cap, fmt, ap);
}

__declspec(dllexport) int snprintf(char* buf, size_t cap, const char* fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int n = vfmt(buf, cap, fmt, ap);
    va_end(ap);
    return n;
}

/* GS-04: sprintf is UNBOUNDED by the C/MSVC contract — its signature
 * carries no destination size, so the cap below is effectively unlimited
 * (0x7FFFFFFF) and the caller alone is responsible for sizing buf. An
 * over-long result overruns the caller's buffer; this is confined to the
 * guest PE's own address space (no kernel/cross-process reach). Prefer
 * snprintf (above) for any output whose length is not provably bounded. */
__declspec(dllexport) int sprintf(char* buf, const char* fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int n = vfmt(buf, 0x7FFFFFFF, fmt, ap);
    va_end(ap);
    return n;
}

__declspec(dllexport) int _vsnprintf(char* buf, size_t cap, const char* fmt, va_list ap)
{
    return vfmt(buf, cap, fmt, ap);
}

/* printf family - direct to stdout via SYS_WRITE. Output is uncapped:
 * a call formats into a stack scratch first and, when the text is
 * longer (the formatter always reports the full length), formats again
 * from a va_copy into an exact-size malloc block (ucrt_vfmt_full); the
 * console then receives it in UCRT_WRITE_CHUNK pieces. Only a failed
 * allocation limits a call (the stack prefix is written, -1 returned). */

static void sys_write_bytes(const char* p, size_t n)
{
    long long discard;
    __asm__ volatile("int $0x80"
                     : "=a"(discard)
                     : "a"((long long)2), /* SYS_WRITE */
                       "D"((long long)1), /* fd=1 */
                       "S"((long long)p), "d"((long long)n)
                     : "memory");
}

#define UCRT_WRITE_CHUNK 4096u

static void sys_write_chunked(const char* p, size_t n)
{
    while (n > 0)
    {
        const size_t k = n < UCRT_WRITE_CHUNK ? n : UCRT_WRITE_CHUNK;
        sys_write_bytes(p, k);
        p += k;
        n -= k;
    }
}

/* Formatted text: `p` is the caller's stack scratch or (heap) a malloc
 * block owned by this struct; n == -1 when the full text could not be
 * produced (p then holds the truncated stack prefix). */
typedef struct
{
    char* p;
    int n;
    int heap;
} UcrtText;

static void ucrt_text_release(UcrtText* t)
{
    if (t->heap && t->p)
        free(t->p);
    t->p = (char*)0;
    t->heap = 0;
}

/* Bytes to emit for `t` given the stack scratch size. */
static size_t ucrt_text_len(const UcrtText* t, size_t stack_cap)
{
    if (t->n >= 0)
        return (size_t)t->n;
    return stack_cap > 0 ? stack_cap - 1u : 0u;
}

static UcrtText ucrt_vfmt_full(char* stack, size_t cap, const char* fmt, va_list ap, int wide)
{
    UcrtText t;
    va_list again;
    __builtin_va_copy(again, ap);
    const int n = vfmt_ex(stack, cap, fmt, ap, wide);
    t.p = stack;
    t.n = n;
    t.heap = 0;
    if (n < 0 || (size_t)n < cap)
    {
        va_end(again);
        return t;
    }
    char* big = (char*)malloc((size_t)n + 1u);
    if (!big)
    {
        va_end(again);
        t.n = -1;
        return t;
    }
    (void)vfmt_ex(big, (size_t)n + 1u, fmt, again, wide);
    va_end(again);
    t.p = big;
    t.heap = 1;
    return t;
}

__declspec(dllexport) int vprintf(const char* fmt, va_list ap)
{
    if (!fmt)
        return -1;
    char buf[1024];
    UcrtText t = ucrt_vfmt_full(buf, sizeof(buf), fmt, ap, 0);
    sys_write_chunked(t.p, ucrt_text_len(&t, sizeof(buf)));
    const int n = t.n;
    ucrt_text_release(&t);
    return n;
}

__declspec(dllexport) int printf(const char* fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    const int n = vprintf(fmt, ap);
    va_end(ap);
    return n;
}

__declspec(dllexport) int puts(const char* s)
{
    if (!s)
        s = "(null)";
    size_t n = 0;
    while (s[n])
        ++n;
    sys_write_chunked(s, n);
    sys_write_bytes("\n", 1);
    return (int)n + 1;
}

__declspec(dllexport) int putchar(int c)
{
    char b = (char)c;
    sys_write_bytes(&b, 1);
    return c;
}

/* ------------------------------------------------------------------
 * File streams
 *
 * v0 represents FILE* as a Win32 HANDLE wrapped in a 24-byte
 * struct allocated on the process heap (to match fopen() ->
 * fclose() lifetime). The struct stores {handle, eof_flag,
 * err_flag}. All fwrite/fread/fputs etc. route through the
 * Win32 read/write calls in kernel32.dll's stub page.
 *
 * stdin / stdout / stderr live in the data section as three
 * preallocated FILE structs with synthetic handles -10/-11/-12
 * (Win32 STD_INPUT/OUTPUT/ERROR_HANDLE DWORDs).
 * ------------------------------------------------------------------ */

/* Keep this freestanding mirror synchronized with Process's public file-
 * handle ABI: a [0x100,0x10F] low tag, a non-zero generation in bits
 * 12..30, and no bits above the PE32-positive ceiling. */
static int duetos_is_file_handle(long long handle)
{
    const unsigned long long raw = (unsigned long long)handle;
    const unsigned long long tag = raw & 0xFFFULL;
    const unsigned long long generation = raw >> 12;
    return raw <= 0x7FFFFFFFULL && generation != 0 && tag >= 0x100ULL && tag < 0x110ULL;
}

#define UCRT_READ_BUF_SIZE 4096

typedef struct ucrt_FILE
{
    long long handle; /* Win32 handle (kernel32 file-handle range, or stdio sentinel) */
    int eof;
    int err;
    int has_unget;
    unsigned char unget_ch;
    int _pad_unget;
    /* Backing fields returned by _get_stream_buffer_pointers for MSVC basic_filebuf. */
    char* std_buf_base;
    char* std_buf_ptr;
    int std_buf_cnt;
    int _pad_std_buf;
    /* Lazily allocated 4 KiB read-ahead buffer for fgetc/fgets/small fread calls. */
    unsigned char* rbuf;
    size_t rbuf_pos;
    size_t rbuf_len;
} FILE;

static FILE g_stdin = {0xFFFFFFF6LL, 0, 0, 0, 0, 0, (char*)0, (char*)0, 0, 0, (unsigned char*)0, 0, 0};
static FILE g_stdout = {0xFFFFFFF5LL, 0, 0, 0, 0, 0, (char*)0, (char*)0, 0, 0, (unsigned char*)0, 0, 0};
static FILE g_stderr = {0xFFFFFFF4LL, 0, 0, 0, 0, 0, (char*)0, (char*)0, 0, 0, (unsigned char*)0, 0, 0};

static int ucrt_is_std_in(long long h)
{
    return h == -10LL || h == 0xFFFFFFF6LL;
}

static int ucrt_is_std_out(long long h)
{
    return h == -11LL || h == 0xFFFFFFF5LL;
}

static int ucrt_is_std_err(long long h)
{
    return h == -12LL || h == 0xFFFFFFF4LL;
}

/* MSVC exports stdin/stdout/stderr via accessor functions
 * (__acrt_iob_func, _iob_func) and via the symbols
 * __iob_func. The flat stubs don't mention them; we expose
 * both the symbols and the accessor so future PEs can
 * link either shape. */
__declspec(dllexport) FILE* __acrt_iob_func(unsigned int index)
{
    switch (index)
    {
    case 0:
        return &g_stdin;
    case 1:
        return &g_stdout;
    case 2:
        return &g_stderr;
    default:
        return (FILE*)0;
    }
}

/* Real fopen: route to SYS_FILE_OPEN (20) which takes rdi =
 * ASCII path ptr, rsi = path length. Returns an opaque generation-
 * tagged kernel handle on success, or -1 on miss. Wrap that in a
 * FILE* allocated on the process heap.
 *
 * Mode string is parsed for 'r'/'w'/'a' for diagnostic /
 * read-vs-write disambiguation; v0 only really supports reads
 * but we still fail a write-mode open on an unknown path the
 * same way — returns NULL. */

#ifndef DUETOS_UCRTBASE_HOST_TEST
static long long ucrt_sys_heap_alloc_raw(long long sz)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)11) /* SYS_HEAP_ALLOC */, "D"(sz) : "memory");
    return rv;
}

static void ucrt_sys_heap_free_raw(void* p)
{
    long long discard;
    __asm__ volatile("int $0x80"
                     : "=a"(discard)
                     : "a"((long long)12) /* SYS_HEAP_FREE */, "D"((long long)p)
                     : "memory");
    (void)discard;
}

static long long ucrt_sys_open_raw(const char* p, long long len)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)20) /* SYS_FILE_OPEN */, "D"((long long)p), "S"(len)
                     : "memory");
    return duetos_is_file_handle(rv) ? rv : -1;
}

static long long ucrt_sys_close_raw(long long h)
{
    long long disc;
    __asm__ volatile("int $0x80" : "=a"(disc) : "a"((long long)22) /* SYS_FILE_CLOSE */, "D"(h) : "memory");
    return disc;
}

static long long ucrt_sys_seek_raw(long long h, long long off, long long whence)
{
    long long disc;
    __asm__ volatile("int $0x80"
                     : "=a"(disc)
                     : "a"((long long)23) /* SYS_FILE_SEEK */, "D"(h), "S"(off), "d"(whence)
                     : "memory");
    return disc;
}

static long long ucrt_sys_unlink_raw(const char* p, long long len)
{
    long long disc;
    __asm__ volatile("int $0x80"
                     : "=a"(disc)
                     : "a"((long long)143) /* SYS_FILE_UNLINK */, "D"((long long)p), "S"(len)
                     : "memory");
    return disc;
}

static long long ucrt_sys_create_raw(const char* p, long long len)
{
    long long created;
    register long long init_len __asm__("r10") = 0;
    __asm__ volatile("int $0x80"
                     : "=a"(created)
                     : "a"((long long)44) /* SYS_FILE_CREATE */, "D"((long long)p), "S"(len), "d"((long long)0),
                       "r"(init_len)
                     : "memory");
    return created;
}

static long long ucrt_sys_truncate_raw(long long h, long long sz)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)232) /* SYS_FILE_TRUNCATE */, "D"(h), "S"(sz) : "memory");
    return rv;
}

static long long ucrt_sys_query_attrs_raw(const char* p, long long len, void* info, long long cap)
{
    long long rv;
    register long long r10_cap __asm__("r10") = cap;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)151) /* SYS_FILE_QUERY_ATTRIBUTES */, "D"((long long)p), "S"(len),
                       "d"((long long)info), "r"(r10_cap)
                     : "memory");
    return rv;
}
#endif /* !DUETOS_UCRTBASE_HOST_TEST */

static FILE* alloc_FILE_wrapping(long long handle)
{
    /* Heap-allocate the FILE struct so fclose can free it. SYS_HEAP_ALLOC = 11. */
    long long rv = ucrt_sys_heap_alloc_raw((long long)sizeof(FILE));
    if (rv == 0)
    {
        if (duetos_is_file_handle(handle))
            (void)ucrt_sys_close_raw(handle);
        return (FILE*)0;
    }
    FILE* f = (FILE*)rv;
    f->handle = handle;
    f->eof = 0;
    f->err = 0;
    f->has_unget = 0;
    f->unget_ch = 0;
    f->_pad_unget = 0;
    f->std_buf_base = (char*)0;
    f->std_buf_ptr = (char*)0;
    f->std_buf_cnt = 0;
    f->_pad_std_buf = 0;
    f->rbuf = (unsigned char*)0;
    f->rbuf_pos = 0;
    f->rbuf_len = 0;
    return f;
}

static long long ucrt_norm_path(const char* in, char* out, int cap, int* is_rel_out)
{
    if (!in || !out || cap < 16)
        return 0;
    int i = 0;
    while ((in[i] == '\\' || in[i] == '/') && (in[i + 1] == '\\' || in[i + 1] == '/') && in[i + 2] == '?' &&
           (in[i + 3] == '\\' || in[i + 3] == '/'))
        i += 4;
    int o = 0;
    int rel = 1;
    if (((in[i] >= 'A' && in[i] <= 'Z') || (in[i] >= 'a' && in[i] <= 'z')) && in[i + 1] == ':')
    {
        char up = (in[i] >= 'a' && in[i] <= 'z') ? (char)(in[i] - 'a' + 'A') : in[i];
        int idx = (up < 'C') ? 0 : (up == 'X' ? 0 : (up - 'C'));
        const char* pfx = "/disk/";
        const int need_pfx = 6 + (idx >= 10 ? 2 : 1) + ((in[i + 2] != '\\' && in[i + 2] != '/') ? 1 : 0);
        if (o + need_pfx >= cap)
        {
            out[0] = 0;
            return 0;
        }
        for (int k = 0; pfx[k]; ++k)
            out[o++] = pfx[k];
        if (idx >= 10)
            out[o++] = (char)('0' + (idx / 10));
        out[o++] = (char)('0' + (idx % 10));
        i += 2;
        if (in[i] != '\\' && in[i] != '/')
            out[o++] = '/';
        rel = 0;
    }
    else if (in[i] == '/' || in[i] == '\\')
    {
        rel = 0;
    }
    while (rel && in[i] == '.' && (in[i + 1] == '/' || in[i + 1] == '\\'))
        i += 2;
    while (in[i] && o < cap - 1)
    {
        char c = (in[i] == '\\') ? '/' : in[i];
        out[o++] = c;
        ++i;
    }
    if (in[i] != 0)
    {
        out[0] = 0;
        return 0;
    }
    out[o] = 0;
    if (is_rel_out)
        *is_rel_out = rel;
    return (long long)o;
}

#define UCRT_OPEN_EXISTS (-2LL)

/* want_excl (_O_CREAT | _O_EXCL) refuses a name that exists already with
 * UCRT_OPEN_EXISTS; any other failure is -1. */
static long long ucrt_open_or_create_path(const char* path, int want_create, int want_trunc, int want_append,
                                          int want_excl)
{
    char norm[256];
    int rel = 0;
    long long n = ucrt_norm_path(path, norm, (int)sizeof(norm), &rel);
    if (n <= 0)
        return -1;
    char disk_path[272];
    int has_disk_path = 0;
    if (rel && n + 8 < (long long)sizeof(disk_path))
    {
        const char* d0 = "/disk/0/";
        int k = 0;
        for (; d0[k]; ++k)
            disk_path[k] = d0[k];
        for (int j = 0; j <= n; ++j)
            disk_path[k + j] = norm[j];
        has_disk_path = 1;
    }
    long long h = ucrt_sys_open_raw(norm, n);
    if (h < 0 && has_disk_path)
        h = ucrt_sys_open_raw(disk_path, n + 8);
    if (h >= 0)
    {
        if (want_excl)
        {
            (void)ucrt_sys_close_raw(h);
            return UCRT_OPEN_EXISTS;
        }
        if (want_trunc)
        {
            /* Truncate in place on the already-resolved handle without unlinking. */
            if (ucrt_sys_truncate_raw(h, 0) != 0)
            {
                (void)ucrt_sys_close_raw(h);
                return -1;
            }
            (void)ucrt_sys_seek_raw(h, 0, 0);
            return h;
        }
        if (want_append)
            (void)ucrt_sys_seek_raw(h, 0, 2);
        return h;
    }
    if (!want_create)
        return -1;
    long long created = ucrt_sys_create_raw(norm, n);
    if (!duetos_is_file_handle(created) && has_disk_path)
        created = ucrt_sys_create_raw(disk_path, n + 8);
    return duetos_is_file_handle(created) ? created : -1;
}

__declspec(dllexport) FILE* fopen(const char* path, const char* mode)
{
    if (!path)
    {
        ucrt_set_errno(22 /* EINVAL */, 87u /* ERROR_INVALID_PARAMETER */);
        return (FILE*)0;
    }
    int want_create = 0, want_trunc = 0, want_append = 0;
    if (mode)
    {
        for (int i = 0; mode[i]; ++i)
        {
            if (mode[i] == 'w')
            {
                want_create = 1;
                want_trunc = 1;
            }
            else if (mode[i] == 'a')
            {
                want_create = 1;
                want_append = 1;
            }
        }
    }
    long long rv = ucrt_open_or_create_path(path, want_create, want_trunc, want_append, 0);
    if (!duetos_is_file_handle(rv))
    {
        ucrt_set_errno(2 /* ENOENT */, 2u /* ERROR_FILE_NOT_FOUND */);
        return (FILE*)0;
    }
    return alloc_FILE_wrapping(rv);
}

typedef unsigned short _ucrt_wchar_t;

/* Narrows a wide name with kernel32's rule. A name with no byte form, or one
 * that does not fit, is refused with ENOENT: a masked or cut name would open,
 * and with "w" empty, another file. */
static int ucrt_narrow_path(const _ucrt_wchar_t* path, char* out, int cap)
{
    if (Win32WidePathToNarrow(path, out, cap) >= 0)
        return 1;
    ucrt_set_errno(2 /* ENOENT */, 123u /* ERROR_INVALID_NAME */);
    return 0;
}

__declspec(dllexport) FILE* _wfopen(const _ucrt_wchar_t* path, const _ucrt_wchar_t* mode)
{
    if (!path)
    {
        ucrt_set_errno(22 /* EINVAL */, 87u);
        return (FILE*)0;
    }
    char ascii[512];
    char amode[16];
    if (!ucrt_narrow_path(path, ascii, (int)sizeof(ascii)))
        return (FILE*)0;
    int m = 0;
    if (mode)
    {
        while (m < 15 && mode[m])
        {
            amode[m] = (char)(mode[m] & 0xFF);
            ++m;
        }
    }
    amode[m] = 0;
    return fopen(ascii, amode[0] ? amode : "rb");
}

static void ucrt_file_sync_read_buf(FILE* f)
{
    if (!f)
        return;
    size_t unread = (f->rbuf_len > f->rbuf_pos) ? (f->rbuf_len - f->rbuf_pos) : 0;
    long long rewind_bytes = (long long)unread + (f->has_unget ? 1LL : 0LL);
    f->rbuf_pos = 0;
    f->rbuf_len = 0;
    f->has_unget = 0;
    if (rewind_bytes > 0 && duetos_is_file_handle(f->handle))
    {
        long long discard;
        __asm__ volatile("int $0x80"
                         : "=a"(discard)
                         : "a"((long long)23) /* SYS_FILE_SEEK */, "D"(f->handle), "S"(-rewind_bytes),
                           "d"((long long)1) /* SEEK_CUR */
                         : "memory");
        (void)discard;
    }
}

__declspec(dllexport) int fclose(FILE* f)
{
    if (!f)
        return -1;
    f->rbuf_pos = 0;
    f->rbuf_len = 0;
    f->has_unget = 0;
    if (f->rbuf)
    {
        ucrt_sys_heap_free_raw(f->rbuf);
        f->rbuf = (unsigned char*)0;
    }
    /* Close kernel handle if this is a real file (not a stdio
     * sentinel -10/-11/-12). SYS_FILE_CLOSE = 22. */
    if (duetos_is_file_handle(f->handle))
        (void)ucrt_sys_close_raw(f->handle);
    /* Free the FILE struct back to the heap. SYS_HEAP_FREE = 12. */
    ucrt_sys_heap_free_raw(f);
    return 0;
}

__declspec(dllexport) size_t fwrite(const void* ptr, size_t sz, size_t nmemb, FILE* f)
{
    if (!f || !ptr || sz == 0 || nmemb == 0)
        return 0;
    size_t total = sz * nmemb;
    /* stdout / stderr sentinels — route through SYS_WRITE(fd=1)
     * which the kernel sinks at the serial console. */
    if (ucrt_is_std_out(f->handle) || ucrt_is_std_err(f->handle))
    {
        sys_write_chunked((const char*)ptr, total);
        return nmemb;
    }
    /* Real opaque file handle — route to
     * SYS_FILE_WRITE (43). rdi = handle, rsi = buf, rdx = count.
     * Returns bytes written, or negative on error. */
    if (duetos_is_file_handle(f->handle))
    {
        ucrt_file_sync_read_buf(f);
        const unsigned char* p = (const unsigned char*)ptr;
        size_t done = 0;
        while (done < total)
        {
            long long rv;
            __asm__ volatile("int $0x80"
                             : "=a"(rv)
                             : "a"((long long)43), /* SYS_FILE_WRITE */
                               "D"(f->handle), "S"((long long)(p + done)), "d"((long long)(total - done))
                             : "memory");
            if (rv <= 0)
            {
                f->err = 1;
                break;
            }
            done += (size_t)rv;
        }
        return done / sz;
    }
    return 0;
}

__declspec(dllexport) size_t fread(void* ptr, size_t sz, size_t nmemb, FILE* f)
{
    if (!f || !ptr || sz == 0 || nmemb == 0)
        return 0;
    /* stdio sentinels can't be read in v0. */
    if (!duetos_is_file_handle(f->handle))
    {
        f->eof = 1;
        return 0;
    }
    size_t total = sz * nmemb;
    unsigned char* dst = (unsigned char*)ptr;
    size_t done = 0;
    if (f->has_unget && done < total)
    {
        dst[done++] = f->unget_ch;
        f->has_unget = 0;
    }
    if (f->rbuf && f->rbuf_pos < f->rbuf_len && done < total)
    {
        size_t avail = f->rbuf_len - f->rbuf_pos;
        size_t take = (total - done < avail) ? (total - done) : avail;
        for (size_t i = 0; i < take; ++i)
            dst[done + i] = f->rbuf[f->rbuf_pos + i];
        f->rbuf_pos += take;
        done += take;
    }
    while (done < total)
    {
        size_t rem = total - done;
        if (rem >= UCRT_READ_BUF_SIZE)
        {
            long long rv;
            __asm__ volatile("int $0x80"
                             : "=a"(rv)
                             : "a"((long long)21), /* SYS_FILE_READ */
                               "D"(f->handle), "S"((long long)(dst + done)), "d"((long long)rem)
                             : "memory");
            if (rv <= 0)
            {
                f->eof = 1;
                break;
            }
            done += (size_t)rv;
            continue;
        }
        if (!f->rbuf)
        {
            long long buf_va = 0;
            __asm__ volatile("int $0x80"
                             : "=a"(buf_va)
                             : "a"((long long)11) /* SYS_HEAP_ALLOC */, "D"((long long)UCRT_READ_BUF_SIZE)
                             : "memory");
            if (buf_va != 0)
                f->rbuf = (unsigned char*)buf_va;
        }
        if (f->rbuf)
        {
            long long rv;
            __asm__ volatile("int $0x80"
                             : "=a"(rv)
                             : "a"((long long)21), /* SYS_FILE_READ */
                               "D"(f->handle), "S"((long long)f->rbuf), "d"((long long)UCRT_READ_BUF_SIZE)
                             : "memory");
            if (rv <= 0)
            {
                f->rbuf_pos = 0;
                f->rbuf_len = 0;
                f->eof = 1;
                break;
            }
            f->rbuf_pos = 0;
            f->rbuf_len = (size_t)rv;
            size_t take = (rem < f->rbuf_len) ? rem : f->rbuf_len;
            for (size_t i = 0; i < take; ++i)
                dst[done + i] = f->rbuf[i];
            f->rbuf_pos = take;
            done += take;
        }
        else
        {
            long long rv;
            __asm__ volatile("int $0x80"
                             : "=a"(rv)
                             : "a"((long long)21), /* SYS_FILE_READ */
                               "D"(f->handle), "S"((long long)(dst + done)), "d"((long long)rem)
                             : "memory");
            if (rv <= 0)
            {
                f->eof = 1;
                break;
            }
            done += (size_t)rv;
        }
    }
    return done / sz;
}

__declspec(dllexport) int fflush(FILE* f)
{
    if (f)
        ucrt_file_sync_read_buf(f);
    return 0;
}

/* setvbuf / setbuf — no-op success. The DuetOS CRT doesn't buffer
 * stream output today (every fwrite / fputs / fprintf hits the
 * underlying SYS_WRITE syscall directly). When buffered I/O lands,
 * setvbuf needs to remember the buffer + mode on the FILE struct
 * so the next fflush respects it. */
#define _IOFBF 0
#define _IOLBF 1
#define _IONBF 2

__declspec(dllexport) int setvbuf(FILE* f, char* buf, int mode, size_t size)
{
    (void)f;
    (void)buf;
    (void)mode;
    (void)size;
    return 0;
}

__declspec(dllexport) void setbuf(FILE* f, char* buf)
{
    (void)f;
    (void)buf;
}

/* tmpnam / tmpfile — generate a temp-directory path and (for
 * tmpfile) open a writable handle to it. The drive sentinel
 * matches GetTempPathA's `X:\` (see kernel32.c) so apps that
 * round-trip through GetTempPath / fopen see the same root.
 * The name counter is process-local; collisions are
 * caller-visible (fopen returns NULL if the file exists). */
static unsigned int g_tmp_counter = 0;

#define L_tmpnam 32

__declspec(dllexport) char* tmpnam(char* buf)
{
    static char internal_buf[L_tmpnam];
    char* dst = buf ? buf : internal_buf;
    /* Format: "X:\\Temp\\duetXXXX.tmp" — 19 bytes + NUL fits in 32. */
    const char prefix[] = "X:\\Temp\\duet";
    int i = 0;
    const char* prefix_cursor = prefix;
    while (i < L_tmpnam - 1 && *prefix_cursor)
    {
        dst[i] = *prefix_cursor++;
        ++i;
    }
    /* 4 hex digits of the counter so two consecutive calls
     * produce different names. */
    unsigned int v = ++g_tmp_counter;
    const char hex[] = "0123456789ABCDEF";
    for (int j = 3; j >= 0 && i < L_tmpnam - 1; --j)
        dst[i++] = hex[(v >> (j * 4)) & 0xF];
    const char suffix[] = ".tmp";
    int k = 0;
    while (suffix[k] && i < L_tmpnam - 1)
        dst[i++] = suffix[k++];
    dst[i] = 0;
    return dst;
}

__declspec(dllexport) FILE* tmpfile(void)
{
    char name[L_tmpnam];
    tmpnam(name);
    /* "w+b" — read+write, truncate to zero. fopen handles the
     * open. Note: we don't auto-delete on close (Windows has
     * FILE_FLAG_DELETE_ON_CLOSE; our v0 doesn't). Caller is
     * responsible for unlink if they care. */
    return fopen(name, "w+b");
}

/* MSVC-suffixed variant: same behaviour, takes a buffer + size. */
__declspec(dllexport) int tmpnam_s(char* buf, size_t size)
{
    if (!buf || size < L_tmpnam)
        return 22; /* EINVAL */
    tmpnam(buf);
    return 0;
}

__declspec(dllexport) int fputs(const char* s, FILE* f)
{
    if (!s || !f)
        return -1;
    size_t n = 0;
    while (s[n])
        ++n;
    if (fwrite(s, 1, n, f) != n)
        return -1;
    return 0;
}

__declspec(dllexport) int fputc(int c, FILE* f)
{
    if (!f)
        return -1;
    unsigned char b = (unsigned char)c;
    if (fwrite(&b, 1, 1, f) != 1)
        return -1;
    return (unsigned char)c;
}

__declspec(dllexport) int putc(int c, FILE* f)
{
    return fputc(c, f);
}

/* fgets: read one byte at a time via buffered fgetc, stop at \n or EOF.
 * Returns buf on success, NULL on immediate EOF. Consistent
 * with the C standard: if we hit EOF with no bytes read, NULL;
 * otherwise buf is returned even if the line has no '\n'. */
__declspec(dllexport) int fgetc(FILE* f);

__declspec(dllexport) char* fgets(char* buf, int n, FILE* f)
{
    if (!buf || n <= 1 || !f)
        return (char*)0;
    int i = 0;
    while (i < n - 1)
    {
        int ch = fgetc(f);
        if (ch < 0)
            break;
        char c = (char)(unsigned char)ch;
        buf[i++] = c;
        if (c == '\n')
            break;
    }
    if (i == 0)
        return (char*)0;
    buf[i] = 0;
    return buf;
}

__declspec(dllexport) int fgetc(FILE* f)
{
    if (!f)
        return -1;
    if (f->has_unget)
    {
        f->has_unget = 0;
        return (int)f->unget_ch;
    }
    if (f->rbuf && f->rbuf_pos < f->rbuf_len)
        return (int)f->rbuf[f->rbuf_pos++];
    unsigned char c;
    size_t got = fread(&c, 1, 1, f);
    if (got == 0)
        return -1; /* EOF */
    return (int)c;
}

__declspec(dllexport) int getc(FILE* f)
{
    return fgetc(f);
}

__declspec(dllexport) int ungetc(int c, FILE* f)
{
    if (!f || c == -1)
        return -1;
    f->has_unget = 1;
    f->unget_ch = (unsigned char)c;
    f->eof = 0;
    return (int)(unsigned char)c;
}

__declspec(dllexport) void clearerr(FILE* f)
{
    if (f)
    {
        f->eof = 0;
        f->err = 0;
    }
}

__declspec(dllexport) void _lock_file(FILE* f)
{
    (void)f;
}

__declspec(dllexport) void _unlock_file(FILE* f)
{
    (void)f;
}

/* fseek / _fseeki64 shared 64-bit core: SYS_FILE_SEEK = 23, rdi=handle,
 * rsi=offset, rdx=whence. Whence 0/1/2 match SEEK_SET/CUR/END in both worlds.
 * Adjusts SEEK_CUR for unread read-ahead + ungetc bytes and invalidates the
 * read buffer on every seek. Returns 0 on success. */
static int ucrt_fseek64_core(FILE* f, long long off, int whence)
{
    if (!f || !duetos_is_file_handle(f->handle))
        return -1;
    if (whence == 1)
    {
        size_t unread = (f->rbuf_len > f->rbuf_pos) ? (f->rbuf_len - f->rbuf_pos) : 0;
        off -= (long long)unread + (f->has_unget ? 1LL : 0LL);
    }
    f->rbuf_pos = 0;
    f->rbuf_len = 0;
    f->has_unget = 0;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)23), /* SYS_FILE_SEEK */
                       "D"(f->handle), "S"(off), "d"((long long)whence)
                     : "memory");
    if (rv < 0)
        return -1;
    /* Seek succeeded -> clear EOF flag. */
    f->eof = 0;
    return 0;
}

static long long ucrt_ftell64_core(FILE* f)
{
    if (!f || !duetos_is_file_handle(f->handle))
        return -1LL;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)23),                /* SYS_FILE_SEEK */
                       "D"(f->handle), "S"((long long)0), /* offset 0 */
                       "d"((long long)1)                  /* SEEK_CUR */
                     : "memory");
    if (rv < 0)
        return -1LL;
    size_t unread = (f->rbuf_len > f->rbuf_pos) ? (f->rbuf_len - f->rbuf_pos) : 0;
    long long adj = (long long)unread + (f->has_unget ? 1LL : 0LL);
    return (rv > adj) ? (rv - adj) : 0LL;
}

__declspec(dllexport) int fseek(FILE* f, long off, int whence)
{
    return ucrt_fseek64_core(f, (long long)off, whence);
}

/* ftell: query logical cursor position accounting for read-ahead + ungetc. */
__declspec(dllexport) long ftell(FILE* f)
{
    return (long)ucrt_ftell64_core(f);
}

__declspec(dllexport) int fgetpos(FILE* f, long long* pos)
{
    if (!f || !pos)
        return -1;
    long long p = ucrt_ftell64_core(f);
    if (p < 0)
        return -1;
    *pos = p;
    return 0;
}

__declspec(dllexport) int fsetpos(FILE* f, const long long* pos)
{
    if (!f || !pos)
        return -1;
    return ucrt_fseek64_core(f, *pos, 0);
}

__declspec(dllexport) int feof(FILE* f)
{
    return f ? f->eof : 1;
}

__declspec(dllexport) int ferror(FILE* f)
{
    return f ? f->err : 1;
}

/* Write formatted text to a stream and release it; returns the
 * printf result. */
static int ucrt_emit_stream(FILE* f, UcrtText* t, size_t stack_cap)
{
    fwrite(t->p, 1, ucrt_text_len(t, stack_cap), f);
    const int n = t->n;
    ucrt_text_release(t);
    return n;
}

__declspec(dllexport) int vfprintf(FILE* f, const char* fmt, va_list ap)
{
    if (!f || !fmt)
        return -1;
    char buf[1024];
    UcrtText t = ucrt_vfmt_full(buf, sizeof(buf), fmt, ap, 0);
    return ucrt_emit_stream(f, &t, sizeof(buf));
}

__declspec(dllexport) int fprintf(FILE* f, const char* fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    const int n = vfprintf(f, fmt, ap);
    va_end(ap);
    return n;
}

/* ------------------------------------------------------------------
 * Extended string / memory intrinsics
 * ------------------------------------------------------------------ */

__declspec(dllexport) NO_BUILTIN_STR int strncmp(const char* a, const char* b, size_t n)
{
    for (size_t i = 0; i < n; ++i)
    {
        unsigned char ca = (unsigned char)a[i];
        unsigned char cb = (unsigned char)b[i];
        if (ca != cb)
            return (int)ca - (int)cb;
        if (!ca)
            return 0;
    }
    return 0;
}

__declspec(dllexport) NO_BUILTIN_STR char* strncpy(char* dst, const char* src, size_t n)
{
    size_t i = 0;
    for (; i < n && src[i]; ++i)
        dst[i] = src[i];
    for (; i < n; ++i)
        dst[i] = 0;
    return dst;
}

__declspec(dllexport) NO_BUILTIN_STR char* strcat(char* dst, const char* src)
{
    char* d = dst;
    while (*d)
        ++d;
    while ((*d++ = *src++))
        ;
    return dst;
}

__declspec(dllexport) NO_BUILTIN_STR char* strncat(char* dst, const char* src, size_t n)
{
    char* d = dst;
    while (*d)
        ++d;
    for (size_t i = 0; i < n && src[i]; ++i)
        *d++ = src[i];
    *d = 0;
    return dst;
}

__declspec(dllexport) int _stricmp(const char* a, const char* b)
{
    while (*a && *b)
    {
        char ca = *a, cb = *b;
        if (ca >= 'A' && ca <= 'Z')
            ca = (char)(ca + ('a' - 'A'));
        if (cb >= 'A' && cb <= 'Z')
            cb = (char)(cb + ('a' - 'A'));
        if (ca != cb)
            return (int)(unsigned char)ca - (int)(unsigned char)cb;
        ++a;
        ++b;
    }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

__declspec(dllexport) int _strnicmp(const char* a, const char* b, size_t n)
{
    for (size_t i = 0; i < n; ++i)
    {
        char ca = a[i], cb = b[i];
        if (ca >= 'A' && ca <= 'Z')
            ca = (char)(ca + ('a' - 'A'));
        if (cb >= 'A' && cb <= 'Z')
            cb = (char)(cb + ('a' - 'A'));
        if (ca != cb)
            return (int)(unsigned char)ca - (int)(unsigned char)cb;
        if (!a[i])
            return 0;
    }
    return 0;
}

/* ------------------------------------------------------------------
 * abs, isdigit / isalpha family
 *
 * Trivial — ASCII-only, fine for v0.
 * ------------------------------------------------------------------ */

__declspec(dllexport) int abs(int v)
{
    return v < 0 ? -v : v;
}

__declspec(dllexport) long labs(long v)
{
    return v < 0 ? -v : v;
}

__declspec(dllexport) long long llabs(long long v)
{
    return v < 0 ? -v : v;
}

__declspec(dllexport) int isalpha(int c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

__declspec(dllexport) int isdigit(int c)
{
    return c >= '0' && c <= '9';
}

__declspec(dllexport) int isspace(int c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v';
}

__declspec(dllexport) int isprint(int c)
{
    return c >= 0x20 && c <= 0x7E;
}

__declspec(dllexport) int isalnum(int c)
{
    return isalpha(c) || isdigit(c);
}

__declspec(dllexport) int toupper(int c)
{
    return (c >= 'a' && c <= 'z') ? c - ('a' - 'A') : c;
}

__declspec(dllexport) int tolower(int c)
{
    return (c >= 'A' && c <= 'Z') ? c + ('a' - 'A') : c;
}

/* ------------------------------------------------------------------
 * qsort — standard library sort, implemented as insertion sort
 * for simplicity. Adequate for small arrays; real quicksort
 * can replace this when someone needs to sort millions of items.
 * ------------------------------------------------------------------ */

typedef int (*qsort_cmp_t)(const void*, const void*);

__declspec(dllexport) NO_BUILTIN_MEM void qsort(void* base, size_t n, size_t sz, qsort_cmp_t cmp)
{
    unsigned char* arr = (unsigned char*)base;
    for (size_t i = 1; i < n; ++i)
    {
        for (size_t j = i; j > 0; --j)
        {
            unsigned char* a = arr + (j - 1) * sz;
            unsigned char* b = arr + j * sz;
            if (cmp(a, b) <= 0)
                break;
            /* swap sz bytes */
            for (size_t k = 0; k < sz; ++k)
            {
                unsigned char t = a[k];
                a[k] = b[k];
                b[k] = t;
            }
        }
    }
}

__declspec(dllexport) void* bsearch(const void* key, const void* base, size_t n, size_t sz, qsort_cmp_t cmp)
{
    const unsigned char* arr = (const unsigned char*)base;
    size_t lo = 0;
    size_t hi = n;
    while (lo < hi)
    {
        size_t mid = lo + (hi - lo) / 2;
        int c = cmp(key, arr + mid * sz);
        if (c == 0)
            return (void*)(arr + mid * sz);
        if (c < 0)
            hi = mid;
        else
            lo = mid + 1;
    }
    return (void*)0;
}

/* ------------------------------------------------------------------
 * Minimal sscanf
 *
 * Handles %d / %u / %x / %s / %c / %% with optional width.
 * No floating point, no %n, no character classes. Suitable
 * for parsing integers + tokens from plain ASCII input —
 * enough for most config-file consumers.
 *
 * Returns the number of fields successfully parsed, or -1 on
 * end-of-input before any match (glibc sscanf convention).
 * ------------------------------------------------------------------ */

static int ssc_is_space(int c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v';
}

static int ssc_digit(int c, int base)
{
    int v;
    if (c >= '0' && c <= '9')
        v = c - '0';
    else if (c >= 'a' && c <= 'z')
        v = c - 'a' + 10;
    else if (c >= 'A' && c <= 'Z')
        v = c - 'A' + 10;
    else
        return -1;
    return v < base ? v : -1;
}

/* vsscanf_impl: `wide_default` selects the wide-scanf (wscanf-family)
 * rules for %s / %c: they store wchar_t unless the spec carries an 'h'
 * (or is %S / %C), exactly the inverse of the narrow family where 'l'
 * (or %S / %C) selects wchar_t. The input text is always the narrowed
 * ASCII copy; widening a stored byte is a zero-extend. */
static int vsscanf_impl(const char* buf, const char* fmt, va_list ap, int wide_default)
{
    int matches = 0;
    const char* p = buf;
    while (*fmt)
    {
        if (ssc_is_space(*fmt))
        {
            while (ssc_is_space(*fmt))
                ++fmt;
            while (ssc_is_space(*p))
                ++p;
            continue;
        }
        if (*fmt != '%')
        {
            if (*p != *fmt)
                return matches;
            ++p;
            ++fmt;
            continue;
        }
        ++fmt;
        /* Optional suppress with '*' */
        int suppress = 0;
        if (*fmt == '*')
        {
            suppress = 1;
            ++fmt;
        }
        /* Width */
        int width = 0;
        while (*fmt >= '0' && *fmt <= '9')
            width = width * 10 + (*fmt++ - '0');
        /* Length mod */
        int mod = 0;
        int narrow_mod = 0; /* 'h' / 'hh' seen */
        int wide_mod = 0;   /* 'w' seen */
        if (*fmt == 'l')
        {
            mod = 1;
            ++fmt;
            if (*fmt == 'l')
            {
                mod = 2;
                ++fmt;
            }
        }
        else if (*fmt == 'h')
        {
            narrow_mod = 1;
            ++fmt;
            if (*fmt == 'h')
                ++fmt;
        }
        else if (*fmt == 'w')
        {
            wide_mod = 1;
            ++fmt;
        }
        char spec = *fmt++;
        if (spec == 0)
            break;
        /* Does a %s / %c store wchar_t? */
        int store_wide;
        if (spec == 'S' || spec == 'C')
            store_wide = !wide_default;
        else if (wide_default)
            store_wide = !narrow_mod;
        else
            store_wide = (mod == 1) || wide_mod;
        if (spec == 'S')
            spec = 's';
        else if (spec == 'C')
            spec = 'c';
        /* Skip leading whitespace for numeric specs */
        if (spec != 'c' && spec != '%')
            while (ssc_is_space(*p))
                ++p;
        if (!*p && spec != '%')
            return matches == 0 ? -1 : matches;
        switch (spec)
        {
        case 'd':
        case 'i':
        case 'u':
        case 'x':
        case 'X':
        {
            int base = (spec == 'x' || spec == 'X') ? 16 : 10;
            int neg = 0;
            unsigned long long v = 0;
            int any = 0;
            if (spec != 'u' && spec != 'x' && spec != 'X')
            {
                if (*p == '-')
                {
                    neg = 1;
                    ++p;
                }
                else if (*p == '+')
                    ++p;
            }
            int dv;
            int consumed = 0;
            while ((dv = ssc_digit(*p, base)) >= 0 && (width == 0 || consumed < width))
            {
                v = v * (unsigned)base + (unsigned)dv;
                ++p;
                ++consumed;
                any = 1;
            }
            if (!any)
                return matches;
            if (!suppress)
            {
                if (mod == 2)
                    *va_arg_ptr(ap, long long*) = neg ? -(long long)v : (long long)v;
                else if (mod == 1)
                    *va_arg_ptr(ap, long*) = neg ? -(long)v : (long)v;
                else
                    *va_arg_ptr(ap, int*) = neg ? -(int)v : (int)v;
                ++matches;
            }
            break;
        }
        case 's':
        {
            char* out = suppress ? (char*)0 : va_arg_ptr(ap, char*);
            _ucrt_wchar_t* wout = (_ucrt_wchar_t*)out;
            int n = 0;
            while (*p && !ssc_is_space(*p) && (width == 0 || n < width - 1))
            {
                if (out)
                {
                    if (store_wide)
                        wout[n] = (_ucrt_wchar_t)(unsigned char)*p;
                    else
                        out[n] = *p;
                }
                ++p;
                ++n;
            }
            if (out)
            {
                if (store_wide)
                    wout[n] = 0;
                else
                    out[n] = 0;
            }
            if (!suppress)
                ++matches;
            break;
        }
        case 'c':
        {
            int n = width > 0 ? width : 1;
            char* out = suppress ? (char*)0 : va_arg_ptr(ap, char*);
            _ucrt_wchar_t* wout = (_ucrt_wchar_t*)out;
            for (int i = 0; i < n && *p; ++i)
            {
                if (out)
                {
                    if (store_wide)
                        wout[i] = (_ucrt_wchar_t)(unsigned char)*p;
                    else
                        out[i] = *p;
                }
                ++p;
            }
            if (!suppress)
                ++matches;
            break;
        }
        case '%':
            if (*p == '%')
                ++p;
            else
                return matches;
            break;
        default:
            return matches;
        }
    }
    return matches;
}

__declspec(dllexport) int vsscanf(const char* buf, const char* fmt, va_list ap)
{
    return vsscanf_impl(buf, fmt, ap, 0);
}

__declspec(dllexport) int sscanf(const char* buf, const char* fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int n = vsscanf_impl(buf, fmt, ap, 0);
    va_end(ap);
    return n;
}

/* ------------------------------------------------------------------
 * rand / srand — SPLITMIX64 (deterministic).
 * ------------------------------------------------------------------ */

static unsigned long long g_rand_state = 0xDEADBEEFCAFEBABEULL;

__declspec(dllexport) void srand(unsigned int seed)
{
    g_rand_state = 0x9E3779B97F4A7C15ULL ^ ((unsigned long long)seed << 32) ^ seed;
}

__declspec(dllexport) int rand(void)
{
    g_rand_state = g_rand_state * 6364136223846793005ULL + 1442695040888963407ULL;
    /* RAND_MAX = 32767 per MSVC. */
    return (int)((g_rand_state >> 33) & 0x7FFF);
}

/* ------------------------------------------------------------------
 * getenv / _putenv — small static defaults block plus a mutable
 * overlay that `_putenv` / `_putenv_s` write into. `getenv`
 * consults the overlay first so user-set variables shadow the
 * built-in defaults.
 *
 * The overlay is per-DLL-instance (one ucrtbase per process), which
 * matches MSVC's contract for a CRT and a process-wide environment
 * here; DuetOS has no fork, so nothing needs the block to be shared
 * across address spaces.
 * ------------------------------------------------------------------ */

/* Static defaults. Real Windows programs consult these during
 * CRT init (PATH for spawn, TEMP for temp files, USERNAME for
 * profile lookup). The return-pointer storage is the literal
 * string data — callers must not mutate. Real MSVC ucrt does
 * the same (getenv returns pointer into a per-process env
 * block). */

static const struct
{
    const char* name;
    const char* value;
} k_env_vars[] = {
    {"PATH", "X:\\;X:\\System;X:\\bin"},
    {"PATHEXT", ".EXE;.COM;.BAT"},
    {"TEMP", "X:\\Temp"},
    {"TMP", "X:\\Temp"},
    {"USERNAME", "user"},
    {"USERDOMAIN", "DUETOS"},
    {"USERPROFILE", "X:\\Users\\user"},
    {"COMPUTERNAME", "DUETOS"},
    {"SYSTEMROOT", "X:\\"},
    {"WINDIR", "X:\\"},
    {"OS", "DuetOS_NT"},
    {"PROCESSOR_ARCHITECTURE", "AMD64"},
    {"NUMBER_OF_PROCESSORS", "1"},
    {"APPDATA", "X:\\Users\\user\\AppData\\Roaming"},
    {"LOCALAPPDATA", "X:\\Users\\user\\AppData\\Local"},
    {"PROGRAMFILES", "X:\\Program Files"},
    {"COMSPEC", "X:\\cmd.exe"},
};

static int env_name_eq(const char* a, const char* b)
{
    /* Windows env var names are case-insensitive. */
    while (*a && *b)
    {
        char ca = *a, cb = *b;
        if (ca >= 'a' && ca <= 'z')
            ca = (char)(ca - ('a' - 'A'));
        if (cb >= 'a' && cb <= 'z')
            cb = (char)(cb - ('a' - 'A'));
        if (ca != cb)
            return 0;
        ++a;
        ++b;
    }
    return *a == 0 && *b == 0;
}

#define UCRT_ENV_OVERLAY_MAX 32
#define UCRT_ENV_NAME_MAX 64
#define UCRT_ENV_VAL_MAX 256

static struct
{
    int in_use;
    char name[UCRT_ENV_NAME_MAX];
    char value[UCRT_ENV_VAL_MAX];
} g_env_overlay[UCRT_ENV_OVERLAY_MAX];

static int env_copy_bounded(char* dst, const char* src, int max)
{
    int i = 0;
    while (i + 1 < max && src[i] != 0)
    {
        dst[i] = src[i];
        ++i;
    }
    dst[i] = 0;
    return i;
}

static int env_overlay_find(const char* name)
{
    for (int i = 0; i < UCRT_ENV_OVERLAY_MAX; ++i)
        if (g_env_overlay[i].in_use && env_name_eq(g_env_overlay[i].name, name))
            return i;
    return -1;
}

static int env_overlay_upsert(const char* name, const char* value)
{
    /* Empty value unsets the variable. */
    int existing = env_overlay_find(name);
    if (value == (const char*)0 || value[0] == 0)
    {
        if (existing >= 0)
            g_env_overlay[existing].in_use = 0;
        return 0;
    }
    int slot = existing;
    if (slot < 0)
    {
        for (int i = 0; i < UCRT_ENV_OVERLAY_MAX; ++i)
            if (!g_env_overlay[i].in_use)
            {
                slot = i;
                break;
            }
    }
    if (slot < 0)
        return -1; /* overlay full */
    env_copy_bounded(g_env_overlay[slot].name, name, UCRT_ENV_NAME_MAX);
    env_copy_bounded(g_env_overlay[slot].value, value, UCRT_ENV_VAL_MAX);
    g_env_overlay[slot].in_use = 1;
    return 0;
}

__declspec(dllexport) char* getenv(const char* name)
{
    if (!name)
        return (char*)0;
    int ov = env_overlay_find(name);
    if (ov >= 0)
        return g_env_overlay[ov].value;
    for (size_t i = 0; i < sizeof(k_env_vars) / sizeof(k_env_vars[0]); ++i)
        if (env_name_eq(k_env_vars[i].name, name))
            return (char*)k_env_vars[i].value;
    return (char*)0;
}

__declspec(dllexport) int _putenv(const char* entry)
{
    /* `entry` is "NAME=VALUE". Empty VALUE unsets the variable.
     * Returns 0 on success, -1 on error (no '=' or overlay full). */
    if (entry == (const char*)0)
        return -1;
    int eq = -1;
    for (int i = 0; entry[i] != 0; ++i)
        if (entry[i] == '=')
        {
            eq = i;
            break;
        }
    if (eq <= 0)
        return -1; /* no '=' or empty name */
    char name_buf[UCRT_ENV_NAME_MAX];
    int n = (eq < UCRT_ENV_NAME_MAX - 1) ? eq : (UCRT_ENV_NAME_MAX - 1);
    for (int i = 0; i < n; ++i)
        name_buf[i] = entry[i];
    name_buf[n] = 0;
    return env_overlay_upsert(name_buf, entry + eq + 1);
}

__declspec(dllexport) int _putenv_s(const char* name, const char* value)
{
    /* MSVC contract: NULL name → EINVAL (22). Empty value unsets. */
    if (name == (const char*)0 || name[0] == 0)
        return 22; /* EINVAL */
    if (value == (const char*)0)
        return 22;
    if (env_overlay_upsert(name, value) != 0)
        return 12; /* ENOMEM — overlay full */
    return 0;
}

/* _errno() returns a pointer to the thread's errno slot.
 * Single-thread in v0; return the address of g_errno (declared at top). */
__declspec(dllexport) int* _errno(void)
{
    return &g_errno;
}

/* ==================================================================
 * Modern UCRT startup surface
 *
 * Statically-linked UCRT exes (cmd.exe, anything built with a
 * recent MSVC /MT) drive `mainCRTStartup` through this sequence
 * during init:
 *
 *   _initterm_e(__xi_a, __xi_z)            // C init
 *   _initialize_narrow_environment()       // env block
 *   _configure_narrow_argv(mode)           // argv parse
 *   _get_initial_narrow_environment()      // -> char**
 *   __p___argc() / __p___argv()            // -> &__argc / &__argv
 *   _initialize_onexit_table(table)        // atexit ledger
 *   ...
 *   main(__argc, __argv, _environ)
 *
 * The fatal bit for us: the CRT *dereferences* the pointers
 * `__p___argv()` and `__p___argc()` hand back. A NO-OP stub that
 * returns 0 makes the CRT read through a null pointer -> #PF
 * (0xc0000005), which is exactly where cmd.exe died before this
 * surface existed. So these must return the address of real
 * storage, even if the storage holds a minimal { argc=1,
 * argv={"X:\\cmd.exe", NULL} } program model.
 * ================================================================== */

/* The narrow program model. One synthetic arg (the program name)
 * so `__argc >= 1` and `__argv[0]` is a valid C string — the shape
 * every argv-walking CRT expects. `_environ` is an empty,
 * NULL-terminated vector (getenv() still works via the k_env_vars
 * table above; this block is only what the CRT hands to main()). */
#define UCRT_PROC_ENV_ARGC_VA 0x0000000065000000ULL
#define UCRT_PROC_ENV_ARGV_PTR_VA 0x0000000065000008ULL
#define UCRT_PROC_ENV_COMMODE_VA 0x0000000065000200ULL
#define UCRT_PROC_ENV_FMODE_VA 0x0000000065000204ULL
#define UCRT_PROC_ENV_ACMDLN_PTR_VA 0x0000000065000520ULL
#define UCRT_PROC_ENV_WCMDLN_PTR_VA 0x0000000065000528ULL
#define UCRT_PROC_ENV_WARGV_PTR_VA 0x0000000065000700ULL
#define UCRT_PROC_ENV_WENVIRON_PTR_VA 0x0000000065000710ULL
#define UCRT_PROC_ENV_ENVIRON_PTR_VA 0x0000000065000718ULL

__declspec(dllexport) char*** __p___argv(void)
{
    return (char***)(uintptr_t)UCRT_PROC_ENV_ARGV_PTR_VA;
}

__declspec(dllexport) int* __p___argc(void)
{
    return (int*)(uintptr_t)UCRT_PROC_ENV_ARGC_VA;
}

__declspec(dllexport) int* __p__commode(void)
{
    return (int*)(uintptr_t)UCRT_PROC_ENV_COMMODE_VA;
}

__declspec(dllexport) int* __p__fmode(void)
{
    return (int*)(uintptr_t)UCRT_PROC_ENV_FMODE_VA;
}

__declspec(dllexport) char*** __p__environ(void)
{
    return (char***)(uintptr_t)UCRT_PROC_ENV_ENVIRON_PTR_VA;
}

__declspec(dllexport) _ucrt_wchar_t*** __p__wenviron(void)
{
    return (_ucrt_wchar_t***)(uintptr_t)UCRT_PROC_ENV_WENVIRON_PTR_VA;
}

__declspec(dllexport) char** _get_initial_narrow_environment(void)
{
    return *(char***)(uintptr_t)UCRT_PROC_ENV_ENVIRON_PTR_VA;
}

__declspec(dllexport) _ucrt_wchar_t** _get_initial_wide_environment(void)
{
    return *(_ucrt_wchar_t***)(uintptr_t)UCRT_PROC_ENV_WENVIRON_PTR_VA;
}

__declspec(dllexport) int _initialize_narrow_environment(void)
{
    return 0;
}

__declspec(dllexport) int _configure_narrow_argv(int mode)
{
    (void)mode;
    return 0;
}

__declspec(dllexport) _ucrt_wchar_t* _get_wide_winmain_command_line(void)
{
    _ucrt_wchar_t* p = *(_ucrt_wchar_t**)(uintptr_t)UCRT_PROC_ENV_WCMDLN_PTR_VA;
    if (!p)
    {
        static _ucrt_wchar_t empty_w[1] = {0};
        return empty_w;
    }
    int in_q = 0;
    while (*p && (in_q || (*p != ' ' && *p != '\t')))
    {
        if (*p == '"')
            in_q = !in_q;
        ++p;
    }
    while (*p == ' ' || *p == '\t')
        ++p;
    return p;
}

__declspec(dllexport) char* _get_narrow_winmain_command_line(void)
{
    char* p = *(char**)(uintptr_t)UCRT_PROC_ENV_ACMDLN_PTR_VA;
    if (!p)
    {
        static char empty_a[1] = {0};
        return empty_a;
    }
    int in_q = 0;
    while (*p && (in_q || (*p != ' ' && *p != '\t')))
    {
        if (*p == '"')
            in_q = !in_q;
        ++p;
    }
    while (*p == ' ' || *p == '\t')
        ++p;
    return p;
}

__declspec(dllexport) int _configure_wide_argv(int mode)
{
    (void)mode;
    return 0;
}

__declspec(dllexport) _ucrt_wchar_t*** __p___wargv(void)
{
    return (_ucrt_wchar_t***)(uintptr_t)UCRT_PROC_ENV_WARGV_PTR_VA;
}

__declspec(dllexport) int _initialize_wide_environment(void)
{
    return 0;
}

/* ------------------------------------------------------------------
 * onexit / atexit ledger
 *
 * The CRT registers cleanup callbacks through an "onexit table"
 * (an opaque struct the CRT allocates/embeds; we treat it as a
 * 3-pointer { first, last, end } the docs describe). v0 keeps a
 * single process-wide fixed-size table and runs nothing at exit
 * (the kernel reclaims everything on SYS_EXIT), so register simply
 * records the function pointer and returns success. This is enough
 * for the startup sequence to complete; full atexit dispatch can
 * land when a PE actually relies on a registered finaliser running
 * before teardown.
 * ------------------------------------------------------------------ */

typedef int (*ucrt_onexit_fn)(void);

typedef struct ucrt_onexit_table
{
    ucrt_onexit_fn* first;
    ucrt_onexit_fn* last;
    ucrt_onexit_fn* end;
} ucrt_onexit_table_t;

/* _initialize_onexit_table(table) — zero the table so the CRT
 * sees an empty, valid ledger. Return 0 = success. */
__declspec(dllexport) int _initialize_onexit_table(ucrt_onexit_table_t* table)
{
    if (table == (ucrt_onexit_table_t*)0)
        return -1;
    table->first = (ucrt_onexit_fn*)0;
    table->last = (ucrt_onexit_fn*)0;
    table->end = (ucrt_onexit_fn*)0;
    return 0;
}

/* _register_onexit_function(table, fn) — record a finaliser. v0
 * doesn't run them (kernel teardown handles cleanup), so this is a
 * success no-op that keeps the CRT's atexit() path happy. */
__declspec(dllexport) int _register_onexit_function(ucrt_onexit_table_t* table, ucrt_onexit_fn fn)
{
    (void)table;
    (void)fn;
    return 0;
}

/* _crt_atexit(fn) — the global-table variant of the above. Same
 * no-op contract. */
__declspec(dllexport) int _crt_atexit(ucrt_onexit_fn fn)
{
    (void)fn;
    return 0;
}

__declspec(dllexport) int _execute_onexit_table(ucrt_onexit_table_t* table)
{
    (void)table;
    return 0;
}

__declspec(dllexport) int _callnewh(size_t size)
{
    (void)size;
    return 0;
}

__declspec(dllexport) int _set_fmode(int mode)
{
    *(int*)(uintptr_t)UCRT_PROC_ENV_FMODE_VA = mode;
    return 0;
}

__declspec(dllexport) int _get_fmode(int* pmode)
{
    if (!pmode)
        return 22;
    *pmode = *(const int*)(uintptr_t)UCRT_PROC_ENV_FMODE_VA;
    return 0;
}

__declspec(dllexport) int _set_new_mode(int newhandlermode)
{
    (void)newhandlermode;
    return 0;
}

__declspec(dllexport) int _setmode(int fd, int mode)
{
    (void)fd;
    /* Return the "previous mode"; text (0x4000 = _O_TEXT) is the
     * conventional default. Callers that ignore the return are the
     * common case. */
    (void)mode;
    return 0x4000;
}

__declspec(dllexport) int _seh_filter_exe(unsigned int code, void* ptrs)
{
    (void)code;
    (void)ptrs;
    return 0; /* EXCEPTION_CONTINUE_SEARCH */
}

__declspec(dllexport) void _invalid_parameter_noinfo(void) {}

__declspec(dllexport) void _purecall(void) {}

/* ------------------------------------------------------------------
 * Low-level fd / pipe / popen stubs
 *
 * cmd.exe imports these but the banner path doesn't exercise them
 * (they back _popen / pipe redirection / the raw-fd console).
 * v0 returns the C "failure" sentinel so any caller that DOES hit
 * them fails cleanly rather than faulting:
 *   _open_osfhandle / _tell -> -1
 *   _pipe / _pclose / _dup / _dup2 / _close -> -1
 *   _wpopen -> NULL
 *   _getch -> -1 (EOF)
 * ------------------------------------------------------------------ */

static long long ucrt_fd_to_handle(int fd)
{
    if (fd == 0)
        return 0xFFFFFFF6LL;
    if (fd == 1)
        return 0xFFFFFFF5LL;
    if (fd == 2)
        return 0xFFFFFFF4LL;
    return duetos_is_file_handle((long long)(unsigned int)fd) ? (long long)(unsigned int)fd : -1LL;
}

__declspec(dllexport) long long _open_osfhandle(long long osfhandle, int flags)
{
    (void)flags;
    if (ucrt_is_std_in(osfhandle))
        return 0;
    if (ucrt_is_std_out(osfhandle))
        return 1;
    if (ucrt_is_std_err(osfhandle))
        return 2;
    return duetos_is_file_handle(osfhandle) ? (long long)(unsigned int)osfhandle : -1LL;
}

__declspec(dllexport) long long _get_osfhandle(int fd)
{
    return ucrt_fd_to_handle(fd);
}

__declspec(dllexport) int _fileno(FILE* f)
{
    if (!f)
        return -1;
    if (ucrt_is_std_in(f->handle))
        return 0;
    if (ucrt_is_std_out(f->handle))
        return 1;
    if (ucrt_is_std_err(f->handle))
        return 2;
    return duetos_is_file_handle(f->handle) ? (int)f->handle : -1;
}

__declspec(dllexport) int _isatty(int fd)
{
    if (fd < 0 || fd > 2)
        return 0;
    long long inh = 0;
    __asm__ volatile("int $0x80"
                     : "=a"(inh)
                     : "a"((long long)191) /* SYS_GET_INHERITED_STD */, "D"((long long)fd)
                     : "memory");
    return duetos_is_file_handle(inh) ? 0 : 1;
}

__declspec(dllexport) int _open(const char* path, int oflag, ...)
{
    if (!path)
    {
        ucrt_set_errno(22 /* EINVAL */, 87u);
        return -1;
    }
    int want_create = (oflag & 0x0100) != 0; /* _O_CREAT */
    /* _O_TRUNC, only with write access. */
    int want_trunc = (oflag & 0x0200) != 0 && (oflag & 0x0003) != 0;
    int want_append = (oflag & 0x0008) != 0;              /* _O_APPEND */
    int want_excl = want_create && (oflag & 0x0400) != 0; /* _O_EXCL */
    long long h = ucrt_open_or_create_path(path, want_create, want_trunc, want_append, want_excl);
    if (h == UCRT_OPEN_EXISTS)
    {
        ucrt_set_errno(17 /* EEXIST */, 80u /* ERROR_FILE_EXISTS */);
        return -1;
    }
    if (!duetos_is_file_handle(h))
    {
        ucrt_set_errno(2 /* ENOENT */, 2u /* ERROR_FILE_NOT_FOUND */);
        return -1;
    }
    return (int)h;
}

__declspec(dllexport) int _wopen(const _ucrt_wchar_t* path, int oflag, ...)
{
    if (!path)
    {
        ucrt_set_errno(22 /* EINVAL */, 87u);
        return -1;
    }
    char ascii[512];
    if (!ucrt_narrow_path(path, ascii, (int)sizeof(ascii)))
        return -1;
    return _open(ascii, oflag);
}

__declspec(dllexport) int _read(int fd, void* buf, unsigned int count)
{
    long long h = ucrt_fd_to_handle(fd);
    if (!duetos_is_file_handle(h) || !buf || count == 0)
    {
        if (count == 0)
            return 0;
        ucrt_set_errno(!buf ? 22 : 9 /* EBADF */, !buf ? 87u : 6u);
        return -1;
    }
    unsigned char* dst = (unsigned char*)buf;
    unsigned int done = 0;
    while (done < count)
    {
        long long rv;
        __asm__ volatile("int $0x80"
                         : "=a"(rv)
                         : "a"((long long)21) /* SYS_FILE_READ */, "D"(h), "S"((long long)(dst + done)),
                           "d"((long long)(count - done))
                         : "memory");
        if (rv < 0)
            return done > 0 ? (int)done : -1;
        if (rv == 0)
            break;
        done += (unsigned int)rv;
    }
    return (int)done;
}

__declspec(dllexport) int _write(int fd, const void* buf, unsigned int count)
{
    if (!buf)
        return -1;
    if (fd == 1 || fd == 2)
    {
        sys_write_chunked((const char*)buf, count);
        return (int)count;
    }
    long long h = ucrt_fd_to_handle(fd);
    if (!duetos_is_file_handle(h))
        return -1;
    const unsigned char* p = (const unsigned char*)buf;
    unsigned int done = 0;
    while (done < count)
    {
        long long rv;
        __asm__ volatile("int $0x80"
                         : "=a"(rv)
                         : "a"((long long)43) /* SYS_FILE_WRITE */, "D"(h), "S"((long long)(p + done)),
                           "d"((long long)(count - done))
                         : "memory");
        if (rv <= 0)
            return done > 0 ? (int)done : -1;
        done += (unsigned int)rv;
    }
    return (int)done;
}

__declspec(dllexport) long long _lseeki64(int fd, long long offset, int origin)
{
    long long h = ucrt_fd_to_handle(fd);
    if (!duetos_is_file_handle(h))
        return -1LL;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)23) /* SYS_FILE_SEEK */, "D"(h), "S"(offset), "d"((long long)origin)
                     : "memory");
    return rv;
}

__declspec(dllexport) long _lseek(int fd, long offset, int origin)
{
    return (long)_lseeki64(fd, (long long)offset, origin);
}

__declspec(dllexport) long long _filelengthi64(int fd)
{
    long long h = ucrt_fd_to_handle(fd);
    if (!duetos_is_file_handle(h))
        return -1LL;
    unsigned long long sz = 0;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)24) /* SYS_FILE_FSTAT */, "D"(h), "S"((long long)&sz)
                     : "memory");
    return rv == 0 ? (long long)sz : -1LL;
}

__declspec(dllexport) FILE* _fdopen(int fd, const char* mode)
{
    (void)mode;
    if (fd == 0)
        return &g_stdin;
    if (fd == 1)
        return &g_stdout;
    if (fd == 2)
        return &g_stderr;
    long long h = ucrt_fd_to_handle(fd);
    return duetos_is_file_handle(h) ? alloc_FILE_wrapping(h) : (FILE*)0;
}

__declspec(dllexport) long _tell(int fd)
{
    return _lseek(fd, 0L, 1);
}

__declspec(dllexport) int _pipe(int* fds, unsigned int psize, int textmode)
{
    (void)fds;
    (void)psize;
    (void)textmode;
    return -1;
}

__declspec(dllexport) int _pclose(FILE* stream)
{
    (void)stream;
    return -1;
}

__declspec(dllexport) FILE* _popen(const char* command, const char* mode)
{
    (void)command;
    (void)mode;
    return (FILE*)0;
}

__declspec(dllexport) FILE* _wpopen(const _ucrt_wchar_t* command, const _ucrt_wchar_t* mode)
{
    (void)command;
    (void)mode;
    return (FILE*)0;
}

__declspec(dllexport) int _close(int fd)
{
    if (fd >= 0 && fd <= 2)
        return 0;
    long long h = ucrt_fd_to_handle(fd);
    if (!duetos_is_file_handle(h))
        return -1;
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)22) /* SYS_FILE_CLOSE */, "D"(h) : "memory");
    return rv == 0 ? 0 : -1;
}

__declspec(dllexport) int _dup(int fd)
{
    (void)fd;
    return -1;
}

__declspec(dllexport) int _dup2(int fd1, int fd2)
{
    (void)fd1;
    (void)fd2;
    return -1;
}

__declspec(dllexport) int _getch(void)
{
    return -1; /* EOF — no console input wired in v0 */
}

/* ------------------------------------------------------------------
 * _ultoa / _ultoa_s — unsigned-long to ASCII in an arbitrary radix
 * (2..36). MSVC long = 32-bit. _ultoa assumes the caller's buffer
 * is large enough (33 bytes covers base-2 of a 32-bit value);
 * _ultoa_s bounds-checks against the supplied size.
 * ------------------------------------------------------------------ */

static int ultoa_core(unsigned long value, char* buf, int radix, size_t cap)
{
    if (radix < 2 || radix > 36)
    {
        if (cap > 0)
            buf[0] = 0;
        return 22; /* EINVAL */
    }
    char tmp[33];
    int n = 0;
    const char* digits = "0123456789abcdefghijklmnopqrstuvwxyz";
    if (value == 0)
        tmp[n++] = '0';
    while (value)
    {
        tmp[n++] = digits[value % (unsigned long)radix];
        value /= (unsigned long)radix;
    }
    /* Need n digits + NUL. */
    if (cap != 0 && (size_t)(n + 1) > cap)
    {
        buf[0] = 0;
        return 34; /* ERANGE */
    }
    int o = 0;
    for (int i = n - 1; i >= 0; --i)
        buf[o++] = tmp[i];
    buf[o] = 0;
    return 0;
}

__declspec(dllexport) char* _ultoa(unsigned long value, char* buf, int radix)
{
    ultoa_core(value, buf, radix, 0);
    return buf;
}

__declspec(dllexport) int _ultoa_s(unsigned long value, char* buf, size_t size, int radix)
{
    if (buf == (char*)0 || size == 0)
        return 22; /* EINVAL */
    return ultoa_core(value, buf, radix, size);
}

/* ------------------------------------------------------------------
 * Wide-character string + ctype family
 *
 * UTF-16 wchar_t (16-bit). ASCII-range case folding is all v0
 * needs — the CRT calls these during locale/console setup. Non-
 * ASCII wide chars pass through unchanged (no Unicode tables).
 * ------------------------------------------------------------------ */

static _ucrt_wchar_t w_lower(_ucrt_wchar_t c)
{
    return (c >= 'A' && c <= 'Z') ? (_ucrt_wchar_t)(c + ('a' - 'A')) : c;
}

static _ucrt_wchar_t w_upper(_ucrt_wchar_t c)
{
    return (c >= 'a' && c <= 'z') ? (_ucrt_wchar_t)(c - ('a' - 'A')) : c;
}

__declspec(dllexport) int _wcsicmp(const _ucrt_wchar_t* a, const _ucrt_wchar_t* b)
{
    while (*a && *b)
    {
        _ucrt_wchar_t ca = w_lower(*a), cb = w_lower(*b);
        if (ca != cb)
            return (int)ca - (int)cb;
        ++a;
        ++b;
    }
    return (int)w_lower(*a) - (int)w_lower(*b);
}

__declspec(dllexport) int _wcsnicmp(const _ucrt_wchar_t* a, const _ucrt_wchar_t* b, size_t n)
{
    for (size_t i = 0; i < n; ++i)
    {
        _ucrt_wchar_t ca = w_lower(a[i]), cb = w_lower(b[i]);
        if (ca != cb)
            return (int)ca - (int)cb;
        if (!a[i])
            return 0;
    }
    return 0;
}

// GS-09: in-place lowercase — like _wcsupr below, MSVC's contract REQUIRES
// a writable buffer. A read-only/literal string here is a caller bug, not
// ours; the NULL guard only catches the cheap case. The fault on a
// non-writable literal is guest-local (this DLL runs in the guest PE's own
// address space), so there is no kernel/cross-process reach to gate.
__declspec(dllexport) _ucrt_wchar_t* _wcslwr(_ucrt_wchar_t* s)
{
    if (s == (_ucrt_wchar_t*)0)
        return s;
    for (_ucrt_wchar_t* p = s; *p; ++p)
        *p = w_lower(*p);
    return s;
}

__declspec(dllexport) _ucrt_wchar_t* _wcsupr(_ucrt_wchar_t* s)
{
    // NOTE: in-place uppercase — the caller must hand us a WRITABLE
    // buffer (MSVC's contract). A read-only/literal string here is a
    // caller bug, not ours; the NULL guard only catches the cheap
    // case. cmd.exe trips this against a non-writable wide string
    // during locale init (see commit body / Win32-Surface-Status).
    if (s == (_ucrt_wchar_t*)0)
        return s;
    for (_ucrt_wchar_t* p = s; *p; ++p)
        *p = w_upper(*p);
    return s;
}

/* _wtol — wide string to long (MSVC long = 32-bit). */
__declspec(dllexport) long _wtol(const _ucrt_wchar_t* s)
{
    while (*s == ' ' || *s == '\t')
        ++s;
    int neg = 0;
    if (*s == '-')
    {
        neg = 1;
        ++s;
    }
    else if (*s == '+')
        ++s;
    long v = 0;
    while (*s >= '0' && *s <= '9')
    {
        v = v * 10 + (long)(*s - '0');
        ++s;
    }
    return neg ? -v : v;
}

/* wcsspn — length of the initial wide-string segment of `s`
 * consisting only of chars from `accept`. Narrow strspn's twin. */
__declspec(dllexport) size_t wcsspn(const _ucrt_wchar_t* s, const _ucrt_wchar_t* accept)
{
    size_t n = 0;
    for (; s[n]; ++n)
    {
        const _ucrt_wchar_t* a = accept;
        int found = 0;
        for (; *a; ++a)
            if (*a == s[n])
            {
                found = 1;
                break;
            }
        if (!found)
            break;
    }
    return n;
}

/* iswXXX — wide ctype, ASCII range only. */
__declspec(dllexport) int iswalpha(int c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

__declspec(dllexport) int iswdigit(int c)
{
    return c >= '0' && c <= '9';
}

__declspec(dllexport) int iswspace(int c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v';
}

__declspec(dllexport) int iswxdigit(int c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

__declspec(dllexport) int towlower(int c)
{
    return (c >= 'A' && c <= 'Z') ? c + ('a' - 'A') : c;
}

__declspec(dllexport) int towupper(int c)
{
    return (c >= 'a' && c <= 'z') ? c - ('a' - 'A') : c;
}

/* Locale model: the only locale with data in this CRT is "C" (ASCII
 * ctype, "." decimal point, no grouping). setlocale accepts "C", "POSIX"
 * and "" (the user-default locale, which is "C" here) for LC_ALL (0) and
 * each category LC_COLLATE..LC_TIME (1..5); any other name, or a
 * category outside 0..5, fails with NULL instead of pretending to
 * switch. A NULL locale queries the current name, which is always "C". */
static int ucrt_locale_is_c(const char* s)
{
    if (s[0] == 0)
        return 1;
    if (s[0] == 'C' && s[1] == 0)
        return 1;
    return s[0] == 'P' && s[1] == 'O' && s[2] == 'S' && s[3] == 'I' && s[4] == 'X' && s[5] == 0;
}

__declspec(dllexport) char* setlocale(int category, const char* locale)
{
    static char c_locale[] = "C";
    if (category < 0 || category > 5)
        return (char*)0;
    if (!locale)
        return c_locale;
    return ucrt_locale_is_c(locale) ? c_locale : (char*)0;
}

/* _wsetlocale - setlocale with a UTF-16 locale name (same model). */
__declspec(dllexport) _ucrt_wchar_t* _wsetlocale(int category, const _ucrt_wchar_t* locale)
{
    static _ucrt_wchar_t c_locale_w[2] = {'C', 0};
    if (category < 0 || category > 5)
        return (_ucrt_wchar_t*)0;
    if (!locale)
        return c_locale_w;
    char narrow[8];
    unsigned i = 0;
    for (; i < 7u && locale[i] != 0; ++i)
        narrow[i] = (locale[i] < 0x80u) ? (char)locale[i] : '?';
    if (locale[i] != 0)
        return (_ucrt_wchar_t*)0;
    narrow[i] = 0;
    return ucrt_locale_is_c(narrow) ? c_locale_w : (_ucrt_wchar_t*)0;
}

/* ucrt_unix_now: seconds since the Unix epoch from the kernel's
 * wall clock. SYS_GETTIME_FT (17) returns the CMOS RTC as a FILETIME
 * (100-ns ticks since 1601-01-01 UTC) in rax; subtract the Unix-epoch
 * offset and divide down. If the kernel answers with a value before
 * 1970 (RTC unreadable) fall back to the 2024-01-01 base plus the
 * boot-relative tick count so time never goes backwards or to zero. */
static long long ucrt_unix_now(void)
{
    long long ft;
    __asm__ volatile("int $0x80" : "=a"(ft) : "a"((long long)17) /* SYS_GETTIME_FT */ : "memory");
    const long long kUnixEpochFt = 116444736000000000LL;
    if (ft > kUnixEpochFt)
        return (ft - kUnixEpochFt) / 10000000LL;
    const unsigned long long ms = *(const volatile unsigned long long*)(uintptr_t)0x7FFE0320ULL;
    return 1704067200LL + (long long)(ms / 1000ULL);
}

/* _time32: seconds since the Unix epoch, 32-bit (wraps in 2038,
 * as the real _time32 does). */
__declspec(dllexport) long _time32(long* out)
{
    const long t = (long)ucrt_unix_now();
    if (out != (long*)0)
        *out = t;
    return t;
}

/* ------------------------------------------------------------------
 * __stdio_common_* — the modern UCRT stdio backend.
 *
 * Recent CRTs route printf/sprintf/scanf through these shared
 * entry points instead of the legacy `_vsnprintf`. The signature
 * carries a 64-bit `options` flag word ahead of the buffer.
 * We forward to the existing narrow vfmt() backend; the wide
 * variants down-convert UTF-16 format/output by truncating to the
 * low byte (ASCII-range correct, which is all the startup banner
 * path needs).
 *
 * Signatures (UCRT):
 *   __stdio_common_vfprintf(opts, FILE*, fmt, locale, va)
 *   __stdio_common_vswprintf(opts, wbuf, cap, wfmt, locale, va)
 *   __stdio_common_vswprintf_s(opts, wbuf, cap, wfmt, locale, va)
 *   __stdio_common_vswscanf(opts, wbuf, cap, wfmt, locale, va)
 * ------------------------------------------------------------------ */

__declspec(dllexport) int __stdio_common_vfprintf(unsigned long long options, FILE* stream, const char* format,
                                                  void* locale, va_list arglist)
{
    (void)options;
    (void)locale;
    if (!stream || !format)
        return -1;
    char buf[2048];
    UcrtText t = ucrt_vfmt_full(buf, sizeof(buf), format, arglist, 0);
    return ucrt_emit_stream(stream, &t, sizeof(buf));
}

__declspec(dllexport) int __stdio_common_vsprintf(unsigned long long options, char* buffer, size_t count,
                                                  const char* format, void* locale, va_list arglist)
{
    (void)locale;
    if (!format)
        return -1;
    /* UCRT options bits:
     *   0x02 = _CRT_INTERNAL_PRINTF_STANDARD_SNPRINTF_BEHAVIOR
     *   0x04 = _CRT_INTERNAL_PRINTF_LEGACY_WIDE_SPECIFIERS */
    const int std_snprintf = (options & 2ULL) != 0ULL;
    if (buffer == (char*)0 || count == 0)
        return vfmt_ex((char*)0, 0, format, arglist, 0);
    int n = vfmt_ex(buffer, count, format, arglist, 0);
    if (n < 0)
        return -1;
    if (!std_snprintf && (size_t)n >= count)
        return -1;
    return n;
}

__declspec(dllexport) int __stdio_common_vsprintf_s(unsigned long long options, char* buffer, size_t count,
                                                    const char* format, void* locale, va_list arglist)
{
    if (buffer == (char*)0 || count == 0)
        return -1;
    return __stdio_common_vsprintf(options, buffer, count, format, locale, arglist);
}

__declspec(dllexport) int __stdio_common_vsnprintf_s(unsigned long long options, char* buffer, size_t buffer_count,
                                                     size_t max_count, const char* format, void* locale,
                                                     va_list arglist)
{
    if (buffer == (char*)0 || buffer_count == 0)
        return -1;
    size_t lim = buffer_count;
    if (max_count != (size_t)-1 && max_count + 1 < lim)
        lim = max_count + 1;
    return __stdio_common_vsprintf(options | 2ULL, buffer, lim, format, locale, arglist);
}

__declspec(dllexport) int __stdio_common_vsscanf(unsigned long long options, const char* buffer, size_t count,
                                                 const char* format, void* locale, va_list arglist)
{
    (void)options;
    (void)count;
    (void)locale;
    if (!buffer || !format)
        return -1;
    return vsscanf_impl(buffer, format, arglist, 0);
}

/* Down-convert a UTF-16 format string to ASCII on the stack so
 * vfmt_ex(..., wide_fmt=1) can parse format directives while reading
 * wide %s / %ls arguments as UTF-16LE. */
static int wfmt_to_narrow(char* out, size_t out_cap, const _ucrt_wchar_t* wfmt)
{
    if (!wfmt || out_cap == 0)
        return 0;
    size_t i = 0;
    for (; wfmt[i] && i + 1 < out_cap; ++i)
        out[i] = (char)(wfmt[i] & 0xFF);
    out[i] = 0;
    return (int)i;
}

/* Narrow a whole UTF-16 string (low byte per unit, as wfmt_to_narrow)
 * into `stack`, or into a malloc block when it does not fit. t.n is the
 * length, -1 when the allocation failed (stack then holds the
 * truncated prefix). */
static UcrtText ucrt_wfmt_full(const _ucrt_wchar_t* w, char* stack, size_t cap)
{
    UcrtText t;
    size_t len = 0;
    while (w[len])
        ++len;
    t.p = stack;
    t.n = (int)len;
    t.heap = 0;
    if (len + 1u > cap)
    {
        char* big = (char*)malloc(len + 1u);
        if (!big)
        {
            wfmt_to_narrow(stack, cap, w);
            t.n = -1;
            return t;
        }
        t.p = big;
        t.heap = 1;
    }
    for (size_t i = 0; i < len; ++i)
        t.p[i] = (char)(w[i] & 0xFF);
    t.p[len] = 0;
    return t;
}

/* __stdio_common_vfwprintf - wide formatted output to a stream, uncapped. */
__declspec(dllexport) int __stdio_common_vfwprintf(unsigned long long options, FILE* stream,
                                                   const _ucrt_wchar_t* format, void* locale, va_list arglist)
{
    (void)options;
    (void)locale;
    if (!stream || !format)
        return -1;
    char nfmt_stack[1024];
    UcrtText fmt = ucrt_wfmt_full(format, nfmt_stack, sizeof(nfmt_stack));
    if (fmt.n < 0)
    {
        ucrt_text_release(&fmt);
        return -1;
    }
    char buf[2048];
    UcrtText t = ucrt_vfmt_full(buf, sizeof(buf), fmt.p, arglist, 1);
    ucrt_text_release(&fmt);
    return ucrt_emit_stream(stream, &t, sizeof(buf));
}

__declspec(dllexport) int __stdio_common_vswprintf(unsigned long long options, _ucrt_wchar_t* buffer, size_t count,
                                                   const _ucrt_wchar_t* format, void* locale, va_list arglist)
{
    (void)locale;
    if (!format)
        return -1;
    char nfmt_stack[1024];
    UcrtText fmt = ucrt_wfmt_full(format, nfmt_stack, sizeof(nfmt_stack));
    if (fmt.n < 0)
    {
        ucrt_text_release(&fmt);
        return -1;
    }
    if (buffer == (_ucrt_wchar_t*)0 || count == 0)
    {
        const int need = vfmt_ex((char*)0, 0, fmt.p, arglist, 1);
        ucrt_text_release(&fmt);
        return need;
    }
    char nbuf[2048];
    UcrtText t = ucrt_vfmt_full(nbuf, sizeof(nbuf), fmt.p, arglist, 1);
    ucrt_text_release(&fmt);
    if (t.n < 0)
    {
        ucrt_text_release(&t);
        buffer[0] = 0;
        return -1;
    }
    const int n = t.n;
    /* Widen the narrow result back into the caller's UTF-16 buffer
     * (every byte, embedded NULs from %c included, up to count - 1). */
    size_t o = 0;
    for (; o + 1 < count && o < (size_t)n; ++o)
        buffer[o] = (_ucrt_wchar_t)(unsigned char)t.p[o];
    buffer[o] = 0;
    ucrt_text_release(&t);
    const int std_snprintf = (options & 2ULL) != 0ULL;
    if (!std_snprintf && (size_t)n >= count)
        return -1;
    return std_snprintf ? n : (int)o;
}

__declspec(dllexport) int __stdio_common_vswprintf_s(unsigned long long options, _ucrt_wchar_t* buffer, size_t count,
                                                     const _ucrt_wchar_t* format, void* locale, va_list arglist)
{
    if (buffer == (_ucrt_wchar_t*)0 || count == 0)
        return -1;
    return __stdio_common_vswprintf(options, buffer, count, format, locale, arglist);
}

__declspec(dllexport) int __stdio_common_vsnwprintf_s(unsigned long long options, _ucrt_wchar_t* buffer,
                                                      size_t buffer_count, size_t max_count,
                                                      const _ucrt_wchar_t* format, void* locale, va_list arglist)
{
    if (buffer == (_ucrt_wchar_t*)0 || buffer_count == 0)
        return -1;
    size_t lim = buffer_count;
    if (max_count != (size_t)-1 && max_count + 1 < lim)
        lim = max_count + 1;
    return __stdio_common_vswprintf(options | 2ULL, buffer, lim, format, locale, arglist);
}

/* __stdio_common_vswscanf — wide sscanf backend. Down-convert both
 * the input and the format to ASCII, run the narrow vsscanf. The
 * `%s`/`%c` store wchar_t (widened from the narrowed input) per the
 * wscanf rules; `%hs` / `%S` store narrow chars. */
__declspec(dllexport) int __stdio_common_vswscanf(unsigned long long options, const _ucrt_wchar_t* buffer, size_t count,
                                                  const _ucrt_wchar_t* format, void* locale, va_list arglist)
{
    (void)options;
    (void)count;
    (void)locale;
    if (!buffer || !format)
        return -1;
    char nbuf_stack[512];
    char nfmt_stack[256];
    UcrtText in = ucrt_wfmt_full(buffer, nbuf_stack, sizeof(nbuf_stack));
    UcrtText fmt = ucrt_wfmt_full(format, nfmt_stack, sizeof(nfmt_stack));
    int rv = -1;
    if (in.n >= 0 && fmt.n >= 0)
        rv = vsscanf_impl(in.p, fmt.p, arglist, 1);
    ucrt_text_release(&in);
    ucrt_text_release(&fmt);
    return rv;
}

/* ------------------------------------------------------------------
 * Additional UCRT exports surfaced by real MinGW/MSVC apps:
 * _strdup, strnlen/wcsnlen, _stat64/_stat64i32/_fstat64, remove/unlink,
 * strerror/perror, strcpy_s, collation, mbrtowc/mbsrtowcs/wcrtomb/mbrlen,
 * localeconv, ___lc_codepage_func, _time64/_localtime64/_mktime64/_ctime64,
 * strftime, fwprintf, _vscwprintf, vswprintf_s.
 * ------------------------------------------------------------------ */

struct ucrt_stat64i32
{
    unsigned int st_dev;
    unsigned short st_ino;
    unsigned short st_mode;
    short st_nlink;
    short st_uid;
    short st_gid;
    unsigned int st_rdev;
    long st_size;
    long long st_atime;
    long long st_mtime;
    long long st_ctime;
};
#ifndef DUETOS_UCRTBASE_HOST_TEST
_Static_assert(sizeof(struct ucrt_stat64i32) == 48, "struct _stat64i32 ABI size");
#endif

struct ucrt_stat64
{
    unsigned int st_dev;
    unsigned short st_ino;
    unsigned short st_mode;
    short st_nlink;
    short st_uid;
    short st_gid;
    unsigned int st_rdev;
    long long st_size;
    long long st_atime;
    long long st_mtime;
    long long st_ctime;
};
_Static_assert(sizeof(struct ucrt_stat64) == 56, "struct _stat64 ABI size");

static long long ucrt_query_attrs_syscall(const char* p, long long len, unsigned char fni[56])
{
    long long status = -1;
    register long long cap_reg __asm__("r10") = 56LL;
    __asm__ volatile("int $0x80"
                     : "=a"(status)
                     : "a"((long long)151) /* SYS_FILE_QUERY_ATTRIBUTES */, "D"((long long)p), "S"(len),
                       "d"((long long)fni), "r"(cap_reg)
                     : "memory");
    return status;
}

static int ucrt_fill_stat64(const char* path, struct ucrt_stat64* st)
{
    if (!path || !st)
    {
        ucrt_set_errno(22 /* EINVAL */, 87u);
        return -1;
    }
    char norm[256];
    int rel = 0;
    long long n = ucrt_norm_path(path, norm, (int)sizeof(norm), &rel);
    if (n <= 0)
    {
        ucrt_set_errno(2 /* ENOENT */, 2u /* ERROR_FILE_NOT_FOUND */);
        return -1;
    }
    unsigned char fni[56];
    long long status = ucrt_query_attrs_syscall(norm, n, fni);
    if (status != 0 && rel && n + 8 < 264)
    {
        char dp[272];
        const char* d0 = "/disk/0/";
        int k = 0;
        for (; d0[k]; ++k)
            dp[k] = d0[k];
        for (int j = 0; j <= n; ++j)
            dp[k + j] = norm[j];
        status = ucrt_query_attrs_syscall(dp, n + 8, fni);
    }
    if (status != 0)
    {
        ucrt_set_errno(2 /* ENOENT */, 2u /* ERROR_FILE_NOT_FOUND */);
        return -1;
    }
    unsigned long long eof_sz = 0;
    unsigned int attrs = 0;
    __builtin_memcpy(&eof_sz, fni + 40, sizeof(eof_sz));
    __builtin_memcpy(&attrs, fni + 48, sizeof(attrs));
    __builtin_memset(st, 0, sizeof(*st));
    st->st_mode = (attrs & 0x10u) ? (unsigned short)0x41EDu : (unsigned short)0x81A4u;
    st->st_nlink = 1;
    st->st_size = (long long)eof_sz;
    const long long now_ts = 1704067200LL;
    st->st_atime = now_ts;
    st->st_mtime = now_ts;
    st->st_ctime = now_ts;
    return 0;
}

__declspec(dllexport) int _stat64(const char* path, struct ucrt_stat64* st)
{
    return ucrt_fill_stat64(path, st);
}

__declspec(dllexport) int _stat64i32(const char* path, struct ucrt_stat64i32* st)
{
    if (!st)
    {
        ucrt_set_errno(22 /* EINVAL */, 87u);
        return -1;
    }
    struct ucrt_stat64 full;
    if (ucrt_fill_stat64(path, &full) != 0)
        return -1;
    __builtin_memset(st, 0, sizeof(*st));
    st->st_mode = full.st_mode;
    st->st_nlink = full.st_nlink;
    st->st_size = (long)full.st_size;
    st->st_atime = full.st_atime;
    st->st_mtime = full.st_mtime;
    st->st_ctime = full.st_ctime;
    return 0;
}

__declspec(dllexport) int _fstat64(int fd, struct ucrt_stat64* st)
{
    if (!st)
    {
        ucrt_set_errno(22 /* EINVAL */, 87u);
        return -1;
    }
    __builtin_memset(st, 0, sizeof(*st));
    st->st_nlink = 1;
    if (fd >= 0 && fd <= 2)
    {
        st->st_mode = 0x21B6u; /* _S_IFCHR */
        return 0;
    }
    long long sz = _filelengthi64(fd);
    if (sz < 0)
    {
        ucrt_set_errno(9 /* EBADF */, 6u /* ERROR_INVALID_HANDLE */);
        return -1;
    }
    st->st_mode = 0x81A4u; /* _S_IFREG */
    st->st_size = sz;
    st->st_atime = 1704067200LL;
    st->st_mtime = 1704067200LL;
    st->st_ctime = 1704067200LL;
    return 0;
}

__declspec(dllexport) int _fstat64i32(int fd, struct ucrt_stat64i32* st)
{
    if (!st)
    {
        ucrt_set_errno(22 /* EINVAL */, 87u);
        return -1;
    }
    struct ucrt_stat64 full;
    if (_fstat64(fd, &full) != 0)
        return -1;
    __builtin_memset(st, 0, sizeof(*st));
    st->st_mode = full.st_mode;
    st->st_nlink = full.st_nlink;
    st->st_size = (long)full.st_size;
    st->st_atime = full.st_atime;
    st->st_mtime = full.st_mtime;
    st->st_ctime = full.st_ctime;
    return 0;
}

__declspec(dllexport) int remove(const char* path)
{
    if (!path)
    {
        ucrt_set_errno(22 /* EINVAL */, 87u);
        return -1;
    }
    char norm[256];
    int rel = 0;
    long long n = ucrt_norm_path(path, norm, (int)sizeof(norm), &rel);
    if (n <= 0)
    {
        ucrt_set_errno(2 /* ENOENT */, 2u);
        return -1;
    }
    long long rv = -1;
    if (rel && n + 8 < 264)
    {
        /* Probe the relative target first (matching ucrt_open_or_create_path's
         * resolution order) so remove("foo") deletes "foo" instead of silently
         * deleting "/disk/0/foo" when a local relative entry exists. */
        unsigned char info[56];
        if (ucrt_sys_query_attrs_raw(norm, n, info, (long long)sizeof(info)) == 0)
        {
            rv = ucrt_sys_unlink_raw(norm, n);
        }
        else
        {
            char dp[272];
            const char* d0 = "/disk/0/";
            int k = 0;
            for (; d0[k]; ++k)
                dp[k] = d0[k];
            for (int j = 0; j <= n; ++j)
                dp[k + j] = norm[j];
            rv = ucrt_sys_unlink_raw(dp, n + 8);
        }
    }
    else
    {
        rv = ucrt_sys_unlink_raw(norm, n);
    }
    if (rv != 0)
    {
        ucrt_set_errno(2 /* ENOENT */, 2u);
        return -1;
    }
    return 0;
}

__declspec(dllexport) int _unlink(const char* path)
{
    return remove(path);
}

__declspec(dllexport) char* _strdup(const char* s)
{
    if (!s)
        return (char*)0;
    size_t n = 0;
    while (s[n])
        ++n;
    char* out = (char*)malloc(n + 1);
    if (!out)
        return (char*)0;
    for (size_t i = 0; i <= n; ++i)
        out[i] = s[i];
    return out;
}

__declspec(dllexport) size_t strnlen(const char* s, size_t maxlen)
{
    if (!s)
        return 0;
    size_t n = 0;
    while (n < maxlen && s[n])
        ++n;
    return n;
}

__declspec(dllexport) size_t wcsnlen(const _ucrt_wchar_t* s, size_t maxlen)
{
    if (!s)
        return 0;
    size_t n = 0;
    while (n < maxlen && s[n])
        ++n;
    return n;
}

__declspec(dllexport) char* strerror(int errnum)
{
    (void)errnum;
    static char msg[] = "I/O error";
    return msg;
}

__declspec(dllexport) void perror(const char* s)
{
    if (s && s[0])
    {
        fwrite(s, 1, strlen(s), &g_stderr);
        fwrite(": ", 1, 2, &g_stderr);
    }
    fwrite("I/O error\n", 1, 10, &g_stderr);
}

__declspec(dllexport) int strcpy_s(char* dst, size_t cap, const char* src)
{
    if (!dst || cap == 0 || !src)
    {
        if (dst && cap > 0)
            dst[0] = 0;
        return 22;
    }
    size_t i = 0;
    while (i + 1 < cap && src[i])
    {
        dst[i] = src[i];
        ++i;
    }
    dst[i] = 0;
    return src[i] == 0 ? 0 : 34;
}

__declspec(dllexport) int strcoll(const char* a, const char* b)
{
    return strcmp(a, b);
}

__declspec(dllexport) int _strncoll(const char* a, const char* b, size_t n)
{
    return strncmp(a, b, n);
}

__declspec(dllexport) int _stricoll(const char* a, const char* b)
{
    return _stricmp(a, b);
}

__declspec(dllexport) int _strnicoll(const char* a, const char* b, size_t n)
{
    return _strnicmp(a, b, n);
}

__declspec(dllexport) int wcscoll(const _ucrt_wchar_t* a, const _ucrt_wchar_t* b)
{
    while (*a && *a == *b)
    {
        ++a;
        ++b;
    }
    return (int)*a - (int)*b;
}

__declspec(dllexport) int _wcsncoll(const _ucrt_wchar_t* a, const _ucrt_wchar_t* b, size_t n)
{
    for (size_t i = 0; i < n; ++i)
    {
        if (a[i] != b[i] || a[i] == 0)
            return (int)a[i] - (int)b[i];
    }
    return 0;
}

__declspec(dllexport) int _wcsicoll(const _ucrt_wchar_t* a, const _ucrt_wchar_t* b)
{
    return _wcsicmp(a, b);
}

__declspec(dllexport) int _wcsnicoll(const _ucrt_wchar_t* a, const _ucrt_wchar_t* b, size_t n)
{
    return _wcsnicmp(a, b, n);
}

__declspec(dllexport) size_t mbrtowc(_ucrt_wchar_t* pwc, const char* s, size_t n, void* ps)
{
    (void)ps;
    if (!s)
    {
        if (pwc)
            *pwc = 0;
        return 0;
    }
    if (n == 0)
        return (size_t)-2;
    unsigned char ch = (unsigned char)s[0];
    if (pwc)
        *pwc = (_ucrt_wchar_t)ch;
    return ch == 0 ? 0 : 1;
}

__declspec(dllexport) size_t mbrlen(const char* s, size_t n, void* ps)
{
    _ucrt_wchar_t dummy = 0;
    return mbrtowc(&dummy, s, n, ps);
}

__declspec(dllexport) size_t mbsrtowcs(_ucrt_wchar_t* dst, const char** src, size_t len, void* ps)
{
    (void)ps;
    if (!src || !*src)
        return 0;
    const char* s = *src;
    size_t i = 0;
    for (; s[i] && (!dst || i < len); ++i)
    {
        if (dst)
            dst[i] = (_ucrt_wchar_t)(unsigned char)s[i];
    }
    if (dst && i < len)
    {
        dst[i] = 0;
        *src = (const char*)0;
    }
    else if (dst)
    {
        *src = s + i;
    }
    return i;
}

__declspec(dllexport) size_t wcrtomb(char* s, _ucrt_wchar_t wc, void* ps)
{
    (void)ps;
    if (!s)
        return 1;
    *s = (char)(wc & 0xFF);
    return 1;
}

struct ucrt_lconv
{
    char* decimal_point;
    char* thousands_sep;
    char* grouping;
    char* int_curr_symbol;
    char* currency_symbol;
    char* mon_decimal_point;
    char* mon_thousands_sep;
    char* mon_grouping;
    char* positive_sign;
    char* negative_sign;
    char int_frac_digits;
    char frac_digits;
    char p_cs_precedes;
    char p_sep_by_space;
    char n_cs_precedes;
    char n_sep_by_space;
    char p_sign_posn;
    char n_sign_posn;
    /* UCRT's struct lconv carries the wide spellings too (ucrt/locale.h);
     * without them a caller reading _W_decimal_point read past the table. */
    _ucrt_wchar_t* _W_decimal_point;
    _ucrt_wchar_t* _W_thousands_sep;
    _ucrt_wchar_t* _W_int_curr_symbol;
    _ucrt_wchar_t* _W_currency_symbol;
    _ucrt_wchar_t* _W_mon_decimal_point;
    _ucrt_wchar_t* _W_mon_thousands_sep;
    _ucrt_wchar_t* _W_positive_sign;
    _ucrt_wchar_t* _W_negative_sign;
};

__declspec(dllexport) struct ucrt_lconv* localeconv(void)
{
    static char dot[] = ".";
    static char empty[] = "";
    static _ucrt_wchar_t wdot[2] = {'.', 0};
    static _ucrt_wchar_t wempty[1] = {0};
    static struct ucrt_lconv c_lconv = {dot,   empty,  empty,  empty,  empty,  empty,  empty,  empty, empty,
                                        empty, 127,    127,    127,    127,    127,    127,    127,   127,
                                        wdot,  wempty, wempty, wempty, wempty, wempty, wempty, wempty};
    return &c_lconv;
}

__declspec(dllexport) unsigned int ___lc_codepage_func(void)
{
    return 0;
}

__declspec(dllexport) long long _time64(long long* out)
{
    const long long t = ucrt_unix_now();
    if (out)
        *out = t;
    return t;
}

struct ucrt_tm
{
    int tm_sec, tm_min, tm_hour, tm_mday, tm_mon, tm_year, tm_wday, tm_yday, tm_isdst;
};

__declspec(dllexport) struct ucrt_tm* _localtime64(const long long* timer)
{
    static struct ucrt_tm tm_val;
    long long t = timer ? *timer : 1704067200LL;
    long long sod = t >= 0 ? (t % 86400LL) : 0;
    tm_val.tm_sec = (int)(sod % 60LL);
    tm_val.tm_min = (int)((sod / 60LL) % 60LL);
    tm_val.tm_hour = (int)(sod / 3600LL);
    tm_val.tm_mday = 1;
    tm_val.tm_mon = 0;
    tm_val.tm_year = 124;
    tm_val.tm_wday = 1;
    tm_val.tm_yday = 0;
    tm_val.tm_isdst = 0;
    return &tm_val;
}

__declspec(dllexport) long long _mktime64(struct ucrt_tm* tm)
{
    (void)tm;
    return 1704067200LL;
}

__declspec(dllexport) char* _ctime64(const long long* timer)
{
    (void)timer;
    static char buf[] = "Mon Jan  1 00:00:00 2024\n";
    return buf;
}

#include "../common/crt_strftime.h"

__declspec(dllexport) size_t strftime(char* str, size_t maxsize, const char* fmt, const struct ucrt_tm* tm)
{
    if (!tm)
        return (size_t)duet_strftime_format(str, (unsigned long long)maxsize, fmt, 0, 0, 0, 1, 0, 124, 1, 0);
    return (size_t)duet_strftime_format(str, (unsigned long long)maxsize, fmt, tm->tm_sec, tm->tm_min, tm->tm_hour,
                                        tm->tm_mday, tm->tm_mon, tm->tm_year, tm->tm_wday, tm->tm_yday);
}

__declspec(dllexport) int _vscwprintf(const _ucrt_wchar_t* format, va_list arglist)
{
    if (!format)
        return -1;
    char nfmt_stack[1024];
    UcrtText fmt = ucrt_wfmt_full(format, nfmt_stack, sizeof(nfmt_stack));
    const int n = (fmt.n < 0) ? -1 : vfmt_ex((char*)0, 0, fmt.p, arglist, 1);
    ucrt_text_release(&fmt);
    return n;
}

__declspec(dllexport) int vswprintf_s(_ucrt_wchar_t* buffer, size_t count, const _ucrt_wchar_t* format, va_list arglist)
{
    return __stdio_common_vswprintf(0ULL, buffer, count, format, (void*)0, arglist);
}

__declspec(dllexport) int fwprintf(FILE* stream, const _ucrt_wchar_t* format, ...)
{
    va_list ap;
    va_start(ap, format);
    int n = __stdio_common_vfwprintf(0ULL, stream, format, (void*)0, ap);
    va_end(ap);
    return n;
}

/* ------------------------------------------------------------------
 * Additional UCRT string / runtime / env / time / math exports
 * required by CPython 3.12 (python312.dll) and complex MSVC apps.
 * ------------------------------------------------------------------ */

__declspec(dllexport) int wcscmp(const _ucrt_wchar_t* a, const _ucrt_wchar_t* b)
{
    if (!a || !b)
        return a == b ? 0 : (a ? 1 : -1);
    while (*a && *a == *b)
    {
        ++a;
        ++b;
    }
    return (int)*a - (int)*b;
}

__declspec(dllexport) int wcsncmp(const _ucrt_wchar_t* a, const _ucrt_wchar_t* b, size_t n)
{
    if (n == 0)
        return 0;
    if (!a || !b)
        return a == b ? 0 : (a ? 1 : -1);
    for (size_t i = 0; i < n; ++i)
    {
        if (a[i] != b[i] || a[i] == 0)
            return (int)a[i] - (int)b[i];
    }
    return 0;
}

__declspec(dllexport) size_t strcspn(const char* s, const char* reject)
{
    if (!s)
        return 0;
    size_t i = 0;
    while (s[i])
    {
        if (reject)
        {
            for (size_t j = 0; reject[j]; ++j)
            {
                if (s[i] == reject[j])
                    return i;
            }
        }
        ++i;
    }
    return i;
}

__declspec(dllexport) char* strpbrk(const char* s, const char* accept)
{
    if (!s || !accept)
        return (char*)0;
    for (; *s; ++s)
    {
        for (const char* a = accept; *a; ++a)
        {
            if (*s == *a)
                return (char*)s;
        }
    }
    return (char*)0;
}

__declspec(dllexport) int wcscat_s(_ucrt_wchar_t* dst, size_t dst_cap, const _ucrt_wchar_t* src)
{
    if (!dst || dst_cap == 0 || !src)
        return 22; /* EINVAL */
    size_t dlen = 0;
    while (dlen < dst_cap && dst[dlen])
        ++dlen;
    if (dlen >= dst_cap)
    {
        dst[0] = 0;
        return 22;
    }
    size_t i = 0;
    while (src[i])
    {
        if (dlen + i + 1 >= dst_cap)
        {
            dst[0] = 0;
            return 34; /* ERANGE */
        }
        dst[dlen + i] = src[i];
        ++i;
    }
    dst[dlen + i] = 0;
    return 0;
}

__declspec(dllexport) int wcsncpy_s(_ucrt_wchar_t* dst, size_t dst_cap, const _ucrt_wchar_t* src, size_t count)
{
    if (!dst || dst_cap == 0)
        return 22;
    if (!src)
    {
        dst[0] = 0;
        return count == 0 ? 0 : 22;
    }
    const size_t truncate = (count == (size_t)-1);
    size_t limit = truncate ? (dst_cap - 1) : count;
    if (limit >= dst_cap)
        limit = dst_cap - 1;
    size_t i = 0;
    while (i < limit && src[i])
    {
        dst[i] = src[i];
        ++i;
    }
    if (!truncate && i < count && src[i] && i + 1 >= dst_cap)
    {
        dst[0] = 0;
        return 34;
    }
    dst[i] = 0;
    return 0;
}

__declspec(dllexport) _ucrt_wchar_t* wcstok_s(_ucrt_wchar_t* str, const _ucrt_wchar_t* delim, _ucrt_wchar_t** ctx)
{
    if (!delim || !ctx)
        return (_ucrt_wchar_t*)0;
    _ucrt_wchar_t* s = str ? str : *ctx;
    if (!s)
        return (_ucrt_wchar_t*)0;
    while (*s)
    {
        int is_d = 0;
        for (const _ucrt_wchar_t* d = delim; *d; ++d)
        {
            if (*s == *d)
            {
                is_d = 1;
                break;
            }
        }
        if (!is_d)
            break;
        ++s;
    }
    if (!*s)
    {
        *ctx = (_ucrt_wchar_t*)0;
        return (_ucrt_wchar_t*)0;
    }
    _ucrt_wchar_t* tok = s;
    while (*s)
    {
        int is_d = 0;
        for (const _ucrt_wchar_t* d = delim; *d; ++d)
        {
            if (*s == *d)
            {
                is_d = 1;
                break;
            }
        }
        if (is_d)
        {
            *s = 0;
            *ctx = s + 1;
            return tok;
        }
        ++s;
    }
    *ctx = (_ucrt_wchar_t*)0;
    return tok;
}

__declspec(dllexport) size_t wcsxfrm(_ucrt_wchar_t* dst, const _ucrt_wchar_t* src, size_t n)
{
    if (!src)
        return 0;
    size_t len = 0;
    while (src[len])
        ++len;
    if (dst && n > 0)
    {
        size_t copy = (len < n - 1) ? len : (n - 1);
        for (size_t i = 0; i < copy; ++i)
            dst[i] = src[i];
        dst[copy] = 0;
    }
    return len;
}

__declspec(dllexport) size_t mbstowcs(_ucrt_wchar_t* dst, const char* src, size_t max_count)
{
    if (!src)
        return (size_t)-1;
    size_t i = 0;
    while (src[i] && (!dst || i < max_count))
    {
        if (dst)
            dst[i] = (_ucrt_wchar_t)(unsigned char)src[i];
        ++i;
    }
    if (dst && i < max_count)
        dst[i] = 0;
    return i;
}

__declspec(dllexport) size_t wcstombs(char* dst, const _ucrt_wchar_t* src, size_t max_count)
{
    if (!src)
        return (size_t)-1;
    size_t i = 0;
    while (src[i] && (!dst || i < max_count))
    {
        if (dst)
            dst[i] = (src[i] < 0x100u) ? (char)(unsigned char)src[i] : '?';
        ++i;
    }
    if (dst && i < max_count)
        dst[i] = 0;
    return i;
}

/* Runtime / signal / errno / pid */
static int g_sys_nerr = 1;
static char g_sys_err_unknown[] = "Unknown error";
static char* g_sys_errlist_arr[2] = {g_sys_err_unknown, (char*)0};
static void* g_sig_handlers[32];
static void* g_tl_inv_param_handler = (void*)0;

__declspec(dllexport) unsigned long* __doserrno(void)
{
    return &g_doserrno;
}

__declspec(dllexport) char** __sys_errlist(void)
{
    return g_sys_errlist_arr;
}

__declspec(dllexport) int* __sys_nerr(void)
{
    return &g_sys_nerr;
}

__declspec(dllexport) int __fpe_flt_rounds(void)
{
    return 1; /* FE_TONEAREST */
}

__declspec(dllexport) int _getpid(void)
{
    long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long)8) /* SYS_GETPROCID */ : "memory");
    return (int)rv;
}

__declspec(dllexport) int _seh_filter_dll(unsigned int code, void* ptrs)
{
    (void)code;
    (void)ptrs;
    return 0; /* EXCEPTION_CONTINUE_SEARCH */
}

__declspec(dllexport) unsigned int _set_abort_behavior(unsigned int flags, unsigned int mask)
{
    static unsigned int s_abort_flags = 1u;
    unsigned int prev = s_abort_flags;
    s_abort_flags = (s_abort_flags & ~mask) | (flags & mask);
    return prev;
}

__declspec(dllexport) void* _set_thread_local_invalid_parameter_handler(void* handler)
{
    void* prev = g_tl_inv_param_handler;
    g_tl_inv_param_handler = handler;
    return prev;
}

__declspec(dllexport) void (*signal(int sig, void (*func)(int)))(int)
{
    if (sig < 0 || sig >= 32)
    {
        g_errno = 22;
        return (void (*)(int))(long long)-1;
    }
    void (*prev)(int) = (void (*)(int))g_sig_handlers[sig];
    g_sig_handlers[sig] = (void*)func;
    return prev;
}

__declspec(dllexport) int raise(int sig)
{
    if (sig < 0 || sig >= 32)
    {
        g_errno = 22;
        return -1;
    }
    void (*fn)(int) = (void (*)(int))g_sig_handlers[sig];
    if (fn != (void (*)(int))0 && fn != (void (*)(int))1)
    {
        g_sig_handlers[sig] = (void*)0;
        fn(sig);
    }
    return 0;
}

__declspec(dllexport) int _wsystem(const _ucrt_wchar_t* command)
{
    if (!command)
        return 1;
    g_errno = 2; /* ENOENT */
    return -1;
}

/* Environment / filesystem / heap / stdio / time */
__declspec(dllexport) _ucrt_wchar_t* _wgetcwd(_ucrt_wchar_t* buf, int maxlen)
{
    static const _ucrt_wchar_t kCwd[] = {'X', ':', '\\', 0};
    if (!buf)
    {
        int alloc_len = (maxlen > 4) ? maxlen : 4;
        buf = (_ucrt_wchar_t*)malloc((size_t)alloc_len * sizeof(_ucrt_wchar_t));
        if (!buf)
            return (_ucrt_wchar_t*)0;
        maxlen = alloc_len;
    }
    if (maxlen < 4)
    {
        g_errno = 34; /* ERANGE */
        return (_ucrt_wchar_t*)0;
    }
    for (int i = 0; i < 4; ++i)
        buf[i] = kCwd[i];
    return buf;
}

__declspec(dllexport) int _wputenv(const _ucrt_wchar_t* entry)
{
    if (!entry)
        return -1;
    char buf[512];
    int i = 0;
    while (i < 511 && entry[i])
    {
        buf[i] = (char)(entry[i] & 0xFFu);
        ++i;
    }
    buf[i] = 0;
    return _putenv(buf);
}

__declspec(dllexport) int _wputenv_s(const _ucrt_wchar_t* name, const _ucrt_wchar_t* value)
{
    if (!name || !value)
        return 22;
    char nb[256];
    char vb[512];
    int i = 0;
    while (i < 255 && name[i])
    {
        nb[i] = (char)(name[i] & 0xFFu);
        ++i;
    }
    nb[i] = 0;
    i = 0;
    while (i < 511 && value[i])
    {
        vb[i] = (char)(value[i] & 0xFFu);
        ++i;
    }
    vb[i] = 0;
    return _putenv_s(nb, vb);
}

__declspec(dllexport) int _umask(int pmode)
{
    static int s_umask = 0;
    int prev = s_umask;
    s_umask = pmode & 0x180;
    return prev;
}

__declspec(dllexport) int _wstat64i32(const _ucrt_wchar_t* path, struct ucrt_stat64i32* st)
{
    if (!path || !st)
    {
        g_errno = 22;
        return -1;
    }
    char ascii[512];
    if (!ucrt_narrow_path(path, ascii, (int)sizeof(ascii)))
        return -1;
    return _stat64i32(ascii, st);
}

__declspec(dllexport) int _heapmin(void)
{
    return 0;
}

__declspec(dllexport) void rewind(FILE* stream)
{
    if (!stream)
        return;
    (void)fseek(stream, 0L, 0);
    clearerr(stream);
}

__declspec(dllexport) int _commit(int fd)
{
    (void)fd;
    return 0;
}

__declspec(dllexport) int _kbhit(void)
{
    return 0;
}

__declspec(dllexport) int _locking(int fd, int mode, long nbytes)
{
    (void)fd;
    (void)mode;
    (void)nbytes;
    return 0;
}

static int g_daylight_val = 0;
static long g_timezone_val = 0;

__declspec(dllexport) int* __daylight(void)
{
    return &g_daylight_val;
}

__declspec(dllexport) long* __timezone(void)
{
    return &g_timezone_val;
}

__declspec(dllexport) int _localtime64_s(struct ucrt_tm* out, const long long* timer)
{
    if (!out || !timer || *timer < 0)
        return 22;
    const struct ucrt_tm* tmp = _localtime64(timer);
    *out = *tmp;
    return 0;
}

__declspec(dllexport) int _gmtime64_s(struct ucrt_tm* out, const long long* timer)
{
    return _localtime64_s(out, timer);
}

/* Console / process fail-closed stubs */
__declspec(dllexport) int _getche(void)
{
    return -1;
}

__declspec(dllexport) unsigned short _getwch(void)
{
    return 0xFFFFu;
}

__declspec(dllexport) unsigned short _getwche(void)
{
    return 0xFFFFu;
}

__declspec(dllexport) int _putch(int c)
{
    char ch = (char)c;
    sys_write_bytes(&ch, 1);
    return c & 0xFF;
}

__declspec(dllexport) unsigned short _putwch(_ucrt_wchar_t c)
{
    char ch = (c < 0x100u) ? (char)(unsigned char)c : '?';
    sys_write_bytes(&ch, 1);
    return c;
}

__declspec(dllexport) int _ungetch(int c)
{
    (void)c;
    return -1;
}

__declspec(dllexport) unsigned short _ungetwch(unsigned short c)
{
    (void)c;
    return 0xFFFFu;
}

__declspec(dllexport) long long _cwait(int* termstat, long long proc_handle, int action)
{
    (void)termstat;
    (void)proc_handle;
    (void)action;
    g_errno = 10; /* ECHILD */
    return -1LL;
}

__declspec(dllexport) long long _wexecv(const _ucrt_wchar_t* cmd, const _ucrt_wchar_t* const* argv)
{
    (void)cmd;
    (void)argv;
    g_errno = 2;
    return -1LL;
}

__declspec(dllexport) long long _wexecve(const _ucrt_wchar_t* cmd, const _ucrt_wchar_t* const* argv,
                                         const _ucrt_wchar_t* const* envp)
{
    (void)cmd;
    (void)argv;
    (void)envp;
    g_errno = 2;
    return -1LL;
}

__declspec(dllexport) long long _wspawnv(int mode, const _ucrt_wchar_t* cmd, const _ucrt_wchar_t* const* argv)
{
    (void)mode;
    (void)cmd;
    (void)argv;
    g_errno = 2;
    return -1LL;
}

__declspec(dllexport) long long _wspawnve(int mode, const _ucrt_wchar_t* cmd, const _ucrt_wchar_t* const* argv,
                                          const _ucrt_wchar_t* const* envp)
{
    (void)mode;
    (void)cmd;
    (void)argv;
    (void)envp;
    g_errno = 2;
    return -1LL;
}

/* Core IEEE-754 double math helpers (freestanding, no libm) */
int _fltused = 0x9875;

union ucrt_f64_bits
{
    double d;
    unsigned long long u;
};

__declspec(dllexport) double fabs(double x)
{
    union ucrt_f64_bits b;
    b.d = x;
    b.u &= 0x7FFFFFFFFFFFFFFFULL;
    return b.d;
}

__declspec(dllexport) double copysign(double x, double y)
{
    union ucrt_f64_bits bx;
    union ucrt_f64_bits by;
    bx.d = x;
    by.d = y;
    bx.u = (bx.u & 0x7FFFFFFFFFFFFFFFULL) | (by.u & 0x8000000000000000ULL);
    return bx.d;
}

__declspec(dllexport) double floor(double x)
{
    if (x != x)
        return x;
    if (x >= 4503599627370496.0 || x <= -4503599627370496.0)
        return x;
    long long i = (long long)x;
    double d = (double)i;
    return (d > x) ? (d - 1.0) : d;
}

__declspec(dllexport) double ceil(double x)
{
    if (x != x)
        return x;
    if (x >= 4503599627370496.0 || x <= -4503599627370496.0)
        return x;
    long long i = (long long)x;
    double d = (double)i;
    return (d < x) ? (d + 1.0) : d;
}

__declspec(dllexport) double round(double x)
{
    return (x >= 0.0) ? floor(x + 0.5) : ceil(x - 0.5);
}

__declspec(dllexport) double modf(double x, double* iptr)
{
    if (x != x)
    {
        if (iptr)
            *iptr = x;
        return x;
    }
    double ip = (x >= 0.0) ? floor(x) : ceil(x);
    if (iptr)
        *iptr = ip;
    return x - ip;
}

__declspec(dllexport) double fmod(double x, double y)
{
    if (y == 0.0 || x != x || y != y)
    {
        union ucrt_f64_bits nan_b;
        nan_b.u = 0x7FF8000000000000ULL;
        return nan_b.d;
    }
    double q = x / y;
    double iq = (q >= 0.0) ? floor(q) : ceil(q);
    return x - iq * y;
}

__declspec(dllexport) double frexp(double x, int* exp)
{
    union ucrt_f64_bits b;
    b.d = x;
    unsigned long long abs_u = b.u & 0x7FFFFFFFFFFFFFFFULL;
    if (abs_u == 0ULL)
    {
        if (exp)
            *exp = 0;
        return x;
    }
    int e = (int)((abs_u >> 52) & 0x7FFu);
    if (e == 0x7FF)
    {
        if (exp)
            *exp = 0;
        return x;
    }
    if (e == 0)
    {
        b.d = x * 4503599627370496.0; /* 2^52 */
        e = (int)((b.u >> 52) & 0x7FFu) - 52;
    }
    if (exp)
        *exp = e - 1022;
    b.u = (b.u & 0x800FFFFFFFFFFFFFULL) | (1022ULL << 52);
    return b.d;
}

__declspec(dllexport) double ldexp(double x, int exp)
{
    if (x == 0.0 || x != x || exp == 0)
        return x;
    while (exp > 1023)
    {
        x *= 8.98846567431158e+307; /* 2^1023 */
        exp -= 1023;
    }
    while (exp < -1022)
    {
        x *= 2.2250738585072014e-308; /* 2^-1022 */
        exp += 1022;
    }
    union ucrt_f64_bits scale;
    scale.u = (unsigned long long)(exp + 1023) << 52;
    return x * scale.d;
}

__declspec(dllexport) double sqrt(double x)
{
    if (x < 0.0)
    {
        union ucrt_f64_bits nan_b;
        nan_b.u = 0x7FF8000000000000ULL;
        return nan_b.d;
    }
    if (x == 0.0 || x != x)
        return x;
    double r;
    __asm__("sqrtsd %1, %0" : "=x"(r) : "x"(x));
    return r;
}

/* ------------------------------------------------------------------
 * Full freestanding IEEE-754 transcendental math + float wrappers
 * + remaining CPython 3.12 / MSVC UCRT exports.
 * ------------------------------------------------------------------ */

#include "../common/duet_math_ieee754.h"

__declspec(dllexport) double sin(double x)
{
    return duet_m_sin(x);
}
__declspec(dllexport) double cos(double x)
{
    return duet_m_cos(x);
}
__declspec(dllexport) double tan(double x)
{
    return duet_m_tan(x);
}
__declspec(dllexport) double asin(double x)
{
    return duet_m_asin(x);
}
__declspec(dllexport) double acos(double x)
{
    return duet_m_acos(x);
}
__declspec(dllexport) double atan(double x)
{
    return duet_m_atan(x);
}
__declspec(dllexport) double atan2(double y, double x)
{
    return duet_m_atan2(y, x);
}
__declspec(dllexport) double sinh(double x)
{
    return duet_m_sinh(x);
}
__declspec(dllexport) double cosh(double x)
{
    return duet_m_cosh(x);
}
__declspec(dllexport) double tanh(double x)
{
    return duet_m_tanh(x);
}
__declspec(dllexport) double asinh(double x)
{
    return duet_m_asinh(x);
}
__declspec(dllexport) double acosh(double x)
{
    return duet_m_acosh(x);
}
__declspec(dllexport) double atanh(double x)
{
    return duet_m_atanh(x);
}
__declspec(dllexport) double exp(double x)
{
    return duet_m_exp(x);
}
__declspec(dllexport) double exp2(double x)
{
    return duet_m_exp2(x);
}
__declspec(dllexport) double expm1(double x)
{
    return duet_m_expm1(x);
}
__declspec(dllexport) double log(double x)
{
    return duet_m_log(x);
}
__declspec(dllexport) double log2(double x)
{
    return duet_m_log2(x);
}
__declspec(dllexport) double log10(double x)
{
    return duet_m_log10(x);
}
__declspec(dllexport) double log1p(double x)
{
    return duet_m_log1p(x);
}
__declspec(dllexport) double pow(double x, double y)
{
    return duet_m_pow(x, y);
}
__declspec(dllexport) double hypot(double x, double y)
{
    return duet_m_hypot(x, y);
}
__declspec(dllexport) double cbrt(double x)
{
    return duet_m_cbrt(x);
}
__declspec(dllexport) double erf(double x)
{
    return duet_m_erf(x);
}
__declspec(dllexport) double erfc(double x)
{
    return duet_m_erfc(x);
}
__declspec(dllexport) double fma(double x, double y, double z)
{
    return duet_m_fma(x, y, z);
}
__declspec(dllexport) double nextafter(double x, double y)
{
    return duet_m_nextafter(x, y);
}
__declspec(dllexport) double trunc(double x)
{
    return duet_m_trunc(x);
}
__declspec(dllexport) double rint(double x)
{
    return duet_m_rint(x);
}
__declspec(dllexport) double nearbyint(double x)
{
    return duet_m_rint(x);
}

__declspec(dllexport) short _dclass(double x)
{
    return duet_m_dclass(x);
}
__declspec(dllexport) short _fdclass(float x)
{
    return duet_m_fdclass(x);
}
__declspec(dllexport) int _dsign(double x)
{
    return duet_m_dsign(x);
}
__declspec(dllexport) int _fdsign(float x)
{
    return duet_m_fdsign(x);
}

__declspec(dllexport) float sinf(float x)
{
    return (float)duet_m_sin((double)x);
}
__declspec(dllexport) float cosf(float x)
{
    return (float)duet_m_cos((double)x);
}
__declspec(dllexport) float tanf(float x)
{
    return (float)duet_m_tan((double)x);
}
__declspec(dllexport) float asinf(float x)
{
    return (float)duet_m_asin((double)x);
}
__declspec(dllexport) float acosf(float x)
{
    return (float)duet_m_acos((double)x);
}
__declspec(dllexport) float atanf(float x)
{
    return (float)duet_m_atan((double)x);
}
__declspec(dllexport) float atan2f(float y, float x)
{
    return (float)duet_m_atan2((double)y, (double)x);
}
__declspec(dllexport) float sinhf(float x)
{
    return (float)duet_m_sinh((double)x);
}
__declspec(dllexport) float coshf(float x)
{
    return (float)duet_m_cosh((double)x);
}
__declspec(dllexport) float tanhf(float x)
{
    return (float)duet_m_tanh((double)x);
}
__declspec(dllexport) float expf(float x)
{
    return (float)duet_m_exp((double)x);
}
__declspec(dllexport) float exp2f(float x)
{
    return (float)duet_m_exp2((double)x);
}
__declspec(dllexport) float logf(float x)
{
    return (float)duet_m_log((double)x);
}
__declspec(dllexport) float log2f(float x)
{
    return (float)duet_m_log2((double)x);
}
__declspec(dllexport) float log10f(float x)
{
    return (float)duet_m_log10((double)x);
}
__declspec(dllexport) float powf(float x, float y)
{
    return (float)duet_m_pow((double)x, (double)y);
}
__declspec(dllexport) float hypotf(float x, float y)
{
    return (float)duet_m_hypot((double)x, (double)y);
}
__declspec(dllexport) float sqrtf(float x)
{
    return (float)duet_m_sqrt((double)x);
}
__declspec(dllexport) float fabsf(float x)
{
    return (float)duet_m_fabs((double)x);
}
__declspec(dllexport) float floorf(float x)
{
    return (float)duet_m_floor((double)x);
}
__declspec(dllexport) float ceilf(float x)
{
    return (float)duet_m_ceil((double)x);
}
__declspec(dllexport) float roundf(float x)
{
    return (float)duet_m_round((double)x);
}
__declspec(dllexport) float truncf(float x)
{
    return (float)duet_m_trunc((double)x);
}
__declspec(dllexport) float fmodf(float x, float y)
{
    return (float)duet_m_fmod((double)x, (double)y);
}
__declspec(dllexport) float copysignf(float x, float y)
{
    return (float)duet_m_copysign((double)x, (double)y);
}
__declspec(dllexport) float cbrtf(float x)
{
    return (float)duet_m_cbrt((double)x);
}
__declspec(dllexport) float fmaf(float x, float y, float z)
{
    return (float)duet_m_fma((double)x, (double)y, (double)z);
}

__declspec(dllexport) UCRT_NORETURN void abort(void)
{
    ucrt_sys_process_exit(3u);
}

__declspec(dllexport) _ucrt_wchar_t* _wgetenv(const _ucrt_wchar_t* name)
{
    if (!name)
        return (_ucrt_wchar_t*)0;
    char narrow[UCRT_ENV_NAME_MAX];
    int i = 0;
    while (name[i] && i + 1 < UCRT_ENV_NAME_MAX)
    {
        narrow[i] = (char)(name[i] & 0xFF);
        ++i;
    }
    narrow[i] = 0;
    const char* val = getenv(narrow);
    if (!val)
        return (_ucrt_wchar_t*)0;
    static _ucrt_wchar_t wbufs[4][UCRT_ENV_VAL_MAX];
    static int wslot = 0;
    _ucrt_wchar_t* out = wbufs[wslot];
    wslot = (wslot + 1) & 3;
    int j = 0;
    while (val[j] && j + 1 < UCRT_ENV_VAL_MAX)
    {
        out[j] = (_ucrt_wchar_t)(unsigned char)val[j];
        ++j;
    }
    out[j] = 0;
    return out;
}

__declspec(dllexport) long wcstol(const _ucrt_wchar_t* s, _ucrt_wchar_t** endptr, int base)
{
    if (!s)
    {
        if (endptr)
            *endptr = (_ucrt_wchar_t*)0;
        return 0;
    }
    const _ucrt_wchar_t* p = s;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r' || *p == '\f' || *p == '\v')
        ++p;
    int neg = 0;
    if (*p == '-')
    {
        neg = 1;
        ++p;
    }
    else if (*p == '+')
        ++p;
    if (base == 0)
    {
        if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X'))
        {
            p += 2;
            base = 16;
        }
        else if (p[0] == '0')
        {
            ++p;
            base = 8;
        }
        else
            base = 10;
    }
    else if (base == 16 && p[0] == '0' && (p[1] == 'x' || p[1] == 'X'))
        p += 2;
    long v = 0;
    int dv;
    while (*p < 0x80u && (dv = digit_value((int)*p, base)) >= 0)
    {
        v = v * base + dv;
        ++p;
    }
    if (endptr)
        *endptr = (_ucrt_wchar_t*)p;
    return neg ? -v : v;
}

__declspec(dllexport) unsigned long wcstoul(const _ucrt_wchar_t* s, _ucrt_wchar_t** endptr, int base)
{
    return (unsigned long)wcstol(s, endptr, base);
}

static unsigned long long ucrt_parse_w64(const _ucrt_wchar_t* s, _ucrt_wchar_t** endptr, int base, int* neg_out)
{
    if (neg_out)
        *neg_out = 0;
    if (!s || (base != 0 && (base < 2 || base > 36)))
    {
        if (endptr)
            *endptr = (_ucrt_wchar_t*)s;
        return 0ULL;
    }
    const _ucrt_wchar_t* p = s;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r' || *p == '\f' || *p == '\v')
        ++p;
    int neg = 0;
    if (*p == '-')
    {
        neg = 1;
        ++p;
    }
    else if (*p == '+')
        ++p;
    if (base == 0)
    {
        if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X') && p[2] < 0x80u && digit_value((int)p[2], 16) >= 0)
        {
            p += 2;
            base = 16;
        }
        else if (p[0] == '0')
        {
            base = 8;
        }
        else
            base = 10;
    }
    else if (base == 16 && p[0] == '0' && (p[1] == 'x' || p[1] == 'X') && p[2] < 0x80u &&
             digit_value((int)p[2], 16) >= 0)
        p += 2;
    const _ucrt_wchar_t* start = p;
    unsigned long long v = 0ULL;
    int dv;
    while (*p < 0x80u && (dv = digit_value((int)*p, base)) >= 0)
    {
        v = v * (unsigned long long)base + (unsigned long long)dv;
        ++p;
    }
    if (endptr)
        *endptr = (_ucrt_wchar_t*)(p == start ? s : p);
    if (neg_out)
        *neg_out = neg;
    return v;
}

static unsigned long long ucrt_parse_a64(const char* s, char** endptr, int base, int* neg_out)
{
    if (neg_out)
        *neg_out = 0;
    if (!s || (base != 0 && (base < 2 || base > 36)))
    {
        if (endptr)
            *endptr = (char*)s;
        return 0ULL;
    }
    const char* p = s;
    while (is_space((unsigned char)*p))
        ++p;
    int neg = 0;
    if (*p == '-')
    {
        neg = 1;
        ++p;
    }
    else if (*p == '+')
        ++p;
    if (base == 0)
    {
        if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X') && (unsigned char)p[2] < 0x80u &&
            digit_value((int)(unsigned char)p[2], 16) >= 0)
        {
            p += 2;
            base = 16;
        }
        else if (p[0] == '0')
        {
            base = 8;
        }
        else
            base = 10;
    }
    else if (base == 16 && p[0] == '0' && (p[1] == 'x' || p[1] == 'X') && (unsigned char)p[2] < 0x80u &&
             digit_value((int)(unsigned char)p[2], 16) >= 0)
        p += 2;
    const char* start = p;
    unsigned long long v = 0ULL;
    int dv;
    while ((unsigned char)*p < 0x80u && (dv = digit_value((int)(unsigned char)*p, base)) >= 0)
    {
        v = v * (unsigned long long)base + (unsigned long long)dv;
        ++p;
    }
    if (endptr)
        *endptr = (char*)(p == start ? s : p);
    if (neg_out)
        *neg_out = neg;
    return v;
}

__declspec(dllexport) long long wcstoll(const _ucrt_wchar_t* s, _ucrt_wchar_t** endptr, int base)
{
    int neg = 0;
    unsigned long long v = ucrt_parse_w64(s, endptr, base, &neg);
    return neg ? (long long)(0ULL - v) : (long long)v;
}

__declspec(dllexport) unsigned long long wcstoull(const _ucrt_wchar_t* s, _ucrt_wchar_t** endptr, int base)
{
    int neg = 0;
    unsigned long long v = ucrt_parse_w64(s, endptr, base, &neg);
    return neg ? (0ULL - v) : v;
}

__declspec(dllexport) long long _wcstoi64(const _ucrt_wchar_t* s, _ucrt_wchar_t** endptr, int base)
{
    return wcstoll(s, endptr, base);
}

__declspec(dllexport) unsigned long long _wcstoui64(const _ucrt_wchar_t* s, _ucrt_wchar_t** endptr, int base)
{
    return wcstoull(s, endptr, base);
}

__declspec(dllexport) long long strtoll(const char* s, char** endptr, int base)
{
    int neg = 0;
    unsigned long long v = ucrt_parse_a64(s, endptr, base, &neg);
    return neg ? (long long)(0ULL - v) : (long long)v;
}

__declspec(dllexport) unsigned long long strtoull(const char* s, char** endptr, int base)
{
    int neg = 0;
    unsigned long long v = ucrt_parse_a64(s, endptr, base, &neg);
    return neg ? (0ULL - v) : v;
}

__declspec(dllexport) long long _strtoi64(const char* s, char** endptr, int base)
{
    return strtoll(s, endptr, base);
}

__declspec(dllexport) unsigned long long _strtoui64(const char* s, char** endptr, int base)
{
    return strtoull(s, endptr, base);
}

__declspec(dllexport) double strtod(const char* s, char** endptr)
{
    if (!s)
    {
        if (endptr)
            *endptr = (char*)0;
        return 0.0;
    }
    const char* p = s;
    while (is_space((unsigned char)*p))
        ++p;
    int neg = 0;
    if (*p == '-')
    {
        neg = 1;
        ++p;
    }
    else if (*p == '+')
        ++p;
    double val = 0.0;
    int any = 0;
    while (*p >= '0' && *p <= '9')
    {
        val = val * 10.0 + (double)(*p - '0');
        ++p;
        any = 1;
    }
    if (*p == '.')
    {
        ++p;
        double frac = 0.1;
        while (*p >= '0' && *p <= '9')
        {
            val += (double)(*p - '0') * frac;
            frac *= 0.1;
            ++p;
            any = 1;
        }
    }
    if (!any)
    {
        if (endptr)
            *endptr = (char*)s;
        return 0.0;
    }
    if (*p == 'e' || *p == 'E')
    {
        const char* ep = p + 1;
        int eneg = 0;
        if (*ep == '-')
        {
            eneg = 1;
            ++ep;
        }
        else if (*ep == '+')
            ++ep;
        int eval = 0;
        int eany = 0;
        while (*ep >= '0' && *ep <= '9')
        {
            if (eval < 400)
                eval = eval * 10 + (*ep - '0');
            ++ep;
            eany = 1;
        }
        if (eany)
        {
            p = ep;
            if (eval > 0)
                val *= duet_m_pow(10.0, eneg ? -(double)eval : (double)eval);
        }
    }
    if (endptr)
        *endptr = (char*)p;
    return neg ? -val : val;
}

__declspec(dllexport) float strtof(const char* s, char** endptr)
{
    return (float)strtod(s, endptr);
}

__declspec(dllexport) double wcstod(const _ucrt_wchar_t* s, _ucrt_wchar_t** endptr)
{
    if (!s)
    {
        if (endptr)
            *endptr = (_ucrt_wchar_t*)0;
        return 0.0;
    }
    char narrow[128];
    int i = 0;
    while (s[i] && i + 1 < (int)sizeof(narrow))
    {
        narrow[i] = (s[i] < 0x80u) ? (char)s[i] : ' ';
        ++i;
    }
    narrow[i] = 0;
    char* nend = (char*)0;
    double r = strtod(narrow, &nend);
    if (endptr)
        *endptr = (_ucrt_wchar_t*)(s + (nend ? (size_t)(nend - narrow) : 0));
    return r;
}

__declspec(dllexport) int wcscpy_s(_ucrt_wchar_t* dst, size_t dst_cap, const _ucrt_wchar_t* src)
{
    if (!dst || dst_cap == 0 || !src)
        return 22; /* EINVAL */
    size_t i = 0;
    while (src[i])
    {
        if (i + 1 >= dst_cap)
        {
            dst[0] = 0;
            return 34; /* ERANGE */
        }
        dst[i] = src[i];
        ++i;
    }
    dst[i] = 0;
    return 0;
}

__declspec(dllexport) int isxdigit(int c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

__declspec(dllexport) int iscntrl(int c)
{
    return (c >= 0 && c < 0x20) || c == 0x7F;
}

__declspec(dllexport) int isgraph(int c)
{
    return c > 0x20 && c < 0x7F;
}

__declspec(dllexport) int ispunct(int c)
{
    return isgraph(c) && !isalnum(c);
}

__declspec(dllexport) int isupper(int c)
{
    return c >= 'A' && c <= 'Z';
}

__declspec(dllexport) int islower(int c)
{
    return c >= 'a' && c <= 'z';
}

__declspec(dllexport) size_t strspn(const char* s, const char* accept)
{
    if (!s || !accept)
        return 0;
    size_t n = 0;
    while (s[n])
    {
        int found = 0;
        for (size_t j = 0; accept[j]; ++j)
        {
            if (s[n] == accept[j])
            {
                found = 1;
                break;
            }
        }
        if (!found)
            break;
        ++n;
    }
    return n;
}

__declspec(dllexport) int strerror_s(char* buf, size_t bufsz, int errnum)
{
    if (!buf || bufsz == 0)
        return 22;
    const char* msg = strerror(errnum);
    if (!msg)
        msg = "Unknown error";
    size_t i = 0;
    while (msg[i] && i + 1 < bufsz)
    {
        buf[i] = msg[i];
        ++i;
    }
    buf[i] = 0;
    return 0;
}

__declspec(dllexport) void _tzset(void)
{
    g_daylight_val = 0;
    g_timezone_val = 0;
}

__declspec(dllexport) long clock(void)
{
    const unsigned long long ms = *(const volatile unsigned long long*)(uintptr_t)0x7FFE0320ULL;
    return (long)(ms & 0x7FFFFFFFULL);
}

__declspec(dllexport) int _chsize_s(int fd, long long size)
{
    if (size < 0)
    {
        g_errno = 22; /* EINVAL */
        return 22;
    }
    long long h = ucrt_fd_to_handle(fd);
    if (!duetos_is_file_handle(h))
    {
        g_errno = 9; /* EBADF */
        return 9;
    }
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)232), /* SYS_FILE_TRUNCATE */
                       "D"(h), "S"(size)
                     : "memory");
    if (rv != 0)
    {
        g_errno = 13; /* EACCES */
        return 13;
    }
    return 0;
}

__declspec(dllexport) int _chsize(int fd, long size)
{
    return _chsize_s(fd, (long long)size) == 0 ? 0 : -1;
}

/* ------------------------------------------------------------------
 * Wave 5 SparkEngine / WorldForge / Debug-CRT UCRT exports
 * ------------------------------------------------------------------ */

__declspec(dllexport) int _fseeki64(FILE* f, long long offset, int origin)
{
    return ucrt_fseek64_core(f, offset, origin);
}

__declspec(dllexport) long long _ftelli64(FILE* f)
{
    return ucrt_ftell64_core(f);
}

__declspec(dllexport) int _get_stream_buffer_pointers(FILE* f, char*** base, char*** ptr, int** cnt)
{
    if (!f)
    {
        if (base)
            *base = (char**)0;
        if (ptr)
            *ptr = (char**)0;
        if (cnt)
            *cnt = (int*)0;
        return 22; /* EINVAL */
    }
    if (base)
        *base = &f->std_buf_base;
    if (ptr)
        *ptr = &f->std_buf_ptr;
    if (cnt)
        *cnt = &f->std_buf_cnt;
    return 0;
}

__declspec(dllexport) int _wfopen_s(FILE** pFile, const _ucrt_wchar_t* filename, const _ucrt_wchar_t* mode)
{
    if (!pFile || !filename || !mode)
    {
        if (pFile)
            *pFile = (FILE*)0;
        g_errno = 22;
        return 22;
    }
    *pFile = _wfopen(filename, mode);
    if (!*pFile)
        return g_errno ? g_errno : 2;
    return 0;
}

__declspec(dllexport) int freopen_s(FILE** pFile, const char* filename, const char* mode, FILE* stream)
{
    if (!pFile || !filename || !mode)
    {
        if (pFile)
            *pFile = (FILE*)0;
        g_errno = 22;
        return 22;
    }
    if (stream)
        (void)fclose(stream);
    *pFile = fopen(filename, mode);
    if (!*pFile)
        return g_errno ? g_errno : 2;
    return 0;
}

__declspec(dllexport) unsigned short fgetwc(FILE* f)
{
    int c = fgetc(f);
    return (c < 0) ? 0xFFFFu : (unsigned short)(unsigned char)c;
}

__declspec(dllexport) unsigned short fputwc(_ucrt_wchar_t ch, FILE* f)
{
    int r = fputc((int)(ch & 0xFFu), f);
    return (r < 0) ? 0xFFFFu : ch;
}

__declspec(dllexport) unsigned short ungetwc(unsigned short ch, FILE* f)
{
    if (ch == 0xFFFFu)
        return 0xFFFFu;
    int r = ungetc((int)(ch & 0xFFu), f);
    return (r < 0) ? 0xFFFFu : ch;
}

__declspec(dllexport) UCRT_NORETURN void _Exit(int status)
{
    _exit(status);
}

__declspec(dllexport) UCRT_NORETURN void _invoke_watson(const _ucrt_wchar_t* expr, const _ucrt_wchar_t* func,
                                                        const _ucrt_wchar_t* file, unsigned int line,
                                                        uintptr_t reserved)
{
    (void)expr;
    (void)func;
    (void)file;
    (void)line;
    (void)reserved;
    abort();
}

__declspec(dllexport) void _register_thread_local_exe_atexit_callback(void* callback)
{
    (void)callback;
}

__declspec(dllexport) int _crt_at_quick_exit(ucrt_onexit_fn fn)
{
    return _crt_atexit(fn);
}

__declspec(dllexport) int _CrtDbgReport(int reportType, const char* filename, int linenumber, const char* moduleName,
                                        const char* format, ...)
{
    (void)reportType;
    (void)filename;
    (void)linenumber;
    (void)moduleName;
    (void)format;
    return 0;
}

__declspec(dllexport) int _CrtDbgReportW(int reportType, const _ucrt_wchar_t* filename, int linenumber,
                                         const _ucrt_wchar_t* moduleName, const _ucrt_wchar_t* format, ...)
{
    (void)reportType;
    (void)filename;
    (void)linenumber;
    (void)moduleName;
    (void)format;
    return 0;
}

__declspec(dllexport) void _wassert(const _ucrt_wchar_t* expr, const _ucrt_wchar_t* file, unsigned int line)
{
    (void)expr;
    (void)file;
    (void)line;
}

__declspec(dllexport) void* _malloc_dbg(size_t sz, int blockType, const char* file, int line)
{
    (void)blockType;
    (void)file;
    (void)line;
    return malloc(sz);
}

__declspec(dllexport) void* _calloc_dbg(size_t n, size_t sz, int blockType, const char* file, int line)
{
    (void)blockType;
    (void)file;
    (void)line;
    return calloc(n, sz);
}

__declspec(dllexport) void* _realloc_dbg(void* p, size_t sz, int blockType, const char* file, int line)
{
    (void)blockType;
    (void)file;
    (void)line;
    return realloc(p, sz);
}

__declspec(dllexport) void _free_dbg(void* p, int blockType)
{
    (void)blockType;
    free(p);
}

__declspec(dllexport) short _ldclass(double x)
{
    return _dclass(x);
}

__declspec(dllexport) int _ldsign(double x)
{
    return _dsign(x);
}

__declspec(dllexport) short _fdtest(float* px)
{
    return px ? _fdclass(*px) : 0;
}

__declspec(dllexport) double atof(const char* s)
{
    return strtod(s, (char**)0);
}

__declspec(dllexport) float fmaxf(float x, float y)
{
    if (x != x)
        return y;
    if (y != y)
        return x;
    return (x > y) ? x : y;
}

__declspec(dllexport) float fminf(float x, float y)
{
    if (x != x)
        return y;
    if (y != y)
        return x;
    return (x < y) ? x : y;
}

__declspec(dllexport) long lround(double x)
{
    return (long)round(x);
}

__declspec(dllexport) long long llround(double x)
{
    return (long long)round(x);
}

__declspec(dllexport) long lroundf(float x)
{
    return (long)roundf(x);
}

unsigned int ucrt_rotl(unsigned int val, int shift)
{
    unsigned int s = (unsigned int)(shift & 31);
    return s ? ((val << s) | (val >> (32u - s))) : val;
}

__declspec(dllexport) int _wstat64(const _ucrt_wchar_t* path, struct ucrt_stat64* st)
{
    if (!path || !st)
    {
        g_errno = 22;
        return -1;
    }
    char ascii[512];
    if (!ucrt_narrow_path(path, ascii, (int)sizeof(ascii)))
        return -1;
    return _stat64(ascii, st);
}

__declspec(dllexport) struct ucrt_tm* _gmtime64(const long long* timer)
{
    return _localtime64(timer);
}

__declspec(dllexport) int strcat_s(char* dst, size_t dstsz, const char* src)
{
    if (!dst || dstsz == 0 || !src)
        return 22;
    size_t dlen = 0;
    while (dlen < dstsz && dst[dlen])
        ++dlen;
    if (dlen >= dstsz)
        return 22;
    size_t i = 0;
    while (src[i])
    {
        if (dlen + i + 1 >= dstsz)
        {
            dst[0] = 0;
            return 34;
        }
        dst[dlen + i] = src[i];
        ++i;
    }
    dst[dlen + i] = 0;
    return 0;
}

__declspec(dllexport) char* strtok(char* str, const char* delim)
{
    static char* s_next = (char*)0;
    if (str)
        s_next = str;
    if (!s_next || !delim)
        return (char*)0;
    while (*s_next && strchr(delim, *s_next) != (char*)0)
        ++s_next;
    if (*s_next == '\0')
    {
        s_next = (char*)0;
        return (char*)0;
    }
    char* tok = s_next;
    while (*s_next && strchr(delim, *s_next) == (char*)0)
        ++s_next;
    if (*s_next)
    {
        *s_next = '\0';
        ++s_next;
    }
    else
    {
        s_next = (char*)0;
    }
    return tok;
}

__declspec(dllexport) _ucrt_wchar_t* wcscpy(_ucrt_wchar_t* dst, const _ucrt_wchar_t* src)
{
    if (!dst || !src)
        return dst;
    size_t i = 0;
    while ((dst[i] = src[i]) != 0)
        ++i;
    return dst;
}

__declspec(dllexport) size_t wcslen(const _ucrt_wchar_t* s)
{
    if (!s)
        return 0;
    size_t n = 0;
    while (s[n])
        ++n;
    return n;
}

__declspec(dllexport) unsigned char* _mbschr(const unsigned char* s, unsigned int c)
{
    return (unsigned char*)strchr((const char*)s, (int)(c & 0xFFu));
}

__declspec(dllexport) unsigned char* _mbsrchr(const unsigned char* s, unsigned int c)
{
    if (!s)
        return (unsigned char*)0;
    const unsigned char* last = (const unsigned char*)0;
    unsigned char ch = (unsigned char)(c & 0xFFu);
    for (;; ++s)
    {
        if (*s == ch)
            last = s;
        if (*s == 0)
            break;
    }
    return (unsigned char*)last;
}

__declspec(dllexport) int _mbscmp(const unsigned char* a, const unsigned char* b)
{
    return strcmp((const char*)a, (const char*)b);
}

__declspec(dllexport) int _mbsicmp(const unsigned char* a, const unsigned char* b)
{
    return _stricmp((const char*)a, (const char*)b);
}

__declspec(dllexport) int _mbsnbicmp(const unsigned char* a, const unsigned char* b, size_t n)
{
    return _strnicmp((const char*)a, (const char*)b, n);
}

static void ucrt_wcopy_n(_ucrt_wchar_t* dst, size_t cap, const _ucrt_wchar_t* src, size_t len)
{
    if (!dst || cap == 0)
        return;
    size_t n = len < (cap - 1) ? len : (cap - 1);
    for (size_t i = 0; i < n; ++i)
        dst[i] = src[i];
    dst[n] = 0;
}

__declspec(dllexport) int _wsplitpath_s(const _ucrt_wchar_t* path, _ucrt_wchar_t* drive, size_t drive_n,
                                        _ucrt_wchar_t* dir, size_t dir_n, _ucrt_wchar_t* fname, size_t fname_n,
                                        _ucrt_wchar_t* ext, size_t ext_n)
{
    if (drive && drive_n)
        drive[0] = 0;
    if (dir && dir_n)
        dir[0] = 0;
    if (fname && fname_n)
        fname[0] = 0;
    if (ext && ext_n)
        ext[0] = 0;
    if (!path)
        return 22;
    const _ucrt_wchar_t* p = path;
    if (p[0] && p[1] == ':')
    {
        ucrt_wcopy_n(drive, drive_n, p, 2);
        p += 2;
    }
    const _ucrt_wchar_t* last_slash = (const _ucrt_wchar_t*)0;
    const _ucrt_wchar_t* last_dot = (const _ucrt_wchar_t*)0;
    const _ucrt_wchar_t* q = p;
    while (*q)
    {
        if (*q == '\\' || *q == '/')
            last_slash = q;
        else if (*q == '.')
            last_dot = q;
        ++q;
    }
    const _ucrt_wchar_t* name_start = p;
    if (last_slash)
    {
        ucrt_wcopy_n(dir, dir_n, p, (size_t)(last_slash - p + 1));
        name_start = last_slash + 1;
    }
    if (last_dot && last_dot >= name_start)
    {
        ucrt_wcopy_n(fname, fname_n, name_start, (size_t)(last_dot - name_start));
        ucrt_wcopy_n(ext, ext_n, last_dot, (size_t)(q - last_dot));
    }
    else
    {
        ucrt_wcopy_n(fname, fname_n, name_start, (size_t)(q - name_start));
    }
    return 0;
}

__declspec(dllexport) int _wmakepath_s(_ucrt_wchar_t* out, size_t out_n, const _ucrt_wchar_t* drive,
                                       const _ucrt_wchar_t* dir, const _ucrt_wchar_t* fname, const _ucrt_wchar_t* ext)
{
    if (!out || out_n == 0)
        return 22;
    size_t pos = 0;
    const _ucrt_wchar_t* parts[4] = {drive, dir, fname, ext};
    for (int k = 0; k < 4; ++k)
    {
        const _ucrt_wchar_t* s = parts[k];
        if (!s || !s[0])
            continue;
        if (k == 3 && s[0] != '.' && pos + 1 < out_n)
            out[pos++] = '.';
        for (size_t i = 0; s[i] && pos + 1 < out_n; ++i)
            out[pos++] = s[i];
        if (k == 0 && pos > 0 && out[pos - 1] != ':' && pos + 1 < out_n)
            out[pos++] = ':';
        if (k == 1 && pos > 0 && out[pos - 1] != '\\' && out[pos - 1] != '/' && pos + 1 < out_n)
            out[pos++] = '\\';
    }
    out[pos] = 0;
    return 0;
}
