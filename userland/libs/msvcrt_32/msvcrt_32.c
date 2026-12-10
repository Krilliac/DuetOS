/*
 * userland/libs/msvcrt_32/msvcrt_32.c
 *
 * Freestanding DuetOS msvcrt.dll (i386 / PE32 variant) — covers the
 * string/memory intrinsics every MSVC-built PE32 calls during CRT
 * startup plus the handful of `_*` runtime helpers used by typical
 * Windows console / GUI apps.
 *
 * Companion to userland/libs/msvcrt/msvcrt.c (the PE32+ x86_64
 * variant). Built with clang --target=i686-pc-windows-msvc + lld-link
 * /machine:x86 /dll. Output basename "msvcrt.dll" so the PE Export
 * Directory's Name field matches the i386 importer's descriptor.
 *
 * msvcrt's exports use __cdecl (NOT __stdcall) — that's the historical
 * Windows runtime convention; the caller cleans up the stack so each
 * stub's `ret` is plain (no operand byte).
 */

#include "../common/duet32_syscall.h"
#include "msvcrt_32_stdio.h"

#define SYS_EXIT 0
#define SYS_WRITE 2
#define SYS_HEAP_ALLOC 11
#define SYS_HEAP_FREE 12
#define SYS_HEAP_REALLOC 15

typedef unsigned int size_t;
typedef int ssize_t;

/* ------------------------------------------------------------------
 * Core string / memory intrinsics. MSVC PEs sprinkle calls to these
 * throughout — every struct copy / zero-init compiles to one of them.
 * The implementations below are byte-at-a-time for correctness; the
 * compiler doesn't get to apply its own memcpy intrinsic at this
 * boundary because we're the implementation.
 * ------------------------------------------------------------------ */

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

__declspec(dllexport) size_t strlen(const char* s)
{
    size_t n = 0;
    while (s[n])
        ++n;
    return n;
}

__declspec(dllexport) int strcmp(const char* a, const char* b)
{
    while (*a && *a == *b)
    {
        ++a;
        ++b;
    }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

__declspec(dllexport) int strncmp(const char* a, const char* b, size_t n)
{
    for (size_t i = 0; i < n; ++i)
    {
        if (a[i] != b[i] || a[i] == 0)
            return (int)(unsigned char)a[i] - (int)(unsigned char)b[i];
    }
    return 0;
}

__declspec(dllexport) char* strcpy(char* dst, const char* src)
{
    char* p = dst;
    while ((*p++ = *src++) != 0)
        ;
    return dst;
}

__declspec(dllexport) char* strncpy(char* dst, const char* src, size_t n)
{
    size_t i = 0;
    for (; i < n && src[i]; ++i)
        dst[i] = src[i];
    for (; i < n; ++i)
        dst[i] = 0;
    return dst;
}

__declspec(dllexport) char* strcat(char* dst, const char* src)
{
    char* p = dst;
    while (*p)
        ++p;
    while ((*p++ = *src++) != 0)
        ;
    return dst;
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
    if (target == 0)
        return (char*)s;
    return 0;
}

__declspec(dllexport) char* strrchr(const char* s, int c)
{
    char target = (char)c;
    const char* last = 0;
    while (*s)
    {
        if (*s == target)
            last = s;
        ++s;
    }
    if (target == 0)
        return (char*)s;
    return (char*)last;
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
    return 0;
}

__declspec(dllexport) int _stricmp(const char* a, const char* b)
{
    for (;; ++a, ++b)
    {
        char x = *a, y = *b;
        if (x >= 'A' && x <= 'Z')
            x = (char)(x - 'A' + 'a');
        if (y >= 'A' && y <= 'Z')
            y = (char)(y - 'A' + 'a');
        if (x != y || x == 0)
            return (int)(unsigned char)x - (int)(unsigned char)y;
    }
}

__declspec(dllexport) int _strnicmp(const char* a, const char* b, size_t n)
{
    for (size_t i = 0; i < n; ++i)
    {
        char x = a[i], y = b[i];
        if (x >= 'A' && x <= 'Z')
            x = (char)(x - 'A' + 'a');
        if (y >= 'A' && y <= 'Z')
            y = (char)(y - 'A' + 'a');
        if (x != y || x == 0)
            return (int)(unsigned char)x - (int)(unsigned char)y;
    }
    return 0;
}

/* ------------------------------------------------------------------
 * MSVC CRT helpers. These are the "_*" symbols MSVC-built PEs call
 * from their startup code. v0 returns safe defaults — the goal is
 * "PE survives CRT startup" not "CRT actually does anything".
 * ------------------------------------------------------------------ */

__declspec(dllexport) int* _errno(void)
{
    static int errno_slot = 0;
    return &errno_slot;
}

__declspec(dllexport) void _amsg_exit(int code)
{
    /* MSVC CRT's assertion-failure path. SYS_EXIT with the message
     * code so the boot log shows which CRT assertion fired. */
    __asm__ volatile("int $0x80" : : "a"(0), "b"(code) : "memory");
    __builtin_unreachable();
}

__declspec(dllexport) void _assert(const char* msg, const char* file, unsigned line)
{
    (void)msg;
    (void)file;
    (void)line;
    _amsg_exit(0xA55E72ED); /* sentinel "assertion exit" code */
}

__declspec(dllexport) void exit(int code)
{
    __asm__ volatile("int $0x80" : : "a"(0), "b"(code) : "memory");
    __builtin_unreachable();
}

__declspec(dllexport) void _exit(int code)
{
    exit(code);
}

__declspec(dllexport) void abort(void)
{
    exit(3);
}

/* _initterm / _initterm_e walk a [start, end) table of function pointers
 * (used for both EXE CRT startup and per-DLL static initialisers /
 * __dllonexit teardown tables), calling each non-NULL entry in order.
 * Explicit NULL/range guards keep empty or uninitialised per-DLL tables safe. */
__declspec(dllexport) void _initterm(void (**start)(void), void (**end)(void))
{
    if (!start || !end || start >= end)
        return;
    for (void (**p)(void) = start; p < end; ++p)
    {
        if (*p)
            (*p)();
    }
}

__declspec(dllexport) int _initterm_e(int (**start)(void), int (**end)(void))
{
    if (!start || !end || start >= end)
        return 0;
    for (int (**p)(void) = start; p < end; ++p)
    {
        if (*p)
        {
            int rc = (*p)();
            if (rc != 0)
                return rc;
        }
    }
    return 0;
}

/* __set_app_type / __setusermatherr — pure CRT bookkeeping. v0 no-op. */
__declspec(dllexport) void __set_app_type(int app_type)
{
    (void)app_type;
}

__declspec(dllexport) void __setusermatherr(void* handler)
{
    (void)handler;
}

/* _iob is the FILE* array MSVC CRT references for stdin/stdout/stderr.
 * Real i386 CRT layout: 32-byte FILE struct × 3 (msvcrt_32_stdio.h). */
__declspec(dllexport) struct _msvcrt_iobuf _iob[3] = {{{0}}, {{0}}, {{0}}};

/* __p__commode / __p__fmode return pointers to text/binary-mode
 * flags. v0 returns pointers to fixed slots set to text mode (0). */
__declspec(dllexport) int* __p__commode(void)
{
    static int commode = 0;
    return &commode;
}

__declspec(dllexport) int _fmode = 0;
__declspec(dllexport) int __mb_cur_max = 1;

__declspec(dllexport) int* __p__fmode(void)
{
    return &_fmode;
}

#define DUET32_PROCENV_VA 0x65000000u

static int g_msvcrt32_argc = 0;
static char* g_msvcrt32_argv[25];
static unsigned short* g_msvcrt32_wargv[25];
static char g_msvcrt32_arg_buf[512];
static unsigned short g_msvcrt32_warg_buf[512];
static char* g_msvcrt32_envp[1] = {(char*)0};
static unsigned short* g_msvcrt32_wenvp[1] = {(unsigned short*)0};
static char* g_msvcrt32_acmdln_ptr = (char*)0;
static unsigned short* g_msvcrt32_wcmdln_ptr = (unsigned short*)0;

void msvcrt32_init_cmdline(void)
{
    if (g_msvcrt32_argc > 0)
        return;
    const unsigned char* env = (const unsigned char*)DUET32_PROCENV_VA;
    unsigned a_va = *(const unsigned*)(env + 0x520u);
    const char* cmd = (a_va >= DUET32_PROCENV_VA && a_va < DUET32_PROCENV_VA + 0x1000u && *(const char*)a_va != '\0')
                          ? (const char*)a_va
                          : (const char*)(env + 0x380u);
    if (!cmd || cmd[0] == '\0')
        cmd = "a.exe";
    g_msvcrt32_acmdln_ptr = (char*)cmd;

    unsigned w_va = *(const unsigned*)(env + 0x528u);
    const unsigned short* wcmd =
        (w_va >= DUET32_PROCENV_VA && w_va < DUET32_PROCENV_VA + 0x1000u && *(const unsigned short*)w_va != 0)
            ? (const unsigned short*)w_va
            : (const unsigned short*)(env + 0x300u);
    if (!wcmd || wcmd[0] == 0)
    {
        static unsigned short kDefW[] = {'a', '.', 'e', 'x', 'e', 0};
        wcmd = kDefW;
    }
    g_msvcrt32_wcmdln_ptr = (unsigned short*)wcmd;

    size_t ap = 0, wp = 0;
    int cnt = 0;
    const char* p = cmd;
    while (*p && cnt < 24)
    {
        while (*p == ' ' || *p == '\t')
            ++p;
        if (!*p)
            break;
        g_msvcrt32_argv[cnt] = g_msvcrt32_arg_buf + ap;
        g_msvcrt32_wargv[cnt] = g_msvcrt32_warg_buf + wp;
        int in_q = 0;
        while (*p && (in_q || (*p != ' ' && *p != '\t')))
        {
            if (*p == '"')
            {
                in_q = !in_q;
                ++p;
                continue;
            }
            if (ap + 1 < sizeof(g_msvcrt32_arg_buf))
                g_msvcrt32_arg_buf[ap++] = *p;
            if (wp + 1 < 512)
                g_msvcrt32_warg_buf[wp++] = (unsigned short)(unsigned char)*p;
            ++p;
        }
        if (ap < sizeof(g_msvcrt32_arg_buf))
            g_msvcrt32_arg_buf[ap++] = '\0';
        if (wp < 512)
            g_msvcrt32_warg_buf[wp++] = 0;
        ++cnt;
    }
    if (cnt == 0)
    {
        g_msvcrt32_argv[0] = (char*)"a.exe";
        static unsigned short kDefW2[] = {'a', '.', 'e', 'x', 'e', 0};
        g_msvcrt32_wargv[0] = kDefW2;
        cnt = 1;
    }
    g_msvcrt32_argv[cnt] = (char*)0;
    g_msvcrt32_wargv[cnt] = (unsigned short*)0;
    g_msvcrt32_argc = cnt;
}

__declspec(dllexport) char** __p__acmdln(void)
{
    msvcrt32_init_cmdline();
    return &g_msvcrt32_acmdln_ptr;
}

__declspec(dllexport) unsigned short** __p__wcmdln(void)
{
    msvcrt32_init_cmdline();
    return &g_msvcrt32_wcmdln_ptr;
}

__declspec(dllexport) int __getmainargs(int* argc, char*** argv, char*** envp, int do_wildcard, void* new_mode)
{
    (void)do_wildcard;
    (void)new_mode;
    msvcrt32_init_cmdline();
    if (argc)
        *argc = g_msvcrt32_argc;
    if (argv)
        *argv = g_msvcrt32_argv;
    if (envp)
        *envp = g_msvcrt32_envp;
    return 0;
}

int msvcrt32_get_wmainargs(int* argc, unsigned short*** argv, unsigned short*** envp)
{
    msvcrt32_init_cmdline();
    if (argc)
        *argc = g_msvcrt32_argc;
    if (argv)
        *argv = g_msvcrt32_wargv;
    if (envp)
        *envp = g_msvcrt32_wenvp;
    return 0;
}

__declspec(dllexport) char** __initenv = g_msvcrt32_envp;

/* Stdio (fopen/fclose/fread/fwrite/fseek/ftell/fgets/fputs/fgetc/fputc/
 * fflush/feof/ferror/rewind) lives in msvcrt_32_stdio.c, backed by the
 * real file-I/O syscalls. */

/* malloc / calloc / free / realloc — backed by the kernel per-process
 * Win32 heap (SYS_HEAP_ALLOC 11 / SYS_HEAP_FREE 12 / SYS_HEAP_REALLOC 15). */
__declspec(dllexport) void* malloc(size_t sz)
{
    if (sz == 0)
        return (void*)0;
    return (void*)(unsigned long)(unsigned)duet_syscall1(SYS_HEAP_ALLOC, sz);
}

__declspec(dllexport) void* calloc(size_t n, size_t sz)
{
    /* GS-07: overflow guard mirrors ucrtbase.c calloc. Without it,
     * n * sz can wrap to a small nonzero total, malloc hands back a
     * tiny block, and the caller writes off the end. Reject before
     * the multiply. */
    if (n != 0 && sz > (size_t)-1 / n)
        return (void*)0;
    size_t total = n * sz;
    void* p = malloc(total);
    if (p)
        memset(p, 0, total);
    return p;
}

__declspec(dllexport) void free(void* p)
{
    if (!p)
        return;
    (void)duet_syscall1(SYS_HEAP_FREE, (unsigned)(unsigned long)p);
}

__declspec(dllexport) void* realloc(void* p, size_t sz)
{
    if (!p)
        return malloc(sz);
    if (sz == 0)
    {
        free(p);
        return (void*)0;
    }
    return (void*)(unsigned long)(unsigned)duet_syscall2(SYS_HEAP_REALLOC, (unsigned)(unsigned long)p, sz);
}

/* puts: write s + "\n" to stdout. Used by hello-world style PEs.
 * We forward to int 0x80 SYS_WRITE directly. */
__declspec(dllexport) int puts(const char* s)
{
    size_t n = strlen(s);
    __asm__ volatile("int $0x80" : : "a"(2 /* SYS_WRITE */), "b"(1 /* fd=1 */), "c"(s), "d"(n) : "memory");
    /* Append newline. */
    static const char nl[] = "\n";
    __asm__ volatile("int $0x80" : : "a"(2), "b"(1), "c"(nl), "d"(1u) : "memory");
    return (int)n;
}

/* atoi / atol / atof: minimal numeric parse. */
__declspec(dllexport) int atoi(const char* s)
{
    int sign = 1, v = 0;
    while (*s == ' ' || *s == '\t')
        ++s;
    if (*s == '-')
    {
        sign = -1;
        ++s;
    }
    else if (*s == '+')
    {
        ++s;
    }
    while (*s >= '0' && *s <= '9')
    {
        v = v * 10 + (*s - '0');
        ++s;
    }
    return sign * v;
}

__declspec(dllexport) long atol(const char* s)
{
    return atoi(s);
}

/* ------------------------------------------------------------------
 * MSVC stack-probe primitives — _chkstk / __chkstk / _alloca_probe
 * live in chkstk.S. They share one body that walks ESP down a
 * page at a time, probing each page (so a stack-guard hit faults
 * at the probe instead of mid-prologue), then commits the new
 * ESP. Exported via msvcrt_32.def.
 * ------------------------------------------------------------------ */
