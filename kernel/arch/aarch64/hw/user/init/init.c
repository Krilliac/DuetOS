/*
 * kernel/arch/aarch64/hw/user/init/init.c
 *
 * DuetOS aarch64 EL0 /init: a freestanding C program (no libc), linked by
 * user.ld into a static ELF that the kernel embeds and loads with
 * ProcessCreateElf (hw/user.cpp). It exercises the loader (W^X segments,
 * .data, zeroed .bss, argc/argv) and every syscall of the table in
 * hw/user.h, then prints one summary line and calls exit_group with a
 * bitmask of the checks that failed (0 = all passed).
 */

typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;
typedef unsigned char u8;

enum
{
    kSysWrite = 0,
    kSysGetpid = 3,
    kSysOpen = 4,
    kSysRead = 5,
    kSysClose = 6,
    kSysMmap = 7,
    kSysBrk = 8,
    kSysNanosleep = 9,
    kSysExitGroup = 10,
    kSysClockGettime = 11,
};

enum
{
    kProtRead = 1,
    kProtWrite = 2,
    kProtExec = 4,
    kMapPrivate = 0x02,
    kMapAnonymous = 0x20,
    kClockMonotonic = 1,
    kEfault = 14,
};

enum
{
    kFailData = 1u << 0,
    kFailBss = 1u << 1,
    kFailArgv = 1u << 2,
    kFailPid = 1u << 3,
    kFailMotd = 1u << 4,
    kFailNoent = 1u << 5,
    kFailMmap = 1u << 6,
    kFailWx = 1u << 7,
    kFailBrk = 1u << 8,
    kFailSleep = 1u << 9,
    kFailEfault = 1u << 10,
};

struct Timespec
{
    i64 sec;
    i64 nsec;
};

/* start.S */
i64 duet_syscall(i64 n, i64 a0, i64 a1, i64 a2, i64 a3);
void init_main(u64* sp);
/* The compiler may emit calls to these for loops and copies. */
void* memset(void* dst, int c, u64 n);
void* memcpy(void* dst, const void* src, u64 n);

void* memset(void* dst, int c, u64 n)
{
    volatile u8* d = (volatile u8*)dst;
    for (u64 i = 0; i < n; ++i)
    {
        d[i] = (u8)c;
    }
    return dst;
}

void* memcpy(void* dst, const void* src, u64 n)
{
    volatile u8* d = (volatile u8*)dst;
    const volatile u8* s = (const volatile u8*)src;
    for (u64 i = 0; i < n; ++i)
    {
        d[i] = s[i];
    }
    return dst;
}

static volatile u64 g_data_word = 0x1234ABCDu; /* .data (volatile: must stay in .data) */
static u8 g_bss[512];                          /* .bss: must arrive zeroed */
static const char k_motd[] = "Welcome to DuetOS on aarch64 (in-memory /etc/motd)\n"; /* .rodata */

static char g_line[160];
static u64 g_len;

static i64 sys(i64 n, i64 a0, i64 a1, i64 a2, i64 a3)
{
    return duet_syscall(n, a0, a1, a2, a3);
}

static u64 slen(const char* s)
{
    u64 n = 0;
    while (s[n] != '\0')
    {
        ++n;
    }
    return n;
}

static int streq(const char* a, const char* b)
{
    u64 i = 0;
    for (; a[i] != '\0' && a[i] == b[i]; ++i)
    {
    }
    return a[i] == b[i];
}

static void put(const char* s)
{
    for (u64 i = 0; s[i] != '\0' && g_len + 1 < sizeof(g_line); ++i)
    {
        g_line[g_len++] = s[i];
    }
}

static void putd(u64 v)
{
    char tmp[24];
    u32 n = 0;
    do
    {
        tmp[n++] = (char)('0' + (v % 10));
        v /= 10;
    } while (v != 0);
    while (n != 0 && g_len + 1 < sizeof(g_line))
    {
        g_line[g_len++] = tmp[--n];
    }
}

static u64 ms_between(const struct Timespec* a, const struct Timespec* b)
{
    const i64 ns = (b->sec - a->sec) * 1000000000L + (b->nsec - a->nsec);
    return (ns > 0) ? (u64)ns / 1000000u : 0;
}

void init_main(u64* sp)
{
    const u64 argc = sp[0];
    char** argv = (char**)(sp + 1);
    u32 fails = 0;

    /* Loader: .data initialised, .bss zeroed. */
    if (g_data_word != 0x1234ABCDu)
    {
        fails |= kFailData;
    }
    for (u32 i = 0; i < sizeof(g_bss); ++i)
    {
        if (g_bss[i] != 0)
        {
            fails |= kFailBss;
        }
    }
    g_bss[7] = 1; /* .bss is writable */

    /* argc / argv / NULL terminator. */
    if (argc != 2 || !streq(argv[0], "/init") || !streq(argv[1], "hello") || argv[2] != (char*)0)
    {
        fails |= kFailArgv;
    }

    if (sys(kSysGetpid, 0, 0, 0, 0) <= 0)
    {
        fails |= kFailPid;
    }

    /* open / read / read-at-EOF / close of the in-memory file. */
    char buf[96];
    i64 got = -1;
    const i64 fd = sys(kSysOpen, (i64) "/etc/motd", 0, 0, 0);
    if (fd >= 3)
    {
        got = sys(kSysRead, fd, (i64)buf, (i64)sizeof(buf), 0);
        const i64 eof = sys(kSysRead, fd, (i64)buf, (i64)sizeof(buf), 0);
        const i64 closed = sys(kSysClose, fd, 0, 0, 0);
        if (eof != 0 || closed != 0)
        {
            fails |= kFailMotd;
        }
    }
    if (got != (i64)slen(k_motd))
    {
        fails |= kFailMotd;
    }
    else
    {
        for (i64 i = 0; i < got; ++i)
        {
            if (buf[i] != k_motd[i])
            {
                fails |= kFailMotd;
            }
        }
    }
    if (sys(kSysOpen, (i64) "/etc/nope", 0, 0, 0) >= 0)
    {
        fails |= kFailNoent;
    }

    /* Anonymous mmap: zero-filled, writable; W+X refused. */
    const i64 m = sys(kSysMmap, 0, 8192, kProtRead | kProtWrite, kMapPrivate | kMapAnonymous);
    if (m <= 0)
    {
        fails |= kFailMmap;
    }
    else
    {
        volatile u8* p = (volatile u8*)m;
        for (u32 i = 0; i < 8192; ++i)
        {
            if (p[i] != 0)
            {
                fails |= kFailMmap;
            }
            p[i] = (u8)(i * 13u);
        }
        for (u32 i = 0; i < 8192; ++i)
        {
            if (p[i] != (u8)(i * 13u))
            {
                fails |= kFailMmap;
            }
        }
    }
    const int wx_denied = sys(kSysMmap, 0, 4096, kProtWrite | kProtExec, kMapPrivate | kMapAnonymous) < 0;
    if (!wx_denied)
    {
        fails |= kFailWx;
    }

    /* brk: grow by 8 KiB + 100 bytes, use it. */
    const u64 b0 = (u64)sys(kSysBrk, 0, 0, 0, 0);
    const u64 b1 = (u64)sys(kSysBrk, (i64)(b0 + 8292), 0, 0, 0);
    if (b0 == 0 || b1 != b0 + 8292)
    {
        fails |= kFailBrk;
    }
    else
    {
        volatile u8* h = (volatile u8*)b0;
        for (u64 i = 0; i < 8292; ++i)
        {
            h[i] = (u8)i;
        }
        for (u64 i = 0; i < 8292; ++i)
        {
            if (h[i] != (u8)i)
            {
                fails |= kFailBrk;
            }
        }
    }

    /* clock_gettime around a 20 ms nanosleep. */
    struct Timespec t0 = {0, 0};
    struct Timespec t1 = {0, 0};
    const struct Timespec req = {0, 20000000};
    const i64 c0 = sys(kSysClockGettime, kClockMonotonic, (i64)&t0, 0, 0);
    const i64 slept = sys(kSysNanosleep, (i64)&req, 0, 0, 0);
    const i64 c1 = sys(kSysClockGettime, kClockMonotonic, (i64)&t1, 0, 0);
    const u64 ms = ms_between(&t0, &t1);
    if (c0 != 0 || c1 != 0 || slept != 0 || ms < 20)
    {
        fails |= kFailSleep;
    }

    /* A wild user pointer is an error return, not a kernel fault. */
    if (sys(kSysWrite, 1, 0x1000, 4, 0) != -kEfault)
    {
        fails |= kFailEfault;
    }

    put("init: argc=");
    putd(argc);
    put(" argv[1]=");
    put(argv[1]);
    put(" motd=");
    putd((u64)got);
    put("B mmap=8K brk=+");
    putd(b1 - b0);
    put(" sleep=");
    putd(ms);
    put("ms wx=");
    put(wx_denied ? "denied" : "ALLOWED");
    put(" fails=");
    putd(fails);
    put("\n");
    sys(kSysWrite, 1, (i64)g_line, (i64)g_len, 0);
    sys(kSysExitGroup, (i64)fails, 0, 0, 0);
    for (;;)
    {
    }
}
