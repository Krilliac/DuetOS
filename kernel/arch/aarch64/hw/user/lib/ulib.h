/*
 * kernel/arch/aarch64/hw/user/lib/ulib.h
 *
 * Tiny freestanding support for the embedded EL0 test programs
 * (/bin/proctest, /bin/child): types, the DuetOS aarch64 syscall numbers
 * (hw/user.h), memset/memcpy for compiler-generated calls, and a line
 * buffer that is printed with one write(1, ...). Include from exactly one
 * C file per program (it defines memset and memcpy). Every program also
 * links hw/user/init/start.S, which enters init_main(sp).
 */

#ifndef DUETOS_EL0_ULIB_H
#define DUETOS_EL0_ULIB_H

typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;
typedef unsigned char u8;

enum
{
    kSysWrite = 0,
    kSysExit = 2,
    kSysGetpid = 3,
    kSysOpen = 4,
    kSysRead = 5,
    kSysClose = 6,
    kSysMmap = 7,
    kSysNanosleep = 9,
    kSysExitGroup = 10,
    kSysClockGettime = 11,
    kSysDup = 12,
    kSysFork = 13,
    kSysExecve = 14,
    kSysWait4 = 15,
    kSysThreadCreate = 16,
    kSysThreadJoin = 17,
    kSysGettid = 18,
    kSysGetcpu = 19,
    kSysGetppid = 20,
};

enum
{
    kProtRead = 1,
    kProtWrite = 2,
    kMapPrivate = 0x02,
    kMapAnonymous = 0x20,
    kORdOnly = 0,
    kORdWr = 2,
    kOCreat = 0x40,
    kOTrunc = 0x200,
    kClockMonotonic = 1,
    kEsrch = 3,
    kEchild = 10,
    kEdeadlk = 35,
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

static inline i64 sys(i64 n, i64 a0, i64 a1, i64 a2, i64 a3)
{
    return duet_syscall(n, a0, a1, a2, a3);
}

static inline u64 slen(const char* s)
{
    u64 n = 0;
    while (s[n] != '\0')
    {
        ++n;
    }
    return n;
}

static inline int streq(const char* a, const char* b)
{
    u64 i = 0;
    for (; a[i] != '\0' && a[i] == b[i]; ++i)
    {
    }
    return a[i] == b[i];
}

static inline u64 now_ms(void)
{
    struct Timespec t = {0, 0};
    (void)sys(kSysClockGettime, kClockMonotonic, (i64)&t, 0, 0);
    return (u64)t.sec * 1000u + (u64)t.nsec / 1000000u;
}

/* One output line, flushed with a single write(1). */
struct Line
{
    char buf[200];
    u64 len;
};

static inline void put(struct Line* l, const char* s)
{
    for (u64 i = 0; s[i] != '\0' && l->len + 1 < sizeof(l->buf); ++i)
    {
        l->buf[l->len++] = s[i];
    }
}

static inline void putd(struct Line* l, u64 v)
{
    char tmp[24];
    u32 n = 0;
    do
    {
        tmp[n++] = (char)('0' + (v % 10));
        v /= 10;
    } while (v != 0);
    while (n != 0 && l->len + 1 < sizeof(l->buf))
    {
        l->buf[l->len++] = tmp[--n];
    }
}

static inline void puthex(struct Line* l, u64 v)
{
    static const char kDigits[] = "0123456789abcdef";
    char tmp[16];
    u32 n = 0;
    do
    {
        tmp[n++] = kDigits[v & 0xF];
        v >>= 4;
    } while (v != 0);
    put(l, "0x");
    while (n != 0 && l->len + 1 < sizeof(l->buf))
    {
        l->buf[l->len++] = tmp[--n];
    }
}

static inline void flush(struct Line* l)
{
    put(l, "\n");
    (void)sys(kSysWrite, 1, (i64)l->buf, (i64)l->len, 0);
    l->len = 0;
}

static inline i64 write_str(i64 fd, const char* s)
{
    return sys(kSysWrite, fd, (i64)s, (i64)slen(s), 0);
}

#endif /* DUETOS_EL0_ULIB_H */
