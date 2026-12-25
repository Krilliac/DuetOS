/* Registry text through both advapi32 DLLs (this file is built twice, REG_TEXT_32
 * for the 32-bit one): A functions exchange Windows-1252, W functions UTF-16, sizes
 * are in the caller's encoding, and the store holds UTF-8, so a value reads the
 * same whichever program wrote it and no character is lost. */
#include "reg_text_fake_store.h"

#ifdef REG_TEXT_32
#define DUETOS_ADVAPI32_32_REG_HOST_TEST 1
typedef unsigned long long word;
static int duet_syscall2(unsigned nr, word a1, word a2)
{
    return (void)nr, (void)a1, (void)a2, 0;
}
static int duet_syscall3(unsigned nr, word a1, word a2, word a3)
{
    return (void)nr, (void)a1, (void)a2, (void)a3, 0;
}
/* Pointers reach this seam cut to 32 bits (open, enumerate and key info cast
 * through unsigned), so only the value ops with full-width arguments are driven. */
static int duet_syscall4(unsigned nr, word a1, word a2, word a3, word a4)
{
    return (void)nr, (void)a1, (void)a2, (void)a3, (void)a4, 0;
}
static int duet_syscall5(unsigned nr, word a1, word a2, word a3, word a4, word a5)
{
    return (void)nr, (void)a1, (void)a2, (void)a3, (void)a4, (void)a5, 0;
}
static int duet_syscall6(unsigned nr, word op, word key, word a2, word a3, word a4, word a5)
{
    (void)nr;
    (void)key;
    return (int)fake_registry(op, a2, a3, a4, a5);
}
#define __declspec(x)
#define __stdcall
#include "../../userland/libs/advapi32_32/advapi32_32_reg.c"
#undef __stdcall
#undef __declspec
#define NAME "reg_text_advapi32_32"
#define TOO_LONG 87
#else
#define DUETOS_ADVAPI32_REG_HOST_TEST 1
static long long adv_sys_reg3(long long op, long long a1, long long a2, long long a3)
{
    (void)a1;
    return (long long)fake_registry(op, a2, a3, 0, 0);
}
static long long adv_sys_reg4(long long op, long long a1, long long a2, long long a3, long long a4)
{
    (void)a1;
    return (long long)fake_registry(op, a2, a3, a4, 0);
}
static long long adv_sys_reg5(long long op, long long a1, long long a2, long long a3, long long a4, long long a5)
{
    (void)a1;
    return (long long)fake_registry(op, a2, a3, a4, a5);
}
#define __declspec(x)
#include "../../userland/libs/advapi32/advapi32.c"
#undef __declspec
#define NAME "reg_text_advapi32"
#define TOO_LONG 8
#endif

#define KEY ((HANDLE)0x80000001ULL)
static const wchar_t16 W_V[] = {'v', 0};

/* cb after a call, with the status folded in: 0x10000 per error code. */
static unsigned query_w(void* buf, unsigned cap)
{
    DWORD cb = cap;
    DWORD type = 0;
    const unsigned rc = (unsigned)RegQueryValueExW(KEY, W_V, 0, &type, buf, &cb);
    return rc * 0x10000u + (unsigned)cb;
}
static unsigned query_a(void* buf, unsigned cap)
{
    DWORD cb = cap;
    DWORD type = 0;
    const unsigned rc = (unsigned)RegQueryValueExA(KEY, "v", 0, &type, buf, &cb);
    return rc * 0x10000u + (unsigned)cb;
}
static unsigned set_w(unsigned type, const void* data, unsigned cb)
{
    return (unsigned)RegSetValueExW(KEY, W_V, 0, type, (const unsigned char*)data, cb);
}
static unsigned set_a(unsigned type, const void* data, unsigned cb)
{
    return (unsigned)RegSetValueExA(KEY, "v", 0, type, (const unsigned char*)data, cb);
}

static void test_builtin_value(void)
{
    static const wchar_t16 kWide[] = {'D', 'u', 'e', 't', 'O', 'S', 0};
    unsigned char buf[32];
    fake_put("v", 1u, "DuetOS", 7u);
    W2A_EXPECT(query_w(0, 0) == 14u);
    memset(buf, 0xCC, sizeof(buf));
    W2A_EXPECT(query_w(buf, 13u) == 234u * 0x10000u + 14u);
    W2A_EXPECT(buf[0] == 0xCC);
    W2A_EXPECT(query_w(buf, 14u) == 14u && memcmp(buf, kWide, 14u) == 0 && buf[14] == 0xCC);
    W2A_EXPECT(query_a(buf, sizeof(buf)) == 7u && memcmp(buf, "DuetOS", 7u) == 0);

    DWORD cb = sizeof(buf);
    DWORD type = 0;
    W2A_EXPECT(RegGetValueW(KEY, (const wchar_t16*)0, W_V, 0x2u, &type, buf, &cb) == 0);
    W2A_EXPECT(cb == 14u && type == 1u && memcmp(buf, kWide, 14u) == 0);
}

static void test_written_wide_read_narrow(void)
{
    static const wchar_t16 kAbc[] = {'a', 'b', 'c', 0};
    char buf[32];
    W2A_EXPECT(set_w(1u, kAbc, sizeof(kAbc)) == 0);
    W2A_EXPECT(fake_holds("v", "abc", 4u));
    W2A_EXPECT(query_a(0, 0) == 4u);
    W2A_EXPECT(query_a(buf, sizeof(buf)) == 4u && strcmp(buf, "abc") == 0);
}

/* e-acute, the euro sign, a byte 1252 leaves undefined, a pair beyond the BMP. */
static void test_nothing_is_lost(void)
{
    static const wchar_t16 kMixed[] = {'c',    0x00E9, 0x20AC, 0x0416, 0x65E5, 0xD83D, 0xDE00,
                                       0xD800, 'x',    0xDC00, 0x07FF, 0xFFFF, 0};
    unsigned char buf[64];
    char a[32];
    W2A_EXPECT(set_w(1u, kMixed, sizeof(kMixed)) == 0);
    W2A_EXPECT(query_w(buf, sizeof(buf)) == sizeof(kMixed) && memcmp(buf, kMixed, sizeof(kMixed)) == 0);
    W2A_EXPECT(query_a(a, sizeof(a)) == 13u && a[1] == '\xE9' && a[2] == '\x80' && a[3] == '?' && a[8] == 'x' &&
               a[12] == 0);

    /* Every byte an A program can write comes back to it, and is right for W. */
    unsigned char all[256];
    unsigned char back[256];
    for (unsigned half = 0; half < 2; ++half)
    {
        for (unsigned i = 0; i < 128; ++i)
            all[i] = (unsigned char)(half * 128u + i);
        W2A_EXPECT(set_a(7u, all, 128u) == 0);
        W2A_EXPECT(query_a(back, sizeof(back)) == 128u && memcmp(all, back, 128u) == 0);
        W2A_EXPECT(query_w(0, 0) == 256u);
    }
    const unsigned char cafe[] = {'c', 0xE9, 0x80, 0};
    static const wchar_t16 kCafe[] = {'c', 0x00E9, 0x20AC, 0};
    W2A_EXPECT(set_a(1u, cafe, 4u) == 0);
    W2A_EXPECT(query_w(buf, sizeof(buf)) == 8u && memcmp(buf, kCafe, 8u) == 0);
}

/* Whatever the old limit of 256 bytes allowed fits, three stored bytes for each
 * byte included. One more than fits is refused, not cut. */
static void test_limits(void)
{
    enum
    {
        UNITS = FAKE_DATA_MAX / 3
    };
    static wchar_t16 text[FAKE_DATA_MAX + 1];
    static unsigned char buf[FAKE_DATA_MAX * 2 + 2];
    for (unsigned i = 0; i <= FAKE_DATA_MAX; ++i)
        text[i] = 0x65E5;
    W2A_EXPECT(set_w(1u, text, UNITS * 2) == 0);
    W2A_EXPECT(query_w(buf, sizeof(buf)) == UNITS * 2 && memcmp(buf, text, UNITS * 2) == 0);
    W2A_EXPECT(set_w(1u, text, UNITS * 2 + 2) == TOO_LONG);
    W2A_EXPECT(query_w(0, 0) == UNITS * 2);
    for (unsigned i = 0; i <= FAKE_DATA_MAX; ++i)
        text[i] = 'q';
    W2A_EXPECT(set_w(1u, text, FAKE_DATA_MAX * 2) == 0);
    W2A_EXPECT(query_w(buf, FAKE_DATA_MAX * 2) == FAKE_DATA_MAX * 2 && memcmp(buf, text, FAKE_DATA_MAX * 2) == 0);
    W2A_EXPECT(set_w(1u, text, FAKE_DATA_MAX * 2 + 2) == TOO_LONG);
    DWORD cb = sizeof(buf);
    W2A_EXPECT(RegGetValueW(KEY, (const wchar_t16*)0, W_V, 0xFFFFu, (DWORD*)0, buf, &cb) == 0);
    W2A_EXPECT(memcmp(buf, text, FAKE_DATA_MAX * 2) == 0);
    /* The same with a type that RegGetValue expands. */
    W2A_EXPECT(set_w(2u, text, 700u * 2u) == 0);
    cb = sizeof(buf);
    W2A_EXPECT(RegGetValueW(KEY, (const wchar_t16*)0, W_V, 0x2u, (DWORD*)0, buf, &cb) == 0 && cb == 701u * 2u);

    unsigned char bytes[256];
    unsigned char back[256];
    static const unsigned char kFill[] = {0xE9, 0x80};
    for (unsigned k = 0; k < 2; ++k)
    {
        memset(bytes, kFill[k], sizeof(bytes));
        W2A_EXPECT(set_a(1u, bytes, 256u) == 0);
        W2A_EXPECT(query_a(back, 256u) == 256u && memcmp(back, bytes, 256u) == 0);
    }

    /* Empty data, the empty string, and a string without its terminator. */
    W2A_EXPECT(set_w(1u, text, 0u) == 0 && query_w(buf, sizeof(buf)) == 0u);
    static const wchar_t16 kNul[] = {0};
    W2A_EXPECT(set_w(1u, kNul, 2u) == 0 && query_a(buf, sizeof(buf)) == 1u && query_w(0, 0) == 2u);
    W2A_EXPECT(set_w(1u, text, 2u) == 0 && query_a(buf, sizeof(buf)) == 1u && buf[0] == 'q');
}

static void test_other_types_are_bytes(void)
{
    static const unsigned char kBin[] = {0xE9, 0x00, 0xFF, 0x41, 0x00};
    unsigned char buf[16];
    W2A_EXPECT(set_w(3u, kBin, 5u) == 0 && fake_holds("v", kBin, 5u));
    W2A_EXPECT(query_w(buf, sizeof(buf)) == 5u && memcmp(buf, kBin, 5u) == 0);
    W2A_EXPECT(query_a(buf, sizeof(buf)) == 5u && memcmp(buf, kBin, 5u) == 0);
}

/* Bytes that are no UTF-8 (a native writer, a cut sequence) read as 1252. */
static void test_foreign_bytes(void)
{
    static const wchar_t16 kWant[] = {0x00E9, 'a', 0x00E2, 0x201A, 0};
    unsigned char buf[16];
    fake_put("v", 1u,
             "\xE9"
             "a\xE2\x82",
             5u);
    W2A_EXPECT(query_w(buf, sizeof(buf)) == 10u && memcmp(buf, kWant, 10u) == 0);
}

#ifndef REG_TEXT_32
static void test_enumerate_and_info(void)
{
    static const wchar_t16 kWide[] = {'D', 'u', 'e', 't', 'O', 'S', 0};
    unsigned char buf[32];
    wchar_t16 name[8];
    DWORD ncb = 8;
    DWORD cb = 0;
    DWORD max = 0;
    fake_put("v", 1u, "DuetOS", 7u);
    W2A_EXPECT(RegEnumValueW(KEY, 0, name, &ncb, 0, 0, 0, &cb) == 0 && cb == 14u);
    ncb = 8;
    cb = sizeof(buf);
    W2A_EXPECT(RegEnumValueW(KEY, 0, name, &ncb, 0, 0, buf, &cb) == 0 && cb == 14u && memcmp(buf, kWide, 14u) == 0);
    /* A program sizes its buffer with this, so it may not be too small. */
    W2A_EXPECT(RegQueryInfoKeyW(KEY, 0, 0, 0, 0, 0, 0, 0, 0, &max, 0, 0) == 0 && max >= 14u);
    LONG lcb = sizeof(buf);
    fake_put("", 1u, "DuetOS", 7u);
    W2A_EXPECT(RegQueryValueW(KEY, 0, (wchar_t16*)buf, &lcb) == 0 && lcb == 14 && memcmp(buf, kWide, 14u) == 0);
    W2A_EXPECT(RegSetValueW(KEY, 0, 1u, kWide, 14u) == 0 && fake_holds("", "DuetOS", 7u));
}
#endif

static void test_expansion(void)
{
    static const wchar_t16 kIn[] = {'%', 'T', 'E', 'M', 'P', '%', 0x65E5, 0};
    static const wchar_t16 kOut[] = {'C', ':', '\\', 'T', 'e', 'm', 'p', 0x65E5, 0};
    unsigned char buf[64];
    DWORD cb = sizeof(buf);
    DWORD type = 0;
    W2A_EXPECT(set_w(2u, kIn, sizeof(kIn)) == 0);
    W2A_EXPECT(RegGetValueW(KEY, (const wchar_t16*)0, W_V, 0x2u, &type, buf, &cb) == 0);
    W2A_EXPECT(type == 1u && cb == sizeof(kOut) && memcmp(buf, kOut, sizeof(kOut)) == 0);
}

int main(void)
{
    test_builtin_value();
    test_written_wide_read_narrow();
    test_nothing_is_lost();
    test_limits();
    test_other_types_are_bytes();
    test_foreign_bytes();
    test_expansion();
#ifndef REG_TEXT_32
    test_enumerate_and_info();
#endif
    return w2a_finish(NAME);
}
