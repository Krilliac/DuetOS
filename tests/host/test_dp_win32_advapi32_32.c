/* Deep Pass FIX-dp-win32-libs (db:s56:01):
 * advapi32_32!RegSetValueExW must reject odd byte counts and oversized strings
 * and must keep non-ASCII UTF-16 code units (as UTF-8) instead of silently
 * replacing them with '?' or truncating them before calling SYS_REGISTRY op 4. */
#include "w2a_c_check.h"

#define DUETOS_ADVAPI32_32_REG_HOST_TEST 1

static int g_set_calls = 0;
static int g_reg3_calls = 0; /* delete-value and delete-key requests */
static unsigned g_last_type = 0;
static unsigned g_last_cb = 0;
static char g_last_name[256];
static unsigned char g_last_data[2100];

static int duet_syscall0(unsigned nr)
{
    (void)nr;
    return 0;
}

static int duet_syscall1(unsigned nr, unsigned long long a1)
{
    (void)nr;
    (void)a1;
    return 0;
}

static int duet_syscall2(unsigned nr, unsigned long long a1, unsigned long long a2)
{
    (void)nr;
    (void)a1;
    (void)a2;
    return 0;
}

static int duet_syscall3(unsigned nr, unsigned long long a1, unsigned long long a2, unsigned long long a3)
{
    if (nr == 130u && (a1 == 5u || a1 == 11u))
        ++g_reg3_calls;
    (void)a2;
    (void)a3;
    return 0;
}

static int duet_syscall4(unsigned nr, unsigned long long a1, unsigned long long a2, unsigned long long a3,
                         unsigned long long a4)
{
    (void)nr;
    (void)a1;
    (void)a2;
    (void)a3;
    (void)a4;
    return 0;
}

static int duet_syscall5(unsigned nr, unsigned long long a1, unsigned long long a2, unsigned long long a3,
                         unsigned long long a4, unsigned long long a5)
{
    (void)nr;
    (void)a1;
    (void)a2;
    (void)a3;
    (void)a4;
    (void)a5;
    return 0;
}

static int duet_syscall6(unsigned nr, unsigned long long op, unsigned long long key, unsigned long long name_va,
                         unsigned long long data_va, unsigned long long cb, unsigned long long type)
{
    (void)key;
    if (nr == 130u && op == 4u)
    {
        ++g_set_calls;
        g_last_type = (unsigned)type;
        g_last_cb = (unsigned)cb;
        g_last_name[0] = '\0';
        if (name_va != 0ULL)
        {
            const char* s = (const char*)name_va;
            size_t i = 0;
            while (s[i] != '\0' && i + 1 < sizeof(g_last_name))
            {
                g_last_name[i] = s[i];
                ++i;
            }
            g_last_name[i] = '\0';
        }
        if (data_va != 0ULL && cb > 0ULL && cb <= sizeof(g_last_data))
            memcpy(g_last_data, (const void*)data_va, (size_t)cb);
        return 0;
    }
    return 0;
}

#define __declspec(x)
#define __stdcall
#include "../../userland/libs/advapi32_32/advapi32_32_reg.c"
#undef __stdcall
#undef __declspec

static void reset_mock(void)
{
    g_set_calls = 0;
    g_reg3_calls = 0;
    g_last_type = 0;
    g_last_cb = 0;
    g_last_name[0] = '\0';
    memset(g_last_data, 0, sizeof(g_last_data));
}

static void test_reg_set_value_w_validation(void)
{
    static const wchar_t16 kValName[] = {'V', 'a', 'l', 0};
    static const wchar_t16 kBadName[] = {'B', 0x0141u, 'd', 0};
    static const wchar_t16 kOkStr[] = {'H', 'i', 0};
    static const wchar_t16 kNonAsciiStr[] = {'c', 'a', 'f', 0x00E9u, 0};
    static const wchar_t16 kHighStr[] = {'A', 0x20ACu, 0};
    static wchar_t16 kOverStr[2060];
    for (int i = 0; i < 2059; ++i)
        kOverStr[i] = (wchar_t16)'x';
    kOverStr[2059] = 0;

    /* Odd byte count for REG_SZ must fail closed. */
    reset_mock();
    W2A_EXPECT(RegSetValueExW((HKEY)0x80000001u, kValName, 0u, REG_SZ, (const unsigned char*)kOkStr, 5u) ==
               (LONG)ERROR_INVALID_PARAMETER);
    W2A_EXPECT(g_set_calls == 0);

    /* Latin-1 and BMP units in text are kept as UTF-8, never '?'. */
    reset_mock();
    W2A_EXPECT(RegSetValueExW((HKEY)0x80000001u, kValName, 0u, REG_SZ, (const unsigned char*)kNonAsciiStr,
                              sizeof(kNonAsciiStr)) == (LONG)ERROR_SUCCESS);
    W2A_EXPECT(g_set_calls == 1 && g_last_cb == 6u && memcmp(g_last_data, "caf\xC3\xA9", 6u) == 0);

    reset_mock();
    W2A_EXPECT(RegSetValueExW((HKEY)0x80000001u, kValName, 0u, REG_EXPAND_SZ, (const unsigned char*)kHighStr,
                              sizeof(kHighStr)) == (LONG)ERROR_SUCCESS);
    W2A_EXPECT(g_set_calls == 1 && g_last_cb == 5u && memcmp(g_last_data, "A\xE2\x82\xAC", 5u) == 0);

    /* Oversized REG_SZ (> REG_DATA_MAX chars) must fail closed, not truncate. */
    reset_mock();
    W2A_EXPECT(RegSetValueExW((HKEY)0x80000001u, kValName, 0u, REG_SZ, (const unsigned char*)kOverStr,
                              sizeof(kOverStr)) == (LONG)ERROR_INVALID_PARAMETER);
    W2A_EXPECT(g_set_calls == 0);

    /* Unrepresentable wide value name must also fail closed. */
    reset_mock();
    W2A_EXPECT(RegSetValueExW((HKEY)0x80000001u, kBadName, 0u, REG_SZ, (const unsigned char*)kOkStr, sizeof(kOkStr)) ==
               (LONG)ERROR_INVALID_PARAMETER);
    W2A_EXPECT(g_set_calls == 0);

    /* Valid ASCII REG_SZ succeeds and preserves exact bytes. */
    reset_mock();
    W2A_EXPECT(RegSetValueExW((HKEY)0x80000001u, kValName, 0u, REG_SZ, (const unsigned char*)kOkStr, sizeof(kOkStr)) ==
               (LONG)ERROR_SUCCESS);
    W2A_EXPECT(g_set_calls == 1);
    W2A_EXPECT(g_last_type == REG_SZ);
    W2A_EXPECT(strcmp(g_last_name, "Val") == 0);
    W2A_EXPECT(g_last_cb == 3u && memcmp(g_last_data, "Hi\0", 3u) == 0);
}

/* Delete and lookup must not act on a shortened or masked name. */
static void test_reg_wide_names_never_alias(void)
{
    static const wchar_t16 kBad[] = {0x0141u, 'p', 'p', 0};
    wchar_t16 longName[71];
    for (int i = 0; i < 70; ++i)
        longName[i] = (wchar_t16)'n';
    longName[70] = 0;

    /* Cut at 63 characters this would delete the value named by the prefix. */
    reset_mock();
    W2A_EXPECT(RegDeleteValueW((HKEY)0x80000001u, longName) == 2);
    W2A_EXPECT(RegDeleteValueW((HKEY)0x80000001u, kBad) == 2);
    W2A_EXPECT(RegDeleteKeyW((HKEY)0x80000001u, kBad) == (LONG)ERROR_INVALID_PARAMETER);
    W2A_EXPECT(g_reg3_calls == 0);

    HKEY out = (HKEY)0x55;
    DWORD type = 0;
    DWORD cb = 0;
    W2A_EXPECT(RegOpenKeyExW((HKEY)0x80000001u, kBad, 0, 0, &out) == 2);
    W2A_EXPECT(out == (HKEY)0);
    W2A_EXPECT(RegQueryValueExW((HKEY)0x80000001u, longName, 0, &type, 0, &cb) == 2);
    W2A_EXPECT(RegGetValueW((HKEY)0x80000001u, kBad, longName, 0xFFFFu, &type, 0, &cb) == 2);
    W2A_EXPECT(RegCreateKeyExW((HKEY)0x80000001u, kBad, 0, 0, 0, 0, 0, &out, 0) == (LONG)ERROR_INVALID_PARAMETER);
}

int main(void)
{
    test_reg_wide_names_never_alias();
    test_reg_set_value_w_validation();
    return w2a_finish("dp_win32_advapi32_32");
}
