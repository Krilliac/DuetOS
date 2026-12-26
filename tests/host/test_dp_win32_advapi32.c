/* Deep Pass FIX-dp-win32-libs (db:s56:00):
 * advapi32!RegDeleteKeyA/W must reject NULL/empty subkey names and
 * unrepresentable/over-long wide subkey names with ERROR_INVALID_PARAMETER
 * before calling SYS_REGISTRY op 11 (which deletes the parent key itself when
 * passed an empty subkey string). */
#include "w2a_c_check.h"

#define DUETOS_ADVAPI32_REG_HOST_TEST 1

static int g_reg_calls = 0;
static long long g_last_op = -1;
static long long g_last_a1 = 0;
static char g_last_subkey[260];

/* A tiny tree behind the mock: Software\App (handle 0x1000) holding one
 * subkey "Sub" (0x1001). Value names written by op 4 are remembered. */
static int g_delete_calls = 0;
static int g_sub_present = 1;
static int g_set_calls = 0;
static char g_set_names[4][160];

static long long adv_sys_reg3(long long op, long long a1, long long a2, long long a3)
{
    (void)a3;
    ++g_reg_calls;
    g_last_op = op;
    g_last_a1 = a1;
    g_last_subkey[0] = '\0';
    if (op == 1 && a3 != 0)
    {
        const char* path = (const char*)(unsigned long long)a2;
        *(long long*)(unsigned long long)a3 = strcmp(path, "Sub") == 0 ? 0x1001 : 0x1000;
    }
    if (op == 9)
    {
        unsigned char* stage = (unsigned char*)(unsigned long long)a3;
        if (a1 != 0x1000 || !g_sub_present)
            return (long long)0x8000001Au; /* STATUS_NO_MORE_ENTRIES */
        memset(stage, 0, 64);
        *(unsigned int*)(stage + 16) = 3u;
        memcpy(stage + 32, "Sub", 4);
    }
    if (op == 11)
    {
        ++g_delete_calls;
        g_sub_present = 0;
    }
    if (op == 4 && g_set_calls < 4)
    {
        const char* name = (const char*)(unsigned long long)a2;
        size_t n = 0;
        for (; name[n] != '\0' && n + 1 < sizeof(g_set_names[0]); ++n)
            g_set_names[g_set_calls][n] = name[n];
        g_set_names[g_set_calls][n] = '\0';
        ++g_set_calls;
    }
    if (op == 11 && a2 != 0)
    {
        const char* s = (const char*)(unsigned long long)a2;
        size_t i = 0;
        while (s[i] != '\0' && i + 1 < sizeof(g_last_subkey))
        {
            g_last_subkey[i] = s[i];
            ++i;
        }
        g_last_subkey[i] = '\0';
    }
    return 0; /* STATUS_SUCCESS */
}

static long long adv_sys_reg4(long long op, long long a1, long long a2, long long a3, long long a4)
{
    (void)a4;
    return adv_sys_reg3(op, a1, a2, a3);
}

static long long adv_sys_reg5(long long op, long long a1, long long a2, long long a3, long long a4, long long a5)
{
    (void)a5;
    return adv_sys_reg4(op, a1, a2, a3, a4);
}

#define __declspec(x)
#include "../../userland/libs/advapi32/advapi32.c"
#undef __declspec

static void reset_mock(void)
{
    g_reg_calls = 0;
    g_last_op = -1;
    g_last_a1 = 0;
    g_last_subkey[0] = '\0';
    g_delete_calls = 0;
    g_sub_present = 1;
    g_set_calls = 0;
}

static void test_reg_delete_key_a_rejects_empty_and_null(void)
{
    reset_mock();
    W2A_EXPECT(RegDeleteKeyA((HANDLE)0x80000001ULL, (const char*)0) == 87u);
    W2A_EXPECT(g_reg_calls == 0);

    reset_mock();
    W2A_EXPECT(RegDeleteKeyA((HANDLE)0x80000001ULL, "") == 87u);
    W2A_EXPECT(g_reg_calls == 0);

    reset_mock();
    W2A_EXPECT(RegDeleteKeyA((HANDLE)0x80000001ULL, "Software\\TestKey") == 0u);
    W2A_EXPECT(g_reg_calls == 1);
    W2A_EXPECT(g_last_op == 11);
    W2A_EXPECT(strcmp(g_last_subkey, "Software\\TestKey") == 0);
}

static void test_reg_delete_key_w_rejects_empty_null_and_lossy(void)
{
    static const wchar_t16 kEmpty[] = {0};
    static const wchar_t16 kNonAscii[] = {'K', 'e', 'y', 0x0141u, 0};
    static const wchar_t16 kValid[] = {'S', 'o', 'f', 't', '\\', 'O', 'k', 0};
    wchar_t16 kLong[270];
    for (int i = 0; i < 269; ++i)
        kLong[i] = (wchar_t16)'a';
    kLong[269] = 0;

    reset_mock();
    W2A_EXPECT(RegDeleteKeyW((HANDLE)0x80000001ULL, (const wchar_t16*)0) == 87u);
    W2A_EXPECT(g_reg_calls == 0);

    reset_mock();
    W2A_EXPECT(RegDeleteKeyW((HANDLE)0x80000001ULL, kEmpty) == 87u);
    W2A_EXPECT(g_reg_calls == 0);

    reset_mock();
    W2A_EXPECT(RegDeleteKeyW((HANDLE)0x80000001ULL, kNonAscii) == 87u);
    W2A_EXPECT(g_reg_calls == 0);

    reset_mock();
    W2A_EXPECT(RegDeleteKeyW((HANDLE)0x80000001ULL, kLong) == 87u);
    W2A_EXPECT(g_reg_calls == 0);

    reset_mock();
    W2A_EXPECT(RegDeleteKeyW((HANDLE)0x80000001ULL, kValid) == 0u);
    W2A_EXPECT(g_reg_calls == 1);
    W2A_EXPECT(g_last_op == 11);
    W2A_EXPECT(strcmp(g_last_subkey, "Soft\\Ok") == 0);
}

/* A wide name the kernel cannot carry must not turn into another name. */
static void test_wide_names_never_alias(void)
{
    static const wchar_t16 kAlias[] = {'S', 'o', 'f', 't', 'w', 'a', 'r', 'e', '\\', 0x0141u, 'p', 'p', 0};
    static const wchar_t16 kBad[] = {0x0141u, 'p', 'p', 0};
    static const wchar_t16 kData[] = {'x', 0};
    const HANDLE hkcu = (HANDLE)0x80000001ULL;
    wchar_t16 long1[71];
    wchar_t16 long2[71];
    wchar_t16 huge[300];
    for (int i = 0; i < 70; ++i)
        long1[i] = long2[i] = (wchar_t16)'n';
    long1[70] = long2[70] = 0;
    long2[69] = (wchar_t16)'m';
    for (int i = 0; i < 299; ++i)
        huge[i] = (wchar_t16)'k';
    huge[299] = 0;

    /* RegDeleteTreeW must not delete App's subkeys for "\u0141pp". */
    reset_mock();
    W2A_EXPECT(RegDeleteTreeW(hkcu, kAlias) == 2u);
    W2A_EXPECT(g_delete_calls == 0);
    W2A_EXPECT(g_reg_calls == 0);

    /* Two long value names: two values or an error, never one silently overwritten. */
    reset_mock();
    const LSTATUS first = RegSetValueExW(hkcu, long1, 0, 1u, (const unsigned char*)kData, sizeof(kData));
    const LSTATUS second = RegSetValueExW(hkcu, long2, 0, 1u, (const unsigned char*)kData, sizeof(kData));
    W2A_EXPECT((first != 0u && second != 0u) || (g_set_calls == 2 && strcmp(g_set_names[0], g_set_names[1]) != 0));

    reset_mock();
    HANDLE out = (HANDLE)0x55;
    DWORD type = 0;
    DWORD cb = 0;
    W2A_EXPECT(RegOpenKeyExW(hkcu, kAlias, 0, 0, &out) == 2u);
    W2A_EXPECT(out == (HANDLE)0);
    W2A_EXPECT(RegOpenKeyExW(hkcu, huge, 0, 0, &out) == 2u);
    W2A_EXPECT(RegQueryValueExW(hkcu, kBad, (DWORD*)0, &type, (unsigned char*)0, &cb) == 2u);
    W2A_EXPECT(RegQueryValueW(hkcu, kAlias, (wchar_t16*)0, (LONG*)0) == 2u);
    W2A_EXPECT(RegDeleteValueW(hkcu, kBad) == 2u);
    W2A_EXPECT(RegCreateKeyExW(hkcu, kAlias, 0, (const wchar_t16*)0, 0, 0, (void*)0, &out, (DWORD*)0) == 87u);
    W2A_EXPECT(RegSetValueExW(hkcu, kBad, 0, 1u, (const unsigned char*)kData, sizeof(kData)) == 87u);
    W2A_EXPECT(RegGetValueW(hkcu, kAlias, kBad, 0xFFFFu, (DWORD*)0, (void*)0, (DWORD*)0) == 2u);
    W2A_EXPECT(g_reg_calls == 0);
}

/* "Not found" is an answer that callers act on: msi.dll drops a product's entry
 * when its key is not there. A status without a row of its own is a failure. */
static void test_unknown_status_is_not_absence(void)
{
    static const struct
    {
        unsigned int status;
        LSTATUS want;
    } rows[] = {
        {0u, 0},
        {0xC0000034u, 2},
        {0xC0000008u, 6},
        {0xC0000023u, 234},
        {0x8000001Au, 259},
        {0xC0000022u, 5},
        {0xC000000Du, 87},
        {0xC000009Au, 8},
        {0xC0000120u, 995},
        {0xC0000121u, 5},
        {0xC000017Cu, 1018},
        {0xC000014Du, 1016},
        {0xC0000001u, 31},
        {0xC0000185u, 31},
        {0xFFFFFFFFu, 31},
        {1u, 31},
    };
    for (unsigned i = 0; i < sizeof(rows) / sizeof(rows[0]); ++i)
    {
        W2A_EXPECT(adv_ntstatus_to_win32((long long)(unsigned long long)rows[i].status, 6) == rows[i].want);
        W2A_EXPECT(adv_ntstatus_to_win32((long long)(int)rows[i].status, 6) == rows[i].want);
    }
}

int main(void)
{
    test_unknown_status_is_not_absence();
    test_wide_names_never_alias();
    test_reg_delete_key_a_rejects_empty_and_null();
    test_reg_delete_key_w_rejects_empty_null_and_lossy();
    return w2a_finish("dp_win32_advapi32");
}
