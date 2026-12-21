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

static long long adv_sys_reg3(long long op, long long a1, long long a2, long long a3)
{
    (void)a3;
    ++g_reg_calls;
    g_last_op = op;
    g_last_a1 = a1;
    g_last_subkey[0] = '\0';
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

int main(void)
{
    test_reg_delete_key_a_rejects_empty_and_null();
    test_reg_delete_key_w_rejects_empty_null_and_lossy();
    return w2a_finish("dp_win32_advapi32");
}
