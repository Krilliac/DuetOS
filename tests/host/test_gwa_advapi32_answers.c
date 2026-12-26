/* userland/libs/advapi32/advapi32_answers.c: GetSecurityInfo and
 * SetSecurityInfo say that they do nothing, and EventActivityIdControl writes
 * the GUID. All three answered ERROR_SUCCESS with the outputs untouched. */
#include "w2a_c_check.h"

#define DUETOS_ADVAPI32_HOST_TEST 1
static unsigned long long g_tls[64];
static int g_tls_next = 5;
static int g_tls_full = 0;
static long long adv_tls_call(long long nr, long long slot, unsigned long long value)
{
    if (nr == 34)
        return g_tls_full ? -1 : g_tls_next++;
    if (nr == 36)
        return (long long)g_tls[slot];
    if (nr == 37)
        g_tls[slot] = value;
    return 0;
}
#define __declspec(x)
#include "../../userland/libs/advapi32/advapi32_answers.c"
#undef __declspec

BOOL SystemFunction036(void* buf, DWORD len)
{
    return w2a_mock_random_bytes(buf, len) == (long long)len;
}

int main(void)
{
    void* out[5];
    memset(out, 0xAB, sizeof(out));
    W2A_EXPECT(GetSecurityInfo((void*)1, 1, 7u, &out[0], &out[1], &out[2], &out[3], &out[4]) == ERROR_NOT_SUPPORTED);
    for (int i = 0; i < 5; ++i)
        W2A_EXPECT(out[i] == (void*)0);
    W2A_EXPECT(GetSecurityInfo((void*)1, 1, 7u, 0, 0, 0, 0, 0) == ERROR_NOT_SUPPORTED);
    W2A_EXPECT(SetSecurityInfo((void*)1, 1, 4u, 0, 0, 0, 0) == ERROR_NOT_SUPPORTED);

    static const unsigned char zero[16];
    unsigned char a[16], b[16], c[16];
    memset(a, 0xAB, sizeof(a));
    W2A_EXPECT(EventActivityIdControl(1u, (void*)0) == ERROR_INVALID_PARAMETER);
    W2A_EXPECT(EventActivityIdControl(0u, a) == ERROR_INVALID_PARAMETER);
    W2A_EXPECT(EventActivityIdControl(6u, a) == ERROR_INVALID_PARAMETER);
    g_tls_full = 1;
    W2A_EXPECT(EventActivityIdControl(1u, a) == ERROR_GEN_FAILURE);
    g_tls_full = 0;
    W2A_EXPECT(EventActivityIdControl(1u, a) == ERROR_SUCCESS); /* GET_ID */
    W2A_EXPECT(memcmp(a, zero, 16) == 0);
    W2A_EXPECT(EventActivityIdControl(3u, a) == ERROR_SUCCESS); /* CREATE_ID */
    W2A_EXPECT(memcmp(a, zero, 16) != 0);
    W2A_EXPECT((a[7] & 0xF0u) == 0x40u && (a[8] & 0xC0u) == 0x80u);
    memcpy(b, a, 16);
    W2A_EXPECT(EventActivityIdControl(2u, b) == ERROR_SUCCESS); /* SET_ID */
    W2A_EXPECT(EventActivityIdControl(1u, c) == ERROR_SUCCESS && memcmp(c, a, 16) == 0);
    memset(b, 0x11, 16);
    W2A_EXPECT(EventActivityIdControl(4u, b) == ERROR_SUCCESS); /* GET_SET_ID */
    W2A_EXPECT(memcmp(b, a, 16) == 0);
    W2A_EXPECT(EventActivityIdControl(5u, b) == ERROR_SUCCESS); /* CREATE_SET_ID */
    memset(c, 0x11, 16);
    W2A_EXPECT(memcmp(b, c, 16) == 0);
    W2A_EXPECT(EventActivityIdControl(1u, a) == ERROR_SUCCESS && memcmp(a, c, 16) != 0);
    W2A_EXPECT(g_tls_next == 7); /* two slots, once */
    return w2a_finish("gwa_advapi32_answers");
}
