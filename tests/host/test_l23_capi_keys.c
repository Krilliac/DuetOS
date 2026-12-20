/* L23: 64-bit advapi32 CryptoAPI keys, HMAC and AES-CBC. Includes the shipping
 * advapi32.c with DUETOS_ADVAPI32_HOST_TEST mocks; the cases live in
 * l23_capi_keys_cases.h and also run against the i386 DLL. */
#include "w2a_c_check.h"

#include <stdlib.h>

typedef unsigned int W2A_DWORD;

#define DUETOS_ADVAPI32_HOST_TEST 1
static void adv_set_last_error(W2A_DWORD err)
{
    g_w2a_last_error = err;
}
static long long adv_random_bytes(void* buf, unsigned long long len)
{
    return w2a_mock_random_bytes(buf, len);
}
#define __declspec(x)
#include "../../userland/libs/advapi32/advapi32.c"
#undef __declspec

typedef unsigned long long CAPI_H;
typedef AdvHmacInfo HMAC_INFO_T;
#define L23_PROV ((CAPI_H)DUET_CAPI_PROV_HANDLE)

#include "l23_capi_keys_cases.h"

int main(void)
{
    l23_capi_keys_run(L23_PROV);
    /* CryptGenKey fails closed when the CSPRNG does. */
    CAPI_H hk = 0;
    g_w2a_rng_fail = 1;
    W2A_EXPECT(!CryptGenKey(L23_PROV, 0x660E, 0, &hk) && g_w2a_last_error == 0x80090020u && hk == 0);
    g_w2a_rng_fail = 0;
    return w2a_finish("l23_capi_keys");
}
