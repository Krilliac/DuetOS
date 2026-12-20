/* L23: i386 advapi32_32 CryptoAPI keys, HMAC and AES-CBC (32-bit handle
 * encoding, 20-byte HMAC_INFO). Includes the shipping advapi32_32.c; the
 * cases are shared with the 64-bit test through l23_capi_keys_cases.h. */
#include "w2a_c_check.h"

#include <stdlib.h>

#define DUETOS_ADVAPI32_32_HOST_TEST 1
#define __declspec(x)
#define __stdcall
static void adv32_set_last_error(unsigned err);
static int duet32_csprng_fill(void* buf, unsigned len);
#include "../../userland/libs/advapi32_32/advapi32_32.c"
#undef __declspec

static void adv32_set_last_error(unsigned err)
{
    g_w2a_last_error = err;
}

static int duet32_csprng_fill(void* buf, unsigned len)
{
    return w2a_mock_random_bytes(buf, len) == (long long)len;
}

typedef HANDLE CAPI_H;
typedef Adv32HmacInfo HMAC_INFO_T;
#define L23_PROV ((CAPI_H)(unsigned long)DUET_CAPI_PROV_HANDLE)

#include "l23_capi_keys_cases.h"

int main(void)
{
    l23_capi_keys_run(L23_PROV);
    /* CryptGenKey fails closed when the CSPRNG does. */
    CAPI_H hk = 0;
    g_w2a_rng_fail = 1;
    W2A_EXPECT(!CryptGenKey(L23_PROV, 0x660E, 0, &hk) && g_w2a_last_error == 0x80090020u && hk == 0);
    g_w2a_rng_fail = 0;
    return w2a_finish("l23_capi_keys32");
}
