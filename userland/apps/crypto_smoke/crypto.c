/*
 * crypto_smoke — exercise bcrypt + advapi32 cryptography surface.
 *
 * Probes the Win32 BCrypt (modern) APIs that any TLS-using
 * application would touch:
 *   - BCryptGenRandom          (CSPRNG)
 *   - BCryptOpenAlgorithmProvider / BCryptCloseAlgorithmProvider
 *   - BCryptCreateHash / BCryptHashData / BCryptFinishHash /
 *     BCryptDestroyHash       (SHA-256 of "abc")
 *   - BCryptGetProperty        (HASH_LENGTH / OBJECT_LENGTH)
 *
 * Plus the legacy advapi32 CryptGenRandom for completeness.
 *
 * Each step prints PASS/FAIL/UNIMPL on serial so the boot
 * transcript shows exactly which thunks are real and which are
 * NO-OP catch-alls.
 *
 * Note: success here means "the call returned without trapping
 * and produced *something*"; whether the SHA-256 output is
 * cryptographically correct is a separate audit point that the
 * known SHA-256(\"abc\") test vector lets us spot-check.
 */
#include "smoke_common.h"
#include <bcrypt.h>

static void OutHex(const unsigned char* b, DWORD n)
{
    static const char hex[] = "0123456789abcdef";
    char buf[3];
    buf[2] = '\0';
    for (DWORD i = 0; i < n; ++i)
    {
        buf[0] = hex[(b[i] >> 4) & 0xF];
        buf[1] = hex[b[i] & 0xF];
        SmokeOut(buf);
    }
}

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[crypto_smoke] starting\r\n");

    /* Step 1: BCryptGenRandom. */
    unsigned char rnd[16] = {0};
    NTSTATUS s = BCryptGenRandom(NULL, rnd, sizeof(rnd), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    SmokeOut("[crypto_smoke] BCryptGenRandom = ");
    if (s == 0)
    {
        SmokeOut("PASS bytes=");
        OutHex(rnd, 8);
        SmokeOut("...\r\n");
    }
    else
    {
        SmokeFail("FAIL\r\n");
    }

    /* Step 2: SHA-256 of "abc" — known-answer:
     *   ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad */
    BCRYPT_ALG_HANDLE alg = NULL;
    s = BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, NULL, 0);
    SmokeOut("[crypto_smoke] BCryptOpenAlgorithmProvider = ");
    SmokeExpect(s == 0, "PASS\r\n", "FAIL\r\n");

    if (s == 0)
    {
        BCRYPT_HASH_HANDLE h = NULL;
        s = BCryptCreateHash(alg, &h, NULL, 0, NULL, 0, 0);
        SmokeOut("[crypto_smoke] BCryptCreateHash       = ");
        SmokeExpect(s == 0, "PASS\r\n", "FAIL\r\n");

        if (s == 0)
        {
            const char* msg = "abc";
            s = BCryptHashData(h, (PUCHAR)msg, 3, 0);
            SmokeOut("[crypto_smoke] BCryptHashData         = ");
            SmokeExpect(s == 0, "PASS\r\n", "FAIL\r\n");

            unsigned char digest[32] = {0};
            s = BCryptFinishHash(h, digest, sizeof(digest), 0);
            SmokeOut("[crypto_smoke] BCryptFinishHash(\"abc\")= ");
            if (s == 0)
            {
                SmokeOut("PASS digest=");
                OutHex(digest, 32);
                SmokeOut("\r\n[crypto_smoke]   expected   "
                         "=ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\r\n");
            }
            else
            {
                SmokeFail("FAIL\r\n");
            }

            BCryptDestroyHash(h);
        }

        BCryptCloseAlgorithmProvider(alg, 0);
    }

    /* Step 2b: SHA-384 / SHA-512 of "abc" — FIPS 180-4 test vectors:
     *   SHA-384: cb00753f45a35e8bb5a03d699ac65007272c32ab0eded163
     *            1a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7
     *   SHA-512: ddaf35a193617abacc417349ae20413112e6fa4e89a97ea2
     *            0a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd
     *            454d4423643ce80e2a9ac94fa54ca49f                 */
    static const struct
    {
        LPCWSTR algid;
        const char* label;
        DWORD digest_len;
    } kSha2Vectors[] = {
        {BCRYPT_SHA384_ALGORITHM, "[crypto_smoke] BCryptFinishHash(SHA384,\"abc\") =", 48},
        {BCRYPT_SHA512_ALGORITHM, "[crypto_smoke] BCryptFinishHash(SHA512,\"abc\") =", 64},
    };
    for (int v = 0; v < (int)(sizeof(kSha2Vectors) / sizeof(kSha2Vectors[0])); ++v)
    {
        BCRYPT_ALG_HANDLE alg2 = NULL;
        s = BCryptOpenAlgorithmProvider(&alg2, kSha2Vectors[v].algid, NULL, 0);
        if (s != 0)
        {
            SmokeOut(kSha2Vectors[v].label);
            SmokeFail(" FAIL (open)\r\n");
            continue;
        }
        BCRYPT_HASH_HANDLE h2 = NULL;
        s = BCryptCreateHash(alg2, &h2, NULL, 0, NULL, 0, 0);
        if (s == 0)
        {
            const char* msg = "abc";
            BCryptHashData(h2, (PUCHAR)msg, 3, 0);
            unsigned char digest[64] = {0};
            s = BCryptFinishHash(h2, digest, kSha2Vectors[v].digest_len, 0);
            SmokeOut(kSha2Vectors[v].label);
            if (s == 0)
            {
                SmokeOut(" PASS digest=");
                OutHex(digest, kSha2Vectors[v].digest_len);
                SmokeOut("\r\n");
            }
            else
            {
                SmokeFail(" FAIL\r\n");
            }
            BCryptDestroyHash(h2);
        }
        BCryptCloseAlgorithmProvider(alg2, 0);
    }

    /* Step 2c: the one-shot BCryptHash. While bcrypt.dll does not export it,
     * the import is bound to the loader's miss stub, which must report
     * failure: success with an untouched buffer is a digest that was never
     * computed. */
    {
        unsigned char one_shot[32];
        for (int i = 0; i < 32; ++i)
            one_shot[i] = 0xA5;
        /* 0x41 is BCRYPT_SHA256_ALG_HANDLE, which older mingw headers lack. */
        s = BCryptHash((BCRYPT_ALG_HANDLE)(ULONG_PTR)0x41, NULL, 0, (PUCHAR) "abc", 3, one_shot, sizeof(one_shot));
        int untouched = 1;
        for (int i = 0; i < 32; ++i)
            untouched &= one_shot[i] == 0xA5;
        SmokeOut("[crypto_smoke] BCryptHash is honest   = ");
        SmokeExpect(!(BCRYPT_SUCCESS(s) && untouched), "PASS\r\n", "FAIL success without a digest\r\n");
    }

    /* Step 3: legacy advapi32 CryptGenRandom — many older apps still use it. */
    HCRYPTPROV prov = 0;
    BOOL ok = CryptAcquireContextW(&prov, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT);
    SmokeOut("[crypto_smoke] CryptAcquireContextW   = ");
    SmokeExpect(ok, "PASS\r\n", "FAIL\r\n");
    if (ok)
    {
        BYTE legacy[16] = {0};
        ok = CryptGenRandom(prov, sizeof(legacy), legacy);
        SmokeOut("[crypto_smoke] CryptGenRandom         = ");
        if (ok)
        {
            SmokeOut("PASS bytes=");
            OutHex(legacy, 8);
            SmokeOut("...\r\n");
        }
        else
        {
            SmokeFail("FAIL\r\n");
        }
        CryptReleaseContext(prov, 0);
    }

    SmokeOut("[crypto_smoke] done\r\n");
    SmokeFinish("ring3-crypto-smoke");
}
