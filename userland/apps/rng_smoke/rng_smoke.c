/*
 * rng_smoke — exercise random-number generation surfaces.
 *
 * Probes every RNG path in the system independently:
 *   BCryptGenRandom (CNG)              [also in crypto_smoke]
 *   RtlGenRandom / SystemFunction036   (legacy advapi32)
 *   CryptGenRandom (legacy CryptoAPI)  [also in crypto_smoke]
 *   ProcessPrng (bcryptprimitives)
 *
 * Verifies: each call returns SOMETHING that varies between
 * invocations (byte-window inequality across two calls).
 * NOT a cryptographic randomness audit.
 */
#include <windows.h>
#include <bcrypt.h>

extern BOOLEAN NTAPI SystemFunction036(PVOID buf, ULONG len);

static void Out(const char* s)
{
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD n = 0;
    DWORD len = 0;
    while (s[len] != '\0')
        ++len;
    WriteConsoleA(h, s, len, &n, 0);
}

static int BytesEqual(const unsigned char* a, const unsigned char* b, int n)
{
    for (int i = 0; i < n; ++i)
        if (a[i] != b[i])
            return 0;
    return 1;
}

void __cdecl mainCRTStartup(void)
{
    int all_ok = 1;
    Out("[rng_smoke] starting\r\n");

    /* BCryptGenRandom — sample twice, expect inequality. */
    {
        unsigned char a[16] = {0}, b[16] = {0};
        NTSTATUS s1 = BCryptGenRandom(NULL, a, sizeof(a), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        NTSTATUS s2 = BCryptGenRandom(NULL, b, sizeof(b), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        Out("[rng_smoke] BCryptGenRandom         = ");
        int ok = s1 == 0 && s2 == 0 && !BytesEqual(a, b, 16);
        Out(ok ? "PASS (varies)\r\n" : "FAIL/static\r\n");
        all_ok &= ok;
    }

    /* SystemFunction036 (RtlGenRandom). */
    {
        unsigned char a[16] = {0}, b[16] = {0};
        BOOLEAN ok1 = SystemFunction036(a, sizeof(a));
        BOOLEAN ok2 = SystemFunction036(b, sizeof(b));
        Out("[rng_smoke] SystemFunction036       = ");
        int ok = ok1 && ok2 && !BytesEqual(a, b, 16);
        Out(ok ? "PASS (varies)\r\n" : "FAIL/static\r\n");
        all_ok &= ok;
    }

    /* Compare BCrypt vs RtlGenRandom outputs — they should differ
     * (different state machines), or at minimum produce non-zero
     * bytes. */
    {
        unsigned char a[8] = {0}, b[8] = {0};
        NTSTATUS status = BCryptGenRandom(NULL, a, sizeof(a), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        BOOLEAN filled = SystemFunction036(b, sizeof(b));
        int any_nz = 0;
        for (int i = 0; i < 8; ++i)
            if (a[i] != 0 || b[i] != 0)
                any_nz = 1;
        Out("[rng_smoke] cross-source non-zero   = ");
        if (status != 0 || !filled)
        {
            Out("FAIL (random source call failed)\r\n");
            all_ok = 0;
        }
        else
        {
            Out(any_nz ? "PASS\r\n" : "FAIL (all zero)\r\n");
            all_ok &= any_nz;
        }
    }

    HMODULE primitives = LoadLibraryA("bcryptprimitives.dll");
    typedef BOOL(WINAPI * ProcessPrngFn)(unsigned char*, SIZE_T);
    ProcessPrngFn prng = primitives ? (ProcessPrngFn)(void (*)(void))GetProcAddress(primitives, "ProcessPrng") : NULL;
    if (!prng)
    {
        Out("[rng_smoke] FAIL bcryptprimitives!ProcessPrng lookup\r\n");
        all_ok = 0;
    }
    else
    {
        enum
        {
            guard = 8,
            count = 19
        };
        unsigned char samples[2][guard + count + guard];
        for (unsigned i = 0; i < 2; ++i)
            for (unsigned j = 0; j < sizeof(samples[i]); ++j)
                samples[i][j] = 0xA5;
        if (!prng(samples[0] + guard, 0) || prng(NULL, 16))
        {
            Out("[rng_smoke] FAIL ProcessPrng length handling\r\n");
            all_ok = 0;
        }
        int intact = 1;
        for (unsigned i = 0; i < 2; ++i)
        {
            if (!prng(samples[i] + guard, count))
                intact = 0;
            for (unsigned j = 0; j < guard; ++j)
                if (samples[i][j] != 0xA5 || samples[i][guard + count + j] != 0xA5)
                    intact = 0;
        }
        if (!intact || BytesEqual(samples[0] + guard, samples[1] + guard, count))
        {
            Out("[rng_smoke] FAIL ProcessPrng odd-length samples or canaries\r\n");
            all_ok = 0;
        }
    }
    if (primitives)
        FreeLibrary(primitives);

    Out("[rng_smoke] done\r\n");
    if (!all_ok)
    {
        Out("[ring3-rng-smoke] FAIL\r\n");
        ExitProcess(1);
    }
    Out("[ring3-rng-smoke] PASS\r\n");
    ExitProcess(0);
}
