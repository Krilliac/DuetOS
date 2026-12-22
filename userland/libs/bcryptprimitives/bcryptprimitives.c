/*
 * userland/libs/bcryptprimitives/bcryptprimitives.c
 *
 * Freestanding DuetOS bcryptprimitives.dll — exports ProcessPrng for Rust/UCRT
 * apps (e.g. ripgrep / modern CRT entropy). Uses RDRAND when present and
 * falls back to kernel SYS_RANDOM_BYTES (212) CSPRNG.
 */

typedef int BOOL;
typedef unsigned long long SIZE_T;

#define SYS_RANDOM_BYTES 212

#ifndef DUETOS_BCRYPTPRIMITIVES_HOST_TEST
/* Returns the byte count written. Host tests supply this and the RDRAND steps. */
static long long bcp_random_bytes(unsigned char* buf, unsigned long long len)
{
    long long got;
    __asm__ volatile("int $0x80" : "=a"(got) : "a"((long long)SYS_RANDOM_BYTES), "D"(buf), "S"(len) : "memory");
    return got;
}

static int bcp_has_rdrand(void)
{
    static int probed = 0;
    static int cached = 0;
    if (probed)
        return cached;
    unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
    __asm__ volatile("cpuid" : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx) : "a"(1));
    cached = (ecx & (1u << 30)) != 0;
    probed = 1;
    return cached;
}

static int bcp_rdrand_u64(unsigned long long* out)
{
    unsigned char ok = 0;
    unsigned long long val = 0;
    for (int i = 0; i < 10; ++i)
    {
        __asm__ volatile("rdrand %0; setc %1" : "=r"(val), "=qm"(ok));
        if (ok)
        {
            *out = val;
            return 1;
        }
    }
    return 0;
}
#endif /* DUETOS_BCRYPTPRIMITIVES_HOST_TEST */

__declspec(dllexport) BOOL ProcessPrng(unsigned char* pbData, SIZE_T cbData)
{
    if (cbData == 0)
        return 1;
    if (!pbData)
        return 0;

    SIZE_T i = 0;
    if (bcp_has_rdrand())
    {
        while (i < cbData)
        {
            unsigned long long bits = 0;
            if (!bcp_rdrand_u64(&bits))
                break;
            SIZE_T room = cbData - i;
            SIZE_T take = room < 8 ? room : 8;
            for (SIZE_T j = 0; j < take; ++j)
                pbData[i + j] = (unsigned char)(bits >> (j * 8));
            i += take;
        }
        if (i == cbData)
            return 1;
    }

    const SIZE_T max_chunk = 1024 * 1024;
    while (i < cbData)
    {
        const SIZE_T remaining = cbData - i;
        const SIZE_T chunk = remaining < max_chunk ? remaining : max_chunk;
        const long long got = bcp_random_bytes(pbData + i, chunk);
        if (got < 0 || (SIZE_T)got != chunk)
            return 0;
        i += chunk;
    }
    return 1;
}
