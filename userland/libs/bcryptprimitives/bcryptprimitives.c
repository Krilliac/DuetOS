/*
 * userland/libs/bcryptprimitives/bcryptprimitives.c
 *
 * Freestanding DuetOS bcryptprimitives.dll — exports ProcessPrng for Rust/UCRT
 * apps (e.g. ripgrep / modern CRT entropy). Every byte comes from the kernel
 * CSPRNG (SYS_RANDOM_BYTES, 212), which mixes RDRAND in while it is healthy.
 */

typedef int BOOL;
typedef unsigned long long SIZE_T;

#define SYS_RANDOM_BYTES 212

#ifndef DUETOS_BCRYPTPRIMITIVES_HOST_TEST
/* Returns the byte count written. Host tests supply their own. */
static long long bcp_random_bytes(unsigned char* buf, unsigned long long len)
{
    long long got;
    __asm__ volatile("int $0x80" : "=a"(got) : "a"((long long)SYS_RANDOM_BYTES), "D"(buf), "S"(len) : "memory");
    return got;
}
#endif /* DUETOS_BCRYPTPRIMITIVES_HOST_TEST */

__declspec(dllexport) BOOL ProcessPrng(unsigned char* pbData, SIZE_T cbData)
{
    if (cbData == 0)
        return 1;
    if (!pbData)
        return 0;

    SIZE_T i = 0;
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
