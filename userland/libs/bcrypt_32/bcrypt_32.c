/* bcrypt_32.c — i386 bcrypt.dll v0 stubs. */
#include "../common/duet32_syscall.h"
#include "../common/duet32_random.h"

typedef unsigned int DWORD;
typedef int NTSTATUS;
typedef void* HANDLE;
typedef unsigned char UCHAR;
#define BCRYPT_USE_SYSTEM_PREFERRED_RNG 0x00000002
#define BCRYPT_RNG_ALG_HANDLE ((HANDLE)0x81)

/*
 * BCryptGenRandom is documented as a cryptographically secure RNG, so it must
 * draw from the kernel CSPRNG (SYS_RANDOM_BYTES, RDSEED/RDRAND seeded) or
 * fail. It previously ran the textbook glibc LCG
 *   ctr = ctr * 1103515245u + 12345u
 * and returned STATUS_SUCCESS, which is strictly worse than failing: callers
 * use this for key material, nonces and tokens, and a caller that sees an
 * error takes its failure path rather than shipping a predictable secret.
 *
 * STATUS_UNSUCCESSFUL on a short or failed fill — never a partial buffer
 * reported as success.
 */
__declspec(dllexport) NTSTATUS __stdcall BCryptGenRandom(HANDLE algo, UCHAR* buf, DWORD len, DWORD flags)
{
    /* This DLL has no BCryptOpenAlgorithmProvider, so the only valid handles are
     * NULL (the system generator, which needs the flag) and the RNG constant. */
    if (algo == 0 ? (flags & BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0 : algo != BCRYPT_RNG_ALG_HANDLE)
        return (NTSTATUS)0xC0000008; /* STATUS_INVALID_HANDLE */
    if (len == 0)
        return 0; /* STATUS_SUCCESS */
    if (buf == 0)
        return (NTSTATUS)0xC000000D; /* STATUS_INVALID_PARAMETER */
    if (!duet32_random_fill(buf, len))
        return (NTSTATUS)0xC0000001; /* STATUS_UNSUCCESSFUL */
    return 0;                        /* STATUS_SUCCESS */
}
