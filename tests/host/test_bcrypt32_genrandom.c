/* i386 bcrypt.dll!BCryptGenRandom and the fill helper it shares with the i386
 * advapi32.dll. One SYS_RANDOM_BYTES call is capped at 1 MiB by the kernel, so
 * longer requests need a loop. Buffer addresses are made up: the DLL code only
 * passes them on. */
#include "w2a_c_check.h"

#include "../../userland/libs/common/duet32_syscall.h"

static unsigned g_calls = 0;
static unsigned g_next = 0; /* the address the next chunk must start at */
static unsigned g_total = 0;
static unsigned g_short_by = 0;

static int mock_syscall2(int nr, unsigned a1, unsigned a2)
{
    W2A_EXPECT(nr == 212);
    W2A_EXPECT(a1 == g_next);
    ++g_calls;
    unsigned n = a2 < (1u << 20) ? a2 : (1u << 20);
    n -= g_short_by;
    g_next += n;
    g_total += n;
    return (int)n;
}

#define duet_syscall2 mock_syscall2
#define __declspec(x)
#define __stdcall
#include "../../userland/libs/bcrypt_32/bcrypt_32.c"
#undef __declspec

#define BASE 0x10000000u
static unsigned char* fake(void)
{
    g_calls = 0;
    g_next = BASE;
    g_total = 0;
    g_short_by = 0;
    return (unsigned char*)(unsigned long)BASE;
}

#define OK 0
#define INVALID_PARAMETER ((NTSTATUS)0xC000000Du)
#define INVALID_HANDLE ((NTSTATUS)0xC0000008u)
#define UNSUCCESSFUL ((NTSTATUS)0xC0000001u)

int main(void)
{
    const DWORD big = (1u << 20) + 3u;
    W2A_EXPECT(duet32_random_fill(fake(), big) == 1);
    W2A_EXPECT(g_calls == 2 && g_total == big);
    W2A_EXPECT(BCryptGenRandom((HANDLE)0, fake(), big, 2) == OK);
    W2A_EXPECT(g_calls == 2 && g_total == big);
    W2A_EXPECT(BCryptGenRandom((HANDLE)0, fake(), 16, 2) == OK);
    W2A_EXPECT(g_calls == 1 && g_total == 16);

    unsigned char* p = fake();
    g_short_by = 1;
    W2A_EXPECT(BCryptGenRandom((HANDLE)0, p, 64, 2) == UNSUCCESSFUL);

    (void)fake();
    W2A_EXPECT(BCryptGenRandom((HANDLE)0, (UCHAR*)0, 32, 2) == INVALID_PARAMETER);
    W2A_EXPECT(BCryptGenRandom((HANDLE)0, fake(), 32, 0) == INVALID_HANDLE);
    W2A_EXPECT(BCryptGenRandom((HANDLE)0x1234, fake(), 32, 0) == INVALID_HANDLE);
    W2A_EXPECT(g_calls == 0);
    W2A_EXPECT(BCryptGenRandom((HANDLE)0, fake(), 0, 2) == OK);
    return w2a_finish("bcrypt32_genrandom");
}
