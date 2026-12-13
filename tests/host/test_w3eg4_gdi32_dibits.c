/* w3e-g4 E-B64: GetDIBits(hdc, hbm, 0, 0, NULL, &bmi, DIB_RGB_COLORS) with
 * only biSize set (biBitCount == 0) is the standard "describe this bitmap"
 * query. gdi32 ran the full-header validator on it and returned 0, so
 * callers that size their buffer from the answer never got one. The query
 * now fills biWidth / biHeight / biPlanes / biBitCount / biCompression /
 * biSizeImage from the geometry recorded when the bitmap was created.
 * Includes the shipping gdi32.c with its five syscall helpers replaced by a
 * mock (DUETOS_GDI32_HOST_SYSCALLS). */
#include "w2a_c_check.h"

#include <stdlib.h>

static long long g_next_bitmap = 0x5000;
static long long mock_syscall(long n, long long a, long long b, long long c)
{
    (void)a;
    (void)b;
    (void)c;
    if (n == 107) /* SYS_GDI_CREATE_COMPAT_BITMAP */
        return g_next_bitmap++;
    if (n == 112) /* SYS_GDI_DELETE_OBJECT */
        return 1;
    return 0;
}
static long long gdi32_syscall1(long n, long long a)
{
    return mock_syscall(n, a, 0, 0);
}
static long long gdi32_syscall2(long n, long long a, long long b)
{
    return mock_syscall(n, a, b, 0);
}
static long long gdi32_syscall3(long n, long long a, long long b, long long c)
{
    return mock_syscall(n, a, b, c);
}
static long long gdi32_syscall4(long n, long long a, long long b, long long c, long long d)
{
    (void)d;
    return mock_syscall(n, a, b, c);
}
static long long gdi32_syscall6(long n, long long a, long long b, long long c, long long d, long long e, long long f)
{
    (void)d;
    (void)e;
    (void)f;
    return mock_syscall(n, a, b, c);
}

#define DUETOS_GDI32_HOST_SYSCALLS 1
#define __declspec(x)
#define asm __asm__ /* gdi32.c's inline-syscall leaves use the GNU keyword; the host build is -std=c11 */
#include "../../userland/libs/gdi32/gdi32.c"
#undef asm
#undef __declspec

static unsigned rd32(const unsigned char* p)
{
    unsigned v;
    memcpy(&v, p, 4);
    return v;
}

int main(void)
{
    HBITMAP bmp = CreateCompatibleBitmap((HDC)0, 7, 5);
    W2A_EXPECT(bmp != (HBITMAP)0);

    unsigned char bi[40 + 16];
    memset(bi, 0, sizeof(bi));
    bi[0] = 40; /* biSize only: the header query */
    memset(bi + 40, 0xA5, 16);
    W2A_EXPECT(GetDIBits((HDC)0, bmp, 0, 0, NULL, bi, 0) == 5);
    W2A_EXPECT(rd32(bi + 0) == 40u);
    W2A_EXPECT((int)rd32(bi + 4) == 7);
    W2A_EXPECT((int)rd32(bi + 8) == 5);
    W2A_EXPECT((rd32(bi + 12) & 0xFFFFu) == 1u); /* biPlanes */
    W2A_EXPECT((rd32(bi + 12) >> 16) == 32u);    /* biBitCount */
    W2A_EXPECT(rd32(bi + 16) == 0u);             /* BI_RGB */
    W2A_EXPECT(rd32(bi + 20) == 7u * 4u * 5u);   /* biSizeImage */
    for (int i = 40; i < 56; ++i)
        W2A_EXPECT(bi[i] == 0xA5); /* nothing written past the 40-byte header */

    /* A deleted bitmap is no longer described. */
    W2A_EXPECT(DeleteObject(bmp) == 1);
    memset(bi, 0, 40);
    bi[0] = 40;
    W2A_EXPECT(GetDIBits((HDC)0, bmp, 0, 0, NULL, bi, 0) == 0);

    /* A complete header with bits == NULL still reports the row count. */
    HBITMAP bmp2 = CreateCompatibleBitmap((HDC)0, 4, 3);
    memset(bi, 0, 40);
    bi[0] = 40;
    bi[4] = 4;
    bi[8] = 3;
    bi[12] = 1;
    bi[14] = 32;
    W2A_EXPECT(GetDIBits((HDC)0, bmp2, 0, 3, NULL, bi, 0) == 3);
    return w2a_finish("w3eg4_gdi32_dibits");
}
