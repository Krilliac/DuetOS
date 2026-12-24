/* gdi32 hands window DCs out as HWND | 0xDC00000000 but the kernel resolves
 * bare window handles: a blit or DrawTextW that forwards the tagged value is
 * refused, so double-buffered painting never reaches the window. Runs the
 * shipping gdi32.c and looks at the handles the kernel receives. */
#include "w2a_c_check.h"

#include "int80_shim.h"

#define __declspec(x)
#include "../../userland/libs/gdi32/gdi32.c"
#undef __declspec

#define TEST_HWND 0x10057ULL
#define TEST_WINDOW_DC ((HDC)(TEST_HWND | 0xDC00000000ULL))
#define TEST_MEM_DC ((HDC)0x01000003ULL)

static unsigned long long g_blit_dst;
static unsigned long long g_blit_src;
static unsigned long long g_text_dc;
static int g_blits;

long long duet_fake_int80_c(const struct duet_int80_regs* r)
{
    if (r->rax == SYS_GDI_BITBLT_DC || r->rax == SYS_GDI_STRETCH_BLT_DC)
    {
        const unsigned long long* args = (const unsigned long long*)r->rdi;
        g_blit_dst = args[0];
        g_blit_src = args[5];
        ++g_blits;
        return 1;
    }
    if (r->rax == SYS_GDI_DRAW_TEXT_W)
    {
        g_text_dc = r->rdi;
        return 8;
    }
    return 0;
}

int main(void)
{
    static const wchar_t16 kText[] = {'h', 'i', 0};
    RECT rc = {0, 0, 100, 20};

    W2A_EXPECT(BitBlt(TEST_WINDOW_DC, 1, 2, 30, 40, TEST_MEM_DC, 0, 0, 0x00CC0020u) == 1);
    W2A_EXPECT(g_blit_dst == TEST_HWND);
    W2A_EXPECT(g_blit_src == (unsigned long long)TEST_MEM_DC);

    W2A_EXPECT(StretchBlt(TEST_WINDOW_DC, 1, 2, 30, 40, TEST_MEM_DC, 0, 0, 15, 20, 0x00CC0020u) == 1);
    W2A_EXPECT(g_blit_dst == TEST_HWND);
    W2A_EXPECT(g_blit_src == (unsigned long long)TEST_MEM_DC);

    /* A memory DC is already the kernel's handle and stays untouched. */
    W2A_EXPECT(BitBlt(TEST_MEM_DC, 0, 0, 8, 8, TEST_MEM_DC, 0, 0, 0x00CC0020u) == 1);
    W2A_EXPECT(g_blit_dst == (unsigned long long)TEST_MEM_DC);
    W2A_EXPECT(g_blits == 3);

    W2A_EXPECT(DrawTextW(TEST_WINDOW_DC, kText, -1, &rc, 0) == 8);
    W2A_EXPECT(g_text_dc == TEST_HWND);
    return w2a_finish("gdi32_window_blit");
}
