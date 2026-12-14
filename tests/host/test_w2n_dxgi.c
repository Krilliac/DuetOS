/* w2n E-B14 (dxgi half): IDXGISwapChain::GetDesc / GetFullscreenDesc must
 * write exactly sizeof(DXGI_SWAP_CHAIN_DESC) = 72 and sizeof(
 * DXGI_SWAP_CHAIN_FULLSCREEN_DESC) = 20 bytes at the SDK offsets. Includes the
 * shipping dxgi.c verbatim. Guard bytes after a correctly sized buffer detect
 * an overrun; an exact-size malloc makes ASan trap it too. No syscall is
 * executed: the swap chain is built by hand around a stack back buffer. */
#include "w2a_c_check.h"

#include <stdlib.h>

#define __declspec(x)
#include "../../userland/libs/dxgi/dxgi.c"
#undef __declspec

#define GUARD 64

static void check_swapchain_desc(void)
{
    DxBackBuffer bb;
    memset(&bb, 0, sizeof(bb));
    bb.width = 640;
    bb.height = 480;
    bb.hwnd = (HWND)(size_t)0x1234;
    IDXGISwapChainImpl sc;
    memset(&sc, 0, sizeof(sc));
    sc.bb = &bb;

    /* Guard-byte check on a buffer with slack. */
    unsigned char big[72 + GUARD];
    memset(big, 0xA5, sizeof(big));
    W2A_EXPECT(sc_GetDesc(&sc, big) == DX_S_OK);
    for (int i = 72; i < 72 + GUARD; ++i)
        W2A_EXPECT(big[i] == 0xA5);

    /* Exact-size heap buffer: ASan traps any byte past +72. */
    unsigned char* exact = (unsigned char*)malloc(72);
    memset(exact, 0xCC, 72);
    W2A_EXPECT(sc_GetDesc(&sc, exact) == DX_S_OK);
    unsigned int u;
    memcpy(&u, exact + 0, 4);
    W2A_EXPECT(u == 640); /* Width */
    memcpy(&u, exact + 4, 4);
    W2A_EXPECT(u == 480); /* Height */
    memcpy(&u, exact + 16, 4);
    W2A_EXPECT(u == 87); /* Format */
    memcpy(&u, exact + 28, 4);
    W2A_EXPECT(u == 1); /* SampleDesc.Count */
    memcpy(&u, exact + 36, 4);
    W2A_EXPECT(u == 0x20); /* BufferUsage */
    memcpy(&u, exact + 40, 4);
    W2A_EXPECT(u == 2); /* BufferCount */
    void* hw;
    memcpy(&hw, exact + 48, 8);
    W2A_EXPECT(hw == bb.hwnd); /* OutputWindow */
    memcpy(&u, exact + 56, 4);
    W2A_EXPECT(u == 1); /* Windowed */
    memcpy(&u, exact + 60, 4);
    W2A_EXPECT(u == 0); /* SwapEffect */
    memcpy(&u, exact + 64, 4);
    W2A_EXPECT(u == 0); /* Flags */
    free(exact);
}

static void check_fullscreen_desc(void)
{
    IDXGISwapChainImpl sc;
    memset(&sc, 0, sizeof(sc));

    unsigned char big[20 + GUARD];
    memset(big, 0xA5, sizeof(big));
    W2A_EXPECT(sc_GetFullscreenDesc(&sc, big) == DX_S_OK);
    for (int i = 20; i < 20 + GUARD; ++i)
        W2A_EXPECT(big[i] == 0xA5);

    unsigned char* exact = (unsigned char*)malloc(20);
    memset(exact, 0xCC, 20);
    W2A_EXPECT(sc_GetFullscreenDesc(&sc, exact) == DX_S_OK);
    unsigned int u;
    memcpy(&u, exact + 0, 4);
    W2A_EXPECT(u == 60); /* RefreshRate.Numerator */
    memcpy(&u, exact + 4, 4);
    W2A_EXPECT(u == 1); /* RefreshRate.Denominator */
    memcpy(&u, exact + 16, 4);
    W2A_EXPECT(u == 1); /* Windowed */
    free(exact);
}

static void check_adapter_flags(void)
{
    unsigned char d1[312 + GUARD], d2[320 + GUARD];
    memset(d1, 0xA5, sizeof(d1));
    memset(d2, 0xA5, sizeof(d2));
    W2A_EXPECT(ad_GetDesc1(NULL, d1) == DX_S_OK);
    W2A_EXPECT(ad_GetDesc2(NULL, d2) == DX_S_OK);
    unsigned int f;
    memcpy(&f, d1 + 304, 4);
    W2A_EXPECT(f == 0);
    memcpy(&f, d2 + 304, 4);
    W2A_EXPECT(f == 0);
    for (int i = 312; i < 312 + GUARD; ++i)
        W2A_EXPECT(d1[i] == 0xA5);
    for (int i = 320; i < 320 + GUARD; ++i)
        W2A_EXPECT(d2[i] == 0xA5);
}

int main(void)
{
    check_adapter_flags();
    check_swapchain_desc();
    check_fullscreen_desc();
    return w2a_finish("w2n_dxgi");
}
