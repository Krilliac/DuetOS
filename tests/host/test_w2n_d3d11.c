/* w2n E-B14 (d3d11 half): the D3D11 swap chain's GetDesc / GetFullscreenDesc
 * must write exactly 72 / 20 bytes (DXGI_SWAP_CHAIN_DESC /
 * DXGI_SWAP_CHAIN_FULLSCREEN_DESC). Includes the shipping d3d11.c verbatim;
 * the swap chain is built by hand so no int-0x80 syscall runs. */
#include "w2a_c_check.h"

#include <stdlib.h>

#define __declspec(x)
#include "../../userland/libs/d3d11/d3d11.c"
#undef __declspec

#define GUARD 64

int main(void)
{
    DxBackBuffer bb;
    memset(&bb, 0, sizeof(bb));
    bb.width = 800;
    bb.height = 600;
    bb.hwnd = (HWND)(size_t)0x4321;
    D3D11SwapChainImpl sc;
    memset(&sc, 0, sizeof(sc));
    sc.bb = &bb;

    unsigned char big[72 + GUARD];
    memset(big, 0xA5, sizeof(big));
    W2A_EXPECT(d3d11sc_GetDesc(&sc, big) == DX_S_OK);
    for (int i = 72; i < 72 + GUARD; ++i)
        W2A_EXPECT(big[i] == 0xA5);

    unsigned char* exact = (unsigned char*)malloc(72);
    memset(exact, 0xCC, 72);
    W2A_EXPECT(d3d11sc_GetDesc(&sc, exact) == DX_S_OK);
    unsigned int u;
    memcpy(&u, exact + 0, 4);
    W2A_EXPECT(u == 800);
    memcpy(&u, exact + 4, 4);
    W2A_EXPECT(u == 600);
    memcpy(&u, exact + 16, 4);
    W2A_EXPECT(u == 87);
    memcpy(&u, exact + 28, 4);
    W2A_EXPECT(u == 1);
    memcpy(&u, exact + 40, 4);
    W2A_EXPECT(u == 2);
    void* hw;
    memcpy(&hw, exact + 48, 8);
    W2A_EXPECT(hw == bb.hwnd);
    memcpy(&u, exact + 56, 4);
    W2A_EXPECT(u == 1);
    memcpy(&u, exact + 64, 4);
    W2A_EXPECT(u == 0);
    free(exact);

    unsigned char fbig[20 + GUARD];
    memset(fbig, 0xA5, sizeof(fbig));
    W2A_EXPECT(d3d11sc_GetFullscreenDesc(&sc, fbig) == DX_S_OK);
    for (int i = 20; i < 20 + GUARD; ++i)
        W2A_EXPECT(fbig[i] == 0xA5);
    unsigned char* fex = (unsigned char*)malloc(20);
    memset(fex, 0xCC, 20);
    W2A_EXPECT(d3d11sc_GetFullscreenDesc(&sc, fex) == DX_S_OK);
    memcpy(&u, fex + 16, 4);
    W2A_EXPECT(u == 1); /* Windowed */
    free(fex);
    unsigned char d1[312 + GUARD], d2[320 + GUARD];
    memset(d1, 0xA5, sizeof(d1));
    memset(d2, 0xA5, sizeof(d2));
    W2A_EXPECT(d11_dxgi_ad_GetDesc1(NULL, d1) == DX_S_OK);
    W2A_EXPECT(d11_dxgi_ad_GetDesc2(NULL, d2) == DX_S_OK);
    memcpy(&u, d1 + 304, 4);
    W2A_EXPECT(u == 0);
    memcpy(&u, d2 + 304, 4);
    W2A_EXPECT(u == 0);
    for (int i = 312; i < 312 + GUARD; ++i)
        W2A_EXPECT(d1[i] == 0xA5);
    for (int i = 320; i < 320 + GUARD; ++i)
        W2A_EXPECT(d2[i] == 0xA5);
    return w2a_finish("w2n_d3d11");
}
