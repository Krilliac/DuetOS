/* w2n E-B28: IDirect3DDevice9::GetDeviceCaps must write exactly
 * sizeof(D3DCAPS9) = 304 bytes with the fields at their SDK offsets
 * (MaxTextureWidth@88, VertexShaderVersion@196, MaxVertexShaderConst@200,
 * PixelShaderVersion@204). Includes the shipping d3d9.c verbatim; no syscall
 * is executed. */
#include "w2a_c_check.h"

#include <stdlib.h>

#define __declspec(x)
#include "../../userland/libs/d3d9/d3d9.c"
#undef __declspec

#define GUARD 256

static unsigned int rd(const unsigned char* p, int off)
{
    unsigned int v;
    memcpy(&v, p + off, 4);
    return v;
}

int main(void)
{
    unsigned char big[304 + GUARD];
    memset(big, 0xA5, sizeof(big));
    W2A_EXPECT(d9d_GetDeviceCaps(NULL, big) == DX_S_OK);
    for (int i = 304; i < 304 + GUARD; ++i)
        W2A_EXPECT(big[i] == 0xA5);

    unsigned char* c = (unsigned char*)malloc(304);
    memset(c, 0xCC, 304);
    W2A_EXPECT(d9d_GetDeviceCaps(NULL, c) == DX_S_OK);
    W2A_EXPECT(rd(c, 0) == 1);             /* DeviceType = HAL */
    W2A_EXPECT(rd(c, 4) == 0);             /* AdapterOrdinal */
    W2A_EXPECT(rd(c, 88) == 8192);         /* MaxTextureWidth */
    W2A_EXPECT(rd(c, 92) == 8192);         /* MaxTextureHeight */
    W2A_EXPECT(rd(c, 196) == 0xFFFE0200u); /* VertexShaderVersion */
    W2A_EXPECT(rd(c, 200) == 256);         /* MaxVertexShaderConst */
    W2A_EXPECT(rd(c, 204) == 0xFFFF0200u); /* PixelShaderVersion */
    W2A_EXPECT(rd(c, 300) == 0);           /* last member zeroed, not 0xCC */
    free(c);
    W2A_EXPECT(d9d_GetDeviceCaps(NULL, NULL) == DX_E_POINTER);
    return w2a_finish("w2n_d3d9");
}
