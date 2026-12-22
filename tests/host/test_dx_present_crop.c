/* A window narrower than its back buffer: SYS_GDI_BITBLT has no stride, so the
 * width it gets must be the width the rows really have. */
#include "dx_host_env.h"


static long long dx_host_vk(long long op, const long long args[4])
{
    (void)op;
    (void)args;
    return 0;
}

int main(void)
{
    DxBackBuffer* bb = dx_bb_create((HWND)(size_t)0x10, 64, 4);
    W2A_EXPECT(bb != NULL);
    for (DWORD y = 0; y < 4; ++y)
        for (DWORD x = 0; x < 64; ++x)
        {
            const DWORD px = (y << 16) | x;
            memcpy(bb->pixels + (y * 64u + x) * 4u, &px, 4);
        }

    g_host_client_w = 60;
    g_host_client_h = 4;
    W2A_EXPECT(dx_bb_present(bb) == 1);
    W2A_EXPECT(g_host_blit_h == 4);
    for (DWORD y = 0; y < 4; ++y)
        W2A_EXPECT(g_host_blit_px[y * (DWORD)g_host_blit_w] == ((y << 16) | 0u));

    /* The height crop only drops whole rows and stays. */
    g_host_client_h = 2;
    W2A_EXPECT(dx_bb_present(bb) == 1);
    W2A_EXPECT(g_host_blit_h == 2);

    /* A larger window never makes the blit read past the buffer. */
    g_host_client_w = 200;
    g_host_client_h = 200;
    W2A_EXPECT(dx_bb_present(bb) == 1);
    W2A_EXPECT(g_host_blit_w == 64 && g_host_blit_h == 4);
    dx_bb_destroy(bb);
    return w2a_finish("dx_present_crop");
}
