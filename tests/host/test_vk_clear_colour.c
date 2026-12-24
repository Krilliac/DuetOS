/* vkCmdClearColorImage of vulkan-1.dll packs a colour like the Direct3D DLLs
 * do (dxr_unorm8 in dx_raster.h): the shipping source, of which only the
 * packing runs here. */
#include "w2a_c_check.h"

#define __declspec(x)
#include "../../userland/libs/vulkan_1/vulkan_1.c"
#undef __declspec

int main(void)
{
    unsigned wrong = 0;
    for (unsigned step = 0; step < 256u; ++step)
    {
        const float c = (float)step / 255.0f;
        const float col[4] = {c, c, c, c};
        const UINT32 got = dv_pack_clear_argb(col);
        if (got != step * 0x01010101u && wrong++ < 3u)
            printf("step %u: got %08x\n", step, got);
    }
    W2A_EXPECT(wrong == 0);
    const float quarters[4] = {0.25f, 0.5f, 0.75f, 0.1f}; /* 63.75, 127.5, 191.25, 25.5 */
    const UINT32 got = dv_pack_clear_argb(quarters);
    printf("quarters: %08x\n", got);
    W2A_EXPECT(got == 0x19407FBFu);
    const float outside[4] = {-1.0f, 2.0f, 1e30f, __builtin_nanf("")};
    W2A_EXPECT(dv_pack_clear_argb(outside) == 0x0000FFFFu);
    return w2a_finish("vk_clear_colour");
}
