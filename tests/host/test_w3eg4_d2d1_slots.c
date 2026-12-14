/* w3e-g4 E-B29: the ID2D1HwndRenderTarget vtable kept "v0 compatibility"
 * aliases at SDK slots that belong to other methods: DrawBitmap (26) ran
 * Clear, DrawText (27) ran BeginDraw, DrawTextLayout (28) ran EndDraw,
 * DrawGlyphRun (29) ran DrawText, SetAntialiasMode (32) ran GetSize (writing
 * floats through the mode value as a pointer), SetTags (38) ran a triangle
 * fill reading the tag as a pointer, and CheckWindowState (57) ran Resize.
 * Every slot must hold the method the SDK d2d1.h order puts there (checked
 * against the mingw-w64 d2d1.h vtable offsets). Includes the shipping
 * d2d1.c verbatim; only the vtable is inspected, no syscall runs. */
#include "w2a_c_check.h"

#include <stdlib.h>

#define __declspec(x)
#include "../../userland/libs/d2d1/d2d1.c"
#undef __declspec

int main(void)
{
    rt_init_vtbl_once();
    /* Canonical SDK slots. */
    W2A_EXPECT(g_rt_vtbl[8] == (void*)rt_CreateSolidColorBrush);
    W2A_EXPECT(g_rt_vtbl[17] == (void*)rt_FillRectangle);
    W2A_EXPECT(g_rt_vtbl[27] == (void*)rt_DrawText);
    W2A_EXPECT(g_rt_vtbl[30] == (void*)rt_SetTransform);
    W2A_EXPECT(g_rt_vtbl[31] == (void*)rt_GetTransform);
    W2A_EXPECT(g_rt_vtbl[47] == (void*)rt_Clear);
    W2A_EXPECT(g_rt_vtbl[48] == (void*)rt_BeginDraw);
    W2A_EXPECT(g_rt_vtbl[49] == (void*)rt_EndDraw);
    W2A_EXPECT(g_rt_vtbl[53] == (void*)rt_GetSize);
    W2A_EXPECT(g_rt_vtbl[58] == (void*)rt_HwndResize);
    W2A_EXPECT(g_rt_vtbl[59] == (void*)rt_GetHwnd);
    /* Slots whose SDK method is not implemented must be inert stubs, not
     * another method with a different signature. */
    const int inert[] = {26, 28, 29, 32, 38, 57};
    for (unsigned i = 0; i < sizeof(inert) / sizeof(inert[0]); ++i)
        W2A_EXPECT(g_rt_vtbl[inert[i]] == DX_HSTUB);
    return w2a_finish("w3eg4_d2d1_slots");
}
