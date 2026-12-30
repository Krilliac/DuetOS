/* userland/libs/dwmapi/dwmapi.c: DwmGetWindowAttribute fills the output when it
 * answers S_OK and leaves it alone when it fails. It used to answer S_OK for
 * everything without a write. The window-rectangle call is a stand-in. */
#include "w2a_c_check.h"

static int dwm_window_rect(void* wnd, int rect[4])
{
    static const int kBounds[4] = {40, 60, 240, 180};
    if (wnd != (void*)0x51)
        return 0;
    memcpy(rect, kBounds, sizeof(kBounds));
    return 1;
}

#define DUETOS_DWMAPI_HOST_TEST 1
#define __declspec(x)
#include "../../userland/libs/dwmapi/dwmapi.c"
#undef __declspec

#define GET(wnd, attr, out, size) ((unsigned int)DwmGetWindowAttribute((void*)(wnd), (attr), (out), (size)))

int main(void)
{
    int r[5];
    memset(r, 0xA5, sizeof(r));
    const int mark = r[4];

    /* Failures: unknown window, short buffer, no buffer, an attribute without an answer. */
    W2A_EXPECT(GET(0x99, 9, r, 16) == 0x80070006u);
    W2A_EXPECT(GET(0x51, 9, r, 15) == 0x80070057u);
    W2A_EXPECT(GET(0x51, 9, 0, 16) == 0x80070057u);
    W2A_EXPECT(GET(0x51, 5, r, 16) == 0x80070057u);
    for (int i = 0; i < 5; ++i)
        W2A_EXPECT(r[i] == mark);

    W2A_EXPECT(GET(0x51, 9, r, 16) == 0u);
    W2A_EXPECT(r[0] == 40 && r[1] == 60 && r[2] == 240 && r[3] == 180 && r[4] == mark);
    W2A_EXPECT(GET(0x51, 14, r, 4) == 0u && r[0] == 0 && r[1] == 60);
    BOOL composition = 7;
    W2A_EXPECT(DwmIsCompositionEnabled(&composition) == 0 && composition == 0);
    return w2a_finish("gwa_dwm_attributes");
}
