/* g-win-draw: uxtheme.dll handed out a theme handle for every class while
 * IsAppThemed() said FALSE, and DrawThemeBackground / DrawThemeText answered
 * S_OK without painting, so a custom-drawn control that branches on
 * 'if (hTheme)' stayed blank. DwmGetWindowAttribute answered S_OK without
 * writing the output, so callers read their own stack garbage.
 * Includes both shipping DLL sources; the window-rectangle syscall of
 * dwmapi.c is replaced by a recorder (DUETOS_DWMAPI_HOST_TEST). */
#include "w2a_c_check.h"

static int g_rect_calls = 0;
static void* const kGoodWindow = (void*)0x51;

static int dwm_window_rect(void* wnd, int rect[4])
{
    ++g_rect_calls;
    if (wnd != kGoodWindow)
        return 0;
    rect[0] = 40;
    rect[1] = 50;
    rect[2] = 340;
    rect[3] = 250;
    return 1;
}

#define DUETOS_DWMAPI_HOST_TEST 1
#define __declspec(x)
#include "../../userland/libs/uxtheme/uxtheme.c"
#include "../../userland/libs/dwmapi/dwmapi.c"
#undef __declspec

#define HR32(call) ((unsigned int)(call))
#define HR_E_HANDLE 0x80070006u
#define HR_E_INVALIDARG 0x80070057u

static void theme_checks(void)
{
    static const wchar_t16 kButton[] = {'B', 'u', 't', 't', 'o', 'n', 0};
    const int rect[4] = {0, 0, 80, 24};
    W2A_EXPECT(IsAppThemed() == 0);
    W2A_EXPECT(IsThemeActive() == 0);
    /* Themes are off, so no class matches: the caller must take its classic path. */
    HANDLE theme = OpenThemeData(kGoodWindow, kButton);
    W2A_EXPECT(theme == (HANDLE)0);
    W2A_EXPECT(HR32(CloseThemeData(theme)) == HR_E_HANDLE);

    /* Nothing that paints or measures may claim success. */
    W2A_EXPECT(HR32(DrawThemeBackground(0, (HANDLE)1, 1, 1, rect, 0)) == HR_E_HANDLE);
    W2A_EXPECT(HR32(DrawThemeText(0, (HANDLE)1, 1, 1, kButton, 6, 0, 0, rect)) == HR_E_HANDLE);
    W2A_EXPECT(HR32(DrawThemeEdge(0, (HANDLE)1, 1, 1, rect, 0, 0, 0)) == HR_E_HANDLE);
    W2A_EXPECT(HR32(DrawThemeIcon(0, (HANDLE)1, 1, 1, rect, 0, 0)) == HR_E_HANDLE);
    unsigned char buf[128];
    memset(buf, 0xCC, sizeof(buf));
    W2A_EXPECT(HR32(GetThemeColor(0, 1, 1, 0, (DWORD*)buf)) == HR_E_HANDLE);
    W2A_EXPECT(HR32(GetThemeMargins(0, 0, 1, 1, 0, rect, buf)) == HR_E_HANDLE);
    W2A_EXPECT(HR32(GetThemeFont(0, 0, 1, 1, 0, buf)) == HR_E_HANDLE);
    W2A_EXPECT(HR32(GetThemeSysFont(0, 0, buf)) == HR_E_HANDLE);
    W2A_EXPECT(HR32(GetThemeMetric(0, 0, 1, 1, 0, (INT*)buf)) == HR_E_HANDLE);
    W2A_EXPECT(HR32(GetThemePartSize(0, 0, 1, 1, rect, 0, buf)) == HR_E_HANDLE);
    W2A_EXPECT(HR32(GetThemeBackgroundContentRect(0, 0, 1, 1, rect, buf)) == HR_E_HANDLE);
    W2A_EXPECT(HR32(GetThemeTextExtent(0, 0, 1, 1, kButton, 6, 0, rect, buf)) == HR_E_HANDLE);
    W2A_EXPECT(HR32(GetThemeInt(0, 1, 1, 0, (INT*)buf)) == HR_E_HANDLE);
    W2A_EXPECT(HR32(GetThemeBool(0, 1, 1, 0, (BOOL*)buf)) == HR_E_HANDLE);
    W2A_EXPECT(HR32(GetThemeRect(0, 1, 1, 0, buf)) == HR_E_HANDLE);
    /* The panel and window helpers that take no theme handle still succeed. */
    W2A_EXPECT(HR32(SetWindowTheme(kGoodWindow, 0, 0)) == 0u);
}

static void dwm_checks(void)
{
    unsigned int v = 0xCCCCCCCCu;
    W2A_EXPECT(HR32(DwmGetWindowAttribute(kGoodWindow, 14 /* CLOAKED */, &v, 4)) == 0u);
    W2A_EXPECT(v == 0u);
    v = 0xCCCCCCCCu;
    W2A_EXPECT(HR32(DwmGetWindowAttribute(kGoodWindow, 1 /* NCRENDERING_ENABLED */, &v, 4)) == 0u);
    W2A_EXPECT(v == 0u);

    int r[5] = {-1, -1, -1, -1, 0x5A5A5A5A};
    W2A_EXPECT(HR32(DwmGetWindowAttribute(kGoodWindow, 9 /* EXTENDED_FRAME_BOUNDS */, r, 16)) == 0u);
    W2A_EXPECT(r[0] == 40 && r[1] == 50 && r[2] == 340 && r[3] == 250);
    W2A_EXPECT(r[4] == 0x5A5A5A5A);
    W2A_EXPECT(g_rect_calls == 1);

    /* A dead window, a short buffer, no buffer and an unknown attribute all fail, and leave the output alone. */
    r[0] = -7;
    W2A_EXPECT(HR32(DwmGetWindowAttribute((HANDLE)0x99, 9, r, 16)) == HR_E_HANDLE);
    W2A_EXPECT(HR32(DwmGetWindowAttribute((HANDLE)0, 14, r, 4)) == HR_E_HANDLE);
    W2A_EXPECT(HR32(DwmGetWindowAttribute(kGoodWindow, 9, r, 8)) == HR_E_INVALIDARG);
    W2A_EXPECT(HR32(DwmGetWindowAttribute(kGoodWindow, 14, r, 2)) == HR_E_INVALIDARG);
    W2A_EXPECT(HR32(DwmGetWindowAttribute(kGoodWindow, 14, 0, 4)) == HR_E_INVALIDARG);
    W2A_EXPECT(HR32(DwmGetWindowAttribute(kGoodWindow, 20 /* USE_IMMERSIVE_DARK_MODE */, r, 4)) == HR_E_INVALIDARG);
    W2A_EXPECT(r[0] == -7);
}

int main(void)
{
    theme_checks();
    dwm_checks();
    return w2a_finish("gwd_theme_dwm");
}
