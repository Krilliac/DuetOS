// tests/host/test_user32_spi.cpp
//
// Hosted regression tests for userland/libs/user32/user32_spi_core.h: the
// SystemParametersInfo action set, the desktop-preference store behind it, the
// NONCLIENTMETRICS / ICONMETRICS / MINIMIZEDMETRICS / LOGFONT layouts (A and
// W) and the delta-encoded blob the store is persisted in (one registry value,
// capped at 256 bytes by the kernel registry). Used by SystemParametersInfoA/W
// in userland/libs/user32/user32.c and userland/libs/user32_32/user32_32_dlg.c.

#include "host_test_helper.h"

#include <cstdint>
#include <cstring>
#include <initializer_list>

#include "../../userland/libs/user32/user32_spi_core.h"

namespace
{

User32SpiEnv Env(unsigned ptr_size = 8)
{
    User32SpiEnv e{};
    e.screen_w = 1280;
    e.screen_h = 800;
    e.work_left = 0;
    e.work_top = 0;
    e.work_right = 1280;
    e.work_bottom = 764;
    e.ptr_size = ptr_size;
    return e;
}

void* AsValue(std::uintptr_t v)
{
    return reinterpret_cast<void*>(v);
}

std::uint32_t Rd32(const unsigned char* p)
{
    return user32_spi_rd32(p);
}

void test_scalars()
{
    User32Prefs p;
    user32_prefs_defaults(&p);
    const User32SpiEnv env = Env();
    int changed = -1;
    std::uint32_t out = 0xDEADBEEFu;

    // SPI_GETBEEP / SPI_SETBEEP.
    EXPECT_EQ(user32_spi_action(&p, &env, 0x0001u, 0u, &out, 0, &changed), 1);
    EXPECT_EQ(out, 1u);
    EXPECT_EQ(changed, 0);
    EXPECT_EQ(user32_spi_action(&p, &env, 0x0002u, 0u, nullptr, 0, &changed), 1);
    EXPECT_EQ(changed, 1);
    EXPECT_EQ(user32_spi_action(&p, &env, 0x0001u, 0u, &out, 0, &changed), 1);
    EXPECT_EQ(out, 0u);
    // A getter with no buffer fails instead of faulting.
    EXPECT_EQ(user32_spi_action(&p, &env, 0x0001u, 0u, nullptr, 0, &changed), 0);

    // SPI_GETWHEELSCROLLLINES default 3, set 5.
    EXPECT_EQ(user32_spi_action(&p, &env, 0x0068u, 0u, &out, 0, nullptr), 1);
    EXPECT_EQ(out, 3u);
    EXPECT_EQ(user32_spi_action(&p, &env, 0x0069u, 5u, nullptr, 0, nullptr), 1);
    EXPECT_EQ(user32_spi_action(&p, &env, 0x0068u, 0u, &out, 0, nullptr), 1);
    EXPECT_EQ(out, 5u);

    // Range checks: keyboard speed is 0..31, keyboard delay 0..3.
    EXPECT_EQ(user32_spi_action(&p, &env, 0x000Bu, 32u, nullptr, 0, &changed), 0);
    EXPECT_EQ(changed, 0);
    EXPECT_EQ(user32_spi_action(&p, &env, 0x000Bu, 20u, nullptr, 0, &changed), 1);
    EXPECT_EQ(user32_spi_action(&p, &env, 0x000Au, 0u, &out, 0, nullptr), 1);
    EXPECT_EQ(out, 20u);
    EXPECT_EQ(user32_spi_action(&p, &env, 0x0017u, 4u, nullptr, 0, nullptr), 0);

    // SPI_SETMOUSESPEED takes its value in pvParam, 1..20.
    EXPECT_EQ(user32_spi_action(&p, &env, 0x0070u, 0u, &out, 0, nullptr), 1);
    EXPECT_EQ(out, 10u);
    EXPECT_EQ(user32_spi_action(&p, &env, 0x0071u, 0u, AsValue(15), 0, &changed), 1);
    EXPECT_EQ(user32_spi_action(&p, &env, 0x0070u, 0u, &out, 0, nullptr), 1);
    EXPECT_EQ(out, 15u);
    EXPECT_EQ(user32_spi_action(&p, &env, 0x0071u, 0u, AsValue(0), 0, nullptr), 0);
    EXPECT_EQ(user32_spi_action(&p, &env, 0x0071u, 0u, AsValue(21), 0, nullptr), 0);

    // SPI_SETDRAGFULLWINDOWS (0x25) / SPI_GETDRAGFULLWINDOWS (0x26): set < get numerically.
    EXPECT_EQ(user32_spi_action(&p, &env, 0x0025u, 0u, nullptr, 0, nullptr), 1);
    EXPECT_EQ(user32_spi_action(&p, &env, 0x0026u, 0u, &out, 0, nullptr), 1);
    EXPECT_EQ(out, 0u);

    // SPI_SETDOUBLECLICKTIME: stored for GetDoubleClickTime; 0 restores the default.
    EXPECT_EQ(user32_spi_action(&p, &env, 0x0020u, 250u, nullptr, 0, nullptr), 1);
    EXPECT_EQ(p.vals[USER32_PREF_DOUBLE_CLICK_TIME], 250);
    EXPECT_EQ(user32_spi_action(&p, &env, 0x0020u, 0u, nullptr, 0, nullptr), 1);
    EXPECT_EQ(p.vals[USER32_PREF_DOUBLE_CLICK_TIME], 500);
    EXPECT_EQ(user32_spi_action(&p, &env, 0x0020u, 5001u, nullptr, 0, nullptr), 0);

    // SPI_GETMOUSE / SPI_SETMOUSE: three ints.
    std::uint32_t m[3] = {0, 0, 0};
    EXPECT_EQ(user32_spi_action(&p, &env, 0x0003u, 0u, m, 0, nullptr), 1);
    EXPECT_EQ(m[0], 6u);
    EXPECT_EQ(m[1], 10u);
    EXPECT_EQ(m[2], 1u);
    m[2] = 2;
    EXPECT_EQ(user32_spi_action(&p, &env, 0x0004u, 0u, m, 0, &changed), 1);
    EXPECT_EQ(p.mouse[2], 2);

    // SPI_ICONHORIZONTALSPACING: get when pvParam is given, else set (min 32).
    EXPECT_EQ(user32_spi_action(&p, &env, 0x000Du, 0u, &out, 0, nullptr), 1);
    EXPECT_EQ(out, 75u);
    EXPECT_EQ(user32_spi_action(&p, &env, 0x000Du, 10u, nullptr, 0, nullptr), 1);
    EXPECT_EQ(p.vals[USER32_PREF_ICON_HORZ_SPACING], 32);

    // Unknown and unsupported actions report FALSE and touch nothing.
    out = 0x12345678u;
    EXPECT_EQ(user32_spi_action(&p, &env, 0x0000u, 0u, &out, 0, &changed), 0);
    EXPECT_EQ(user32_spi_action(&p, &env, 0x7777u, 0u, &out, 0, &changed), 0);
    EXPECT_EQ(user32_spi_action(&p, &env, 0x002Fu, 0u, &out, 0, &changed), 0); // SPI_SETWORKAREA
    EXPECT_EQ(user32_spi_action(&p, &env, 0x0043u, 0u, &out, 0, &changed), 0); // SPI_SETHIGHCONTRAST
    EXPECT_EQ(user32_spi_action(&p, &env, 0x0015u, 0u, &out, 0, &changed), 0); // SPI_SETDESKPATTERN
    EXPECT_EQ(out, 0x12345678u);
    EXPECT_EQ(changed, 0);
    EXPECT_EQ(user32_spi_action(nullptr, &env, 0x0001u, 0u, &out, 0, nullptr), 0);
    EXPECT_EQ(user32_spi_action(&p, nullptr, 0x0001u, 0u, &out, 0, nullptr), 0);
}

void test_ui_ranges()
{
    User32Prefs p;
    user32_prefs_defaults(&p);
    const User32SpiEnv env = Env();
    std::uint32_t out = 9;
    int changed = 0;

    // SPI_GETKEYBOARDCUES (0x100A) defaults on; SPI_SETKEYBOARDCUES passes FALSE in pvParam.
    EXPECT_EQ(user32_spi_action(&p, &env, 0x100Au, 0u, &out, 0, nullptr), 1);
    EXPECT_EQ(out, 1u);
    EXPECT_EQ(user32_spi_action(&p, &env, 0x100Bu, 0u, AsValue(0), 0, &changed), 1);
    EXPECT_EQ(changed, 1);
    EXPECT_EQ(user32_spi_action(&p, &env, 0x100Au, 0u, &out, 0, nullptr), 1);
    EXPECT_EQ(out, 0u);
    // Neighbouring booleans are independent.
    EXPECT_EQ(user32_spi_action(&p, &env, 0x1008u, 0u, &out, 0, nullptr), 1); // GRADIENTCAPTIONS
    EXPECT_EQ(out, 1u);
    EXPECT_EQ(user32_spi_action(&p, &env, 0x1000u, 0u, &out, 0, nullptr), 1); // ACTIVEWINDOWTRACKING
    EXPECT_EQ(out, 0u);
    // SPI_GETCLEARTYPE (0x1048) lives in the second mask word.
    EXPECT_EQ(user32_spi_action(&p, &env, 0x1048u, 0u, &out, 0, nullptr), 1);
    EXPECT_EQ(out, 1u);
    EXPECT_EQ(user32_spi_action(&p, &env, 0x1049u, 0u, AsValue(0), 0, nullptr), 1);
    EXPECT_EQ(user32_spi_action(&p, &env, 0x1048u, 0u, &out, 0, nullptr), 1);
    EXPECT_EQ(out, 0u);
    EXPECT_EQ(user32_spi_action(&p, &env, 0x1042u, 0u, &out, 0, nullptr), 1); // CLIENTAREAANIMATION untouched
    EXPECT_EQ(out, 1u);
    // Holes in the 0x1000 block are not settings.
    EXPECT_EQ(user32_spi_action(&p, &env, 0x1010u, 0u, &out, 0, nullptr), 0);
    EXPECT_EQ(user32_spi_action(&p, &env, 0x1030u, 0u, &out, 0, nullptr), 0);
    EXPECT_EQ(user32_spi_action(&p, &env, 0x1044u, 0u, &out, 0, nullptr), 0);
    EXPECT_EQ(user32_spi_action(&p, &env, 0x104Cu, 0u, &out, 0, nullptr), 0);

    // 0x2000 block: DWORDs, set through pvParam.
    EXPECT_EQ(user32_spi_action(&p, &env, 0x2000u, 0u, &out, 0, nullptr), 1); // FOREGROUNDLOCKTIMEOUT
    EXPECT_EQ(out, 200000u);
    EXPECT_EQ(user32_spi_action(&p, &env, 0x2006u, 0u, &out, 0, nullptr), 1); // CARETWIDTH
    EXPECT_EQ(out, 1u);
    EXPECT_EQ(user32_spi_action(&p, &env, 0x2007u, 0u, AsValue(3), 0, &changed), 1);
    EXPECT_EQ(user32_spi_action(&p, &env, 0x2006u, 0u, &out, 0, nullptr), 1);
    EXPECT_EQ(out, 3u);
    EXPECT_EQ(user32_spi_action(&p, &env, 0x200Au, 0u, &out, 0, nullptr), 1); // FONTSMOOTHINGTYPE
    EXPECT_EQ(out, 2u);
    EXPECT_EQ(user32_spi_action(&p, &env, 0x2018u, 0u, &out, 0, nullptr), 0); // past the block
    EXPECT_EQ(user32_spi_action(&p, &env, 0x2006u, 0u, nullptr, 0, nullptr), 0);
}

void test_work_area_and_misc()
{
    User32Prefs p;
    user32_prefs_defaults(&p);
    const User32SpiEnv env = Env();
    std::int32_t rc[4] = {-1, -1, -1, -1};
    EXPECT_EQ(user32_spi_action(&p, &env, 0x0030u, 0u, rc, 0, nullptr), 1);
    EXPECT_EQ(rc[0], 0);
    EXPECT_EQ(rc[1], 0);
    EXPECT_EQ(rc[2], 1280);
    EXPECT_EQ(rc[3], 764); // the compositor's taskbar strip is excluded
    EXPECT_EQ(user32_spi_action(&p, &env, 0x0030u, 0u, nullptr, 0, nullptr), 0);

    // Wallpaper: there is no bitmap wallpaper. GET reports "", removing succeeds, setting fails.
    char path[8] = "zzzzzzz";
    EXPECT_EQ(user32_spi_action(&p, &env, 0x0073u, 8u, path, 0, nullptr), 1);
    EXPECT_EQ(path[0], '\0');
    EXPECT_EQ(path[1], 'z');
    unsigned short wpath[4] = {0x7A7A, 0x7A7A, 0x7A7A, 0};
    EXPECT_EQ(user32_spi_action(&p, &env, 0x0073u, 4u, wpath, 1, nullptr), 1);
    EXPECT_EQ(wpath[0], 0);
    EXPECT_EQ(user32_spi_action(&p, &env, 0x0073u, 0u, path, 0, nullptr), 0);
    char bmp[] = "C:\\w.bmp";
    int changed = 0;
    EXPECT_EQ(user32_spi_action(&p, &env, 0x0014u, 0u, bmp, 0, &changed), 0);
    EXPECT_EQ(changed, 0);
    char empty[] = "";
    EXPECT_EQ(user32_spi_action(&p, &env, 0x0014u, 0u, empty, 0, nullptr), 1);
    EXPECT_EQ(user32_spi_action(&p, &env, 0x0014u, 0u, nullptr, 0, nullptr), 1);
    const unsigned short wname[] = {'a', 0};
    EXPECT_EQ(user32_spi_action(&p, &env, 0x0014u, 0u, const_cast<unsigned short*>(wname), 1, nullptr), 0);

    // SPI_GETDEFAULTINPUTLANG writes a pointer-sized HKL in the caller's ABI.
    unsigned char hkl[12];
    std::memset(hkl, 0xAA, sizeof(hkl));
    EXPECT_EQ(user32_spi_action(&p, &env, 0x0059u, 0u, hkl, 0, nullptr), 1);
    EXPECT_EQ(Rd32(hkl), 0x04090409u);
    EXPECT_EQ(Rd32(hkl + 4), 0u);
    EXPECT_EQ(hkl[8], 0xAA);
    const User32SpiEnv env32 = Env(4);
    std::memset(hkl, 0xAA, sizeof(hkl));
    EXPECT_EQ(user32_spi_action(&p, &env32, 0x0059u, 0u, hkl, 0, nullptr), 1);
    EXPECT_EQ(Rd32(hkl), 0x04090409u);
    EXPECT_EQ(hkl[4], 0xAA); // a 32-bit caller's HKL is 4 bytes: nothing past it is touched

    // HIGHCONTRAST: cbSize depends on the caller's pointer size.
    unsigned char hc[20];
    std::memset(hc, 0xAA, sizeof(hc));
    user32_spi_wr32(hc, 16u);
    EXPECT_EQ(user32_spi_action(&p, &env, 0x0042u, 16u, hc, 0, nullptr), 1);
    EXPECT_EQ(Rd32(hc + 4), 0x2u);
    EXPECT_EQ(Rd32(hc + 8), 0u);
    EXPECT_EQ(Rd32(hc + 12), 0u);
    EXPECT_EQ(hc[16], 0xAA);
    EXPECT_EQ(user32_spi_action(&p, &env32, 0x0042u, 16u, hc, 0, nullptr), 0); // 16 is wrong for i386
    user32_spi_wr32(hc, 12u);
    EXPECT_EQ(user32_spi_action(&p, &env32, 0x0042u, 12u, hc, 0, nullptr), 1);

    // Screen saver is never running; ANIMATIONINFO and STICKYKEYS need an exact cbSize.
    std::uint32_t out = 7;
    EXPECT_EQ(user32_spi_action(&p, &env, 0x0072u, 0u, &out, 0, nullptr), 1);
    EXPECT_EQ(out, 0u);
    std::uint32_t anim[2] = {8, 77};
    EXPECT_EQ(user32_spi_action(&p, &env, 0x0048u, 8u, anim, 0, nullptr), 1);
    EXPECT_EQ(anim[1], 1u);
    anim[0] = 4;
    anim[1] = 77;
    EXPECT_EQ(user32_spi_action(&p, &env, 0x0048u, 8u, anim, 0, nullptr), 0);
    EXPECT_EQ(anim[1], 77u);
    std::uint32_t sticky[2] = {8, 0};
    EXPECT_EQ(user32_spi_action(&p, &env, 0x003Au, 8u, sticky, 0, nullptr), 1);
    EXPECT_EQ(sticky[1] & 1u, 0u);       // SKF_STICKYKEYSON clear
    EXPECT_TRUE((sticky[1] & 2u) != 0u); // SKF_AVAILABLE
    sticky[1] |= 1u;
    EXPECT_EQ(user32_spi_action(&p, &env, 0x003Bu, 8u, sticky, 0, &changed), 1);
    EXPECT_EQ(changed, 1);
    std::uint32_t filter[6] = {24, 0, 9, 9, 9, 9};
    EXPECT_EQ(user32_spi_action(&p, &env, 0x0032u, 24u, filter, 0, nullptr), 1);
    EXPECT_EQ(filter[2], 0u);
    EXPECT_EQ(filter[5], 0u);
    std::uint32_t mm[5] = {20, 9, 9, 9, 9};
    EXPECT_EQ(user32_spi_action(&p, &env, 0x002Bu, 20u, mm, 0, nullptr), 1);
    EXPECT_EQ(mm[1], 154u);
    EXPECT_EQ(mm[4], 8u);
    mm[0] = 16;
    EXPECT_EQ(user32_spi_action(&p, &env, 0x002Bu, 16u, mm, 0, nullptr), 0);
}

void test_logfont_and_metrics()
{
    User32Prefs p;
    user32_prefs_defaults(&p);
    const User32SpiEnv env = Env();

    // The real Win32 sizes: LOGFONTA 60, LOGFONTW 92; NONCLIENTMETRICSA 340 / 344,
    // NONCLIENTMETRICSW 500 / 504; ICONMETRICSA 76, ICONMETRICSW 108.
    EXPECT_EQ(user32_spi_logfont_size(0), 60u);
    EXPECT_EQ(user32_spi_logfont_size(1), 92u);
    EXPECT_EQ(user32_spi_ncm_size(0, 0), 340u);
    EXPECT_EQ(user32_spi_ncm_size(0, 1), 344u);
    EXPECT_EQ(user32_spi_ncm_size(1, 0), 500u);
    EXPECT_EQ(user32_spi_ncm_size(1, 1), 504u);

    // SPI_GETICONTITLELOGFONT (A): uiParam must be sizeof(LOGFONTA).
    unsigned char lf[96];
    std::memset(lf, 0xAA, sizeof(lf));
    EXPECT_EQ(user32_spi_action(&p, &env, 0x001Fu, 60u, lf, 0, nullptr), 1);
    EXPECT_EQ(static_cast<std::int32_t>(Rd32(lf + 0)), -12); // lfHeight
    EXPECT_EQ(Rd32(lf + 4), 0u);                             // lfWidth
    EXPECT_EQ(Rd32(lf + 16), 400u);                          // lfWeight
    EXPECT_EQ(lf[20], 0);                                    // lfItalic
    EXPECT_EQ(lf[23], 1);                                    // DEFAULT_CHARSET
    EXPECT_EQ(std::memcmp(lf + 28, "Segoe UI", 9), 0);
    EXPECT_EQ(lf[28 + 31], 0);                                               // the whole face array is initialized
    EXPECT_EQ(lf[60], 0xAA);                                                 // nothing past the structure
    EXPECT_EQ(user32_spi_action(&p, &env, 0x001Fu, 92u, lf, 0, nullptr), 0); // W size on the A entry
    EXPECT_EQ(user32_spi_action(&p, &env, 0x001Fu, 0u, lf, 0, nullptr), 0);
    // W: UTF-16 face at offset 28.
    std::memset(lf, 0xAA, sizeof(lf));
    EXPECT_EQ(user32_spi_action(&p, &env, 0x001Fu, 92u, lf, 1, nullptr), 1);
    EXPECT_EQ(lf[28], 'S');
    EXPECT_EQ(lf[29], 0);
    EXPECT_EQ(lf[30], 'e');
    EXPECT_EQ(lf[28 + 16], 0);
    EXPECT_EQ(lf[91], 0);
    EXPECT_EQ(lf[92], 0xAA);

    // SPI_SETICONTITLELOGFONT round trip.
    unsigned char in[60];
    std::memset(in, 0, sizeof(in));
    user32_spi_wr32(in + 0, static_cast<unsigned>(-16));
    user32_spi_wr32(in + 16, 700u);
    in[20] = 1;
    in[23] = 0;
    std::memcpy(in + 28, "Tahoma", 7);
    int changed = 0;
    EXPECT_EQ(user32_spi_action(&p, &env, 0x0022u, 60u, in, 0, &changed), 1);
    EXPECT_EQ(changed, 1);
    EXPECT_EQ(p.fonts[USER32_PREF_FONT_ICON_TITLE].height, -16);
    EXPECT_EQ(p.fonts[USER32_PREF_FONT_ICON_TITLE].weight, 700);
    EXPECT_EQ(p.fonts[USER32_PREF_FONT_ICON_TITLE].italic, 1);
    EXPECT_STREQ(p.fonts[USER32_PREF_FONT_ICON_TITLE].face, "Tahoma");

    // NONCLIENTMETRICSA, both accepted sizes; a wrong cbSize writes nothing.
    unsigned char ncm[512];
    for (unsigned cb : {340u, 344u})
    {
        std::memset(ncm, 0xAA, sizeof(ncm));
        user32_spi_wr32(ncm, cb);
        EXPECT_EQ(user32_spi_action(&p, &env, 0x0029u, cb, ncm, 0, nullptr), 1);
        EXPECT_EQ(Rd32(ncm + 4), 1u);                              // iBorderWidth
        EXPECT_EQ(Rd32(ncm + 8), 17u);                             // iScrollWidth
        EXPECT_EQ(Rd32(ncm + 16), 22u);                            // iCaptionWidth
        EXPECT_EQ(Rd32(ncm + 20), 22u);                            // iCaptionHeight: the compositor's title bar
        EXPECT_EQ(static_cast<std::int32_t>(Rd32(ncm + 24)), -12); // lfCaptionFont.lfHeight
        EXPECT_EQ(std::memcmp(ncm + 24 + 28, "Segoe UI", 9), 0);
        EXPECT_EQ(Rd32(ncm + 84), 17u);                           // iSmCaptionWidth
        EXPECT_EQ(Rd32(ncm + 152), 19u);                          // iMenuWidth
        EXPECT_EQ(Rd32(ncm + 156), 19u);                          // iMenuHeight
        EXPECT_EQ(std::memcmp(ncm + 280 + 28, "Segoe UI", 9), 0); // lfMessageFont
        if (cb == 344u)
            EXPECT_EQ(Rd32(ncm + 340), 4u); // iPaddedBorderWidth
        EXPECT_EQ(ncm[cb], 0xAA);
    }
    std::memset(ncm, 0xAA, sizeof(ncm));
    user32_spi_wr32(ncm, 341u);
    EXPECT_EQ(user32_spi_action(&p, &env, 0x0029u, 341u, ncm, 0, nullptr), 0);
    EXPECT_EQ(ncm[4], 0xAA);
    user32_spi_wr32(ncm, 0u); // an uninitialized cbSize is the classic caller bug
    EXPECT_EQ(user32_spi_action(&p, &env, 0x0029u, 0u, ncm, 0, nullptr), 0);
    // W layout.
    std::memset(ncm, 0xAA, sizeof(ncm));
    user32_spi_wr32(ncm, 504u);
    EXPECT_EQ(user32_spi_action(&p, &env, 0x0029u, 504u, ncm, 1, nullptr), 1);
    EXPECT_EQ(Rd32(ncm + 116), 17u); // iSmCaptionWidth after a 92-byte LOGFONTW
    EXPECT_EQ(Rd32(ncm + 216), 19u); // iMenuWidth
    EXPECT_EQ(ncm[408 + 28], 'S');   // lfMessageFont.lfFaceName[0]
    EXPECT_EQ(ncm[408 + 29], 0);
    EXPECT_EQ(Rd32(ncm + 500), 4u);
    EXPECT_EQ(ncm[504], 0xAA);
    EXPECT_EQ(user32_spi_action(&p, &env, 0x0029u, 504u, ncm, 0, nullptr), 0); // W size through the A entry

    // SPI_SETNONCLIENTMETRICS: change the menu font and height, read it back.
    std::memset(ncm, 0, sizeof(ncm));
    user32_spi_wr32(ncm, 344u);
    EXPECT_EQ(user32_spi_action(&p, &env, 0x0029u, 344u, ncm, 0, nullptr), 1);
    user32_spi_wr32(ncm + 156, 25u);
    std::memcpy(ncm + 160 + 28, "Verdana\0", 8);
    user32_spi_wr32(ncm + 160, static_cast<unsigned>(-14));
    EXPECT_EQ(user32_spi_action(&p, &env, 0x002Au, 344u, ncm, 0, &changed), 1);
    EXPECT_EQ(p.vals[USER32_PREF_NC_MENU_HEIGHT], 25);
    EXPECT_STREQ(p.fonts[USER32_PREF_FONT_MENU].face, "Verdana");
    EXPECT_EQ(p.fonts[USER32_PREF_FONT_MENU].height, -14);
    EXPECT_STREQ(p.fonts[USER32_PREF_FONT_CAPTION].face, "Segoe UI");
    // Out-of-range metrics are clamped, not stored raw.
    user32_spi_wr32(ncm + 4, 100000u);
    EXPECT_EQ(user32_spi_action(&p, &env, 0x002Au, 344u, ncm, 0, nullptr), 1);
    EXPECT_EQ(p.vals[USER32_PREF_BORDER], 50);

    // ICONMETRICS.
    unsigned char im[112];
    std::memset(im, 0xAA, sizeof(im));
    user32_spi_wr32(im, 76u);
    EXPECT_EQ(user32_spi_action(&p, &env, 0x002Du, 76u, im, 0, nullptr), 1);
    EXPECT_EQ(Rd32(im + 4), 75u);
    EXPECT_EQ(Rd32(im + 8), 75u);
    EXPECT_EQ(Rd32(im + 12), 1u);
    EXPECT_EQ(std::memcmp(im + 16 + 28, "Tahoma", 7), 0); // the icon-title font set above
    EXPECT_EQ(im[76], 0xAA);
    user32_spi_wr32(im, 108u);
    EXPECT_EQ(user32_spi_action(&p, &env, 0x002Du, 108u, im, 1, nullptr), 1);
    EXPECT_EQ(user32_spi_action(&p, &env, 0x002Du, 108u, im, 0, nullptr), 0);
}

void test_persistence()
{
    User32Prefs p;
    user32_prefs_defaults(&p);
    const User32SpiEnv env = Env();
    unsigned char blob[USER32_PREFS_BLOB_MAX];
    unsigned dropped = 99;

    // An untouched store serializes to just the header.
    unsigned n = user32_prefs_serialize(&p, blob, sizeof(blob), &dropped);
    EXPECT_EQ(n, 4u);
    EXPECT_EQ(dropped, 0u);
    EXPECT_EQ(blob[0], 'D');
    EXPECT_EQ(blob[1], 'P');
    EXPECT_EQ(blob[2], USER32_PREFS_BLOB_VERSION);

    // Change one of each kind of setting.
    EXPECT_EQ(user32_spi_action(&p, &env, 0x0069u, 7u, nullptr, 0, nullptr), 1);         // wheel lines
    EXPECT_EQ(user32_spi_action(&p, &env, 0x100Bu, 0u, AsValue(0), 0, nullptr), 1);      // keyboard cues off
    EXPECT_EQ(user32_spi_action(&p, &env, 0x1049u, 0u, AsValue(0), 0, nullptr), 1);      // ClearType off
    EXPECT_EQ(user32_spi_action(&p, &env, 0x2001u, 0u, AsValue(123456), 0, nullptr), 1); // fg lock timeout
    std::uint32_t m[3] = {1, 2, 3};
    EXPECT_EQ(user32_spi_action(&p, &env, 0x0004u, 0u, m, 0, nullptr), 1);
    unsigned char lf[60];
    std::memset(lf, 0, sizeof(lf));
    user32_spi_wr32(lf, static_cast<unsigned>(-20));
    user32_spi_wr32(lf + 16, 700u);
    lf[20] = 1;
    lf[23] = 204;
    std::memcpy(lf + 28, "Courier New", 12);
    EXPECT_EQ(user32_spi_action(&p, &env, 0x0022u, 60u, lf, 0, nullptr), 1);

    n = user32_prefs_serialize(&p, blob, sizeof(blob), &dropped);
    EXPECT_EQ(dropped, 0u);
    EXPECT_TRUE(n > 4u);
    EXPECT_TRUE(n <= USER32_PREFS_BLOB_MAX);
    // 4 header + 3 x (2+4) scalar/dword/bool... exact size: wheel(6) + dword(6) + 2 bool words(12) + mouse(14) + font(2+6+11).
    EXPECT_EQ(n, 4u + 6u + 6u + 12u + 14u + 19u);

    User32Prefs q;
    std::memset(&q, 0x5A, sizeof(q));
    EXPECT_EQ(user32_prefs_deserialize(&q, blob, n), 1);
    EXPECT_EQ(q.vals[USER32_PREF_WHEEL_SCROLL_LINES], 7);
    EXPECT_EQ(q.vals[USER32_PREF_BEEP], 1); // untouched settings come back as defaults
    EXPECT_EQ(q.ui_dwords[0], 123456u);
    EXPECT_EQ(q.mouse[0], 1);
    EXPECT_EQ(q.mouse[2], 3);
    EXPECT_EQ(q.ui_bools[0], p.ui_bools[0]);
    EXPECT_EQ(q.ui_bools[1], p.ui_bools[1]);
    EXPECT_EQ(q.fonts[USER32_PREF_FONT_ICON_TITLE].height, -20);
    EXPECT_EQ(q.fonts[USER32_PREF_FONT_ICON_TITLE].weight, 700);
    EXPECT_EQ(q.fonts[USER32_PREF_FONT_ICON_TITLE].italic, 1);
    EXPECT_EQ(q.fonts[USER32_PREF_FONT_ICON_TITLE].charset, 204);
    EXPECT_STREQ(q.fonts[USER32_PREF_FONT_ICON_TITLE].face, "Courier New");
    EXPECT_STREQ(q.fonts[USER32_PREF_FONT_MENU].face, "Segoe UI");
    // The whole store round-trips, not just the fields spot-checked above.
    unsigned char blob2[USER32_PREFS_BLOB_MAX];
    const unsigned n2 = user32_prefs_serialize(&q, blob2, sizeof(blob2), nullptr);
    EXPECT_EQ(n2, n);
    EXPECT_EQ(std::memcmp(blob, blob2, n), 0);

    // Not a prefs blob: defaults, and the caller is told.
    const unsigned char junk[] = {'X', 'Y', 1, 0, 0, 4, 1, 2, 3, 4};
    EXPECT_EQ(user32_prefs_deserialize(&q, junk, sizeof(junk)), 0);
    EXPECT_EQ(q.vals[USER32_PREF_WHEEL_SCROLL_LINES], 3);
    EXPECT_EQ(user32_prefs_deserialize(&q, nullptr, 0u), 0);
    const unsigned char wrong_version[] = {'D', 'P', 2, 0};
    EXPECT_EQ(user32_prefs_deserialize(&q, wrong_version, sizeof(wrong_version)), 0);

    // Hostile records: out-of-range value, wrong length, unknown tag, record running off the end.
    const unsigned char hostile[] = {
        'D',  'P', 1,  0, 0x02, 4, 0xFF, 0xFF, 0, 0, // keyboard speed 65535: out of range, ignored
        0x00, 2,   0,  0,                            // beep with a 2-byte payload: ignored
        0x7E, 4,   1,  2, 3,    4,                   // unknown tag: skipped
        0x1B, 4,   20, 0, 0,    0,                   // mouse speed 20: accepted (walk continued past the bad ones)
        0xB5, 40,  0,  0,                            // font record claiming 40 bytes with 2 left: ends the walk
    };
    EXPECT_EQ(user32_prefs_deserialize(&q, hostile, sizeof(hostile)), 1);
    EXPECT_EQ(q.vals[USER32_PREF_KEYBOARD_SPEED], 31);
    EXPECT_EQ(q.vals[USER32_PREF_BEEP], 1);
    EXPECT_EQ(q.vals[USER32_PREF_MOUSE_SPEED], 20);
    EXPECT_STREQ(q.fonts[USER32_PREF_FONT_ICON_TITLE].face, "Segoe UI");
    EXPECT_EQ(static_cast<int>(USER32_PREF_MOUSE_SPEED), 0x1B); // the tag used above

    // A crowded store drops whole records instead of truncating one.
    User32Prefs big;
    user32_prefs_defaults(&big);
    for (unsigned i = 0; i < static_cast<unsigned>(USER32_PREF_VAL_COUNT); ++i)
        big.vals[i] += 1;
    for (unsigned i = 0; i < static_cast<unsigned>(USER32_PREF_FONT_COUNT); ++i)
        user32_spi_set_face(&big.fonts[i], "A Rather Long Font Face Name 01");
    n = user32_prefs_serialize(&big, blob, sizeof(blob), &dropped);
    EXPECT_TRUE(n <= USER32_PREFS_BLOB_MAX);
    EXPECT_TRUE(dropped > 0u);
    EXPECT_EQ(user32_prefs_deserialize(&q, blob, n), 1);
    // Scalars are written first, so the early ones always survive.
    EXPECT_EQ(q.vals[USER32_PREF_WHEEL_SCROLL_LINES], 4);
    // A tiny buffer yields nothing rather than a torn header.
    EXPECT_EQ(user32_prefs_serialize(&big, blob, 3u, &dropped), 0u);
}

} // namespace

int main()
{
    test_scalars();
    test_ui_ranges();
    test_work_area_and_misc();
    test_logfont_and_metrics();
    test_persistence();
    return ::duetos_host_test::finish_main("user32_spi");
}
