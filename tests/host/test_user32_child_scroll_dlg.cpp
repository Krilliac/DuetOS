// tests/host/test_user32_child_scroll_dlg.cpp
//
// Hosted regression tests for the pure helpers behind user32.dll's child-window
// scroll path and dialog manager:
//   - userland/libs/user32/user32_scroll_core.h: local thumb geometry used for
//     child windows (userland-only HWNDs the kernel controls dispatcher denies)
//     by SetScrollInfo / GetScrollBarInfo. Checked for parity against the kernel's
//     ComputeScrollThumb in kernel/subsystems/win32/win32_controls.cpp, which is
//     what top-level windows get.
//   - userland/libs/user32/user32_dlg_core.h: dialog-unit conversion over the
//     system-font base units (dialog layout, MapDialogRect, GetDialogBaseUnits)
//     and '&' mnemonic matching (IsDialogMessage / modal loop WM_SYSCHAR).
//   - userland/libs/user32_32/user32_32_nls.h: the Windows-1252 narrowing
//     LoadStringA in userland/libs/user32/user32.c now goes through.

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "subsystems/win32/win32_controls.h"

#include "../../userland/libs/user32/user32_dlg_core.h"
#include "../../userland/libs/user32/user32_scroll_core.h"
#include "../../userland/libs/user32_32/user32_32_nls.h"

namespace
{

using duetos::i32;
using duetos::u32;
using namespace duetos::subsystems::win32::controls;

ScrollThumbGeometry KernelGeom(i32 min_pos, i32 max_pos, u32 page, i32 pos, i32 track_len, i32 min_thumb)
{
    ScrollBarInfo info{};
    info.min_pos = min_pos;
    info.max_pos = max_pos;
    info.page_size = page;
    info.pos = pos;
    info.line_step = 1;
    info.min_thumb_px = min_thumb;
    info.orientation = ScrollOrientation::Vertical;
    info.track_bounds = Rect{0, 0, 16, track_len};
    return ComputeScrollThumb(info);
}

void test_child_scroll_thumb_known_values()
{
    user32_scroll_geom g{};

    // 0..100, page 10, pos 0 on a 200 px track: thumb 200*10/101 = 19 px at the top.
    user32_scroll_thumb_compute(0, 100, 10u, 0, 200, 16, &g);
    EXPECT_EQ(g.enabled, 1);
    EXPECT_EQ(g.thumb_size, 19);
    EXPECT_EQ(g.thumb_offset, 0);
    EXPECT_EQ(g.track_travel, 181);
    EXPECT_EQ(g.max_scroll_pos, 91);
    EXPECT_EQ(g.clamped_pos, 0);

    // Position past the reachable maximum clamps to nMax - (nPage - 1) and pins the thumb at the end.
    user32_scroll_thumb_compute(0, 100, 10u, 100, 200, 16, &g);
    EXPECT_EQ(g.clamped_pos, 91);
    EXPECT_EQ(g.thumb_offset, 181);
    EXPECT_EQ(g.thumb_offset + g.thumb_size, 200);

    // Position below the minimum clamps up.
    user32_scroll_thumb_compute(10, 50, 0u, -5, 200, 16, &g);
    EXPECT_EQ(g.enabled, 1);
    EXPECT_EQ(g.clamped_pos, 10);
    EXPECT_EQ(g.max_scroll_pos, 50);
    EXPECT_EQ(g.thumb_size, 16); // page 0 -> minimum thumb
    EXPECT_EQ(g.thumb_offset, 0);

    // Page covering the whole range: nothing to scroll, full-track disabled thumb, pos pinned at nMin.
    user32_scroll_thumb_compute(0, 9, 10u, 5, 200, 16, &g);
    EXPECT_EQ(g.enabled, 0);
    EXPECT_EQ(g.thumb_size, 200);
    EXPECT_EQ(g.thumb_offset, 0);
    EXPECT_EQ(g.clamped_pos, 0);

    // Empty range.
    user32_scroll_thumb_compute(7, 7, 0u, 9, 200, 16, &g);
    EXPECT_EQ(g.enabled, 0);
    EXPECT_EQ(g.clamped_pos, 7);
    EXPECT_EQ(g.thumb_size, 200);

    // No track: no geometry at all.
    user32_scroll_thumb_compute(0, 100, 10u, 50, 0, 16, &g);
    EXPECT_EQ(g.enabled, 0);
    EXPECT_EQ(g.thumb_size, 0);
    EXPECT_EQ(g.clamped_pos, 0);
}

void test_child_scroll_thumb_matches_kernel()
{
    static const i32 kMins[] = {0, -50, 10, -2147483647 - 1, 2147483000};
    static const i32 kSpans[] = {0, 1, 9, 100, 1000, 65535, 2147483647};
    static const u32 kPages[] = {0u, 1u, 10u, 101u, 5000u, 0xFFFFFFFFu};
    static const i32 kTracks[] = {-1, 0, 1, 15, 16, 200, 4096};
    static const i32 kMinThumbs[] = {-3, 0, 1, 16, 500};
    unsigned compared = 0;
    for (i32 mn : kMins)
    {
        for (i32 span : kSpans)
        {
            const long long mx64 = static_cast<long long>(mn) + span;
            if (mx64 > 2147483647LL)
                continue;
            const i32 mx = static_cast<i32>(mx64);
            const i32 positions[] = {
                mn, mx, static_cast<i32>(mn + span / 2), static_cast<i32>(mn + span / 3), -2147483647 - 1, 2147483647};
            for (u32 page : kPages)
            {
                for (i32 track : kTracks)
                {
                    for (i32 mt : kMinThumbs)
                    {
                        for (i32 pos : positions)
                        {
                            const ScrollThumbGeometry k = KernelGeom(mn, mx, page, pos, track, mt);
                            user32_scroll_geom u{};
                            user32_scroll_thumb_compute(mn, mx, page, pos, track, mt, &u);
                            EXPECT_EQ(u.enabled, k.enabled ? 1 : 0);
                            EXPECT_EQ(u.thumb_size, k.thumb_size);
                            EXPECT_EQ(u.thumb_offset, k.thumb_offset);
                            EXPECT_EQ(u.track_travel, k.track_travel);
                            EXPECT_EQ(u.max_scroll_pos, k.max_scroll_pos);
                            EXPECT_EQ(u.clamped_pos, k.clamped_pos);
                            ++compared;
                        }
                    }
                }
            }
        }
    }
    // Guard against the sweep silently shrinking to nothing.
    EXPECT_TRUE(compared > 5000u);
}

void test_dialog_units()
{
    // GetDialogBaseUnits: 8 x 16 system font -> 4 DU == 8 px across, 8 DU == 16 px down.
    EXPECT_EQ(USER32_DLG_BASE_UNIT_X, 8);
    EXPECT_EQ(USER32_DLG_BASE_UNIT_Y, 16);
    EXPECT_EQ(user32_dlg_du_to_px_x(4), 8);
    EXPECT_EQ(user32_dlg_du_to_px_y(8), 16);
    EXPECT_EQ(user32_dlg_du_to_px_x(0), 0);
    EXPECT_EQ(user32_dlg_du_to_px_x(50), 100);
    EXPECT_EQ(user32_dlg_du_to_px_y(14), 28);
    EXPECT_EQ(user32_dlg_du_to_px_x(-7), -14);
    EXPECT_EQ(user32_dlg_du_to_px_x(32767), 65534);
    // MulDiv rounding: nearest, half away from zero.
    EXPECT_EQ(user32_dlg_muldiv(1, 6, 4), 2);
    EXPECT_EQ(user32_dlg_muldiv(1, 5, 4), 1);
    EXPECT_EQ(user32_dlg_muldiv(-1, 6, 4), -2);
    EXPECT_EQ(user32_dlg_muldiv(2147483647, 2, 2), 2147483647);
}

void test_dialog_mnemonics()
{
    EXPECT_EQ(user32_dlg_mnemonic_of("&OK"), static_cast<unsigned>('O'));
    EXPECT_EQ(user32_dlg_mnemonic_of("E&xit"), static_cast<unsigned>('X'));
    EXPECT_EQ(user32_dlg_mnemonic_of("Save && E&xit"), static_cast<unsigned>('X'));
    EXPECT_EQ(user32_dlg_mnemonic_of("Tom && Jerry"), 0u);
    EXPECT_EQ(user32_dlg_mnemonic_of("Trailing&"), 0u);
    EXPECT_EQ(user32_dlg_mnemonic_of("Plain"), 0u);
    EXPECT_EQ(user32_dlg_mnemonic_of(""), 0u);
    EXPECT_EQ(user32_dlg_mnemonic_of(nullptr), 0u);
    EXPECT_EQ(user32_dlg_mnemonic_of("Page &1"), static_cast<unsigned>('1'));

    EXPECT_TRUE(user32_dlg_mnemonic_match("&Cancel", 'c'));
    EXPECT_TRUE(user32_dlg_mnemonic_match("&Cancel", 'C'));
    EXPECT_TRUE(user32_dlg_mnemonic_match("&apply", 'A'));
    EXPECT_FALSE(user32_dlg_mnemonic_match("&Cancel", 'a'));
    EXPECT_FALSE(user32_dlg_mnemonic_match("Cancel", 'c'));
    EXPECT_FALSE(user32_dlg_mnemonic_match("Tom && Jerry", '&'));
    EXPECT_FALSE(user32_dlg_mnemonic_match("Plain", 0u));
    EXPECT_FALSE(user32_dlg_mnemonic_match(nullptr, 'c'));
}

void test_load_string_narrowing()
{
    // LoadStringA narrows through the ANSI code page (1252), not by truncation.
    EXPECT_EQ(static_cast<unsigned char>(user32_32_wide_to_acp_char(0x0041)), 0x41u);
    EXPECT_EQ(static_cast<unsigned char>(user32_32_wide_to_acp_char(0x00E9)), 0xE9u); // e acute
    EXPECT_EQ(static_cast<unsigned char>(user32_32_wide_to_acp_char(0x20AC)), 0x80u); // euro sign
    EXPECT_EQ(static_cast<unsigned char>(user32_32_wide_to_acp_char(0x2122)), 0x99u); // trade mark
    EXPECT_EQ(static_cast<unsigned char>(user32_32_wide_to_acp_char(0x201C)), 0x93u); // left double quote
    EXPECT_EQ(user32_32_wide_to_acp_char(0x4E2D), '?');                               // CJK: no 1252 encoding
    EXPECT_EQ(user32_32_wide_to_acp_char(0xD83D), '?');                               // lone surrogate
}

} // namespace

int main()
{
    test_child_scroll_thumb_known_values();
    test_child_scroll_thumb_matches_kernel();
    test_dialog_units();
    test_dialog_mnemonics();
    test_load_string_narrowing();
    return ::duetos_host_test::finish_main("user32_child_scroll_dlg");
}
