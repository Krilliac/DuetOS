// tests/host/test_user32_dlg_focus.cpp
//
// Hosted regression tests for the pure dialog-manager models behind
// userland/libs/user32/user32.c (and the PE32 sibling's dialog loop):
//   - userland/libs/user32/user32_dlg_focus_core.h: Tab / Shift+Tab over
//     WS_TABSTOP, arrow keys inside a WS_GROUP group, Alt+mnemonic (including
//     a mnemonic on a STATIC label or group box handing focus to the next
//     control), the default push button / Enter, WM_GETDLGCODE, and the EDIT
//     text + caret arithmetic.
//   - userland/libs/user32/user32_dlg_font_core.h: DS_SETFONT block decoding
//     and per-dialog base units.

#include "host_test_helper.h"

#include <cstring>

#include "../../userland/libs/user32/user32_dlg_focus_core.h"
#include "../../userland/libs/user32/user32_dlg_font_core.h"

namespace
{

constexpr unsigned kVis = USER32_NAV_WS_VISIBLE;
constexpr unsigned kTab = USER32_NAV_WS_TABSTOP;
constexpr unsigned kGrp = USER32_NAV_WS_GROUP;
constexpr unsigned kDis = USER32_NAV_WS_DISABLED;

User32NavItem Item(int id, unsigned kind, unsigned style, char mnemonic = 0, bool def = false)
{
    User32NavItem it{};
    it.ctrl_id = id;
    it.kind = static_cast<unsigned char>(kind);
    it.style = style;
    it.mnemonic = static_cast<unsigned short>(mnemonic);
    it.def_style = def ? 1 : 0;
    return it;
}

// A typical "settings" dialog, in template (z) order:
//   0 STATIC "&Name:"            1 EDIT (tabstop)
//   2 GROUPBOX "&Mode" (group)   3 RADIO "&Fast" (group, tabstop)  4 RADIO "&Slow"  5 RADIO "S&afe" (disabled)
//   6 CHECK "&Verbose" (group, tabstop)
//   7 PUSH OK (default, group, tabstop)  8 PUSH "&Cancel" (tabstop)  9 PUSH "&Help" (hidden, tabstop)
struct Dialog
{
    User32NavItem items[10];
    int n = 10;
    Dialog()
    {
        items[0] = Item(100, USER32_NAV_KIND_STATIC, kVis, 'N');
        items[1] = Item(101, USER32_NAV_KIND_EDIT, kVis | kTab);
        items[2] = Item(102, USER32_NAV_KIND_GROUPBOX, kVis | kGrp, 'M');
        items[3] = Item(103, USER32_NAV_KIND_RADIO, kVis | kGrp | kTab, 'F');
        items[4] = Item(104, USER32_NAV_KIND_RADIO, kVis, 'S');
        items[5] = Item(105, USER32_NAV_KIND_RADIO, kVis | kDis, 'A');
        items[6] = Item(106, USER32_NAV_KIND_CHECK, kVis | kGrp | kTab, 'V');
        items[7] = Item(1, USER32_NAV_KIND_PUSH, kVis | kGrp | kTab, 0, true);
        items[8] = Item(2, USER32_NAV_KIND_PUSH, kVis | kTab, 'C');
        items[9] = Item(9, USER32_NAV_KIND_PUSH, kTab, 'H'); // not visible
    }
};

void test_tab_order()
{
    Dialog d;
    // Forward from "nothing focused": the first tab stop is the EDIT, not the STATIC before it.
    EXPECT_EQ(user32_nav_next_tab(d.items, d.n, -1, 0), 1);
    EXPECT_EQ(user32_nav_next_tab(d.items, d.n, 1, 0), 3);
    // Radio 4 has no WS_TABSTOP and radio 5 is disabled: Tab leaves the group.
    EXPECT_EQ(user32_nav_next_tab(d.items, d.n, 3, 0), 6);
    EXPECT_EQ(user32_nav_next_tab(d.items, d.n, 6, 0), 7);
    EXPECT_EQ(user32_nav_next_tab(d.items, d.n, 7, 0), 8);
    // The hidden Help button is skipped and the order wraps.
    EXPECT_EQ(user32_nav_next_tab(d.items, d.n, 8, 0), 1);
    // Shift+Tab walks the same ring backwards.
    EXPECT_EQ(user32_nav_next_tab(d.items, d.n, 1, 1), 8);
    EXPECT_EQ(user32_nav_next_tab(d.items, d.n, 8, 1), 7);
    EXPECT_EQ(user32_nav_next_tab(d.items, d.n, 3, 1), 1);
    EXPECT_EQ(user32_nav_next_tab(d.items, d.n, -1, 1), 8);
    // From a control that is not itself a tab stop (radio 4).
    EXPECT_EQ(user32_nav_next_tab(d.items, d.n, 4, 0), 6);
    EXPECT_EQ(user32_nav_next_tab(d.items, d.n, 4, 1), 3);

    // A single tab stop comes back to itself; none at all is -1.
    User32NavItem one[2] = {Item(1, USER32_NAV_KIND_STATIC, kVis | kTab), Item(2, USER32_NAV_KIND_EDIT, kVis | kTab)};
    EXPECT_EQ(user32_nav_next_tab(one, 2, 1, 0), 1);
    EXPECT_EQ(user32_nav_next_tab(one, 2, 1, 1), 1);
    one[1].style |= kDis;
    EXPECT_EQ(user32_nav_next_tab(one, 2, -1, 0), -1); // a STATIC never takes focus, even with WS_TABSTOP
    EXPECT_EQ(user32_nav_next_tab(nullptr, 0, -1, 0), -1);
    EXPECT_EQ(user32_nav_next_tab(one, 2, 99, 0), -1); // stale index behaves like "none"
    EXPECT_EQ(user32_nav_initial_focus(d.items, d.n), 1);
}

void test_group_arrows()
{
    Dialog d;
    // The group box (2) starts one group, radio 3 starts the next: {3,4,5}.
    EXPECT_EQ(user32_nav_group_first(d.items, d.n, 4), 3);
    EXPECT_EQ(user32_nav_group_last(d.items, d.n, 4), 5);
    EXPECT_EQ(user32_nav_group_first(d.items, d.n, 0), 0);
    EXPECT_EQ(user32_nav_group_last(d.items, d.n, 0), 1);
    // Down / Right: 3 -> 4; 4 -> (5 is disabled) wraps to 3.
    EXPECT_EQ(user32_nav_next_group(d.items, d.n, 3, 0), 4);
    EXPECT_EQ(user32_nav_next_group(d.items, d.n, 4, 0), 3);
    // Up / Left.
    EXPECT_EQ(user32_nav_next_group(d.items, d.n, 3, 1), 4);
    EXPECT_EQ(user32_nav_next_group(d.items, d.n, 4, 1), 3);
    // The check box is alone in its group: the arrow keeps the focus there.
    EXPECT_EQ(user32_nav_next_group(d.items, d.n, 6, 0), 6);
    // OK / Cancel share the last group; hidden Help is skipped.
    EXPECT_EQ(user32_nav_next_group(d.items, d.n, 7, 0), 8);
    EXPECT_EQ(user32_nav_next_group(d.items, d.n, 8, 0), 7);
    // The first group is {STATIC, EDIT}: an arrow from the EDIT never lands on the label.
    EXPECT_EQ(user32_nav_next_group(d.items, d.n, 1, 0), 1);
    EXPECT_EQ(user32_nav_next_group(d.items, d.n, -1, 0), -1);
    EXPECT_EQ(user32_nav_next_group(d.items, d.n, 10, 0), -1);
    // Enabling radio 5 puts it on the ring.
    d.items[5].style &= ~kDis;
    EXPECT_EQ(user32_nav_next_group(d.items, d.n, 4, 0), 5);
    EXPECT_EQ(user32_nav_next_group(d.items, d.n, 5, 0), 3);
    EXPECT_EQ(user32_nav_next_group(d.items, d.n, 3, 1), 5);
}

void test_mnemonics()
{
    Dialog d;
    int click = -1;
    // Alt+N: the STATIC label hands the focus to the EDIT that follows; nothing is clicked.
    EXPECT_EQ(user32_nav_mnemonic(d.items, d.n, 7, 'n', &click), 1);
    EXPECT_EQ(click, 0);
    // Alt+M: the group box hands the focus to the first radio button inside it.
    EXPECT_EQ(user32_nav_mnemonic(d.items, d.n, 1, 'M', &click), 3);
    EXPECT_EQ(click, 0);
    // Alt+C: a unique push button is focused AND clicked.
    EXPECT_EQ(user32_nav_mnemonic(d.items, d.n, 1, 'c', &click), 8);
    EXPECT_EQ(click, 1);
    // Alt+V: check box.
    EXPECT_EQ(user32_nav_mnemonic(d.items, d.n, -1, 'v', &click), 6);
    EXPECT_EQ(click, 1);
    // Alt+A names a disabled radio button, Alt+H a hidden button: no match.
    EXPECT_EQ(user32_nav_mnemonic(d.items, d.n, 1, 'a', &click), -1);
    EXPECT_EQ(user32_nav_mnemonic(d.items, d.n, 1, 'h', &click), -1);
    EXPECT_EQ(user32_nav_mnemonic(d.items, d.n, 1, 'z', &click), -1);
    EXPECT_EQ(user32_nav_mnemonic(d.items, d.n, 1, 0, &click), -1);
    EXPECT_EQ(user32_nav_mnemonic(d.items, d.n, 1, 'c', nullptr), 8); // out_click is optional

    // Duplicates cycle and are focused only: give Cancel and the check box the same letter.
    d.items[6].mnemonic = 'C';
    EXPECT_EQ(user32_nav_mnemonic(d.items, d.n, 1, 'c', &click), 6);
    EXPECT_EQ(click, 0);
    EXPECT_EQ(user32_nav_mnemonic(d.items, d.n, 6, 'c', &click), 8);
    EXPECT_EQ(click, 0);
    EXPECT_EQ(user32_nav_mnemonic(d.items, d.n, 8, 'c', &click), 6);

    // An EDIT's text is content, never a mnemonic.
    User32NavItem e[2] = {Item(1, USER32_NAV_KIND_EDIT, kVis | kTab, 'X'), Item(2, USER32_NAV_KIND_PUSH, kVis | kTab)};
    EXPECT_EQ(user32_nav_mnemonic(e, 2, -1, 'x', &click), -1);

    // A label whose following controls cannot take focus matches nothing.
    User32NavItem l[2] = {Item(1, USER32_NAV_KIND_STATIC, kVis, 'Q'), Item(2, USER32_NAV_KIND_STATIC, kVis)};
    EXPECT_EQ(user32_nav_mnemonic(l, 2, -1, 'q', &click), -1);
    // A trailing label wraps to the first control.
    User32NavItem w[2] = {Item(1, USER32_NAV_KIND_EDIT, kVis | kTab), Item(2, USER32_NAV_KIND_STATIC, kVis, 'Q')};
    EXPECT_EQ(user32_nav_mnemonic(w, 2, 0, 'q', &click), 0);
}

void test_default_button()
{
    Dialog d;
    int idx = -2;
    EXPECT_EQ(user32_nav_initial_def_id(d.items, d.n), 1);
    // Focus in the EDIT: Enter clicks the dialog default (OK).
    EXPECT_EQ(user32_nav_enter_action(d.items, d.n, 1, 1, &idx), USER32_NAV_ENTER_CLICK);
    EXPECT_EQ(idx, 7);
    EXPECT_EQ(user32_nav_default_index(d.items, d.n, 1, 1), 7);
    // Focus on Cancel: the focused push button is the one Enter clicks.
    EXPECT_EQ(user32_nav_enter_action(d.items, d.n, 8, 1, &idx), USER32_NAV_ENTER_CLICK);
    EXPECT_EQ(idx, 8);
    // Focus on a check box does not steal the default.
    EXPECT_EQ(user32_nav_default_index(d.items, d.n, 6, 1), 7);
    // DM_SETDEFID(2) while the EDIT has focus.
    EXPECT_EQ(user32_nav_default_index(d.items, d.n, 1, 2), 8);
    // A disabled default button swallows Enter.
    d.items[7].style |= kDis;
    EXPECT_EQ(user32_nav_enter_action(d.items, d.n, 1, 1, &idx), USER32_NAV_ENTER_NONE);
    // No button with the default id: the bare id is sent.
    EXPECT_EQ(user32_nav_enter_action(d.items, d.n, 1, 77, &idx), USER32_NAV_ENTER_ID);
    EXPECT_EQ(idx, -1);
    EXPECT_EQ(user32_nav_enter_action(d.items, d.n, 1, 77, nullptr), USER32_NAV_ENTER_ID);

    // A template without BS_DEFPUSHBUTTON defaults to IDOK.
    User32NavItem plain[2] = {Item(5, USER32_NAV_KIND_PUSH, kVis | kTab), Item(6, USER32_NAV_KIND_EDIT, kVis)};
    EXPECT_EQ(user32_nav_initial_def_id(plain, 2), 1);
    plain[0].def_style = 1;
    EXPECT_EQ(user32_nav_initial_def_id(plain, 2), 5);
    EXPECT_EQ(USER32_NAV_DC_HASDEFID, 0x534Bu);
}

void test_button_kinds_and_dlgcodes()
{
    EXPECT_EQ(user32_nav_button_kind(0x0u), USER32_NAV_KIND_PUSH);
    EXPECT_EQ(user32_nav_button_kind(0x1u), USER32_NAV_KIND_PUSH);
    EXPECT_EQ(user32_nav_button_kind(0x2u), USER32_NAV_KIND_CHECK);
    EXPECT_EQ(user32_nav_button_kind(0x50010003u), USER32_NAV_KIND_CHECK);
    EXPECT_EQ(user32_nav_button_kind(0x4u), USER32_NAV_KIND_RADIO);
    EXPECT_EQ(user32_nav_button_kind(0x9u), USER32_NAV_KIND_RADIO);
    EXPECT_EQ(user32_nav_button_kind(0x7u), USER32_NAV_KIND_GROUPBOX);
    EXPECT_EQ(user32_nav_button_kind(0xBu), USER32_NAV_KIND_PUSH);
    EXPECT_TRUE(user32_nav_button_is_auto(0x3u));
    EXPECT_TRUE(user32_nav_button_is_auto(0x9u));
    EXPECT_FALSE(user32_nav_button_is_auto(0x2u));
    EXPECT_FALSE(user32_nav_button_is_auto(0x0u));

    User32NavItem defpush = Item(1, USER32_NAV_KIND_PUSH, kVis, 0, true);
    EXPECT_EQ(user32_nav_dlgcode(&defpush), USER32_NAV_DLGC_BUTTON | USER32_NAV_DLGC_DEFPUSHBUTTON);
    User32NavItem push = Item(1, USER32_NAV_KIND_PUSH, kVis);
    EXPECT_EQ(user32_nav_dlgcode(&push), USER32_NAV_DLGC_BUTTON | USER32_NAV_DLGC_UNDEFPUSHBUTTON);
    User32NavItem radio = Item(1, USER32_NAV_KIND_RADIO, kVis);
    EXPECT_EQ(user32_nav_dlgcode(&radio), USER32_NAV_DLGC_BUTTON | USER32_NAV_DLGC_RADIOBUTTON);
    User32NavItem label = Item(1, USER32_NAV_KIND_STATIC, kVis);
    EXPECT_EQ(user32_nav_dlgcode(&label), USER32_NAV_DLGC_STATIC);
    User32NavItem edit = Item(1, USER32_NAV_KIND_EDIT, kVis);
    EXPECT_TRUE((user32_nav_dlgcode(&edit) & USER32_NAV_DLGC_WANTARROWS) != 0u);
    EXPECT_TRUE((user32_nav_dlgcode(&edit) & USER32_NAV_DLGC_WANTALLKEYS) == 0u);
    edit.style |= USER32_EDIT_ES_MULTILINE | USER32_EDIT_ES_WANTRETURN;
    EXPECT_TRUE((user32_nav_dlgcode(&edit) & USER32_NAV_DLGC_WANTALLKEYS) != 0u);
    EXPECT_FALSE(user32_nav_takes_focus(&label));
    EXPECT_TRUE(user32_nav_takes_focus(&edit));
}

void test_edit_model()
{
    char buf[8] = "";
    unsigned caret = 0;
    // Typing appends at the caret.
    EXPECT_EQ(user32_edit_char(buf, sizeof(buf), &caret, 'a', 0u, 0u), 1);
    EXPECT_EQ(user32_edit_char(buf, sizeof(buf), &caret, 'c', 0u, 0u), 1);
    EXPECT_STREQ(buf, "ac");
    EXPECT_EQ(caret, 2u);
    // Left, then insert in the middle.
    EXPECT_EQ(user32_edit_key(buf, sizeof(buf), &caret, USER32_EDIT_VK_LEFT, 0u), 1);
    EXPECT_EQ(user32_edit_char(buf, sizeof(buf), &caret, 'b', 0u, 0u), 1);
    EXPECT_STREQ(buf, "abc");
    EXPECT_EQ(caret, 2u);
    // Backspace removes the character before the caret; at column 0 it does nothing.
    EXPECT_EQ(user32_edit_char(buf, sizeof(buf), &caret, 0x08, 0u, 0u), 1);
    EXPECT_STREQ(buf, "ac");
    EXPECT_EQ(caret, 1u);
    EXPECT_EQ(user32_edit_key(buf, sizeof(buf), &caret, USER32_EDIT_VK_HOME, 0u), 1);
    EXPECT_EQ(caret, 0u);
    EXPECT_EQ(user32_edit_char(buf, sizeof(buf), &caret, 0x08, 0u, 0u), 0);
    EXPECT_EQ(user32_edit_key(buf, sizeof(buf), &caret, USER32_EDIT_VK_LEFT, 0u), 0);
    // Delete removes the character AT the caret.
    EXPECT_EQ(user32_edit_key(buf, sizeof(buf), &caret, USER32_EDIT_VK_DELETE, 0u), 2);
    EXPECT_STREQ(buf, "c");
    EXPECT_EQ(user32_edit_key(buf, sizeof(buf), &caret, USER32_EDIT_VK_END, 0u), 1);
    EXPECT_EQ(caret, 1u);
    EXPECT_EQ(user32_edit_key(buf, sizeof(buf), &caret, USER32_EDIT_VK_DELETE, 0u), 0);
    EXPECT_EQ(user32_edit_key(buf, sizeof(buf), &caret, USER32_EDIT_VK_RIGHT, 0u), 0);
    EXPECT_EQ(user32_edit_key(buf, sizeof(buf), &caret, 0x41u, 0u), 0); // not an editing key

    // The buffer holds cap - 1 characters and never overflows.
    char full[4] = "";
    unsigned c2 = 0;
    EXPECT_EQ(user32_edit_char(full, sizeof(full), &c2, '1', 0u, 0u), 1);
    EXPECT_EQ(user32_edit_char(full, sizeof(full), &c2, '2', 0u, 0u), 1);
    EXPECT_EQ(user32_edit_char(full, sizeof(full), &c2, '3', 0u, 0u), 1);
    EXPECT_EQ(user32_edit_char(full, sizeof(full), &c2, '4', 0u, 0u), 0);
    EXPECT_STREQ(full, "123");
    EXPECT_EQ(full[3], '\0');
    // EM_LIMITTEXT.
    char lim[16] = "";
    unsigned c3 = 0;
    EXPECT_EQ(user32_edit_char(lim, sizeof(lim), &c3, 'x', 0u, 1u), 1);
    EXPECT_EQ(user32_edit_char(lim, sizeof(lim), &c3, 'y', 0u, 1u), 0);
    // Styles.
    char st[16] = "";
    unsigned c4 = 0;
    EXPECT_EQ(user32_edit_char(st, sizeof(st), &c4, 'a', USER32_EDIT_ES_NUMBER, 0u), 0);
    EXPECT_EQ(user32_edit_char(st, sizeof(st), &c4, '7', USER32_EDIT_ES_NUMBER, 0u), 1);
    EXPECT_EQ(user32_edit_char(st, sizeof(st), &c4, 'q', USER32_EDIT_ES_UPPERCASE, 0u), 1);
    EXPECT_EQ(user32_edit_char(st, sizeof(st), &c4, 'Q', USER32_EDIT_ES_LOWERCASE, 0u), 1);
    EXPECT_STREQ(st, "7Qq");
    EXPECT_EQ(user32_edit_char(st, sizeof(st), &c4, 'z', USER32_EDIT_ES_READONLY, 0u), 0);
    EXPECT_EQ(user32_edit_char(st, sizeof(st), &c4, 0x08, USER32_EDIT_ES_READONLY, 0u), 0);
    c4 = 0;
    EXPECT_EQ(user32_edit_key(st, sizeof(st), &c4, USER32_EDIT_VK_DELETE, USER32_EDIT_ES_READONLY), 0);
    EXPECT_EQ(user32_edit_key(st, sizeof(st), &c4, USER32_EDIT_VK_RIGHT, USER32_EDIT_ES_READONLY),
              1);                                                      // caret still moves
    EXPECT_EQ(user32_edit_char(st, sizeof(st), &c4, 0x1B, 0u, 0u), 0); // control chars ignored
    EXPECT_EQ(user32_edit_char(st, sizeof(st), &c4, 0xE9, 0u, 0u), 0); // non-ASCII: the store is ASCII
    // Enter: ignored in a single-line control, a line break in a multi-line one.
    EXPECT_EQ(user32_edit_char(st, sizeof(st), &c4, '\r', 0u, 0u), 0);
    EXPECT_EQ(user32_edit_char(st, sizeof(st), &c4, '\r', USER32_EDIT_ES_MULTILINE, 0u), 1);
    EXPECT_STREQ(st, "7\nQq");
    // Home / End are per line; caret cell reports (column, row).
    c4 = 4;
    EXPECT_EQ(user32_edit_key(st, sizeof(st), &c4, USER32_EDIT_VK_HOME, 0u), 1);
    EXPECT_EQ(c4, 2u);
    unsigned col = 9, row = 9;
    user32_edit_caret_cell(st, 4u, &col, &row);
    EXPECT_EQ(col, 2u);
    EXPECT_EQ(row, 1u);
    user32_edit_caret_cell(st, 1u, &col, &row);
    EXPECT_EQ(col, 1u);
    EXPECT_EQ(row, 0u);
    // A stale caret past the end is clamped before use.
    unsigned stale = 99;
    EXPECT_EQ(user32_edit_char(st, sizeof(st), &stale, '!', 0u, 0u), 1);
    EXPECT_STREQ(st, "7\nQq!");
    // Horizontal scroll keeps the caret inside the field.
    EXPECT_EQ(user32_edit_first_visible(3u, 10u), 0u);
    EXPECT_EQ(user32_edit_first_visible(10u, 10u), 1u);
    EXPECT_EQ(user32_edit_first_visible(25u, 10u), 16u);
    EXPECT_EQ(user32_edit_first_visible(5u, 0u), 0u);
    // Degenerate buffers are refused.
    EXPECT_EQ(user32_edit_char(nullptr, 8u, &c4, 'a', 0u, 0u), 0);
    char tiny[1] = {0};
    EXPECT_EQ(user32_edit_char(tiny, 1u, &c4, 'a', 0u, 0u), 0);
}

void test_dialog_font()
{
    // 8 pt at 96 dpi is the classic 11 px character height; 9 pt is 12 px.
    EXPECT_EQ(user32_dlg_font_px_height(8u), 11);
    EXPECT_EQ(user32_dlg_font_px_height(9u), 12);
    EXPECT_EQ(user32_dlg_font_px_height(12u), 16);
    EXPECT_EQ(user32_dlg_font_px_height(0u), 0);
    EXPECT_EQ(user32_dlg_font_px_height(60000u), 0);

    User32DlgFont f{};
    f.present = 1;
    f.point_size = 8u;
    std::strcpy(f.face, "MS Shell Dlg");
    int bx = 0, by = 0;
    // No realized metrics: "MS Shell Dlg 8" nominal cell is the well-known 6 x 13.
    user32_dlg_font_base_units(&f, 0, 0, 8, 16, &bx, &by);
    EXPECT_EQ(bx, 6);
    EXPECT_EQ(by, 13);
    // Realized by the 8 x 8 bitmap font: the advance is honoured (text must
    // fit), the height stays at what the template asked for.
    user32_dlg_font_base_units(&f, 8, 8, 8, 16, &bx, &by);
    EXPECT_EQ(bx, 8);
    EXPECT_EQ(by, 13);
    // Realized by an 8 x 16 cell: both axes come from the real font.
    user32_dlg_font_base_units(&f, 8, 16, 8, 16, &bx, &by);
    EXPECT_EQ(bx, 8);
    EXPECT_EQ(by, 16);
    // No DS_SETFONT: the system-font base units pass straight through.
    User32DlgFont none{};
    user32_dlg_font_base_units(&none, 8, 8, 8, 16, &bx, &by);
    EXPECT_EQ(bx, 8);
    EXPECT_EQ(by, 16);
    user32_dlg_font_base_units(nullptr, 0, 0, 8, 16, &bx, &by);
    EXPECT_EQ(bx, 8);
    EXPECT_EQ(by, 16);
    // A larger font scales the layout up; bold and fixed-pitch widen it.
    f.point_size = 12u;
    user32_dlg_font_base_units(&f, 0, 0, 8, 16, &bx, &by);
    EXPECT_EQ(bx, 9);
    EXPECT_EQ(by, 19);
    f.weight = 700u;
    user32_dlg_font_base_units(&f, 0, 0, 8, 16, &bx, &by);
    EXPECT_EQ(bx, 10);
    f.weight = 400u;
    std::strcpy(f.face, "courier new");
    user32_dlg_font_base_units(&f, 0, 0, 8, 16, &bx, &by);
    EXPECT_EQ(bx, 10); // 16 px * 0.60
    EXPECT_TRUE(user32_dlg_font_is_fixed_pitch("Consolas"));
    EXPECT_FALSE(user32_dlg_font_is_fixed_pitch("Segoe UI"));
    EXPECT_FALSE(user32_dlg_font_is_fixed_pitch(nullptr));

    // Dialog units on explicit base units (MulDiv rounding, signed).
    EXPECT_EQ(user32_dlg_font_du_x(4, 6), 6);
    EXPECT_EQ(user32_dlg_font_du_x(50, 6), 75);
    EXPECT_EQ(user32_dlg_font_du_y(8, 13), 13);
    EXPECT_EQ(user32_dlg_font_du_y(14, 13), 23); // 22.75 rounds up
    EXPECT_EQ(user32_dlg_font_du_x(-4, 6), -6);
    EXPECT_EQ(user32_dlg_font_du_x(1, 6), 2); // 1.5 rounds away from zero
}

void test_dialog_font_parse()
{
    // Classic: WORD 8, L"Tahoma".
    const unsigned char classic[] = {8, 0, 'T', 0, 'a', 0, 'h', 0, 'o', 0, 'm', 0, 'a', 0, 0, 0, 0xEE};
    User32DlgFont f{};
    unsigned off = 0;
    EXPECT_EQ(user32_dlg_font_parse(classic, sizeof(classic), &off, 0, &f), 1);
    EXPECT_EQ(off, 16u);
    EXPECT_EQ(f.present, 1);
    EXPECT_EQ(f.point_size, 8u);
    EXPECT_EQ(f.weight, 0u);
    EXPECT_STREQ(f.face, "Tahoma");

    // DIALOGEX: WORD 9, WORD 700, BYTE italic 1, BYTE charset 0, L"Ab".
    const unsigned char ex[] = {9, 0, 0xBC, 0x02, 1, 0, 'A', 0, 'b', 0, 0, 0};
    off = 0;
    EXPECT_EQ(user32_dlg_font_parse(ex, sizeof(ex), &off, 1, &f), 1);
    EXPECT_EQ(off, 12u);
    EXPECT_EQ(f.point_size, 9u);
    EXPECT_EQ(f.weight, 700u);
    EXPECT_EQ(f.italic, 1u);
    EXPECT_EQ(f.charset, 0u);
    EXPECT_STREQ(f.face, "Ab");

    // Truncated blocks fail closed and leave the font absent.
    off = 0;
    EXPECT_EQ(user32_dlg_font_parse(classic, 1u, &off, 0, &f), 0);
    EXPECT_EQ(f.present, 0);
    off = 0;
    EXPECT_EQ(user32_dlg_font_parse(classic, 9u, &off, 0, &f), 0); // face runs off the end
    EXPECT_EQ(f.present, 0);
    EXPECT_EQ(off, 0u);
    off = 0;
    EXPECT_EQ(user32_dlg_font_parse(ex, 5u, &off, 1, &f), 0);
    off = 20;
    EXPECT_EQ(user32_dlg_font_parse(classic, sizeof(classic), &off, 0, &f), 0); // offset past the end

    // The 0x7FFF "message font" sentinel and a zero size parse but are not a font.
    const unsigned char sentinel[] = {0xFF, 0x7F, 0, 0, 0, 0, 'X', 0, 0, 0};
    off = 0;
    EXPECT_EQ(user32_dlg_font_parse(sentinel, sizeof(sentinel), &off, 1, &f), 1);
    EXPECT_EQ(f.present, 0);
    EXPECT_EQ(off, 10u);

    // A face longer than LF_FACESIZE is truncated, the cursor still lands after it;
    // non-ASCII code units flatten to '?'.
    unsigned char longface[2 + 40 * 2 + 2];
    longface[0] = 10;
    longface[1] = 0;
    for (unsigned i = 0; i < 40; ++i)
    {
        longface[2 + i * 2] = static_cast<unsigned char>('a' + (i % 26));
        longface[3 + i * 2] = (i == 1) ? 0x04 : 0;
    }
    longface[82] = 0;
    longface[83] = 0;
    off = 0;
    EXPECT_EQ(user32_dlg_font_parse(longface, sizeof(longface), &off, 0, &f), 1);
    EXPECT_EQ(off, 84u);
    EXPECT_EQ(std::strlen(f.face), static_cast<size_t>(USER32_DLG_FONT_FACE_MAX - 1));
    EXPECT_EQ(f.face[0], 'a');
    EXPECT_EQ(f.face[1], '?');

    // size == 0 means an unbounded Indirect template: walk to the terminator.
    off = 0;
    EXPECT_EQ(user32_dlg_font_parse(classic, 0u, &off, 0, &f), 1);
    EXPECT_EQ(off, 16u);
}

} // namespace

int main()
{
    test_tab_order();
    test_group_arrows();
    test_mnemonics();
    test_default_button();
    test_button_kinds_and_dlgcodes();
    test_edit_model();
    test_dialog_font();
    test_dialog_font_parse();
    return ::duetos_host_test::finish_main("user32_dlg_focus");
}
