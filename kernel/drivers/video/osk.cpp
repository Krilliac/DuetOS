#include "drivers/video/osk.h"

#ifndef DUETOS_HOST_TEST
#include "arch/x86_64/serial.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/video/blend_math.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/notify.h"
#include "drivers/video/osk_key_event.h"
#include "drivers/video/shadow.h"
#include "drivers/video/taskbar.h"
#include "drivers/video/theme.h"
#endif

namespace duetos::drivers::video
{

#ifndef DUETOS_HOST_TEST
static_assert(kOskModShift == input::kKeyModShift, "OSK Shift modifier bit must match ps2kbd");
static_assert(kOskModCtrl == input::kKeyModCtrl, "OSK Ctrl modifier bit must match ps2kbd");
static_assert(kOskModAlt == input::kKeyModAlt, "OSK Alt modifier bit must match ps2kbd");
static_assert(kOskModCapsLock == input::kKeyModCapsLock, "OSK CapsLock modifier bit must match ps2kbd");
static_assert(kOskKeyBackspace == input::kKeyBackspace, "OSK Backspace keycode must match ps2kbd");
static_assert(kOskKeyTab == input::kKeyTab, "OSK Tab keycode must match ps2kbd");
static_assert(kOskKeyEnter == input::kKeyEnter, "OSK Enter keycode must match ps2kbd");
static_assert(kOskKeyEsc == input::kKeyEsc, "OSK Esc keycode must match ps2kbd");
static_assert(kOskKeyArrowUp == input::kKeyArrowUp, "OSK ArrowUp keycode must match ps2kbd");
static_assert(kOskKeyArrowDown == input::kKeyArrowDown, "OSK ArrowDown keycode must match ps2kbd");
static_assert(kOskKeyArrowLeft == input::kKeyArrowLeft, "OSK ArrowLeft keycode must match ps2kbd");
static_assert(kOskKeyArrowRight == input::kKeyArrowRight, "OSK ArrowRight keycode must match ps2kbd");
static_assert(kOskKeyHome == input::kKeyHome, "OSK Home keycode must match ps2kbd");
static_assert(kOskKeyEnd == input::kKeyEnd, "OSK End keycode must match ps2kbd");
static_assert(kOskKeyDelete == input::kKeyDelete, "OSK Delete keycode must match ps2kbd");
#endif

namespace
{

// Helper constructors keep the 4-layer x 5-row key matrix readable and auditable.
constexpr OskKey MkChar(const char* label, char ch, u16 w = 4u) noexcept
{
    return OskKey{label, ch, static_cast<u16>(static_cast<u8>(ch)), w, OskKeyKind::Char};
}

constexpr OskKey MkSpecial(const char* label, char ch, u16 keycode, u16 w, OskKeyKind kind) noexcept
{
    return OskKey{label, ch, keycode, w, kind};
}

// Navigation / Space bottom row shared across layers (row 4, sums to 60q).
constexpr OskLayoutRow MakeBottomRow(const char* layer_label) noexcept
{
    return OskLayoutRow{
        11u,
        {
            MkSpecial(layer_label, '\0', kOskKeyNone, 5u, OskKeyKind::LayerSym),
            MkSpecial("Ctrl", '\0', kOskKeyNone, 5u, OskKeyKind::Ctrl),
            MkSpecial("Alt", '\0', kOskKeyNone, 5u, OskKeyKind::Alt),
            MkSpecial("Space", ' ', static_cast<u16>(' '), 17u, OskKeyKind::Space),
            MkSpecial("<", '\0', kOskKeyArrowLeft, 4u, OskKeyKind::ArrowLeft),
            MkSpecial("^", '\0', kOskKeyArrowUp, 4u, OskKeyKind::ArrowUp),
            MkSpecial("v", '\0', kOskKeyArrowDown, 4u, OskKeyKind::ArrowDown),
            MkSpecial(">", '\0', kOskKeyArrowRight, 4u, OskKeyKind::ArrowRight),
            MkSpecial("Hom", '\0', kOskKeyHome, 4u, OskKeyKind::Home),
            MkSpecial("End", '\0', kOskKeyEnd, 4u, OskKeyKind::End),
            MkSpecial("Del", '\0', kOskKeyDelete, 4u, OskKeyKind::Delete),
        },
    };
}

// Layer 0: Normal QWERTY (every row sums to 60q).
constexpr OskLayoutRow kNormalRows[kOskMaxRows] = {
    {14u,
     {
         MkSpecial("Esc", 0x1B, kOskKeyEsc, 4u, OskKeyKind::Esc),
         MkChar("1", '1'),
         MkChar("2", '2'),
         MkChar("3", '3'),
         MkChar("4", '4'),
         MkChar("5", '5'),
         MkChar("6", '6'),
         MkChar("7", '7'),
         MkChar("8", '8'),
         MkChar("9", '9'),
         MkChar("0", '0'),
         MkChar("-", '-'),
         MkChar("=", '='),
         MkSpecial("Bksp", '\b', kOskKeyBackspace, 8u, OskKeyKind::Backspace),
     }},
    {14u,
     {
         MkSpecial("Tab", '\t', kOskKeyTab, 6u, OskKeyKind::Tab),
         MkChar("q", 'q'),
         MkChar("w", 'w'),
         MkChar("e", 'e'),
         MkChar("r", 'r'),
         MkChar("t", 't'),
         MkChar("y", 'y'),
         MkChar("u", 'u'),
         MkChar("i", 'i'),
         MkChar("o", 'o'),
         MkChar("p", 'p'),
         MkChar("[", '['),
         MkChar("]", ']'),
         MkChar("\\", '\\', 6u),
     }},
    {13u,
     {
         MkSpecial("Caps", '\0', kOskKeyNone, 7u, OskKeyKind::CapsLock),
         MkChar("a", 'a'),
         MkChar("s", 's'),
         MkChar("d", 'd'),
         MkChar("f", 'f'),
         MkChar("g", 'g'),
         MkChar("h", 'h'),
         MkChar("j", 'j'),
         MkChar("k", 'k'),
         MkChar("l", 'l'),
         MkChar(";", ';'),
         MkChar("'", '\''),
         MkSpecial("Enter", '\n', kOskKeyEnter, 9u, OskKeyKind::Enter),
     }},
    {12u,
     {
         MkSpecial("Shift", '\0', kOskKeyNone, 9u, OskKeyKind::Shift),
         MkChar("z", 'z'),
         MkChar("x", 'x'),
         MkChar("c", 'c'),
         MkChar("v", 'v'),
         MkChar("b", 'b'),
         MkChar("n", 'n'),
         MkChar("m", 'm'),
         MkChar(",", ','),
         MkChar(".", '.'),
         MkChar("/", '/'),
         MkSpecial("Shift", '\0', kOskKeyNone, 11u, OskKeyKind::Shift),
     }},
    MakeBottomRow("123"),
};

// Layer 1: Shift QWERTY (uppercase letters + shifted symbols).
constexpr OskLayoutRow kShiftRows[kOskMaxRows] = {
    {14u,
     {
         MkSpecial("Esc", 0x1B, kOskKeyEsc, 4u, OskKeyKind::Esc),
         MkChar("!", '!'),
         MkChar("@", '@'),
         MkChar("#", '#'),
         MkChar("$", '$'),
         MkChar("%", '%'),
         MkChar("^", '^'),
         MkChar("&", '&'),
         MkChar("*", '*'),
         MkChar("(", '('),
         MkChar(")", ')'),
         MkChar("_", '_'),
         MkChar("+", '+'),
         MkSpecial("Bksp", '\b', kOskKeyBackspace, 8u, OskKeyKind::Backspace),
     }},
    {14u,
     {
         MkSpecial("Tab", '\t', kOskKeyTab, 6u, OskKeyKind::Tab),
         MkChar("Q", 'Q'),
         MkChar("W", 'W'),
         MkChar("E", 'E'),
         MkChar("R", 'R'),
         MkChar("T", 'T'),
         MkChar("Y", 'Y'),
         MkChar("U", 'U'),
         MkChar("I", 'I'),
         MkChar("O", 'O'),
         MkChar("P", 'P'),
         MkChar("{", '{'),
         MkChar("}", '}'),
         MkChar("|", '|', 6u),
     }},
    {13u,
     {
         MkSpecial("Caps", '\0', kOskKeyNone, 7u, OskKeyKind::CapsLock),
         MkChar("A", 'A'),
         MkChar("S", 'S'),
         MkChar("D", 'D'),
         MkChar("F", 'F'),
         MkChar("G", 'G'),
         MkChar("H", 'H'),
         MkChar("J", 'J'),
         MkChar("K", 'K'),
         MkChar("L", 'L'),
         MkChar(":", ':'),
         MkChar("\"", '"'),
         MkSpecial("Enter", '\n', kOskKeyEnter, 9u, OskKeyKind::Enter),
     }},
    {12u,
     {
         MkSpecial("Shift", '\0', kOskKeyNone, 9u, OskKeyKind::Shift),
         MkChar("Z", 'Z'),
         MkChar("X", 'X'),
         MkChar("C", 'C'),
         MkChar("V", 'V'),
         MkChar("B", 'B'),
         MkChar("N", 'N'),
         MkChar("M", 'M'),
         MkChar("<", '<'),
         MkChar(">", '>'),
         MkChar("?", '?'),
         MkSpecial("Shift", '\0', kOskKeyNone, 11u, OskKeyKind::Shift),
     }},
    MakeBottomRow("123"),
};

// Layer 2: Symbols `123` (digits, math, brackets, shell operators).
constexpr OskLayoutRow kSymRows[kOskMaxRows] = {
    {14u,
     {
         MkSpecial("Esc", 0x1B, kOskKeyEsc, 4u, OskKeyKind::Esc),
         MkChar("1", '1'),
         MkChar("2", '2'),
         MkChar("3", '3'),
         MkChar("4", '4'),
         MkChar("5", '5'),
         MkChar("6", '6'),
         MkChar("7", '7'),
         MkChar("8", '8'),
         MkChar("9", '9'),
         MkChar("0", '0'),
         MkChar("`", '`'),
         MkChar("~", '~'),
         MkSpecial("Bksp", '\b', kOskKeyBackspace, 8u, OskKeyKind::Backspace),
     }},
    {14u,
     {
         MkSpecial("Tab", '\t', kOskKeyTab, 6u, OskKeyKind::Tab),
         MkChar("!", '!'),
         MkChar("@", '@'),
         MkChar("#", '#'),
         MkChar("$", '$'),
         MkChar("%", '%'),
         MkChar("^", '^'),
         MkChar("&", '&'),
         MkChar("*", '*'),
         MkChar("(", '('),
         MkChar(")", ')'),
         MkChar("-", '-'),
         MkChar("=", '='),
         MkChar("+", '+', 6u),
     }},
    {13u,
     {
         MkSpecial("#+=", '\0', kOskKeyNone, 7u, OskKeyKind::LayerSymAlt),
         MkChar("[", '['),
         MkChar("]", ']'),
         MkChar("{", '{'),
         MkChar("}", '}'),
         MkChar("\\", '\\'),
         MkChar("|", '|'),
         MkChar(";", ';'),
         MkChar(":", ':'),
         MkChar("'", '\''),
         MkChar("\"", '"'),
         MkChar("_", '_'),
         MkSpecial("Enter", '\n', kOskKeyEnter, 9u, OskKeyKind::Enter),
     }},
    {12u,
     {
         MkSpecial("#+=", '\0', kOskKeyNone, 9u, OskKeyKind::LayerSymAlt),
         MkChar("<", '<'),
         MkChar(">", '>'),
         MkChar(",", ','),
         MkChar(".", '.'),
         MkChar("/", '/'),
         MkChar("?", '?'),
         MkChar("~", '~'),
         MkChar("`", '`'),
         MkChar("-", '-'),
         MkChar("=", '='),
         MkSpecial("ABC", '\0', kOskKeyNone, 11u, OskKeyKind::LayerSym),
     }},
    MakeBottomRow("ABC"),
};

// Layer 3: Extended Symbols `#+=`.
constexpr OskLayoutRow kSymAltRows[kOskMaxRows] = {
    {14u,
     {
         MkSpecial("Esc", 0x1B, kOskKeyEsc, 4u, OskKeyKind::Esc),
         MkChar("~", '~'),
         MkChar("`", '`'),
         MkChar("!", '!'),
         MkChar("@", '@'),
         MkChar("#", '#'),
         MkChar("$", '$'),
         MkChar("%", '%'),
         MkChar("^", '^'),
         MkChar("&", '&'),
         MkChar("*", '*'),
         MkChar("_", '_'),
         MkChar("+", '+'),
         MkSpecial("Bksp", '\b', kOskKeyBackspace, 8u, OskKeyKind::Backspace),
     }},
    {14u,
     {
         MkSpecial("Tab", '\t', kOskKeyTab, 6u, OskKeyKind::Tab),
         MkChar("{", '{'),
         MkChar("}", '}'),
         MkChar("[", '['),
         MkChar("]", ']'),
         MkChar("(", '('),
         MkChar(")", ')'),
         MkChar("<", '<'),
         MkChar(">", '>'),
         MkChar("/", '/'),
         MkChar("\\", '\\'),
         MkChar("|", '|'),
         MkChar(":", ':'),
         MkChar(";", ';', 6u),
     }},
    {13u,
     {
         MkSpecial("123", '\0', kOskKeyNone, 7u, OskKeyKind::LayerSymAlt),
         MkChar("'", '\''),
         MkChar("\"", '"'),
         MkChar(",", ','),
         MkChar(".", '.'),
         MkChar("?", '?'),
         MkChar("-", '-'),
         MkChar("=", '='),
         MkChar("+", '+'),
         MkChar("*", '*'),
         MkChar("/", '/'),
         MkChar("%", '%'),
         MkSpecial("Enter", '\n', kOskKeyEnter, 9u, OskKeyKind::Enter),
     }},
    {12u,
     {
         MkSpecial("123", '\0', kOskKeyNone, 9u, OskKeyKind::LayerSymAlt),
         MkChar("0", '0'),
         MkChar("1", '1'),
         MkChar("2", '2'),
         MkChar("3", '3'),
         MkChar("4", '4'),
         MkChar("5", '5'),
         MkChar("6", '6'),
         MkChar("7", '7'),
         MkChar("8", '8'),
         MkChar("9", '9'),
         MkSpecial("ABC", '\0', kOskKeyNone, 11u, OskKeyKind::LayerSym),
     }},
    MakeBottomRow("ABC"),
};

constexpr bool VerifyRowSums(const OskLayoutRow (&rows)[kOskMaxRows]) noexcept
{
    for (u32 r = 0u; r < kOskMaxRows; ++r)
    {
        if (rows[r].count == 0u || rows[r].count > kOskMaxCols)
        {
            return false;
        }
        u32 sum = 0u;
        for (u32 c = 0u; c < rows[r].count; ++c)
        {
            sum += rows[r].keys[c].width_units;
        }
        if (sum != kOskTotalWidthUnits)
        {
            return false;
        }
    }
    return true;
}

static_assert(VerifyRowSums(kNormalRows), "Normal OSK rows must each sum to kOskTotalWidthUnits");
static_assert(VerifyRowSums(kShiftRows), "Shift OSK rows must each sum to kOskTotalWidthUnits");
static_assert(VerifyRowSums(kSymRows), "Sym OSK rows must each sum to kOskTotalWidthUnits");
static_assert(VerifyRowSums(kSymAltRows), "SymAlt OSK rows must each sum to kOskTotalWidthUnits");

OskModState CycleStickyModifier(OskModState cur) noexcept
{
    switch (cur)
    {
    case OskModState::Off:
        return OskModState::Sticky;
    case OskModState::Sticky:
        return OskModState::Locked;
    case OskModState::Locked:
    default:
        return OskModState::Off;
    }
}

char ApplyCapsAndCtrl(char base_ch, bool caps_lock, bool shift_active, bool ctrl_active) noexcept
{
    char ch = base_ch;
    // When CapsLock is active on the alphabetic layer, invert letter case:
    //   caps && !shift => 'a'..'z' -> 'A'..'Z'
    //   caps &&  shift => 'A'..'Z' -> 'a'..'z'
    if (caps_lock)
    {
        if (!shift_active && ch >= 'a' && ch <= 'z')
        {
            ch = static_cast<char>(ch - ('a' - 'A'));
        }
        else if (shift_active && ch >= 'A' && ch <= 'Z')
        {
            ch = static_cast<char>(ch + ('a' - 'A'));
        }
    }
    // Ctrl + letter maps to ASCII control codes 0x01..0x1A (e.g. Ctrl+C=0x03, Ctrl+L=0x0C).
    if (ctrl_active)
    {
        if (ch >= 'a' && ch <= 'z')
        {
            ch = static_cast<char>(ch - 'a' + 1);
        }
        else if (ch >= 'A' && ch <= 'Z')
        {
            ch = static_cast<char>(ch - 'A' + 1);
        }
    }
    return ch;
}

void ClearOneShotModifiers(OskState& state) noexcept
{
    if (state.shift_state == OskModState::Sticky)
    {
        state.shift_state = OskModState::Off;
    }
    if (state.ctrl_state == OskModState::Sticky)
    {
        state.ctrl_state = OskModState::Off;
    }
    if (state.alt_state == OskModState::Sticky)
    {
        state.alt_state = OskModState::Off;
    }
    state.NoteModifierChange();
}

constinit OskState g_osk = {};
constinit bool g_osk_self_test_passed = false;

#ifndef DUETOS_HOST_TEST
void DefaultKernelOskSink(const OskEmittedKey& ev, void* /*user_ctx*/)
{
    // Esc with a sticky modifier armed cancels the modifier instead of
    // reaching the focused app; the matching release is swallowed too.
    static constinit bool s_esc_cancelled_sticky = false;
    if (ev.keycode == kOskKeyEsc && !ev.from_char_key)
    {
        if (!ev.is_release && (g_osk.ShiftActive() || g_osk.CtrlActive() || g_osk.AltActive()))
        {
            g_osk.shift_state = OskModState::Off;
            g_osk.ctrl_state = OskModState::Off;
            g_osk.alt_state = OskModState::Off;
            g_osk.NoteModifierChange();
            s_esc_cancelled_sticky = true;
            return;
        }
        if (ev.is_release && s_esc_cancelled_sticky)
        {
            s_esc_cancelled_sticky = false;
            return;
        }
    }
    // Everything else goes into the kernel keyboard queue, the same one the
    // PS/2 and USB HID keyboards feed. KbdReaderTask drains it, so the login
    // gate, the hotkey chain, the IME and per-app routing all see OSK keys
    // exactly like physical ones. KeyboardInjectEvent is IRQ-safe and does
    // not block, so calling it under CompositorLock is fine.
    //
    // The event carries the key's desktop input line (ev.source, set by the
    // press path from OskState::EmitSource): a key a Remote pointer pressed
    // is queued Remote, so the reader dispatches it on the Remote line.
    // Any other key is queued OnScreen (OskToKeyEvent): not a local
    // keyboard, so Ctrl+Alt+Del typed here never becomes the Secure
    // Attention Key and the secure screen ignores it.
    const input::KeyEvent ke = OskToKeyEvent(ev);
    if (ke.code == kOskKeyNone)
    {
        return;
    }
    input::KeyboardInjectEvent(ke);
}

u32 StrLenBounded(const char* s, u32 max_len)
{
    if (s == nullptr)
    {
        return 0u;
    }
    u32 n = 0u;
    while (n < max_len && s[n] != '\0')
    {
        ++n;
    }
    return n;
}

void DrawCenteredAscii(const OskRect& r, const char* text, u32 fg)
{
    if (text == nullptr || text[0] == '\0' || r.w < 8u || r.h < 8u)
    {
        return;
    }
    const u32 max_chars = r.w / 8u;
    const u32 len = StrLenBounded(text, max_chars);
    if (len == 0u)
    {
        return;
    }
    const u32 text_w = len * 8u;
    const u32 tx = r.x + (r.w - text_w) / 2u;
    const u32 ty = r.y + (r.h - 8u) / 2u;
    for (u32 i = 0u; i < len; ++i)
    {
        FramebufferDrawCharTransparent(tx + i * 8u, ty, text[i], fg);
    }
}

bool IsModifierOrActionKey(OskKeyKind kind)
{
    return kind != OskKeyKind::Char && kind != OskKeyKind::Space;
}

bool IsKeyLatched(const OskState& state, OskKeyKind kind, bool* out_locked)
{
    *out_locked = false;
    switch (kind)
    {
    case OskKeyKind::Shift:
        *out_locked = (state.shift_state == OskModState::Locked);
        return state.ShiftActive();
    case OskKeyKind::Ctrl:
        *out_locked = (state.ctrl_state == OskModState::Locked);
        return state.CtrlActive();
    case OskKeyKind::Alt:
        *out_locked = (state.alt_state == OskModState::Locked);
        return state.AltActive();
    case OskKeyKind::CapsLock:
        *out_locked = state.caps_lock;
        return state.caps_lock;
    case OskKeyKind::LayerSym:
        return state.base_layer == OskLayer::Sym || state.base_layer == OskLayer::SymAlt;
    case OskKeyKind::LayerSymAlt:
        return state.base_layer == OskLayer::SymAlt;
    default:
        return false;
    }
}

u32 CurrentTaskbarReserveH()
{
    const auto& t = ThemeCurrent();
    u32 h = (t.taskbar_height > 0u) ? t.taskbar_height : 44u;
    if (t.taskbar_island)
    {
        h += 2u * t.taskbar_inset;
    }
    return h;
}
#endif

} // namespace

const OskLayoutRow& OskLayerRow(OskLayer layer, u32 row) noexcept
{
    const u32 r = (row < kOskMaxRows) ? row : (kOskMaxRows - 1u);
    switch (layer)
    {
    case OskLayer::Shift:
        return kShiftRows[r];
    case OskLayer::Sym:
        return kSymRows[r];
    case OskLayer::SymAlt:
        return kSymAltRows[r];
    case OskLayer::Normal:
    default:
        return kNormalRows[r];
    }
}

OskRect ComputeOskKeyRect(const OskRect& panel, OskLayer layer, u32 row, u32 col) noexcept
{
    if (panel.IsEmpty() || row >= kOskMaxRows)
    {
        return OskRect{};
    }
    const OskLayoutRow& layout_row = OskLayerRow(layer, row);
    if (col >= layout_row.count || layout_row.count == 0u)
    {
        return OskRect{};
    }
    const u32 inner_x = panel.x + kOskPadX;
    const u32 inner_w = (panel.w > 2u * kOskPadX) ? (panel.w - 2u * kOskPadX) : 0u;
    const u32 grid_y = panel.y + kOskGripBarH + kOskPadY;
    const u32 grid_h = (panel.h > kOskGripBarH + 2u * kOskPadY) ? (panel.h - kOskGripBarH - 2u * kOskPadY) : 0u;
    const u32 total_gaps_y = (kOskMaxRows - 1u) * kOskKeyGapY;
    if (inner_w == 0u || grid_h <= total_gaps_y)
    {
        return OskRect{};
    }
    const u32 key_h = (grid_h - total_gaps_y) / kOskMaxRows;
    const u32 ky = grid_y + row * (key_h + kOskKeyGapY);

    const u32 total_gaps_x = (layout_row.count > 1u) ? ((layout_row.count - 1u) * kOskKeyGapX) : 0u;
    if (inner_w <= total_gaps_x)
    {
        return OskRect{};
    }
    const u32 usable_w = inner_w - total_gaps_x;

    u32 unit_acc = 0u;
    for (u32 i = 0u; i < col; ++i)
    {
        unit_acc += layout_row.keys[i].width_units;
    }
    const u32 unit_end = unit_acc + layout_row.keys[col].width_units;

    const u32 x0 = inner_x + col * kOskKeyGapX + (usable_w * unit_acc) / kOskTotalWidthUnits;
    const u32 x1 = inner_x + col * kOskKeyGapX + (usable_w * unit_end) / kOskTotalWidthUnits;
    const u32 kw = (x1 > x0) ? (x1 - x0) : 1u;
    return OskRect{x0, ky, kw, key_h};
}

OskHitResult OskHitTestKey(const OskState& state, u32 x, u32 y, u32 fb_w, u32 fb_h, u32 taskbar_h) noexcept
{
    OskHitResult out{};
    if (!state.visible)
    {
        return out;
    }
    const OskRect panel = ComputeOskRect(fb_w, fb_h, taskbar_h);
    if (!panel.Contains(x, y))
    {
        return out;
    }
    const OskRect close_btn = ComputeOskCloseButtonRect(panel);
    if (close_btn.Contains(x, y))
    {
        out.hit = true;
        out.is_close = true;
        return out;
    }
    const OskLayer layer = OskEffectiveLayer(state);
    for (u32 r = 0u; r < kOskMaxRows; ++r)
    {
        const OskLayoutRow& row = OskLayerRow(layer, r);
        for (u32 c = 0u; c < row.count; ++c)
        {
            const OskRect kr = ComputeOskKeyRect(panel, layer, r, c);
            if (kr.Contains(x, y))
            {
                out.hit = true;
                out.is_close = false;
                out.row = r;
                out.col = c;
                return out;
            }
        }
    }
    return out;
}

bool OskPressKey(OskState& state, u32 row, u32 col) noexcept
{
    if (!state.visible || row >= kOskMaxRows)
    {
        return false;
    }
    const OskLayer layer = OskEffectiveLayer(state);
    const OskLayoutRow& layout_row = OskLayerRow(layer, row);
    if (col >= layout_row.count)
    {
        return false;
    }
    const OskKey& key = layout_row.keys[col];
    state.has_pressed = true;
    state.pressed_close = false;
    state.pressed_row = row;
    state.pressed_col = col;
    state.pressed_emitted = false;
    state.pressed_ev = {};

    switch (key.kind)
    {
    case OskKeyKind::Shift:
        state.shift_state = CycleStickyModifier(state.shift_state);
        state.NoteModifierChange();
        return true;
    case OskKeyKind::Ctrl:
        state.ctrl_state = CycleStickyModifier(state.ctrl_state);
        state.NoteModifierChange();
        return true;
    case OskKeyKind::Alt:
        state.alt_state = CycleStickyModifier(state.alt_state);
        state.NoteModifierChange();
        return true;
    case OskKeyKind::CapsLock:
        state.caps_lock = !state.caps_lock;
        state.NoteModifierChange();
        return true;
    case OskKeyKind::LayerSym:
        if (state.base_layer == OskLayer::Sym || state.base_layer == OskLayer::SymAlt)
        {
            state.base_layer = OskLayer::Normal;
        }
        else
        {
            state.base_layer = OskLayer::Sym;
            state.shift_state = OskModState::Off;
            state.NoteModifierChange();
        }
        return true;
    case OskKeyKind::LayerSymAlt:
        state.base_layer = (state.base_layer == OskLayer::SymAlt) ? OskLayer::Sym : OskLayer::SymAlt;
        return true;
    case OskKeyKind::Dismiss:
        state.Hide();
        return true;
    default:
        break;
    }

    OskEmittedKey ev{};
    ev.modifiers = state.ActiveModifiers();
    ev.is_release = false;
    ev.source = state.EmitSource();
    if (key.kind == OskKeyKind::Char)
    {
        const bool apply_caps = (state.base_layer == OskLayer::Normal) && state.caps_lock;
        ev.ch = ApplyCapsAndCtrl(key.ch, apply_caps, state.ShiftActive(), state.CtrlActive());
        ev.keycode = static_cast<u16>(static_cast<u8>(ev.ch));
        ev.from_char_key = true;
    }
    else
    {
        ev.ch = key.ch;
        ev.keycode = key.keycode;
    }

    state.pressed_ev = ev;
    state.pressed_emitted = true;
    if (state.emit_fn != nullptr)
    {
        state.emit_fn(ev, state.emit_ctx);
    }
    return true;
}

bool OskReleaseKey(OskState& state) noexcept
{
    if (!state.has_pressed && !state.pressed_close)
    {
        return false;
    }
    if (state.pressed_emitted)
    {
        OskEmittedKey rel = state.pressed_ev;
        rel.is_release = true;
        if (state.emit_fn != nullptr)
        {
            state.emit_fn(rel, state.emit_ctx);
        }
        ClearOneShotModifiers(state);
    }
    state.has_pressed = false;
    state.pressed_close = false;
    state.pressed_emitted = false;
    state.pressed_ev = {};
    return true;
}

bool OskTapKey(OskState& state, u32 row, u32 col) noexcept
{
    if (!OskPressKey(state, row, col))
    {
        return false;
    }
    (void)OskReleaseKey(state);
    return true;
}

bool OskFeedMouse(OskState& state, u32 x, u32 y, bool press_edge, bool release_edge, u32 fb_w, u32 fb_h,
                  u32 taskbar_h) noexcept
{
    if (!state.visible)
    {
        return false;
    }
    const OskRect panel = ComputeOskRect(fb_w, fb_h, taskbar_h);
    const bool inside = panel.Contains(x, y);
    const OskHitResult hit = OskHitTestKey(state, x, y, fb_w, fb_h, taskbar_h);

    const bool prev_has_hover = state.has_hover;
    const bool prev_hover_close = state.hover_close;
    const u32 prev_hover_row = state.hover_row;
    const u32 prev_hover_col = state.hover_col;

    state.has_hover = hit.hit && !hit.is_close;
    state.hover_close = hit.hit && hit.is_close;
    if (state.has_hover)
    {
        state.hover_row = hit.row;
        state.hover_col = hit.col;
    }

    const bool hover_changed =
        (state.has_hover != prev_has_hover) || (state.hover_close != prev_hover_close) ||
        (state.has_hover && (state.hover_row != prev_hover_row || state.hover_col != prev_hover_col));

    if (press_edge && inside)
    {
        if (hit.hit && hit.is_close)
        {
            state.pressed_close = true;
            state.has_pressed = false;
            return true;
        }
        if (hit.hit)
        {
            return OskPressKey(state, hit.row, hit.col);
        }
        return true;
    }

    if (release_edge)
    {
        if (state.pressed_close)
        {
            const bool confirm_close = hit.hit && hit.is_close;
            state.pressed_close = false;
            if (confirm_close)
            {
                state.Hide();
            }
            return true;
        }
        if (state.has_pressed)
        {
            (void)OskReleaseKey(state);
            return true;
        }
    }

    return hover_changed;
}

bool OskRunCoreSelfTest() noexcept
{
    struct Capture
    {
        OskEmittedKey events[32];
        u32 count;
    };
    Capture cap{};
    auto sink = [](const OskEmittedKey& ev, void* ctx)
    {
        auto* c = static_cast<Capture*>(ctx);
        if (c->count < 32u)
        {
            c->events[c->count++] = ev;
        }
    };

    // 1. Docked bottom-center geometry across standard resolutions.
    constexpr u32 kResW[3] = {1024u, 1280u, 1920u};
    constexpr u32 kResH[3] = {768u, 720u, 1080u};
    for (u32 i = 0u; i < 3u; ++i)
    {
        const OskRect r = ComputeOskRect(kResW[i], kResH[i], 44u);
        if (r.IsEmpty() || r.x + r.w > kResW[i] || r.y + r.h > kResH[i] - 44u)
        {
            return false;
        }
        const OskRect cb = ComputeOskCloseButtonRect(r);
        if (cb.IsEmpty() || !r.Contains(cb.x, cb.y))
        {
            return false;
        }
    }
    if (!ComputeOskRect(120u, 100u, 44u).IsEmpty())
    {
        return false;
    }

    OskState st{};
    st.emit_fn = sink;
    st.emit_ctx = &cap;
    st.Show();

    // 2. Hit-test 'a' (row 2, col 1) and click through OskFeedMouse.
    const OskRect panel = ComputeOskRect(1024u, 768u, 44u);
    const OskRect key_a = ComputeOskKeyRect(panel, OskLayer::Normal, 2u, 1u);
    const OskHitResult hit_a = OskHitTestKey(st, key_a.x + key_a.w / 2u, key_a.y + key_a.h / 2u, 1024u, 768u, 44u);
    if (!hit_a.hit || hit_a.is_close || hit_a.row != 2u || hit_a.col != 1u)
    {
        return false;
    }
    (void)OskFeedMouse(st, key_a.x + 4u, key_a.y + 4u, true, false, 1024u, 768u, 44u);
    (void)OskFeedMouse(st, key_a.x + 4u, key_a.y + 4u, false, true, 1024u, 768u, 44u);
    if (cap.count != 2u || cap.events[0].ch != 'a' || cap.events[0].is_release || !cap.events[1].is_release)
    {
        return false;
    }

    // 3. Sticky Shift -> uppercase 'A' -> auto-clears back to Normal.
    (void)OskTapKey(st, 3u, 0u); // Shift -> Sticky
    if (!st.ShiftActive() || OskEffectiveLayer(st) != OskLayer::Shift)
    {
        return false;
    }
    (void)OskTapKey(st, 2u, 1u); // 'A'
    if (cap.count != 4u || cap.events[2].ch != 'A' || (cap.events[2].modifiers & kOskModShift) == 0u ||
        st.ShiftActive())
    {
        return false;
    }

    // 4. CapsLock -> uppercase 'A', then Shift+CapsLock -> lowercase 'a'.
    (void)OskTapKey(st, 2u, 0u); // CapsLock ON
    (void)OskTapKey(st, 2u, 1u); // 'A'
    if (cap.events[4].ch != 'A')
    {
        return false;
    }
    (void)OskTapKey(st, 2u, 0u); // CapsLock OFF

    // 5. Ctrl sticky + 'c' -> 0x03 (Ctrl+C).
    (void)OskTapKey(st, 4u, 1u); // Ctrl -> Sticky
    (void)OskTapKey(st, 3u, 3u); // 'c'
    if (cap.events[6].ch != 0x03 || (cap.events[6].modifiers & kOskModCtrl) == 0u || st.CtrlActive())
    {
        return false;
    }

    // 6. Symbols (`123`) -> SymAlt (`#+=`) -> emit '{' -> back to Normal.
    (void)OskTapKey(st, 4u, 0u); // Normal -> Sym
    if (OskEffectiveLayer(st) != OskLayer::Sym)
    {
        return false;
    }
    (void)OskTapKey(st, 2u, 0u); // Sym -> SymAlt
    if (OskEffectiveLayer(st) != OskLayer::SymAlt)
    {
        return false;
    }
    (void)OskTapKey(st, 1u, 1u); // '{'
    if (cap.events[8].ch != '{')
    {
        return false;
    }
    (void)OskTapKey(st, 4u, 0u); // SymAlt -> Normal
    if (OskEffectiveLayer(st) != OskLayer::Normal)
    {
        return false;
    }

    // 7. Navigation ArrowUp + Close grip dismiss.
    (void)OskTapKey(st, 4u, 5u); // ArrowUp
    if (cap.events[10].keycode != kOskKeyArrowUp)
    {
        return false;
    }
    const OskRect cb = ComputeOskCloseButtonRect(panel);
    (void)OskFeedMouse(st, cb.x + 2u, cb.y + 2u, true, false, 1024u, 768u, 44u);
    (void)OskFeedMouse(st, cb.x + 2u, cb.y + 2u, false, true, 1024u, 768u, 44u);
    if (st.visible)
    {
        return false;
    }
    return true;
}

void OskShow()
{
#ifndef DUETOS_HOST_TEST
    if (g_osk.emit_fn == nullptr)
    {
        g_osk.emit_fn = &DefaultKernelOskSink;
        g_osk.emit_ctx = nullptr;
    }
#endif
    g_osk.Show();
}

void OskHide()
{
    const bool was_visible = g_osk.visible;
    g_osk.Hide();
#ifndef DUETOS_HOST_TEST
    if (was_visible && FramebufferAvailable())
    {
        FramebufferDropSnapshot();
    }
#else
    (void)was_visible;
#endif
}

void OskToggle()
{
    if (g_osk.visible)
    {
        OskHide();
    }
    else
    {
        OskShow();
    }
}

void OskClearHover()
{
    g_osk.has_hover = false;
    g_osk.hover_close = false;
}

bool OskIsVisible()
{
    return g_osk.visible;
}

#ifndef DUETOS_HOST_TEST
bool OskToggleWithNotice(bool announce)
{
    OskToggle();
    const bool on = g_osk.visible;
    if (announce)
    {
        NotifyShow(on ? "on-screen keyboard on" : "on-screen keyboard off");
        arch::SerialWrite(on ? "[ui] osk on\n" : "[ui] osk off\n");
    }
    return on;
}
#endif

void OskSetEmitSink(OskKeyEmitFn fn, void* user_ctx)
{
    g_osk.emit_fn = fn;
    g_osk.emit_ctx = (fn != nullptr) ? user_ctx : nullptr;
}

#ifndef DUETOS_HOST_TEST

bool OskContains(u32 x, u32 y)
{
    if (!g_osk.visible || !FramebufferAvailable())
    {
        return false;
    }
    const FramebufferInfo fb = FramebufferGet();
    const OskRect panel = ComputeOskRect(fb.width, fb.height, CurrentTaskbarReserveH());
    return panel.Contains(x, y);
}

bool OskHandleMouse(u32 x, u32 y, bool press_edge, bool release_edge)
{
    if (!g_osk.visible || !FramebufferAvailable())
    {
        return false;
    }
    if (g_osk.emit_fn == nullptr)
    {
        g_osk.emit_fn = &DefaultKernelOskSink;
        g_osk.emit_ctx = nullptr;
    }
    // The line of the pointer packet the mouse reader is dispatching: every
    // key this feed emits, and every modifier it arms, belongs to that line.
    g_osk.feed_source = input::CurrentDesktopInputSource();
    const FramebufferInfo fb = FramebufferGet();
    const bool was_visible = g_osk.visible;
    const bool consumed =
        OskFeedMouse(g_osk, x, y, press_edge, release_edge, fb.width, fb.height, CurrentTaskbarReserveH());
    if (was_visible && !g_osk.visible)
    {
        FramebufferDropSnapshot();
    }
    return consumed;
}

OskRect OskPanelRect()
{
    if (!g_osk.visible || !FramebufferAvailable())
    {
        return OskRect{};
    }
    const FramebufferInfo fb = FramebufferGet();
    return ComputeOskRect(fb.width, fb.height, CurrentTaskbarReserveH());
}

void OskPaint()
{
    if (!g_osk.visible || !FramebufferAvailable())
    {
        return;
    }
    const FramebufferInfo fb = FramebufferGet();
    const OskRect panel = ComputeOskRect(fb.width, fb.height, CurrentTaskbarReserveH());
    if (panel.IsEmpty())
    {
        return;
    }

    const ThemeId tid = ThemeCurrentId();
    const Theme& theme = ThemeCurrent();
    const ShellStyleConfig& style = ShellStyleCurrent();
    const bool aero = IsDuetAeroTheme(tid);
    const AeroGlassTokens glass = AeroGlassTokensForTheme(tid);
    const bool high_contrast = (tid == ThemeId::HighContrast);
    const bool light = (tid == ThemeId::DuetLight || tid == ThemeId::DuetAeroLight);

    const u32 accent_rgb = aero ? glass.accent_primary_rgb : theme.taskbar_accent;
    const u32 accent_lock_rgb =
        aero ? glass.accent_peer_rgb : ((theme.accent_peer != 0u) ? theme.accent_peer : accent_rgb);
    const u32 panel_bg_rgb = high_contrast
                                 ? 0x00000000u
                                 : (aero ? (glass.window_bg_argb & 0x00FFFFFFu) : (light ? 0x00E4EBF4u : 0x00131A26u));
    const u32 grip_bg_rgb =
        high_contrast ? 0x00181818u : (light ? 0x00D0DCEBu : (aero ? glass.titlebar_active_bot_rgb : 0x001B2434u));
    const u32 border_rgb =
        high_contrast ? 0x00FFFFFFu : (aero ? (glass.border_active_argb & 0x00FFFFFFu) : theme.window_border);
    const u32 ink_rgb = high_contrast ? 0x00FFFFFFu : (light ? 0x00101828u : 0x00EEF4FCu);
    const u32 ink_dim_rgb = high_contrast ? 0x00FFFF00u : (light ? 0x00475569u : 0x0094A3B8u);

    const u32 key_bg_normal = high_contrast ? 0x00101010u : (light ? 0x00F8FAFCu : 0x001F293Bu);
    const u32 key_bg_special = high_contrast ? 0x00202020u : (light ? 0x00DCE5F2u : 0x00172030u);
    const u32 key_bg_hover = high_contrast ? 0x00FFFF00u : (light ? 0x00E0F2FEu : 0x002B3B54u);
    const u32 key_bg_pressed = high_contrast ? 0x0000FFFFu : accent_rgb;
    const u32 key_ink_hover = high_contrast ? 0x00000000u : ink_rgb;
    const u32 key_ink_pressed = light ? 0x00FFFFFFu : 0x00040A14u;
    const u32 key_bevel_hi = high_contrast ? 0x00FFFFFFu : (light ? 0x00FFFFFFu : 0x003B4B66u);
    const u32 key_bevel_lo = high_contrast ? 0x00808080u : (light ? 0x0094A3B8u : 0x00090E18u);

    const u32 radius = high_contrast ? 0u : ((theme.window_radius > 0u) ? theme.window_radius : 6u);
    const bool use_tactility = ThemeTactilityEffective() && !high_contrast;

    if (use_tactility)
    {
        FramebufferDropShadow(panel.x, panel.y, panel.w, panel.h, 6u, 110u);
    }

    // Panel surface (respects ShellStyleConfig::glass_refraction).
    if (aero && use_tactility && style.glass_refraction != ShellGlassMode::Solid && FramebufferComposeActive())
    {
        const u32 tint = (static_cast<u32>(glass.glass_alpha) << 24u) | panel_bg_rgb;
        (void)FramebufferApplyBackdropBlur(panel.x, panel.y, panel.w, panel.h, 4u, 1u, tint, radius);
    }
    else
    {
        FramebufferFillRoundRect(panel.x, panel.y, panel.w, panel.h, radius, panel_bg_rgb);
    }

    // Top grip bar + close button.
    FramebufferFillRect(panel.x + 1u, panel.y + 1u, panel.w - 2u, kOskGripBarH - 1u, grip_bg_rgb);
    FramebufferFillRect(panel.x + 1u, panel.y + kOskGripBarH, panel.w - 2u, 1u, border_rgb);
    FramebufferDrawRoundRect(panel.x, panel.y, panel.w, panel.h, radius, border_rgb);

    // Title + active layer pill + modifier LED strip in grip bar.
    const OskLayer layer = OskEffectiveLayer(g_osk);
    const char* layer_tag = "ABC";
    if (layer == OskLayer::Shift)
    {
        layer_tag = "SHIFT";
    }
    else if (layer == OskLayer::Sym)
    {
        layer_tag = "123";
    }
    else if (layer == OskLayer::SymAlt)
    {
        layer_tag = "#+=";
    }
    FramebufferDrawStringTransparent(panel.x + kOskPadX, panel.y + 7u, "OSK", ink_rgb);
    FramebufferDrawStringTransparent(panel.x + kOskPadX + 36u, panel.y + 7u, layer_tag, accent_rgb);

    // Dismiss [X] close grip bounds computed before LED strip so narrow
    // panels (down to 240 px) keep LED badges clear of the close button.
    const OskRect close_btn = ComputeOskCloseButtonRect(panel);

    // Modifier LED status badges in grip bar.
    const u32 led_y = panel.y + 7u;
    u32 led_x = panel.x + kOskPadX + 96u;
    auto draw_led = [&](const char* tag, bool active, bool locked)
    {
        constexpr u32 kLedBadgeW = 34u; // 4px dot + 3px gap + 3*8px label + 3px margin
        if (led_x + kLedBadgeW > close_btn.x)
        {
            return;
        }
        const u32 col = active ? (locked ? accent_lock_rgb : accent_rgb) : ink_dim_rgb;
        FramebufferFillRect(led_x, led_y + 2u, 4u, 4u, col);
        FramebufferDrawStringTransparent(led_x + 7u, led_y, tag, col);
        led_x += 44u;
    };
    draw_led("SHF", g_osk.ShiftActive(), g_osk.shift_state == OskModState::Locked);
    draw_led("CAP", g_osk.caps_lock, g_osk.caps_lock);
    draw_led("CTL", g_osk.CtrlActive(), g_osk.ctrl_state == OskModState::Locked);
    draw_led("ALT", g_osk.AltActive(), g_osk.alt_state == OskModState::Locked);

    // Dismiss [X] close grip.
    const u32 close_bg = (g_osk.pressed_close || g_osk.hover_close) ? theme.window_close : key_bg_special;
    const u32 close_fg = (g_osk.pressed_close || g_osk.hover_close) ? 0x00FFFFFFu : ink_rgb;
    FramebufferFillRect(close_btn.x, close_btn.y, close_btn.w, close_btn.h, close_bg);
    FramebufferDrawRect(close_btn.x, close_btn.y, close_btn.w, close_btn.h, border_rgb, 1u);
    DrawCenteredAscii(close_btn, "X", close_fg);

    // Paint every keycap with tactile bevels + sticky modifier LED highlights.
    for (u32 r = 0u; r < kOskMaxRows; ++r)
    {
        const OskLayoutRow& row = OskLayerRow(layer, r);
        for (u32 c = 0u; c < row.count; ++c)
        {
            const OskKey& key = row.keys[c];
            const OskRect kr = ComputeOskKeyRect(panel, layer, r, c);
            if (kr.IsEmpty())
            {
                continue;
            }
            const bool is_pressed = g_osk.has_pressed && g_osk.pressed_row == r && g_osk.pressed_col == c;
            const bool is_hover = g_osk.has_hover && g_osk.hover_row == r && g_osk.hover_col == c;
            bool is_locked = false;
            const bool is_latched = IsKeyLatched(g_osk, key.kind, &is_locked);

            u32 fill = IsModifierOrActionKey(key.kind) ? key_bg_special : key_bg_normal;
            u32 fg = ink_rgb;
            if (is_pressed)
            {
                fill = key_bg_pressed;
                fg = key_ink_pressed;
            }
            else if (is_hover)
            {
                fill = key_bg_hover;
                fg = key_ink_hover;
            }
            else if (is_latched)
            {
                fill = is_locked ? accent_lock_rgb : accent_rgb;
                fg = high_contrast ? 0x00000000u : (light ? 0x00FFFFFFu : 0x00040A14u);
            }

            FramebufferFillRect(kr.x, kr.y, kr.w, kr.h, fill);

            // Crisp keycap bevels: top highlight + bottom shadow edge.
            if (kr.w > 2u && kr.h > 2u)
            {
                FramebufferFillRect(kr.x + 1u, kr.y, kr.w - 2u, 1u, is_pressed ? key_bevel_lo : key_bevel_hi);
                FramebufferFillRect(kr.x + 1u, kr.y + kr.h - 1u, kr.w - 2u, 1u,
                                    is_pressed ? key_bevel_hi : key_bevel_lo);
                FramebufferDrawRect(kr.x, kr.y, kr.w, kr.h, is_hover ? accent_rgb : key_bevel_lo, 1u);
            }

            // Sticky/locked LED indicator dot at top-right of modifier keycaps.
            if (is_latched && kr.w >= 14u && kr.h >= 10u)
            {
                const u32 led_rgb = is_locked ? 0x00FFFFFFu : 0x00E0F2FEu;
                FramebufferFillRect(kr.x + kr.w - 7u, kr.y + 3u, 4u, 4u, led_rgb);
            }

            // Display uppercase label when CapsLock is active on Normal alpha keys.
            char single_buf[2] = {};
            const char* label = key.label;
            if (key.kind == OskKeyKind::Char && g_osk.base_layer == OskLayer::Normal && g_osk.caps_lock)
            {
                const char disp = ApplyCapsAndCtrl(key.ch, true, g_osk.ShiftActive(), false);
                single_buf[0] = disp;
                single_buf[1] = '\0';
                label = single_buf;
            }
            DrawCenteredAscii(kr, label, fg);
        }
    }
}

void OskSelfTest()
{
    const bool ok = OskRunCoreSelfTest();
    // Guarantee desktop boots/soaks start with OSK hidden and zero screen dirt.
    g_osk.ResetModifiers();
    g_osk.Hide();
    g_osk_self_test_passed = ok && !OskIsVisible();
    if (g_osk_self_test_passed)
    {
        arch::SerialWrite("[osk-selftest] PASS (layers,sticky-mods,hit-test,emit-sink,hidden)\n");
    }
    else
    {
        arch::SerialWrite("[osk-selftest] FAIL\n");
    }
}

#else // DUETOS_HOST_TEST

bool OskContains(u32 x, u32 y)
{
    if (!g_osk.visible)
    {
        return false;
    }
    const OskRect panel = ComputeOskRect(1024u, 768u, 44u);
    return panel.Contains(x, y);
}

bool OskHandleMouse(u32 x, u32 y, bool press_edge, bool release_edge)
{
    return OskFeedMouse(g_osk, x, y, press_edge, release_edge, 1024u, 768u, 44u);
}

OskRect OskPanelRect()
{
    return g_osk.visible ? ComputeOskRect(1024u, 768u, 44u) : OskRect{};
}

void OskPaint() {}

void OskSelfTest()
{
    const bool ok = OskRunCoreSelfTest();
    g_osk.ResetModifiers();
    g_osk.Hide();
    g_osk_self_test_passed = ok && !OskIsVisible();
}

#endif // DUETOS_HOST_TEST

bool OskSelfTestPassed()
{
    return g_osk_self_test_passed;
}

} // namespace duetos::drivers::video
