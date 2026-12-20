// test_osk_reachability_l06.cpp - on-screen keyboard key delivery.
//
// The default OSK sink injects into the kernel keyboard queue
// (`input::KeyEvent`), so OSK keys reach the hotkey chain, the IME and the
// focused app like physical keys. That queue carries the LETTER plus the Ctrl
// modifier bit for a control chord, while the OSK state machine resolves a
// Ctrl-latched character key to its C0 control byte. `OskKeyEventCode` is the
// translation; this test pins it through the real press path:
//   - Ctrl + 'c' reaches the queue as 'c' with the Ctrl bit (not 0x03);
//   - Ctrl + 'h' stays distinct from the Backspace key although both emit
//     keycode 0x08 with Ctrl latched;
//   - plain characters, Shift characters and named keys pass through.

#include "drivers/video/osk.h"
#include "host_test_helper.h"

namespace
{

using namespace duetos::drivers::video;
using duetos::u16;
using duetos::u32;
using duetos::u8;

struct Capture
{
    OskEmittedKey press[8] = {};
    u32 presses = 0;
    u32 releases = 0;
};

void Sink(const OskEmittedKey& ev, void* ctx)
{
    auto* cap = static_cast<Capture*>(ctx);
    if (ev.is_release)
    {
        ++cap->releases;
        return;
    }
    if (cap->presses < 8)
    {
        cap->press[cap->presses] = ev;
    }
    ++cap->presses;
}

// Locate a key on `layer` by kind (and character for Char keys).
bool FindKey(OskLayer layer, OskKeyKind kind, char ch, u32* out_row, u32* out_col)
{
    for (u32 r = 0; r < kOskMaxRows; ++r)
    {
        const OskLayoutRow& row = OskLayerRow(layer, r);
        for (u32 c = 0; c < row.count; ++c)
        {
            if (row.keys[c].kind == kind && (kind != OskKeyKind::Char || row.keys[c].ch == ch))
            {
                *out_row = r;
                *out_col = c;
                return true;
            }
        }
    }
    return false;
}

OskEmittedKey TapAndGet(OskState& st, Capture& cap, OskKeyKind kind, char ch)
{
    u32 r = 0;
    u32 c = 0;
    const bool found = FindKey(OskEffectiveLayer(st), kind, ch, &r, &c);
    EXPECT_TRUE(found);
    const u32 before = cap.presses;
    if (found)
    {
        (void)OskTapKey(st, r, c);
    }
    EXPECT_EQ(cap.presses, before + 1u);
    return (cap.presses > 0 && cap.presses <= 8) ? cap.press[cap.presses - 1] : OskEmittedKey{};
}

void LatchCtrl(OskState& st)
{
    u32 r = 0;
    u32 c = 0;
    EXPECT_TRUE(FindKey(OskEffectiveLayer(st), OskKeyKind::Ctrl, '\0', &r, &c));
    (void)OskTapKey(st, r, c);
    EXPECT_TRUE(st.CtrlActive());
}

void TestKeyEventCodeThroughPressPath()
{
    OskState st{};
    Capture cap{};
    st.Show();
    st.emit_fn = &Sink;
    st.emit_ctx = &cap;

    // Plain character: passes through.
    OskEmittedKey ev = TapAndGet(st, cap, OskKeyKind::Char, 'a');
    EXPECT_TRUE(ev.from_char_key);
    EXPECT_EQ(OskKeyEventCode(ev), static_cast<u16>('a'));
    EXPECT_EQ(static_cast<u32>(ev.modifiers), 0u);

    // Ctrl + c: the state machine emits 0x03; the queue gets 'c' + Ctrl.
    LatchCtrl(st);
    ev = TapAndGet(st, cap, OskKeyKind::Char, 'c');
    EXPECT_TRUE(ev.from_char_key);
    EXPECT_EQ(static_cast<u32>(ev.keycode), 0x03u);
    EXPECT_TRUE((ev.modifiers & kOskModCtrl) != 0u);
    EXPECT_EQ(OskKeyEventCode(ev), static_cast<u16>('c'));

    // Ctrl + h (0x08) is not Backspace.
    LatchCtrl(st);
    ev = TapAndGet(st, cap, OskKeyKind::Char, 'h');
    EXPECT_TRUE(ev.from_char_key);
    EXPECT_EQ(static_cast<u32>(ev.keycode), 0x08u);
    EXPECT_EQ(OskKeyEventCode(ev), static_cast<u16>('h'));

    // Ctrl + Backspace key stays Backspace.
    LatchCtrl(st);
    ev = TapAndGet(st, cap, OskKeyKind::Backspace, '\0');
    EXPECT_FALSE(ev.from_char_key);
    EXPECT_TRUE((ev.modifiers & kOskModCtrl) != 0u);
    EXPECT_EQ(OskKeyEventCode(ev), kOskKeyBackspace);

    // Named keys pass through.
    ev = TapAndGet(st, cap, OskKeyKind::ArrowUp, '\0');
    EXPECT_FALSE(ev.from_char_key);
    EXPECT_EQ(OskKeyEventCode(ev), kOskKeyArrowUp);
    ev = TapAndGet(st, cap, OskKeyKind::Enter, '\0');
    EXPECT_EQ(OskKeyEventCode(ev), kOskKeyEnter);
    ev = TapAndGet(st, cap, OskKeyKind::Esc, '\0');
    EXPECT_FALSE(ev.from_char_key);
    EXPECT_EQ(OskKeyEventCode(ev), kOskKeyEsc);

    // Every press had its release.
    EXPECT_EQ(cap.releases, cap.presses);
}

void TestKeyEventCodeTable()
{
    OskEmittedKey ev{};
    ev.from_char_key = true;
    ev.modifiers = kOskModCtrl;
    ev.keycode = 0x01u;
    EXPECT_EQ(OskKeyEventCode(ev), static_cast<u16>('a'));
    ev.keycode = 0x1Au;
    EXPECT_EQ(OskKeyEventCode(ev), static_cast<u16>('z'));
    // Shift picks the upper-case letter (handlers accept either case).
    ev.modifiers = static_cast<u8>(kOskModCtrl | kOskModShift);
    ev.keycode = 0x0Fu;
    EXPECT_EQ(OskKeyEventCode(ev), static_cast<u16>('O'));
    // Without Ctrl a low keycode is not remapped.
    ev.modifiers = 0u;
    ev.keycode = 0x03u;
    EXPECT_EQ(OskKeyEventCode(ev), static_cast<u16>(0x03u));
    // A named key with Ctrl latched is not remapped.
    ev.from_char_key = false;
    ev.modifiers = kOskModCtrl;
    ev.keycode = kOskKeyTab;
    EXPECT_EQ(OskKeyEventCode(ev), kOskKeyTab);
    // Printable characters with Ctrl latched (digits, punctuation) pass through.
    ev.from_char_key = true;
    ev.keycode = static_cast<u16>('1');
    EXPECT_EQ(OskKeyEventCode(ev), static_cast<u16>('1'));
}

void TestGlobalToggleVisibility()
{
    OskHide();
    EXPECT_FALSE(OskIsVisible());
    OskToggle();
    EXPECT_TRUE(OskIsVisible());
    OskToggle();
    EXPECT_FALSE(OskIsVisible());
    OskHide(); // idempotent
    EXPECT_FALSE(OskIsVisible());
}

} // namespace

int main()
{
    TestKeyEventCodeThroughPressPath();
    TestKeyEventCodeTable();
    TestGlobalToggleVisibility();
    return duetos_host_test::finish_main("osk_reachability_l06");
}
