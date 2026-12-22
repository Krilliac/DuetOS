// Hosted regression test for the AltGr level and the European extra key
// (x-a11y-03-altgr-iso-key). The layouts were lower / upper tables only, so a
// German, French or British keyboard could not type @ \ | { } [ ] ~ < >.
//
// Real code under test: keymaps.cpp (tables), hid_keyboard.cpp (USB and
// Bluetooth keys) and, verbatim from ps2kbd.cpp, Ps2KeyboardReadEvent with its
// modifier helpers. The scan-code source and the inject ring are test doubles.

#include "host_test_helper.h"

#include "drivers/input/hid_keyboard.h"
#include "drivers/input/held_keys.h"
#include "drivers/input/keymaps.h"
#include "drivers/input/ps2_modifiers.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/input/secure_attention_key.h"
#include "sync/spinlock.h"

#include <deque>
#include <initializer_list>
#include <set>
#include <string>

namespace duetos::arch
{
void Cli() {}
void Sti() {}
void SerialWrite(const char*) {}
} // namespace duetos::arch

namespace duetos::core
{
[[noreturn]] void Panic(const char* subsystem, const char* message)
{
    std::fprintf(stderr, "PANIC %s: %s\n", subsystem, message);
    std::exit(1);
}
} // namespace duetos::core

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

namespace duetos::drivers::input
{

namespace
{
#include "altgr_scan_consts_a.inc"
#include "altgr_scan_consts_b.inc"

std::deque<u8> g_script;
const Keymap* g_keymap = &kKeymapDefault;
bool g_extended_pending = false;
Ps2ModifierState g_mods{};
HeldKeys g_held_keys{};
u64 g_reset_done = 0;
u8 g_scan_again = 0;
SakFilter g_sak{};
bool g_inject_served_last = false;
KeyEvent g_unread_event{};
bool g_unread_pending = false;
#include "altgr_ahead.inc"
#include "altgr_ring.inc"
#include "altgr_ring_pop.inc"
#include "altgr_held.inc"

bool InjectRingPop(KeyEvent*)
{
    return false;
}
} // namespace

u8 Ps2KeyboardRead()
{
    if (g_script.empty())
    {
        std::fprintf(stderr, "FAIL: scan-code script ran dry\n");
        std::exit(1);
    }
    const u8 b = g_script.front();
    g_script.pop_front();
    return b;
}

const Keymap& Ps2KeyboardActiveKeymap()
{
    return *g_keymap;
}

void KeyboardInjectEvent(const KeyEvent&) {}

namespace
{
#include "altgr_current_modifiers.inc"
#include "altgr_delete_modifiers.inc"
#include "altgr_translate_ext.inc"
#include "altgr_translate_fkey.inc"
u8 TryReadScanCode()
{
    return 0; // only KeyboardLookAhead asks
}
#include "altgr_read_key_rings.inc"
} // namespace

#include "altgr_read_event.inc"

} // namespace duetos::drivers::input

using namespace duetos::drivers::input;
using duetos::u16;
using duetos::u32;
using duetos::u8;

namespace
{

constexpr u8 kIsoKey = 0x56;
constexpr u8 kSpace = 0x39;
constexpr u8 kKeyZ = 0x2C; // the US 'z' key

void Use(KeyboardLayout layout)
{
    g_keymap = KeymapForLayout(layout);
    if (g_keymap == nullptr)
    {
        EXPECT_TRUE(g_keymap != nullptr);
        g_keymap = &kKeymapDefault;
    }
    g_script.clear();
    g_mods = Ps2ModifierState{};
    g_held_keys = HeldKeys{};
    CapsLockSet(false);
    g_extended_pending = false;
    g_sak = SakFilter{};
}

char Glyph(KeyboardLayout layout, u8 code, bool shift, bool altgr)
{
    const Keymap* map = KeymapForLayout(layout);
    return (map == nullptr) ? '\0' : KeymapGlyph(*map, code, shift, altgr, false);
}

// Every character the layout can type at any level.
std::string Repertoire(KeyboardLayout layout)
{
    std::string out;
    for (u32 code = 0; code < kKeymapSize; ++code)
    {
        for (int level = 0; level < 3; ++level)
        {
            const char ch = Glyph(layout, static_cast<u8>(code), level == 1, level == 2);
            if (ch != 0 && out.find(ch) == std::string::npos)
                out.push_back(ch);
        }
    }
    return out;
}

struct Want
{
    KeyboardLayout layout;
    u8 code;
    char lower, upper, altgr;
};

void TestTables()
{
    constexpr KeyboardLayout DE = KeyboardLayout::DE;
    constexpr KeyboardLayout FR = KeyboardLayout::FR;
    constexpr KeyboardLayout UK = KeyboardLayout::UK;
    const Want wants[] = {
        // kbdgr: AltGr + Q 7 8 9 0 sz + and the < > | key.
        {DE, 0x10, 'q', 'Q', '@'},
        {DE, 0x08, '7', '/', '{'},
        {DE, 0x09, '8', '(', '['},
        {DE, 0x0A, '9', ')', ']'},
        {DE, 0x0B, '0', '=', '}'},
        {DE, 0x0C, 0, '?', '\\'},
        {DE, 0x1B, '+', '*', '~'},
        {DE, kIsoKey, '<', '>', '|'},
        // kbdfr: the third level sits on the digit row.
        {FR, 0x03, 0, '2', '~'},
        {FR, 0x04, '"', '3', '#'},
        {FR, 0x05, '\'', '4', '{'},
        {FR, 0x06, '(', '5', '['},
        {FR, 0x07, '-', '6', '|'},
        {FR, 0x08, 0, '7', '`'},
        {FR, 0x09, '_', '8', '\\'},
        {FR, 0x0A, 0, '9', '^'},
        {FR, 0x0B, 0, '0', '@'},
        {FR, 0x0C, ')', 0, ']'},
        {FR, 0x0D, '=', '+', '}'},
        {FR, kIsoKey, '<', '>', 0},
    };
    for (const Want& w : wants)
    {
        const char lower = Glyph(w.layout, w.code, false, false);
        const char upper = Glyph(w.layout, w.code, true, false);
        const char altgr = Glyph(w.layout, w.code, false, true);
        if (lower != w.lower || upper != w.upper || altgr != w.altgr)
        {
            std::fprintf(stderr, "layout %d key 0x%02x: got %d/%d/%d want %d/%d/%d\n", int(w.layout), w.code, lower,
                         upper, altgr, w.lower, w.upper, w.altgr);
        }
        EXPECT_EQ(lower, w.lower);
        EXPECT_EQ(upper, w.upper);
        EXPECT_EQ(altgr, w.altgr);
    }
    // The British layout has no ASCII on AltGr; its extra key is \ |.
    EXPECT_EQ(Glyph(UK, kIsoKey, false, false), '\\');
    EXPECT_EQ(Glyph(UK, kIsoKey, true, false), '|');
    // AltGr plus space still types a space.
    EXPECT_EQ(Glyph(DE, kSpace, false, true), ' ');
    EXPECT_EQ(Glyph(FR, kSpace, false, true), ' ');
}

// A shell needs the whole printable ASCII set on every layout.
void TestEveryLayoutTypesAllOfAscii()
{
    for (u8 id = 0; id < 16; ++id)
    {
        const KeyboardLayout layout = static_cast<KeyboardLayout>(id);
        if (KeymapForLayout(layout) == nullptr)
            continue;
        const std::string rep = Repertoire(layout);
        std::string missing;
        for (char ch = 0x20; ch < 0x7F; ++ch)
        {
            if (rep.find(ch) == std::string::npos)
                missing.push_back(ch);
        }
        if (!missing.empty())
            std::fprintf(stderr, "layout %d cannot type: %s\n", int(id), missing.c_str());
        EXPECT_TRUE(missing.empty());
    }
    EXPECT_TRUE(KeymapForLayout(static_cast<KeyboardLayout>(6)) != nullptr); // Spanish
}

KeyEvent Ps2(std::initializer_list<u8> bytes, int events)
{
    for (u8 b : bytes)
        g_script.push_back(b);
    KeyEvent ev{};
    for (int i = 0; i < events; ++i)
        ev = Ps2KeyboardReadEvent();
    return ev;
}

void TestPs2AltGr()
{
    Use(KeyboardLayout::DE);
    KeyEvent ev = Ps2({0xE0, 0x38}, 1); // right Alt down
    EXPECT_EQ(ev.modifiers, 0);
    ev = Ps2({0x10}, 1);
    EXPECT_EQ(ev.code, u16{'@'});
    EXPECT_EQ(ev.modifiers, 0);
    ev = Ps2({kIsoKey}, 1);
    EXPECT_EQ(ev.code, u16{'|'});
    ev = Ps2({0x90, 0xE0, 0xB8, 0x10}, 3); // Q up, right Alt up, Q
    EXPECT_EQ(ev.code, u16{'q'});

    // Left Alt is Alt on every layout, and never picks the third level.
    ev = Ps2({0x38, 0x10}, 2);
    EXPECT_EQ(ev.code, u16{'q'});
    EXPECT_EQ(ev.modifiers, u8{kKeyModAlt});

    // A layout without the level: right Alt stays a second Alt key.
    Use(KeyboardLayout::US);
    ev = Ps2({0xE0, 0x38, 0x10}, 2);
    EXPECT_EQ(ev.code, u16{'q'});
    EXPECT_EQ(ev.modifiers, u8{kKeyModAlt});

    // '?' on DE and the digits on FR sit above a key with no ASCII lower case.
    Use(KeyboardLayout::DE);
    ev = Ps2({0x2A, 0x0C}, 2);
    EXPECT_EQ(ev.code, u16{'?'});
    Use(KeyboardLayout::FR);
    ev = Ps2({0x2A, 0x03}, 2);
    EXPECT_EQ(ev.code, u16{'2'});
}

// Ctrl + AltGr + Del must still raise the Secure Attention Key.
void TestSecureAttentionWithAltGr()
{
    Use(KeyboardLayout::DE);
    KeyEvent ev = Ps2({0x1D, 0xE0, 0x38, 0xE0, 0x53}, 3);
    EXPECT_EQ(ev.code, u16{kKeySecureAttention});

    SakFilter sak{};
    ev = sak.Apply(HidKeyboardMakeEvent(0x4C, 0x41, false)); // LCtrl + RAlt
    EXPECT_EQ(ev.code, u16{kKeySecureAttention});
    sak = SakFilter{};
    ev = sak.Apply(HidKeyboardMakeEvent(0x63, 0x41, false));
    EXPECT_EQ(ev.code, u16{kKeySecureAttention});
}

void TestHidAltGrAndIsoKeys()
{
    Use(KeyboardLayout::DE);
    KeyEvent ev = HidKeyboardMakeEvent(0x14, 0x40, false); // RAlt + Q
    EXPECT_EQ(ev.code, u16{'@'});
    EXPECT_EQ(ev.modifiers, 0);
    EXPECT_EQ(HidKeyboardMakeEvent(0x64, 0x00, false).code, u16{'<'}); // Non-US \ |
    EXPECT_EQ(HidKeyboardMakeEvent(0x64, 0x02, false).code, u16{'>'});
    EXPECT_EQ(HidKeyboardMakeEvent(0x64, 0x40, false).code, u16{'|'});
    EXPECT_EQ(HidKeyboardMakeEvent(0x32, 0x00, false).code, u16{'#'}); // Non-US # ~
    // No glyph on that key at that level: nothing, not the US character.
    EXPECT_EQ(HidKeyboardMakeEvent(0x33, 0x40, false).code, u16{kKeyNone});
    // Left Alt + Q is a shortcut.
    ev = HidKeyboardMakeEvent(0x14, 0x04, false);
    EXPECT_EQ(ev.code, u16{'q'});
    EXPECT_EQ(ev.modifiers, u8{kKeyModAlt});

    Use(KeyboardLayout::US);
    ev = HidKeyboardMakeEvent(0x14, 0x40, false);
    EXPECT_EQ(ev.code, u16{'q'});
    EXPECT_EQ(ev.modifiers, u8{kKeyModAlt});
}

// The layouts that existed keep every character they typed before.
void TestUsUnchanged()
{
    EXPECT_EQ(Glyph(KeyboardLayout::US, 0x10, false, false), 'q');
    EXPECT_EQ(Glyph(KeyboardLayout::US, 0x03, true, false), '@');
    EXPECT_EQ(Glyph(KeyboardLayout::DE, kKeyZ, false, false), 'y');
    EXPECT_EQ(KeymapGlyph(kKeymapDefault, 0x10, false, false, true), 'Q');
    EXPECT_EQ(KeymapGlyph(kKeymapDefault, 0x10, true, false, true), 'q');
    EXPECT_EQ(KeymapGlyph(kKeymapDefault, 0x02, false, false, true), '1');
    EXPECT_EQ(KeymapGlyph(kKeymapDefault, 0x80, false, false, false), 0);
}

// Reads scan codes to the Esc that ends them; returns the keys still down.
std::multiset<u16> StillDown(KeyboardLayout layout, std::initializer_list<u8> bytes, int* presses = nullptr)
{
    Use(layout);
    g_script.assign(bytes);
    g_script.push_back(0x01);
    g_script.push_back(0x81);
    std::multiset<u16> down;
    for (;;)
    {
        const KeyEvent ev = Ps2KeyboardReadEvent();
        if (ev.code == kKeyEsc && ev.is_release)
            break;
        if (ev.code == kKeyNone || ev.code == kKeyEsc)
            continue;
        // One key for the key-state table, whatever the case.
        const u16 key = ev.code >= 'A' && ev.code <= 'Z' ? u16(ev.code + 0x20) : ev.code;
        if (ev.is_release)
            down.erase(key);
        else
            down.insert(key);
        if (presses != nullptr && !ev.is_release)
            ++*presses;
    }
    return down;
}

// Shift or AltGr changes between a key's press and its release: the release
// still names what the press sent.
void TestReleaseNamesThePressedCode()
{
    // W, then AltGr, which has nothing on W.
    EXPECT_TRUE(StillDown(KeyboardLayout::DE, {0x11, 0xE0, 0x38, 0x91, 0xE0, 0xB8}).empty());
    // AltGr+Q types @; AltGr goes up first.
    EXPECT_TRUE(StillDown(KeyboardLayout::DE, {0xE0, 0x38, 0x10, 0xE0, 0xB8, 0x90}).empty());
    // Shift+2 types @, in both orders.
    EXPECT_TRUE(StillDown(KeyboardLayout::US, {0x2A, 0x03, 0xAA, 0x83}).empty());
    EXPECT_TRUE(StillDown(KeyboardLayout::US, {0x03, 0x2A, 0x83, 0xAA}).empty());
    // The keyboard repeats Q after AltGr went up: @ ends, then q starts.
    int presses = 0;
    EXPECT_TRUE(StillDown(KeyboardLayout::DE, {0xE0, 0x38, 0x10, 0xE0, 0xB8, 0x10, 0x10, 0x90}, &presses).empty());
    EXPECT_EQ(presses, 2);
    // Repeats that change nothing, or only the case, all arrive.
    presses = 0;
    EXPECT_TRUE(StillDown(KeyboardLayout::US, {0x10, 0x10, 0x10, 0x90}, &presses).empty());
    EXPECT_EQ(presses, 3);
    presses = 0;
    EXPECT_TRUE(StillDown(KeyboardLayout::US, {0x2A, 0x10, 0x10, 0xAA, 0x10, 0x90}, &presses).empty());
    EXPECT_EQ(presses, 3);
}

} // namespace

int main()
{
    TestTables();
    TestEveryLayoutTypesAllOfAscii();
    TestPs2AltGr();
    TestSecureAttentionWithAltGr();
    TestHidAltGrAndIsoKeys();
    TestUsUnchanged();
    TestReleaseNamesThePressedCode();
    return ::duetos_host_test::finish_main("test_keyboard_altgr_layouts");
}
