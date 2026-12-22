// LG-input-keyboard (triage-C B43): the PS/2 decoder kept one flag per
// modifier, shared by the left and the right key. Releasing one Shift
// while the other was still held cleared Shift, so the next letter came
// out lower case; Ctrl, Alt and Meta had the same fault.
//
// The same decoder reserves Ctrl+Alt+Del as the Secure Attention Key (RBAC
// v1): the chord leaves Ps2KeyboardReadEvent as kKeySecureAttention, never
// as a Delete key, whichever device produced it, and never for a
// remote-tagged injected event.
//
// Real kernel code under test, compiled verbatim from
// kernel/drivers/input/ps2kbd.cpp via host_kernel_function() and
// fuvm_extract_span(): Ps2KeyboardReadEvent, Ps2KeyboardReadChar,
// Ps2KeyboardTryReadChar, CurrentModifiers, TranslateExtendedScan,
// TranslateFKey and the scan-code constants. Only the raw byte source
// (Ps2KeyboardRead / the raw ring) and the US keymap are test doubles.
#include "host_test_helper.h"

#include "drivers/input/ps2_modifiers.h"
#include "drivers/input/held_keys.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/input/secure_attention_key.h"
#include "sync/spinlock.h"

#include <deque>
#include <initializer_list>

namespace duetos::core
{
[[noreturn]] void Panic(const char* subsystem, const char* message)
{
    std::fprintf(stderr, "PANIC %s: %s\n", subsystem, message);
    std::exit(1);
}
} // namespace duetos::core

namespace duetos::arch
{
void Cli() {}
void Sti() {}
} // namespace duetos::arch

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

#include "lg_ps2_scan_consts_a.inc"
#include "lg_ps2_scan_consts_b.inc"

std::deque<u8> g_script;

char g_test_lower[kKeymapSize] = {};
char g_test_upper[kKeymapSize] = {};
Keymap g_test_keymap{KeyboardLayout::US, g_test_lower, g_test_upper, nullptr};
const Keymap* g_keymap = &g_test_keymap;

bool g_extended_pending = false;
Ps2ModifierState g_mods{};
HeldKeys g_held_keys{};
u64 g_reset_done = 0;
u8 g_scan_again = 0;
SakFilter g_sak{};
bool g_inject_served_last = false;
KeyEvent g_unread_event{};
bool g_unread_pending = false;
#include "lg_ps2_ahead.inc"

#include "lg_ps2_ring.inc"
#include "lg_ps2_ring_pop.inc"
#include "lg_ps2_held.inc"

std::deque<KeyEvent> g_inject;

bool InjectRingPop(KeyEvent* out)
{
    if (g_inject.empty())
        return false;
    *out = g_inject.front();
    g_inject.pop_front();
    return true;
}

void ResetDecoder()
{
    g_script.clear();
    g_inject.clear();
    CapsLockSet(false);
    g_extended_pending = false;
    g_mods = Ps2ModifierState{};
    g_held_keys = HeldKeys{};
    g_sak = SakFilter{};
    g_inject_served_last = false;
    g_ring_head = g_ring_tail = 0;
}

void InitKeymap()
{
    g_test_lower[0x1E] = 'a';
    g_test_upper[0x1E] = 'A';
    g_test_lower[0x2E] = 'c';
    g_test_upper[0x2E] = 'C';
    g_test_lower[0x02] = '1';
    g_test_upper[0x02] = '!';
}

} // namespace

// The blocking raw-byte source. A test that runs the script dry would block
// forever in the kernel; here it is a test bug.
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

namespace
{
#include "lg_ps2_current_modifiers.inc"
#include "lg_ps2_delete_modifiers.inc"
#include "lg_ps2_translate_ext.inc"
#include "lg_ps2_translate_fkey.inc"
} // namespace

#include "lg_ps2_read_char.inc"
namespace
{
#include "lg_ps2_decode_at_prompt.inc"
void LetGoForReader(u8, bool) {} // test_ps2_prompt_capture.cpp
} // namespace
#include "lg_ps2_try_read_char.inc"
namespace
{
u8 TryReadScanCode()
{
    return 0; // only KeyboardLookAhead asks
}
#include "lg_ps2_read_key_rings.inc"
} // namespace
#include "lg_ps2_read_event.inc"

namespace
{

void Script(std::initializer_list<u8> bytes)
{
    for (u8 b : bytes)
        g_script.push_back(b);
}

void RawRing(std::initializer_list<u8> bytes)
{
    for (u8 b : bytes)
        g_ring[g_ring_head++ & kRingMask] = b;
}

constexpr u8 kMakeLShift = 0x2A;
constexpr u8 kMakeRShift = 0x36;
constexpr u8 kMakeLCtrl = 0x1D;
constexpr u8 kMakeLAlt = 0x38;
constexpr u8 kMakeA = 0x1E;
constexpr u8 kMakeC = 0x2E;
constexpr u8 kBreak = 0x80;
constexpr u8 kE0 = 0xE0;

// The triage test: LShift down, RShift down, LShift up, 'a' -> 'A'.
void TestShiftSurvivesReleaseOfOtherSide()
{
    ResetDecoder();
    Script({kMakeLShift, kMakeRShift, static_cast<u8>(kMakeLShift | kBreak), kMakeA});
    KeyEvent ev = Ps2KeyboardReadEvent(); // LShift down
    EXPECT_TRUE((ev.modifiers & kKeyModShift) != 0);
    ev = Ps2KeyboardReadEvent(); // RShift down
    EXPECT_TRUE((ev.modifiers & kKeyModShift) != 0);
    ev = Ps2KeyboardReadEvent(); // LShift up, RShift still held
    EXPECT_EQ(ev.code, u16{kKeyNone});
    EXPECT_TRUE((ev.modifiers & kKeyModShift) != 0);
    ev = Ps2KeyboardReadEvent();
    EXPECT_EQ(ev.code, u16{'A'});
    EXPECT_TRUE((ev.modifiers & kKeyModShift) != 0);

    // Mirror image: release the right key first.
    ResetDecoder();
    Script({kMakeRShift, kMakeLShift, static_cast<u8>(kMakeRShift | kBreak), kMakeA});
    (void)Ps2KeyboardReadEvent();
    (void)Ps2KeyboardReadEvent();
    (void)Ps2KeyboardReadEvent();
    ev = Ps2KeyboardReadEvent();
    EXPECT_EQ(ev.code, u16{'A'});

    // Both released: Shift is gone.
    ResetDecoder();
    Script({kMakeLShift, kMakeRShift, static_cast<u8>(kMakeLShift | kBreak), static_cast<u8>(kMakeRShift | kBreak),
            kMakeA});
    for (int i = 0; i < 4; ++i)
        ev = Ps2KeyboardReadEvent();
    EXPECT_EQ(ev.modifiers & kKeyModShift, 0);
    ev = Ps2KeyboardReadEvent();
    EXPECT_EQ(ev.code, u16{'a'});
}

void TestCtrlAltMetaSurviveReleaseOfOtherSide()
{
    // LCtrl down, RCtrl down (E0 1D), LCtrl up, 'c': Ctrl still held.
    ResetDecoder();
    Script({kMakeLCtrl, kE0, kMakeLCtrl, static_cast<u8>(kMakeLCtrl | kBreak), kMakeC});
    KeyEvent ev{};
    for (int i = 0; i < 4; ++i)
        ev = Ps2KeyboardReadEvent();
    EXPECT_EQ(ev.code, u16{'c'});
    EXPECT_TRUE((ev.modifiers & kKeyModCtrl) != 0);

    // RCtrl up as well: Ctrl clears.
    Script({kE0, static_cast<u8>(kMakeLCtrl | kBreak), kMakeC});
    ev = Ps2KeyboardReadEvent();
    EXPECT_EQ(ev.modifiers & kKeyModCtrl, 0);
    ev = Ps2KeyboardReadEvent();
    EXPECT_EQ(ev.modifiers & kKeyModCtrl, 0);

    // LAlt down, RAlt down (E0 38), RAlt up (E0 B8), 'a': Alt still held.
    ResetDecoder();
    Script({kMakeLAlt, kE0, kMakeLAlt, kE0, static_cast<u8>(kMakeLAlt | kBreak), kMakeA});
    for (int i = 0; i < 4; ++i)
        ev = Ps2KeyboardReadEvent();
    EXPECT_EQ(ev.code, u16{'a'});
    EXPECT_TRUE((ev.modifiers & kKeyModAlt) != 0);

    // LMeta down (E0 5B), RMeta down (E0 5C), LMeta up (E0 DB), 'a': Meta still held.
    ResetDecoder();
    Script({kE0, 0x5B, kE0, 0x5C, kE0, 0xDB, kMakeA});
    for (int i = 0; i < 4; ++i)
        ev = Ps2KeyboardReadEvent();
    EXPECT_EQ(ev.code, u16{'a'});
    EXPECT_TRUE((ev.modifiers & kKeyModMeta) != 0);
    Script({kE0, 0xDC, kMakeA});
    (void)Ps2KeyboardReadEvent();
    ev = Ps2KeyboardReadEvent();
    EXPECT_EQ(ev.modifiers & kKeyModMeta, 0);
}

// The two character-level decoders share the same state.
void TestCharDecodersTrackBothShiftKeys()
{
    ResetDecoder();
    Script({kMakeLShift, kMakeRShift, static_cast<u8>(kMakeLShift | kBreak), kMakeA});
    EXPECT_EQ(Ps2KeyboardReadChar(), 'A');
    Script({static_cast<u8>(kMakeRShift | kBreak), kMakeA});
    EXPECT_EQ(Ps2KeyboardReadChar(), 'a');

    ResetDecoder();
    RawRing({kMakeRShift, kMakeLShift, static_cast<u8>(kMakeRShift | kBreak), kMakeA});
    EXPECT_EQ(Ps2KeyboardTryReadChar(), 0);
    EXPECT_EQ(Ps2KeyboardTryReadChar(), 0);
    EXPECT_EQ(Ps2KeyboardTryReadChar(), 0);
    EXPECT_EQ(Ps2KeyboardTryReadChar(), 'A');
    RawRing({static_cast<u8>(kMakeLShift | kBreak), kMakeA});
    EXPECT_EQ(Ps2KeyboardTryReadChar(), 0);
    EXPECT_EQ(Ps2KeyboardTryReadChar(), 'a');
}

// Caps Lock stays a latch, and still combines with Shift as before.
void TestCapsLockUnchanged()
{
    ResetDecoder();
    Script({0x3A, 0xBA, kMakeA, kMakeLShift, kMakeA});
    (void)Ps2KeyboardReadEvent();
    (void)Ps2KeyboardReadEvent();
    KeyEvent ev = Ps2KeyboardReadEvent();
    EXPECT_EQ(ev.code, u16{'A'});
    EXPECT_TRUE((ev.modifiers & kKeyModCapsLock) != 0);
    (void)Ps2KeyboardReadEvent();
    ev = Ps2KeyboardReadEvent();
    EXPECT_EQ(ev.code, u16{'a'});
}

// --- Secure Attention Key reservation -------------------------------------

constexpr u8 kExtDelete = 0x53; // after an 0xE0 prefix
constexpr u8 kKeypadDel = 0x53; // no prefix

void TestCtrlAltDelIsTheSecureAttentionKey()
{
    // LCtrl down, LAlt down, Delete down/up: one SAK press; the Delete key
    // itself is never delivered, nor is its release.
    ResetDecoder();
    Script({kMakeLCtrl, kMakeLAlt, kE0, kExtDelete, kE0, static_cast<u8>(kExtDelete | kBreak), kMakeA});
    (void)Ps2KeyboardReadEvent();
    (void)Ps2KeyboardReadEvent();
    KeyEvent ev = Ps2KeyboardReadEvent();
    EXPECT_EQ(ev.code, u16{kKeySecureAttention});
    EXPECT_FALSE(ev.is_release);
    EXPECT_EQ(ev.source, kKeySourceLocal);
    ev = Ps2KeyboardReadEvent(); // the Delete release, swallowed
    EXPECT_EQ(ev.code, u16{kKeyNone});
    EXPECT_FALSE(ev.is_release);
    ev = Ps2KeyboardReadEvent();
    EXPECT_EQ(ev.code, u16{'a'});

    // Right-hand modifiers form it too.
    ResetDecoder();
    Script({kE0, kMakeLCtrl, kE0, kMakeLAlt, kE0, kExtDelete});
    (void)Ps2KeyboardReadEvent();
    (void)Ps2KeyboardReadEvent();
    ev = Ps2KeyboardReadEvent();
    EXPECT_EQ(ev.code, u16{kKeySecureAttention});

    // So does the keypad Del key, which is otherwise not a mapped key.
    ResetDecoder();
    Script({kMakeLCtrl, kMakeLAlt, kKeypadDel, static_cast<u8>(kKeypadDel | kBreak), kMakeA});
    (void)Ps2KeyboardReadEvent();
    (void)Ps2KeyboardReadEvent();
    ev = Ps2KeyboardReadEvent();
    EXPECT_EQ(ev.code, u16{kKeySecureAttention});
    ev = Ps2KeyboardReadEvent();
    EXPECT_EQ(ev.code, u16{kKeyNone}); // its release, swallowed
    ev = Ps2KeyboardReadEvent();
    EXPECT_EQ(ev.code, u16{'a'});
    ResetDecoder();
    Script({kKeypadDel, static_cast<u8>(kKeypadDel | kBreak), kMakeA});
    ev = Ps2KeyboardReadEvent(); // no chord: keypad Del stays unmapped
    EXPECT_EQ(ev.code, u16{'a'});
}

void TestDeleteWithoutTheFullChordIsADeleteKey()
{
    ResetDecoder();
    Script({kE0, kExtDelete, kE0, static_cast<u8>(kExtDelete | kBreak)});
    KeyEvent ev = Ps2KeyboardReadEvent();
    EXPECT_EQ(ev.code, u16{kKeyDelete});
    EXPECT_FALSE(ev.is_release);
    ev = Ps2KeyboardReadEvent();
    EXPECT_EQ(ev.code, u16{kKeyDelete});
    EXPECT_TRUE(ev.is_release);

    ResetDecoder();
    Script({kMakeLCtrl, kE0, kExtDelete}); // Ctrl+Del
    (void)Ps2KeyboardReadEvent();
    ev = Ps2KeyboardReadEvent();
    EXPECT_EQ(ev.code, u16{kKeyDelete});

    ResetDecoder();
    Script({kMakeLAlt, kMakeLShift, kE0, kExtDelete}); // Alt+Shift+Del
    (void)Ps2KeyboardReadEvent();
    (void)Ps2KeyboardReadEvent();
    ev = Ps2KeyboardReadEvent();
    EXPECT_EQ(ev.code, u16{kKeyDelete});
}

// Events other drivers inject (USB / Bluetooth HID, virtio-input, the drsh
// desktop channel) come out of the same function and through the same filter.
void TestInjectedEventsGoThroughTheSameReservation()
{
    KeyEvent del{};
    del.code = kKeyDelete;
    del.modifiers = static_cast<u8>(kKeyModCtrl | kKeyModAlt);

    ResetDecoder();
    del.source = kKeySourceLocal; // a USB keyboard
    g_inject.push_back(del);
    KeyEvent ev = Ps2KeyboardReadEvent();
    EXPECT_EQ(ev.code, u16{kKeySecureAttention});

    ResetDecoder();
    del.source = kKeySourceRemote; // the drsh desktop channel
    g_inject.push_back(del);
    ev = Ps2KeyboardReadEvent();
    EXPECT_EQ(ev.code, u16{kKeyDelete});
    EXPECT_EQ(ev.source, kKeySourceRemote);

    ResetDecoder();
    KeyEvent forged{};
    forged.code = kKeySecureAttention; // nobody may inject the code itself
    forged.source = kKeySourceLocal;
    g_inject.push_back(forged);
    ev = Ps2KeyboardReadEvent();
    EXPECT_EQ(ev.code, u16{kKeyNone});

    ResetDecoder();
    del.source = kKeySourceOnScreen; // the on-screen keyboard (pointer-driven)
    g_inject.push_back(del);
    ev = Ps2KeyboardReadEvent();
    EXPECT_EQ(ev.code, u16{kKeyDelete});
    EXPECT_EQ(ev.source, kKeySourceOnScreen);
}

// The chord's Delete break byte is lost (a dropped PS/2 byte). Letting go of
// Ctrl ends the swallow window: the next Ctrl+Alt+Del is the SAK again, not
// an "auto-repeat" that is silently eaten.
void TestLostDeleteBreakDoesNotEatTheNextChord()
{
    ResetDecoder();
    Script({kMakeLCtrl, kMakeLAlt, kE0, kExtDelete, // chord; its break never arrives
            static_cast<u8>(kMakeLCtrl | kBreak), kMakeLCtrl, kE0, kExtDelete});
    (void)Ps2KeyboardReadEvent();
    (void)Ps2KeyboardReadEvent();
    KeyEvent ev = Ps2KeyboardReadEvent();
    EXPECT_EQ(ev.code, u16{kKeySecureAttention});
    (void)Ps2KeyboardReadEvent(); // LCtrl up
    (void)Ps2KeyboardReadEvent(); // LCtrl down
    ev = Ps2KeyboardReadEvent();
    EXPECT_EQ(ev.code, u16{kKeySecureAttention});

    // Right Alt going up counts too.
    ResetDecoder();
    Script({kMakeLCtrl, kE0, kMakeLAlt, kE0, kExtDelete, kE0, static_cast<u8>(kMakeLAlt | kBreak), kE0, kMakeLAlt, kE0,
            kExtDelete});
    (void)Ps2KeyboardReadEvent();
    (void)Ps2KeyboardReadEvent();
    ev = Ps2KeyboardReadEvent();
    EXPECT_EQ(ev.code, u16{kKeySecureAttention});
    (void)Ps2KeyboardReadEvent();
    (void)Ps2KeyboardReadEvent();
    ev = Ps2KeyboardReadEvent();
    EXPECT_EQ(ev.code, u16{kKeySecureAttention});

    // Keypad Del: Ctrl up first, then the key's break. The break still
    // belongs to the chord and is swallowed, not dropped into the next key.
    ResetDecoder();
    Script({kMakeLCtrl, kMakeLAlt, kKeypadDel, static_cast<u8>(kMakeLCtrl | kBreak),
            static_cast<u8>(kKeypadDel | kBreak), kMakeA});
    (void)Ps2KeyboardReadEvent();
    (void)Ps2KeyboardReadEvent();
    ev = Ps2KeyboardReadEvent();
    EXPECT_EQ(ev.code, u16{kKeySecureAttention});
    (void)Ps2KeyboardReadEvent(); // LCtrl up
    ev = Ps2KeyboardReadEvent();  // keypad Del up
    EXPECT_EQ(ev.code, u16{kKeyNone});
    EXPECT_FALSE(g_sak.SwallowsDeleteRelease());
    ev = Ps2KeyboardReadEvent();
    EXPECT_EQ(ev.code, u16{'a'});
}

} // namespace

} // namespace duetos::drivers::input

int main()
{
    using namespace duetos::drivers::input;
    InitKeymap();
    TestShiftSurvivesReleaseOfOtherSide();
    TestCtrlAltMetaSurviveReleaseOfOtherSide();
    TestCharDecodersTrackBothShiftKeys();
    TestCapsLockUnchanged();
    TestCtrlAltDelIsTheSecureAttentionKey();
    TestDeleteWithoutTheFullChordIsADeleteKey();
    TestInjectedEventsGoThroughTheSameReservation();
    TestLostDeleteBreakDoesNotEatTheNextChord();
    return ::duetos_host_test::finish_main("lg_ps2_modifiers");
}
