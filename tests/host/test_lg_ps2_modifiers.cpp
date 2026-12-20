// LG-input-keyboard (triage-C B43): the PS/2 decoder kept one flag per
// modifier, shared by the left and the right key. Releasing one Shift
// while the other was still held cleared Shift, so the next letter came
// out lower case; Ctrl, Alt and Meta had the same fault.
//
// Real kernel code under test, compiled verbatim from
// kernel/drivers/input/ps2kbd.cpp via host_kernel_function() and
// fuvm_extract_span(): Ps2KeyboardReadEvent, Ps2KeyboardReadChar,
// Ps2KeyboardTryReadChar, CurrentModifiers, TranslateExtendedScan,
// TranslateFKey and the scan-code constants. Only the raw byte source
// (Ps2KeyboardRead / the raw ring) and the US keymap are test doubles.
#include "host_test_helper.h"

#include "drivers/input/ps2_modifiers.h"
#include "drivers/input/ps2kbd.h"

#include <deque>
#include <initializer_list>

#define KASSERT(cond, subsystem, message)                                                                              \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            std::fprintf(stderr, "KASSERT %s: %s\n", subsystem, message);                                              \
            std::exit(1);                                                                                              \
        }                                                                                                              \
    } while (0)

namespace duetos::arch
{
void Cli() {}
void Sti() {}
} // namespace duetos::arch

namespace duetos::drivers::input
{

namespace
{

#include "lg_ps2_scan_consts_a.inc"
#include "lg_ps2_scan_consts_b.inc"

std::deque<u8> g_script;

char g_test_lower[kKeymapSize] = {};
char g_test_upper[kKeymapSize] = {};
const char* g_keymap_lower = g_test_lower;
const char* g_keymap_upper = g_test_upper;

bool g_capslock_on = false;
bool g_extended_pending = false;
// Pre-fix decoder state (one flag per modifier).
bool g_shift_held = false;
bool g_ctrl_held = false;
bool g_alt_held = false;
bool g_meta_held = false;
// Post-fix decoder state (one bit per physical key).
[[maybe_unused]] Ps2ModifierState g_mods{};

constexpr u64 kRingMask = 63;
u8 g_ring[64] = {};
u64 g_ring_head = 0;
u64 g_ring_tail = 0;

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
    g_capslock_on = false;
    g_extended_pending = false;
    g_shift_held = g_ctrl_held = g_alt_held = g_meta_held = false;
    g_mods = Ps2ModifierState{};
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
#include "lg_ps2_translate_ext.inc"
#include "lg_ps2_translate_fkey.inc"
} // namespace

#include "lg_ps2_read_char.inc"
#include "lg_ps2_try_read_char.inc"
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
    return ::duetos_host_test::finish_main("lg_ps2_modifiers");
}
