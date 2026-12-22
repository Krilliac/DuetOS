// LG-input-keyboard (RBAC v1 Secure Attention Key, review fix): a flood of
// injected key events must not hold off the PS/2 keyboard.
//
// Ps2KeyboardReadEvent used to drain the inject ring first and read a PS/2
// scan code only when that ring was empty. An authenticated drsh desktop
// client that kept the ring non-empty therefore kept a PS/2 Ctrl+Alt+Del
// from ever being read. The reader now serves the two rings in turn: after
// an injected event, a waiting scan-code byte goes first.
//
// Real kernel code under test, compiled verbatim from
// kernel/drivers/input/ps2kbd.cpp via host_kernel_function() and
// fuvm_extract_span(): both rings and their cursors, InjectRingEmpty,
// InjectRingPop, KeyboardInjectEvent, Ps2KeyboardRead, Ps2KeyboardReadEvent,
// CurrentModifiers, TranslateExtendedScan, TranslateFKey and the scan-code
// constants; plus the real SakFilter. Test doubles: the wait queue (blocking
// is a test failure), Cli / Sti, the activity stamp, the keymap, and the
// IRQ handler's three-line ring push.
#include "host_test_helper.h"

#include "drivers/input/ps2_modifiers.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/input/secure_attention_key.h"
#include "sync/spinlock.h"

#include <initializer_list>

namespace duetos::arch
{
void Cli() {}
void Sti() {}
} // namespace duetos::arch

// The inject ring's producer/reader lock (one thread here: a no-op).
namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

namespace duetos::core
{
void InputActivityStamp() {}
} // namespace duetos::core

namespace duetos::sched
{
struct WaitQueue
{
    int unused = 0;
};
// Both rings empty: the kernel would park the reader. Every test below
// keeps something queued, so getting here is a failure.
bool WaitQueueBlockIfSequenceUnchanged(WaitQueue*, const u64*, u64)
{
    std::fprintf(stderr, "FAIL: the reader would block (both rings empty)\n");
    std::exit(1);
}
void WaitQueueWakeOne(WaitQueue*) {}
} // namespace duetos::sched

namespace duetos::drivers::input
{

namespace
{

#include "lg_fair_scan_consts_a.inc"
#include "lg_fair_scan_consts_b.inc"
#include "lg_fair_scan_ring.inc"
#include "lg_fair_ring_pop.inc"

constinit duetos::sched::WaitQueue g_readers{};
constinit u64 g_reader_events = 0;
#include "lg_fair_wake_reader.inc"

#include "lg_fair_inject_ring.inc"

char g_test_lower[kKeymapSize] = {};
char g_test_upper[kKeymapSize] = {};
Keymap g_test_keymap{KeyboardLayout::US, g_test_lower, g_test_upper, nullptr};
const Keymap* g_keymap = &g_test_keymap;

bool g_extended_pending = false;
Ps2ModifierState g_mods{};
SakFilter g_sak{};
bool g_inject_served_last = false;

void ResetAll()
{
    g_ring_head = g_ring_tail = 0;
    g_inject_head = g_inject_tail = 0;
    CapsLockSet(false);
    g_extended_pending = false;
    g_mods = Ps2ModifierState{};
    g_sak = SakFilter{};
    g_inject_served_last = false;
}

// What IrqHandler does with a byte it read from the 8042.
void Ps2Irq(std::initializer_list<u8> bytes)
{
    for (u8 b : bytes)
    {
        if (g_ring_head - g_ring_tail >= kRingSize)
            continue;
        g_ring[g_ring_head & kRingMask] = b;
        ++g_ring_head;
    }
}

u64 InjectDepth()
{
    return g_inject_head - g_inject_tail;
}

} // namespace

#include "lg_fair_ps2_read.inc"

namespace
{
#include "lg_fair_current_modifiers.inc"
#include "lg_fair_delete_modifiers.inc"
#include "lg_fair_translate_ext.inc"
#include "lg_fair_translate_fkey.inc"
} // namespace

#include "lg_fair_read_event.inc"
#include "lg_fair_inject_event.inc"

namespace
{

constexpr u8 kMakeLCtrl = 0x1D;
constexpr u8 kMakeLAlt = 0x38;
constexpr u8 kMakeA = 0x1E;
constexpr u8 kE0 = 0xE0;
constexpr u8 kExtDelete = 0x53;
constexpr u8 kBreak = 0x80;

KeyEvent RemoteKey(u16 code, u8 mods = 0)
{
    KeyEvent ev{};
    ev.code = code;
    ev.modifiers = mods;
    ev.source = kKeySourceRemote;
    return ev;
}

// The drsh desktop client: keep the inject ring full.
void FloodFill()
{
    while (InjectDepth() < kInjectRingSize)
        KeyboardInjectEvent(RemoteKey('x'));
}

// The reported case: a full inject ring that a remote client refills after
// every read, and Ctrl+Alt+Del waiting in the PS/2 scan-code ring.
void TestFloodCannotHoldOffThePs2Chord()
{
    ResetAll();
    FloodFill();
    EXPECT_EQ(InjectDepth(), u64{32});
    Ps2Irq({kMakeLCtrl, kMakeLAlt, kE0, kExtDelete}); // 4 bytes

    // Each PS/2 byte waits for at most one injected event, so the chord's
    // 4 bytes are read within 8 items: at most 4 injected events and the
    // 3 events the bytes decode to (Ctrl edge, Alt edge, the key).
    constexpr int kBound = 8;
    int sak_at = 0;
    int injected_before = 0;
    int sak_count = 0;
    for (int i = 1; i <= 64; ++i)
    {
        const KeyEvent ev = Ps2KeyboardReadEvent();
        if (ev.code == kKeySecureAttention)
        {
            ++sak_count;
            if (sak_at == 0)
                sak_at = i;
        }
        else if (ev.source == kKeySourceRemote && sak_at == 0)
        {
            ++injected_before;
        }
        EXPECT_NE(ev.code, u16{kKeyDelete}); // never a Delete key
        FloodFill();                         // the flood never stops
    }
    EXPECT_EQ(sak_count, 1);
    EXPECT_TRUE(sak_at != 0);
    EXPECT_TRUE(sak_at <= kBound);
    EXPECT_TRUE(injected_before <= 4);
    EXPECT_EQ(g_ring_head, g_ring_tail); // every PS/2 byte was read
}

// The same with the Delete release and a following key in the ring: the
// release is swallowed and the next key arrives, all within the bound of
// one injected event per PS/2 byte.
void TestFloodChordReleaseAndNextKey()
{
    ResetAll();
    g_test_lower[kMakeA] = 'a';
    g_test_upper[kMakeA] = 'A';
    FloodFill();
    const std::initializer_list<u8> bytes = {kMakeLCtrl,
                                             kMakeLAlt,
                                             kE0,
                                             kExtDelete,
                                             kE0,
                                             static_cast<u8>(kExtDelete | kBreak),
                                             static_cast<u8>(kMakeLAlt | kBreak),
                                             static_cast<u8>(kMakeLCtrl | kBreak),
                                             kMakeA};
    Ps2Irq(bytes);
    int saks = 0;
    int deletes = 0;
    int a_at = 0;
    int reads = 0;
    while (a_at == 0 && reads < 64)
    {
        const KeyEvent ev = Ps2KeyboardReadEvent();
        ++reads;
        saks += ev.code == kKeySecureAttention ? 1 : 0;
        deletes += ev.code == kKeyDelete ? 1 : 0;
        if (ev.source == kKeySourceLocal && ev.code == u16{'a'})
            a_at = reads;
        FloodFill();
    }
    EXPECT_EQ(saks, 1);
    EXPECT_EQ(deletes, 0);
    EXPECT_TRUE(a_at != 0);
    EXPECT_TRUE(a_at <= 2 * static_cast<int>(bytes.size())); // 9 bytes, at most 9 injected events between
}

// Fair both ways: a busy PS/2 keyboard does not hold off injected events
// (a USB keyboard) either.
void TestPs2DoesNotHoldOffInjectedEvents()
{
    ResetAll();
    g_test_lower[kMakeA] = 'a';
    g_test_upper[kMakeA] = 'A';
    Ps2Irq({kMakeA, kMakeA, kMakeA, kMakeA, kMakeA, kMakeA});
    KeyEvent usb{};
    usb.code = 'u';
    KeyboardInjectEvent(usb);
    KeyboardInjectEvent(usb);
    const char expect[] = {'u', 'a', 'u', 'a', 'a', 'a', 'a', 'a'};
    for (char want : expect)
    {
        const KeyEvent ev = Ps2KeyboardReadEvent();
        EXPECT_EQ(ev.code, static_cast<u16>(want));
    }
    EXPECT_EQ(InjectDepth(), u64{0});
    EXPECT_EQ(g_ring_head, g_ring_tail);
}

// One source alone keeps its order, and injected events keep theirs while
// alternating.
void TestOrderWithinEachSourceIsKept()
{
    ResetAll();
    for (u16 c = '0'; c <= '9'; ++c)
        KeyboardInjectEvent(RemoteKey(c));
    for (u16 c = '0'; c <= '9'; ++c)
        EXPECT_EQ(Ps2KeyboardReadEvent().code, c);

    ResetAll();
    g_test_lower[0x02] = '1';
    g_test_lower[0x03] = '2';
    g_test_lower[0x04] = '3';
    Ps2Irq({0x02, 0x03, 0x04});
    for (u16 c = 'p'; c <= 'r'; ++c)
        KeyboardInjectEvent(RemoteKey(c));
    const char expect[] = {'p', '1', 'q', '2', 'r', '3'};
    for (char want : expect)
        EXPECT_EQ(Ps2KeyboardReadEvent().code, static_cast<u16>(want));
}

} // namespace

} // namespace duetos::drivers::input

int main()
{
    duetos::drivers::input::TestFloodCannotHoldOffThePs2Chord();
    duetos::drivers::input::TestFloodChordReleaseAndNextKey();
    duetos::drivers::input::TestPs2DoesNotHoldOffInjectedEvents();
    duetos::drivers::input::TestOrderWithinEachSourceIsKept();
    return ::duetos_host_test::finish_main("lg_ps2_inject_fairness");
}
