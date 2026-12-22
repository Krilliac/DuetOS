// tests/host/test_ps2_prompt_capture.cpp
//
// The PS/2 scan-code ring has two consumers: the keyboard reader task, and the
// image guard's prompt, which polls from the task that loads the image. The
// shipped ring, readers and capture (kernel/drivers/input/ps2kbd.cpp):
//   1. While captured the reader gets nothing, injected events aside, and what
//      was typed at the prompt never reaches it afterwards.
//   2. Two CPUs that pop at once never take a byte twice. The tail would pass
//      the head, and the interrupt handler then drops every key for good.
//   3. A byte that arrives while the reader goes to sleep wakes it.
//   4. A modifier released at the prompt is up for the reader.
//   5. So is any other key that the reader saw go down: it gets the release,
//      at once, and nothing else of what happens at the prompt.
//   6. That release names the key of the press, whatever Shift is now, and the
//      next press of the key is a press.
//   7. A keyboard that is reset sends no releases: the reader gives them once,
//      and the prompt's bookkeeping forgets the keys with it.
//   8. A modifier or a prefix that one of the two takes while the other is
//      between its pop and its decode is not lost and not stale.
#include "host_test_helper.h"

#include "drivers/input/held_keys.h"
#include "drivers/input/ps2_modifiers.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/input/secure_attention_key.h"
#include "sync/spinlock.h"

#include <atomic>
#include <initializer_list>
#include <mutex>
#include <thread>
#include <utility>

namespace duetos::arch
{
void Cli() {}
void Sti() {}
} // namespace duetos::arch

namespace duetos::sync
{
std::recursive_mutex g_lock; // every spinlock of this test
IrqFlags SpinLockAcquire(SpinLock&)
{
    g_lock.lock();
    return IrqFlags{0};
}
thread_local void (*g_after_release)() = nullptr; // another CPU, right after the next release
void SpinLockRelease(SpinLock&, IrqFlags)
{
    g_lock.unlock();
    if (g_after_release != nullptr)
        std::exchange(g_after_release, nullptr)();
}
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
void (*g_on_block)() = nullptr;
void (*g_before_enqueue)() = nullptr; // another CPU, after the reader saw an empty ring
u32 g_wakes = 0;
void WaitQueueBlock(WaitQueue*)
{
    if (g_before_enqueue != nullptr)
        std::exchange(g_before_enqueue, nullptr)();
    if (g_on_block == nullptr)
    {
        std::fprintf(stderr, "FAIL: the reader would block\n");
        std::exit(1);
    }
    g_on_block();
}
bool WaitQueueBlockIfSequenceUnchanged(WaitQueue* wq, const u64* sequence, u64 observed)
{
    if (g_before_enqueue != nullptr)
        std::exchange(g_before_enqueue, nullptr)();
    if (__atomic_load_n(sequence, __ATOMIC_ACQUIRE) != observed)
        return false;
    WaitQueueBlock(wq);
    return true;
}
void WaitQueueWakeOne(WaitQueue*)
{
    ++g_wakes;
}
u64 SchedNowTicks()
{
    return 100;
}
// Nobody asks for a timed wake here.
bool WaitQueueBlockIfSequenceUnchangedTimeout(WaitQueue*, const u64*, u64, u64)
{
    std::fprintf(stderr, "FAIL: the reader would wait for a timer\n");
    std::exit(1);
}
} // namespace duetos::sched

namespace duetos::drivers::input
{
namespace
{
#include "ppc_scan_consts_a.inc"
#include "ppc_scan_consts_b.inc"
#include "ppc_scan_ring.inc"
#include "ppc_ring_pop.inc"

constinit duetos::sched::WaitQueue g_readers{};
#include "ppc_wake_reader.inc"

#include "ppc_inject_ring.inc"

char g_test_lower[kKeymapSize] = {};
char g_test_upper[kKeymapSize] = {};
Keymap g_test_keymap{KeyboardLayout::US, g_test_lower, g_test_upper, nullptr};
const Keymap* g_keymap = &g_test_keymap;

HeldKeys g_held_keys{};
u64 g_reset_done = 0;
u8 g_scan_again = 0;
SakFilter g_sak{};
bool g_inject_served_last = false;
#include "ppc_held.inc"
} // namespace

#include "ppc_ps2_read.inc"
namespace
{
#include "ppc_decode_at_prompt.inc"
void LetGoForReader(const ScanCode& sc);
} // namespace
#include "ppc_try_read_char.inc"
#include "ppc_raw_pending.inc"
#include "ppc_capture_begin.inc"
#include "ppc_capture_end.inc"

namespace
{
#include "ppc_current_modifiers.inc"
#include "ppc_delete_modifiers.inc"
#include "ppc_translate_ext.inc"
#include "ppc_translate_fkey.inc"
#include "ppc_try_read_scan.inc"
#include "ppc_let_go.inc"
} // namespace

#include "ppc_inject_event.inc"
namespace
{
#include "ppc_read_key_rings.inc"
} // namespace
#include "ppc_read_event.inc"

namespace
{
constexpr u8 kA = 0x1E;
constexpr u8 kN = 0x31;
constexpr u8 kLCtrl = 0x1D;
constexpr u8 kLAlt = 0x38;
constexpr u8 kE0 = 0xE0;
constexpr u8 kUp = 0x80;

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
void Inject(u16 code)
{
    KeyEvent ev{};
    ev.code = code;
    KeyboardInjectEvent(ev);
}

void ReaderGetsNothingWhileCaptured()
{
    Ps2KeyboardCaptureBegin();
    Ps2Irq({kN}); // the interrupt also wakes the reader
    static u32 blocked;
    blocked = 0;
    duetos::sched::g_on_block = []
    {
        ++blocked;
        Inject('i');
    };
    EXPECT_EQ(Ps2KeyboardReadEvent().code, u16{'i'});
    EXPECT_EQ(blocked, 1u);
    // Injected events keep coming with a scan code waiting in the ring.
    Inject('j');
    Inject('k');
    EXPECT_EQ(Ps2KeyboardReadEvent().code, u16{'j'});
    EXPECT_EQ(Ps2KeyboardReadEvent().code, u16{'k'});
    EXPECT_EQ(blocked, 1u);
    EXPECT_EQ(Ps2KeyboardTryReadChar(), 'n'); // the prompt has it

    Ps2Irq({static_cast<u8>(kN | kUp), kN}); // typed after the answer
    const u32 wakes = duetos::sched::g_wakes;
    Ps2KeyboardCaptureEnd();
    EXPECT_FALSE(Ps2KeyboardRawPending());
    EXPECT_EQ(duetos::sched::g_wakes, wakes + 1);
    Ps2Irq({kA});
    EXPECT_EQ(Ps2KeyboardReadEvent().code, u16{'a'});
    EXPECT_EQ(blocked, 1u);
    duetos::sched::g_on_block = nullptr;
}

void PromptEndsWhileTheReaderGoesToSleep()
{
    // The reader found nothing because the prompt has the keys. On another CPU
    // the prompt ends and a key comes in, and both wake a queue that is empty.
    Ps2KeyboardCaptureBegin();
    duetos::sched::g_before_enqueue = []
    {
        Ps2KeyboardCaptureEnd();
        Ps2Irq({kA});
    };
    EXPECT_EQ(Ps2KeyboardReadEvent().code, u16{'a'});
    // The same with an injected event.
    duetos::sched::g_before_enqueue = [] { Inject('i'); };
    EXPECT_EQ(Ps2KeyboardReadEvent().code, u16{'i'});
}

void TwoCpusPop()
{
    u32 wrong = 0;
    for (int round = 0; round < 300; ++round)
    {
        for (u64 i = 0; i < kRingSize; ++i)
            Ps2Irq({static_cast<u8>(i + 1)});
        Inject('x'); // Ps2KeyboardRead returns 0 at the end of the ring
        std::atomic<int> ready{0};
        u32 read = 0;
        const auto start = [&]
        {
            ++ready;
            while (ready != 2)
                std::this_thread::yield();
        };
        std::thread prompt(
            [&]
            {
                start();
                for (u64 i = 0; i <= kRingSize; ++i)
                    (void)Ps2KeyboardTryReadChar();
            });
        std::thread reader(
            [&]
            {
                start();
                while (read <= kRingSize && Ps2KeyboardRead() != 0)
                    ++read;
            });
        prompt.join();
        reader.join();
        wrong += g_ring_head != g_ring_tail;
        g_ring_tail = g_ring_head;
        KeyEvent ev{};
        while (InjectRingPop(&ev))
        {
        }
    }
    EXPECT_EQ(wrong, 0u);
    // These bytes were presses without a release.
    for (u64& keys : g_reader_keys)
        keys = 0;
    g_popped_prefix = false;
    g_mods = Ps2ModifierState{};
    CapsLockSet(false);
}

void ModifiersReleasedAtThePromptAreUp()
{
    // Ctrl+Alt+R starts a program; both keys and right Ctrl go up at its prompt.
    Ps2Irq({kLCtrl, kLAlt, kE0, kLCtrl});
    for (int i = 0; i < 3; ++i)
        (void)Ps2KeyboardReadEvent();
    EXPECT_TRUE(g_mods.Ctrl() && g_mods.Alt());
    Ps2KeyboardCaptureBegin();
    Ps2Irq({static_cast<u8>(kLCtrl | kUp), static_cast<u8>(kLAlt | kUp)});
    EXPECT_EQ(Ps2KeyboardTryReadChar(), 0);
    EXPECT_EQ(Ps2KeyboardTryReadChar(), 0);
    Ps2Irq({kE0, static_cast<u8>(kLCtrl | kUp)}); // still queued at the end
    Ps2KeyboardCaptureEnd();
    Ps2Irq({kA, static_cast<u8>(kA | kUp)});
    duetos::sched::g_on_block = [] { Inject('#'); };
    u32 presses = 0;
    KeyEvent ev = Ps2KeyboardReadEvent();
    for (; ev.code != '#'; ev = Ps2KeyboardReadEvent())
    {
        if (ev.code == kKeyNone)
            continue; // the modifiers going up
        EXPECT_EQ(ev.code, u16{'a'});
        EXPECT_EQ(ev.modifiers, 0);
        presses += !ev.is_release;
    }
    EXPECT_EQ(presses, 1u);
    duetos::sched::g_on_block = nullptr;
}

constexpr u8 kEnter = 0x1C;
constexpr u8 kArrowUp = 0x48; // after 0xE0
constexpr u8 kF5 = 0x3F;

void ReaderGets(u16 code, bool release, u8 modifiers)
{
    const KeyEvent ev = Ps2KeyboardReadEvent();
    std::printf("reader: code 0x%x %s, modifiers %u\n", ev.code, ev.is_release ? "up" : "down", ev.modifiers);
    EXPECT_EQ(ev.code, code);
    EXPECT_EQ(ev.is_release, release);
    EXPECT_EQ(ev.modifiers, modifiers);
}
// The reader has nothing to read: it would block, and this wakes it.
void ReaderGetsNothing()
{
    duetos::sched::g_on_block = [] { Inject('#'); };
    ReaderGets('#', false, 0);
    duetos::sched::g_on_block = nullptr;
}

void KeysHeldWhenThePromptOpensAreLetGo()
{
    duetos::sched::g_on_block = [] { Inject('#'); };
    // Enter started the program; Up, F5, 'a' and left Ctrl are down as well.
    Ps2Irq({kEnter, kE0, kArrowUp, kF5, kA, kLCtrl});
    ReaderGets(kKeyEnter, false, 0);
    ReaderGets(kKeyArrowUp, false, 0);
    ReaderGets(kKeyF5, false, 0);
    ReaderGets('a', false, 0);
    ReaderGets(kKeyNone, false, kKeyModCtrl);
    Ps2KeyboardCaptureBegin();
    Ps2Irq({static_cast<u8>(kEnter | kUp)});
    EXPECT_EQ(Ps2KeyboardTryReadChar(), 0);
    ReaderGets(kKeyEnter, true, kKeyModCtrl); // while the prompt is up
    // The answer is the prompt's alone, its releases too. 'a' repeats.
    Ps2Irq({kA, kN, static_cast<u8>(kN | kUp), kEnter, static_cast<u8>(kEnter | kUp)});
    for (const char want : {'a', 'n', '\0'})
        EXPECT_EQ(Ps2KeyboardTryReadChar(), want);
    (void)Ps2KeyboardTryReadChar();
    (void)Ps2KeyboardTryReadChar();
    Ps2Irq({static_cast<u8>(kLCtrl | kUp), kE0, static_cast<u8>(kArrowUp | kUp)});
    for (int i = 0; i < 3; ++i)
        EXPECT_EQ(Ps2KeyboardTryReadChar(), 0);
    ReaderGets(kKeyNone, true, 0);
    ReaderGets(kKeyArrowUp, true, 0);
    ReaderGetsNothing();
    duetos::sched::g_on_block = [] { Inject('#'); };
    Ps2Irq({static_cast<u8>(kF5 | kUp)}); // still queued when the prompt ends
    Ps2KeyboardCaptureEnd();
    ReaderGets(kKeyF5, true, 0);
    ReaderGetsNothing();
    // 'a' is still down: its release comes the usual way, once.
    Ps2Irq({static_cast<u8>(kA | kUp)});
    ReaderGets('a', true, 0);
    ReaderGetsNothing();
    // A key whose press was dropped with the ring was never down for the reader.
    Ps2Irq({kN});
    Ps2KeyboardCaptureBegin();
    Ps2Irq({static_cast<u8>(kN | kUp)});
    while (Ps2KeyboardRawPending())
        (void)Ps2KeyboardTryReadChar();
    Ps2KeyboardCaptureEnd();
    ReaderGetsNothing();
}

void TheReleaseNamesTheKeyThatWasPressed()
{
    constexpr u8 kLShift = 0x2A;
    constexpr u8 kOne = 0x02; // '1', with Shift '!'
    Ps2Irq({kOne});
    ReaderGets('1', false, 0);
    Ps2KeyboardCaptureBegin();
    Ps2Irq({kLShift, static_cast<u8>(kOne | kUp)}); // Shift stays down
    Ps2KeyboardCaptureEnd();
    ReaderGets('1', true, kKeyModShift);
    // Not taken for a key that is still down as '1' and now sends '!'.
    Ps2Irq({kOne, static_cast<u8>(kOne | kUp), static_cast<u8>(kLShift | kUp)});
    ReaderGets('!', false, kKeyModShift);
    ReaderGets('!', true, kKeyModShift);
    ReaderGets(kKeyNone, true, 0);
    ReaderGetsNothing();
}

void ResetWithKeysDown()
{
    // At the reader: 'a' is down, the keyboard is reset, 'n' is typed.
    Ps2Irq({kA});
    ReaderGets('a', false, 0);
    g_reset_at = g_ring_head;
    Ps2Irq({kN, static_cast<u8>(kN | kUp)});
    ReaderGets('a', true, 0);
    ReaderGets('n', false, 0);
    ReaderGets('n', true, 0);
    // 'a' answers a prompt: it was not down for the programs.
    Ps2KeyboardCaptureBegin();
    Ps2Irq({static_cast<u8>(kA | kUp)});
    Ps2KeyboardCaptureEnd();
    ReaderGetsNothing();

    // The reset comes while a prompt is up; the prompt reads the first bytes
    // after it. The programs get the one release with the next key they get.
    Ps2Irq({kA});
    ReaderGets('a', false, 0);
    Ps2KeyboardCaptureBegin();
    g_reset_at = g_ring_head;
    Ps2Irq({kA, static_cast<u8>(kA | kUp)});
    EXPECT_EQ(Ps2KeyboardTryReadChar(), 'a');
    EXPECT_EQ(Ps2KeyboardTryReadChar(), 0);
    Ps2KeyboardCaptureEnd();
    ReaderGetsNothing();
    Ps2Irq({kN, static_cast<u8>(kN | kUp)});
    ReaderGets('a', true, 0);
    ReaderGets('n', false, 0);
    ReaderGets('n', true, 0);
    ReaderGetsNothing();
}

// The prompt opens on another CPU right after the reader's next pop, takes the
// rest of the ring and closes, all before the reader decodes its byte.
void PromptTakesTheRestAfterTheNextPop()
{
    g_inject_served_last = false; // the reader looks at the injected events first
    duetos::sync::g_after_release = []
    {
        duetos::sync::g_after_release = []
        {
            Ps2KeyboardCaptureBegin();
            Ps2KeyboardCaptureEnd();
        };
    };
}

void PromptOpensBetweenPopAndDecode()
{
    constexpr u8 kLShift = 0x2A;
    duetos::sched::g_on_block = [] { Inject('#'); };
    // Shift goes down at the reader and up at the prompt.
    Ps2Irq({kLShift, static_cast<u8>(kLShift | kUp)});
    PromptTakesTheRestAfterTheNextPop();
    ReaderGets(kKeyNone, false, kKeyModShift);
    EXPECT_FALSE(Ps2KeyboardRawPending());
    ReaderGets(kKeyNone, true, 0);
    Ps2Irq({kA, static_cast<u8>(kA | kUp)});
    ReaderGets('a', false, 0);
    ReaderGets('a', true, 0);

    // Right Ctrl goes down: the reader has the prefix, the prompt the key.
    Ps2Irq({kE0, kLCtrl});
    PromptTakesTheRestAfterTheNextPop();
    bool empty = false;
    (void)ReadKeyRings(&empty);
    EXPECT_TRUE(empty);
    EXPECT_FALSE(Ps2KeyboardRawPending());
    Ps2Irq({kA, static_cast<u8>(kA | kUp), kE0, static_cast<u8>(kLCtrl | kUp)});
    ReaderGets('a', false, kKeyModCtrl);
    ReaderGets('a', true, kKeyModCtrl);
    ReaderGets(kKeyNone, true, 0);
    ReaderGetsNothing();
}

// The reader has popped a press; the prompt then takes a Shift change and the
// release of that key. The release must name the key as its press did, and the
// next press of the key must stay a press.
void PromptTakesTheReleaseOfAPoppedKey()
{
    constexpr u8 k1 = 0x02;
    constexpr u8 kLShift = 0x2A;
    duetos::sched::g_on_block = [] { Inject('#'); };
    Ps2Irq({k1, kLShift, static_cast<u8>(k1 | kUp)});
    PromptTakesTheRestAfterTheNextPop();
    ReaderGets('1', false, 0);
    ReaderGets('!', true, kKeyModShift); // the prompt could not know the '1'
    ReaderGets('1', true, kKeyModShift); // Shift is still down
    Ps2Irq({k1, static_cast<u8>(k1 | kUp), static_cast<u8>(kLShift | kUp)});
    ReaderGets('!', false, kKeyModShift);
    ReaderGets('!', true, kKeyModShift);
    ReaderGets(kKeyNone, true, 0);
    ReaderGetsNothing();
}

// The keyboard is reset at the prompt with Shift down: it is up for the prompt
// and the programs. Shift pressed after the reset stays down for both.
void ResetAtThePromptWithShiftDown()
{
    constexpr u8 kLShift = 0x2A;
    duetos::sched::g_on_block = [] { Inject('#'); };
    Ps2Irq({kLShift});
    ReaderGets(kKeyNone, false, kKeyModShift);
    Ps2KeyboardCaptureBegin();
    g_reset_at = g_ring_head;
    Ps2Irq({kA, static_cast<u8>(kA | kUp), kLShift});
    EXPECT_EQ(Ps2KeyboardTryReadChar(), 'a');
    Ps2KeyboardCaptureEnd();
    Ps2Irq({kA, static_cast<u8>(kA | kUp), static_cast<u8>(kLShift | kUp)});
    ReaderGets('A', false, kKeyModShift);
    ReaderGets('A', true, kKeyModShift);
    ReaderGets(kKeyNone, true, 0);
    ReaderGetsNothing();
}

// The reader decodes on one CPU while a prompt decodes on the other. Every
// modifier that goes down goes up again, so none is down at the end.
void TwoCpusDecode()
{
    u32 stuck = 0;
    for (int round = 0; round < 300; ++round)
    {
        for (int i = 0; i < 10; ++i)
            Ps2Irq({0x2A, kE0, kLCtrl, 0xAA, kE0, static_cast<u8>(kLCtrl | kUp)});
        std::atomic<int> ready{0};
        const auto start = [&]
        {
            ++ready;
            while (ready != 2)
                std::this_thread::yield();
        };
        std::thread prompt(
            [&]
            {
                start();
                while (Ps2KeyboardRawPending())
                    (void)Ps2KeyboardTryReadChar();
            });
        std::thread reader(
            [&]
            {
                start();
                while (Ps2KeyboardRawPending())
                {
                    bool empty = false;
                    (void)ReadKeyRings(&empty);
                }
            });
        prompt.join();
        reader.join();
        stuck += g_mods.held != 0;
        KeyEvent ev{};
        while (InjectRingPop(&ev))
        {
        }
    }
    std::printf("two CPUs decode: a modifier is stuck after %u of 300 rounds\n", stuck);
    EXPECT_EQ(stuck, 0u);
}

// A look at the keyboard (KeyboardLookAhead) while the prompt has the scan
// codes: an injected event is found although a scan code waits in the ring.
void ALookFindsInjectedKeysWhileCaptured()
{
    Inject('i');
    ReaderGets('i', false, 0); // the ring's turn is next
    Ps2KeyboardCaptureBegin();
    Ps2Irq({kN});
    Inject('j');
    bool empty = false;
    EXPECT_EQ(ReadKeyRings(&empty).code, u16{'j'});
    EXPECT_FALSE(empty);
    (void)ReadKeyRings(&empty);
    EXPECT_TRUE(empty);
    Ps2KeyboardCaptureEnd();
}
} // namespace
} // namespace duetos::drivers::input

int main()
{
    using namespace duetos::drivers::input;
    g_test_lower[kA] = 'a';
    g_test_upper[kA] = 'A';
    g_test_lower[kN] = 'n';
    g_test_lower[0x02] = '1';
    g_test_upper[0x02] = '!';
    ReaderGetsNothingWhileCaptured();
    PromptEndsWhileTheReaderGoesToSleep();
    TwoCpusPop();
    ModifiersReleasedAtThePromptAreUp();
    KeysHeldWhenThePromptOpensAreLetGo();
    TheReleaseNamesTheKeyThatWasPressed();
    ResetWithKeysDown();
    ALookFindsInjectedKeysWhileCaptured();
    PromptOpensBetweenPopAndDecode();
    PromptTakesTheReleaseOfAPoppedKey();
    ResetAtThePromptWithShiftDown();
    TwoCpusDecode();
    return ::duetos_host_test::finish_main("ps2_prompt_capture");
}
