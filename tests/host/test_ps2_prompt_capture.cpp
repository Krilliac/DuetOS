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
#include "host_test_helper.h"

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
void SpinLockRelease(SpinLock&, IrqFlags)
{
    g_lock.unlock();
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
constinit u64 g_reader_events = 0;
#include "ppc_wake_reader.inc"

#include "ppc_inject_ring.inc"

char g_test_lower[kKeymapSize] = {};
char g_test_upper[kKeymapSize] = {};
Keymap g_test_keymap{KeyboardLayout::US, g_test_lower, g_test_upper, nullptr};
const Keymap* g_keymap = &g_test_keymap;

bool g_extended_pending = false;
Ps2ModifierState g_mods{};
SakFilter g_sak{};
bool g_inject_served_last = false;
} // namespace

#include "ppc_ps2_read.inc"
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
} // namespace

#include "ppc_inject_event.inc"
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
    g_extended_pending = false;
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
    Ps2Irq({kA});
    const KeyEvent ev = Ps2KeyboardReadEvent();
    EXPECT_EQ(ev.code, u16{'a'});
    EXPECT_EQ(ev.modifiers, 0);
}
} // namespace
} // namespace duetos::drivers::input

int main()
{
    using namespace duetos::drivers::input;
    g_test_lower[kA] = 'a';
    g_test_lower[kN] = 'n';
    ReaderGetsNothingWhileCaptured();
    PromptEndsWhileTheReaderGoesToSleep();
    TwoCpusPop();
    ModifiersReleasedAtThePromptAreUp();
    return ::duetos_host_test::finish_main("ps2_prompt_capture");
}
