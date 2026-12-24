// SPDX-License-Identifier: MIT
//
// Lane n-rv-cat: a shell command typed at the machine runs on the task that
// reads the keyboard, so while it runs nobody turns Ctrl+C into
// ShellInterrupt. ShellInterruptRequested has to look at the waiting keys
// itself, must hand every other key to the reader afterwards, and must never
// lose or change a Ctrl+Alt+Del.
//
// Real kernel code under test: both key rings, the event reader and
// KeyboardInjectEvent verbatim from kernel/drivers/input/ps2kbd.cpp, the real
// SakFilter, and ShellInterrupt / ShellInterruptRequested. Doubles: the wait
// queue (blocking is a failure), Cli / Sti, the keymap, the interrupt
// handler's ring push, the window focus and the calling task's id.
#include "host_test_helper.h"

#include "log/klog.h"

#include "drivers/input/held_keys.h"
#include "drivers/input/ps2_modifiers.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/input/secure_attention_key.h"
#include "drivers/video/overlay_order.h"
#include "sync/spinlock.h"

#include <initializer_list>
#include <string>

#include "core/ctrl_c.h"
#include "shell/shell.h"
#include "shell/shell_internal.h"
#include "shell/shell_interrupt.h"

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

namespace duetos::core
{
void InputActivityStamp() {}
} // namespace duetos::core

namespace
{
duetos::u32 g_warnings = 0;
}
namespace duetos::core
{
void Log(LogLevel level, const char*, const char*, const char*, u32)
{
    g_warnings += level == LogLevel::Warn ? 1u : 0u;
}
} // namespace duetos::core

namespace duetos::sched
{
struct WaitQueue
{
    int unused = 0;
};
void WaitQueueBlock(WaitQueue*)
{
    std::fprintf(stderr, "FAIL: a look at the keyboard would block\n");
    std::exit(1);
}
void WaitQueueWakeOne(WaitQueue*) {}
bool WaitQueueBlockIfSequenceUnchanged(WaitQueue*, const duetos::u64*, duetos::u64)
{
    WaitQueueBlock(nullptr);
    return false;
}
bool WaitQueueBlockIfSequenceUnchangedTimeout(WaitQueue*, const duetos::u64*, duetos::u64, duetos::u64)
{
    WaitQueueBlock(nullptr);
    return false;
}
duetos::u64 SchedNowTicks()
{
    return 100;
}
bool WaitQueueBlockTimeout(WaitQueue*, duetos::u64)
{
    WaitQueueBlock(nullptr);
    return false;
}
constexpr duetos::u64 kReader = 11;
duetos::u64 g_task = kReader;
duetos::u64 CurrentTaskId()
{
    return g_task;
}
} // namespace duetos::sched

namespace duetos::drivers::input
{
namespace
{
#include "sli_scan_consts_a.inc"
#include "sli_scan_consts_b.inc"
#include "sli_scan_ring.inc"
#include "sli_ring_pop.inc"

constinit duetos::sched::WaitQueue g_readers{};
#include "sli_wake_reader.inc"

#include "sli_inject_ring.inc"

char g_test_lower[kKeymapSize] = {};
char g_test_upper[kKeymapSize] = {};
Keymap g_test_keymap{KeyboardLayout::US, g_test_lower, g_test_upper, nullptr};
const Keymap* g_keymap = &g_test_keymap;

HeldKeys g_held_keys{};
u64 g_reset_done = 0;
u8 g_scan_again = 0;
SakFilter g_sak{};
bool g_inject_served_last = false;
#include "sli_current_modifiers.inc"
#include "sli_held.inc"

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
} // namespace

#include "sli_ps2_read.inc"
namespace
{
#include "sli_delete_modifiers.inc"
#include "sli_translate_ext.inc"
#include "sli_translate_fkey.inc"
#include "sli_try_read_scan.inc"
#include "sli_read_key_rings.inc"
} // namespace
#include "sli_inject_event.inc"
#include "sli_read_event.inc"
namespace
{
u64 g_ahead_dropped = 0;
} // namespace
#include "sli_look_ahead.inc"
#include "sli_unread_event.inc"
namespace
{
u64 g_irqs_seen = 0;
u64 g_bytes_buffered = 0;
u64 g_bytes_dropped = 0;
} // namespace
#include "sli_stats.inc"
} // namespace duetos::drivers::input

namespace duetos::drivers::video
{
using WindowHandle = u32;
constexpr WindowHandle kTerminal = 1, kNotes = 2, kFiles = 3, kProgram = 4, kBrowser = 5, kNone = 0xFFFFFFFFu;
WindowHandle g_active = kTerminal;
WindowHandle WindowActive()
{
    return g_active;
}
u64 WindowOwnerPid(WindowHandle h)
{
    return h == kProgram ? 42 : 0;
}
OverlaySurface g_overlay = OverlaySurface::Desktop; // which one has the keys
OverlaySurface OverlayKeyboardOwner()
{
    return g_overlay;
}
std::string g_console;
void ConsoleWriteln(const char* line)
{
    g_console += line;
    g_console += '\n';
}
} // namespace duetos::drivers::video

namespace duetos::apps
{
namespace notes
{
drivers::video::WindowHandle NotesWindow()
{
    return drivers::video::kNotes;
}
} // namespace notes
namespace files
{
drivers::video::WindowHandle FilesWindow()
{
    return drivers::video::kFiles;
}
} // namespace files
namespace browser
{
drivers::video::WindowHandle BrowserWindow()
{
    return drivers::video::kBrowser;
}
} // namespace browser
namespace terminal
{
drivers::video::WindowHandle TerminalWindow()
{
    return drivers::video::kTerminal;
}
} // namespace terminal
} // namespace duetos::apps

namespace duetos::security
{
bool g_guard_prompt = false;
bool GuardPromptActive()
{
    return g_guard_prompt;
}
} // namespace duetos::security

namespace duetos::core
{
bool g_login = false;
bool LoginIsActive()
{
    return g_login;
}
namespace shell::internal
{
constinit bool g_interrupt = false;
i32 g_exit = 0;
void ShellSetExit(i32 code)
{
    g_exit = code;
}
} // namespace shell::internal
} // namespace duetos::core

using namespace duetos;
using namespace duetos::drivers::input;

namespace
{
constexpr u8 kBreak = 0x80;
constexpr u8 kLCtrl = 0x1D;
constexpr u8 kLAlt = 0x38;
constexpr u8 kE0 = 0xE0;
constexpr u8 kDel = 0x53;
constexpr u8 kKeyC = 0x2E;
constexpr u8 kKeyA = 0x1E;
constexpr u8 kKeyS = 0x1F;

constexpr u8 Up(u8 code)
{
    return static_cast<u8>(code | kBreak);
}

void BeginLine()
{
    core::ShellInterruptLineBegin();
}
void EndLine()
{
    core::ShellInterruptLineEnd();
}

// A command that runs on the reader task and checks for Ctrl+C.
bool Poll()
{
    return core::ShellInterruptRequested();
}

bool KeysWait()
{
    if (g_ring_head != g_ring_tail || !InjectRingEmpty() || g_scan_again != 0)
        return true;
    return g_ahead_count != 0;
}

void Reset()
{
    EndLine();
    while (KeysWait())
        (void)Ps2KeyboardReadEvent();
    g_mods = Ps2ModifierState{};
    g_held_keys = HeldKeys{};
    g_sak = SakFilter{};
    g_popped_prefix = false;
    CapsLockSet(false);
    sched::g_task = sched::kReader;
    drivers::video::g_active = drivers::video::kTerminal;
    drivers::video::g_overlay = drivers::video::OverlaySurface::Desktop;
    drivers::video::g_console.clear();
    core::g_login = false;
    security::g_guard_prompt = false;
    core::shell::internal::g_interrupt = false;
    BeginLine();
}

KeyEvent Key(u16 code, u8 mods, InputSource source = kKeySourceLocal)
{
    KeyEvent ev{};
    ev.code = code;
    ev.modifiers = mods;
    ev.source = source;
    return ev;
}

// The presses the reader gets once the command has ended, as characters;
// '!' for Ctrl+Alt+Del. Control characters only with the Ctrl modifier.
std::string ReaderGets()
{
    std::string got;
    while (KeysWait())
    {
        const KeyEvent ev = Ps2KeyboardReadEvent();
        if (ev.code == kKeySecureAttention)
            got += '!';
        else if (ev.code == kKeyDelete)
            got += 'D';
        else if (!ev.is_release && ev.code != kKeyNone && ev.code < 0x80)
            got += (ev.modifiers & kKeyModCtrl) != 0 ? std::string("^") + static_cast<char>(ev.code)
                                                     : std::string(1, static_cast<char>(ev.code));
    }
    return got;
}

void TestCtrlCStopsACommandOnTheReader()
{
    Reset();
    EXPECT_FALSE(Poll());
    Ps2Irq({kLCtrl, kKeyC, Up(kKeyC), Up(kLCtrl)});
    EXPECT_TRUE(Poll());
    EndLine();
    EXPECT_TRUE(ReaderGets().empty()); // taken: the prompt does not get it again

    Reset();
    KeyboardInjectEvent(Key('c', kKeyModCtrl)); // USB, Bluetooth, virtio
    EXPECT_TRUE(Poll());

    Reset();
    KeyboardInjectEvent(Key('C', kKeyModCtrl | kKeyModCapsLock));
    EXPECT_TRUE(Poll());
}

// A prompt the command ran read Ctrl+Alt+Del, ended itself and gave the key back
// for the reader.
void TestSecureAttentionAPromptGaveBack()
{
    Reset();
    Ps2Irq({kLCtrl, kLAlt, kE0, kDel});
    KeyEvent ev = Ps2KeyboardReadEvent();
    while (ev.code != kKeySecureAttention)
        ev = Ps2KeyboardReadEvent();
    KeyboardUnreadEvent(ev);
    EXPECT_TRUE(Poll());
    EndLine();
    EXPECT_EQ(Ps2KeyboardReadEvent().code, u16{kKeySecureAttention});
    EXPECT_FALSE(KeysWait());
    BeginLine();
    EXPECT_FALSE(Poll());
}

// The keyboard was reset (unplugged and back) while a command runs: the reader
// first releases what was held, and the Ctrl+C typed after that still counts.
void TestCtrlCAfterAKeyboardReset()
{
    Reset();
    Ps2Irq({kKeyA});
    EXPECT_FALSE(Poll()); // 'a' is held and waits for the reader
    g_reset_at = g_ring_head;
    Ps2Irq({kLCtrl, kKeyC, Up(kKeyC), Up(kLCtrl), kKeyS, Up(kKeyS)});
    EXPECT_TRUE(Poll());
    EndLine();
    u32 a_released = 0;
    std::string typed;
    while (KeysWait())
    {
        const KeyEvent ev = Ps2KeyboardReadEvent();
        if (ev.code == kKeyNone || ev.code >= 0x80)
            continue;
        if (!ev.is_release)
            typed += static_cast<char>(ev.code);
        else if (ev.code == 'a')
            ++a_released;
    }
    EXPECT_EQ(a_released, 1u);
    EXPECT_TRUE(typed == "as");
}

// The user hits many keys first; a command polls in between.
void TestCtrlCBehindManyKeys()
{
    Reset();
    for (u32 i = 0; i < 400; ++i)
    {
        Ps2Irq({kKeyA, Up(kKeyA)});
        if (i % 8 == 0)
            EXPECT_FALSE(Poll());
    }
    Ps2Irq({kLCtrl, kKeyC});
    bool stopped = false;
    for (u32 i = 0; i < 4 && !stopped; ++i)
        stopped = Poll();
    EXPECT_TRUE(stopped);
}

// Keys typed during a long command wait in the look-ahead. What it has no
// room for is lost, a release included, and `kbdstats` must say so.
void TestLookAheadCountsWhatItDrops()
{
    Reset();
    const u64 before = Ps2KeyboardStats().bytes_dropped;
    for (u32 round = 0; round < 10; ++round)
    {
        for (u32 i = 0; i < 20; ++i)
            KeyboardInjectEvent(Key('a', 0));
        EXPECT_FALSE(Poll());
    }
    // 200 presses; the look-ahead holds 127 beside the place kept for Ctrl+Alt+Del.
    EXPECT_EQ(Ps2KeyboardStats().bytes_dropped - before, 73u);
    EXPECT_EQ(g_warnings, 1u); // said once, not 73 times
    EndLine();
    EXPECT_EQ(ReaderGets().size(), 127u);
    // With room again nothing more is counted.
    BeginLine();
    KeyboardInjectEvent(Key('b', 0));
    EXPECT_FALSE(Poll());
    EXPECT_EQ(Ps2KeyboardStats().bytes_dropped - before, 73u);
    EndLine();
    EXPECT_TRUE(ReaderGets() == "b");
}

// Ctrl+Alt+Del goes to the secure screen, which the reader runs: it ends the
// command, is read exactly once, and never as a Delete key.
void TestSecureAttentionEndsTheCommandAndIsKept()
{
    for (const u32 typed_before : {0u, 5u, 400u})
    {
        Reset();
        for (u32 i = 0; i < typed_before; ++i)
        {
            Ps2Irq({kKeyA, Up(kKeyA)});
            if (i % 8 == 0)
                EXPECT_FALSE(Poll());
        }
        (void)Poll();
        Ps2Irq({kLCtrl, kLAlt, kE0, kDel});
        EXPECT_TRUE(Poll());
        EXPECT_TRUE(Poll()); // the script around the command stops too
        Ps2Irq({kE0, Up(kDel), Up(kLAlt), Up(kLCtrl), kKeyS, Up(kKeyS)});
        for (u32 i = 0; i < 200; ++i)
        {
            KeyboardInjectEvent(Key('x', 0, kKeySourceRemote)); // a flood behind it
            EXPECT_TRUE(Poll());
        }
        EndLine();
        const std::string got = ReaderGets();
        EXPECT_TRUE(got.find('D') == std::string::npos);
        const auto sak = got.find('!');
        EXPECT_TRUE(sak != std::string::npos && got.find('!', sak + 1) == std::string::npos);
        EXPECT_TRUE(got.find('s') != std::string::npos && got.find('s') > sak);
        if (typed_before == 5)
            EXPECT_TRUE(got.compare(0, 6, "aaaaa!") == 0);
    }
}

void TestOtherKeysReachTheReaderInOrder()
{
    Reset();
    KeyboardInjectEvent(Key('l', 0));
    EXPECT_FALSE(Poll());
    Ps2Irq({kKeyS});
    EXPECT_FALSE(Poll());
    KeyboardInjectEvent(Key('v', kKeyModCtrl));
    KeyboardInjectEvent(Key('c', kKeyModCtrl | kKeyModShift)); // copy in the Terminal
    KeyboardInjectEvent(Key('c', kKeyModCtrl | kKeyModAlt));
    KeyEvent up = Key('c', kKeyModCtrl);
    up.is_release = true;
    KeyboardInjectEvent(up);
    KeyboardInjectEvent(Key('c', 0));
    EXPECT_FALSE(Poll());
    KeyboardInjectEvent(Key('c', kKeyModCtrl));
    KeyboardInjectEvent(Key('z', 0)); // typed after the Ctrl+C
    EXPECT_TRUE(Poll());
    EndLine();
    EXPECT_TRUE(ReaderGets() == "ls^v^c^ccz");

    // Half of a two-byte key is waiting: no wait, and the key arrives whole.
    Reset();
    Ps2Irq({kE0});
    EXPECT_FALSE(Poll());
    Ps2Irq({0x48});
    EXPECT_FALSE(Poll());
    EndLine();
    EXPECT_EQ(Ps2KeyboardReadEvent().code, u16{kKeyArrowUp});
    EXPECT_FALSE(KeysWait());

    // Nothing is lost up to the limit, across the wrap of the queue.
    for (u32 round = 0; round < 3; ++round)
    {
        Reset();
        std::string typed;
        for (u32 i = 0; i < 100; ++i)
        {
            const char c = static_cast<char>('a' + i % 26);
            typed += c;
            KeyboardInjectEvent(Key(static_cast<u16>(c), 0));
            EXPECT_FALSE(Poll());
        }
        EndLine();
        EXPECT_TRUE(ReaderGets() == typed);
    }
}

// Ctrl+C means something else to the window with the focus, and to a prompt.
void TestCtrlCOfSomeoneElseIsLeftAlone()
{
    namespace video = drivers::video;
    for (const u32 window : {video::kNotes, video::kFiles, video::kBrowser, video::kProgram})
    {
        Reset();
        video::g_active = window;
        KeyboardInjectEvent(Key('c', kKeyModCtrl));
        EXPECT_FALSE(Poll());
        EndLine();
        EXPECT_TRUE(ReaderGets() == "^c");
    }
    Reset();
    video::g_active = video::kNone;
    KeyboardInjectEvent(Key('c', kKeyModCtrl));
    EXPECT_TRUE(Poll());

    // Text mode and the drop-down console are the shell's, whatever window has
    // the focus behind them. Any other overlay has the keys to itself, also
    // over the Terminal.
    for (const video::OverlaySurface shell : {video::OverlaySurface::Tty, video::OverlaySurface::QuakeShell})
    {
        Reset();
        video::g_overlay = shell;
        video::g_active = video::kNotes;
        KeyboardInjectEvent(Key('c', kKeyModCtrl));
        EXPECT_TRUE(Poll());
    }
    for (const video::OverlaySurface other :
         {video::OverlaySurface::Calendar, video::OverlaySurface::Dialog, video::OverlaySurface::SignInGate})
    {
        Reset();
        video::g_overlay = other;
        KeyboardInjectEvent(Key('c', kKeyModCtrl));
        EXPECT_FALSE(Poll());
        EndLine();
        EXPECT_TRUE(ReaderGets() == "^c");
    }

    Reset();
    core::g_login = true;
    KeyboardInjectEvent(Key('c', kKeyModCtrl));
    EXPECT_FALSE(Poll());
    EndLine();
    EXPECT_TRUE(ReaderGets() == "^c");

    // The image guard's prompt reads the scan codes on the loading task.
    Reset();
    security::g_guard_prompt = true;
    Ps2Irq({kKeyA});
    EXPECT_FALSE(Poll());
    EXPECT_EQ(g_ring_head - g_ring_tail, u64{1});

    // A command on any other task never touches the reader's queues.
    Reset();
    KeyboardInjectEvent(Key('c', kKeyModCtrl));
    sched::g_task = 12;
    EXPECT_FALSE(Poll());
    EXPECT_FALSE(InjectRingEmpty());
}

void TestOnePressEndsOneLine()
{
    // Every check of the same line sees it: `repeat 1000 cat FILE` ends, not
    // only the cat that took the key.
    Reset();
    KeyboardInjectEvent(Key('c', kKeyModCtrl));
    EXPECT_TRUE(Poll());
    EXPECT_TRUE(Poll());
    EndLine();
    BeginLine();
    EXPECT_FALSE(Poll());

    // One pressed at the idle prompt is older than the next line.
    Reset();
    EndLine();
    core::ShellInterrupt();
    BeginLine();
    EXPECT_FALSE(Poll());
    core::ShellInterrupt(); // from COM1, while the line runs
    EXPECT_TRUE(Poll());

    // Another task (drsh, a boot script): one check takes it, as before.
    sched::g_task = 12;
    EXPECT_FALSE(Poll());
    core::ShellInterrupt();
    EXPECT_TRUE(Poll());
    EXPECT_FALSE(Poll());

    // The helper of the long loops prints it and sets $?.
    Reset();
    EXPECT_FALSE(core::shell::internal::ShellStopRequested());
    EXPECT_TRUE(drivers::video::g_console.empty());
    KeyboardInjectEvent(Key('c', kKeyModCtrl));
    EXPECT_TRUE(core::shell::internal::ShellStopRequested());
    EXPECT_TRUE(drivers::video::g_console == "^C\n");
    EXPECT_EQ(core::shell::internal::g_exit, 130);
}
} // namespace

// Ctrl+C asks the chain's stop hook first (shell_depth.cpp): one task here.
namespace duetos::core::shell::internal
{
duetos::u64 ShellChainKey()
{
    return 1;
}
} // namespace duetos::core::shell::internal

int main()
{
    g_test_lower[kKeyA] = 'a';
    g_test_lower[kKeyS] = 's';
    g_test_lower[kKeyC] = 'c';
    g_test_upper[kKeyA] = 'A';
    g_test_upper[kKeyS] = 'S';
    g_test_upper[kKeyC] = 'C';
    EXPECT_TRUE(core::ShellInterruptRegisterReader(&core::KbdReaderInterruptPoll));
    TestCtrlCStopsACommandOnTheReader();
    TestCtrlCBehindManyKeys();
    TestLookAheadCountsWhatItDrops();
    TestSecureAttentionAPromptGaveBack();
    TestCtrlCAfterAKeyboardReset();
    TestSecureAttentionEndsTheCommandAndIsKept();
    TestOtherKeysReachTheReaderInOrder();
    TestCtrlCOfSomeoneElseIsLeftAlone();
    TestOnePressEndsOneLine();
    return ::duetos_host_test::finish_main("shell_local_interrupt");
}
