// LG-input-keyboard (triage-E B3): the kernel shell's live line (g_input /
// g_len) is edited by several tasks: the keyboard reader (which also carries
// the on-screen keyboard's keys), the COM1 pump and the Terminal app. The
// feeders did check-then-modify on g_len with no exclusion, so:
//   - two ShellBackspace calls on a one-character line, or a backspace
//     racing a line drop (Ctrl+C, Enter), took g_len from 0 to 0xFFFFFFFF;
//   - the next ShellFeedChar passed its "g_len + 1 >= kInputMax" check
//     (the sum wraps to 0) and wrote g_input[0xFFFFFFFF].
//
// Real kernel code under test, compiled verbatim from kernel/shell/shell.cpp
// via host_kernel_function(): ShellFeedChar, ShellBackspace,
// ShellInterruptLine. Each SpinLock is a real std::mutex here, so a thread
// parked inside an edit really does hold g_input_lock.
#include "host_test_helper.h"

#define DUETOS_SHELL_HOLD_POINT(point) ::LgHoldPoint(point)

#include "crypto/wipe.h"
#include "drivers/video/console.h"
#include "shell/shell.h"
#include "shell/shell_internal.h"
#include "shell/shell_secret_line.h"
#include "sync/spinlock.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <map>
#include <mutex>
#include <string>
#include <thread>

using duetos::u32;
using duetos::u64;
using duetos::core::shell::internal::ShellHoldPoint;

// ---------------------------------------------------------------------------
// Hold-point seam: the armed point runs `g_hold_fn` once, on the thread that
// reached it.
// ---------------------------------------------------------------------------
namespace
{
using HoldFn = void (*)();
constexpr u32 kDisarmed = ~u32{0};
std::atomic<u32> g_hold_arm{kDisarmed};
std::atomic<HoldFn> g_hold_fn{nullptr};
} // namespace

void LgHoldPoint(ShellHoldPoint point)
{
    u32 want = static_cast<u32>(point);
    if (!g_hold_arm.compare_exchange_strong(want, kDisarmed))
        return;
    HoldFn fn = g_hold_fn.exchange(nullptr);
    if (fn != nullptr)
        fn();
}

// ---------------------------------------------------------------------------
// One real mutex per kernel SpinLock.
// ---------------------------------------------------------------------------
namespace duetos::sync
{
namespace
{
std::mutex g_table_mutex;
std::map<SpinLock*, std::mutex> g_mutexes;

std::mutex& MutexFor(SpinLock& lock)
{
    std::lock_guard<std::mutex> guard(g_table_mutex);
    return g_mutexes[&lock];
}
} // namespace

IrqFlags SpinLockAcquire(SpinLock& lock)
{
    MutexFor(lock).lock();
    return IrqFlags{0};
}

void SpinLockRelease(SpinLock& lock, IrqFlags)
{
    MutexFor(lock).unlock();
}
} // namespace duetos::sync

namespace duetos::drivers::video
{
namespace
{
std::mutex g_console_mutex;
std::string g_console;
} // namespace

void ConsoleWriteChar(char c)
{
    std::lock_guard<std::mutex> guard(g_console_mutex);
    g_console.push_back(c);
}
void ConsoleWriteln(const char* s)
{
    std::lock_guard<std::mutex> guard(g_console_mutex);
    g_console.append(s);
    g_console.push_back('\n');
}
} // namespace duetos::drivers::video

namespace duetos::core::shell::internal
{
constinit char g_input[kInputMax] = {};
constinit u32 g_len = 0;
constinit bool g_interrupt = false;
constinit duetos::sync::SpinLock g_history_lock{};
constinit duetos::sync::SpinLock g_input_lock{};

const char* ShellSecretLookup(const char*, u32)
{
    return nullptr;
}
void Prompt() {}
} // namespace duetos::core::shell::internal

namespace duetos::core
{
using namespace shell::internal;
using duetos::drivers::video::ConsoleWriteChar;
using duetos::drivers::video::ConsoleWriteln;

constinit bool g_redraw_suppressed = false;
constinit bool g_line_from_serial = false;
// L07 Remote mark (ShellInterruptLine clears it; the feeders open a
// ShellRemoteEditScope). The feeder threads here stand for the local keyboard
// and COM1, which are not Remote lines, so Begin opens nothing, as the kernel's
// would for them. Counted so the test can see every feeder edit asked.
constinit bool g_line_from_remote = false;
std::atomic<u32> g_remote_scope_asks{0};
bool ShellRemoteEditBegin()
{
    g_remote_scope_asks.fetch_add(1u);
    return false;
}
void ShellRemoteEditEnd() {}

#include "lg_sil_feed_char.inc"
#include "lg_sil_backspace.inc"
#include "lg_sil_interrupt_line.inc"
} // namespace duetos::core

namespace
{
namespace sh = duetos::core::shell::internal;

// Park / release handshake for the thread that reached the armed hold point.
std::mutex g_park_mutex;
std::condition_variable g_park_cv;
bool g_parked = false;
bool g_release = false;

void ParkHere()
{
    std::unique_lock<std::mutex> lk(g_park_mutex);
    g_parked = true;
    g_park_cv.notify_all();
    g_park_cv.wait(lk, [] { return g_release; });
}

void ArmPark(ShellHoldPoint point)
{
    {
        std::lock_guard<std::mutex> lk(g_park_mutex);
        g_parked = false;
        g_release = false;
    }
    g_hold_fn.store(&ParkHere);
    g_hold_arm.store(static_cast<u32>(point));
}

bool WaitParked()
{
    std::unique_lock<std::mutex> lk(g_park_mutex);
    return g_park_cv.wait_for(lk, std::chrono::seconds(10), [] { return g_parked; });
}

void Release()
{
    std::lock_guard<std::mutex> lk(g_park_mutex);
    g_release = true;
    g_park_cv.notify_all();
}

void SetLine(const char* text)
{
    std::memset(sh::g_input, 0, sizeof(sh::g_input));
    const std::size_t n = std::strlen(text);
    std::memcpy(sh::g_input, text, n);
    sh::g_len = static_cast<u32>(n);
}

// Thread A is stopped inside `first`, after it read the line length and
// before it changed the line. Thread B then runs `second`. With the lock B
// cannot finish until A does; without it B finished and A then acted on a
// stale length.
template <typename First, typename Second>
bool SecondFinishedWhileFirstParked(ShellHoldPoint point, First first, Second second)
{
    ArmPark(point);
    std::thread a(first);
    const bool parked = WaitParked();
    EXPECT_TRUE(parked);
    std::atomic<bool> b_done{false};
    std::thread b(
        [&]
        {
            second();
            b_done.store(true);
        });
    // Long enough for B to finish when nothing stops it (it is a few
    // instructions); a blocked B is still blocked after it.
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(300);
    while (!b_done.load() && std::chrono::steady_clock::now() < deadline)
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    const bool finished_early = b_done.load();
    Release();
    a.join();
    b.join();
    return finished_early;
}

void TestTwoBackspacesOnOneCharacter()
{
    SetLine("x");
    const bool early = SecondFinishedWhileFirstParked(
        ShellHoldPoint::BackspaceLenRead, [] { duetos::core::ShellBackspace(); },
        [] { duetos::core::ShellBackspace(); });
    EXPECT_FALSE(early);
    EXPECT_EQ(sh::g_len, 0u); // 0xFFFFFFFF before the fix
}

void TestBackspaceAgainstLineDrop()
{
    SetLine("x");
    const bool early = SecondFinishedWhileFirstParked(
        ShellHoldPoint::BackspaceLenRead, [] { duetos::core::ShellBackspace(); },
        [] { duetos::core::ShellInterruptLine(); });
    EXPECT_FALSE(early);
    EXPECT_EQ(sh::g_len, 0u); // 0xFFFFFFFF before the fix
}

void TestFeedAgainstFeedKeepsBothCharacters()
{
    SetLine("");
    const bool early = SecondFinishedWhileFirstParked(
        ShellHoldPoint::FeedLenRead, [] { duetos::core::ShellFeedChar('a'); },
        [] { duetos::core::ShellFeedChar('b'); });
    EXPECT_FALSE(early);
    EXPECT_EQ(sh::g_len, 2u);
    EXPECT_EQ(std::string(sh::g_input), std::string("ab"));
}

// A full line stays full: the bound holds from any starting length.
void TestFeedIsBounded()
{
    if (sh::g_len >= sh::kInputMax)
    {
        // Only reachable on the unfixed code (g_len underflowed above): feeding
        // now would write g_input[0xFFFFFFFF]. The failure is already recorded.
        EXPECT_TRUE(sh::g_len < sh::kInputMax);
        return;
    }
    SetLine("");
    for (u32 i = 0; i < sh::kInputMax + 40u; ++i)
        duetos::core::ShellFeedChar('z');
    EXPECT_EQ(sh::g_len, sh::kInputMax - 1u);
    EXPECT_EQ(sh::g_input[sh::kInputMax - 1u], '\0');
    for (u32 i = 0; i < sh::kInputMax + 40u; ++i)
        duetos::core::ShellBackspace();
    EXPECT_EQ(sh::g_len, 0u);
}

// Three tasks editing at once: the length stays in range and every byte past
// it is zero (each edit keeps that invariant only if edits do not interleave).
void TestConcurrentEditorsKeepTheLineConsistent()
{
    if (sh::g_len >= sh::kInputMax)
        return; // unfixed code: already failed above
    SetLine("");
    std::atomic<bool> go{false};
    auto editor = [&](u32 seed)
    {
        while (!go.load())
            std::this_thread::yield();
        u32 x = seed;
        for (u32 i = 0; i < 40000u; ++i)
        {
            x = x * 1664525u + 1013904223u;
            if ((x >> 28) < 9u)
                duetos::core::ShellFeedChar(static_cast<char>('a' + ((x >> 8) % 26u)));
            else
                duetos::core::ShellBackspace();
        }
    };
    std::thread t1(editor, 1u);
    std::thread t2(editor, 2u);
    std::thread t3(
        [&]
        {
            while (!go.load())
                std::this_thread::yield();
            for (u32 i = 0; i < 400u; ++i)
            {
                duetos::core::ShellInterruptLine();
                std::this_thread::yield();
            }
        });
    go.store(true);
    t1.join();
    t2.join();
    t3.join();
    const u32 len = sh::g_len;
    EXPECT_TRUE(len < sh::kInputMax);
    if (len < sh::kInputMax)
    {
        // A counted byte is a letter an editor fed, or NUL. NUL is the one
        // ShellInterruptLine can leave: it drops the length and zeroes the
        // bytes in two holds of g_input_lock (a COM1 edit may land between
        // them; test_w3s_e2_shell.cpp TestInterruptInHoldSerialEdit pins
        // "length kept, bytes zeroed"), so a letter fed in that window is
        // counted and then zeroed. Anything else is a torn edit.
        bool printable = true;
        for (u32 i = 0; i < len; ++i)
            printable = printable && ((sh::g_input[i] >= 'a' && sh::g_input[i] <= 'z') || sh::g_input[i] == '\0');
        bool tail_zero = true;
        for (u32 i = len; i < sh::kInputMax; ++i)
            tail_zero = tail_zero && sh::g_input[i] == '\0';
        EXPECT_TRUE(printable);
        EXPECT_TRUE(tail_zero);
    }
}

} // namespace

int main()
{
    TestTwoBackspacesOnOneCharacter();
    TestBackspaceAgainstLineDrop();
    TestFeedAgainstFeedKeepsBothCharacters();
    TestFeedIsBounded();
    TestConcurrentEditorsKeepTheLineConsistent();
    // Every feeder edit asked for the L07 Remote mark (ShellRemoteEditScope).
    EXPECT_TRUE(duetos::core::g_remote_scope_asks.load() > 0u);
    return ::duetos_host_test::finish_main("lg_shell_input_lock");
}
