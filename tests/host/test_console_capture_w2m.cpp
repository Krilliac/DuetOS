/*
 * Hosted test for kernel/drivers/video/console_capture.cpp (wave-2 lane
 * w2m).
 *
 * drsh runs a remote command under ConsoleBeginCapture and sends the
 * captured text to the remote client. Capture used to be one global slot,
 * so a local command writing at the same time was captured too and leaked
 * to the remote client (and a pipe inside the drsh command ended drsh's
 * capture). Capture is now per task: only the capturing task's bytes are
 * captured, and captures nest per task.
 */

#include "drivers/video/console_capture.h"
#include "host_test_helper.h"

#include <atomic>
#include <cstring>
#include <string>
#include <thread>

namespace
{
thread_local duetos::u64 t_key = 0;
constexpr duetos::u64 kFirstKey = 1000;
constexpr duetos::u64 kMaxKeys = 1024;
std::atomic<duetos::u64> g_next_key{kFirstKey};
// Simulated task death: a "killed" task sets its flag and returns
// without calling End (as a task killed mid-command never does).
std::atomic<bool> g_dead[kMaxKeys] = {};
} // namespace

namespace duetos::drivers::video::capture
{
u64 CaptureTaskKey()
{
    if (t_key == 0)
        t_key = g_next_key.fetch_add(1);
    return t_key;
}

bool CaptureTaskAlive(u64 key)
{
    if (key < kFirstKey || key >= kFirstKey + kMaxKeys)
        return true;
    return !g_dead[key - kFirstKey].load();
}
} // namespace duetos::drivers::video::capture

namespace
{

using namespace duetos;
namespace cap = duetos::drivers::video::capture;

// Models the console write path: captured, or "shown locally".
void WriteStr(const char* s, std::atomic<u32>* shown)
{
    for (u32 i = 0; s[i] != '\0'; ++i)
    {
        if (!cap::CaptureChar(s[i]) && shown != nullptr)
            shown->fetch_add(1);
    }
}

void TestOtherTasksOutputIsNotCaptured()
{
    // "drsh" (thread A) captures while "local shell" (thread B) writes.
    constexpr int kIters = 2000;
    static char remote_buf[1 << 16];
    u32 remote_len = 0;
    std::atomic<u32> local_shown{0};
    std::atomic<int> phase{0};
    std::thread a(
        [&]
        {
            EXPECT_TRUE(cap::Begin(remote_buf, sizeof(remote_buf), &remote_len));
            phase.store(1);
            for (int i = 0; i < kIters; ++i)
                WriteStr("r", nullptr);
            while (phase.load() != 2)
            {
            }
            cap::End();
        });
    while (phase.load() != 1)
    {
    }
    std::thread b(
        [&]
        {
            for (int i = 0; i < kIters; ++i)
                WriteStr("L", &local_shown);
            phase.store(2);
        });
    b.join();
    a.join();
    EXPECT_EQ(remote_len, static_cast<u32>(kIters));
    bool only_remote = true;
    for (u32 i = 0; i < remote_len; ++i)
        only_remote = only_remote && remote_buf[i] == 'r';
    EXPECT_TRUE(only_remote);                                // no local byte leaked to the remote client
    EXPECT_EQ(local_shown.load(), static_cast<u32>(kIters)); // local output stayed local
    EXPECT_EQ(cap::ActiveCaptures(), 0u);
}

void TestNestedCaptureResumesOuter()
{
    std::thread a(
        []
        {
            char outer[64] = {};
            char inner[64] = {};
            u32 outer_len = 0;
            u32 inner_len = 0;
            EXPECT_TRUE(cap::Begin(outer, sizeof(outer), &outer_len));
            WriteStr("ab", nullptr);
            EXPECT_TRUE(cap::Begin(inner, sizeof(inner), &inner_len)); // a pipe inside the drsh command
            WriteStr("pipe", nullptr);
            cap::End();
            WriteStr("cd", nullptr); // drsh capture must still be live
            cap::End();
            EXPECT_EQ(inner_len, 4u);
            EXPECT_TRUE(std::memcmp(inner, "pipe", 4) == 0);
            EXPECT_EQ(outer_len, 4u);
            EXPECT_TRUE(std::memcmp(outer, "abcd", 4) == 0);
            EXPECT_FALSE(cap::CaptureChar('x')); // fully ended
        });
    a.join();
    EXPECT_EQ(cap::ActiveCaptures(), 0u);
}

void TestCaptureBoundAndExhaustion()
{
    std::thread a(
        []
        {
            char small[4] = {};
            u32 len = 0;
            EXPECT_FALSE(cap::Full()); // no capture: the output is shown
            EXPECT_TRUE(cap::Begin(small, sizeof(small), &len));
            EXPECT_FALSE(cap::Full());
            WriteStr("ab", nullptr);
            EXPECT_FALSE(cap::Full());
            std::thread([] { EXPECT_FALSE(cap::Full()); }).join(); // another task's
            WriteStr("cdef", nullptr);
            EXPECT_EQ(len, 3u); // one byte kept free
            EXPECT_TRUE(cap::Full());
            // Nesting past kCaptureDepth: refused, End stays balanced.
            char deep[4];
            u32 dl = 0;
            for (u32 i = 1; i < cap::kCaptureDepth; ++i)
                EXPECT_TRUE(cap::Begin(deep, sizeof(deep), &dl));
            EXPECT_FALSE(cap::Begin(deep, sizeof(deep), &dl));
            for (u32 i = 0; i < cap::kCaptureDepth; ++i)
                cap::End();
            EXPECT_TRUE(cap::CaptureChar('z')); // outermost still live
            cap::End();
            EXPECT_FALSE(cap::CaptureChar('z'));
            EXPECT_FALSE(cap::Full());
        });
    a.join();

    // All slots held by other tasks: a new task's Begin fails closed.
    std::atomic<u32> held{0};
    std::atomic<bool> release{false};
    std::thread holders[cap::kCaptureSlots];
    for (auto& t : holders)
    {
        t = std::thread(
            [&]
            {
                char b[8];
                u32 l = 0;
                if (cap::Begin(b, sizeof(b), &l))
                    held.fetch_add(1);
                while (!release.load())
                {
                }
                cap::End();
            });
    }
    while (held.load() != cap::kCaptureSlots)
    {
    }
    std::thread extra(
        []
        {
            char b[8];
            u32 l = 0;
            EXPECT_FALSE(cap::Begin(b, sizeof(b), &l));
            EXPECT_FALSE(cap::CaptureChar('q'));
            cap::End();
        });
    extra.join();
    release.store(true);
    for (auto& t : holders)
        t.join();
    EXPECT_EQ(cap::ActiveCaptures(), 0u);
}

void TestKilledOwnersSlotIsReclaimed()
{
    // Every slot is held by a task that was killed mid-capture.
    for (u32 i = 0; i < cap::kCaptureSlots; ++i)
    {
        std::thread victim(
            []
            {
                static char b[8];
                u32 l = 0;
                EXPECT_TRUE(cap::Begin(b, sizeof(b), &l));
                EXPECT_TRUE(cap::Begin(b, sizeof(b), &l)); // nested, too
                g_dead[cap::CaptureTaskKey() - kFirstKey].store(true);
            });
        victim.join();
    }
    EXPECT_EQ(cap::ActiveCaptures(), cap::kCaptureSlots);

    // New tasks (e.g. drsh) still get a capture: all kCaptureSlots of
    // them at once, each reclaiming a different dead slot, starting at
    // depth 0 (the dead owner's nesting is gone: one End ends it).
    std::atomic<u32> got{0};
    std::atomic<bool> release{false};
    std::thread next[cap::kCaptureSlots];
    for (auto& t : next)
    {
        t = std::thread(
            [&]
            {
                char b[16] = {};
                u32 l = 0;
                const bool ok = cap::Begin(b, sizeof(b), &l);
                EXPECT_TRUE(ok);
                got.fetch_add(1); // counted either way so a failure cannot hang the test
                EXPECT_TRUE(cap::CaptureChar('k'));
                while (!release.load())
                {
                }
                cap::End();
                EXPECT_FALSE(cap::CaptureChar('k'));
                EXPECT_EQ(l, 1u);
            });
    }
    while (got.load() != cap::kCaptureSlots)
    {
    }
    release.store(true);
    for (auto& t : next)
        t.join();
    EXPECT_EQ(cap::ActiveCaptures(), 0u);
}

} // namespace

int main()
{
    TestOtherTasksOutputIsNotCaptured();
    TestNestedCaptureResumesOuter();
    TestCaptureBoundAndExhaustion();
    TestKilledOwnersSlotIsReclaimed();
    return ::duetos_host_test::finish_main("console_capture_w2m");
}
