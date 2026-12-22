// `secevents`: the dump of the security event ring (kernel/security/
// event_ring.cpp, compiled as it is). Serial output is slow (about 87 us a
// character at 115200 baud), so no byte may go out while the ring's spinlock,
// which every publisher takes, is held with interrupts off.
#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "security/event_ring.h"
#include "sync/spinlock.h"
#include "time/timekeeper.h"

#include <cstdio>
#include <functional>
#include <string>

using duetos::u32;
using duetos::u64;
using duetos::security::EventKind;

namespace
{
int g_lock_depth = 0;
u64 g_writes_under_lock = 0;
u64 g_acquires = 0;
std::string g_serial;
std::function<void()> g_on_write; // runs after a serial write outside the lock

void Out(const std::string& s)
{
    g_serial += s;
    if (g_lock_depth != 0)
    {
        ++g_writes_under_lock;
        return;
    }
    if (g_on_write)
        g_on_write();
}

std::size_t CountOf(const std::string& text, const std::string& what)
{
    std::size_t n = 0;
    for (std::size_t at = text.find(what); at != std::string::npos; at = text.find(what, at + 1))
        ++n;
    return n;
}
} // namespace

namespace duetos::arch
{
void SerialWrite(const char* s)
{
    Out(s);
}
void SerialWriteHex(u64 v)
{
    char buf[32];
    std::snprintf(buf, sizeof(buf), "0x%016llx", static_cast<unsigned long long>(v));
    Out(buf);
}
} // namespace duetos::arch

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    if (g_lock_depth != 0)
    {
        std::fprintf(stderr, "FAIL: the ring lock was taken twice\n");
        std::exit(1);
    }
    ++g_lock_depth;
    ++g_acquires;
    return IrqFlags{};
}
void SpinLockRelease(SpinLock&, IrqFlags)
{
    --g_lock_depth;
}
} // namespace duetos::sync

namespace duetos::time
{
u64 MonotonicNs()
{
    return 77;
}
} // namespace duetos::time

namespace
{
using namespace duetos::security;

void Fill(u32 count)
{
    EventRingInit();
    for (u32 i = 0; i < count; ++i)
    {
        char tag[16];
        std::snprintf(tag, sizeof(tag), "ev%u", i + 1);
        EventRingPublishKind(i % 4 == 0 ? EventKind::AuthLoginFailure : EventKind::ImageWarned, i, 0, 0, tag);
    }
    g_serial.clear();
    g_writes_under_lock = 0;
}

void TestNoSerialOutputUnderTheLock()
{
    Fill(256);
    EventRingDumpRecent(256);
    EXPECT_EQ(g_writes_under_lock, u64{0});
    EXPECT_EQ(CountOf(g_serial, " tag=\"ev"), std::size_t{256});
    EXPECT_TRUE(g_serial.find("tag=\"ev1\"") < g_serial.find("tag=\"ev256\""));

    // Only the newest N, also once the ring has wrapped.
    Fill(300);
    EventRingDumpRecent(3);
    EXPECT_EQ(g_writes_under_lock, u64{0});
    EXPECT_EQ(CountOf(g_serial, " tag=\"ev"), std::size_t{3});
    EXPECT_TRUE(g_serial.find("tag=\"ev298\"") != std::string::npos);
    EXPECT_TRUE(g_serial.find("tag=\"ev300\"") != std::string::npos);

    // An empty ring prints its header and nothing else.
    Fill(0);
    EventRingDumpRecent(32);
    EXPECT_EQ(CountOf(g_serial, " tag=\""), std::size_t{0});
}

// The batched copy. Written against a dependent name, so this file also
// compiles (and fails) against a kernel that has no such function.
template <typename Kind> void TestBatchedCopy(Kind kind)
{
    if constexpr (requires(Event * out) { EventRingCopyRecent(u64{1}, kind, out, 8u); })
    {
        Fill(256);
        Event out[8] = {};
        u64 from = 0;
        u32 total = 0;
        for (;;)
        {
            const auto got = EventRingCopyRecent(from, kind, out, 8u);
            EXPECT_EQ(got.lost, u64{0});
            if (got.copied == 0)
                break;
            for (u32 i = 0; i < got.copied; ++i)
            {
                EXPECT_TRUE(out[i].kind == EventKind::AuthLoginFailure);
                EXPECT_TRUE(out[i].seq >= from);
            }
            EXPECT_TRUE(got.next_seq > from);
            total += got.copied;
            from = got.next_seq;
        }
        EXPECT_EQ(total, 64u);

        // Overwritten between two batches: counted, not repeated.
        Fill(256);
        const auto first = EventRingCopyRecent(1, static_cast<Kind>(EventKind::Count), out, 8u);
        EXPECT_EQ(first.copied, 8u);
        EXPECT_EQ(first.next_seq, u64{9});
        for (u32 i = 0; i < 20; ++i) // overwrites seq 1..20
            EventRingPublishKind(EventKind::ImageWarned, 0, 0, 0, "new");
        const auto second = EventRingCopyRecent(first.next_seq, static_cast<Kind>(EventKind::Count), out, 8u);
        EXPECT_EQ(second.lost, u64{12}); // seq 9..20
        EXPECT_EQ(out[0].seq, u64{21});
    }
    else
    {
        std::fprintf(stderr, "EventRingCopyRecent does not exist\n");
        EXPECT_TRUE(false);
    }
}

// Events arrive while the dump prints: the lines it could not copy any more
// are reported, none is printed twice, and the dump ends.
void TestPublishDuringTheDump()
{
    Fill(256);
    int budget = 5000;
    g_on_write = [&budget]
    {
        if (budget > 0)
        {
            --budget;
            EventRingPublishKind(EventKind::ImageWarned, 0, 0, 0, "late");
        }
    };
    EventRingDumpRecent(256);
    g_on_write = nullptr;
    EXPECT_EQ(g_writes_under_lock, u64{0});
    for (u32 i = 1; i <= 256; ++i)
    {
        const std::string tag = "tag=\"ev" + std::to_string(i) + "\"";
        EXPECT_TRUE(CountOf(g_serial, tag) <= 1);
    }
    // One write per line: at most 256 lines plus header and trailer, so the
    // late events cannot extend the dump.
    EXPECT_TRUE(CountOf(g_serial, " tag=\"") <= 256);
    if (CountOf(g_serial, " tag=\"ev") < 256)
        EXPECT_TRUE(g_serial.find("overwritten") != std::string::npos);
}

// kind= on the command line.
template <typename Kind> void TestKindByName(Kind)
{
    if constexpr (requires(Kind * out) { EventKindFromName("AuthLoginFailure", out); })
    {
        for (u32 i = 1; i < static_cast<u32>(EventKind::Count); ++i)
        {
            Kind kind = EventKind::None;
            EXPECT_TRUE(EventKindFromName(EventKindName(static_cast<EventKind>(i)), &kind));
            EXPECT_TRUE(kind == static_cast<EventKind>(i));
        }
        Kind kind = EventKind::None;
        EXPECT_TRUE(EventKindFromName("authloginfailure", &kind)); // typed at a shell
        EXPECT_FALSE(EventKindFromName("AuthLogin", &kind));
        EXPECT_FALSE(EventKindFromName("", &kind));
    }
    else
    {
        std::fprintf(stderr, "EventKindFromName does not exist\n");
        EXPECT_TRUE(false);
    }
}
} // namespace

int main()
{
    TestNoSerialOutputUnderTheLock();
    TestBatchedCopy(EventKind::AuthLoginFailure);
    TestPublishDuringTheDump();
    TestKindByName(EventKind::None);
    return ::duetos_host_test::finish_main("security_event_dump");
}
