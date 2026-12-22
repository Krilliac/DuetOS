/*
 * DuetOS — security event ring: implementation.
 *
 * See event_ring.h for the design. This TU owns the ring storage,
 * the spinlock, the publish path, and the snapshot iterators.
 *
 * Storage is a `constinit` static array — no KMalloc, no init-
 * order surprises. Ready to accept publishes from the very first
 * subsystem that calls in, even before EventRingInit runs.
 */

#include "security/event_ring.h"

#include "arch/x86_64/serial.h"
#include "sync/spinlock.h"
#include "time/timekeeper.h"
#include "util/string.h"

namespace duetos::security
{

namespace
{

constexpr u64 kRingCapacity = 256;

struct RingState
{
    Event slots[kRingCapacity];
    u64 head;            // next slot to write into
    u64 published_total; // total successful publishes since boot
    u64 dropped_oldest;  // overwrites that erased an unread event
    bool wrapped;        // once true, every slot is valid
};

constinit RingState g_ring{};
constinit sync::SpinLock g_lock{};

// Copy at most `kEventTagLen - 1` bytes of `src` into `dst` and
// NUL-terminate. `dst` must be at least kEventTagLen bytes. `src`
// may be null (copies an empty string).
void CopyTag(char (&dst)[kEventTagLen], const char* src)
{
    if (src == nullptr)
    {
        dst[0] = '\0';
        return;
    }
    u32 i = 0;
    while (i < kEventTagLen - 1 && src[i] != '\0')
    {
        dst[i] = src[i];
        ++i;
    }
    dst[i] = '\0';
}

const char* const kEventKindNames[] = {
    "None",
    "CanaryTouch",
    "PersistenceDrop",
    "FsWriteRateBurst",
    "FsWriteRateSustained",
    "FsWriteRateLong",
    "SandboxDenialKill",
    "TickBudgetKill",
    "IdtModified",
    "GdtModified",
    "KernelTextModified",
    "SyscallMsrHijacked",
    "BootSectorModified",
    "Cr0WpCleared",
    "Cr4SmepCleared",
    "Cr4SmapCleared",
    "EferNxeCleared",
    "StackCanaryZero",
    "FeatureControlUnlocked",
    "ImageRejected",
    "ImageWarned",
    "PolicyChanged",
    "GuardModeChanged",
    "PersistenceModeChanged",
    "BlockguardModeChanged",
    "AttackSimRun",
    "IrRunbookEmitted",
    "AuthLoginSuccess",
    "AuthLoginFailure",
    "AuthAccountLocked",
    "AuthAccountUnlocked",
    "AuthAccountCreated",
    "AuthAccountDeleted",
    "AuthPasswordChanged",
};

static_assert(sizeof(kEventKindNames) / sizeof(kEventKindNames[0]) == static_cast<u32>(EventKind::Count),
              "EventKind name table out of sync with enum");

} // namespace

const char* EventKindName(EventKind k)
{
    const u32 i = static_cast<u32>(k);
    if (i >= static_cast<u32>(EventKind::Count))
    {
        return "<bad-kind>";
    }
    return kEventKindNames[i];
}

bool EventKindFromName(const char* name, EventKind* out)
{
    for (u32 i = 1; i < static_cast<u32>(EventKind::Count); ++i)
    {
        if (core::StrEqualCaseInsensitive(name, kEventKindNames[i]))
        {
            *out = static_cast<EventKind>(i);
            return true;
        }
    }
    return false;
}

void EventRingInit()
{
    sync::SpinLockGuard guard{g_lock};
    g_ring.head = 0;
    g_ring.published_total = 0;
    g_ring.dropped_oldest = 0;
    g_ring.wrapped = false;
    for (u64 i = 0; i < kRingCapacity; ++i)
    {
        g_ring.slots[i] = Event{};
    }
}

void EventRingPublishKind(EventKind kind, u32 actor_pid, u64 aux1, u64 aux2, const char* tag)
{
    const u64 now = time::MonotonicNs();

    sync::SpinLockGuard guard{g_lock};

    const u64 slot = g_ring.head % kRingCapacity;
    if (g_ring.wrapped)
    {
        ++g_ring.dropped_oldest;
    }

    Event& e = g_ring.slots[slot];
    e.seq = g_ring.published_total + 1;
    e.uptime_ns = now;
    e.kind = kind;
    e._pad = 0;
    e.actor_pid = actor_pid;
    e.aux1 = aux1;
    e.aux2 = aux2;
    CopyTag(e.tag, tag);

    ++g_ring.head;
    if (g_ring.head >= kRingCapacity)
    {
        g_ring.wrapped = true;
    }
    ++g_ring.published_total;
}

EventRingStats EventRingStatsRead()
{
    sync::SpinLockGuard guard{g_lock};
    EventRingStats s{};
    s.published_total = g_ring.published_total;
    s.dropped_oldest = g_ring.dropped_oldest;
    s.head = g_ring.head;
    s.tail = g_ring.wrapped ? g_ring.head : 0;
    s.capacity = kRingCapacity;
    return s;
}

void EventRingForEach(EventVisitor visitor, void* cookie)
{
    if (visitor == nullptr)
    {
        return;
    }
    sync::SpinLockGuard guard{g_lock};

    if (!g_ring.wrapped)
    {
        // Slots [0, head) are valid in chronological order.
        for (u64 i = 0; i < g_ring.head; ++i)
        {
            visitor(g_ring.slots[i], cookie);
        }
        return;
    }

    // Wrapped: oldest is at slot (head % cap), then walk forward
    // capacity entries.
    const u64 start = g_ring.head % kRingCapacity;
    for (u64 step = 0; step < kRingCapacity; ++step)
    {
        const u64 idx = (start + step) % kRingCapacity;
        visitor(g_ring.slots[idx], cookie);
    }
}

void EventRingForEachKind(EventKind kind, EventVisitor visitor, void* cookie)
{
    struct Filter
    {
        EventKind kind;
        EventVisitor inner;
        void* inner_cookie;
    } filter{kind, visitor, cookie};

    auto trampoline = [](const Event& e, void* c)
    {
        auto* f = static_cast<Filter*>(c);
        if (e.kind == f->kind && f->inner != nullptr)
        {
            f->inner(e, f->inner_cookie);
        }
    };
    EventRingForEach(static_cast<EventVisitor>(trampoline), &filter);
}

EventRingCopyResult EventRingCopyRecent(u64 from_seq, EventKind kind, Event* out, u32 cap)
{
    EventRingCopyResult r{0, 0, from_seq};
    if (out == nullptr || cap == 0)
    {
        return r;
    }
    sync::SpinLockGuard guard{g_lock};

    // The event with sequence number s is in slot (s - 1) % capacity while it
    // is one of the newest kRingCapacity.
    const u64 newest = g_ring.published_total;
    const u64 oldest = newest > kRingCapacity ? newest - kRingCapacity + 1 : 1;
    u64 seq = from_seq;
    if (seq < oldest)
    {
        r.lost = seq == 0 ? 0 : oldest - seq;
        seq = oldest;
    }
    for (; seq <= newest && r.copied < cap; ++seq)
    {
        const Event& e = g_ring.slots[(seq - 1) % kRingCapacity];
        if (kind == EventKind::Count || e.kind == kind)
        {
            out[r.copied] = e;
            ++r.copied;
        }
    }
    r.next_seq = seq;
    return r;
}

namespace
{

// The last `n` events of `kind` (Count: any) that exist now: the first one's
// sequence number, the newest event's, and how many match in between.
struct DumpRange
{
    u64 first;
    u64 last;
    u64 matches;
};

DumpRange FindRecent(EventKind kind, u64 n)
{
    sync::SpinLockGuard guard{g_lock};
    const u64 newest = g_ring.published_total;
    const u64 oldest = newest > kRingCapacity ? newest - kRingCapacity + 1 : 1;
    DumpRange r{newest + 1, newest, 0};
    for (u64 seq = newest; seq >= oldest && r.matches < n; --seq)
    {
        const EventKind have = g_ring.slots[(seq - 1) % kRingCapacity].kind;
        if (kind == EventKind::Count || have == kind)
        {
            r.first = seq;
            ++r.matches;
        }
    }
    return r;
}

// One output line, cut off at the end of the buffer.
struct LineBuilder
{
    char text[224];
    u32 len;

    void Char(char c)
    {
        if (len + 1 < sizeof(text))
        {
            text[len++] = c;
            text[len] = '\0';
        }
    }
    void Str(const char* s)
    {
        for (; *s != '\0'; ++s)
        {
            Char(*s);
        }
    }
    // A tag can be part of a path a program chose: no control characters or
    // escape sequences reach the terminal.
    void Tag(const char* s)
    {
        for (; *s != '\0'; ++s)
        {
            Char(*s >= 0x20 && *s < 0x7F ? *s : '?');
        }
    }
    void Hex(u64 v)
    {
        Str("0x");
        for (int shift = 60; shift >= 0; shift -= 4)
        {
            Char("0123456789abcdef"[(v >> shift) & 0xF]);
        }
    }
};

void FormatEvent(const Event& e, LineBuilder* line)
{
    line->len = 0;
    line->Str("[secevents]   seq=");
    line->Hex(e.seq);
    line->Str(" t=");
    line->Hex(e.uptime_ns);
    line->Str("ns pid=");
    line->Hex(static_cast<u64>(e.actor_pid));
    line->Str(" kind=");
    line->Str(EventKindName(e.kind));
    line->Str(" tag=\"");
    line->Tag(e.tag[0] == '\0' ? "-" : e.tag);
    line->Str("\" aux1=");
    line->Hex(e.aux1);
    line->Str(" aux2=");
    line->Hex(e.aux2);
    line->Str("\n");
}

void SerialLineSink(const char* line, void* /*cookie*/)
{
    arch::SerialWrite(line);
}

} // namespace

void EventRingDumpRecent(u64 n, EventKind kind, EventLineSink sink, void* cookie)
{
    if (sink == nullptr)
    {
        sink = SerialLineSink;
    }
    const EventRingStats s = EventRingStatsRead();
    const DumpRange range = FindRecent(kind, n == 0 ? kRingCapacity : n);

    LineBuilder line{};
    line.Str("[secevents] ring: published=");
    line.Hex(s.published_total);
    line.Str(" dropped_oldest=");
    line.Hex(s.dropped_oldest);
    line.Str(" capacity=");
    line.Hex(s.capacity);
    line.Str(" -- showing last ");
    line.Hex(range.matches);
    line.Str("\n");
    sink(line.text, cookie);

    // Copy a few events under the lock, print them without it: a line takes
    // milliseconds on a serial port, and every publisher needs this lock.
    // Events published meanwhile are past `last` and not shown; events they
    // overwrote before their turn are counted.
    constexpr u32 kBatch = 8;
    Event batch[kBatch];
    u64 seq = range.first;
    u64 lost = 0;
    while (seq <= range.last)
    {
        const EventRingCopyResult got = EventRingCopyRecent(seq, kind, batch, kBatch);
        const u64 remaining = range.last + 1 - seq;
        lost += got.lost < remaining ? got.lost : remaining;
        for (u32 i = 0; i < got.copied && batch[i].seq <= range.last; ++i)
        {
            FormatEvent(batch[i], &line);
            sink(line.text, cookie);
        }
        seq = got.next_seq;
    }
    if (lost != 0)
    {
        line.len = 0;
        // The kind of an overwritten event is gone with it.
        line.Str("[secevents] overwritten while printing: ");
        line.Str(kind == EventKind::Count ? "" : "up to ");
        line.Hex(lost);
        line.Str(kind == EventKind::Count ? "\n" : " (of any kind)\n");
        sink(line.text, cookie);
    }
}

void EventRingSelfTest()
{
    const EventRingStats before = EventRingStatsRead();

    // Publish three synthetic events with distinguishable tags.
    EventRingPublishKind(EventKind::CanaryTouch, 1, 0xAA, 0xBB, "self-test-1");
    EventRingPublishKind(EventKind::PersistenceDrop, 2, 0xCC, 0xDD, "self-test-2");
    EventRingPublishKind(EventKind::ImageWarned, 3, 0xEE, 0xFF, "self-test-3");

    const EventRingStats after = EventRingStatsRead();
    if (after.published_total != before.published_total + 3)
    {
        arch::SerialWrite("[secevents] self-test FAIL: published_total delta != 3\n");
        return;
    }

    // Walk the last three; assert they appear in the right order
    // with monotonically increasing seq.
    struct Walker
    {
        u64 seen;
        u64 last_seq;
        bool ordered;
        EventKind last_three[3];
    } w{0, 0, true, {EventKind::None, EventKind::None, EventKind::None}};

    EventRingForEach(
        [](const Event& e, void* cookie)
        {
            auto* wp = static_cast<Walker*>(cookie);
            if (wp->last_seq != 0 && e.seq <= wp->last_seq)
            {
                wp->ordered = false;
            }
            wp->last_seq = e.seq;
            // Roll a 3-deep window of last-seen kinds.
            wp->last_three[0] = wp->last_three[1];
            wp->last_three[1] = wp->last_three[2];
            wp->last_three[2] = e.kind;
            ++wp->seen;
        },
        &w);

    const bool kinds_ok = w.last_three[0] == EventKind::CanaryTouch && w.last_three[1] == EventKind::PersistenceDrop &&
                          w.last_three[2] == EventKind::ImageWarned;

    if (w.ordered && kinds_ok)
    {
        arch::SerialWrite("[secevents] self-test PASS (events walked=");
        arch::SerialWriteHex(w.seen);
        arch::SerialWrite(")\n");
    }
    else
    {
        arch::SerialWrite("[secevents] self-test FAIL: ordered=");
        arch::SerialWrite(w.ordered ? "yes" : "no");
        arch::SerialWrite(" kinds_ok=");
        arch::SerialWrite(kinds_ok ? "yes" : "no");
        arch::SerialWrite("\n");
    }
}

} // namespace duetos::security
