#include "drivers/video/console_mux.h"

#include "crypto/wipe.h"

#if defined(DUETOS_HOST_TEST)
#include <atomic>
#include <condition_variable>
#include <mutex>
#else
#include "cpu/percpu.h"
#include "sched/sched.h"
#include "sync/spinlock.h"
#endif

namespace duetos::drivers::video
{

namespace
{

struct SlotSyncState
{
    bool sink_busy = false;
    u64 sink_owner = 0u;
    u64 sink_gen = 1u;
    u64 active_sink_gen = 0u;
    bool closing = false;
};

constinit ConsoleMuxSession g_sessions[kMaxMuxSessions] = {};
constinit SlotSyncState g_slot_sync[kMaxMuxSessions] = {};
constinit ConsoleSessionId g_active_session = kConsoleSessionDefault;
constinit bool g_initialized = false;

#if defined(DUETOS_HOST_TEST)
std::mutex g_mux_lock;
std::condition_variable g_mux_cv;

u64 CurrentCallerId()
{
    static std::atomic<u64> next_id{1u};
    thread_local const u64 my_id = next_id.fetch_add(1u, std::memory_order_relaxed);
    return my_id;
}

struct MuxLock
{
    std::unique_lock<std::mutex> lock;

    MuxLock() : lock(g_mux_lock) {}

    MuxLock(const MuxLock&) = delete;
    MuxLock& operator=(const MuxLock&) = delete;

    void Unlock()
    {
        if (lock.owns_lock())
            lock.unlock();
    }

    void Lock()
    {
        if (!lock.owns_lock())
            lock.lock();
    }

    bool CanBlockWait() const { return true; }

    void Wait() { g_mux_cv.wait(lock); }
};

void NotifyMuxWaiters()
{
    g_mux_cv.notify_all();
}
#else
constinit ::duetos::sync::SpinLock g_mux_lock{};

u64 CurrentCallerId()
{
    const u64 id = ::duetos::sched::CurrentTaskId();
    if (id == ~u64{0})
        return (1ULL << 63) | static_cast<u64>(::duetos::cpu::CurrentCpuIdOrBsp());
    return id + 1u;
}

struct MuxLock
{
    ::duetos::sync::IrqFlags flags{};
    bool held = false;

    MuxLock() { Lock(); }
    ~MuxLock() { Unlock(); }

    MuxLock(const MuxLock&) = delete;
    MuxLock& operator=(const MuxLock&) = delete;

    void Lock()
    {
        if (!held)
        {
            flags = ::duetos::sync::SpinLockAcquire(g_mux_lock);
            held = true;
        }
    }

    void Unlock()
    {
        if (held)
        {
            held = false;
            ::duetos::sync::SpinLockRelease(g_mux_lock, flags);
        }
    }

    bool CanBlockWait() const
    {
        return ((flags.rflags & (1ULL << 9)) != 0u) && (::duetos::sched::CurrentTask() != nullptr);
    }

    void Wait()
    {
        const bool can_yield = CanBlockWait();
        Unlock();
        if (can_yield)
            ::duetos::sched::SchedYield();
        else
            asm volatile("pause" ::: "memory");
        Lock();
    }
};

void NotifyMuxWaiters() {}
#endif

constexpr u32 kIrqSinkWaitCap = 65536u;

void CopyName(char* dst, u32 cap, const char* src, ConsoleSessionId fallback_id)
{
    if (cap == 0u)
    {
        return;
    }
    if (src != nullptr && src[0] != '\0')
    {
        u32 i = 0u;
        for (; i + 1u < cap && src[i] != '\0'; ++i)
        {
            dst[i] = src[i];
        }
        dst[i] = '\0';
        return;
    }
    const char prefix[] = "session";
    u32 o = 0u;
    for (u32 i = 0u; prefix[i] != '\0' && o + 1u < cap; ++i)
    {
        dst[o++] = prefix[i];
    }
    if (o + 1u < cap)
    {
        dst[o++] = static_cast<char>('0' + (fallback_id % 10u));
    }
    dst[o] = '\0';
}

bool StrEqBounded(const char* a, const char* b, u32 cap)
{
    for (u32 i = 0u; i < cap; ++i)
    {
        if (a[i] != b[i])
        {
            return false;
        }
        if (a[i] == '\0')
        {
            return true;
        }
    }
    return true;
}

void ResetSlotLocked(ConsoleMuxSession& s, SlotSyncState& sync)
{
    // Zero every byte, not just the first: a closed slot keeps its storage until reuse, and the old
    // session's output and command lines would otherwise stay readable as memory residue.
    duetos::crypto::VolatileZero(s.out_ring, sizeof(s.out_ring));
    duetos::crypto::VolatileZero(s.edit_buf, sizeof(s.edit_buf));
    duetos::crypto::VolatileZero(s.history, sizeof(s.history));
    duetos::crypto::VolatileZero(s.name, sizeof(s.name));
    s.id = kConsoleSessionInvalid;
    s.open = false;
    s.in_sink = sync.sink_busy;
    s.out_head = 0u;
    s.out_len = 0u;
    s.out_total_bytes = 0u;
    s.edit_len = 0u;
    s.history_head = 0u;
    s.history_count = 0u;
    s.history_cursor = 0u;
    s.sink = nullptr;
    s.sink_ctx = nullptr;
    sync.closing = false;
}

void EnsureInitialized()
{
    if (g_initialized)
    {
        return;
    }
    for (u32 i = 0u; i < kMaxMuxSessions; ++i)
    {
        ResetSlotLocked(g_sessions[i], g_slot_sync[i]);
    }
    ConsoleMuxSession& s0 = g_sessions[kConsoleSessionDefault];
    s0.id = kConsoleSessionDefault;
    s0.open = true;
    CopyName(s0.name, kMuxSessionNameCap, "console0", kConsoleSessionDefault);
    g_active_session = kConsoleSessionDefault;
    // Publish initialized state only after slot 0 and every slot's wipe are complete.
    g_initialized = true;
}

ConsoleMuxSession* LookupOpen(ConsoleSessionId sid)
{
    EnsureInitialized();
    if (sid >= kMaxMuxSessions)
    {
        return nullptr;
    }
    ConsoleMuxSession& s = g_sessions[sid];
    if (!s.open || g_slot_sync[sid].closing)
    {
        return nullptr;
    }
    return &s;
}

} // namespace

void ConsoleMuxInit()
{
    MuxLock guard;
    EnsureInitialized();
}

void ConsoleMuxReset()
{
    const u64 me = CurrentCallerId();
    MuxLock guard;

    for (u32 i = 0u; i < kMaxMuxSessions; ++i)
    {
        g_slot_sync[i].closing = true;
        g_sessions[i].sink = nullptr;
        g_sessions[i].sink_ctx = nullptr;
        ++g_slot_sync[i].sink_gen;
    }

    for (;;)
    {
        bool any_busy = false;
        for (u32 i = 0u; i < kMaxMuxSessions; ++i)
        {
            if (g_slot_sync[i].sink_busy && g_slot_sync[i].sink_owner != me)
            {
                any_busy = true;
                break;
            }
        }
        if (!any_busy)
            break;
        guard.Wait();
    }

    for (u32 i = 0u; i < kMaxMuxSessions; ++i)
    {
        ResetSlotLocked(g_sessions[i], g_slot_sync[i]);
    }
    ConsoleMuxSession& s0 = g_sessions[kConsoleSessionDefault];
    s0.id = kConsoleSessionDefault;
    s0.open = true;
    CopyName(s0.name, kMuxSessionNameCap, "console0", kConsoleSessionDefault);
    g_active_session = kConsoleSessionDefault;
    g_initialized = true;
    NotifyMuxWaiters();
}

ConsoleSessionId ConsoleMuxCreateSession(const char* name)
{
    MuxLock guard;
    EnsureInitialized();
    for (u32 i = 1u; i < kMaxMuxSessions; ++i)
    {
        if (!g_sessions[i].open && !g_slot_sync[i].closing && !g_slot_sync[i].sink_busy)
        {
            ConsoleMuxSession& s = g_sessions[i];
            ResetSlotLocked(s, g_slot_sync[i]);
            s.id = i;
            s.open = true;
            CopyName(s.name, kMuxSessionNameCap, name, i);
            return i;
        }
    }
    return kConsoleSessionInvalid;
}

bool ConsoleMuxCloseSession(ConsoleSessionId sid)
{
    const u64 me = CurrentCallerId();
    MuxLock guard;
    EnsureInitialized();
    if (sid == kConsoleSessionDefault || sid >= kMaxMuxSessions)
    {
        return false;
    }
    ConsoleMuxSession& s = g_sessions[sid];
    SlotSyncState& sync = g_slot_sync[sid];
    if (!s.open || sync.closing)
    {
        return false;
    }
    sync.closing = true;
    s.sink = nullptr;
    s.sink_ctx = nullptr;
    ++sync.sink_gen;
    if (g_active_session == sid)
    {
        g_active_session = kConsoleSessionDefault;
    }

    // Drain any in-flight sink invocation on another thread before wiping the slot
    // or returning so callers may immediately free the sink's user_ctx.
    while (sync.sink_busy && sync.sink_owner != me)
    {
        guard.Wait();
    }

    ResetSlotLocked(s, sync);
    NotifyMuxWaiters();
    return true;
}

bool ConsoleMuxIsSessionOpen(ConsoleSessionId sid)
{
    MuxLock guard;
    return LookupOpen(sid) != nullptr;
}

u32 ConsoleMuxSessionCount()
{
    MuxLock guard;
    EnsureInitialized();
    u32 count = 0u;
    for (u32 i = 0u; i < kMaxMuxSessions; ++i)
    {
        if (g_sessions[i].open && !g_slot_sync[i].closing)
        {
            ++count;
        }
    }
    return count;
}

bool ConsoleMuxSetActiveSession(ConsoleSessionId sid)
{
    MuxLock guard;
    if (LookupOpen(sid) == nullptr)
    {
        return false;
    }
    g_active_session = sid;
    return true;
}

ConsoleSessionId ConsoleMuxActiveSession()
{
    MuxLock guard;
    EnsureInitialized();
    if (g_active_session >= kMaxMuxSessions || !g_sessions[g_active_session].open ||
        g_slot_sync[g_active_session].closing)
    {
        g_active_session = kConsoleSessionDefault;
    }
    return g_active_session;
}

u32 ConsoleMuxWriteSession(ConsoleSessionId sid, const char* data, u32 len)
{
    if (data == nullptr || len == 0u)
    {
        return 0u;
    }
    const u64 me = CurrentCallerId();

    ConsoleMuxSinkFn fn = nullptr;
    void* ctx = nullptr;
    {
        MuxLock guard;
        ConsoleMuxSession* s = LookupOpen(sid);
        if (s == nullptr)
        {
            return 0u;
        }

        for (u32 i = 0u; i < len; ++i)
        {
            s->out_ring[s->out_head] = data[i];
            s->out_head = (s->out_head + 1u) % kMuxOutputRingCap;
            if (s->out_len < kMuxOutputRingCap)
            {
                ++s->out_len;
            }
        }
        s->out_total_bytes += static_cast<u64>(len);

        SlotSyncState& sync = g_slot_sync[sid];
        if (s->sink == nullptr)
        {
            return len;
        }
        // Same-caller re-entry from inside the sink callback appends to the
        // ring above but does not recurse into the sink.
        if (sync.sink_busy && sync.sink_owner == me)
        {
            return len;
        }

        // Serialize concurrent sink invocations for this slot so unsynchronized
        // sinks (such as Terminal's VT parser) never run concurrently, and so
        // unregister/close can wait deterministically for completion.
        u32 irq_waits = 0u;
        while (sync.sink_busy)
        {
            if (sync.sink_owner == me)
                return len;
            if (!guard.CanBlockWait() && ++irq_waits > kIrqSinkWaitCap)
                return len;
            guard.Wait();
            if (!s->open || sync.closing || s->sink == nullptr)
                return len;
        }

        fn = s->sink;
        ctx = s->sink_ctx;
        sync.sink_busy = true;
        sync.sink_owner = me;
        sync.active_sink_gen = sync.sink_gen;
        s->in_sink = true;
    }

    fn(sid, data, len, ctx);

    {
        MuxLock guard;
        SlotSyncState& sync = g_slot_sync[sid];
        sync.sink_busy = false;
        sync.sink_owner = 0u;
        sync.active_sink_gen = 0u;
        g_sessions[sid].in_sink = false;
        NotifyMuxWaiters();
    }
    return len;
}

u32 ConsoleMuxWrite(const char* data, u32 len)
{
    return ConsoleMuxWriteSession(ConsoleMuxActiveSession(), data, len);
}

void ConsoleMuxWriteSessionChar(ConsoleSessionId sid, char c)
{
    (void)ConsoleMuxWriteSession(sid, &c, 1u);
}

void ConsoleMuxWriteChar(char c)
{
    (void)ConsoleMuxWriteSession(ConsoleMuxActiveSession(), &c, 1u);
}

void ConsoleMuxWriteSessionStr(ConsoleSessionId sid, const char* s)
{
    if (s == nullptr)
    {
        return;
    }
    u32 len = 0u;
    while (s[len] != '\0')
    {
        ++len;
    }
    if (len > 0u)
    {
        (void)ConsoleMuxWriteSession(sid, s, len);
    }
}

void ConsoleMuxWriteStr(const char* s)
{
    ConsoleMuxWriteSessionStr(ConsoleMuxActiveSession(), s);
}

bool ConsoleMuxRegisterSink(ConsoleSessionId sid, ConsoleMuxSinkFn fn, void* user_ctx)
{
    const u64 me = CurrentCallerId();
    MuxLock guard;
    ConsoleMuxSession* s = LookupOpen(sid);
    if (s == nullptr)
    {
        return false;
    }
    SlotSyncState& sync = g_slot_sync[sid];
    s->sink = fn;
    s->sink_ctx = (fn != nullptr) ? user_ctx : nullptr;
    const u64 target_gen = ++sync.sink_gen;

    // Wait only while an older-generation sink invocation is still executing
    // on another thread. New-generation invocations (active_sink_gen >=
    // target_gen) cannot reference the replaced user_ctx, avoiding livelock.
    while (sync.sink_busy && sync.sink_owner != me && sync.active_sink_gen < target_gen)
    {
        guard.Wait();
    }
    NotifyMuxWaiters();
    return true;
}

u32 ConsoleMuxReadHistory(ConsoleSessionId sid, char* out_buf, u32 out_cap)
{
    MuxLock guard;
    const ConsoleMuxSession* s = LookupOpen(sid);
    if (s == nullptr)
    {
        return 0u;
    }
    if (out_buf == nullptr)
    {
        return s->out_len;
    }
    if (out_cap == 0u)
    {
        return 0u;
    }
    const u32 max_copy = out_cap - 1u;
    const u32 take = (s->out_len < max_copy) ? s->out_len : max_copy;
    // Start at the oldest of the `take` newest bytes in the circular ring.
    const u32 start = (s->out_head + kMuxOutputRingCap - take) % kMuxOutputRingCap;
    for (u32 i = 0u; i < take; ++i)
    {
        out_buf[i] = s->out_ring[(start + i) % kMuxOutputRingCap];
    }
    out_buf[take] = '\0';
    return take;
}

bool ConsoleMuxClearOutput(ConsoleSessionId sid)
{
    MuxLock guard;
    ConsoleMuxSession* s = LookupOpen(sid);
    if (s == nullptr)
    {
        return false;
    }
    s->out_head = 0u;
    s->out_len = 0u;
    return true;
}

ConsoleMuxSession* ConsoleMuxGetSession(ConsoleSessionId sid)
{
    MuxLock guard;
    return LookupOpen(sid);
}

bool ConsoleMuxPushCmdHistory(ConsoleSessionId sid, const char* line)
{
    if (line == nullptr || line[0] == '\0')
    {
        return false;
    }
    MuxLock guard;
    ConsoleMuxSession* s = LookupOpen(sid);
    if (s == nullptr)
    {
        return false;
    }
    if (s->history_count > 0u)
    {
        const u32 newest = (s->history_head + kMuxHistoryDepth - 1u) % kMuxHistoryDepth;
        if (StrEqBounded(s->history[newest], line, kMuxLineEditCap))
        {
            return false;
        }
    }
    u32 i = 0u;
    for (; i + 1u < kMuxLineEditCap && line[i] != '\0'; ++i)
    {
        s->history[s->history_head][i] = line[i];
    }
    s->history[s->history_head][i] = '\0';
    s->history_head = (s->history_head + 1u) % kMuxHistoryDepth;
    if (s->history_count < kMuxHistoryDepth)
    {
        ++s->history_count;
    }
    return true;
}

u32 ConsoleMuxCmdHistoryCount(ConsoleSessionId sid)
{
    MuxLock guard;
    const ConsoleMuxSession* s = LookupOpen(sid);
    return (s != nullptr) ? s->history_count : 0u;
}

const char* ConsoleMuxGetCmdHistory(ConsoleSessionId sid, u32 newest_one_based)
{
    MuxLock guard;
    const ConsoleMuxSession* s = LookupOpen(sid);
    if (s == nullptr || newest_one_based == 0u || newest_one_based > s->history_count)
    {
        return nullptr;
    }
    const u32 idx = (s->history_head + kMuxHistoryDepth - newest_one_based) % kMuxHistoryDepth;
    return s->history[idx];
}

bool ConsoleMuxSetEditBuffer(ConsoleSessionId sid, const char* text, u32 len)
{
    MuxLock guard;
    ConsoleMuxSession* s = LookupOpen(sid);
    if (s == nullptr)
    {
        return false;
    }
    if (text == nullptr || len == 0u)
    {
        s->edit_buf[0] = '\0';
        s->edit_len = 0u;
        return true;
    }
    const u32 take = (len + 1u < kMuxLineEditCap) ? len : (kMuxLineEditCap - 1u);
    for (u32 i = 0u; i < take; ++i)
    {
        s->edit_buf[i] = text[i];
    }
    s->edit_buf[take] = '\0';
    s->edit_len = take;
    return true;
}

} // namespace duetos::drivers::video
