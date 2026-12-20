#include "drivers/video/console_mux.h"

#include "crypto/wipe.h"

namespace duetos::drivers::video
{

namespace
{

constinit ConsoleMuxSession g_sessions[kMaxMuxSessions] = {};
constinit ConsoleSessionId g_active_session = kConsoleSessionDefault;
constinit bool g_initialized = false;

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

void ResetSlot(ConsoleMuxSession& s)
{
    // Zero every byte, not just the first: a closed slot keeps its storage until reuse, and the old
    // session's output and command lines would otherwise stay readable as memory residue.
    duetos::crypto::VolatileZero(s.out_ring, sizeof(s.out_ring));
    duetos::crypto::VolatileZero(s.edit_buf, sizeof(s.edit_buf));
    duetos::crypto::VolatileZero(s.history, sizeof(s.history));
    duetos::crypto::VolatileZero(s.name, sizeof(s.name));
    s.id = kConsoleSessionInvalid;
    s.open = false;
    s.in_sink = false;
    s.out_head = 0u;
    s.out_len = 0u;
    s.out_total_bytes = 0u;
    s.edit_len = 0u;
    s.history_head = 0u;
    s.history_count = 0u;
    s.history_cursor = 0u;
    s.sink = nullptr;
    s.sink_ctx = nullptr;
}

void EnsureInitialized()
{
    if (g_initialized)
    {
        return;
    }
    g_initialized = true;
    for (u32 i = 0u; i < kMaxMuxSessions; ++i)
    {
        ResetSlot(g_sessions[i]);
    }
    ConsoleMuxSession& s0 = g_sessions[kConsoleSessionDefault];
    s0.id = kConsoleSessionDefault;
    s0.open = true;
    CopyName(s0.name, kMuxSessionNameCap, "console0", kConsoleSessionDefault);
    g_active_session = kConsoleSessionDefault;
}

ConsoleMuxSession* LookupOpen(ConsoleSessionId sid)
{
    EnsureInitialized();
    if (sid >= kMaxMuxSessions)
    {
        return nullptr;
    }
    ConsoleMuxSession& s = g_sessions[sid];
    return s.open ? &s : nullptr;
}

} // namespace

void ConsoleMuxInit()
{
    EnsureInitialized();
}

void ConsoleMuxReset()
{
    g_initialized = false;
    EnsureInitialized();
}

ConsoleSessionId ConsoleMuxCreateSession(const char* name)
{
    EnsureInitialized();
    for (u32 i = 1u; i < kMaxMuxSessions; ++i)
    {
        if (!g_sessions[i].open)
        {
            ConsoleMuxSession& s = g_sessions[i];
            ResetSlot(s);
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
    EnsureInitialized();
    if (sid == kConsoleSessionDefault || sid >= kMaxMuxSessions)
    {
        return false;
    }
    ConsoleMuxSession& s = g_sessions[sid];
    if (!s.open)
    {
        return false;
    }
    ResetSlot(s);
    if (g_active_session == sid)
    {
        g_active_session = kConsoleSessionDefault;
    }
    return true;
}

bool ConsoleMuxIsSessionOpen(ConsoleSessionId sid)
{
    return LookupOpen(sid) != nullptr;
}

u32 ConsoleMuxSessionCount()
{
    EnsureInitialized();
    u32 count = 0u;
    for (u32 i = 0u; i < kMaxMuxSessions; ++i)
    {
        if (g_sessions[i].open)
        {
            ++count;
        }
    }
    return count;
}

bool ConsoleMuxSetActiveSession(ConsoleSessionId sid)
{
    if (LookupOpen(sid) == nullptr)
    {
        return false;
    }
    g_active_session = sid;
    return true;
}

ConsoleSessionId ConsoleMuxActiveSession()
{
    EnsureInitialized();
    if (g_active_session >= kMaxMuxSessions || !g_sessions[g_active_session].open)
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

    if (s->sink != nullptr && !s->in_sink)
    {
        s->in_sink = true;
        s->sink(sid, data, len, s->sink_ctx);
        s->in_sink = false;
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
    ConsoleMuxSession* s = LookupOpen(sid);
    if (s == nullptr)
    {
        return false;
    }
    s->sink = fn;
    s->sink_ctx = (fn != nullptr) ? user_ctx : nullptr;
    return true;
}

u32 ConsoleMuxReadHistory(ConsoleSessionId sid, char* out_buf, u32 out_cap)
{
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
    return LookupOpen(sid);
}

bool ConsoleMuxPushCmdHistory(ConsoleSessionId sid, const char* line)
{
    if (line == nullptr || line[0] == '\0')
    {
        return false;
    }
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
    const ConsoleMuxSession* s = LookupOpen(sid);
    return (s != nullptr) ? s->history_count : 0u;
}

const char* ConsoleMuxGetCmdHistory(ConsoleSessionId sid, u32 newest_one_based)
{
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
