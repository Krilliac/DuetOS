#include "diag/perf_report.h"

#include "arch/x86_64/serial.h"

#if defined(DUETOS_HOST_TEST)
#include <atomic>
#else
#include "sync/spinlock.h"
#endif

namespace duetos::diag::profiler
{

namespace
{

#if defined(_MSC_VER) && !defined(__clang__)
#define DUETOS_PERFREP_NOINLINE __declspec(noinline)
#else
#define DUETOS_PERFREP_NOINLINE __attribute__((noinline))
#endif

constinit PerfReportScratch g_default_scratch{};

#if defined(DUETOS_HOST_TEST)
constinit u32 g_default_scratch_lock_word = 0u;
#else
constinit ::duetos::sync::SpinLock g_default_scratch_lock{};
#endif

class ScratchLockGuard
{
  public:
    explicit ScratchLockGuard(bool engage) : m_engaged(engage)
    {
        if (!m_engaged)
        {
            return;
        }
#if defined(DUETOS_HOST_TEST)
        std::atomic_ref<u32> word(g_default_scratch_lock_word);
        while (word.exchange(1u, std::memory_order_acquire) != 0u)
        {
        }
#else
        m_flags = ::duetos::sync::SpinLockAcquire(g_default_scratch_lock);
#endif
    }

    ~ScratchLockGuard()
    {
        if (!m_engaged)
        {
            return;
        }
#if defined(DUETOS_HOST_TEST)
        std::atomic_ref<u32> word(g_default_scratch_lock_word);
        word.store(0u, std::memory_order_release);
#else
        ::duetos::sync::SpinLockRelease(g_default_scratch_lock, m_flags);
#endif
    }

    ScratchLockGuard(const ScratchLockGuard&) = delete;
    ScratchLockGuard& operator=(const ScratchLockGuard&) = delete;
    ScratchLockGuard(ScratchLockGuard&&) = delete;
    ScratchLockGuard& operator=(ScratchLockGuard&&) = delete;

  private:
    bool m_engaged = false;
#if !defined(DUETOS_HOST_TEST)
    ::duetos::sync::IrqFlags m_flags{};
#endif
};

class ProfilerLockGuard
{
  public:
    explicit ProfilerLockGuard(ProfilerSession* session) : m_session(session)
    {
#if defined(DUETOS_HOST_TEST)
        std::atomic_ref<u32> word(m_session->host_lock_word);
        while (word.exchange(1u, std::memory_order_acquire) != 0u)
        {
        }
#else
        m_flags = ::duetos::sync::SpinLockAcquire(m_session->lock);
#endif
    }

    ~ProfilerLockGuard()
    {
#if defined(DUETOS_HOST_TEST)
        std::atomic_ref<u32> word(m_session->host_lock_word);
        word.store(0u, std::memory_order_release);
#else
        ::duetos::sync::SpinLockRelease(m_session->lock, m_flags);
#endif
    }

    ProfilerLockGuard(const ProfilerLockGuard&) = delete;
    ProfilerLockGuard& operator=(const ProfilerLockGuard&) = delete;
    ProfilerLockGuard(ProfilerLockGuard&&) = delete;
    ProfilerLockGuard& operator=(ProfilerLockGuard&&) = delete;

  private:
    ProfilerSession* m_session;
#if !defined(DUETOS_HOST_TEST)
    ::duetos::sync::IrqFlags m_flags{};
#endif
};

struct BoundedWriter
{
    char* buf = nullptr;
    u32 limit = 0u;
    u32 len = 0u;

    void PutChar(char c)
    {
        if (buf == nullptr || limit == 0u)
        {
            return;
        }
        if (len + 1u < limit)
        {
            buf[len++] = c;
            buf[len] = '\0';
        }
    }

    void PutSpaces(u32 count)
    {
        for (u32 i = 0u; i < count; ++i)
        {
            PutChar(' ');
        }
    }

    void PutStr(const char* s)
    {
        if (s == nullptr)
        {
            return;
        }
        for (u32 i = 0u; s[i] != '\0'; ++i)
        {
            PutChar(s[i]);
        }
    }

    void PutStrRight(const char* s, u32 width)
    {
        u32 slen = 0u;
        if (s != nullptr)
        {
            while (s[slen] != '\0')
            {
                ++slen;
            }
        }
        if (width > slen)
        {
            PutSpaces(width - slen);
        }
        PutStr(s);
    }

    void PutU64Dec(u64 val)
    {
        if (val == 0u)
        {
            PutChar('0');
            return;
        }
        char rev[24] = {};
        u32 n = 0u;
        u64 cur = val;
        while (cur > 0u && n < static_cast<u32>(sizeof(rev)))
        {
            rev[n++] = static_cast<char>(static_cast<u32>('0') + static_cast<u32>(cur % 10ULL));
            cur /= 10ULL;
        }
        while (n > 0u)
        {
            PutChar(rev[--n]);
        }
    }

    void PutU64DecRight(u64 val, u32 width)
    {
        char tmp[24] = {};
        BoundedWriter tw{tmp, static_cast<u32>(sizeof(tmp)), 0u};
        tw.PutU64Dec(val);
        PutStrRight(tmp, width);
    }

    void PutU64Hex(u64 val)
    {
        static constexpr char kHex[] = "0123456789abcdef";
        PutStr("0x");
        if (val == 0u)
        {
            PutChar('0');
            return;
        }
        char rev[16] = {};
        u32 n = 0u;
        u64 cur = val;
        while (cur > 0u && n < static_cast<u32>(sizeof(rev)))
        {
            rev[n++] = kHex[cur & 0xFULL];
            cur >>= 4u;
        }
        while (n > 0u)
        {
            PutChar(rev[--n]);
        }
    }
};

void CopyCStr(char* dst, u32 dst_limit, const char* src)
{
    if (dst == nullptr || dst_limit == 0u)
    {
        return;
    }
    u32 i = 0u;
    if (src != nullptr)
    {
        for (; i + 1u < dst_limit && src[i] != '\0'; ++i)
        {
            dst[i] = src[i];
        }
    }
    dst[i] = '\0';
}

i32 CompareCStrUnsigned(const char* a, const char* b)
{
    for (u32 i = 0u;; ++i)
    {
        const u8 ca = static_cast<u8>(a[i]);
        const u8 cb = static_cast<u8>(b[i]);
        if (ca != cb)
        {
            return (ca < cb) ? -1 : 1;
        }
        if (ca == 0u)
        {
            return 0;
        }
    }
}

bool StrEqualsExact(const char* a, u32 a_len, const char* b, u32 b_len)
{
    if (a_len != b_len)
    {
        return false;
    }
    for (u32 i = 0u; i < a_len; ++i)
    {
        if (a[i] != b[i])
        {
            return false;
        }
    }
    return true;
}

u32 SnapshotSymbols(ProfilerSession* session, ProfilerSymbolEntry* out_symbols)
{
    ProfilerLockGuard guard(session);
    const u32 count = (session->symbol_count <= kProfilerMaxSymbols) ? session->symbol_count : kProfilerMaxSymbols;
    for (u32 i = 0u; i < count; ++i)
    {
        out_symbols[i] = session->symbols[i];
    }
    return count;
}

void FormatPercentTenths(u64 numerator, u64 denominator, char* out_pct, u32 out_limit)
{
    if (out_pct == nullptr || out_limit == 0u)
    {
        return;
    }
    out_pct[0] = '\0';
    u64 tenths = 0ULL;
    if (denominator > 0ULL)
    {
        tenths = (numerator * 1000ULL + (denominator / 2ULL)) / denominator;
        if (tenths > 1000ULL)
        {
            tenths = 1000ULL;
        }
    }
    const u64 whole = tenths / 10ULL;
    const u64 frac = tenths % 10ULL;

    BoundedWriter pw{out_pct, out_limit, 0u};
    pw.PutU64Dec(whole);
    pw.PutChar('.');
    pw.PutU64Dec(frac);
    pw.PutChar('%');
}

u32 BuildFoldedKey(const ProfilerSample& sample, const ProfilerSymbolEntry* symbols, u32 symbol_count, char* out_key,
                   u32 out_limit)
{
    if (out_key == nullptr || out_limit == 0u)
    {
        return 0u;
    }
    out_key[0] = '\0';
    const u32 depth = (sample.depth <= kProfilerMaxFrames) ? static_cast<u32>(sample.depth) : kProfilerMaxFrames;
    if (depth == 0u)
    {
        return 0u;
    }

    BoundedWriter kw{out_key, out_limit, 0u};
    // Emit root-to-leaf (`frames[depth - 1]` down to `frames[0]`).
    for (u32 step = 0u; step < depth; ++step)
    {
        if (step > 0u)
        {
            kw.PutChar(';');
        }
        const u32 idx = depth - 1u - step;
        const i32 sym = ProfilerLookupSymbol(symbols, symbol_count, sample.frames[idx], nullptr);
        if (sym >= 0 && static_cast<u32>(sym) < symbol_count)
        {
            kw.PutStr(symbols[static_cast<u32>(sym)].name);
        }
        else
        {
            kw.PutU64Hex(sample.frames[idx]);
        }
    }
    return kw.len;
}

bool FoldedEntryComesBefore(const PerfFoldedEntry& a, const PerfFoldedEntry& b)
{
    if (a.hits != b.hits)
    {
        return a.hits > b.hits;
    }
    return CompareCStrUnsigned(a.key, b.key) < 0;
}

DUETOS_PERFREP_NOINLINE void SortFoldedIndices(const PerfFoldedEntry* entries, u16* order, u32 count)
{
    for (u32 i = 1u; i < count; ++i)
    {
        const u16 key_idx = order[i];
        u32 pos = i;
        while (pos > 0u && FoldedEntryComesBefore(entries[key_idx], entries[order[pos - 1u]]))
        {
            order[pos] = order[pos - 1u];
            --pos;
        }
        order[pos] = key_idx;
    }
}

} // namespace

u32 PerfFormatFoldedFlamegraph(ProfilerSession* session, char* out, u32 cap, u32* out_unique_stacks,
                               PerfReportScratch* scratch)
{
    if (out_unique_stacks != nullptr)
    {
        *out_unique_stacks = 0u;
    }
    if (out != nullptr && cap > 0u)
    {
        out[0] = '\0';
    }
    if (session == nullptr || out == nullptr || cap == 0u)
    {
        return 0u;
    }

    const bool use_default = (scratch == nullptr);
    ScratchLockGuard scratch_guard(use_default);
    PerfReportScratch* s = use_default ? &g_default_scratch : scratch;

    const u32 sample_count = ProfilerSnapshotSamples(session, s->samples, kProfilerMaxSamples);
    if (sample_count == 0u)
    {
        return 0u;
    }
    const u32 sym_count = SnapshotSymbols(session, s->symbols);

    u32 unique = 0u;
    for (u32 i = 0u; i < sample_count; ++i)
    {
        const u32 klen = BuildFoldedKey(s->samples[i], s->symbols, sym_count, s->key_buf, kPerfFoldedKeyCap);
        if (klen == 0u)
        {
            continue;
        }

        bool found = false;
        for (u32 u = 0u; u < unique; ++u)
        {
            if (StrEqualsExact(s->folded[u].key, s->folded[u].key_len, s->key_buf, klen))
            {
                ++s->folded[u].hits;
                found = true;
                break;
            }
        }
        if (!found && unique < kProfilerMaxSamples)
        {
            CopyCStr(s->folded[unique].key, kPerfFoldedKeyCap, s->key_buf);
            s->folded[unique].key_len = klen;
            s->folded[unique].hits = 1u;
            s->order[unique] = static_cast<u16>(unique);
            ++unique;
        }
    }

    if (out_unique_stacks != nullptr)
    {
        *out_unique_stacks = unique;
    }
    if (unique == 0u)
    {
        return 0u;
    }

    SortFoldedIndices(s->folded, s->order, unique);

    BoundedWriter w{out, cap, 0u};
    for (u32 i = 0u; i < unique; ++i)
    {
        const PerfFoldedEntry& entry = s->folded[s->order[i]];
        w.PutStr(entry.key);
        w.PutChar(' ');
        w.PutU64Dec(static_cast<u64>(entry.hits));
        w.PutChar('\n');
    }
    return w.len;
}

u32 PerfFormatTopKReport(ProfilerSession* session, u32 top_k, char* out, u32 cap, PerfReportScratch* scratch)
{
    if (out != nullptr && cap > 0u)
    {
        out[0] = '\0';
    }
    if (session == nullptr || out == nullptr || cap == 0u)
    {
        return 0u;
    }

    const bool use_default = (scratch == nullptr);
    ScratchLockGuard scratch_guard(use_default);
    PerfReportScratch* s = use_default ? &g_default_scratch : scratch;

    const u32 used = ProfilerFoldTop(session, s->hotspots, kProfilerMaxSymbols + 1u);
    const u32 sym_count = SnapshotSymbols(session, s->symbols);

    u64 total_hits = 0ULL;
    for (u32 i = 0u; i < used; ++i)
    {
        total_hits += static_cast<u64>(s->hotspots[i].self_hits);
    }

    BoundedWriter w{out, cap, 0u};
    w.PutStr("rank  self_hits   self%  incl_hits  symbol\n");

    const u32 rows = (top_k < used) ? top_k : used;
    char pct_buf[16] = {};
    for (u32 i = 0u; i < rows; ++i)
    {
        const ProfilerHotspot& h = s->hotspots[i];
        FormatPercentTenths(static_cast<u64>(h.self_hits), total_hits, pct_buf, static_cast<u32>(sizeof(pct_buf)));

        w.PutU64DecRight(static_cast<u64>(i + 1u), 4u);
        w.PutStr("  ");
        w.PutU64DecRight(static_cast<u64>(h.self_hits), 9u);
        w.PutStr("  ");
        w.PutStrRight(pct_buf, 6u);
        w.PutStr("  ");
        w.PutU64DecRight(static_cast<u64>(h.inclusive_hits), 9u);
        w.PutStr("  ");
        if (h.symbol_idx >= 0 && static_cast<u32>(h.symbol_idx) < sym_count)
        {
            w.PutStr(s->symbols[static_cast<u32>(h.symbol_idx)].name);
        }
        else
        {
            w.PutStr("[unknown]");
        }
        w.PutChar('\n');
    }
    return w.len;
}

u32 PerfFormatHeartbeatLine(ProfilerSession* session, char* out, u32 cap, PerfReportScratch* scratch)
{
    if (out != nullptr && cap > 0u)
    {
        out[0] = '\0';
    }
    if (session == nullptr || out == nullptr || cap == 0u)
    {
        return 0u;
    }

    const bool use_default = (scratch == nullptr);
    ScratchLockGuard scratch_guard(use_default);
    PerfReportScratch* s = use_default ? &g_default_scratch : scratch;

    const u32 used = ProfilerFoldTop(session, s->hotspots, kProfilerMaxSymbols + 1u);

    u64 total_samples = 0ULL;
    u32 live_count = 0u;
    CopyCStr(s->key_buf, kPerfFoldedKeyCap, "[unknown]");
    {
        ProfilerLockGuard guard(session);
        total_samples = session->total_samples;
        live_count = session->live_count;
        if (used > 0u && s->hotspots[0].symbol_idx >= 0 &&
            static_cast<u32>(s->hotspots[0].symbol_idx) < session->symbol_count)
        {
            CopyCStr(s->key_buf, kPerfFoldedKeyCap, session->symbols[static_cast<u32>(s->hotspots[0].symbol_idx)].name);
        }
    }

    u64 total_hits = 0ULL;
    for (u32 i = 0u; i < used; ++i)
    {
        total_hits += static_cast<u64>(s->hotspots[i].self_hits);
    }

    BoundedWriter w{out, cap, 0u};
    w.PutStr("[kheartbeat] perf samples=");
    w.PutU64Dec((total_hits > 0ULL) ? total_hits : static_cast<u64>(live_count));
    w.PutStr(" total=");
    w.PutU64Dec(total_samples);
    w.PutStr(" top=");
    if (used == 0u || total_hits == 0ULL)
    {
        w.PutStr("none\n");
        return w.len;
    }

    char pct_buf[16] = {};
    FormatPercentTenths(static_cast<u64>(s->hotspots[0].self_hits), total_hits, pct_buf,
                        static_cast<u32>(sizeof(pct_buf)));
    w.PutStr(s->key_buf);
    w.PutChar('(');
    w.PutU64Dec(static_cast<u64>(s->hotspots[0].self_hits));
    w.PutChar('/');
    w.PutU64Dec(total_hits);
    w.PutChar(',');
    w.PutStr(pct_buf);
    w.PutStr(")\n");
    return w.len;
}

void PerfEmitHeartbeatSummary(ProfilerSession* session)
{
    if (session == nullptr)
    {
        return;
    }
    // Format completely into a small stack buffer first; all profiler and
    // scratch locks are released before SerialWrite is invoked.
    char line[256] = {};
    const u32 len = PerfFormatHeartbeatLine(session, line, static_cast<u32>(sizeof(line)), nullptr);
    if (len > 0u)
    {
        ::duetos::arch::SerialWrite(line);
    }
}

} // namespace duetos::diag::profiler
