#include "diag/profiler.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "proc/checkpoint.h"

#if defined(DUETOS_HOST_TEST)
#include <atomic>
#endif

namespace duetos::diag::profiler
{

namespace
{

#if defined(_MSC_VER) && !defined(__clang__)
#define DUETOS_PROF_NOINLINE __declspec(noinline)
#else
#define DUETOS_PROF_NOINLINE __attribute__((noinline))
#endif

constinit ProfilerSession g_default_session{};

class SessionLockGuard
{
  public:
    explicit SessionLockGuard(ProfilerSession* session) : m_session(session)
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

    ~SessionLockGuard()
    {
#if defined(DUETOS_HOST_TEST)
        std::atomic_ref<u32> word(m_session->host_lock_word);
        word.store(0u, std::memory_order_release);
#else
        ::duetos::sync::SpinLockRelease(m_session->lock, m_flags);
#endif
    }

    SessionLockGuard(const SessionLockGuard&) = delete;
    SessionLockGuard& operator=(const SessionLockGuard&) = delete;
    SessionLockGuard(SessionLockGuard&&) = delete;
    SessionLockGuard& operator=(SessionLockGuard&&) = delete;

  private:
    ProfilerSession* m_session;
#if !defined(DUETOS_HOST_TEST)
    ::duetos::sync::IrqFlags m_flags{};
#endif
};

struct TextWriter
{
    char* buf = nullptr;
    u32 cap = 0u;
    u32 len = 0u;

    void PutChar(char c)
    {
        if (buf == nullptr || cap == 0u)
        {
            return;
        }
        if (len + 1u < cap)
        {
            buf[len++] = c;
            buf[len] = '\0';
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
            rev[n++] = static_cast<char>('0' + static_cast<u32>(cur % 10ULL));
            cur /= 10ULL;
        }
        while (n > 0u)
        {
            PutChar(rev[--n]);
        }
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

void CopyCStrBounded(char* dst, u32 cap, const char* src)
{
    if (dst == nullptr || cap == 0u)
    {
        return;
    }
    u32 i = 0u;
    if (src != nullptr)
    {
        for (; i + 1u < cap && src[i] != '\0'; ++i)
        {
            dst[i] = src[i];
        }
    }
    for (; i < cap; ++i)
    {
        dst[i] = '\0';
    }
}

bool HotspotComesBefore(const ProfilerHotspot& a, const ProfilerHotspot& b)
{
    if (a.self_hits != b.self_hits)
    {
        return a.self_hits > b.self_hits;
    }
    if (a.inclusive_hits != b.inclusive_hits)
    {
        return a.inclusive_hits > b.inclusive_hits;
    }
    const bool a_known = (a.symbol_idx >= 0);
    const bool b_known = (b.symbol_idx >= 0);
    if (a_known != b_known)
    {
        return a_known;
    }
    return a.symbol_idx < b.symbol_idx;
}

void SortHotspots(ProfilerHotspot* arr, u32 count)
{
    for (u32 i = 1u; i < count; ++i)
    {
        const ProfilerHotspot key = arr[i];
        u32 pos = i;
        while (pos > 0u && HotspotComesBefore(key, arr[pos - 1u]))
        {
            arr[pos] = arr[pos - 1u];
            --pos;
        }
        arr[pos] = key;
    }
}

u32 TallyHotspotsLocked(const ProfilerSession* session, ProfilerHotspot* table)
{
    // Slots 0..kProfilerMaxSymbols-1 map to symbols[i]; slot kProfilerMaxSymbols
    // accumulates unresolved addresses (`symbol_idx == -1`).
    static_assert(kProfilerMaxSymbols <= 64u, "seen_mask assumes <= 64 symbols");
    constexpr u32 kUnknownSlot = kProfilerMaxSymbols;
    constexpr u32 kTableLen = kProfilerMaxSymbols + 1u;

    for (u32 i = 0u; i < kProfilerMaxSymbols; ++i)
    {
        table[i].symbol_idx = static_cast<i32>(i);
        table[i].inclusive_hits = 0u;
        table[i].self_hits = 0u;
        table[i].reserved = 0u;
    }
    table[kUnknownSlot].symbol_idx = -1;
    table[kUnknownSlot].inclusive_hits = 0u;
    table[kUnknownSlot].self_hits = 0u;
    table[kUnknownSlot].reserved = 0u;

    const u32 live = session->live_count;
    const u32 oldest = (live < kProfilerMaxSamples) ? 0u : session->write_head;

    for (u32 i = 0u; i < live; ++i)
    {
        const ProfilerSample& s = session->ring[(oldest + i) % kProfilerMaxSamples];
        if (s.depth == 0u)
        {
            continue;
        }
        const u32 depth = (s.depth <= kProfilerMaxFrames) ? static_cast<u32>(s.depth) : kProfilerMaxFrames;

        const i32 leaf_sym = ProfilerLookupSymbol(session->symbols, session->symbol_count, s.frames[0], nullptr);
        const u32 leaf_slot = (leaf_sym >= 0) ? static_cast<u32>(leaf_sym) : kUnknownSlot;
        ++table[leaf_slot].self_hits;

        u64 seen_mask = 0ULL;
        bool seen_unknown = false;
        for (u32 f = 0u; f < depth; ++f)
        {
            const i32 sym = ProfilerLookupSymbol(session->symbols, session->symbol_count, s.frames[f], nullptr);
            if (sym >= 0)
            {
                const u64 bit = 1ULL << static_cast<u32>(sym);
                if ((seen_mask & bit) == 0ULL)
                {
                    seen_mask |= bit;
                    ++table[static_cast<u32>(sym)].inclusive_hits;
                }
            }
            else if (!seen_unknown)
            {
                seen_unknown = true;
                ++table[kUnknownSlot].inclusive_hits;
            }
        }
    }

    // Compact to non-zero entries only.
    u32 used = 0u;
    for (u32 i = 0u; i < kTableLen; ++i)
    {
        if (table[i].self_hits > 0u || table[i].inclusive_hits > 0u)
        {
            table[used++] = table[i];
        }
    }
    SortHotspots(table, used);
    return used;
}

bool SamplesMatchFolded(const ProfilerSession* session, const ProfilerSample& a, const ProfilerSample& b)
{
    if (a.depth != b.depth)
    {
        return false;
    }
    const u32 depth = (a.depth <= kProfilerMaxFrames) ? static_cast<u32>(a.depth) : kProfilerMaxFrames;
    for (u32 f = 0u; f < depth; ++f)
    {
        const i32 sa = ProfilerLookupSymbol(session->symbols, session->symbol_count, a.frames[f], nullptr);
        const i32 sb = ProfilerLookupSymbol(session->symbols, session->symbol_count, b.frames[f], nullptr);
        if (sa != sb)
        {
            return false;
        }
        if (sa < 0 && a.frames[f] != b.frames[f])
        {
            return false;
        }
    }
    return true;
}

DUETOS_PROF_NOINLINE void FormatHotspotsLocked(const ProfilerSession* session, TextWriter* w)
{
    ProfilerHotspot table[kProfilerMaxSymbols + 1u]{};
    const u32 used = TallyHotspotsLocked(session, table);

    w->PutStr("# hotspots\n");
    for (u32 i = 0u; i < used; ++i)
    {
        const ProfilerHotspot& h = table[i];
        if (h.symbol_idx >= 0 && static_cast<u32>(h.symbol_idx) < session->symbol_count)
        {
            w->PutStr(session->symbols[static_cast<u32>(h.symbol_idx)].name);
        }
        else
        {
            w->PutStr("[unknown]");
        }
        w->PutStr(" self=");
        w->PutU64Dec(static_cast<u64>(h.self_hits));
        w->PutStr(" incl=");
        w->PutU64Dec(static_cast<u64>(h.inclusive_hits));
        w->PutChar('\n');
    }
}

DUETOS_PROF_NOINLINE void FormatFoldedLocked(const ProfilerSession* session, TextWriter* w)
{
    w->PutStr("# folded\n");
    const u32 live = session->live_count;
    if (live == 0u)
    {
        return;
    }

    static_assert((kProfilerMaxSamples % 8u) == 0u, "visited bitset assumes multiple of 8");
    u8 visited[kProfilerMaxSamples / 8u] = {};
    const u32 oldest = (live < kProfilerMaxSamples) ? 0u : session->write_head;

    for (u32 i = 0u; i < live; ++i)
    {
        if ((visited[i >> 3u] & static_cast<u8>(1u << (i & 7u))) != 0u)
        {
            continue;
        }
        visited[i >> 3u] |= static_cast<u8>(1u << (i & 7u));

        const ProfilerSample& si = session->ring[(oldest + i) % kProfilerMaxSamples];
        if (si.depth == 0u)
        {
            continue;
        }

        u32 count = 1u;
        for (u32 j = i + 1u; j < live; ++j)
        {
            if ((visited[j >> 3u] & static_cast<u8>(1u << (j & 7u))) != 0u)
            {
                continue;
            }
            const ProfilerSample& sj = session->ring[(oldest + j) % kProfilerMaxSamples];
            if (SamplesMatchFolded(session, si, sj))
            {
                visited[j >> 3u] |= static_cast<u8>(1u << (j & 7u));
                ++count;
            }
        }

        // Emit root-to-leaf (`frames[depth - 1]` down to `frames[0]`).
        const u32 depth = (si.depth <= kProfilerMaxFrames) ? static_cast<u32>(si.depth) : kProfilerMaxFrames;
        for (u32 step = 0u; step < depth; ++step)
        {
            if (step > 0u)
            {
                w->PutChar(';');
            }
            const u32 idx = depth - 1u - step;
            const i32 sym = ProfilerLookupSymbol(session->symbols, session->symbol_count, si.frames[idx], nullptr);
            if (sym >= 0 && static_cast<u32>(sym) < session->symbol_count)
            {
                w->PutStr(session->symbols[static_cast<u32>(sym)].name);
            }
            else
            {
                w->PutU64Hex(si.frames[idx]);
            }
        }
        w->PutChar(' ');
        w->PutU64Dec(static_cast<u64>(count));
        w->PutChar('\n');
    }
}

// ---------------------------------------------------------------------------
// Self-test helpers (all large buffers live in static BSS, never on stack).
// ---------------------------------------------------------------------------

void EmitSelfTestPass(const char* label)
{
    arch::SerialWrite("[checkpoint-profiler-selftest] PASS (");
    arch::SerialWrite(label);
    arch::SerialWrite(")\n");
}

void EmitSelfTestFail(const char* label)
{
    arch::SerialWrite("[checkpoint-profiler-selftest] FAIL (");
    arch::SerialWrite(label);
    arch::SerialWrite(")\n");
    KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, 0x2006u);
}

bool ContainsSubstr(const char* hay, const char* needle)
{
    if (hay == nullptr || needle == nullptr || needle[0] == '\0')
    {
        return false;
    }
    for (u32 i = 0u; hay[i] != '\0'; ++i)
    {
        u32 j = 0u;
        while (needle[j] != '\0' && hay[i + j] == needle[j])
        {
            ++j;
        }
        if (needle[j] == '\0')
        {
            return true;
        }
    }
    return false;
}

DUETOS_PROF_NOINLINE bool RunCheckpointCodecSelfTest()
{
    using namespace ::duetos::proc::checkpoint;

    static CheckpointSnapshot snap{};
    static CheckpointSnapshot decoded{};
    static u8 image[4096] = {};
    static constexpr u8 kChunkPayload[16] = {
        0x44u, 0x55u, 0x45u, 0x54u, 0x01u, 0x02u, 0x03u, 0x04u, 0xAAu, 0xBBu, 0xCCu, 0xDDu, 0x10u, 0x20u, 0x30u, 0x40u,
    };

    snap = CheckpointSnapshot{};
    snap.header.flags = kCheckpointFlagFrozen | kCheckpointFlagHasMemory;
    snap.header.pid = 42u;
    snap.header.ppid = 1u;
    snap.header.uid = 1000u;
    snap.header.gid = 1000u;
    snap.header.vma_count = 2u;
    snap.header.fd_count = 2u;
    snap.header.mem_region_count = 2u;

    snap.regs.rip = 0x0000000000401200ULL;
    snap.regs.rsp = 0x00007FFFFFFFE000ULL;
    snap.regs.rbp = 0x00007FFFFFFFE080ULL;
    snap.regs.rflags = 0x202ULL;
    snap.regs.fsbase = 0x0000000000600000ULL;
    snap.regs.rax = 0x1122334455667788ULL;
    snap.regs.r15 = 0x99AABBCCDDEEFF00ULL;

    snap.vmas[0] = {0x0000000000400000ULL, 0x4000ULL, kVmaProtRead | kVmaProtExec, kVmaFlagPrivate};
    snap.vmas[1] = {0x00007FFFFFFFC000ULL, 0x4000ULL, kVmaProtRead | kVmaProtWrite,
                    kVmaFlagPrivate | kVmaFlagAnonymous | kVmaFlagStack};

    snap.fds[0].fd = 0;
    snap.fds[0].kind = static_cast<u32>(FdKind::Console);
    CopyCStrBounded(snap.fds[0].path, kCheckpointFdPathCap, "/dev/tty0");

    snap.fds[1].fd = 3;
    snap.fds[1].kind = static_cast<u32>(FdKind::RegularFile);
    snap.fds[1].offset = 512ULL;
    CopyCStrBounded(snap.fds[1].path, kCheckpointFdPathCap, "/etc/duetos.cfg");

    snap.mem_chunks[0].vaddr = 0x00007FFFFFFFE000ULL;
    snap.mem_chunks[0].length = static_cast<u32>(sizeof(kChunkPayload));
    snap.mem_chunks[0].flags = kMemChunkFlagRaw;
    snap.mem_chunks[0].data = kChunkPayload;

    snap.mem_chunks[1].vaddr = 0x00007FFFFFFFC000ULL;
    snap.mem_chunks[1].length = 4096u;
    snap.mem_chunks[1].flags = kMemChunkFlagZeroFill;
    snap.mem_chunks[1].data = nullptr;

    usize written = 0u;
    if (CheckpointEncode(snap, image, sizeof(image), &written) != CheckpointStatus::Ok)
    {
        return false;
    }

    CheckpointHeader hdr{};
    if (CheckpointValidate(image, written, &hdr) != CheckpointStatus::Ok || hdr.pid != 42u)
    {
        return false;
    }

    decoded = CheckpointSnapshot{};
    if (CheckpointDecode(image, written, &decoded) != CheckpointStatus::Ok)
    {
        return false;
    }

    CheckpointDiff diff{};
    if (CheckpointVerifyRestoreConsistency(snap, decoded, &diff) != CheckpointStatus::Ok)
    {
        return false;
    }

    // Payload corruption must be caught by payload CRC32.
    image[written - 1u] ^= 0xFFu;
    if (CheckpointValidate(image, written) != CheckpointStatus::PayloadCrcMismatch)
    {
        return false;
    }
    image[written - 1u] ^= 0xFFu;

    // Header corruption must be caught by header CRC32.
    image[12] ^= 0x01u;
    if (CheckpointValidate(image, written) != CheckpointStatus::HeaderCrcMismatch)
    {
        return false;
    }
    image[12] ^= 0x01u;

    // W^X violation must be rejected.
    snap.vmas[0].prot = kVmaProtRead | kVmaProtWrite | kVmaProtExec;
    if (CheckpointValidateSnapshot(snap) != CheckpointStatus::WxViolation)
    {
        return false;
    }
    snap.vmas[0].prot = kVmaProtRead | kVmaProtExec;

    // Non-canonical kernel-half RIP must be rejected.
    snap.regs.rip = 0xFFFF800000100000ULL;
    if (CheckpointValidateSnapshot(snap) != CheckpointStatus::NonCanonicalAddress)
    {
        return false;
    }

    return true;
}

DUETOS_PROF_NOINLINE bool RunProfilerSelfTest()
{
    static ProfilerSession session{};
    static char report[2048] = {};

    ProfilerSessionReset(&session);
    if (!ProfilerRegisterSymbol(&session, 0x1000ULL, 0x200ULL, "entry_main") ||
        !ProfilerRegisterSymbol(&session, 0x2000ULL, 0x200ULL, "sched_tick") ||
        !ProfilerRegisterSymbol(&session, 0x3000ULL, 0x200ULL, "spin_work"))
    {
        return false;
    }

    // Record 260 samples (4 past kProfilerMaxSamples = 256) to verify wraparound.
    const u64 stack_a[3] = {0x3040ULL, 0x2080ULL, 0x1020ULL}; // leaf=spin_work
    const u64 stack_b[2] = {0x20A0ULL, 0x1020ULL};            // leaf=sched_tick

    for (u32 i = 0u; i < 4u; ++i)
    {
        if (!ProfilerRecordSample(&session, 0u, 10u, static_cast<u64>(i), stack_b, 2u))
        {
            return false;
        }
    }
    for (u32 i = 0u; i < 200u; ++i)
    {
        if (!ProfilerRecordSample(&session, 0u, 10u, static_cast<u64>(4u + i), stack_a, 3u))
        {
            return false;
        }
    }
    for (u32 i = 0u; i < 56u; ++i)
    {
        if (!ProfilerRecordSample(&session, 1u, 11u, static_cast<u64>(204u + i), stack_b, 2u))
        {
            return false;
        }
    }

    if (ProfilerTotalSamples(&session) != 260ULL || ProfilerLiveCount(&session) != kProfilerMaxSamples)
    {
        return false;
    }

    ProfilerHotspot top[8]{};
    const u32 n = ProfilerFoldTop(&session, top, 8u);
    if (n != 3u)
    {
        return false;
    }
    // Expected order: spin_work (self=200, incl=200), sched_tick (self=56, incl=256),
    // entry_main (self=0, incl=256).
    if (top[0].symbol_idx != 2 || top[0].self_hits != 200u || top[0].inclusive_hits != 200u)
    {
        return false;
    }
    if (top[1].symbol_idx != 1 || top[1].self_hits != 56u || top[1].inclusive_hits != 256u)
    {
        return false;
    }
    if (top[2].symbol_idx != 0 || top[2].self_hits != 0u || top[2].inclusive_hits != 256u)
    {
        return false;
    }

    const u32 rlen = ProfilerFormatReport(&session, report, static_cast<u32>(sizeof(report)));
    if (rlen == 0u || !ContainsSubstr(report, "# profiler samples=256 total=260 symbols=3") ||
        !ContainsSubstr(report, "spin_work self=200 incl=200") ||
        !ContainsSubstr(report, "entry_main;sched_tick;spin_work 200") ||
        !ContainsSubstr(report, "entry_main;sched_tick 56"))
    {
        return false;
    }

    ProfilerSessionReset(&session);
    return true;
}

} // namespace

ProfilerSession* ProfilerDefaultSession()
{
    return &g_default_session;
}

void ProfilerSessionReset(ProfilerSession* session)
{
    if (session == nullptr)
    {
        return;
    }
    SessionLockGuard guard(session);
    for (u32 i = 0u; i < kProfilerMaxSamples; ++i)
    {
        session->ring[i] = ProfilerSample{};
    }
    session->total_samples = 0u;
    session->write_head = 0u;
    session->live_count = 0u;
    for (u32 i = 0u; i < kProfilerMaxSymbols; ++i)
    {
        session->symbols[i] = ProfilerSymbolEntry{};
    }
    session->symbol_count = 0u;
    session->active = true;
}

void ProfilerSetActive(ProfilerSession* session, bool active)
{
    if (session == nullptr)
    {
        return;
    }
    SessionLockGuard guard(session);
    session->active = active;
}

bool ProfilerIsActive(ProfilerSession* session)
{
    if (session == nullptr)
    {
        return false;
    }
    SessionLockGuard guard(session);
    return session->active;
}

bool ProfilerRecordSample(ProfilerSession* session, u32 cpu_id, u32 pid, u64 tick, const u64* frames, u32 depth)
{
    if (session == nullptr || frames == nullptr || depth == 0u)
    {
        return false;
    }

    const u32 max_in = (depth <= kProfilerMaxFrames) ? depth : kProfilerMaxFrames;
    ProfilerSample sample{};
    sample.tick = tick;
    sample.cpu_id = cpu_id;
    sample.pid = pid;

    u32 kept = 0u;
    for (u32 i = 0u; i < max_in; ++i)
    {
        if (frames[i] != 0u)
        {
            sample.frames[kept++] = frames[i];
        }
    }
    if (kept == 0u)
    {
        return false;
    }
    sample.depth = static_cast<u8>(kept);

    SessionLockGuard guard(session);
    if (!session->active)
    {
        return false;
    }
    session->ring[session->write_head] = sample;
    session->write_head = (session->write_head + 1u) % kProfilerMaxSamples;
    ++session->total_samples;
    if (session->live_count < kProfilerMaxSamples)
    {
        ++session->live_count;
    }
    return true;
}

u32 ProfilerIngestPerfSamples(ProfilerSession* session, const ::duetos::diag::PerfSample* samples, u32 count)
{
    if (session == nullptr || samples == nullptr)
    {
        return 0u;
    }
    u32 recorded = 0u;
    for (u32 i = 0u; i < count; ++i)
    {
        const ::duetos::diag::PerfSample& s = samples[i];
        u64 frames[kProfilerMaxFrames] = {};
        u32 depth = 0u;
        frames[depth++] = s.rip;
        const u32 callers =
            (s.caller_count < ::duetos::diag::kPerfMaxCallers) ? s.caller_count : ::duetos::diag::kPerfMaxCallers;
        for (u32 c = 0u; c < callers && depth < kProfilerMaxFrames; ++c)
        {
            frames[depth++] = s.callers[c];
        }
        if (ProfilerRecordSample(session, s.cpu_id, s.pid, s.tick, frames, depth))
        {
            ++recorded;
        }
    }
    return recorded;
}

u64 ProfilerTotalSamples(ProfilerSession* session)
{
    if (session == nullptr)
    {
        return 0u;
    }
    SessionLockGuard guard(session);
    return session->total_samples;
}

u32 ProfilerLiveCount(ProfilerSession* session)
{
    if (session == nullptr)
    {
        return 0u;
    }
    SessionLockGuard guard(session);
    return session->live_count;
}

u32 ProfilerSnapshotSamples(ProfilerSession* session, ProfilerSample* out, u32 out_cap)
{
    if (session == nullptr || out == nullptr || out_cap == 0u)
    {
        return 0u;
    }
    SessionLockGuard guard(session);
    const u32 live = session->live_count;
    const u32 to_copy = (live < out_cap) ? live : out_cap;
    if (to_copy == 0u)
    {
        return 0u;
    }
    const u32 oldest = (live < kProfilerMaxSamples) ? 0u : session->write_head;
    for (u32 i = 0u; i < to_copy; ++i)
    {
        out[i] = session->ring[(oldest + i) % kProfilerMaxSamples];
    }
    return to_copy;
}

bool ProfilerRegisterSymbol(ProfilerSession* session, u64 addr, u64 size, const char* name)
{
    if (session == nullptr || addr == 0u || size == 0u || name == nullptr || name[0] == '\0')
    {
        return false;
    }
    if (size > (~0ULL) - addr)
    {
        return false;
    }

    SessionLockGuard guard(session);
    if (session->symbol_count >= kProfilerMaxSymbols)
    {
        return false;
    }
    ProfilerSymbolEntry& entry = session->symbols[session->symbol_count++];
    entry.addr = addr;
    entry.size = size;
    CopyCStrBounded(entry.name, kProfilerSymbolNameCap, name);
    return true;
}

u32 ProfilerSymbolCount(ProfilerSession* session)
{
    if (session == nullptr)
    {
        return 0u;
    }
    SessionLockGuard guard(session);
    return session->symbol_count;
}

i32 ProfilerLookupSymbol(const ProfilerSymbolEntry* symbols, u32 symbol_count, u64 addr, u64* out_offset)
{
    if (symbols == nullptr || symbol_count == 0u || addr == 0u)
    {
        return -1;
    }
    const u32 count = (symbol_count <= kProfilerMaxSymbols) ? symbol_count : kProfilerMaxSymbols;
    i32 best_idx = -1;
    u64 best_size = ~0ULL;

    for (u32 i = 0u; i < count; ++i)
    {
        if (symbols[i].size == 0u)
        {
            continue;
        }
        if (addr >= symbols[i].addr && (addr - symbols[i].addr) < symbols[i].size)
        {
            if (best_idx < 0 || symbols[i].size < best_size)
            {
                best_idx = static_cast<i32>(i);
                best_size = symbols[i].size;
            }
        }
    }

    if (best_idx >= 0 && out_offset != nullptr)
    {
        *out_offset = addr - symbols[static_cast<u32>(best_idx)].addr;
    }
    return best_idx;
}

i32 ProfilerResolveAddress(ProfilerSession* session, u64 addr, u64* out_offset)
{
    if (session == nullptr)
    {
        return -1;
    }
    SessionLockGuard guard(session);
    return ProfilerLookupSymbol(session->symbols, session->symbol_count, addr, out_offset);
}

u32 ProfilerFoldTop(ProfilerSession* session, ProfilerHotspot* out_hotspots, u32 out_cap)
{
    if (session == nullptr || out_hotspots == nullptr || out_cap == 0u)
    {
        return 0u;
    }

    ProfilerHotspot table[kProfilerMaxSymbols + 1u]{};
    u32 used = 0u;
    {
        SessionLockGuard guard(session);
        used = TallyHotspotsLocked(session, table);
    }

    const u32 to_copy = (used < out_cap) ? used : out_cap;
    for (u32 i = 0u; i < to_copy; ++i)
    {
        out_hotspots[i] = table[i];
    }
    return to_copy;
}

u32 ProfilerFormatReport(ProfilerSession* session, char* out_buf, u32 out_cap)
{
    if (session == nullptr || out_buf == nullptr || out_cap == 0u)
    {
        return 0u;
    }

    out_buf[0] = '\0';
    TextWriter w{out_buf, out_cap, 0u};

    SessionLockGuard guard(session);
    w.PutStr("# profiler samples=");
    w.PutU64Dec(static_cast<u64>(session->live_count));
    w.PutStr(" total=");
    w.PutU64Dec(session->total_samples);
    w.PutStr(" symbols=");
    w.PutU64Dec(static_cast<u64>(session->symbol_count));
    w.PutChar('\n');

    FormatHotspotsLocked(session, &w);
    FormatFoldedLocked(session, &w);
    return w.len;
}

void CheckpointProfilerSelfTest()
{
    if (!RunCheckpointCodecSelfTest())
    {
        EmitSelfTestFail("checkpoint-codec");
        return;
    }
    EmitSelfTestPass("checkpoint-codec");

    if (!RunProfilerSelfTest())
    {
        EmitSelfTestFail("sampling-profiler");
        return;
    }
    EmitSelfTestPass("sampling-profiler");

    EmitSelfTestPass("all");
}

} // namespace duetos::diag::profiler
