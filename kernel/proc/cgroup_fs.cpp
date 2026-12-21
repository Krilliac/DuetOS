#include "proc/cgroup_fs.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"

#if defined(DUETOS_HOSTED_TEST) || defined(DUETOS_HOST_TEST)
#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#endif
#else
#include "sync/spinlock.h"
#endif

namespace duetos::proc::cgroup
{

namespace
{

inline constexpr u32 kMaxSidecarTables = 16u;
inline constexpr u64 kMaxU64 = 0xFFFFFFFFFFFFFFFFULL;
inline constexpr u32 kMaxU32 = 0xFFFFFFFFu;

struct ControlFileSpec
{
    CgroupFsControlFile id;
    const char* name;
    bool writable;
};

inline constexpr ControlFileSpec kControlFiles[kCgroupFsControlFileCount] = {
    {CgroupFsControlFile::CgroupProcs, "cgroup.procs", true},
    {CgroupFsControlFile::CgroupSubtreeControl, "cgroup.subtree_control", true},
    {CgroupFsControlFile::CgroupControllers, "cgroup.controllers", false},
    {CgroupFsControlFile::CgroupStat, "cgroup.stat", false},
    {CgroupFsControlFile::CpuMax, "cpu.max", true},
    {CgroupFsControlFile::CpuWeight, "cpu.weight", true},
    {CgroupFsControlFile::CpuStat, "cpu.stat", false},
    {CgroupFsControlFile::MemoryMax, "memory.max", true},
    {CgroupFsControlFile::MemoryHigh, "memory.high", true},
    {CgroupFsControlFile::MemoryCurrent, "memory.current", false},
    {CgroupFsControlFile::PidsMax, "pids.max", true},
    {CgroupFsControlFile::PidsCurrent, "pids.current", false},
};

struct SubtreeCtrlSidecar
{
    bool in_use;
    const CgroupTable* table_ptr;
    u64 seen_nodes_created;
    u64 seen_nodes_destroyed;
    u8 masks[kCgroupMaxNodes];
    bool node_seen_in_use[kCgroupMaxNodes];
};

constinit SubtreeCtrlSidecar g_subtree_sidecars[kMaxSidecarTables] = {};
constinit u32 g_sidecar_evict_cursor = 0u;

// Isolated static workspaces for CgroupFsSelfTest() so stack frames remain
// well below 2 KiB and live default cgroupfs state is untouched.
constinit CgroupTable g_selftest_fs_table = {};
constinit sched::rt::RtRunqueueState g_selftest_fs_rt_rq = {};
constinit CgroupFsDirEntry g_selftest_dir_entries[kCgroupFsMaxDirEntries] = {};

#if defined(DUETOS_HOSTED_TEST) || defined(DUETOS_HOST_TEST)
struct CgroupFsSpinLock
{
#if defined(_MSC_VER) && !defined(__clang__)
    volatile long state;
#else
    u32 state;
#endif
};

constinit CgroupFsSpinLock g_sidecar_lock = {};

class CgroupFsLockGuard
{
  public:
    explicit CgroupFsLockGuard(CgroupFsSpinLock& lock) : m_lock(lock)
    {
#if defined(_MSC_VER) && !defined(__clang__)
        while (_InterlockedExchange(&m_lock.state, 1L) != 0L)
        {
            _mm_pause();
        }
#else
        while (__atomic_exchange_n(&m_lock.state, 1u, __ATOMIC_ACQUIRE) != 0u)
        {
#if defined(__x86_64__) || defined(__i386__)
            __builtin_ia32_pause();
#endif
        }
#endif
    }

    ~CgroupFsLockGuard()
    {
#if defined(_MSC_VER) && !defined(__clang__)
        _InterlockedExchange(&m_lock.state, 0L);
#else
        __atomic_store_n(&m_lock.state, 0u, __ATOMIC_RELEASE);
#endif
    }

    CgroupFsLockGuard(const CgroupFsLockGuard&) = delete;
    CgroupFsLockGuard& operator=(const CgroupFsLockGuard&) = delete;

  private:
    CgroupFsSpinLock& m_lock;
};
#else
constinit sync::SpinLock g_sidecar_lock = {
    .next_ticket = 0u,
    .now_serving = 0u,
    .owner_cpu = 0xFFFFFFFFu,
    .class_id = sync::kLockClassCgroupSidecar,
};
using CgroupFsLockGuard = sync::SpinLockGuard;
#endif

// ===========================================================================
// Freestanding String / Formatting / Parsing Helpers
// ===========================================================================

bool StrEq(const char* a, const char* b)
{
    if (a == nullptr || b == nullptr)
    {
        return false;
    }
    for (usize i = 0u;; ++i)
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
}

bool SliceEq(const char* slice, usize len, const char* literal)
{
    if (slice == nullptr || literal == nullptr)
    {
        return false;
    }
    for (usize i = 0u; i < len; ++i)
    {
        if (literal[i] == '\0' || slice[i] != literal[i])
        {
            return false;
        }
    }
    return literal[len] == '\0';
}

void CopyNameBounded(char* dst, const char* src)
{
    u32 i = 0u;
    while (i + 1u < kCgroupNameMax && src[i] != '\0')
    {
        dst[i] = src[i];
        ++i;
    }
    while (i < kCgroupNameMax)
    {
        dst[i] = '\0';
        ++i;
    }
}

bool IsAsciiSpace(char ch)
{
    return ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r';
}

bool IsAsciiDigit(char ch)
{
    return ch >= '0' && ch <= '9';
}

struct SliceWriter
{
    char* dst;
    usize dst_cap;
    u64 offset;
    u64 total;
    usize written;

    void PutChar(char ch)
    {
        if (dst != nullptr && total >= offset && written < dst_cap)
        {
            dst[written] = ch;
            ++written;
        }
        ++total;
    }

    void PutStr(const char* s)
    {
        if (s == nullptr)
        {
            return;
        }
        for (usize i = 0u; s[i] != '\0'; ++i)
        {
            PutChar(s[i]);
        }
    }

    void PutU64(u64 value)
    {
        char digits[24];
        u32 count = 0u;
        if (value == 0u)
        {
            digits[count] = '0';
            ++count;
        }
        else
        {
            while (value > 0u && count < static_cast<u32>(sizeof(digits)))
            {
                digits[count] = static_cast<char>('0' + static_cast<u8>(value % 10ULL));
                ++count;
                value /= 10ULL;
            }
        }
        while (count > 0u)
        {
            --count;
            PutChar(digits[count]);
        }
    }
};

// Strict unsigned decimal parser: digits only, rejects leading sign,
// non-digits, empty token, and overflow beyond `max_val`.
bool ParseStrictU64(const char* token, usize len, u64 max_val, u64* out_val, i64* out_err)
{
    if (token == nullptr || len == 0u || out_val == nullptr || out_err == nullptr)
    {
        if (out_err != nullptr)
        {
            *out_err = kCgroupFsErrInval;
        }
        return false;
    }

    u64 acc = 0u;
    for (usize i = 0u; i < len; ++i)
    {
        const char ch = token[i];
        if (!IsAsciiDigit(ch))
        {
            *out_err = kCgroupFsErrInval;
            return false;
        }
        const u64 digit = static_cast<u64>(static_cast<u8>(ch) - static_cast<u8>('0'));
        if (max_val < digit || (max_val - digit) / 10ULL < acc)
        {
            *out_err = kCgroupFsErrRange;
            return false;
        }
        acc = (acc * 10ULL) + digit;
    }

    *out_val = acc;
    *out_err = 0;
    return true;
}

bool ValidateWriteBuffer(const char* data, usize data_len)
{
    if (data == nullptr || data_len == 0u || data_len > static_cast<usize>(kCgroupFsMaxWriteLen))
    {
        return false;
    }
    for (usize i = 0u; i < data_len; ++i)
    {
        const u8 b = static_cast<u8>(data[i]);
        if (b == 0u || b == 0x7Fu)
        {
            return false;
        }
        if (b < 0x20u && !IsAsciiSpace(data[i]))
        {
            return false;
        }
    }
    return true;
}

bool NextToken(const char* data, usize data_len, usize* cursor, const char** out_tok, usize* out_len)
{
    usize pos = *cursor;
    while (pos < data_len && IsAsciiSpace(data[pos]))
    {
        ++pos;
    }
    if (pos >= data_len)
    {
        *cursor = pos;
        return false;
    }
    const usize start = pos;
    while (pos < data_len && !IsAsciiSpace(data[pos]))
    {
        ++pos;
    }
    *out_tok = data + start;
    *out_len = pos - start;
    *cursor = pos;
    return true;
}

bool HasRemainingToken(const char* data, usize data_len, usize cursor)
{
    while (cursor < data_len)
    {
        if (!IsAsciiSpace(data[cursor]))
        {
            return true;
        }
        ++cursor;
    }
    return false;
}

// ===========================================================================
// Control-File Lookup & Sidecar Metadata
// ===========================================================================

const ControlFileSpec* FindControlFileSpec(CgroupFsControlFile cf)
{
    for (u32 i = 0u; i < kCgroupFsControlFileCount; ++i)
    {
        if (kControlFiles[i].id == cf)
        {
            return &kControlFiles[i];
        }
    }
    return nullptr;
}

CgroupFsControlFile MatchControlFileName(const char* name)
{
    for (u32 i = 0u; i < kCgroupFsControlFileCount; ++i)
    {
        if (StrEq(name, kControlFiles[i].name))
        {
            return kControlFiles[i].id;
        }
    }
    return CgroupFsControlFile::None;
}

u8 ControlFileControllerBit(CgroupFsControlFile cf)
{
    switch (cf)
    {
    case CgroupFsControlFile::CpuMax:
    case CgroupFsControlFile::CpuWeight:
    case CgroupFsControlFile::CpuStat:
        return kCgroupCtrlCpu;
    case CgroupFsControlFile::MemoryMax:
    case CgroupFsControlFile::MemoryHigh:
    case CgroupFsControlFile::MemoryCurrent:
        return kCgroupCtrlMemory;
    case CgroupFsControlFile::PidsMax:
    case CgroupFsControlFile::PidsCurrent:
        return kCgroupCtrlPids;
    case CgroupFsControlFile::None:
    case CgroupFsControlFile::CgroupProcs:
    case CgroupFsControlFile::CgroupSubtreeControl:
    case CgroupFsControlFile::CgroupControllers:
    case CgroupFsControlFile::CgroupStat:
        return 0u;
    }
    return 0u;
}

void ResetSidecarMasksLocked(SubtreeCtrlSidecar& sc, const CgroupTable* table)
{
    for (u32 n = 0u; n < kCgroupMaxNodes; ++n)
    {
        sc.masks[n] = (n == kCgroupRootId && table->nodes[n].in_use) ? kCgroupCtrlAll : 0u;
        sc.node_seen_in_use[n] = table->nodes[n].in_use;
    }
}

SubtreeCtrlSidecar* GetOrCreateSidecarLocked(const CgroupTable* table)
{
    SubtreeCtrlSidecar* free_slot = nullptr;
    for (u32 i = 0u; i < kMaxSidecarTables; ++i)
    {
        if (g_subtree_sidecars[i].in_use && g_subtree_sidecars[i].table_ptr == table)
        {
            SubtreeCtrlSidecar& sc = g_subtree_sidecars[i];
            // Detect CgroupTableInit() resets via monotonic creation/destroy counters.
            if (table->stats.nodes_created < sc.seen_nodes_created ||
                table->stats.nodes_destroyed < sc.seen_nodes_destroyed)
            {
                ResetSidecarMasksLocked(sc, table);
            }
            else
            {
                for (u32 n = 0u; n < kCgroupMaxNodes; ++n)
                {
                    if (!table->nodes[n].in_use)
                    {
                        sc.masks[n] = 0u;
                        sc.node_seen_in_use[n] = false;
                    }
                    else if (!sc.node_seen_in_use[n])
                    {
                        // Root delegates all built-in controllers by default so
                        // depth-1 cgroups stay usable; non-root nodes default
                        // closed (empty subtree_control).
                        sc.masks[n] = (n == kCgroupRootId) ? kCgroupCtrlAll : 0u;
                        sc.node_seen_in_use[n] = true;
                    }
                }
            }
            sc.seen_nodes_created = table->stats.nodes_created;
            sc.seen_nodes_destroyed = table->stats.nodes_destroyed;
            return &sc;
        }
        if (!g_subtree_sidecars[i].in_use && free_slot == nullptr)
        {
            free_slot = &g_subtree_sidecars[i];
        }
    }

    if (free_slot == nullptr)
    {
        // Never evict the unified global kernel cgroup table slot if present.
        const CgroupTable* default_id = CgroupDefaultTableIdentity();
        for (u32 attempt = 0u; attempt < kMaxSidecarTables; ++attempt)
        {
            const u32 idx = (g_sidecar_evict_cursor + attempt) % kMaxSidecarTables;
            if (g_subtree_sidecars[idx].table_ptr != default_id)
            {
                free_slot = &g_subtree_sidecars[idx];
                g_sidecar_evict_cursor = (idx + 1u) % kMaxSidecarTables;
                break;
            }
        }
        if (free_slot == nullptr)
        {
            free_slot = &g_subtree_sidecars[0];
        }
    }

    *free_slot = SubtreeCtrlSidecar{};
    free_slot->in_use = true;
    free_slot->table_ptr = table;
    free_slot->seen_nodes_created = table->stats.nodes_created;
    free_slot->seen_nodes_destroyed = table->stats.nodes_destroyed;
    ResetSidecarMasksLocked(*free_slot, table);
    return free_slot;
}

u8 AvailableControllersLocked(const SubtreeCtrlSidecar& sc, const CgroupTable* table, u32 cgroup_id)
{
    if (cgroup_id == kCgroupRootId)
    {
        return kCgroupCtrlAll;
    }
    if (cgroup_id >= kCgroupMaxNodes || !table->nodes[cgroup_id].in_use)
    {
        return 0u;
    }

    u8 mask = kCgroupCtrlAll;
    u32 cur = table->nodes[cgroup_id].parent_id;
    for (u32 step = 0u; step <= kCgroupMaxDepth + 1u; ++step)
    {
        if (cur >= kCgroupMaxNodes || !table->nodes[cur].in_use)
        {
            return 0u;
        }
        mask = static_cast<u8>(mask & sc.masks[cur]);
        if (cur == kCgroupRootId)
        {
            return static_cast<u8>(mask & kCgroupCtrlAll);
        }
        cur = table->nodes[cur].parent_id;
    }
    return 0u;
}

void ClearBitsInDescendantsLocked(SubtreeCtrlSidecar& sc, const CgroupTable* table, u32 ancestor_id, u8 removed_bits)
{
    const u8 keep_mask = static_cast<u8>(~removed_bits);
    for (u32 i = 1u; i < kCgroupMaxNodes; ++i)
    {
        if (i == ancestor_id || !table->nodes[i].in_use)
        {
            continue;
        }
        u32 cur = table->nodes[i].parent_id;
        for (u32 step = 0u; step <= kCgroupMaxDepth + 1u; ++step)
        {
            if (cur == ancestor_id)
            {
                sc.masks[i] = static_cast<u8>(sc.masks[i] & keep_mask);
                break;
            }
            if (cur == kCgroupRootId || cur >= kCgroupMaxNodes || !table->nodes[cur].in_use)
            {
                break;
            }
            cur = table->nodes[cur].parent_id;
        }
    }
}

u8 GetAvailableControllers(const CgroupTable* table, u32 cgroup_id)
{
    if (table == nullptr || cgroup_id >= kCgroupMaxNodes)
    {
        return 0u;
    }
    CgroupFsLockGuard guard(g_sidecar_lock);
    const SubtreeCtrlSidecar* sc = GetOrCreateSidecarLocked(table);
    return AvailableControllersLocked(*sc, table, cgroup_id);
}

bool IsControlFileEnabled(u8 available_mask, CgroupFsControlFile cf)
{
    const u8 bit = ControlFileControllerBit(cf);
    return bit == 0u || (available_mask & bit) != 0u;
}

void EmitControllerNames(u8 mask, SliceWriter& w)
{
    bool first = true;
    if ((mask & kCgroupCtrlCpu) != 0u)
    {
        w.PutStr("cpu");
        first = false;
    }
    if ((mask & kCgroupCtrlMemory) != 0u)
    {
        if (!first)
        {
            w.PutChar(' ');
        }
        w.PutStr("memory");
        first = false;
    }
    if ((mask & kCgroupCtrlPids) != 0u)
    {
        if (!first)
        {
            w.PutChar(' ');
        }
        w.PutStr("pids");
    }
    w.PutChar('\n');
}

u8 GetSubtreeMask(const CgroupTable* table, u32 cgroup_id)
{
    if (table == nullptr || cgroup_id >= kCgroupMaxNodes)
    {
        return 0u;
    }
    CgroupFsLockGuard guard(g_sidecar_lock);
    const SubtreeCtrlSidecar* sc = GetOrCreateSidecarLocked(table);
    return sc->masks[cgroup_id];
}

void SetSubtreeMask(const CgroupTable* table, u32 cgroup_id, u8 mask)
{
    if (table == nullptr || cgroup_id >= kCgroupMaxNodes)
    {
        return;
    }
    CgroupFsLockGuard guard(g_sidecar_lock);
    SubtreeCtrlSidecar* sc = GetOrCreateSidecarLocked(table);
    sc->masks[cgroup_id] = static_cast<u8>(mask & kCgroupCtrlAll);
}

i64 UpdateSubtreeMask(const CgroupTable* table, u32 cgroup_id, const char* data, usize data_len)
{
    if (table == nullptr || cgroup_id >= kCgroupMaxNodes)
    {
        return kCgroupFsErrInval;
    }
    CgroupFsLockGuard guard(g_sidecar_lock);
    SubtreeCtrlSidecar* sc = GetOrCreateSidecarLocked(table);
    const u8 available = AvailableControllersLocked(*sc, table, cgroup_id);
    const u8 old_mask = sc->masks[cgroup_id];
    u8 candidate = old_mask;
    usize cursor = 0u;
    const char* tok1 = nullptr;
    usize tok1_len = 0u;
    u32 token_count = 0u;
    while (NextToken(data, data_len, &cursor, &tok1, &tok1_len))
    {
        if (tok1_len < 2u || (tok1[0] != '+' && tok1[0] != '-'))
        {
            return kCgroupFsErrInval;
        }
        const bool enable = (tok1[0] == '+');
        const char* ctrl_name = tok1 + 1u;
        const usize ctrl_len = tok1_len - 1u;
        u8 bit = 0u;
        if (SliceEq(ctrl_name, ctrl_len, "cpu"))
        {
            bit = kCgroupCtrlCpu;
        }
        else if (SliceEq(ctrl_name, ctrl_len, "memory"))
        {
            bit = kCgroupCtrlMemory;
        }
        else if (SliceEq(ctrl_name, ctrl_len, "pids"))
        {
            bit = kCgroupCtrlPids;
        }
        else
        {
            return kCgroupFsErrInval;
        }

        if (enable)
        {
            if ((available & bit) == 0u)
            {
                return kCgroupFsErrNoEnt;
            }
            candidate = static_cast<u8>(candidate | bit);
        }
        else
        {
            candidate = static_cast<u8>(candidate & static_cast<u8>(~bit));
        }
        ++token_count;
    }
    if (token_count == 0u)
    {
        return kCgroupFsErrInval;
    }
    const u8 masked = static_cast<u8>(candidate & kCgroupCtrlAll);
    const u8 removed = static_cast<u8>(old_mask & static_cast<u8>(~masked));
    sc->masks[cgroup_id] = masked;
    if (removed != 0u)
    {
        ClearBitsInDescendantsLocked(*sc, table, cgroup_id, removed);
    }
    return static_cast<i64>(data_len);
}

i64 CgroupStatusToErrno(CgroupStatus status)
{
    switch (status)
    {
    case CgroupStatus::Ok:
        return 0;
    case CgroupStatus::InvalidArg:
        return kCgroupFsErrInval;
    case CgroupStatus::NotFound:
        return kCgroupFsErrNoEnt;
    case CgroupStatus::AlreadyExists:
        return kCgroupFsErrExist;
    case CgroupStatus::PoolExhausted:
    case CgroupStatus::DepthExceeded:
        return kCgroupFsErrNoSpc;
    case CgroupStatus::CycleDetected:
        return kCgroupFsErrInval;
    case CgroupStatus::NotEmpty:
        return kCgroupFsErrNotEmpty;
    case CgroupStatus::PidsLimitExceeded:
        return kCgroupFsErrAgain;
    case CgroupStatus::MemoryLimitExceeded:
        return kCgroupFsErrNoMem;
    case CgroupStatus::CpuThrottled:
        return kCgroupFsErrAgain;
    case CgroupStatus::ProtectedRoot:
        return kCgroupFsErrBusy;
    }
    return kCgroupFsErrInval;
}

// ===========================================================================
// Strict Path Validation & Resolution
// ===========================================================================

// Validates path length, character set, absence of "//", ".", and "..".
// Sets `out_len` to the string length (excluding NUL).
i64 ValidatePathSyntax(const char* path, usize* out_len)
{
    if (path == nullptr || out_len == nullptr)
    {
        return kCgroupFsErrInval;
    }

    usize len = 0u;
    while (len < static_cast<usize>(kCgroupFsMaxPath) && path[len] != '\0')
    {
        ++len;
    }
    if (len == static_cast<usize>(kCgroupFsMaxPath))
    {
        return kCgroupFsErrNameTooLong;
    }

    *out_len = len;
    if (len == 0u || (len == 1u && path[0] == '/'))
    {
        return 0;
    }

    usize pos = (path[0] == '/') ? 1u : 0u;
    if (pos < len && path[pos] == '/')
    {
        return kCgroupFsErrInval; // leading "//"
    }

    while (pos < len)
    {
        const usize seg_start = pos;
        while (pos < len && path[pos] != '/')
        {
            const char ch = path[pos];
            if (ch == '\\' || static_cast<u8>(ch) <= 0x20u || static_cast<u8>(ch) == 0x7Fu)
            {
                return kCgroupFsErrInval;
            }
            ++pos;
        }
        const usize seg_len = pos - seg_start;
        if (seg_len == 0u)
        {
            return kCgroupFsErrInval; // empty component ("//")
        }
        if (seg_len >= static_cast<usize>(kCgroupNameMax))
        {
            return kCgroupFsErrNameTooLong;
        }
        if ((seg_len == 1u && path[seg_start] == '.') ||
            (seg_len == 2u && path[seg_start] == '.' && path[seg_start + 1u] == '.'))
        {
            return kCgroupFsErrInval; // reject "." and ".." traversal
        }

        if (pos < len)
        {
            ++pos; // consume single '/'
            // A single trailing slash is allowed here (directory check happens
            // during node resolution); a second slash immediately triggers
            // seg_len == 0 on the next loop iteration.
        }
    }

    return 0;
}

u32 FindDirectChildByName(const CgroupTable* table, u32 parent_id, const char* name)
{
    for (u32 i = 1u; i < kCgroupMaxNodes; ++i)
    {
        if (table->nodes[i].in_use && table->nodes[i].parent_id == parent_id && StrEq(table->nodes[i].name, name))
        {
            return i;
        }
    }
    return kCgroupInvalidId;
}

i64 ResolvePathOnTable(const CgroupTable* table, const char* path, CgroupFsResolvedPath* out)
{
    if (table == nullptr || !table->initialized || out == nullptr)
    {
        return kCgroupFsErrInval;
    }

    usize len = 0u;
    const i64 syn_rc = ValidatePathSyntax(path, &len);
    if (syn_rc != 0)
    {
        return syn_rc;
    }

    if (len == 0u || (len == 1u && path[0] == '/'))
    {
        out->type = CgroupFsNodeType::Directory;
        out->control_file = CgroupFsControlFile::None;
        out->cgroup_id = kCgroupRootId;
        return 0;
    }

    usize pos = (path[0] == '/') ? 1u : 0u;
    u32 cur_id = kCgroupRootId;
    char seg[kCgroupNameMax];

    while (pos < len)
    {
        const usize seg_start = pos;
        while (pos < len && path[pos] != '/')
        {
            ++pos;
        }
        const usize seg_len = pos - seg_start;
        for (usize i = 0u; i < seg_len; ++i)
        {
            seg[i] = path[seg_start + i];
        }
        seg[seg_len] = '\0';

        const bool has_slash = (pos < len);
        if (has_slash)
        {
            ++pos;
        }

        const CgroupFsControlFile cf = MatchControlFileName(seg);
        if (cf != CgroupFsControlFile::None)
        {
            if (has_slash)
            {
                return kCgroupFsErrNotDir; // trailing slash or extra components past a control file
            }
            if (!IsControlFileEnabled(GetAvailableControllers(table, cur_id), cf))
            {
                return kCgroupFsErrNoEnt;
            }
            out->type = CgroupFsNodeType::File;
            out->control_file = cf;
            out->cgroup_id = cur_id;
            return 0;
        }

        const u32 child_id = FindDirectChildByName(table, cur_id, seg);
        if (child_id == kCgroupInvalidId)
        {
            return kCgroupFsErrNoEnt;
        }
        cur_id = child_id;
    }

    out->type = CgroupFsNodeType::Directory;
    out->control_file = CgroupFsControlFile::None;
    out->cgroup_id = cur_id;
    return 0;
}

// ===========================================================================
// Control-File Serialization & Parsing
// ===========================================================================

u32 CountDescendants(const CgroupTable* table, u32 cgroup_id)
{
    u32 descendants = 0u;
    for (u32 i = 1u; i < kCgroupMaxNodes; ++i)
    {
        if (i == cgroup_id || !table->nodes[i].in_use)
        {
            continue;
        }
        u32 cur = table->nodes[i].parent_id;
        for (u32 step = 0u; step <= kCgroupMaxDepth + 1u; ++step)
        {
            if (cur == cgroup_id)
            {
                ++descendants;
                break;
            }
            if (cur == kCgroupRootId || cur >= kCgroupMaxNodes || !table->nodes[cur].in_use)
            {
                break;
            }
            cur = table->nodes[cur].parent_id;
        }
    }
    return descendants;
}

void SerializeControlFile(const CgroupTable* table, u32 cgroup_id, CgroupFsControlFile cf, SliceWriter& w)
{
    const CgroupNode& node = table->nodes[cgroup_id];
    switch (cf)
    {
    case CgroupFsControlFile::CgroupProcs:
    {
        // Emit directly attached local PIDs in deterministic ascending order
        // without allocating a stack array.
        u32 min_above = 0u;
        for (u32 emitted = 0u; emitted < kCgroupMaxPids; ++emitted)
        {
            u32 next_pid = kMaxU32;
            bool found = false;
            for (u32 i = 0u; i < kCgroupMaxPids; ++i)
            {
                if (table->pids[i].in_use && table->pids[i].cgroup_id == cgroup_id)
                {
                    const u32 p = table->pids[i].pid;
                    if (p > min_above && (!found || p < next_pid))
                    {
                        next_pid = p;
                        found = true;
                    }
                }
            }
            if (!found)
            {
                break;
            }
            w.PutU64(static_cast<u64>(next_pid));
            w.PutChar('\n');
            min_above = next_pid;
            if (next_pid == kMaxU32)
            {
                break;
            }
        }
        break;
    }

    case CgroupFsControlFile::CgroupSubtreeControl:
        EmitControllerNames(GetSubtreeMask(table, cgroup_id), w);
        break;

    case CgroupFsControlFile::CgroupControllers:
        EmitControllerNames(GetAvailableControllers(table, cgroup_id), w);
        break;

    case CgroupFsControlFile::CgroupStat:
    {
        const u32 nr_desc = CountDescendants(table, cgroup_id);
        w.PutStr("nr_descendants ");
        w.PutU64(static_cast<u64>(nr_desc));
        w.PutStr("\nnr_dying_descendants 0\n");
        break;
    }

    case CgroupFsControlFile::CpuMax:
    {
        if (node.cpu_quota_us == kCgroupUnlimitedCpuQuota)
        {
            w.PutStr("max");
        }
        else
        {
            w.PutU64(node.cpu_quota_us);
        }
        w.PutChar(' ');
        const u64 period = (node.cpu_period_us > 0u) ? node.cpu_period_us : kCgroupDefaultCpuPeriodUs;
        w.PutU64(period);
        w.PutChar('\n');
        break;
    }

    case CgroupFsControlFile::CpuWeight:
        w.PutU64(static_cast<u64>(node.cpu_weight));
        w.PutChar('\n');
        break;

    case CgroupFsControlFile::CpuStat:
        w.PutStr("usage_usec ");
        w.PutU64(node.cpu_total_usage_us);
        w.PutStr("\nnr_periods ");
        w.PutU64(node.cpu_nr_periods);
        w.PutStr("\nnr_throttled ");
        w.PutU64(node.cpu_nr_throttled);
        w.PutChar('\n');
        break;

    case CgroupFsControlFile::MemoryMax:
        if (node.memory_max == kCgroupUnlimitedMemory)
        {
            w.PutStr("max\n");
        }
        else
        {
            w.PutU64(node.memory_max);
            w.PutChar('\n');
        }
        break;

    case CgroupFsControlFile::MemoryHigh:
        if (node.memory_high == kCgroupUnlimitedMemory)
        {
            w.PutStr("max\n");
        }
        else
        {
            w.PutU64(node.memory_high);
            w.PutChar('\n');
        }
        break;

    case CgroupFsControlFile::MemoryCurrent:
        w.PutU64(node.memory_current);
        w.PutChar('\n');
        break;

    case CgroupFsControlFile::PidsMax:
        if (node.pids_max == kCgroupUnlimitedPids)
        {
            w.PutStr("max\n");
        }
        else
        {
            w.PutU64(static_cast<u64>(node.pids_max));
            w.PutChar('\n');
        }
        break;

    case CgroupFsControlFile::PidsCurrent:
        w.PutU64(static_cast<u64>(node.pids_current));
        w.PutChar('\n');
        break;

    case CgroupFsControlFile::None:
        break;
    }
}

i64 WriteControlFileOnTable(CgroupTable* table, u32 cgroup_id, CgroupFsControlFile cf, const char* data, usize data_len)
{
    const ControlFileSpec* spec = FindControlFileSpec(cf);
    if (spec == nullptr)
    {
        return kCgroupFsErrNoEnt;
    }
    if (!spec->writable)
    {
        return kCgroupFsErrAcces;
    }
    if (!ValidateWriteBuffer(data, data_len))
    {
        return kCgroupFsErrInval;
    }

    usize cursor = 0u;
    const char* tok1 = nullptr;
    usize tok1_len = 0u;

    switch (cf)
    {
    case CgroupFsControlFile::CgroupProcs:
    {
        if (!NextToken(data, data_len, &cursor, &tok1, &tok1_len) || HasRemainingToken(data, data_len, cursor))
        {
            return kCgroupFsErrInval;
        }
        u64 pid_u64 = 0u;
        i64 err = 0;
        if (!ParseStrictU64(tok1, tok1_len, static_cast<u64>(kMaxU32), &pid_u64, &err))
        {
            return err;
        }
        if (pid_u64 == 0u)
        {
            return kCgroupFsErrInval;
        }
        const u32 pid = static_cast<u32>(pid_u64);
        // GAP: a first attach charges the process alone; threads it already
        // had stay outside pids.current until they exit (only threads created
        // after the attach are charged) — revisit when the scheduler exposes a
        // per-process task count to this layer.
        const u32 existing_cg = CgroupTableLookupPid(table, pid);
        const CgroupStatus st = (existing_cg == kCgroupInvalidId) ? CgroupTableAttachPid(table, cgroup_id, pid)
                                                                  : CgroupTableMigratePid(table, pid, cgroup_id);
        return (st == CgroupStatus::Ok) ? static_cast<i64>(data_len) : CgroupStatusToErrno(st);
    }

    case CgroupFsControlFile::CgroupSubtreeControl:
        return UpdateSubtreeMask(table, cgroup_id, data, data_len);

    case CgroupFsControlFile::CpuMax:
    {
        if (!NextToken(data, data_len, &cursor, &tok1, &tok1_len))
        {
            return kCgroupFsErrInval;
        }
        u64 quota_us = kCgroupUnlimitedCpuQuota;
        if (!SliceEq(tok1, tok1_len, "max"))
        {
            i64 err = 0;
            if (!ParseStrictU64(tok1, tok1_len, kCgroupUnlimitedCpuQuota - 1ULL, &quota_us, &err))
            {
                return err;
            }
        }

        const CgroupNode& node = table->nodes[cgroup_id];
        u64 period_us = (node.cpu_period_us > 0u) ? node.cpu_period_us : kCgroupDefaultCpuPeriodUs;

        const char* tok2 = nullptr;
        usize tok2_len = 0u;
        if (NextToken(data, data_len, &cursor, &tok2, &tok2_len))
        {
            if (HasRemainingToken(data, data_len, cursor))
            {
                return kCgroupFsErrInval; // trailing junk after period
            }
            i64 err = 0;
            if (!ParseStrictU64(tok2, tok2_len, kMaxU64, &period_us, &err))
            {
                return err;
            }
            if (period_us == 0u)
            {
                return kCgroupFsErrInval;
            }
        }

        u64 burst_us = 0u;
        if (quota_us != kCgroupUnlimitedCpuQuota)
        {
            burst_us = (node.cpu_burst_us > quota_us) ? quota_us : node.cpu_burst_us;
        }
        const CgroupStatus st = CgroupTableSetCpuMax(table, cgroup_id, quota_us, period_us, burst_us);
        return (st == CgroupStatus::Ok) ? static_cast<i64>(data_len) : CgroupStatusToErrno(st);
    }

    case CgroupFsControlFile::CpuWeight:
    {
        if (!NextToken(data, data_len, &cursor, &tok1, &tok1_len) || HasRemainingToken(data, data_len, cursor))
        {
            return kCgroupFsErrInval;
        }
        u64 weight_u64 = 0u;
        i64 err = 0;
        if (!ParseStrictU64(tok1, tok1_len, kMaxU64, &weight_u64, &err))
        {
            return err;
        }
        if (weight_u64 < static_cast<u64>(kCgroupCpuWeightMin) || weight_u64 > static_cast<u64>(kCgroupCpuWeightMax))
        {
            return kCgroupFsErrInval;
        }
        const CgroupStatus st = CgroupTableSetCpuWeight(table, cgroup_id, static_cast<u32>(weight_u64));
        return (st == CgroupStatus::Ok) ? static_cast<i64>(data_len) : CgroupStatusToErrno(st);
    }

    case CgroupFsControlFile::MemoryMax:
    case CgroupFsControlFile::MemoryHigh:
    {
        if (!NextToken(data, data_len, &cursor, &tok1, &tok1_len) || HasRemainingToken(data, data_len, cursor))
        {
            return kCgroupFsErrInval;
        }
        u64 limit = kCgroupUnlimitedMemory;
        if (!SliceEq(tok1, tok1_len, "max"))
        {
            i64 err = 0;
            if (!ParseStrictU64(tok1, tok1_len, kCgroupUnlimitedMemory - 1ULL, &limit, &err))
            {
                return err;
            }
        }
        const CgroupNode& node = table->nodes[cgroup_id];
        const u64 new_high = (cf == CgroupFsControlFile::MemoryHigh) ? limit : node.memory_high;
        const u64 new_max = (cf == CgroupFsControlFile::MemoryMax) ? limit : node.memory_max;
        const CgroupStatus st = CgroupTableSetMemoryLimits(table, cgroup_id, new_high, new_max);
        return (st == CgroupStatus::Ok) ? static_cast<i64>(data_len) : CgroupStatusToErrno(st);
    }

    case CgroupFsControlFile::PidsMax:
    {
        if (!NextToken(data, data_len, &cursor, &tok1, &tok1_len) || HasRemainingToken(data, data_len, cursor))
        {
            return kCgroupFsErrInval;
        }
        u32 limit = kCgroupUnlimitedPids;
        if (!SliceEq(tok1, tok1_len, "max"))
        {
            u64 parsed = 0u;
            i64 err = 0;
            if (!ParseStrictU64(tok1, tok1_len, static_cast<u64>(kCgroupUnlimitedPids - 1u), &parsed, &err))
            {
                return err;
            }
            limit = static_cast<u32>(parsed);
        }
        const CgroupStatus st = CgroupTableSetPidsMax(table, cgroup_id, limit);
        return (st == CgroupStatus::Ok) ? static_cast<i64>(data_len) : CgroupStatusToErrno(st);
    }

    case CgroupFsControlFile::CgroupControllers:
    case CgroupFsControlFile::CgroupStat:
    case CgroupFsControlFile::CpuStat:
    case CgroupFsControlFile::MemoryCurrent:
    case CgroupFsControlFile::PidsCurrent:
        return kCgroupFsErrAcces;

    case CgroupFsControlFile::None:
        break;
    }

    return kCgroupFsErrInval;
}

// ===========================================================================
// Unlocked Table-Level Operations
// ===========================================================================

i64 ReadOnTable(const CgroupTable* table, const char* path, u64 offset, char* out_buf, usize buf_len)
{
    if (out_buf == nullptr && buf_len > 0u)
    {
        return kCgroupFsErrInval;
    }

    CgroupFsResolvedPath resolved{};
    const i64 rc = ResolvePathOnTable(table, path, &resolved);
    if (rc != 0)
    {
        return rc;
    }
    if (resolved.type == CgroupFsNodeType::Directory)
    {
        return kCgroupFsErrIsDir;
    }
    if (buf_len == 0u)
    {
        return 0;
    }

    SliceWriter writer{out_buf, buf_len, offset, 0u, 0u};
    SerializeControlFile(table, resolved.cgroup_id, resolved.control_file, writer);
    return static_cast<i64>(writer.written);
}

i64 WriteOnTable(CgroupTable* table, const char* path, const char* data, usize data_len)
{
    CgroupFsResolvedPath resolved{};
    const i64 rc = ResolvePathOnTable(table, path, &resolved);
    if (rc != 0)
    {
        return rc;
    }
    if (resolved.type == CgroupFsNodeType::Directory)
    {
        return kCgroupFsErrIsDir;
    }
    return WriteControlFileOnTable(table, resolved.cgroup_id, resolved.control_file, data, data_len);
}

i64 MkdirOnTable(CgroupTable* table, const char* path, u32* out_id)
{
    if (table == nullptr || !table->initialized || path == nullptr)
    {
        return kCgroupFsErrInval;
    }
    if (out_id != nullptr)
    {
        *out_id = kCgroupInvalidId;
    }

    usize len = 0u;
    const i64 syn_rc = ValidatePathSyntax(path, &len);
    if (syn_rc != 0)
    {
        return syn_rc;
    }
    if (len == 0u || (len == 1u && path[0] == '/'))
    {
        return kCgroupFsErrExist; // root already exists
    }

    usize start = (path[0] == '/') ? 1u : 0u;
    usize end = len;
    if (end > start && path[end - 1u] == '/')
    {
        --end; // strip single trailing slash
    }
    if (start >= end)
    {
        return kCgroupFsErrExist;
    }

    // Locate the last '/' separating parent directory from leaf name.
    usize last_slash = end;
    for (usize i = start; i < end; ++i)
    {
        if (path[i] == '/')
        {
            last_slash = i;
        }
    }

    u32 parent_id = kCgroupRootId;
    usize leaf_start = start;
    if (last_slash != end)
    {
        char parent_buf[kCgroupFsMaxPath];
        const usize parent_len = last_slash - start;
        for (usize i = 0u; i < parent_len; ++i)
        {
            parent_buf[i] = path[start + i];
        }
        parent_buf[parent_len] = '\0';

        CgroupFsResolvedPath parent_res{};
        const i64 p_rc = ResolvePathOnTable(table, parent_buf, &parent_res);
        if (p_rc != 0)
        {
            return p_rc;
        }
        if (parent_res.type != CgroupFsNodeType::Directory)
        {
            return kCgroupFsErrNotDir;
        }
        parent_id = parent_res.cgroup_id;
        leaf_start = last_slash + 1u;
    }

    const usize leaf_len = end - leaf_start;
    if (leaf_len == 0u || leaf_len >= static_cast<usize>(kCgroupNameMax))
    {
        return kCgroupFsErrInval;
    }

    char leaf[kCgroupNameMax];
    for (usize i = 0u; i < leaf_len; ++i)
    {
        leaf[i] = path[leaf_start + i];
    }
    leaf[leaf_len] = '\0';

    if (MatchControlFileName(leaf) != CgroupFsControlFile::None)
    {
        return kCgroupFsErrExist; // cannot shadow a built-in control file
    }

    u32 new_id = kCgroupInvalidId;
    const CgroupStatus st = CgroupTableCreate(table, parent_id, leaf, &new_id);
    if (st != CgroupStatus::Ok)
    {
        return CgroupStatusToErrno(st);
    }

    SetSubtreeMask(table, new_id, 0u);
    if (out_id != nullptr)
    {
        *out_id = new_id;
    }
    return 0;
}

i64 RmdirOnTable(CgroupTable* table, const char* path)
{
    if (table == nullptr || !table->initialized || path == nullptr)
    {
        return kCgroupFsErrInval;
    }

    CgroupFsResolvedPath resolved{};
    const i64 rc = ResolvePathOnTable(table, path, &resolved);
    if (rc != 0)
    {
        return rc;
    }
    if (resolved.type != CgroupFsNodeType::Directory)
    {
        return kCgroupFsErrNotDir;
    }

    const CgroupStatus st = CgroupTableDestroy(table, resolved.cgroup_id);
    if (st != CgroupStatus::Ok)
    {
        return CgroupStatusToErrno(st);
    }
    SetSubtreeMask(table, resolved.cgroup_id, 0u);
    return 0;
}

i64 ListDirOnTable(const CgroupTable* table, const char* path, CgroupFsDirEntry* out_entries, u32 max_entries,
                   u32* out_total)
{
    if (out_entries == nullptr && max_entries > 0u)
    {
        return kCgroupFsErrInval;
    }

    CgroupFsResolvedPath resolved{};
    const i64 rc = ResolvePathOnTable(table, path, &resolved);
    if (rc != 0)
    {
        return rc;
    }
    if (resolved.type != CgroupFsNodeType::Directory)
    {
        return kCgroupFsErrNotDir;
    }

    u32 total = 0u;
    u32 written = 0u;

    const u8 available_ctrls = GetAvailableControllers(table, resolved.cgroup_id);
    for (u32 i = 0u; i < kCgroupFsControlFileCount; ++i)
    {
        if (!IsControlFileEnabled(available_ctrls, kControlFiles[i].id))
        {
            continue;
        }
        if (written < max_entries)
        {
            CgroupFsDirEntry& ent = out_entries[written];
            ent = CgroupFsDirEntry{};
            CopyNameBounded(ent.name, kControlFiles[i].name);
            ent.type = CgroupFsNodeType::File;
            ent.mode = kControlFiles[i].writable ? kCgroupFsModeRwFile : kCgroupFsModeRoFile;
            ent.cgroup_id = resolved.cgroup_id;
            ++written;
        }
        ++total;
    }

    for (u32 i = 1u; i < kCgroupMaxNodes; ++i)
    {
        if (table->nodes[i].in_use && table->nodes[i].parent_id == resolved.cgroup_id)
        {
            if (written < max_entries)
            {
                CgroupFsDirEntry& ent = out_entries[written];
                ent = CgroupFsDirEntry{};
                CopyNameBounded(ent.name, table->nodes[i].name);
                ent.type = CgroupFsNodeType::Directory;
                ent.mode = kCgroupFsModeDir;
                ent.cgroup_id = i;
                ++written;
            }
            ++total;
        }
    }

    if (out_total != nullptr)
    {
        *out_total = total;
    }
    return static_cast<i64>(written);
}

i64 StatOnTable(const CgroupTable* table, const char* path, CgroupFsStatInfo* out_stat)
{
    if (out_stat == nullptr)
    {
        return kCgroupFsErrInval;
    }

    CgroupFsResolvedPath resolved{};
    const i64 rc = ResolvePathOnTable(table, path, &resolved);
    if (rc != 0)
    {
        return rc;
    }

    *out_stat = CgroupFsStatInfo{};
    out_stat->type = resolved.type;
    out_stat->control_file = resolved.control_file;
    out_stat->cgroup_id = resolved.cgroup_id;

    if (resolved.type == CgroupFsNodeType::Directory)
    {
        const u8 available_ctrls = GetAvailableControllers(table, resolved.cgroup_id);
        u32 visible_files = 0u;
        for (u32 i = 0u; i < kCgroupFsControlFileCount; ++i)
        {
            if (IsControlFileEnabled(available_ctrls, kControlFiles[i].id))
            {
                ++visible_files;
            }
        }
        out_stat->mode = kCgroupFsModeDir;
        out_stat->size = visible_files + table->nodes[resolved.cgroup_id].child_count;
        out_stat->writable = true;
    }
    else
    {
        const ControlFileSpec* spec = FindControlFileSpec(resolved.control_file);
        const bool writable = (spec != nullptr && spec->writable);
        out_stat->mode = writable ? kCgroupFsModeRwFile : kCgroupFsModeRoFile;
        out_stat->writable = writable;

        SliceWriter counter{nullptr, 0u, 0u, 0u, 0u};
        SerializeControlFile(table, resolved.cgroup_id, resolved.control_file, counter);
        out_stat->size = (counter.total > static_cast<u64>(kMaxU32)) ? kMaxU32 : static_cast<u32>(counter.total);
    }

    return 0;
}

// ===========================================================================
// Self-Test Logging Helpers (NEVER called while holding any lock)
// ===========================================================================

void EmitCgroupFsSelftestFail(const char* step)
{
    arch::SerialWrite("[cgroup-fs-selftest] FAIL (");
    arch::SerialWrite(step);
    arch::SerialWrite(")\n");
    KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, 0x2105u);
}

void EmitCgroupFsSelftestPass(const char* detail)
{
    arch::SerialWrite("[cgroup-fs-selftest] PASS (");
    arch::SerialWrite(detail);
    arch::SerialWrite(")\n");
}

bool SelfTestReadEquals(CgroupTable* table, const char* path, const char* expected)
{
    char buf[128];
    const i64 n = CgroupFsRead(table, path, 0u, buf, sizeof(buf) - 1u);
    if (n < 0)
    {
        return false;
    }
    buf[static_cast<usize>(n)] = '\0';
    return StrEq(buf, expected);
}

usize StrLenC(const char* s)
{
    usize n = 0u;
    while (s[n] != '\0')
    {
        ++n;
    }
    return n;
}

} // namespace

// ===========================================================================
// Public Virtual cgroup v2 Filesystem API
// ===========================================================================

void CgroupFsInit()
{
    (void)CgroupWithDefaultTableLocked(
        [](CgroupTable* default_table, void*) -> i64
        {
            // EnsureGlobalInitLocked() already initialized `default_table` if
            // needed; prime its sidecar entry without disturbing existing nodes.
            (void)GetSubtreeMask(default_table, kCgroupRootId);
            return 0;
        },
        nullptr);
}

void CgroupFsResetMetadata(const CgroupTable* table)
{
    const CgroupTable* key = (table != nullptr) ? table : CgroupDefaultTableIdentity();
    CgroupFsLockGuard guard(g_sidecar_lock);
    for (u32 i = 0u; i < kMaxSidecarTables; ++i)
    {
        if (g_subtree_sidecars[i].in_use && g_subtree_sidecars[i].table_ptr == key)
        {
            g_subtree_sidecars[i] = SubtreeCtrlSidecar{};
        }
    }
}

i64 CgroupFsResolvePath(CgroupTable* table, const char* path, CgroupFsResolvedPath* out)
{
    if (table == nullptr)
    {
        struct Ctx
        {
            const char* path;
            CgroupFsResolvedPath* out;
        } ctx{path, out};
        return CgroupWithDefaultTableLocked(
            [](CgroupTable* t, void* raw) -> i64
            {
                const auto* c = static_cast<const Ctx*>(raw);
                return ResolvePathOnTable(t, c->path, c->out);
            },
            &ctx);
    }
    return ResolvePathOnTable(table, path, out);
}

i64 CgroupFsRead(CgroupTable* table, const char* path, u64 offset, char* out_buf, usize buf_len)
{
    if (table == nullptr)
    {
        struct Ctx
        {
            const char* path;
            u64 offset;
            char* out_buf;
            usize buf_len;
        } ctx{path, offset, out_buf, buf_len};
        return CgroupWithDefaultTableLocked(
            [](CgroupTable* t, void* raw) -> i64
            {
                const auto* c = static_cast<const Ctx*>(raw);
                return ReadOnTable(t, c->path, c->offset, c->out_buf, c->buf_len);
            },
            &ctx);
    }
    return ReadOnTable(table, path, offset, out_buf, buf_len);
}

i64 CgroupFsWrite(CgroupTable* table, const char* path, const char* data, usize data_len)
{
    if (table == nullptr)
    {
        struct Ctx
        {
            const char* path;
            const char* data;
            usize data_len;
        } ctx{path, data, data_len};
        return CgroupWithDefaultTableLocked(
            [](CgroupTable* t, void* raw) -> i64
            {
                const auto* c = static_cast<const Ctx*>(raw);
                return WriteOnTable(t, c->path, c->data, c->data_len);
            },
            &ctx);
    }
    return WriteOnTable(table, path, data, data_len);
}

i64 CgroupFsMkdir(CgroupTable* table, const char* path, u32* out_id)
{
    if (table == nullptr)
    {
        struct Ctx
        {
            const char* path;
            u32* out_id;
        } ctx{path, out_id};
        return CgroupWithDefaultTableLocked(
            [](CgroupTable* t, void* raw) -> i64
            {
                const auto* c = static_cast<const Ctx*>(raw);
                return MkdirOnTable(t, c->path, c->out_id);
            },
            &ctx);
    }
    return MkdirOnTable(table, path, out_id);
}

i64 CgroupFsRmdir(CgroupTable* table, const char* path)
{
    if (table == nullptr)
    {
        struct Ctx
        {
            const char* path;
        } ctx{path};
        return CgroupWithDefaultTableLocked(
            [](CgroupTable* t, void* raw) -> i64
            {
                const auto* c = static_cast<const Ctx*>(raw);
                return RmdirOnTable(t, c->path);
            },
            &ctx);
    }
    return RmdirOnTable(table, path);
}

i64 CgroupFsListDir(CgroupTable* table, const char* path, CgroupFsDirEntry* out_entries, u32 max_entries,
                    u32* out_total)
{
    if (table == nullptr)
    {
        struct Ctx
        {
            const char* path;
            CgroupFsDirEntry* out_entries;
            u32 max_entries;
            u32* out_total;
        } ctx{path, out_entries, max_entries, out_total};
        return CgroupWithDefaultTableLocked(
            [](CgroupTable* t, void* raw) -> i64
            {
                const auto* c = static_cast<const Ctx*>(raw);
                return ListDirOnTable(t, c->path, c->out_entries, c->max_entries, c->out_total);
            },
            &ctx);
    }
    return ListDirOnTable(table, path, out_entries, max_entries, out_total);
}

i64 CgroupFsStat(CgroupTable* table, const char* path, CgroupFsStatInfo* out_stat)
{
    if (table == nullptr)
    {
        struct Ctx
        {
            const char* path;
            CgroupFsStatInfo* out_stat;
        } ctx{path, out_stat};
        return CgroupWithDefaultTableLocked(
            [](CgroupTable* t, void* raw) -> i64
            {
                const auto* c = static_cast<const Ctx*>(raw);
                return StatOnTable(t, c->path, c->out_stat);
            },
            &ctx);
    }
    return StatOnTable(table, path, out_stat);
}

// ===========================================================================
// Linux RT Scheduler Syscall Policy Adapter
// ===========================================================================

i64 LinuxSchedGetPriorityMin(i32 policy)
{
    switch (policy)
    {
    case kLinuxSchedOther:
    case kLinuxSchedBatch:
    case kLinuxSchedIdle:
        return 0;
    case kLinuxSchedFifo:
    case kLinuxSchedRr:
        return static_cast<i64>(sched::rt::kRtMinPriority);
    default:
        return kCgroupFsErrInval;
    }
}

i64 LinuxSchedGetPriorityMax(i32 policy)
{
    switch (policy)
    {
    case kLinuxSchedOther:
    case kLinuxSchedBatch:
    case kLinuxSchedIdle:
        return 0;
    case kLinuxSchedFifo:
    case kLinuxSchedRr:
        return static_cast<i64>(sched::rt::kRtMaxPriority);
    default:
        return kCgroupFsErrInval;
    }
}

i64 LinuxSchedSetScheduler(sched::rt::RtRunqueueState* rq, u32 task_id, i32 policy, i32 priority,
                           bool caller_has_nice_cap, u32 rr_quantum_ticks)
{
    using namespace duetos::sched::rt;

    if (rq == nullptr || !rq->initialized || task_id == 0u)
    {
        return kCgroupFsErrInval;
    }

    switch (policy)
    {
    case kLinuxSchedOther:
    case kLinuxSchedBatch:
    case kLinuxSchedIdle:
    {
        if (priority != 0)
        {
            return kCgroupFsErrInval;
        }
        // Lowering (or keeping) a task at SCHED_OTHER/BATCH/IDLE is always
        // permitted without CAP_SYS_NICE; remove any active RT runqueue entry.
        RtTaskSnapshot existing{};
        if (RtGetTaskSnapshot(rq, task_id, &existing))
        {
            const RtStatus st = RtDequeue(rq, task_id);
            if (st != RtStatus::Ok && st != RtStatus::NotFound)
            {
                return kCgroupFsErrInval;
            }
        }
        return 0;
    }

    case kLinuxSchedFifo:
    case kLinuxSchedRr:
    {
        if (priority < static_cast<i32>(kRtMinPriority) || priority > static_cast<i32>(kRtMaxPriority))
        {
            return kCgroupFsErrInval;
        }
        const RtClass target_class = (policy == kLinuxSchedFifo) ? RtClass::Fifo : RtClass::Rr;
        if (target_class == RtClass::Rr && rr_quantum_ticks == 0u)
        {
            return kCgroupFsErrInval;
        }
        if (!caller_has_nice_cap)
        {
            return kCgroupFsErrPerm;
        }

        RtTaskSnapshot existing{};
        const bool was_queued = RtGetTaskSnapshot(rq, task_id, &existing);
        if (was_queued)
        {
            const RtStatus dq_st = RtDequeue(rq, task_id);
            if (dq_st != RtStatus::Ok)
            {
                return kCgroupFsErrInval;
            }
        }

        const u8 prio_u8 = static_cast<u8>(priority);
        const RtStatus enq_st = RtEnqueue(rq, task_id, target_class, prio_u8, rr_quantum_ticks);
        if (enq_st != RtStatus::Ok)
        {
            if (was_queued)
            {
                (void)RtEnqueue(rq, task_id, existing.sched_class, existing.priority, existing.rr_quantum_ticks);
            }
            if (enq_st == RtStatus::QueueFull)
            {
                return kCgroupFsErrAgain;
            }
            return kCgroupFsErrInval;
        }
        return 0;
    }

    default:
        return kCgroupFsErrInval;
    }
}

i64 LinuxSchedGetScheduler(const sched::rt::RtRunqueueState* rq, u32 task_id)
{
    using namespace duetos::sched::rt;

    if (rq == nullptr || !rq->initialized || task_id == 0u)
    {
        return kCgroupFsErrInval;
    }

    RtTaskSnapshot snap{};
    if (!RtGetTaskSnapshot(rq, task_id, &snap))
    {
        return kLinuxSchedOther;
    }
    if (snap.sched_class == RtClass::Fifo)
    {
        return kLinuxSchedFifo;
    }
    if (snap.sched_class == RtClass::Rr)
    {
        return kLinuxSchedRr;
    }
    return kLinuxSchedOther;
}

i64 LinuxSchedSetParam(sched::rt::RtRunqueueState* rq, u32 task_id, i32 priority, bool caller_has_nice_cap)
{
    using namespace duetos::sched::rt;

    if (rq == nullptr || !rq->initialized || task_id == 0u)
    {
        return kCgroupFsErrInval;
    }

    RtTaskSnapshot snap{};
    if (!RtGetTaskSnapshot(rq, task_id, &snap))
    {
        return (priority == 0) ? 0 : kCgroupFsErrInval;
    }

    if (priority < static_cast<i32>(kRtMinPriority) || priority > static_cast<i32>(kRtMaxPriority))
    {
        return kCgroupFsErrInval;
    }
    if (!caller_has_nice_cap)
    {
        return kCgroupFsErrPerm;
    }

    const i32 policy = (snap.sched_class == RtClass::Fifo) ? kLinuxSchedFifo : kLinuxSchedRr;
    return LinuxSchedSetScheduler(rq, task_id, policy, priority, caller_has_nice_cap, snap.rr_quantum_ticks);
}

i64 LinuxSchedGetParam(const sched::rt::RtRunqueueState* rq, u32 task_id, i32* out_priority)
{
    using namespace duetos::sched::rt;

    if (rq == nullptr || !rq->initialized || task_id == 0u || out_priority == nullptr)
    {
        return kCgroupFsErrInval;
    }

    RtTaskSnapshot snap{};
    if (!RtGetTaskSnapshot(rq, task_id, &snap))
    {
        *out_priority = 0;
        return 0;
    }
    *out_priority = static_cast<i32>(snap.priority);
    return 0;
}

i64 LinuxSchedRrGetInterval(const sched::rt::RtRunqueueState* rq, u32 task_id, u64* out_ns, u64 tick_ns)
{
    using namespace duetos::sched::rt;

    if (rq == nullptr || !rq->initialized || task_id == 0u || out_ns == nullptr || tick_ns == 0u)
    {
        return kCgroupFsErrInval;
    }

    RtTaskSnapshot snap{};
    if (!RtGetTaskSnapshot(rq, task_id, &snap))
    {
        const u64 default_ticks = static_cast<u64>(kRtDefaultRrQuantumTicks);
        if (default_ticks > (kMaxU64 / tick_ns))
        {
            return kCgroupFsErrRange;
        }
        *out_ns = default_ticks * tick_ns;
        return 0;
    }

    if (snap.sched_class == RtClass::Fifo)
    {
        *out_ns = 0ULL;
        return 0;
    }

    const u64 ticks = static_cast<u64>(snap.rr_quantum_ticks);
    if (ticks > (kMaxU64 / tick_ns))
    {
        return kCgroupFsErrRange;
    }
    *out_ns = ticks * tick_ns;
    return 0;
}

i64 RtPolicyAdapter::SetScheduler(u32 task_id, i32 policy, i32 priority, bool caller_has_nice_cap,
                                  u32 rr_quantum_ticks) const
{
    return LinuxSchedSetScheduler(m_rq, task_id, policy, priority, caller_has_nice_cap, rr_quantum_ticks);
}

i64 RtPolicyAdapter::GetScheduler(u32 task_id) const
{
    return LinuxSchedGetScheduler(m_rq, task_id);
}

i64 RtPolicyAdapter::SetParam(u32 task_id, i32 priority, bool caller_has_nice_cap) const
{
    return LinuxSchedSetParam(m_rq, task_id, priority, caller_has_nice_cap);
}

i64 RtPolicyAdapter::GetParam(u32 task_id, i32* out_priority) const
{
    return LinuxSchedGetParam(m_rq, task_id, out_priority);
}

i64 RtPolicyAdapter::GetPriorityMin(i32 policy) const
{
    return LinuxSchedGetPriorityMin(policy);
}

i64 RtPolicyAdapter::GetPriorityMax(i32 policy) const
{
    return LinuxSchedGetPriorityMax(policy);
}

i64 RtPolicyAdapter::RrGetInterval(u32 task_id, u64* out_ns) const
{
    return LinuxSchedRrGetInterval(m_rq, task_id, out_ns, m_tick_ns);
}

// ===========================================================================
// Wave 21 Track 5 Boot & Host Self-Test
// ===========================================================================

void CgroupFsSelfTest()
{
    CgroupTableInit(&g_selftest_fs_table);
    CgroupFsResetMetadata(&g_selftest_fs_table);

    // 1. Directory hierarchy, path traversal rejection, stat, and listdir.
    u32 app_id = kCgroupInvalidId;
    u32 worker_id = kCgroupInvalidId;
    if (CgroupFsMkdir(&g_selftest_fs_table, "/app", &app_id) != 0 ||
        CgroupFsMkdir(&g_selftest_fs_table, "/app/worker", &worker_id) != 0 ||
        CgroupFsMkdir(&g_selftest_fs_table, "/app", nullptr) != kCgroupFsErrExist ||
        CgroupFsMkdir(&g_selftest_fs_table, "/app/../escape", nullptr) != kCgroupFsErrInval ||
        CgroupFsMkdir(&g_selftest_fs_table, "/app/cpu.max", nullptr) != kCgroupFsErrExist)
    {
        EmitCgroupFsSelftestFail("fs-mkdir-guards");
        return;
    }

    CgroupFsStatInfo st_info{};
    if (CgroupFsStat(&g_selftest_fs_table, "/app", &st_info) != 0 || st_info.type != CgroupFsNodeType::Directory ||
        st_info.cgroup_id != app_id || st_info.mode != kCgroupFsModeDir)
    {
        EmitCgroupFsSelftestFail("fs-stat-dir");
        return;
    }

    u32 total_entries = 0u;
    const i64 listed =
        CgroupFsListDir(&g_selftest_fs_table, "/app", g_selftest_dir_entries, kCgroupFsMaxDirEntries, &total_entries);
    if (listed != static_cast<i64>(kCgroupFsControlFileCount + 1u) || total_entries != kCgroupFsControlFileCount + 1u)
    {
        EmitCgroupFsSelftestFail("fs-listdir");
        return;
    }

    // 2. Control-file read/write, strict parsing, RO enforcement, PID migration.
    const char* sc_val = "+cpu +memory +pids\n";
    if (CgroupFsWrite(&g_selftest_fs_table, "/app/cgroup.subtree_control", sc_val, StrLenC(sc_val)) !=
            static_cast<i64>(StrLenC(sc_val)) ||
        !SelfTestReadEquals(&g_selftest_fs_table, "/app/cgroup.subtree_control", "cpu memory pids\n") ||
        !SelfTestReadEquals(&g_selftest_fs_table, "/app/cgroup.controllers", "cpu memory pids\n") ||
        CgroupFsWrite(&g_selftest_fs_table, "/app/cgroup.controllers", "cpu\n", 4u) != kCgroupFsErrAcces)
    {
        EmitCgroupFsSelftestFail("fs-subtree-controllers");
        return;
    }

    const char* cpu_quota = "50000 100000\n";
    const char* cpu_weight = "250\n";
    const char* mem_high = "4096\n";
    const char* mem_max = "8192\n";
    const char* pids_max = "4\n";
    if (CgroupFsWrite(&g_selftest_fs_table, "/app/cpu.max", cpu_quota, StrLenC(cpu_quota)) !=
            static_cast<i64>(StrLenC(cpu_quota)) ||
        !SelfTestReadEquals(&g_selftest_fs_table, "/app/cpu.max", "50000 100000\n") ||
        CgroupFsWrite(&g_selftest_fs_table, "/app/cpu.max", "-1 100000\n", 10u) != kCgroupFsErrInval ||
        CgroupFsWrite(&g_selftest_fs_table, "/app/cpu.max", "50000 100000 junk\n", 18u) != kCgroupFsErrInval ||
        CgroupFsWrite(&g_selftest_fs_table, "/app/cpu.weight", cpu_weight, StrLenC(cpu_weight)) !=
            static_cast<i64>(StrLenC(cpu_weight)) ||
        !SelfTestReadEquals(&g_selftest_fs_table, "/app/cpu.weight", "250\n") ||
        CgroupFsWrite(&g_selftest_fs_table, "/app/cpu.weight", "0\n", 2u) != kCgroupFsErrInval ||
        CgroupFsWrite(&g_selftest_fs_table, "/app/memory.high", mem_high, StrLenC(mem_high)) !=
            static_cast<i64>(StrLenC(mem_high)) ||
        CgroupFsWrite(&g_selftest_fs_table, "/app/memory.max", mem_max, StrLenC(mem_max)) !=
            static_cast<i64>(StrLenC(mem_max)) ||
        CgroupFsWrite(&g_selftest_fs_table, "/app/memory.current", "128\n", 4u) != kCgroupFsErrAcces ||
        CgroupFsWrite(&g_selftest_fs_table, "/app/pids.max", pids_max, StrLenC(pids_max)) !=
            static_cast<i64>(StrLenC(pids_max)) ||
        CgroupFsWrite(&g_selftest_fs_table, "/app/pids.current", "1\n", 2u) != kCgroupFsErrAcces)
    {
        EmitCgroupFsSelftestFail("fs-control-files");
        return;
    }

    if (CgroupFsWrite(&g_selftest_fs_table, "/app/cgroup.procs", "42\n", 3u) != 3 ||
        !SelfTestReadEquals(&g_selftest_fs_table, "/app/cgroup.procs", "42\n") ||
        CgroupFsWrite(&g_selftest_fs_table, "/app/worker/cgroup.procs", "42\n", 3u) != 3 ||
        !SelfTestReadEquals(&g_selftest_fs_table, "/app/cgroup.procs", "") ||
        !SelfTestReadEquals(&g_selftest_fs_table, "/app/worker/cgroup.procs", "42\n") ||
        !SelfTestReadEquals(&g_selftest_fs_table, "/app/pids.current", "1\n"))
    {
        EmitCgroupFsSelftestFail("fs-procs-migrate");
        return;
    }

    if (CgroupFsRmdir(&g_selftest_fs_table, "/app/worker") != kCgroupFsErrNotEmpty ||
        CgroupTableDetachPid(&g_selftest_fs_table, 42u) != CgroupStatus::Ok ||
        CgroupFsRmdir(&g_selftest_fs_table, "/app/worker") != 0 || CgroupFsRmdir(&g_selftest_fs_table, "/app") != 0 ||
        CgroupFsRmdir(&g_selftest_fs_table, "/") != kCgroupFsErrBusy)
    {
        EmitCgroupFsSelftestFail("fs-rmdir");
        return;
    }

    // 3. Linux RT scheduler syscall adapter.
    sched::rt::RtRunqueueInit(&g_selftest_fs_rt_rq, 0u);
    const RtPolicyAdapter adapter(&g_selftest_fs_rt_rq);

    if (adapter.GetPriorityMin(kLinuxSchedFifo) != 1 || adapter.GetPriorityMax(kLinuxSchedFifo) != 99 ||
        adapter.GetPriorityMin(kLinuxSchedOther) != 0 || adapter.GetPriorityMax(kLinuxSchedOther) != 0 ||
        adapter.GetPriorityMin(99) != kCgroupFsErrInval)
    {
        EmitCgroupFsSelftestFail("rt-prio-bounds");
        return;
    }

    if (adapter.SetScheduler(77u, kLinuxSchedFifo, 50, false) != kCgroupFsErrPerm ||
        adapter.SetScheduler(77u, kLinuxSchedFifo, 0, true) != kCgroupFsErrInval ||
        adapter.SetScheduler(77u, kLinuxSchedRr, 100, true) != kCgroupFsErrInval)
    {
        EmitCgroupFsSelftestFail("rt-cap-and-range");
        return;
    }

    i32 observed_prio = -1;
    u64 rr_ns = 0u;
    if (adapter.SetScheduler(77u, kLinuxSchedRr, 60, true, 5u) != 0 || adapter.GetScheduler(77u) != kLinuxSchedRr ||
        adapter.GetParam(77u, &observed_prio) != 0 || observed_prio != 60 || adapter.RrGetInterval(77u, &rr_ns) != 0 ||
        rr_ns != 5ULL * kLinuxDefaultTickNs)
    {
        EmitCgroupFsSelftestFail("rt-rr-set-get");
        return;
    }

    // Unprivileged lowering back to SCHED_OTHER dequeues from RT runqueue.
    if (adapter.SetScheduler(77u, kLinuxSchedOther, 0, false) != 0 || adapter.GetScheduler(77u) != kLinuxSchedOther ||
        adapter.GetParam(77u, &observed_prio) != 0 || observed_prio != 0 || g_selftest_fs_rt_rq.queued_count != 0u)
    {
        EmitCgroupFsSelftestFail("rt-lower-to-other");
        return;
    }

    EmitCgroupFsSelftestPass("cgroup-fs+control-files+linux-rt-sched");
}

} // namespace duetos::proc::cgroup
