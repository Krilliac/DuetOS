#include "subsystems/linux/cgroup_linux.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "mm/address_space.h"
#include "proc/cgroup.h"
#include "proc/cgroup_fs.h"
#include "proc/process.h"
#include "sched/sched.h"

#if defined(DUETOS_HOSTED_TEST) || defined(DUETOS_HOST_TEST)
#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#endif
#else
#include "sync/spinlock.h"
#endif

namespace duetos::subsystems::linux
{

namespace
{

// Canonical Linux negative errno constants (x86_64 ABI).
inline constexpr i64 kErrNoEnt = -2;
inline constexpr i64 kErrSrch = -3;
inline constexpr i64 kErrBadf = -9;
inline constexpr i64 kErrAgain = -11;
inline constexpr i64 kErrNoMem = -12;
inline constexpr i64 kErrAcces = -13;
inline constexpr i64 kErrFault = -14;
inline constexpr i64 kErrExist = -17;
inline constexpr i64 kErrNotDir = -20;
inline constexpr i64 kErrIsDir = -21;
inline constexpr i64 kErrInval = -22;
inline constexpr i64 kErrNFile = -23;
inline constexpr i64 kErrMFile = -24;
inline constexpr i64 kErrNoSpc = -28;
inline constexpr i64 kErrRange = -34;
inline constexpr i64 kErrNameTooLong = -36;

// Linux open(2) flag bits (x86_64 ABI, matching syscall_file.cpp).
inline constexpr u64 kOAccMode = 0x3ULL;
inline constexpr u64 kORdOnly = 0x0ULL;
inline constexpr u64 kOWrOnly = 0x1ULL;
inline constexpr u64 kORdWr = 0x2ULL;
inline constexpr u64 kOCreat = 0x40ULL;
inline constexpr u64 kOExcl = 0x80ULL;
inline constexpr u64 kOTrunc = 0x200ULL;
inline constexpr u64 kODirectory = 0x10000ULL;
inline constexpr u64 kOCloexec = 0x80000ULL;

// Linux x86_64 stat / dirent64 constants.
inline constexpr u32 kStatModeDir = 0x4000u; // S_IFDIR
inline constexpr u32 kStatModeReg = 0x8000u; // S_IFREG
inline constexpr u8 kDtDir = 4u;
inline constexpr u8 kDtReg = 8u;
inline constexpr u64 kCgroupDevId = static_cast<u64>(kLinuxFdBackingCgroup);
inline constexpr u64 kCgroupDirInoBase = 0x10000ULL;
inline constexpr u64 kCgroupFileInoBase = 0x20000ULL;
inline constexpr u64 kCgroupMaxReadChunk = 4096ULL;
inline constexpr u64 kMaxPidU32 = 0xFFFFFFFFULL;

inline constexpr char kCgroupMountPrefix[] = "/sys/fs/cgroup";
inline constexpr usize kCgroupMountPrefixLen = sizeof(kCgroupMountPrefix) - 1u;

#if defined(DUETOS_HOSTED_TEST) || defined(DUETOS_HOST_TEST)
struct CgroupLinuxSpinLock
{
#if defined(_MSC_VER) && !defined(__clang__)
    volatile long state;
#else
    u32 state;
#endif
};

constinit CgroupLinuxSpinLock g_getdents_lock = {};
constinit CgroupLinuxSpinLock g_ext_lock = {};
constinit CgroupLinuxSpinLock g_tree_lock = {};

class CgroupLinuxLockGuard
{
  public:
    explicit CgroupLinuxLockGuard(CgroupLinuxSpinLock& lock) : m_lock(lock)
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

    ~CgroupLinuxLockGuard()
    {
#if defined(_MSC_VER) && !defined(__clang__)
        _InterlockedExchange(&m_lock.state, 0L);
#else
        __atomic_store_n(&m_lock.state, 0u, __ATOMIC_RELEASE);
#endif
    }

    CgroupLinuxLockGuard(const CgroupLinuxLockGuard&) = delete;
    CgroupLinuxLockGuard& operator=(const CgroupLinuxLockGuard&) = delete;

  private:
    CgroupLinuxSpinLock& m_lock;
};
#else
constinit sync::SpinLock g_getdents_lock = {};
constinit sync::SpinLock g_ext_lock = {};
constinit sync::SpinLock g_tree_lock = {};
using CgroupLinuxLockGuard = sync::SpinLockGuard;
#endif

// g_tree_lock makes "which cgroup owns table slot n" and "whose sidecar state
// is in g_ext_states[n]" change together. The sidecar (io.max rules, event
// counters) is keyed by slot number, and a removed cgroup's slot is the first
// one the next mkdir gets. Held by mkdir, by rmdir across the removal and the
// sidecar reset, and by an io.max write across its path lookup and the store.
// Taken first: the cgroup table lock and g_ext_lock nest inside it, never the
// other way round. Nothing under it sleeps or looks up a process.

// How many cgroups have left each table slot, under g_tree_lock. A slot number
// and a path both name the successor of a removed cgroup; with this count they
// name one cgroup, for a caller that has to drop the lock in between.
constinit u64 g_slot_removals[proc::cgroup::kCgroupMaxNodes] = {};

// Static BSS scratch buffers so kernel stack frames stay strictly < 2 KiB.
constinit proc::cgroup::CgroupFsDirEntry g_getdents_entries[proc::cgroup::kCgroupFsMaxDirEntries] = {};
constinit proc::cgroup::CgroupTable g_selftest_table = {};
constinit proc::cgroup::CgroupFsDirEntry g_selftest_dir_entries[proc::cgroup::kCgroupFsMaxDirEntries] = {};

enum class ExtControlFile : u8
{
    None = 0,
    MemoryEvents = 1,
    PidsEvents = 2,
    IoMax = 3,
};
static_assert(static_cast<u32>(ExtControlFile::IoMax) == kLinuxCgroupExtControlFileCount,
              "ExtControlFile kinds must stay dense 1..kLinuxCgroupExtControlFileCount (getdents64 enumerates them)");

inline constexpr u64 kIoWindowUs = 1000000ULL;

struct IoRuleWindow
{
    bool anchored;
    u64 window_start_us;
    u64 window_gen;
    u64 read_bytes;
    u64 write_bytes;
    u64 read_iops;
    u64 write_iops;
};

static_assert(proc::cgroup::kCgroupMaxDepth + 1u <= kLinuxCgroupIoReceiptCap,
              "LinuxCgroupIoChargeReceipt must hold an entire ancestor chain");

constinit u64 g_next_io_window_gen = 1ULL;

struct CgroupExtendedState
{
    LinuxCgroupMemoryEvents mem_events;
    LinuxCgroupPidsEvents pids_events;
    LinuxCgroupIoRule io_rules[kLinuxCgroupIoMaxRules];
    IoRuleWindow io_windows[kLinuxCgroupIoMaxRules];
};

constinit CgroupExtendedState g_ext_states[proc::cgroup::kCgroupMaxNodes] = {};

#if defined(DUETOS_HOSTED_TEST) || defined(DUETOS_HOST_TEST)
constinit void (*g_rmdir_midpoint_hook_for_test)() = nullptr;
#endif

// Number of active io.max rules across all cgroups. Mutated solely under
// g_ext_lock via RecountActiveIoRulesLocked; LinuxCgroupChargePidIo reads it
// lock-free (acquire) to fast-skip when no io.max rule is configured.
#if defined(_MSC_VER) && !defined(__clang__)
volatile long g_active_io_rules = 0;

u32 ActiveIoRulesLoad()
{
    return static_cast<u32>(_InterlockedCompareExchange(&g_active_io_rules, 0L, 0L));
}

void ActiveIoRulesStore(u32 value)
{
    (void)_InterlockedExchange(&g_active_io_rules, static_cast<long>(value));
}
#else
constinit u32 g_active_io_rules = 0u;

u32 ActiveIoRulesLoad()
{
    return __atomic_load_n(&g_active_io_rules, __ATOMIC_ACQUIRE);
}

void ActiveIoRulesStore(u32 value)
{
    __atomic_store_n(&g_active_io_rules, value, __ATOMIC_RELEASE);
}
#endif

void RecountActiveIoRulesLocked()
{
    u32 count = 0u;
    for (u32 n = 0u; n < proc::cgroup::kCgroupMaxNodes; ++n)
    {
        for (u32 r = 0u; r < kLinuxCgroupIoMaxRules; ++r)
        {
            if (g_ext_states[n].io_rules[r].in_use)
            {
                ++count;
            }
        }
    }
    ActiveIoRulesStore(count);
}

// CLONE_THREAD pids.max ledger: one row per live thread charged against its
// process's cgroup. Rows go Pending (charged, tid unknown) -> Bound (tid
// published to the exit hook) -> Free. Protected by g_ext_lock; the cgroup
// table lock is never taken while g_ext_lock is held.
enum class ThreadChargeState : u8
{
    Free = 0,
    Pending = 1,
    Bound = 2,
};

struct ThreadChargeSlot
{
    u64 tid;
    u32 pid;
    ThreadChargeState state;
};

constinit ThreadChargeSlot g_thread_charges[kLinuxCgroupMaxThreadCharges] = {};

// Number of ledger rows in ThreadChargeState::Bound. Mutated solely through
// SetThreadChargeRowLocked (caller holds g_ext_lock, so load+store cannot lose
// an update) and published with release semantics; LinuxCgroupOnTaskExit reads
// it lock-free (acquire). A task's own Bind runs in its SchedCreateUserPrepared
// initializer before the Task is published, so an exiting task holding a row
// always observes >= 1.
#if defined(_MSC_VER) && !defined(__clang__)
volatile long g_bound_thread_charges = 0;

u32 BoundThreadChargesLoad()
{
    return static_cast<u32>(_InterlockedCompareExchange(&g_bound_thread_charges, 0L, 0L));
}

void BoundThreadChargesStore(u32 value)
{
    (void)_InterlockedExchange(&g_bound_thread_charges, static_cast<long>(value));
}
#else
constinit u32 g_bound_thread_charges = 0u;

u32 BoundThreadChargesLoad()
{
    return __atomic_load_n(&g_bound_thread_charges, __ATOMIC_ACQUIRE);
}

void BoundThreadChargesStore(u32 value)
{
    __atomic_store_n(&g_bound_thread_charges, value, __ATOMIC_RELEASE);
}
#endif

// Slow-path scans taken by LinuxCgroupOnTaskExit. Guarded by g_ext_lock.
constinit u64 g_thread_charge_exit_scans = 0u;

// The single mutation point for g_thread_charges rows. Caller holds g_ext_lock.
void SetThreadChargeRowLocked(u32 slot, const ThreadChargeSlot& next)
{
    const bool was_bound = g_thread_charges[slot].state == ThreadChargeState::Bound;
    const bool now_bound = next.state == ThreadChargeState::Bound;
    g_thread_charges[slot] = next;
    if (was_bound == now_bound)
    {
        return;
    }
    const u32 current = BoundThreadChargesLoad();
    if (now_bound)
    {
        BoundThreadChargesStore(current + 1u);
    }
    else if (current != 0u)
    {
        BoundThreadChargesStore(current - 1u);
    }
}

inline constexpr u64 kMaxU64Val = 0xFFFFFFFFFFFFFFFFULL;
inline constexpr u64 kMaxU32Val = 0xFFFFFFFFULL;

struct ExtSliceWriter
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

    void PutU64(u64 val)
    {
        char digits[24];
        u32 n = 0u;
        if (val == 0ULL)
        {
            digits[n++] = '0';
        }
        else
        {
            while (val > 0ULL && n < static_cast<u32>(sizeof(digits)))
            {
                digits[n++] = static_cast<char>('0' + static_cast<u8>(val % 10ULL));
                val /= 10ULL;
            }
        }
        while (n > 0u)
        {
            --n;
            PutChar(digits[n]);
        }
    }
};

constexpr u32 LinuxOpenStatusFlags(u64 flags)
{
    constexpr u64 kStatusMask = 0x3ULL /* O_ACCMODE */ | 0x400ULL /* O_APPEND */ | 0x800ULL /* O_NONBLOCK */ |
                                0x1000ULL /* O_DSYNC */ | 0x2000ULL /* O_ASYNC */ | 0x4000ULL /* O_DIRECT */ |
                                0x8000ULL /* O_LARGEFILE */ | 0x40000ULL /* O_NOATIME */ | 0x100000ULL /* __O_SYNC */ |
                                0x200000ULL; /* O_PATH */
    return static_cast<u32>(flags & kStatusMask);
}

bool StrEqLocal(const char* a, const char* b)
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

usize StrLenBounded(const char* s, usize max_len)
{
    if (s == nullptr)
    {
        return 0u;
    }
    usize n = 0u;
    while (n < max_len && s[n] != '\0')
    {
        ++n;
    }
    return n;
}

void CopyCStringBounded(char* dst, usize cap, const char* src)
{
    if (dst == nullptr || cap == 0u)
    {
        return;
    }
    usize i = 0u;
    if (src != nullptr)
    {
        while (src[i] != '\0' && i + 1u < cap)
        {
            dst[i] = src[i];
            ++i;
        }
    }
    dst[i] = '\0';
}

bool IsAsciiSpaceLocal(char ch)
{
    return ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r';
}

// Strict parser for a single unsigned decimal PID payload written to
// `cgroup.procs` (rejects embedded NULs, control chars, signs, trailing junk,
// zero, and u32 overflow).
i64 ParseCgroupProcsPidStrict(const char* data, usize data_len, u64* out_pid)
{
    if (data == nullptr || data_len == 0u || out_pid == nullptr)
    {
        return kErrInval;
    }
    for (usize i = 0u; i < data_len; ++i)
    {
        const u8 b = static_cast<u8>(data[i]);
        if (b == 0u || b == 0x7Fu || (b < 0x20u && !IsAsciiSpaceLocal(data[i])))
        {
            return kErrInval;
        }
    }

    usize pos = 0u;
    while (pos < data_len && IsAsciiSpaceLocal(data[pos]))
    {
        ++pos;
    }
    if (pos >= data_len)
    {
        return kErrInval;
    }

    const usize tok_start = pos;
    while (pos < data_len && !IsAsciiSpaceLocal(data[pos]))
    {
        ++pos;
    }
    const usize tok_len = pos - tok_start;
    if (tok_len == 0u)
    {
        return kErrInval;
    }

    while (pos < data_len)
    {
        if (!IsAsciiSpaceLocal(data[pos]))
        {
            return kErrInval;
        }
        ++pos;
    }

    u64 acc = 0ULL;
    for (usize i = 0u; i < tok_len; ++i)
    {
        const char ch = data[tok_start + i];
        if (ch < '0' || ch > '9')
        {
            return kErrInval;
        }
        const u64 digit = static_cast<u64>(static_cast<u8>(ch) - static_cast<u8>('0'));
        if (kMaxPidU32 < digit || (kMaxPidU32 - digit) / 10ULL < acc)
        {
            return kErrRange;
        }
        acc = (acc * 10ULL) + digit;
    }
    if (acc == 0ULL)
    {
        return kErrInval;
    }
    *out_pid = acc;
    return 0;
}

bool CanReadCgroup(const core::Process* p)
{
    if (p == nullptr)
    {
        return false;
    }
    return core::ProcessHasCap(p, core::kCapFsRead) || core::ProcessHasCap(p, core::kCapServiceControl) ||
           // debug-access: not-required (cgroup management privilege; no access to another process memory or registers)
           core::ProcessHasCap(p, core::kCapDebug);
}

// Mutating cgroup v2 hierarchy or resource limits is a system-supervision
// privilege: strictly requires `kCapServiceControl` or `kCapDebug`. Ordinary
// `kCapFsWrite` is NEVER allowed to reconfigure cgroups or move processes.
// A kCapDebug holder without kCapServiceControl is narrowed per write by
// WriteCgroupRelPathValidated: a cgroup.procs target and every member of a
// limit write's subtree must pass ProcessMayDebug.
// GAP: mkdir/rmdir are not narrowed that way: such a holder can fill the
// 32-node pool with empty cgroups or remove an empty cgroup a supervisor
// prepared (management DoS, no running process throttled) - Roadmap.
bool CanMutateCgroup(const core::Process* p)
{
    if (p == nullptr)
    {
        return false;
    }
    // debug-access: not-required (cgroup management privilege; foreign targets are checked in WriteCgroupRelPathValidated)
    return core::ProcessHasCap(p, core::kCapServiceControl) || core::ProcessHasCap(p, core::kCapDebug);
}

i64 TranslatePathOrErrno(const char* canon_path, char (&out_rel)[proc::cgroup::kCgroupFsMaxPath])
{
    if (!LinuxCgroupIsPath(canon_path))
    {
        return kErrNoEnt;
    }
    if (!LinuxCgroupToRelativePath(canon_path, out_rel, sizeof(out_rel)))
    {
        return kErrNameTooLong;
    }
    return 0;
}

i64 ResolveFdToRelPath(const core::Process::LinuxFd& snap, char (&out_rel)[proc::cgroup::kCgroupFsMaxPath])
{
    if (!LinuxCgroupIsFd(snap))
    {
        return kErrBadf;
    }
    if (!LinuxCgroupToRelativePath(snap.path, out_rel, sizeof(out_rel)))
    {
        return kErrBadf;
    }
    return 0;
}

void PutLe64(u8* dst, usize off, u64 val)
{
    for (usize i = 0u; i < 8u; ++i)
    {
        dst[off + i] = static_cast<u8>((val >> (i * 8u)) & 0xFFu);
    }
}

void PutLe32(u8* dst, usize off, u32 val)
{
    for (usize i = 0u; i < 4u; ++i)
    {
        dst[off + i] = static_cast<u8>((val >> (i * 8u)) & 0xFFu);
    }
}

void PutLe16(u8* dst, usize off, u16 val)
{
    dst[off] = static_cast<u8>(val & 0xFFu);
    dst[off + 1u] = static_cast<u8>((val >> 8u) & 0xFFu);
}

u64 GetLe64(const u8* src, usize off)
{
    u64 val = 0u;
    for (usize i = 0u; i < 8u; ++i)
    {
        val |= static_cast<u64>(src[off + i]) << (i * 8u);
    }
    return val;
}

u32 GetLe32(const u8* src, usize off)
{
    u32 val = 0u;
    for (usize i = 0u; i < 4u; ++i)
    {
        val |= static_cast<u32>(src[off + i]) << (i * 8u);
    }
    return val;
}

void FillStatRaw(u8* out_144, u64 st_ino, u64 st_nlink, u32 st_mode, u64 st_size)
{
    for (usize i = 0u; i < 144u; ++i)
    {
        out_144[i] = 0u;
    }
    PutLe64(out_144, 0u, kCgroupDevId);
    PutLe64(out_144, 8u, st_ino);
    PutLe64(out_144, 16u, st_nlink);
    PutLe32(out_144, 24u, st_mode);
    // st_uid (28) = 0, st_gid (32) = 0, st_rdev (40) = 0
    PutLe64(out_144, 48u, st_size);
    PutLe64(out_144, 56u, 4096ULL);
    PutLe64(out_144, 64u, (st_size + 511ULL) / 512ULL);
}

u64 ComputeInode(const proc::cgroup::CgroupFsStatInfo& info)
{
    if (info.type == proc::cgroup::CgroupFsNodeType::Directory)
    {
        return kCgroupDirInoBase + static_cast<u64>(info.cgroup_id);
    }
    return kCgroupFileInoBase + (static_cast<u64>(info.cgroup_id) << 8u) + static_cast<u64>(info.control_file);
}

u32 ComputeDirent64RecordLen(const char* name, u32* out_name_len)
{
    const usize nlen = StrLenBounded(name, 255u);
    if (out_name_len != nullptr)
    {
        *out_name_len = static_cast<u32>(nlen);
    }
    const u32 raw = 19u + static_cast<u32>(nlen) + 1u;
    return (raw + 7u) & ~7u;
}

u32 PackDirent64Record(u8* dst, u64 dst_cap, u64 d_ino, i64 d_off, u8 d_type, const char* name)
{
    u32 nlen = 0u;
    const u32 rec_len = ComputeDirent64RecordLen(name, &nlen);
    if (static_cast<u64>(rec_len) > dst_cap)
    {
        return 0u;
    }
    PutLe64(dst, 0u, d_ino);
    PutLe64(dst, 8u, static_cast<u64>(d_off));
    PutLe16(dst, 16u, static_cast<u16>(rec_len));
    dst[18u] = d_type;
    for (u32 i = 0u; i < nlen; ++i)
    {
        dst[19u + i] = static_cast<u8>(name[i]);
    }
    dst[19u + nlen] = 0u;
    for (u32 i = 19u + nlen + 1u; i < rec_len; ++i)
    {
        dst[i] = 0u;
    }
    return rec_len;
}

i64 WriteCgroupRelPathValidated(const core::Process* caller, const char* rel_path, const char* kernel_src, usize len);

void ResetExtStateForId(u32 cgroup_id)
{
    if (cgroup_id >= proc::cgroup::kCgroupMaxNodes)
    {
        return;
    }
    CgroupLinuxLockGuard guard(g_ext_lock);
    g_ext_states[cgroup_id] = CgroupExtendedState{};
    RecountActiveIoRulesLocked();
}

bool SliceEqLocal(const char* s, usize len, const char* lit)
{
    if (s == nullptr || lit == nullptr)
    {
        return false;
    }
    for (usize i = 0u; i < len; ++i)
    {
        if (lit[i] == '\0' || s[i] != lit[i])
        {
            return false;
        }
    }
    return lit[len] == '\0';
}

bool ParseStrictDecU64(const char* s, usize len, u64 max_val, u64* out_val, i64* out_err)
{
    if (s == nullptr || len == 0u || out_val == nullptr || out_err == nullptr)
    {
        if (out_err != nullptr)
        {
            *out_err = kErrInval;
        }
        return false;
    }
    u64 acc = 0ULL;
    for (usize i = 0u; i < len; ++i)
    {
        if (s[i] < '0' || s[i] > '9')
        {
            *out_err = kErrInval;
            return false;
        }
        const u64 d = static_cast<u64>(static_cast<u8>(s[i]) - static_cast<u8>('0'));
        if (max_val < d || (max_val - d) / 10ULL < acc)
        {
            *out_err = kErrRange;
            return false;
        }
        acc = acc * 10ULL + d;
    }
    *out_val = acc;
    *out_err = 0;
    return true;
}

const char* ExtendedControlFileName(ExtControlFile kind)
{
    switch (kind)
    {
    case ExtControlFile::MemoryEvents:
        return "memory.events";
    case ExtControlFile::PidsEvents:
        return "pids.events";
    case ExtControlFile::IoMax:
        return "io.max";
    case ExtControlFile::None:
        break;
    }
    return "";
}

bool SplitExtendedControlFile(const char* rel_path, char (&out_parent)[proc::cgroup::kCgroupFsMaxPath],
                              ExtControlFile* out_kind)
{
    if (rel_path == nullptr || out_kind == nullptr)
    {
        return false;
    }
    *out_kind = ExtControlFile::None;
    const usize len = StrLenBounded(rel_path, proc::cgroup::kCgroupFsMaxPath);
    if (len == 0u || len >= proc::cgroup::kCgroupFsMaxPath || rel_path[len - 1u] == '/')
    {
        return false;
    }
    usize slash = 0u;
    bool has_slash = false;
    for (usize i = 0u; i < len; ++i)
    {
        if (rel_path[i] == '/')
        {
            slash = i;
            has_slash = true;
        }
    }
    const char* leaf = has_slash ? (rel_path + slash + 1u) : rel_path;
    ExtControlFile kind = ExtControlFile::None;
    for (u32 k = 1u; k <= kLinuxCgroupExtControlFileCount; ++k)
    {
        if (StrEqLocal(leaf, ExtendedControlFileName(static_cast<ExtControlFile>(k))))
        {
            kind = static_cast<ExtControlFile>(k);
            break;
        }
    }
    if (kind == ExtControlFile::None)
    {
        return false;
    }
    if (!has_slash || slash == 0u)
    {
        out_parent[0] = '/';
        out_parent[1] = '\0';
    }
    else
    {
        for (usize i = 0u; i < slash; ++i)
        {
            out_parent[i] = rel_path[i];
        }
        out_parent[slash] = '\0';
    }
    *out_kind = kind;
    return true;
}

bool ResolveExtendedControlFile(const char* rel_path, ExtControlFile* out_kind, u32* out_cgroup_id)
{
    char parent_rel[proc::cgroup::kCgroupFsMaxPath];
    ExtControlFile kind = ExtControlFile::None;
    if (!SplitExtendedControlFile(rel_path, parent_rel, &kind))
    {
        return false;
    }
    proc::cgroup::CgroupFsResolvedPath parent_res{};
    if (proc::cgroup::CgroupFsResolvePath(nullptr, parent_rel, &parent_res) != 0 ||
        parent_res.type != proc::cgroup::CgroupFsNodeType::Directory ||
        parent_res.cgroup_id >= proc::cgroup::kCgroupMaxNodes)
    {
        return false;
    }
    if (out_kind != nullptr)
    {
        *out_kind = kind;
    }
    if (out_cgroup_id != nullptr)
    {
        *out_cgroup_id = parent_res.cgroup_id;
    }
    return true;
}

void SerializeExtendedControlFileLocked(u32 cgroup_id, ExtControlFile kind, ExtSliceWriter& w)
{
    const CgroupExtendedState& st = g_ext_states[cgroup_id];
    switch (kind)
    {
    case ExtControlFile::MemoryEvents:
        w.PutStr("low ");
        w.PutU64(st.mem_events.low);
        w.PutStr("\nhigh ");
        w.PutU64(st.mem_events.high);
        w.PutStr("\nmax ");
        w.PutU64(st.mem_events.max);
        w.PutStr("\noom ");
        w.PutU64(st.mem_events.oom);
        w.PutStr("\noom_kill ");
        w.PutU64(st.mem_events.oom_kill);
        w.PutChar('\n');
        break;

    case ExtControlFile::PidsEvents:
        w.PutStr("max ");
        w.PutU64(st.pids_events.max);
        w.PutChar('\n');
        break;

    case ExtControlFile::IoMax:
        for (u32 i = 0u; i < kLinuxCgroupIoMaxRules; ++i)
        {
            const LinuxCgroupIoRule& r = st.io_rules[i];
            if (!r.in_use)
            {
                continue;
            }
            w.PutU64(static_cast<u64>(r.dev_major));
            w.PutChar(':');
            w.PutU64(static_cast<u64>(r.dev_minor));
            w.PutStr(" rbps=");
            if (r.rbps == kLinuxCgroupIoUnlimited)
            {
                w.PutStr("max");
            }
            else
            {
                w.PutU64(r.rbps);
            }
            w.PutStr(" wbps=");
            if (r.wbps == kLinuxCgroupIoUnlimited)
            {
                w.PutStr("max");
            }
            else
            {
                w.PutU64(r.wbps);
            }
            w.PutStr(" riops=");
            if (r.riops == kLinuxCgroupIoUnlimited)
            {
                w.PutStr("max");
            }
            else
            {
                w.PutU64(r.riops);
            }
            w.PutStr(" wiops=");
            if (r.wiops == kLinuxCgroupIoUnlimited)
            {
                w.PutStr("max");
            }
            else
            {
                w.PutU64(r.wiops);
            }
            w.PutChar('\n');
        }
        break;

    case ExtControlFile::None:
        break;
    }
}

u64 MeasureExtendedControlFileSize(u32 cgroup_id, ExtControlFile kind)
{
    ExtSliceWriter w{};
    CgroupLinuxLockGuard guard(g_ext_lock);
    SerializeExtendedControlFileLocked(cgroup_id, kind, w);
    return w.total;
}

i64 ReadExtendedControlFile(u32 cgroup_id, ExtControlFile kind, u64 offset, char* dst, usize count)
{
    ExtSliceWriter w{};
    w.dst = dst;
    w.dst_cap = count;
    w.offset = offset;
    CgroupLinuxLockGuard guard(g_ext_lock);
    SerializeExtendedControlFileLocked(cgroup_id, kind, w);
    return static_cast<i64>(w.written);
}

bool FillExtendedStatBuffer(u32 cgroup_id, ExtControlFile kind, u8* out_stat_144)
{
    if (out_stat_144 == nullptr || kind == ExtControlFile::None)
    {
        return false;
    }
    const bool writable = (kind == ExtControlFile::IoMax);
    const u32 perm = writable ? proc::cgroup::kCgroupFsModeRwFile : proc::cgroup::kCgroupFsModeRoFile;
    const u64 ino_tag = 0x40ULL + static_cast<u64>(kind);
    const u64 st_ino = kCgroupFileInoBase + (static_cast<u64>(cgroup_id) << 8u) + ino_tag;
    const u64 sz = MeasureExtendedControlFileSize(cgroup_id, kind);
    FillStatRaw(out_stat_144, st_ino, 1ULL, kStatModeReg | perm, sz);
    return true;
}

bool NextExtToken(const char* data, usize len, usize* cursor, const char** out_tok, usize* out_len)
{
    usize pos = *cursor;
    while (pos < len && IsAsciiSpaceLocal(data[pos]))
    {
        ++pos;
    }
    if (pos >= len)
    {
        *cursor = pos;
        return false;
    }
    const usize start = pos;
    while (pos < len && !IsAsciiSpaceLocal(data[pos]))
    {
        ++pos;
    }
    *out_tok = data + start;
    *out_len = pos - start;
    *cursor = pos;
    return true;
}

i64 ApplyIoMaxWrite(u32 cgroup_id, const char* data, usize len)
{
    if (cgroup_id >= proc::cgroup::kCgroupMaxNodes || data == nullptr || len == 0u ||
        len > static_cast<usize>(proc::cgroup::kCgroupFsMaxWriteLen))
    {
        return kErrInval;
    }
    for (usize i = 0u; i < len; ++i)
    {
        const u8 b = static_cast<u8>(data[i]);
        if (b == 0u || b == 0x7Fu || (b < 0x20u && !IsAsciiSpaceLocal(data[i])))
        {
            return kErrInval;
        }
    }

    usize cursor = 0u;
    const char* dev_tok = nullptr;
    usize dev_len = 0u;
    if (!NextExtToken(data, len, &cursor, &dev_tok, &dev_len))
    {
        return kErrInval;
    }

    // Parse "<major>:<minor>".
    usize colon = dev_len;
    for (usize i = 0u; i < dev_len; ++i)
    {
        if (dev_tok[i] == ':')
        {
            if (colon != dev_len)
            {
                return kErrInval;
            }
            colon = i;
        }
    }
    if (colon == 0u || colon + 1u >= dev_len)
    {
        return kErrInval;
    }
    u64 major_u64 = 0ULL;
    u64 minor_u64 = 0ULL;
    i64 err = 0;
    if (!ParseStrictDecU64(dev_tok, colon, kMaxU32Val, &major_u64, &err))
    {
        return err;
    }
    if (!ParseStrictDecU64(dev_tok + colon + 1u, dev_len - (colon + 1u), kMaxU32Val, &minor_u64, &err))
    {
        return err;
    }

    bool set_rbps = false;
    bool set_wbps = false;
    bool set_riops = false;
    bool set_wiops = false;
    u64 val_rbps = kLinuxCgroupIoUnlimited;
    u64 val_wbps = kLinuxCgroupIoUnlimited;
    u64 val_riops = kLinuxCgroupIoUnlimited;
    u64 val_wiops = kLinuxCgroupIoUnlimited;

    const char* kv_tok = nullptr;
    usize kv_len = 0u;
    u32 kv_count = 0u;
    while (NextExtToken(data, len, &cursor, &kv_tok, &kv_len))
    {
        usize eq = kv_len;
        for (usize i = 0u; i < kv_len; ++i)
        {
            if (kv_tok[i] == '=')
            {
                eq = i;
                break;
            }
        }
        if (eq == 0u || eq + 1u >= kv_len)
        {
            return kErrInval;
        }
        const char* val_s = kv_tok + eq + 1u;
        const usize val_len = kv_len - (eq + 1u);
        u64 parsed = kLinuxCgroupIoUnlimited;
        if (!SliceEqLocal(val_s, val_len, "max"))
        {
            if (!ParseStrictDecU64(val_s, val_len, kMaxU64Val - 1ULL, &parsed, &err))
            {
                return err;
            }
            // Linux cgroup v2 io.max rejects 0 limits (-EINVAL); only positive
            // integers or "max" are valid so rules cannot livelock I/O forever.
            if (parsed == 0ULL)
            {
                return kErrInval;
            }
        }
        if (SliceEqLocal(kv_tok, eq, "rbps"))
        {
            if (set_rbps)
            {
                return kErrInval;
            }
            set_rbps = true;
            val_rbps = parsed;
        }
        else if (SliceEqLocal(kv_tok, eq, "wbps"))
        {
            if (set_wbps)
            {
                return kErrInval;
            }
            set_wbps = true;
            val_wbps = parsed;
        }
        else if (SliceEqLocal(kv_tok, eq, "riops"))
        {
            if (set_riops)
            {
                return kErrInval;
            }
            set_riops = true;
            val_riops = parsed;
        }
        else if (SliceEqLocal(kv_tok, eq, "wiops"))
        {
            if (set_wiops)
            {
                return kErrInval;
            }
            set_wiops = true;
            val_wiops = parsed;
        }
        else
        {
            return kErrInval;
        }
        ++kv_count;
    }
    if (kv_count == 0u)
    {
        return kErrInval;
    }

    const u32 dev_major = static_cast<u32>(major_u64);
    const u32 dev_minor = static_cast<u32>(minor_u64);

    CgroupLinuxLockGuard guard(g_ext_lock);
    LinuxCgroupIoRule* rules = g_ext_states[cgroup_id].io_rules;
    IoRuleWindow* windows = g_ext_states[cgroup_id].io_windows;
    u32 slot_idx = kLinuxCgroupIoMaxRules;
    for (u32 i = 0u; i < kLinuxCgroupIoMaxRules; ++i)
    {
        if (rules[i].in_use && rules[i].dev_major == dev_major && rules[i].dev_minor == dev_minor)
        {
            slot_idx = i;
            break;
        }
        if (!rules[i].in_use && slot_idx == kLinuxCgroupIoMaxRules)
        {
            slot_idx = i;
        }
    }
    if (slot_idx == kLinuxCgroupIoMaxRules)
    {
        return kErrNoSpc;
    }
    LinuxCgroupIoRule* slot = &rules[slot_idx];
    if (!slot->in_use)
    {
        *slot = LinuxCgroupIoRule{
            .in_use = true,
            .dev_major = dev_major,
            .dev_minor = dev_minor,
            .rbps = kLinuxCgroupIoUnlimited,
            .wbps = kLinuxCgroupIoUnlimited,
            .riops = kLinuxCgroupIoUnlimited,
            .wiops = kLinuxCgroupIoUnlimited,
            .throttled_ops = 0ULL,
        };
        windows[slot_idx] = IoRuleWindow{};
    }
    if (set_rbps)
    {
        slot->rbps = val_rbps;
    }
    if (set_wbps)
    {
        slot->wbps = val_wbps;
    }
    if (set_riops)
    {
        slot->riops = val_riops;
    }
    if (set_wiops)
    {
        slot->wiops = val_wiops;
    }
    if (slot->rbps == kLinuxCgroupIoUnlimited && slot->wbps == kLinuxCgroupIoUnlimited &&
        slot->riops == kLinuxCgroupIoUnlimited && slot->wiops == kLinuxCgroupIoUnlimited)
    {
        *slot = LinuxCgroupIoRule{};
        windows[slot_idx] = IoRuleWindow{};
    }
    RecountActiveIoRulesLocked();
    return static_cast<i64>(len);
}

// Walk cgroup_id -> root via snapshots (takes the cgroup lock per hop, never
// g_ext_lock). Returns the number of ids written to `chain`.
u32 CollectAncestorChain(u32 cgroup_id, u32 (&chain)[proc::cgroup::kCgroupMaxDepth + 1u])
{
    u32 chain_len = 0u;
    u32 cur = cgroup_id;
    for (u32 hop = 0u; hop <= proc::cgroup::kCgroupMaxDepth; ++hop)
    {
        proc::cgroup::CgroupNodeSnapshot snap{};
        if (cur >= proc::cgroup::kCgroupMaxNodes || !proc::cgroup::CgroupGetNodeSnapshot(cur, &snap))
        {
            break;
        }
        chain[chain_len++] = cur;
        if (cur == proc::cgroup::kCgroupRootId)
        {
            break;
        }
        cur = snap.parent_id;
    }
    return chain_len;
}

// Bump memory.events on every node of the chain: `high` for a memory.high
// crossing, `max` + `oom` for a memory.max refusal. Snapshots first, then
// g_ext_lock (existing lock order).
void RecordMemoryEventChain(u32 cgroup_id, bool limit_hit)
{
    u32 chain[proc::cgroup::kCgroupMaxDepth + 1u];
    const u32 chain_len = CollectAncestorChain(cgroup_id, chain);
    if (chain_len == 0u)
    {
        return;
    }
    CgroupLinuxLockGuard guard(g_ext_lock);
    for (u32 i = 0u; i < chain_len; ++i)
    {
        if (limit_hit)
        {
            ++g_ext_states[chain[i]].mem_events.max;
            ++g_ext_states[chain[i]].mem_events.oom;
        }
        else
        {
            ++g_ext_states[chain[i]].mem_events.high;
        }
    }
}

void RecordPidsMaxEventChain(u32 cgroup_id)
{
    u32 chain[proc::cgroup::kCgroupMaxDepth + 1u];
    const u32 chain_len = CollectAncestorChain(cgroup_id, chain);
    if (chain_len == 0u)
    {
        return;
    }
    CgroupLinuxLockGuard guard(g_ext_lock);
    for (u32 i = 0u; i < chain_len; ++i)
    {
        ++g_ext_states[chain[i]].pids_events.max;
    }
}

// Pids a limit write on one cgroup would constrain: every pid attached to
// `scope_id` or to any of its descendants (limits are hierarchical).
// Filled under the global cgroup lock; the pids are resolved to processes
// only after that lock is dropped.
struct CgroupLimitScopeMembers
{
    u32 cgroup_id;
    bool use_parent; // cpu.weight: the write reshapes the parent's share split
    u32 count;
    u32 pids[proc::cgroup::kCgroupMaxPids];
};

i64 CollectLimitScopeMembersLocked(proc::cgroup::CgroupTable* table, void* raw)
{
    auto* ctx = static_cast<CgroupLimitScopeMembers*>(raw);
    ctx->count = 0u;
    if (ctx->cgroup_id >= proc::cgroup::kCgroupMaxNodes || !table->nodes[ctx->cgroup_id].in_use)
    {
        return 0;
    }
    u32 scope_id = ctx->cgroup_id;
    if (ctx->use_parent && scope_id != proc::cgroup::kCgroupRootId)
    {
        const u32 parent = table->nodes[scope_id].parent_id;
        if (parent < proc::cgroup::kCgroupMaxNodes && table->nodes[parent].in_use)
        {
            scope_id = parent;
        }
    }
    for (u32 i = 0u; i < proc::cgroup::kCgroupMaxPids; ++i)
    {
        const proc::cgroup::CgroupPidEntry& entry = table->pids[i];
        if (!entry.in_use)
        {
            continue;
        }
        // Walk up from the pid's cgroup; depth is bounded, so the extra steps
        // only guard against a corrupt parent chain.
        u32 cur = entry.cgroup_id;
        for (u32 step = 0u; step <= proc::cgroup::kCgroupMaxDepth + 1u && cur < proc::cgroup::kCgroupMaxNodes; ++step)
        {
            if (cur == scope_id)
            {
                ctx->pids[ctx->count++] = entry.pid;
                break;
            }
            if (cur == proc::cgroup::kCgroupRootId)
            {
                break;
            }
            cur = table->nodes[cur].parent_id;
        }
    }
    return 0;
}

// A limit write (cpu.max, cpu.weight, memory.max/high, pids.max, io.max,
// cgroup.subtree_control) from a caller without kCapServiceControl must not
// throttle a process the caller may not debug. kCapDebug passes CanMutateCgroup,
// but a developer-role Debug holder could otherwise cap cpu/memory/pids of the
// cgroup (or root) that already holds a CapSetTrusted service: the same denial
// of service the cgroup.procs gate closes, without moving any pid. Every member
// of the affected subtree must pass ProcessMayDebug. A pid with no live process
// left is skipped (nothing to protect). Like every ProcessMayDebug refusal this
// is not RecordSandboxDenial'd.
// GAP: a subtree with no live member passes, so a Debug-only holder can pre-set
// a limit on an empty cgroup a supervisor made and fills later (nodes carry no
// creator, so "did the caller create it" cannot be asked yet) - Roadmap.
bool CallerMayLimitCgroup(const core::Process* caller, u32 cgroup_id, bool use_parent)
{
    if (core::ProcessHasCap(caller, core::kCapServiceControl))
    {
        return true;
    }
    CgroupLimitScopeMembers members{};
    members.cgroup_id = cgroup_id;
    members.use_parent = use_parent;
    (void)proc::cgroup::CgroupWithDefaultTableLocked(&CollectLimitScopeMembersLocked, &members);
    for (u32 i = 0u; i < members.count; ++i)
    {
        core::ScopedProcessRef member(sched::SchedFindProcessByPidRetained(members.pids[i]));
        if (member && !core::ProcessMayDebug(caller, member.Get()))
        {
            return false;
        }
    }
    return true;
}

// Destination chain of a cgroup.procs write: the destination and its ancestors
// up to root, nearest first, with whether each node carries a pids/memory/cpu
// limit. Filled under the global cgroup lock.
struct CgroupProcsDestChain
{
    u32 cgroup_id;
    u32 count;
    u32 ids[proc::cgroup::kCgroupMaxDepth + 2u];
    bool limited[proc::cgroup::kCgroupMaxDepth + 2u];
};

i64 CollectProcsDestChainLocked(proc::cgroup::CgroupTable* table, void* raw)
{
    auto* ctx = static_cast<CgroupProcsDestChain*>(raw);
    ctx->count = 0u;
    u32 cur = ctx->cgroup_id;
    while (ctx->count < proc::cgroup::kCgroupMaxDepth + 2u && cur < proc::cgroup::kCgroupMaxNodes &&
           table->nodes[cur].in_use)
    {
        const proc::cgroup::CgroupNode& node = table->nodes[cur];
        ctx->ids[ctx->count] = cur;
        ctx->limited[ctx->count] = node.pids_max != proc::cgroup::kCgroupUnlimitedPids ||
                                   node.memory_max != proc::cgroup::kCgroupUnlimitedMemory ||
                                   node.memory_high != proc::cgroup::kCgroupUnlimitedMemory ||
                                   node.cpu_quota_us != proc::cgroup::kCgroupUnlimitedCpuQuota;
        ++ctx->count;
        if (cur == proc::cgroup::kCgroupRootId)
        {
            break;
        }
        cur = node.parent_id;
    }
    return 0;
}

// A cgroup.procs write from a caller without kCapServiceControl must not spend
// a budget that governs a process the caller may not debug. ProcessMayDebug on
// the moved pid is not enough: a developer-role Debug holder could move its own
// debuggable child into the cgroup of a CapSetTrusted service, or under a
// limited ancestor of it, and use up the shared pids.max / memory.max / cpu.max
// there. So every member of the destination subtree, and of the subtree of
// every ancestor that carries a limit (pids, memory, cpu quota, io.max rule),
// must pass ProcessMayDebug. An unlimited ancestor shares no budget and is
// skipped, so a debugger can still fill a cgroup it made under an unlimited
// parent. Fails closed when the destination does not resolve. Like every
// ProcessMayDebug refusal this is not RecordSandboxDenial'd.
// GAP: check and attach are two critical sections (same as CallerMayLimitCgroup),
// so a limit or a member that lands in between is not seen - Roadmap.
bool CallerMayPopulateCgroup(const core::Process* caller, u32 cgroup_id)
{
    if (core::ProcessHasCap(caller, core::kCapServiceControl))
    {
        return true;
    }
    CgroupProcsDestChain chain{};
    chain.cgroup_id = cgroup_id;
    (void)proc::cgroup::CgroupWithDefaultTableLocked(&CollectProcsDestChainLocked, &chain);
    if (chain.count == 0u)
    {
        return false;
    }
    {
        // io.max rules live in the extended state; taken after the cgroup table
        // lock is dropped (the two locks are never nested).
        CgroupLinuxLockGuard guard(g_ext_lock);
        for (u32 i = 0u; i < chain.count; ++i)
        {
            for (u32 r = 0u; r < kLinuxCgroupIoMaxRules; ++r)
            {
                if (g_ext_states[chain.ids[i]].io_rules[r].in_use)
                {
                    chain.limited[i] = true;
                    break;
                }
            }
        }
    }
    // Subtrees nest, so the outermost governed node covers the nearer ones.
    u32 scope_id = chain.ids[0];
    for (u32 i = 1u; i < chain.count; ++i)
    {
        if (chain.limited[i])
        {
            scope_id = chain.ids[i];
        }
    }
    return CallerMayLimitCgroup(caller, scope_id, false);
}

// The cgroup whose io.max `rel_path` names now: its slot, and the slot's
// removal count, which tells it from a successor.
bool ResolveIoMaxSlot(const char* rel_path, u32* out_cgroup_id, u64* out_removals)
{
    CgroupLinuxLockGuard tree(g_tree_lock);
    ExtControlFile kind = ExtControlFile::None;
    if (!ResolveExtendedControlFile(rel_path, &kind, out_cgroup_id) || kind != ExtControlFile::IoMax ||
        *out_cgroup_id >= proc::cgroup::kCgroupMaxNodes)
    {
        return false;
    }
    *out_removals = g_slot_removals[*out_cgroup_id];
    return true;
}

i64 WriteCgroupRelPathValidated(const core::Process* caller, const char* rel_path, const char* kernel_src, usize len)
{
    // Every write reaches here on behalf of a user process (write, pwrite,
    // sendfile, copy_file_range); there is no trusted null caller.
    if (caller == nullptr)
    {
        return kErrAcces;
    }
    if (len == 0u)
    {
        return 0;
    }
    if (kernel_src == nullptr || len > static_cast<usize>(proc::cgroup::kCgroupFsMaxWriteLen))
    {
        return kErrInval;
    }

    ExtControlFile ext_kind = ExtControlFile::None;
    u32 ext_cg_id = proc::cgroup::kCgroupInvalidId;
    if (ResolveExtendedControlFile(rel_path, &ext_kind, &ext_cg_id))
    {
        if (ext_kind == ExtControlFile::IoMax)
        {
            u64 removals = 0;
            if (!ResolveIoMaxSlot(rel_path, &ext_cg_id, &removals))
            {
                return kErrNoEnt;
            }
            if (!CallerMayLimitCgroup(caller, ext_cg_id, false))
            {
                return kErrAcces;
            }
            // The permission check looked processes up, so it ran unlocked.
            // Look the path up again under the tree lock: the rule goes to
            // the cgroup the caller was checked against, or nowhere. The same
            // slot with another removal count is another cgroup.
            CgroupLinuxLockGuard tree(g_tree_lock);
            u32 locked_cg_id = proc::cgroup::kCgroupInvalidId;
            if (!ResolveExtendedControlFile(rel_path, &ext_kind, &locked_cg_id) || ext_kind != ExtControlFile::IoMax ||
                locked_cg_id != ext_cg_id || g_slot_removals[ext_cg_id] != removals)
            {
                return kErrNoEnt;
            }
            return ApplyIoMaxWrite(ext_cg_id, kernel_src, len);
        }
        return kErrAcces; // memory.events and pids.events are read-only
    }

    proc::cgroup::CgroupFsResolvedPath resolved{};
    const i64 res_rc = proc::cgroup::CgroupFsResolvePath(nullptr, rel_path, &resolved);
    if (res_rc != 0)
    {
        return res_rc;
    }
    if (resolved.type != proc::cgroup::CgroupFsNodeType::File)
    {
        return kErrIsDir;
    }

    if (resolved.control_file == proc::cgroup::CgroupFsControlFile::CgroupProcs)
    {
        u64 target_pid = 0ULL;
        const i64 parse_rc = ParseCgroupProcsPidStrict(kernel_src, len, &target_pid);
        if (parse_rc != 0)
        {
            return parse_rc;
        }
        // Validate live target process existence and pin it across the cgroup
        // table update so nonexistent/dead PIDs cannot be injected or leak slots.
        core::ScopedProcessRef target_proc(sched::SchedFindProcessByPidRetained(target_pid));
        if (!target_proc)
        {
            return kErrSrch;
        }
        // A weaker kCapDebug holder must not move a stronger (e.g. CapSetTrusted)
        // pid into a throttled cgroup: without kCapServiceControl the caller must
        // pass ProcessMayDebug against the target. Not RecordSandboxDenial'd:
        // a ProcessMayDebug refusal is not a missing-cap denial.
        if (!core::ProcessHasCap(caller, core::kCapServiceControl) && !core::ProcessMayDebug(caller, target_proc.Get()))
        {
            return kErrAcces;
        }
        // ... nor spend a budget shared with one: the destination subtree and
        // every limited ancestor subtree must be debuggable too.
        if (!CallerMayPopulateCgroup(caller, resolved.cgroup_id))
        {
            return kErrAcces;
        }
        const i64 wr_rc = proc::cgroup::CgroupFsWrite(nullptr, rel_path, kernel_src, len);
        if (wr_rc == kErrAgain)
        {
            RecordPidsMaxEventChain(resolved.cgroup_id);
        }
        // The pin keeps the Process header, not its place in the table. The
        // reaper marks a process Exiting and then runs the exit hook once; if
        // that hook ran between the lookup above and this attach, nobody
        // would ever remove the row. So a process that is no longer Published
        // after the attach is taken out here. A hook still to come then finds
        // nothing, which it tolerates.
        if (wr_rc >= 0 && core::ProcessLifecycleLoad(target_proc.Get()) != core::ProcessLifecycleState::Published)
        {
            LinuxCgroupOnProcessExit(static_cast<u32>(target_pid));
            return kErrSrch;
        }
        return wr_rc;
    }

    if (!CallerMayLimitCgroup(caller, resolved.cgroup_id,
                              resolved.control_file == proc::cgroup::CgroupFsControlFile::CpuWeight))
    {
        return kErrAcces;
    }
    return proc::cgroup::CgroupFsWrite(nullptr, rel_path, kernel_src, len);
}

void EmitSelfTestFail(const char* step)
{
    arch::SerialWrite("[cgroup-linux-selftest] FAIL (");
    arch::SerialWrite(step);
    arch::SerialWrite(")\n");
    KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, 0x2203u);
}

void EmitSelfTestPass(const char* detail)
{
    arch::SerialWrite("[cgroup-linux-selftest] PASS (");
    arch::SerialWrite(detail);
    arch::SerialWrite(")\n");
}

} // namespace

bool LinuxCgroupIsPath(const char* canon_path)
{
    if (canon_path == nullptr)
    {
        return false;
    }
    for (usize i = 0u; i < kCgroupMountPrefixLen; ++i)
    {
        if (canon_path[i] != kCgroupMountPrefix[i])
        {
            return false;
        }
    }
    const char next = canon_path[kCgroupMountPrefixLen];
    return next == '\0' || next == '/';
}

bool LinuxCgroupToRelativePath(const char* canon_path, char* out_rel, usize out_cap)
{
    if (!LinuxCgroupIsPath(canon_path) || out_rel == nullptr || out_cap < 2u)
    {
        return false;
    }

    const char* tail = canon_path + kCgroupMountPrefixLen;
    if (tail[0] == '\0')
    {
        out_rel[0] = '/';
        out_rel[1] = '\0';
        return true;
    }

    usize len = 0u;
    while (tail[len] != '\0')
    {
        if (len + 1u >= out_cap)
        {
            out_rel[0] = '\0';
            return false;
        }
        out_rel[len] = tail[len];
        ++len;
    }
    out_rel[len] = '\0';
    return true;
}

bool LinuxCgroupIsFd(const core::Process::LinuxFd& snap)
{
    return snap.state == 2u && snap.vfs_backing == kLinuxFdBackingCgroup;
}

bool LinuxCgroupIsDirFd(const core::Process::LinuxFd& snap)
{
    return LinuxCgroupIsFd(snap) && snap.vfs_subkind == kLinuxCgroupSubkindDir;
}

i64 LinuxCgroupOpen(core::Process* p, const char* canon_path, u64 flags)
{
    if (p == nullptr)
    {
        return kErrAcces;
    }

    const u64 acc = flags & kOAccMode;
    if (acc == 3ULL)
    {
        return kErrInval;
    }

    const bool wants_write = (acc == kOWrOnly || acc == kORdWr);
    const bool wants_read = (acc == kORdOnly || acc == kORdWr);
    const bool wants_dir = (flags & kODirectory) != 0ULL;
    const bool wants_creat = (flags & kOCreat) != 0ULL;
    const bool wants_excl = (flags & kOExcl) != 0ULL;
    const bool wants_trunc = (flags & kOTrunc) != 0ULL;
    const bool wants_cloexec = (flags & kOCloexec) != 0ULL;

    const bool can_read = CanReadCgroup(p);
    const bool can_mutate = CanMutateCgroup(p);

    // Deny zero-capability sandbox processes before path probing to prevent
    // existence-oracle leaks.
    if (!can_read && !can_mutate)
    {
        core::RecordSandboxDenial(wants_write ? core::kCapServiceControl : core::kCapFsRead);
        return kErrAcces;
    }
    if (wants_read && !can_read)
    {
        core::RecordSandboxDenial(core::kCapFsRead);
        return kErrAcces;
    }

    char rel_path[proc::cgroup::kCgroupFsMaxPath];
    const i64 path_rc = TranslatePathOrErrno(canon_path, rel_path);
    if (path_rc != 0)
    {
        return path_rc;
    }
    if (StrLenBounded(canon_path, sizeof(core::Process::LinuxFd::path)) >= sizeof(core::Process::LinuxFd::path))
    {
        return kErrNameTooLong;
    }

    proc::cgroup::CgroupFsStatInfo st{};
    const i64 stat_rc = proc::cgroup::CgroupFsStat(nullptr, rel_path, &st);
    if (stat_rc != 0)
    {
        ExtControlFile ext_kind = ExtControlFile::None;
        u32 ext_cg_id = proc::cgroup::kCgroupInvalidId;
        if (stat_rc == kErrNoEnt && ResolveExtendedControlFile(rel_path, &ext_kind, &ext_cg_id))
        {
            st.type = proc::cgroup::CgroupFsNodeType::File;
            st.control_file = proc::cgroup::CgroupFsControlFile::None;
            st.cgroup_id = ext_cg_id;
            st.writable = (ext_kind == ExtControlFile::IoMax);
            st.mode = st.writable ? proc::cgroup::kCgroupFsModeRwFile : proc::cgroup::kCgroupFsModeRoFile;
            st.size = static_cast<u32>(MeasureExtendedControlFileSize(ext_cg_id, ext_kind));
        }
        else if (stat_rc == kErrNoEnt && wants_creat)
        {
            if (!can_mutate)
            {
                core::RecordSandboxDenial(core::kCapServiceControl);
            }
            return kErrAcces;
        }
        else
        {
            return stat_rc;
        }
    }

    if (wants_creat && wants_excl)
    {
        return kErrExist;
    }

    if (st.type == proc::cgroup::CgroupFsNodeType::Directory)
    {
        if (wants_write || wants_trunc)
        {
            return kErrIsDir;
        }
        if (!can_read)
        {
            core::RecordSandboxDenial(core::kCapFsRead);
            return kErrAcces;
        }
    }
    else
    {
        if (wants_dir)
        {
            return kErrNotDir;
        }
        if ((wants_write || wants_trunc) && !st.writable)
        {
            return kErrAcces;
        }
        if ((wants_write || wants_trunc || wants_creat) && !can_mutate)
        {
            core::RecordSandboxDenial(core::kCapServiceControl);
            return kErrAcces;
        }
    }

    core::Process::LinuxFd payload{};
    payload.state = 2u;
    payload.vfs_backing = kLinuxFdBackingCgroup;
    payload.vfs_subkind =
        (st.type == proc::cgroup::CgroupFsNodeType::Directory) ? kLinuxCgroupSubkindDir : kLinuxCgroupSubkindFile;
    payload.first_cluster = st.cgroup_id;
    payload.size = st.size;
    // Store the full canonical `/sys/fs/cgroup...` mount path so `/proc/self/fd/<fd>`
    // displays the true cgroup path; internal ops strip the prefix cleanly.
    CopyCStringBounded(payload.path, sizeof(payload.path), canon_path);

    core::LinuxFdPrepared prepared{};
    if (!core::LinuxFdPrepare(&prepared, payload, nullptr, LinuxOpenStatusFlags(flags)))
    {
        return kErrNFile;
    }
    const i32 fd = core::LinuxFdBindLowest(p, 3u, &prepared, wants_cloexec);
    if (fd < 0)
    {
        core::LinuxFdPreparedRelease(&prepared);
        return kErrMFile;
    }
    return static_cast<i64>(fd);
}

i64 LinuxCgroupMkdir(core::Process* p, const char* canon_path)
{
    if (!CanMutateCgroup(p))
    {
        core::RecordSandboxDenial(core::kCapServiceControl);
        return kErrAcces;
    }

    char rel_path[proc::cgroup::kCgroupFsMaxPath];
    const i64 path_rc = TranslatePathOrErrno(canon_path, rel_path);
    if (path_rc != 0)
    {
        return path_rc;
    }
    // Not before a concurrent rmdir has cleared the slot this may reuse.
    CgroupLinuxLockGuard tree(g_tree_lock);
    return proc::cgroup::CgroupFsMkdir(nullptr, rel_path, nullptr);
}

i64 LinuxCgroupRmdir(core::Process* p, const char* canon_path)
{
    if (!CanMutateCgroup(p))
    {
        core::RecordSandboxDenial(core::kCapServiceControl);
        return kErrAcces;
    }

    char rel_path[proc::cgroup::kCgroupFsMaxPath];
    const i64 path_rc = TranslatePathOrErrno(canon_path, rel_path);
    if (path_rc != 0)
    {
        return path_rc;
    }
    // Removal and sidecar reset are one step for mkdir and io.max writers:
    // otherwise a cgroup created in between gets this slot, and its fresh
    // io.max rules are cleared below (or it starts with the old ones).
    CgroupLinuxLockGuard tree(g_tree_lock);
    proc::cgroup::CgroupFsResolvedPath pre_res{};
    const bool had_id = (proc::cgroup::CgroupFsResolvePath(nullptr, rel_path, &pre_res) == 0 &&
                         pre_res.type == proc::cgroup::CgroupFsNodeType::Directory);
    const i64 rm_rc = proc::cgroup::CgroupFsRmdir(nullptr, rel_path);
#if defined(DUETOS_HOSTED_TEST) || defined(DUETOS_HOST_TEST)
    if (rm_rc == 0 && g_rmdir_midpoint_hook_for_test != nullptr)
    {
        g_rmdir_midpoint_hook_for_test();
    }
#endif
    if (rm_rc == 0 && had_id)
    {
        ResetExtStateForId(pre_res.cgroup_id);
        if (pre_res.cgroup_id < proc::cgroup::kCgroupMaxNodes)
        {
            ++g_slot_removals[pre_res.cgroup_id];
        }
    }
    return rm_rc;
}

bool LinuxCgroupFillStatBuffer(const proc::cgroup::CgroupFsStatInfo& info, u8* out_stat_144)
{
    if (out_stat_144 == nullptr || info.type == proc::cgroup::CgroupFsNodeType::None)
    {
        return false;
    }

    const bool is_dir = (info.type == proc::cgroup::CgroupFsNodeType::Directory);
    const u32 st_mode = (is_dir ? kStatModeDir : kStatModeReg) | (info.mode & 0x0FFFu);
    const u64 st_nlink = is_dir ? 2ULL : 1ULL;
    const u64 st_size = is_dir ? 0ULL : static_cast<u64>(info.size);
    FillStatRaw(out_stat_144, ComputeInode(info), st_nlink, st_mode, st_size);
    return true;
}

i64 LinuxCgroupStatToBuf(const char* canon_path, u8* out_stat_144)
{
    if (out_stat_144 == nullptr)
    {
        return kErrInval;
    }

    char rel_path[proc::cgroup::kCgroupFsMaxPath];
    const i64 path_rc = TranslatePathOrErrno(canon_path, rel_path);
    if (path_rc != 0)
    {
        return path_rc;
    }

    proc::cgroup::CgroupFsStatInfo info{};
    const i64 rc = proc::cgroup::CgroupFsStat(nullptr, rel_path, &info);
    if (rc != 0)
    {
        ExtControlFile ext_kind = ExtControlFile::None;
        u32 ext_cg_id = proc::cgroup::kCgroupInvalidId;
        if (rc == kErrNoEnt && ResolveExtendedControlFile(rel_path, &ext_kind, &ext_cg_id))
        {
            return FillExtendedStatBuffer(ext_cg_id, ext_kind, out_stat_144) ? 0 : kErrInval;
        }
        return rc;
    }
    return LinuxCgroupFillStatBuffer(info, out_stat_144) ? 0 : kErrInval;
}

i64 LinuxCgroupFstatToBuf(const core::Process::LinuxFd& snap, u8* out_stat_144)
{
    if (out_stat_144 == nullptr)
    {
        return kErrInval;
    }

    char rel_path[proc::cgroup::kCgroupFsMaxPath];
    const i64 path_rc = ResolveFdToRelPath(snap, rel_path);
    if (path_rc != 0)
    {
        return path_rc;
    }

    proc::cgroup::CgroupFsStatInfo info{};
    const i64 rc = proc::cgroup::CgroupFsStat(nullptr, rel_path, &info);
    if (rc == 0)
    {
        return LinuxCgroupFillStatBuffer(info, out_stat_144) ? 0 : kErrInval;
    }
    if (rc == kErrNoEnt)
    {
        ExtControlFile ext_kind = ExtControlFile::None;
        u32 ext_cg_id = proc::cgroup::kCgroupInvalidId;
        if (ResolveExtendedControlFile(rel_path, &ext_kind, &ext_cg_id))
        {
            return FillExtendedStatBuffer(ext_cg_id, ext_kind, out_stat_144) ? 0 : kErrInval;
        }
        // Open descriptor whose backing cgroup directory was removed: keep
        // fstat(2) POSIX-valid with st_nlink == 0.
        const bool is_dir = (snap.vfs_subkind == kLinuxCgroupSubkindDir);
        const u32 st_mode = is_dir ? (kStatModeDir | proc::cgroup::kCgroupFsModeDir)
                                   : (kStatModeReg | proc::cgroup::kCgroupFsModeRwFile);
        const u64 st_ino = (is_dir ? kCgroupDirInoBase : kCgroupFileInoBase) + static_cast<u64>(snap.first_cluster);
        FillStatRaw(out_stat_144, st_ino, 0ULL, st_mode, is_dir ? 0ULL : static_cast<u64>(snap.size));
        return 0;
    }
    return rc;
}

i64 LinuxCgroupStat(const char* canon_path, u64 user_stat_buf)
{
    if (user_stat_buf == 0ULL)
    {
        return kErrFault;
    }
    u8 stat_buf[144];
    const i64 rc = LinuxCgroupStatToBuf(canon_path, stat_buf);
    if (rc != 0)
    {
        return rc;
    }
    if (!mm::CopyToUser(reinterpret_cast<void*>(user_stat_buf), stat_buf, sizeof(stat_buf)))
    {
        return kErrFault;
    }
    return 0;
}

i64 LinuxCgroupFstat(const core::Process::LinuxFd& snap, u64 user_stat_buf)
{
    if (!LinuxCgroupIsFd(snap))
    {
        return kErrBadf;
    }
    if (user_stat_buf == 0ULL)
    {
        return kErrFault;
    }
    u8 stat_buf[144];
    const i64 rc = LinuxCgroupFstatToBuf(snap, stat_buf);
    if (rc != 0)
    {
        return rc;
    }
    if (!mm::CopyToUser(reinterpret_cast<void*>(user_stat_buf), stat_buf, sizeof(stat_buf)))
    {
        return kErrFault;
    }
    return 0;
}

i64 LinuxCgroupReadKernel(const core::Process::LinuxFd& snap, u64 offset, void* kernel_dst, u64 count)
{
    char rel_path[proc::cgroup::kCgroupFsMaxPath];
    const i64 path_rc = ResolveFdToRelPath(snap, rel_path);
    if (path_rc != 0)
    {
        return path_rc;
    }
    if (snap.vfs_subkind == kLinuxCgroupSubkindDir)
    {
        return kErrIsDir;
    }
    if (count == 0ULL)
    {
        return 0;
    }
    if (kernel_dst == nullptr)
    {
        return kErrInval;
    }
    const u64 to_read = (count > kCgroupMaxReadChunk) ? kCgroupMaxReadChunk : count;
    ExtControlFile ext_kind = ExtControlFile::None;
    u32 ext_cg_id = proc::cgroup::kCgroupInvalidId;
    if (ResolveExtendedControlFile(rel_path, &ext_kind, &ext_cg_id))
    {
        return ReadExtendedControlFile(ext_cg_id, ext_kind, offset, static_cast<char*>(kernel_dst),
                                       static_cast<usize>(to_read));
    }
    return proc::cgroup::CgroupFsRead(nullptr, rel_path, offset, static_cast<char*>(kernel_dst),
                                      static_cast<usize>(to_read));
}

i64 LinuxCgroupRead(const core::Process::LinuxFd& snap, u64 user_buf, u64 count, u64 offset, u64* out_new_offset)
{
    if (!LinuxCgroupIsFd(snap))
    {
        return kErrBadf;
    }
    if (snap.vfs_subkind == kLinuxCgroupSubkindDir)
    {
        return kErrIsDir;
    }
    if (count == 0ULL)
    {
        if (out_new_offset != nullptr)
        {
            *out_new_offset = offset;
        }
        return 0;
    }
    if (user_buf == 0ULL)
    {
        return kErrFault;
    }

    const u64 limit = (count > kCgroupMaxReadChunk) ? kCgroupMaxReadChunk : count;
    char kbuf[512];
    u64 total = 0ULL;

    while (total < limit)
    {
        const u64 remaining = limit - total;
        const u64 chunk = (remaining < sizeof(kbuf)) ? remaining : static_cast<u64>(sizeof(kbuf));
        const i64 got = LinuxCgroupReadKernel(snap, offset + total, kbuf, chunk);
        if (got < 0)
        {
            if (total > 0ULL)
            {
                break;
            }
            return got;
        }
        if (got == 0)
        {
            break;
        }
        if (!mm::CopyToUser(reinterpret_cast<void*>(user_buf + total), kbuf, static_cast<u64>(got)))
        {
            if (total > 0ULL)
            {
                break;
            }
            return kErrFault;
        }
        total += static_cast<u64>(got);
        if (static_cast<u64>(got) < chunk)
        {
            break;
        }
    }

    if (out_new_offset != nullptr)
    {
        *out_new_offset = offset + total;
    }
    return static_cast<i64>(total);
}

i64 LinuxCgroupWriteKernel(const core::Process* caller, const core::Process::LinuxFd& snapshot, const char* kernel_src,
                           usize len)
{
    char rel_path[proc::cgroup::kCgroupFsMaxPath];
    const i64 path_rc = ResolveFdToRelPath(snapshot, rel_path);
    if (path_rc != 0)
    {
        return path_rc;
    }
    if (snapshot.vfs_subkind == kLinuxCgroupSubkindDir)
    {
        return kErrIsDir;
    }
    return WriteCgroupRelPathValidated(caller, rel_path, kernel_src, len);
}

i64 LinuxCgroupWrite(core::Process* p, const core::Process::LinuxFd& snap, u64 user_buf, u64 count)
{
    char rel_path[proc::cgroup::kCgroupFsMaxPath];
    const i64 path_rc = ResolveFdToRelPath(snap, rel_path);
    if (path_rc != 0)
    {
        return path_rc;
    }
    if (snap.vfs_subkind == kLinuxCgroupSubkindDir)
    {
        return kErrIsDir;
    }
    if (!CanMutateCgroup(p))
    {
        core::RecordSandboxDenial(core::kCapServiceControl);
        return kErrAcces;
    }
    if (count == 0ULL)
    {
        return 0;
    }
    if (user_buf == 0ULL)
    {
        return kErrFault;
    }
    if (count > static_cast<u64>(proc::cgroup::kCgroupFsMaxWriteLen))
    {
        return kErrInval;
    }

    char kbuf[proc::cgroup::kCgroupFsMaxWriteLen];
    if (!mm::CopyFromUser(kbuf, reinterpret_cast<const void*>(user_buf), count))
    {
        return kErrFault;
    }

    return WriteCgroupRelPathValidated(p, rel_path, kbuf, static_cast<usize>(count));
}

i64 LinuxCgroupGetdents64(const core::Process::LinuxFd& snap, u64 user_dirp, u64 count, u64* cursor)
{
    char rel_path[proc::cgroup::kCgroupFsMaxPath];
    const i64 path_rc = ResolveFdToRelPath(snap, rel_path);
    if (path_rc != 0)
    {
        return path_rc;
    }
    if (snap.vfs_subkind != kLinuxCgroupSubkindDir)
    {
        return kErrNotDir;
    }
    if (cursor == nullptr)
    {
        return kErrInval;
    }
    if (count == 0ULL)
    {
        return 0;
    }
    if (user_dirp == 0ULL)
    {
        return kErrFault;
    }

    u8 stage[1024];
    u64 emitted = 0ULL;
    u64 next_cursor = *cursor;
    bool buffer_too_small = false;

    {
        CgroupLinuxLockGuard guard(g_getdents_lock);

        proc::cgroup::CgroupFsStatInfo dir_stat{};
        const i64 st_rc = proc::cgroup::CgroupFsStat(nullptr, rel_path, &dir_stat);
        if (st_rc != 0)
        {
            return st_rc;
        }
        if (dir_stat.type != proc::cgroup::CgroupFsNodeType::Directory)
        {
            return kErrNotDir;
        }

        const i64 listed = proc::cgroup::CgroupFsListDir(nullptr, rel_path, g_getdents_entries,
                                                         proc::cgroup::kCgroupFsMaxDirEntries, nullptr);
        if (listed < 0)
        {
            return listed;
        }

        // Cursor layout: ".", "..", the Linux-bridge control files
        // (memory.events, pids.events, io.max — resolvable by lookup, so they
        // must enumerate too), then CgroupFsListDir's files and child dirs.
        constexpr u64 kExtFirst = 2ULL;
        constexpr u64 kListedFirst = kExtFirst + kLinuxCgroupExtControlFileCount;
        const u64 total_entries = kListedFirst + static_cast<u64>(listed);
        const u64 max_emit = (count < static_cast<u64>(sizeof(stage))) ? count : static_cast<u64>(sizeof(stage));

        while (next_cursor < total_entries)
        {
            const char* name = nullptr;
            u64 d_ino = 0ULL;
            u8 d_type = kDtReg;

            if (next_cursor == 0ULL)
            {
                name = ".";
                d_ino = kCgroupDirInoBase + static_cast<u64>(dir_stat.cgroup_id);
                d_type = kDtDir;
            }
            else if (next_cursor == 1ULL)
            {
                name = "..";
                d_ino = kCgroupDirInoBase;
                d_type = kDtDir;
            }
            else if (next_cursor < kListedFirst)
            {
                const auto kind = static_cast<ExtControlFile>(next_cursor - kExtFirst + 1ULL);
                name = ExtendedControlFileName(kind);
                d_ino = kCgroupFileInoBase + (static_cast<u64>(dir_stat.cgroup_id) << 8u) + 0x40ULL +
                        static_cast<u64>(kind);
                d_type = kDtReg;
            }
            else
            {
                const u64 idx = next_cursor - kListedFirst;
                const proc::cgroup::CgroupFsDirEntry& ent = g_getdents_entries[idx];
                name = ent.name;
                if (ent.type == proc::cgroup::CgroupFsNodeType::Directory)
                {
                    d_ino = kCgroupDirInoBase + static_cast<u64>(ent.cgroup_id);
                    d_type = kDtDir;
                }
                else
                {
                    d_ino = kCgroupFileInoBase + (static_cast<u64>(ent.cgroup_id) << 8u) + (idx + 1ULL);
                    d_type = kDtReg;
                }
            }

            const u32 rec_len = ComputeDirent64RecordLen(name, nullptr);
            if (emitted + static_cast<u64>(rec_len) > max_emit)
            {
                if (emitted == 0ULL && static_cast<u64>(rec_len) > count)
                {
                    buffer_too_small = true;
                }
                break;
            }

            const u32 packed = PackDirent64Record(stage + emitted, max_emit - emitted, d_ino,
                                                  static_cast<i64>(next_cursor + 1ULL), d_type, name);
            if (packed == 0u)
            {
                break;
            }
            emitted += static_cast<u64>(packed);
            ++next_cursor;
        }
    }

    if (emitted == 0ULL)
    {
        return buffer_too_small ? kErrInval : 0;
    }

    if (!mm::CopyToUser(reinterpret_cast<void*>(user_dirp), stage, emitted))
    {
        return kErrFault;
    }
    *cursor = next_cursor;
    return static_cast<i64>(emitted);
}

void LinuxCgroupOnProcessExit(u32 pid)
{
    if (pid == 0u)
    {
        return;
    }
    {
        // Every thread of the process has exited by now, so no row should
        // remain; drop any stragglers so a recycled pid never inherits them.
        // CgroupDetachPid below releases whatever task units are still
        // charged on the entry.
        CgroupLinuxLockGuard guard(g_ext_lock);
        for (u32 i = 0u; i < kLinuxCgroupMaxThreadCharges; ++i)
        {
            if (g_thread_charges[i].state != ThreadChargeState::Free && g_thread_charges[i].pid == pid)
            {
                SetThreadChargeRowLocked(i, ThreadChargeSlot{});
            }
        }
    }
    (void)proc::cgroup::CgroupDetachPid(pid);
}

bool LinuxCgroupCheckForkAllowed(u32 parent_pid)
{
    if (parent_pid == 0u)
    {
        return true;
    }
    return proc::cgroup::CgroupCanForkPid(parent_pid);
}

bool LinuxCgroupAttachChildOnFork(u32 parent_pid, u32 child_pid)
{
    if (parent_pid == 0u || child_pid == 0u)
    {
        return true;
    }
    const proc::cgroup::CgroupStatus st = proc::cgroup::CgroupForkPid(parent_pid, child_pid);
    if (st == proc::cgroup::CgroupStatus::PidsLimitExceeded)
    {
        const u32 cg_id = proc::cgroup::CgroupLookupPid(parent_pid);
        if (cg_id != proc::cgroup::kCgroupInvalidId)
        {
            RecordPidsMaxEventChain(cg_id);
        }
        return false;
    }
    return st == proc::cgroup::CgroupStatus::Ok || st == proc::cgroup::CgroupStatus::NotFound;
}

i64 LinuxCgroupReserveThreadCharge(u32 pid, u32* out_slot)
{
    if (out_slot == nullptr)
    {
        return kErrInval;
    }
    *out_slot = kLinuxCgroupNoThreadCharge;
    if (pid == 0u)
    {
        return 0;
    }
    const proc::cgroup::CgroupStatus st = proc::cgroup::CgroupChargePidTask(pid);
    if (st == proc::cgroup::CgroupStatus::NotFound)
    {
        return 0; // unattached process: no cgroup constrains its threads
    }
    if (st == proc::cgroup::CgroupStatus::PidsLimitExceeded)
    {
        const u32 cg_id = proc::cgroup::CgroupLookupPid(pid);
        if (cg_id != proc::cgroup::kCgroupInvalidId)
        {
            RecordPidsMaxEventChain(cg_id);
        }
        return kErrAgain;
    }
    if (st != proc::cgroup::CgroupStatus::Ok)
    {
        return kErrAgain;
    }
    {
        CgroupLinuxLockGuard guard(g_ext_lock);
        for (u32 i = 0u; i < kLinuxCgroupMaxThreadCharges; ++i)
        {
            if (g_thread_charges[i].state == ThreadChargeState::Free)
            {
                ThreadChargeSlot pending{};
                pending.tid = 0u;
                pending.pid = pid;
                pending.state = ThreadChargeState::Pending;
                SetThreadChargeRowLocked(i, pending);
                *out_slot = i;
                return 0;
            }
        }
    }
    // GAP: fixed ledger (kLinuxCgroupMaxThreadCharges rows) — a cgroup-attached
    // process cannot start a thread once every row is live; revisit when the
    // ledger moves onto the Task itself.
    (void)proc::cgroup::CgroupUnchargePidTask(pid);
    return kErrAgain;
}

void LinuxCgroupBindThreadCharge(u32 slot, u64 tid)
{
    if (slot >= kLinuxCgroupMaxThreadCharges || tid == 0u)
    {
        return;
    }
    CgroupLinuxLockGuard guard(g_ext_lock);
    if (g_thread_charges[slot].state == ThreadChargeState::Pending)
    {
        ThreadChargeSlot bound = g_thread_charges[slot];
        bound.tid = tid;
        bound.state = ThreadChargeState::Bound;
        SetThreadChargeRowLocked(slot, bound);
    }
}

void LinuxCgroupCancelThreadCharge(u32 slot)
{
    if (slot >= kLinuxCgroupMaxThreadCharges)
    {
        return;
    }
    u32 pid = 0u;
    {
        CgroupLinuxLockGuard guard(g_ext_lock);
        if (g_thread_charges[slot].state == ThreadChargeState::Free)
        {
            return;
        }
        pid = g_thread_charges[slot].pid;
        SetThreadChargeRowLocked(slot, ThreadChargeSlot{});
    }
    (void)proc::cgroup::CgroupUnchargePidTask(pid);
}

void LinuxCgroupOnTaskExit(u64 tid)
{
    if (tid == 0u)
    {
        return;
    }
    // Fast path: every Linux task exit lands here; with no Bound row there is
    // nothing to release, so skip g_ext_lock and the ledger scan.
    if (BoundThreadChargesLoad() == 0u)
    {
        return;
    }
    u32 pid = 0u;
    {
        CgroupLinuxLockGuard guard(g_ext_lock);
        ++g_thread_charge_exit_scans;
        for (u32 i = 0u; i < kLinuxCgroupMaxThreadCharges; ++i)
        {
            if (g_thread_charges[i].state == ThreadChargeState::Bound && g_thread_charges[i].tid == tid)
            {
                pid = g_thread_charges[i].pid;
                SetThreadChargeRowLocked(i, ThreadChargeSlot{});
                break;
            }
        }
    }
    if (pid != 0u)
    {
        (void)proc::cgroup::CgroupUnchargePidTask(pid);
    }
}

u32 LinuxCgroupThreadChargeCount(u32 pid)
{
    u32 count = 0u;
    CgroupLinuxLockGuard guard(g_ext_lock);
    for (u32 i = 0u; i < kLinuxCgroupMaxThreadCharges; ++i)
    {
        if (g_thread_charges[i].state != ThreadChargeState::Free && g_thread_charges[i].pid == pid)
        {
            ++count;
        }
    }
    return count;
}

void LinuxCgroupGetThreadChargeStats(LinuxCgroupThreadChargeStats* out)
{
    if (out == nullptr)
    {
        return;
    }
    CgroupLinuxLockGuard guard(g_ext_lock);
    u32 recount = 0u;
    for (u32 i = 0u; i < kLinuxCgroupMaxThreadCharges; ++i)
    {
        if (g_thread_charges[i].state == ThreadChargeState::Bound)
        {
            ++recount;
        }
    }
    out->bound_rows = BoundThreadChargesLoad();
    out->bound_rows_recount = recount;
    out->exit_scans = g_thread_charge_exit_scans;
}

#if defined(DUETOS_HOSTED_TEST) || defined(DUETOS_HOST_TEST)
void LinuxCgroupSetRmdirMidpointHookForTest(void (*hook)())
{
    g_rmdir_midpoint_hook_for_test = hook;
}
#endif

void LinuxCgroupResetExtendedStateForTest()
{
    CgroupLinuxLockGuard guard(g_ext_lock);
    for (u32 i = 0u; i < proc::cgroup::kCgroupMaxNodes; ++i)
    {
        g_ext_states[i] = CgroupExtendedState{};
    }
    for (u32 i = 0u; i < kLinuxCgroupMaxThreadCharges; ++i)
    {
        SetThreadChargeRowLocked(i, ThreadChargeSlot{});
    }
    g_thread_charge_exit_scans = 0u;
    g_next_io_window_gen = 1ULL;
    RecountActiveIoRulesLocked();
}

// memory.max / memory.high enforcement: Linux brk/mmap/mremap/munmap/execve
// pre-charge via LinuxCgroupChargePidMemoryChecked and reconcile against exact
// per-operation charged owned-page deltas so unmapped holes, file VMAs, and
// borrowed frames never drain memory.current.
// GAP: demand-filled file-VMA page faults and Win32 SYS_VM_* allocations do
// not yet charge memory.max — revisit with a frame-ledger charge hook.
i64 LinuxCgroupChargeMemoryChecked(u32 cgroup_id, u64 bytes, bool* out_high_pressure)
{
    bool high_hit = false;
    const proc::cgroup::CgroupStatus st = proc::cgroup::CgroupChargeMemory(cgroup_id, bytes, &high_hit);
    if (out_high_pressure != nullptr)
    {
        *out_high_pressure = high_hit;
    }
    if (st == proc::cgroup::CgroupStatus::Ok)
    {
        if (high_hit)
        {
            RecordMemoryEventChain(cgroup_id, false);
        }
        return 0;
    }
    if (st == proc::cgroup::CgroupStatus::MemoryLimitExceeded)
    {
        RecordMemoryEventChain(cgroup_id, true);
        return kErrNoMem;
    }
    if (st == proc::cgroup::CgroupStatus::NotFound)
    {
        return kErrNoEnt;
    }
    return kErrInval;
}

i64 LinuxCgroupUnchargeMemory(u32 cgroup_id, u64 bytes)
{
    const proc::cgroup::CgroupStatus st = proc::cgroup::CgroupUnchargeMemory(cgroup_id, bytes);
    if (st == proc::cgroup::CgroupStatus::Ok)
    {
        return 0;
    }
    if (st == proc::cgroup::CgroupStatus::NotFound)
    {
        return kErrNoEnt;
    }
    return kErrInval;
}

i64 LinuxCgroupChargePidMemoryChecked(u32 pid, u64 bytes, bool* out_high_pressure)
{
    if (out_high_pressure != nullptr)
    {
        *out_high_pressure = false;
    }
    if (pid == 0u || bytes == 0u)
    {
        return 0;
    }
    bool high_hit = false;
    const proc::cgroup::CgroupStatus st = proc::cgroup::CgroupChargePidMemory(pid, bytes, &high_hit);
    if (out_high_pressure != nullptr)
    {
        *out_high_pressure = high_hit;
    }
    if (st == proc::cgroup::CgroupStatus::NotFound)
    {
        return 0; // unattached process: unconstrained
    }
    if (st == proc::cgroup::CgroupStatus::Ok)
    {
        if (high_hit)
        {
            const u32 cg_id = proc::cgroup::CgroupLookupPid(pid);
            if (cg_id != proc::cgroup::kCgroupInvalidId)
            {
                RecordMemoryEventChain(cg_id, false);
            }
        }
        return 0;
    }
    if (st == proc::cgroup::CgroupStatus::MemoryLimitExceeded)
    {
        const u32 cg_id = proc::cgroup::CgroupLookupPid(pid);
        if (cg_id != proc::cgroup::kCgroupInvalidId)
        {
            RecordMemoryEventChain(cg_id, true);
        }
        return kErrNoMem;
    }
    return kErrInval;
}

void LinuxCgroupUnchargePidMemoryClamped(u32 pid, u64 bytes)
{
    if (pid == 0u || bytes == 0u)
    {
        return;
    }
    (void)proc::cgroup::CgroupUnchargePidMemoryClamped(pid, bytes, nullptr);
}

// Per-operation memory reconciliation: callers pass the exact counts of charged
// owned pages freed (`freed_pages`) and mapped (`mapped_pages`) by THIS VM
// operation (never a global AS snapshot that could race demand faults or
// truncate revocations).
// GAP: fork(2) COW shared frames remain charged to the parent (child starts at
// memory_bytes=0; clamped uncharge prevents child munmap from underflowing the
// parent) — revisit with shared-frame cgroup ownership attribution.
void LinuxCgroupReconcilePidMemory(u32 pid, u64 precharged_bytes, u64 freed_pages, u64 mapped_pages, u64 page_size)
{
    if (pid == 0u || page_size == 0u)
    {
        return;
    }
    if (mapped_pages >= freed_pages)
    {
        const u64 delta_pages = mapped_pages - freed_pages;
        const u64 actual_grow = (delta_pages > (kMaxU64Val / page_size)) ? kMaxU64Val : (delta_pages * page_size);
        if (precharged_bytes > actual_grow)
        {
            LinuxCgroupUnchargePidMemoryClamped(pid, precharged_bytes - actual_grow);
        }
        else if (actual_grow > precharged_bytes)
        {
            // Best-effort top-up if an operation grew slightly beyond precharge.
            (void)LinuxCgroupChargePidMemoryChecked(pid, actual_grow - precharged_bytes, nullptr);
        }
        return;
    }
    const u64 shrink_pages = freed_pages - mapped_pages;
    const u64 actual_shrink = (shrink_pages > (kMaxU64Val / page_size)) ? kMaxU64Val : (shrink_pages * page_size);
    const u64 refund =
        (actual_shrink > (kMaxU64Val - precharged_bytes)) ? kMaxU64Val : (precharged_bytes + actual_shrink);
    LinuxCgroupUnchargePidMemoryClamped(pid, refund);
}

bool LinuxCgroupGetMemoryEvents(u32 cgroup_id, LinuxCgroupMemoryEvents* out)
{
    if (out == nullptr || cgroup_id >= proc::cgroup::kCgroupMaxNodes)
    {
        return false;
    }
    CgroupLinuxLockGuard guard(g_ext_lock);
    *out = g_ext_states[cgroup_id].mem_events;
    return true;
}

bool LinuxCgroupGetPidsEvents(u32 cgroup_id, LinuxCgroupPidsEvents* out)
{
    if (out == nullptr || cgroup_id >= proc::cgroup::kCgroupMaxNodes)
    {
        return false;
    }
    CgroupLinuxLockGuard guard(g_ext_lock);
    *out = g_ext_states[cgroup_id].pids_events;
    return true;
}

bool LinuxCgroupBackingToDev(u8 vfs_backing, u32 vfs_volume, u32* out_major, u32* out_minor)
{
    if (out_major == nullptr || out_minor == nullptr)
    {
        return false;
    }
    // Matches syscall_file.cpp::FillStatRaw / Fat32StDevForVolume st_dev
    // assignments: FAT32 vol 0 -> 0:1, vol 1 -> 0:2, vol >= 2 -> 0:(16 + vol)
    // so multi-volume FAT32 never collides with RamVol (0:3)..exFAT (0:8).
    switch (vfs_backing)
    {
    case core::Process::kLinuxFdBackingFat32:
        *out_major = 0u;
        *out_minor = (vfs_volume <= 1u) ? (vfs_volume + 1u) : (16u + vfs_volume);
        return true;
    case core::Process::kLinuxFdBackingRamVol:
        *out_major = 0u;
        *out_minor = 3u;
        return true;
    case core::Process::kLinuxFdBackingRamfs:
        *out_major = 0u;
        *out_minor = 4u;
        return true;
    case core::Process::kLinuxFdBackingDuetFs:
        *out_major = 0u;
        *out_minor = 5u;
        return true;
    case core::Process::kLinuxFdBackingExt4:
        *out_major = 0u;
        *out_minor = 6u;
        return true;
    case core::Process::kLinuxFdBackingNtfs:
        *out_major = 0u;
        *out_minor = 7u;
        return true;
    case core::Process::kLinuxFdBackingExfat:
        *out_major = 0u;
        *out_minor = 8u;
        return true;
    default:
        return false;
    }
}

bool LinuxCgroupHasActiveIoRules()
{
    return ActiveIoRulesLoad() != 0u;
}

// io.max enforcement: Linux regular-file read/write/pread/pwrite/readv/writev
// paths charge 1-second rolling per-cgroup per-device byte/IOPS windows here
// and sleep in bounded slices when throttled.
// GAP: Win32/native file_route.cpp I/O and async page-cache writeback do not
// yet charge io.max — revisit with block-layer request accounting.
u64 LinuxCgroupChargePidIo(u32 pid, u32 dev_major, u32 dev_minor, bool is_write, u64 bytes, u64 now_us,
                           LinuxCgroupIoChargeReceipt* receipt_out)
{
    if (receipt_out != nullptr)
    {
        *receipt_out = LinuxCgroupIoChargeReceipt{};
    }
    if (pid == 0u || ActiveIoRulesLoad() == 0u)
    {
        return 0u;
    }
    const u32 cg_id = proc::cgroup::CgroupLookupPid(pid);
    if (cg_id == proc::cgroup::kCgroupInvalidId)
    {
        return 0u;
    }
    u32 chain[proc::cgroup::kCgroupMaxDepth + 1u];
    const u32 chain_len = CollectAncestorChain(cg_id, chain);
    if (chain_len == 0u)
    {
        return 0u;
    }

    CgroupLinuxLockGuard guard(g_ext_lock);
    u64 max_wait_us = 0u;
    for (u32 i = 0u; i < chain_len; ++i)
    {
        LinuxCgroupIoRule* rules = g_ext_states[chain[i]].io_rules;
        IoRuleWindow* windows = g_ext_states[chain[i]].io_windows;
        for (u32 r = 0u; r < kLinuxCgroupIoMaxRules; ++r)
        {
            if (!rules[r].in_use || rules[r].dev_major != dev_major || rules[r].dev_minor != dev_minor)
            {
                continue;
            }
            IoRuleWindow& win = windows[r];
            // Never reset an already-anchored window when a concurrent caller
            // sampled `now_us` before g_ext_lock and arrived out of order
            // (`now_us < win.window_start_us`): clamp to `window_start_us` so
            // window time advances monotonically in lock-acquisition order.
            const u64 eff_now = (win.anchored && now_us < win.window_start_us) ? win.window_start_us : now_us;
            if (!win.anchored || (eff_now - win.window_start_us) >= kIoWindowUs)
            {
                win = IoRuleWindow{};
                win.anchored = true;
                win.window_start_us = eff_now;
                win.window_gen = g_next_io_window_gen++;
                if (g_next_io_window_gen == 0ULL)
                {
                    g_next_io_window_gen = 1ULL;
                }
            }
            const u64 bps_lim = is_write ? rules[r].wbps : rules[r].rbps;
            const u64 iops_lim = is_write ? rules[r].wiops : rules[r].riops;
            const u64 cur_bytes = is_write ? win.write_bytes : win.read_bytes;
            const u64 cur_iops = is_write ? win.write_iops : win.read_iops;

            // Admit a single oversized op on an empty window (cur_bytes == 0,
            // bps_lim > 0) so a request larger than 1s budget cannot livelock;
            // subsequent ops throttle until the window rolls over.
            const bool bps_over =
                (bps_lim != kLinuxCgroupIoUnlimited) &&
                (bps_lim == 0u || (cur_bytes > 0u && (bytes > kMaxU64Val - cur_bytes || cur_bytes + bytes > bps_lim)));
            const bool iops_over = (iops_lim != kLinuxCgroupIoUnlimited) && (cur_iops >= iops_lim);
            if (bps_over || iops_over)
            {
                ++rules[r].throttled_ops;
                const u64 elapsed = eff_now - win.window_start_us;
                const u64 rem = (elapsed < kIoWindowUs) ? (kIoWindowUs - elapsed) : 1ULL;
                if (rem > max_wait_us)
                {
                    max_wait_us = rem;
                }
            }
        }
    }
    if (max_wait_us > 0u)
    {
        return max_wait_us;
    }

    if (receipt_out != nullptr)
    {
        receipt_out->count = 0u;
        receipt_out->is_write = is_write;
        receipt_out->charged_bytes = bytes;
    }
    for (u32 i = 0u; i < chain_len; ++i)
    {
        LinuxCgroupIoRule* rules = g_ext_states[chain[i]].io_rules;
        IoRuleWindow* windows = g_ext_states[chain[i]].io_windows;
        for (u32 r = 0u; r < kLinuxCgroupIoMaxRules; ++r)
        {
            if (!rules[r].in_use || rules[r].dev_major != dev_major || rules[r].dev_minor != dev_minor)
            {
                continue;
            }
            IoRuleWindow& win = windows[r];
            if (is_write)
            {
                win.write_bytes = (bytes > kMaxU64Val - win.write_bytes) ? kMaxU64Val : (win.write_bytes + bytes);
                if (win.write_iops < kMaxU64Val)
                {
                    ++win.write_iops;
                }
            }
            else
            {
                win.read_bytes = (bytes > kMaxU64Val - win.read_bytes) ? kMaxU64Val : (win.read_bytes + bytes);
                if (win.read_iops < kMaxU64Val)
                {
                    ++win.read_iops;
                }
            }
            if (receipt_out != nullptr && receipt_out->count < kLinuxCgroupIoReceiptCap)
            {
                receipt_out->entries[receipt_out->count++] = LinuxCgroupIoChargeEntry{chain[i], r, win.window_gen};
            }
        }
    }
    return 0u;
}

void LinuxCgroupRefundPidIoBytes(const LinuxCgroupIoChargeReceipt& receipt, u64 refund_bytes)
{
    if (receipt.count == 0u || refund_bytes == 0u || ActiveIoRulesLoad() == 0u)
    {
        return;
    }
    const u64 capped_refund = (refund_bytes > receipt.charged_bytes) ? receipt.charged_bytes : refund_bytes;
    const u32 count = (receipt.count <= kLinuxCgroupIoReceiptCap) ? receipt.count : kLinuxCgroupIoReceiptCap;
    CgroupLinuxLockGuard guard(g_ext_lock);
    for (u32 i = 0u; i < count; ++i)
    {
        const LinuxCgroupIoChargeEntry& e = receipt.entries[i];
        if (e.cg_id >= proc::cgroup::kCgroupMaxNodes || e.rule_idx >= kLinuxCgroupIoMaxRules || e.window_gen == 0ULL)
        {
            continue;
        }
        const LinuxCgroupIoRule& rule = g_ext_states[e.cg_id].io_rules[e.rule_idx];
        IoRuleWindow& win = g_ext_states[e.cg_id].io_windows[e.rule_idx];
        if (!rule.in_use || !win.anchored || win.window_gen != e.window_gen)
        {
            continue;
        }
        u64& field = receipt.is_write ? win.write_bytes : win.read_bytes;
        field = (field > capped_refund) ? (field - capped_refund) : 0u;
    }
}

bool LinuxCgroupGetIoRule(u32 cgroup_id, u32 dev_major, u32 dev_minor, LinuxCgroupIoRule* out)
{
    if (out == nullptr || cgroup_id >= proc::cgroup::kCgroupMaxNodes)
    {
        return false;
    }
    CgroupLinuxLockGuard guard(g_ext_lock);
    const LinuxCgroupIoRule* rules = g_ext_states[cgroup_id].io_rules;
    for (u32 r = 0u; r < kLinuxCgroupIoMaxRules; ++r)
    {
        if (rules[r].in_use && rules[r].dev_major == dev_major && rules[r].dev_minor == dev_minor)
        {
            *out = rules[r];
            return true;
        }
    }
    return false;
}

bool LinuxCgroupEvaluateIoThrottle(u32 cgroup_id, u32 dev_major, u32 dev_minor, bool is_write, u64 bytes_in_window,
                                   u64 iops_in_window)
{
    u32 chain[proc::cgroup::kCgroupMaxDepth + 1u];
    const u32 chain_len = CollectAncestorChain(cgroup_id, chain);
    if (chain_len == 0u)
    {
        return true;
    }

    CgroupLinuxLockGuard guard(g_ext_lock);
    for (u32 i = 0u; i < chain_len; ++i)
    {
        LinuxCgroupIoRule* rules = g_ext_states[chain[i]].io_rules;
        for (u32 r = 0u; r < kLinuxCgroupIoMaxRules; ++r)
        {
            if (!rules[r].in_use || rules[r].dev_major != dev_major || rules[r].dev_minor != dev_minor)
            {
                continue;
            }
            const u64 bps_lim = is_write ? rules[r].wbps : rules[r].rbps;
            const u64 iops_lim = is_write ? rules[r].wiops : rules[r].riops;
            if ((bps_lim != kLinuxCgroupIoUnlimited && bytes_in_window > bps_lim) ||
                (iops_lim != kLinuxCgroupIoUnlimited && iops_in_window > iops_lim))
            {
                ++rules[r].throttled_ops;
                return false;
            }
        }
    }
    return true;
}

void CgroupLinuxSelfTest()
{
    // 1. Path predicate and mount-prefix stripping.
    char rel[proc::cgroup::kCgroupFsMaxPath];
    if (!LinuxCgroupIsPath("/sys/fs/cgroup") || !LinuxCgroupIsPath("/sys/fs/cgroup/") ||
        !LinuxCgroupIsPath("/sys/fs/cgroup/app/cpu.max") || LinuxCgroupIsPath(nullptr) ||
        LinuxCgroupIsPath("/sys/fs/cgroup2") || LinuxCgroupIsPath("/sys/fs/cgro") || LinuxCgroupIsPath("/proc/cpuinfo"))
    {
        EmitSelfTestFail("path-predicate");
        return;
    }

    if (!LinuxCgroupToRelativePath("/sys/fs/cgroup", rel, sizeof(rel)) || !StrEqLocal(rel, "/") ||
        !LinuxCgroupToRelativePath("/sys/fs/cgroup/", rel, sizeof(rel)) || !StrEqLocal(rel, "/") ||
        !LinuxCgroupToRelativePath("/sys/fs/cgroup/app/cpu.max", rel, sizeof(rel)) ||
        !StrEqLocal(rel, "/app/cpu.max") || LinuxCgroupToRelativePath("/sys/fs/cgroup2/app", rel, sizeof(rel)) ||
        LinuxCgroupToRelativePath("/sys/fs/cgroup/app/cpu.max", rel, 4u))
    {
        EmitSelfTestFail("path-translate");
        return;
    }

    // 2. Isolated cgroup v2 table + stat ABI + dirent64 record packing.
    proc::cgroup::CgroupTableInit(&g_selftest_table);
    proc::cgroup::CgroupFsResetMetadata(&g_selftest_table);

    u32 app_id = proc::cgroup::kCgroupInvalidId;
    if (proc::cgroup::CgroupFsMkdir(&g_selftest_table, "/w22", &app_id) != 0 ||
        proc::cgroup::CgroupFsWrite(&g_selftest_table, "/w22/cpu.max", "25000 100000\n", 13u) != 13 ||
        proc::cgroup::CgroupFsWrite(&g_selftest_table, "/w22/cgroup.controllers", "cpu\n", 4u) != kErrAcces)
    {
        EmitSelfTestFail("cgroup-fs-roundtrip");
        return;
    }

    char read_buf[64];
    const i64 read_n =
        proc::cgroup::CgroupFsRead(&g_selftest_table, "/w22/cpu.max", 0u, read_buf, sizeof(read_buf) - 1u);
    if (read_n <= 0)
    {
        EmitSelfTestFail("cgroup-fs-read");
        return;
    }
    read_buf[static_cast<usize>(read_n)] = '\0';
    if (!StrEqLocal(read_buf, "25000 100000\n"))
    {
        EmitSelfTestFail("cgroup-fs-read-match");
        return;
    }

    proc::cgroup::CgroupFsStatInfo dir_st{};
    proc::cgroup::CgroupFsStatInfo file_st{};
    u8 raw_dir_stat[144];
    u8 raw_file_stat[144];
    if (proc::cgroup::CgroupFsStat(&g_selftest_table, "/w22", &dir_st) != 0 ||
        proc::cgroup::CgroupFsStat(&g_selftest_table, "/w22/cpu.max", &file_st) != 0 ||
        !LinuxCgroupFillStatBuffer(dir_st, raw_dir_stat) || !LinuxCgroupFillStatBuffer(file_st, raw_file_stat))
    {
        EmitSelfTestFail("stat-fill");
        return;
    }
    if (GetLe64(raw_dir_stat, 0u) != kCgroupDevId || GetLe32(raw_dir_stat, 24u) != (kStatModeDir | 0755u) ||
        GetLe32(raw_file_stat, 24u) != (kStatModeReg | 0644u) || GetLe64(raw_file_stat, 48u) != 13ULL)
    {
        EmitSelfTestFail("stat-abi-fields");
        return;
    }

    const i64 listed = proc::cgroup::CgroupFsListDir(&g_selftest_table, "/w22", g_selftest_dir_entries,
                                                     proc::cgroup::kCgroupFsMaxDirEntries, nullptr);
    u8 dirent_stage[128];
    const u32 dot_len = PackDirent64Record(dirent_stage, sizeof(dirent_stage),
                                           kCgroupDirInoBase + static_cast<u64>(app_id), 1, kDtDir, ".");
    const u32 ctrl_len = PackDirent64Record(dirent_stage + dot_len, sizeof(dirent_stage) - dot_len,
                                            kCgroupFileInoBase + 1ULL, 2, kDtReg, "cpu.max");
    if (listed != static_cast<i64>(proc::cgroup::kCgroupFsControlFileCount) || dot_len == 0u || (dot_len & 7u) != 0u ||
        ctrl_len == 0u || (ctrl_len & 7u) != 0u || dirent_stage[18u] != kDtDir ||
        dirent_stage[dot_len + 18u] != kDtReg || proc::cgroup::CgroupFsRmdir(&g_selftest_table, "/w22") != 0)
    {
        EmitSelfTestFail("dirent64-and-rmdir");
        return;
    }

    // 3. Live Linux RT scheduler syscall wiring self-test step.
    if (!LinuxSchedRtSelfTestStep())
    {
        EmitSelfTestFail("rt-sched-wiring");
        return;
    }

    EmitSelfTestPass("path-bridge+stat+dirent64+rt-sched");
}

} // namespace duetos::subsystems::linux
