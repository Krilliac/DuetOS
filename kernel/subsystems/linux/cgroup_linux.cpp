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
inline constexpr i64 kErrAcces = -13;
inline constexpr i64 kErrFault = -14;
inline constexpr i64 kErrExist = -17;
inline constexpr i64 kErrNotDir = -20;
inline constexpr i64 kErrIsDir = -21;
inline constexpr i64 kErrInval = -22;
inline constexpr i64 kErrNFile = -23;
inline constexpr i64 kErrMFile = -24;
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
using CgroupLinuxLockGuard = sync::SpinLockGuard;
#endif

// Static BSS scratch buffers so kernel stack frames stay strictly < 2 KiB.
constinit proc::cgroup::CgroupFsDirEntry g_getdents_entries[proc::cgroup::kCgroupFsMaxDirEntries] = {};
constinit proc::cgroup::CgroupTable g_selftest_table = {};
constinit proc::cgroup::CgroupFsDirEntry g_selftest_dir_entries[proc::cgroup::kCgroupFsMaxDirEntries] = {};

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
           core::ProcessHasCap(p, core::kCapDebug);
}

// Mutating cgroup v2 hierarchy or resource limits is a system-supervision
// privilege: strictly requires `kCapServiceControl` or `kCapDebug`. Ordinary
// `kCapFsWrite` is NEVER allowed to reconfigure cgroups or move processes.
bool CanMutateCgroup(const core::Process* p)
{
    if (p == nullptr)
    {
        return false;
    }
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

i64 WriteCgroupRelPathValidated(const char* rel_path, const char* kernel_src, usize len)
{
    if (len == 0u)
    {
        return 0;
    }
    if (kernel_src == nullptr || len > static_cast<usize>(proc::cgroup::kCgroupFsMaxWriteLen))
    {
        return kErrInval;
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
        return proc::cgroup::CgroupFsWrite(nullptr, rel_path, kernel_src, len);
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
        if (stat_rc == kErrNoEnt && wants_creat)
        {
            if (!can_mutate)
            {
                core::RecordSandboxDenial(core::kCapServiceControl);
            }
            return kErrAcces;
        }
        return stat_rc;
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
    return proc::cgroup::CgroupFsRmdir(nullptr, rel_path);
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

i64 LinuxCgroupWriteKernel(const core::Process::LinuxFd& snapshot, const char* kernel_src, usize len)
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
    return WriteCgroupRelPathValidated(rel_path, kernel_src, len);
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

    return WriteCgroupRelPathValidated(rel_path, kbuf, static_cast<usize>(count));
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

        const u64 total_entries = 2ULL + static_cast<u64>(listed);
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
            else
            {
                const u64 idx = next_cursor - 2ULL;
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
    return st == proc::cgroup::CgroupStatus::Ok || st == proc::cgroup::CgroupStatus::NotFound;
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
