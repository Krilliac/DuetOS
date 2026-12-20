#include "subsystems/linux/devpts_linux.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "drivers/tty/devpts.h"

#if !defined(DUETOS_HOST_TEST) && !defined(DUETOS_HOSTED_TEST)
#include "mm/paging.h"
#endif

namespace duetos::subsystems::linux
{

#if !defined(DUETOS_HOST_TEST) && !defined(DUETOS_HOSTED_TEST)
namespace internal
{
void LinuxPollEventWake();
i64 LinuxSignalDeliver(core::Process* target, u32 signum);
} // namespace internal
#endif

namespace
{

using drivers::tty::DevPtsActiveHandleCount;
using drivers::tty::DevPtsAddRef;
using drivers::tty::DevPtsCloseHandle;
using drivers::tty::DevPtsDupHandle;
using drivers::tty::DevPtsGetHandleInfo;
using drivers::tty::DevPtsHandle;
using drivers::tty::DevPtsHandleInfo;
using drivers::tty::DevPtsHandleKind;
using drivers::tty::DevPtsIoctl;
using drivers::tty::DevPtsListDir;
using drivers::tty::DevPtsOpenPtmx;
using drivers::tty::DevPtsOpenPts;
using drivers::tty::DevPtsParsePath;
using drivers::tty::DevPtsPollEvents;
using drivers::tty::DevPtsRead;
using drivers::tty::DevPtsReleaseRef;
using drivers::tty::DevPtsWinsize;
using drivers::tty::DevPtsWrite;
using drivers::tty::kDevPtsErrAcces;
using drivers::tty::kDevPtsErrAgain;
using drivers::tty::kDevPtsErrBadf;
using drivers::tty::kDevPtsErrInval;
using drivers::tty::kDevPtsErrIo;
using drivers::tty::kDevPtsErrNoent;
using drivers::tty::kDevPtsErrNotty;
using drivers::tty::kDevPtsOk;
using drivers::tty::kDevPtsPollIn;
using drivers::tty::kDevPtsPollOut;
using drivers::tty::kInvalidDevPtsHandle;
using drivers::tty::kInvalidPtyId;
using drivers::tty::kIoctlFionread;
using drivers::tty::kIoctlTcgets;
using drivers::tty::kIoctlTcsets;
using drivers::tty::kIoctlTcsetsf;
using drivers::tty::kIoctlTcsetsw;
using drivers::tty::kIoctlTiocgptn;
using drivers::tty::kIoctlTiocgwinsz;
using drivers::tty::kIoctlTiocsptlck;
using drivers::tty::kIoctlTiocswinsz;
using drivers::tty::kMaxPtyPairs;
using drivers::tty::PtyActiveCount;
using drivers::tty::PtyTermios;

inline constexpr i64 kErrFault = -14;  // -EFAULT
inline constexpr i64 kErrExist = -17;  // -EEXIST
inline constexpr i64 kErrNotdir = -20; // -ENOTDIR
inline constexpr i64 kErrIsdir = -21;  // -EISDIR

inline constexpr u64 kOAccmode = 0x3ull;
inline constexpr u64 kOWronly = 0x1ull;
inline constexpr u64 kORdwr = 0x2ull;
inline constexpr u64 kOCreat = 0x40ull;
inline constexpr u64 kOExcl = 0x80ull;
inline constexpr u64 kODirectory = 0x10000ull;

inline constexpr u64 kMaxIoPerCall = 4096ull;
inline constexpr usize kIoChunkBytes = 512u;
inline constexpr usize kGetdentsStageBytes = 512u;

inline constexpr u64 kDevPtsFsDevId = 9ull;
inline constexpr u64 kDevPtmxDevId = 5ull;
inline constexpr u64 kDevPtsRootIno = 1ull;
inline constexpr u64 kDevPtmxBaseIno = 0x105ull;
inline constexpr u64 kDevPtsSlaveBaseIno = 3ull;

inline constexpr u32 kModeChrPtmx = 0x21B6u; // S_IFCHR | 0666
inline constexpr u32 kModeChrPts = 0x2190u;  // S_IFCHR | 0620
inline constexpr u32 kModeDirPts = 0x41EDu;  // S_IFDIR | 0755

inline constexpr u8 kDtChr = 2u;
inline constexpr u8 kDtDir = 4u;

constexpr u64 MakeLinuxDev(u64 major, u64 minor)
{
    return ((major & 0xFFFull) << 8u) | (minor & 0xFFull);
}

bool StrEq(const char* a, const char* b)
{
    if (a == nullptr || b == nullptr)
    {
        return false;
    }
    usize i = 0u;
    while (a[i] != '\0' && b[i] != '\0')
    {
        if (a[i] != b[i])
        {
            return false;
        }
        ++i;
    }
    return a[i] == b[i];
}

bool StrStartsWith(const char* s, const char* prefix)
{
    if (s == nullptr || prefix == nullptr)
    {
        return false;
    }
    usize i = 0u;
    while (prefix[i] != '\0')
    {
        if (s[i] != prefix[i])
        {
            return false;
        }
        ++i;
    }
    return true;
}

void CopyBytes(void* dst, const void* src, usize len)
{
    auto* d = static_cast<u8*>(dst);
    const auto* s = static_cast<const u8*>(src);
    for (usize i = 0u; i < len; ++i)
    {
        d[i] = s[i];
    }
}

bool BytesEqual(const void* a, const void* b, usize len)
{
    const auto* pa = static_cast<const u8*>(a);
    const auto* pb = static_cast<const u8*>(b);
    for (usize i = 0u; i < len; ++i)
    {
        if (pa[i] != pb[i])
        {
            return false;
        }
    }
    return true;
}

usize FormatU32Decimal(u32 v, char* out, usize cap)
{
    if (out == nullptr || cap == 0u)
    {
        return 0u;
    }
    char tmp[12] = {};
    usize n = 0u;
    if (v == 0u)
    {
        tmp[n++] = '0';
    }
    else
    {
        while (v > 0u && n < sizeof(tmp))
        {
            tmp[n++] = static_cast<char>('0' + static_cast<char>(v % 10u));
            v /= 10u;
        }
    }
    usize w = 0u;
    while (n > 0u && w + 1u < cap)
    {
        out[w++] = tmp[--n];
    }
    out[w] = '\0';
    return w;
}

void PutLe64(u8* dst, usize off, u64 v)
{
    for (usize i = 0u; i < 8u; ++i)
    {
        dst[off + i] = static_cast<u8>((v >> (i * 8u)) & 0xFFull);
    }
}

void PutLe32(u8* dst, usize off, u32 v)
{
    for (usize i = 0u; i < 4u; ++i)
    {
        dst[off + i] = static_cast<u8>((v >> (i * 8u)) & 0xFFu);
    }
}

void PutLe16(u8* dst, usize off, u16 v)
{
    dst[off] = static_cast<u8>(v & 0xFFu);
    dst[off + 1u] = static_cast<u8>((v >> 8u) & 0xFFu);
}

void FillStat144(u8* out_144, u64 st_dev, u64 st_ino, u64 st_nlink, u32 st_mode, u64 st_rdev)
{
    for (usize i = 0u; i < 144u; ++i)
    {
        out_144[i] = 0u;
    }
    PutLe64(out_144, 0u, st_dev);
    PutLe64(out_144, 8u, st_ino);
    PutLe64(out_144, 16u, st_nlink);
    PutLe32(out_144, 24u, st_mode);
    // st_uid (28) = 0, st_gid (32) = 0, __pad0 (36) = 0
    PutLe64(out_144, 40u, st_rdev);
    PutLe64(out_144, 48u, 0ull);    // st_size
    PutLe64(out_144, 56u, 4096ull); // st_blksize
    PutLe64(out_144, 64u, 0ull);    // st_blocks
}

bool IsPtsIndexActive(u32 pts_idx)
{
    if (pts_idx >= kMaxPtyPairs)
    {
        return false;
    }
    u32 ids[kMaxPtyPairs] = {};
    u32 count = 0u;
    if (DevPtsListDir(ids, kMaxPtyPairs, &count) != kDevPtsOk)
    {
        return false;
    }
    for (u32 i = 0u; i < count; ++i)
    {
        if (ids[i] == pts_idx)
        {
            return true;
        }
    }
    return false;
}

bool NormalizeIoctlCmd(u64 cmd, u32* out_req)
{
    if (out_req == nullptr)
    {
        return false;
    }
    // Accept 32-bit ioctl numbers zero-extended or sign-extended from signed int
    // (common when userland passes `int TIOCGPTN` = 0x80045430).
    if (cmd > 0xFFFFFFFFull && (cmd >> 32u) != 0xFFFFFFFFull)
    {
        return false;
    }
    *out_req = static_cast<u32>(cmd & 0xFFFFFFFFull);
    return true;
}

usize EmitDirent64(u8* dst, usize cap, u64 d_ino, i64 d_off, u8 d_type, const char* name)
{
    if (dst == nullptr || name == nullptr)
    {
        return 0u;
    }
    usize nlen = 0u;
    while (nlen < 63u && name[nlen] != '\0')
    {
        ++nlen;
    }
    usize reclen = (19u + nlen + 1u + 7u) & ~static_cast<usize>(7u);
    if (reclen > cap)
    {
        return 0u;
    }
    PutLe64(dst, 0u, d_ino);
    PutLe64(dst, 8u, static_cast<u64>(d_off));
    PutLe16(dst, 16u, static_cast<u16>(reclen));
    dst[18u] = d_type;
    for (usize i = 0u; i < nlen; ++i)
    {
        dst[19u + i] = static_cast<u8>(name[i]);
    }
    dst[19u + nlen] = 0u;
    for (usize i = 19u + nlen + 1u; i < reclen; ++i)
    {
        dst[i] = 0u;
    }
    return reclen;
}

void EmitSelfTestFail(const char* stage)
{
    arch::SerialWrite("[devpts-linux-selftest] FAIL (");
    arch::SerialWrite(stage != nullptr ? stage : "unknown");
    arch::SerialWrite(")\n");
    KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, 0x2202u);
}

#if !defined(DUETOS_HOST_TEST) && !defined(DUETOS_HOSTED_TEST)

inline constexpr i64 kErrNfile = -23; // -ENFILE
inline constexpr i64 kErrMfile = -24; // -EMFILE
inline constexpr u64 kOCloexec = 0x80000ull;

constinit u64 g_pts_fg_pid[kMaxPtyPairs] = {};

void DeliverPtySignalToFg(drivers::tty::PtyId id, u32 signum, bool skip_self)
{
    if (id >= kMaxPtyPairs)
    {
        return;
    }
    const u64 target_pid = __atomic_load_n(&g_pts_fg_pid[id], __ATOMIC_ACQUIRE);
    if (target_pid == 0ull)
    {
        return;
    }
    if (skip_self)
    {
        const core::Process* cur = core::CurrentProcess();
        if (cur != nullptr && cur->pid == target_pid)
        {
            return;
        }
    }
    core::Process* target = sched::SchedFindProcessByPidRetained(target_pid);
    if (target != nullptr)
    {
        (void)internal::LinuxSignalDeliver(target, signum);
        core::ProcessRelease(target);
    }
}

void LinuxDevPtsSignalCallback(drivers::tty::PtyId id, drivers::tty::PtySignalEvent sig, void*)
{
    u32 signum = 0u;
    bool skip_self = false;
    switch (sig)
    {
    case drivers::tty::PtySignalEvent::SigInt:
        signum = 2u; // SIGINT
        break;
    case drivers::tty::PtySignalEvent::SigQuit:
        signum = 3u; // SIGQUIT
        break;
    case drivers::tty::PtySignalEvent::SigTstp:
        signum = 20u; // SIGTSTP
        break;
    case drivers::tty::PtySignalEvent::SigHup:
        signum = 1u; // SIGHUP
        skip_self = true;
        break;
    default:
        return;
    }
    DeliverPtySignalToFg(id, signum, skip_self);
}

void LinuxDevPtsWinchCallback(drivers::tty::PtyId id, const drivers::tty::PtyWinsize&, void*)
{
    DeliverPtySignalToFg(id, 28u /* SIGWINCH */, false);
}

constexpr u32 LinuxOpenStatusFlags(u64 flags)
{
    constexpr u64 kStatusMask = 0x3ull /* O_ACCMODE */ | 0x400ull /* O_APPEND */ | 0x800ull /* O_NONBLOCK */ |
                                0x1000ull /* O_DSYNC */ | 0x2000ull /* O_ASYNC */ | 0x4000ull /* O_DIRECT */ |
                                0x8000ull /* O_LARGEFILE */ | 0x40000ull /* O_NOATIME */ | 0x100000ull /* __O_SYNC */ |
                                0x200000ull; /* O_PATH */
    return static_cast<u32>(flags & kStatusMask);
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

#endif // !defined(DUETOS_HOST_TEST) && !defined(DUETOS_HOSTED_TEST)

} // namespace

// ===========================================================================
// Path Matching & Classification
// ===========================================================================

LinuxDevPtsPathKind LinuxDevPtsClassifyPath(const char* canon_path, u32* out_pts_idx)
{
    if (out_pts_idx != nullptr)
    {
        *out_pts_idx = kInvalidPtyId;
    }
    if (canon_path == nullptr)
    {
        return LinuxDevPtsPathKind::None;
    }
    if (StrEq(canon_path, "/dev/ptmx"))
    {
        return LinuxDevPtsPathKind::Ptmx;
    }
    if (StrEq(canon_path, "/dev/pts") || StrEq(canon_path, "/dev/pts/"))
    {
        return LinuxDevPtsPathKind::PtsDir;
    }
    if (!StrStartsWith(canon_path, "/dev/pts/"))
    {
        return LinuxDevPtsPathKind::None;
    }

    bool is_dir = false;
    u32 parsed_idx = kInvalidPtyId;
    if (!DevPtsParsePath(canon_path, &is_dir, &parsed_idx) || is_dir)
    {
        return LinuxDevPtsPathKind::None;
    }
    if (out_pts_idx != nullptr)
    {
        *out_pts_idx = parsed_idx;
    }
    return LinuxDevPtsPathKind::PtsSlave;
}

bool LinuxDevPtsIsPath(const char* canon_path)
{
    return LinuxDevPtsClassifyPath(canon_path, nullptr) != LinuxDevPtsPathKind::None;
}

// ===========================================================================
// Linux x86_64 36-byte Termios ABI Translation
// ===========================================================================

void LinuxDevPtsTermiosFromPty(const PtyTermios& src, LinuxTermiosAbi* dst)
{
    if (dst == nullptr)
    {
        return;
    }
    *dst = {};

    u32 iflag = 0u;
    if ((src.iflag & drivers::tty::kPtyIcrnl) != 0u)
    {
        iflag |= kLinuxIcrnl;
    }
    if ((src.iflag & drivers::tty::kPtyIgncr) != 0u)
    {
        iflag |= kLinuxIgncr;
    }
    if ((src.iflag & drivers::tty::kPtyInlcr) != 0u)
    {
        iflag |= kLinuxInlcr;
    }
    dst->c_iflag = iflag;

    dst->c_oflag = ((src.oflag & drivers::tty::kPtyOnlcr) != 0u) ? (kLinuxOpost | kLinuxOnlcr) : 0u;
    dst->c_cflag = kLinuxDefaultCflag;

    u32 lflag = 0u;
    if ((src.lflag & drivers::tty::kPtyIsig) != 0u)
    {
        lflag |= kLinuxIsig;
    }
    if ((src.lflag & drivers::tty::kPtyIcanon) != 0u)
    {
        lflag |= kLinuxIcanon;
    }
    if ((src.lflag & drivers::tty::kPtyEcho) != 0u)
    {
        lflag |= kLinuxEcho;
    }
    if ((src.lflag & drivers::tty::kPtyEchoe) != 0u)
    {
        lflag |= kLinuxEchoe;
    }
    if ((src.lflag & drivers::tty::kPtyEchok) != 0u)
    {
        lflag |= kLinuxEchok;
    }
    dst->c_lflag = lflag;

    dst->c_line = 0u;
    dst->c_cc[kLinuxCcVintr] = src.vintr;
    dst->c_cc[kLinuxCcVquit] = src.vquit;
    dst->c_cc[kLinuxCcVerase] = src.verase;
    dst->c_cc[kLinuxCcVkill] = src.vkill;
    dst->c_cc[kLinuxCcVeof] = src.veof;
    dst->c_cc[kLinuxCcVtime] = 0u;
    dst->c_cc[kLinuxCcVmin] = 1u;
    dst->c_cc[kLinuxCcVstart] = 0x11u;
    dst->c_cc[kLinuxCcVstop] = 0x13u;
    dst->c_cc[kLinuxCcVsusp] = src.vsusp;
}

void LinuxDevPtsTermiosToPty(const LinuxTermiosAbi& src, PtyTermios* dst)
{
    if (dst == nullptr)
    {
        return;
    }
    PtyTermios out{};

    u32 iflag = 0u;
    if ((src.c_iflag & kLinuxIcrnl) != 0u)
    {
        iflag |= drivers::tty::kPtyIcrnl;
    }
    if ((src.c_iflag & kLinuxIgncr) != 0u)
    {
        iflag |= drivers::tty::kPtyIgncr;
    }
    if ((src.c_iflag & kLinuxInlcr) != 0u)
    {
        iflag |= drivers::tty::kPtyInlcr;
    }
    out.iflag = iflag;

    // POSIX/Linux n_tty: ONLCR applies only while OPOST output post-processing is enabled.
    const bool opost_onlcr = ((src.c_oflag & kLinuxOpost) != 0u) && ((src.c_oflag & kLinuxOnlcr) != 0u);
    out.oflag = opost_onlcr ? drivers::tty::kPtyOnlcr : 0u;

    u32 lflag = 0u;
    if ((src.c_lflag & kLinuxIsig) != 0u)
    {
        lflag |= drivers::tty::kPtyIsig;
    }
    if ((src.c_lflag & kLinuxIcanon) != 0u)
    {
        lflag |= drivers::tty::kPtyIcanon;
    }
    if ((src.c_lflag & kLinuxEcho) != 0u)
    {
        lflag |= drivers::tty::kPtyEcho;
    }
    if ((src.c_lflag & kLinuxEchoe) != 0u)
    {
        lflag |= drivers::tty::kPtyEchoe;
    }
    if ((src.c_lflag & kLinuxEchok) != 0u)
    {
        lflag |= drivers::tty::kPtyEchok;
    }
    out.lflag = lflag;

    out.vintr = src.c_cc[kLinuxCcVintr];
    out.vquit = src.c_cc[kLinuxCcVquit];
    out.verase = src.c_cc[kLinuxCcVerase];
    out.vkill = src.c_cc[kLinuxCcVkill];
    out.veof = src.c_cc[kLinuxCcVeof];
    out.vsusp = src.c_cc[kLinuxCcVsusp];
    *dst = out;
}

// ===========================================================================
// Low-Level FD Encoding / Decoding & Kernel-Buffer Operations
// ===========================================================================

bool LinuxDevPtsIsFdRaw(u8 state, u8 vfs_backing, u8 vfs_subkind)
{
    return state == 2u && vfs_backing == kLinuxFdBackingDevPts &&
           (vfs_subkind == kDevPtsSubkindMaster || vfs_subkind == kDevPtsSubkindSlave ||
            vfs_subkind == kDevPtsSubkindDir);
}

DevPtsHandle LinuxDevPtsDecodeHandleRaw(u8 state, u8 vfs_backing, u8 vfs_subkind, u32 first_cluster, u32 vfs_volume)
{
    if (state != 2u || vfs_backing != kLinuxFdBackingDevPts ||
        (vfs_subkind != kDevPtsSubkindMaster && vfs_subkind != kDevPtsSubkindSlave))
    {
        return kInvalidDevPtsHandle;
    }
    const DevPtsHandle h{first_cluster, vfs_volume};
    return h.IsValid() ? h : kInvalidDevPtsHandle;
}

void LinuxDevPtsEncodeHandleRaw(u8 subkind, DevPtsHandle handle, u8* out_state, u8* out_vfs_backing,
                                u8* out_vfs_subkind, u32* out_first_cluster, u32* out_vfs_volume)
{
    if (out_state != nullptr)
    {
        *out_state = 2u;
    }
    if (out_vfs_backing != nullptr)
    {
        *out_vfs_backing = kLinuxFdBackingDevPts;
    }
    if (out_vfs_subkind != nullptr)
    {
        *out_vfs_subkind = subkind;
    }
    if (out_first_cluster != nullptr)
    {
        *out_first_cluster = (subkind == kDevPtsSubkindDir) ? 0u : handle.slot;
    }
    if (out_vfs_volume != nullptr)
    {
        *out_vfs_volume = (subkind == kDevPtsSubkindDir) ? 0u : handle.generation;
    }
}

i64 LinuxDevPtsOpenRaw(u32 owner_pid, const char* canon_path, u64 flags, u8* out_subkind, DevPtsHandle* out_handle,
                       bool privileged)
{
    if (out_subkind != nullptr)
    {
        *out_subkind = 0u;
    }
    if (out_handle != nullptr)
    {
        *out_handle = kInvalidDevPtsHandle;
    }
    if (canon_path == nullptr || out_subkind == nullptr || out_handle == nullptr)
    {
        return kDevPtsErrInval;
    }
    if ((flags & kOAccmode) == kOAccmode)
    {
        return kDevPtsErrInval;
    }

    u32 pts_idx = kInvalidPtyId;
    const LinuxDevPtsPathKind kind = LinuxDevPtsClassifyPath(canon_path, &pts_idx);
    if (kind == LinuxDevPtsPathKind::None)
    {
        return kDevPtsErrNoent;
    }
    if ((flags & (kOCreat | kOExcl)) == (kOCreat | kOExcl))
    {
        return kErrExist;
    }

    switch (kind)
    {
    case LinuxDevPtsPathKind::PtsDir:
    {
        const u64 acc = flags & kOAccmode;
        if (acc == kOWronly || acc == kORdwr)
        {
            return kErrIsdir;
        }
        *out_subkind = kDevPtsSubkindDir;
        *out_handle = kInvalidDevPtsHandle;
        return kDevPtsOk;
    }

    case LinuxDevPtsPathKind::Ptmx:
    {
        if ((flags & kODirectory) != 0ull)
        {
            return kErrNotdir;
        }
        DevPtsHandle master = kInvalidDevPtsHandle;
        const i64 rc = DevPtsOpenPtmx(owner_pid, &master, privileged);
        if (rc < 0)
        {
            return rc;
        }
        *out_subkind = kDevPtsSubkindMaster;
        *out_handle = master;
        return kDevPtsOk;
    }

    case LinuxDevPtsPathKind::PtsSlave:
    {
        if ((flags & kODirectory) != 0ull)
        {
            return kErrNotdir;
        }
        DevPtsHandle slave = kInvalidDevPtsHandle;
        const i64 rc = DevPtsOpenPts(pts_idx, owner_pid, &slave, privileged);
        if (rc < 0)
        {
            return rc;
        }
        *out_subkind = kDevPtsSubkindSlave;
        *out_handle = slave;
        return kDevPtsOk;
    }

    case LinuxDevPtsPathKind::None:
    default:
        return kDevPtsErrNoent;
    }
}

i64 LinuxDevPtsReadRaw(u8 subkind, DevPtsHandle handle, u8* out_buf, u64 count)
{
    if (subkind == kDevPtsSubkindDir)
    {
        return kErrIsdir;
    }
    if ((subkind != kDevPtsSubkindMaster && subkind != kDevPtsSubkindSlave) || !handle.IsValid())
    {
        return kDevPtsErrBadf;
    }
    if (count == 0ull)
    {
        DevPtsHandleInfo info{};
        return DevPtsGetHandleInfo(handle, &info) ? 0 : kDevPtsErrBadf;
    }
    if (out_buf == nullptr)
    {
        return kErrFault;
    }

    const u64 capped = (count > kMaxIoPerCall) ? kMaxIoPerCall : count;
    i64 total = 0;
    u64 remaining = capped;
    while (remaining > 0ull)
    {
        const usize want = (remaining > kIoChunkBytes) ? kIoChunkBytes : static_cast<usize>(remaining);
        const i64 got = DevPtsRead(handle, out_buf + static_cast<usize>(total), want);
        if (got < 0)
        {
            return (total > 0) ? total : got;
        }
        if (got == 0)
        {
            return total;
        }
        total += got;
        remaining -= static_cast<u64>(got);
        // A slave read is one line-discipline read: reading again could join
        // two canonical lines or swallow a VEOF behind a full chunk.
        if (subkind == kDevPtsSubkindSlave || static_cast<usize>(got) < want)
        {
            break;
        }
    }
    return total;
}

i64 LinuxDevPtsWriteRaw(u8 subkind, DevPtsHandle handle, const u8* in_buf, u64 count)
{
    if (subkind == kDevPtsSubkindDir)
    {
        return kErrIsdir;
    }
    if ((subkind != kDevPtsSubkindMaster && subkind != kDevPtsSubkindSlave) || !handle.IsValid())
    {
        return kDevPtsErrBadf;
    }
    if (count == 0ull)
    {
        DevPtsHandleInfo info{};
        return DevPtsGetHandleInfo(handle, &info) ? 0 : kDevPtsErrBadf;
    }
    if (in_buf == nullptr)
    {
        return kErrFault;
    }

    const u64 capped = (count > kMaxIoPerCall) ? kMaxIoPerCall : count;
    i64 total = 0;
    u64 remaining = capped;
    while (remaining > 0ull)
    {
        const usize want = (remaining > kIoChunkBytes) ? kIoChunkBytes : static_cast<usize>(remaining);
        const i64 put = DevPtsWrite(handle, in_buf + static_cast<usize>(total), want);
        if (put < 0)
        {
            return (total > 0) ? total : put;
        }
        if (put == 0)
        {
            break;
        }
        total += put;
        remaining -= static_cast<u64>(put);
        if (static_cast<usize>(put) < want)
        {
            break;
        }
    }
    return total;
}

i64 LinuxDevPtsIoctlRaw(u8 subkind, DevPtsHandle handle, u64 cmd, void* arg_buf, usize arg_len)
{
    if (subkind == kDevPtsSubkindDir)
    {
        return kDevPtsErrNotty;
    }
    if ((subkind != kDevPtsSubkindMaster && subkind != kDevPtsSubkindSlave) || !handle.IsValid())
    {
        return kDevPtsErrBadf;
    }

    DevPtsHandleInfo info{};
    if (!DevPtsGetHandleInfo(handle, &info))
    {
        return kDevPtsErrBadf;
    }

    u32 req = 0u;
    if (!NormalizeIoctlCmd(cmd, &req))
    {
        return kDevPtsErrNotty;
    }

    switch (req)
    {
    case kLinuxIoctlTcgets:
    {
        if (arg_buf == nullptr || arg_len < sizeof(LinuxTermiosAbi))
        {
            return kDevPtsErrInval;
        }
        PtyTermios pty_t{};
        const i64 rc = DevPtsIoctl(handle, kIoctlTcgets, &pty_t, sizeof(pty_t));
        if (rc < 0)
        {
            return rc;
        }
        LinuxTermiosAbi linux_t{};
        LinuxDevPtsTermiosFromPty(pty_t, &linux_t);
        CopyBytes(arg_buf, &linux_t, sizeof(linux_t));
        return kDevPtsOk;
    }

    case kLinuxIoctlTcsets:
    case kLinuxIoctlTcsetsw:
    case kLinuxIoctlTcsetsf:
    {
        if (arg_buf == nullptr || arg_len < sizeof(LinuxTermiosAbi))
        {
            return kDevPtsErrInval;
        }
        LinuxTermiosAbi linux_t{};
        CopyBytes(&linux_t, arg_buf, sizeof(linux_t));
        PtyTermios pty_t{};
        LinuxDevPtsTermiosToPty(linux_t, &pty_t);
        const u32 devpts_req = (req == kLinuxIoctlTcsetsf)   ? kIoctlTcsetsf
                               : (req == kLinuxIoctlTcsetsw) ? kIoctlTcsetsw
                                                             : kIoctlTcsets;
        return DevPtsIoctl(handle, devpts_req, &pty_t, sizeof(pty_t));
    }

    case kLinuxIoctlTiocgwinsz:
    {
        if (arg_buf == nullptr || arg_len < sizeof(LinuxWinsizeAbi))
        {
            return kDevPtsErrInval;
        }
        DevPtsWinsize ws{};
        const i64 rc = DevPtsIoctl(handle, kIoctlTiocgwinsz, &ws, sizeof(ws));
        if (rc < 0)
        {
            return rc;
        }
        const LinuxWinsizeAbi out_ws{ws.ws_row, ws.ws_col, ws.ws_xpixel, ws.ws_ypixel};
        CopyBytes(arg_buf, &out_ws, sizeof(out_ws));
        return kDevPtsOk;
    }

    case kLinuxIoctlTiocswinsz:
    {
        if (arg_buf == nullptr || arg_len < sizeof(LinuxWinsizeAbi))
        {
            return kDevPtsErrInval;
        }
        LinuxWinsizeAbi in_ws{};
        CopyBytes(&in_ws, arg_buf, sizeof(in_ws));
        DevPtsWinsize ws{in_ws.ws_row, in_ws.ws_col, in_ws.ws_xpixel, in_ws.ws_ypixel};
        return DevPtsIoctl(handle, kIoctlTiocswinsz, &ws, sizeof(ws));
    }

    case kLinuxIoctlFionread:
    {
        if (arg_buf == nullptr || arg_len < sizeof(u32))
        {
            return kDevPtsErrInval;
        }
        u32 avail = 0u;
        const i64 rc = DevPtsIoctl(handle, kIoctlFionread, &avail, sizeof(avail));
        if (rc < 0)
        {
            return rc;
        }
        CopyBytes(arg_buf, &avail, sizeof(avail));
        return kDevPtsOk;
    }

    case kLinuxIoctlTiocgptn:
    {
        if (arg_buf == nullptr || arg_len < sizeof(u32))
        {
            return kDevPtsErrInval;
        }
        u32 pts_id = 0u;
        const i64 rc = DevPtsIoctl(handle, kIoctlTiocgptn, &pts_id, sizeof(pts_id));
        if (rc < 0)
        {
            return rc;
        }
        CopyBytes(arg_buf, &pts_id, sizeof(pts_id));
        return kDevPtsOk;
    }

    case kLinuxIoctlTiocsptlck:
    {
        if (arg_buf == nullptr || arg_len < sizeof(u32))
        {
            return kDevPtsErrInval;
        }
        u32 lock_val = 0u;
        CopyBytes(&lock_val, arg_buf, sizeof(lock_val));
        return DevPtsIoctl(handle, kIoctlTiocsptlck, &lock_val, sizeof(lock_val));
    }

    default:
        return kDevPtsErrNotty;
    }
}

i64 LinuxDevPtsStatRaw(const char* canon_path, u8* out_stat_144)
{
    if (canon_path == nullptr || out_stat_144 == nullptr)
    {
        return kDevPtsErrInval;
    }

    u32 pts_idx = kInvalidPtyId;
    const LinuxDevPtsPathKind kind = LinuxDevPtsClassifyPath(canon_path, &pts_idx);
    switch (kind)
    {
    case LinuxDevPtsPathKind::Ptmx:
        FillStat144(out_stat_144, kDevPtmxDevId, kDevPtmxBaseIno, 1ull, kModeChrPtmx, MakeLinuxDev(5ull, 2ull));
        return kDevPtsOk;

    case LinuxDevPtsPathKind::PtsDir:
        FillStat144(out_stat_144, kDevPtsFsDevId, kDevPtsRootIno, 2ull, kModeDirPts, 0ull);
        return kDevPtsOk;

    case LinuxDevPtsPathKind::PtsSlave:
        if (!IsPtsIndexActive(pts_idx))
        {
            return kDevPtsErrNoent;
        }
        FillStat144(out_stat_144, kDevPtsFsDevId, kDevPtsSlaveBaseIno + static_cast<u64>(pts_idx), 1ull, kModeChrPts,
                    MakeLinuxDev(136ull, static_cast<u64>(pts_idx)));
        return kDevPtsOk;

    case LinuxDevPtsPathKind::None:
    default:
        return kDevPtsErrNoent;
    }
}

i64 LinuxDevPtsFstatRaw(u8 subkind, DevPtsHandle handle, u8* out_stat_144)
{
    if (out_stat_144 == nullptr)
    {
        return kDevPtsErrInval;
    }
    if (subkind == kDevPtsSubkindDir)
    {
        FillStat144(out_stat_144, kDevPtsFsDevId, kDevPtsRootIno, 2ull, kModeDirPts, 0ull);
        return kDevPtsOk;
    }
    if ((subkind != kDevPtsSubkindMaster && subkind != kDevPtsSubkindSlave) || !handle.IsValid())
    {
        return kDevPtsErrBadf;
    }

    DevPtsHandleInfo info{};
    if (!DevPtsGetHandleInfo(handle, &info))
    {
        return kDevPtsErrBadf;
    }
    if (info.kind == DevPtsHandleKind::Master)
    {
        FillStat144(out_stat_144, kDevPtmxDevId, kDevPtmxBaseIno + static_cast<u64>(info.pty_id), 1ull, kModeChrPtmx,
                    MakeLinuxDev(5ull, 2ull));
        return kDevPtsOk;
    }
    if (info.kind == DevPtsHandleKind::Slave)
    {
        FillStat144(out_stat_144, kDevPtsFsDevId, kDevPtsSlaveBaseIno + static_cast<u64>(info.pty_id), 1ull,
                    kModeChrPts, MakeLinuxDev(136ull, static_cast<u64>(info.pty_id)));
        return kDevPtsOk;
    }
    return kDevPtsErrBadf;
}

i64 LinuxDevPtsGetdents64Raw(u8 subkind, u8* out_buf, u64 count, u64* cursor)
{
    if (subkind != kDevPtsSubkindDir)
    {
        return kErrNotdir;
    }
    if (cursor == nullptr)
    {
        return kDevPtsErrInval;
    }
    if (out_buf == nullptr && count > 0ull)
    {
        return kErrFault;
    }

    u32 active_ids[kMaxPtyPairs] = {};
    u32 active_count = 0u;
    if (DevPtsListDir(active_ids, kMaxPtyPairs, &active_count) != kDevPtsOk)
    {
        return kDevPtsErrIo;
    }

    const u64 total_entries = 2ull + static_cast<u64>(active_count);
    u64 idx = *cursor;
    if (idx >= total_entries)
    {
        return 0;
    }

    const usize cap = (count > kGetdentsStageBytes) ? kGetdentsStageBytes : static_cast<usize>(count);
    usize emitted = 0u;

    while (idx < total_entries)
    {
        usize rec = 0u;
        if (idx == 0ull)
        {
            rec = EmitDirent64(out_buf + emitted, cap - emitted, kDevPtsRootIno, 1, kDtDir, ".");
        }
        else if (idx == 1ull)
        {
            rec = EmitDirent64(out_buf + emitted, cap - emitted, kDevPtsRootIno, 2, kDtDir, "..");
        }
        else
        {
            const u32 pts_id = active_ids[static_cast<u32>(idx - 2ull)];
            char name_buf[16] = {};
            (void)FormatU32Decimal(pts_id, name_buf, sizeof(name_buf));
            rec = EmitDirent64(out_buf + emitted, cap - emitted, kDevPtsSlaveBaseIno + static_cast<u64>(pts_id),
                               static_cast<i64>(idx + 1ull), kDtChr, name_buf);
        }

        if (rec == 0u)
        {
            break;
        }
        emitted += rec;
        ++idx;
    }

    if (emitted == 0u)
    {
        // Linux getdents64 returns -EINVAL when buffer is too small for one entry.
        return kDevPtsErrInval;
    }

    *cursor = idx;
    return static_cast<i64>(emitted);
}

u32 LinuxDevPtsPollMaskRaw(u8 subkind, DevPtsHandle handle)
{
    if (subkind == kDevPtsSubkindDir)
    {
        return kDevPtsPollIn;
    }
    if ((subkind != kDevPtsSubkindMaster && subkind != kDevPtsSubkindSlave) || !handle.IsValid())
    {
        return 0u;
    }
    return DevPtsPollEvents(handle);
}

bool LinuxDevPtsOnFdDupRaw(u8 subkind, DevPtsHandle handle)
{
    if (subkind == kDevPtsSubkindDir)
    {
        return true;
    }
    if ((subkind != kDevPtsSubkindMaster && subkind != kDevPtsSubkindSlave) || !handle.IsValid())
    {
        return false;
    }
    return DevPtsDupHandle(handle) == kDevPtsOk;
}

void LinuxDevPtsOnFdCloseRaw(u8 subkind, DevPtsHandle handle)
{
    if (subkind == kDevPtsSubkindDir)
    {
        return;
    }
    if ((subkind != kDevPtsSubkindMaster && subkind != kDevPtsSubkindSlave) || !handle.IsValid())
    {
        return;
    }
    (void)DevPtsCloseHandle(handle);
}

// ===========================================================================
// Bare-Metal Kernel Linux Syscall Adapters
// ===========================================================================

#if !defined(DUETOS_HOST_TEST) && !defined(DUETOS_HOSTED_TEST)

bool LinuxDevPtsIsFd(const core::Process::LinuxFd& snap)
{
    return LinuxDevPtsIsFdRaw(snap.state, snap.vfs_backing, snap.vfs_subkind);
}

DevPtsHandle LinuxDevPtsDecodeHandle(const core::Process::LinuxFd& snap)
{
    return LinuxDevPtsDecodeHandleRaw(snap.state, snap.vfs_backing, snap.vfs_subkind, snap.first_cluster,
                                      snap.vfs_volume);
}

i64 LinuxDevPtsOpen(core::Process* p, const char* canon_path, u64 flags)
{
    if (p == nullptr || canon_path == nullptr)
    {
        return kDevPtsErrInval;
    }

    // debug-access: not-required (pty administration privilege; no access to another process memory or registers)
    const bool privileged = core::ProcessHasCap(p, core::kCapServiceControl) || core::ProcessHasCap(p, core::kCapDebug);

    u8 subkind = 0u;
    DevPtsHandle handle = kInvalidDevPtsHandle;
    const i64 open_rc = LinuxDevPtsOpenRaw(static_cast<u32>(p->pid), canon_path, flags, &subkind, &handle, privileged);
    if (open_rc < 0)
    {
        return open_rc;
    }

    core::Process::LinuxFd payload{};
    LinuxDevPtsEncodeHandleRaw(subkind, handle, &payload.state, &payload.vfs_backing, &payload.vfs_subkind,
                               &payload.first_cluster, &payload.vfs_volume);
    CopyCStringBounded(payload.path, sizeof(payload.path), (subkind == kDevPtsSubkindDir) ? "/dev/pts" : canon_path);

    core::LinuxFdPrepared prepared{};
    if (!core::LinuxFdPrepare(&prepared, payload, nullptr, LinuxOpenStatusFlags(flags)))
    {
        LinuxDevPtsOnFdCloseRaw(subkind, handle);
        return kErrNfile;
    }

    if (subkind == kDevPtsSubkindMaster || subkind == kDevPtsSubkindSlave)
    {
        DevPtsHandleInfo info{};
        if (DevPtsGetHandleInfo(handle, &info) && info.pty_id < kMaxPtyPairs)
        {
            if (subkind == kDevPtsSubkindMaster)
            {
                __atomic_store_n(&g_pts_fg_pid[info.pty_id], 0ull, __ATOMIC_RELEASE);
            }
            else
            {
                __atomic_store_n(&g_pts_fg_pid[info.pty_id], p->pid, __ATOMIC_RELEASE);
            }
            (void)drivers::tty::PtyRegisterSignalCallback(info.pty_id, &LinuxDevPtsSignalCallback, nullptr);
            (void)drivers::tty::PtyRegisterWinchCallback(info.pty_id, &LinuxDevPtsWinchCallback, nullptr);
        }
    }

    const i32 fd = core::LinuxFdBindLowest(p, 3u, &prepared, (flags & kOCloexec) != 0ull);
    if (fd < 0)
    {
        core::LinuxFdPreparedRelease(&prepared);
        LinuxDevPtsOnFdCloseRaw(subkind, handle);
        return kErrMfile;
    }

    if (subkind == kDevPtsSubkindSlave)
    {
        internal::LinuxPollEventWake();
    }
    return static_cast<i64>(fd);
}

i64 LinuxDevPtsRead(const core::Process::LinuxFd& snap, u64 user_buf, u64 count)
{
    if (!LinuxDevPtsIsFd(snap))
    {
        return kDevPtsErrBadf;
    }
    if (snap.vfs_subkind == kDevPtsSubkindDir)
    {
        return kErrIsdir;
    }
    const DevPtsHandle handle = LinuxDevPtsDecodeHandle(snap);
    if (!handle.IsValid())
    {
        return kDevPtsErrBadf;
    }
    if (count == 0ull)
    {
        DevPtsHandleInfo info{};
        return DevPtsGetHandleInfo(handle, &info) ? 0 : kDevPtsErrBadf;
    }
    const u64 capped = (count > kMaxIoPerCall) ? kMaxIoPerCall : count;
    if (user_buf == 0ull || user_buf > (~u64{0} - capped))
    {
        return kErrFault;
    }

    u8 kbuf[kIoChunkBytes];
    i64 total = 0;
    u64 remaining = capped;
    while (remaining > 0ull)
    {
        const usize want = (remaining > kIoChunkBytes) ? kIoChunkBytes : static_cast<usize>(remaining);
        const u64 dst_va = user_buf + static_cast<u64>(total);

        // Probe user destination writability before draining PTY ring bytes so
        // an -EFAULT pointer cannot silently discard buffered input/output.
        u32 avail = 0u;
        const i64 fion_rc = DevPtsIoctl(handle, kIoctlFionread, &avail, sizeof(avail));
        if (fion_rc < 0)
        {
            if (total > 0)
            {
                internal::LinuxPollEventWake();
                return total;
            }
            return fion_rc;
        }
        const u64 probe_len = (avail == 0u)
                                  ? 1ull
                                  : ((static_cast<u64>(avail) < static_cast<u64>(want)) ? static_cast<u64>(avail)
                                                                                        : static_cast<u64>(want));
        if (!mm::ProbeUserWriteRange(reinterpret_cast<const void*>(dst_va), probe_len))
        {
            if (total > 0)
            {
                internal::LinuxPollEventWake();
                return total;
            }
            return kErrFault;
        }
        const usize read_want =
            (avail > 0u && probe_len < static_cast<u64>(want)) ? static_cast<usize>(probe_len) : want;
        const i64 got = DevPtsRead(handle, kbuf, read_want);
        if (got < 0)
        {
            if (total > 0)
            {
                internal::LinuxPollEventWake();
                return total;
            }
            return got;
        }
        if (got == 0)
        {
            break;
        }
        const u64 ugot = static_cast<u64>(got);
        if (!mm::CopyToUser(reinterpret_cast<void*>(dst_va), kbuf, ugot))
        {
            if (total > 0)
            {
                internal::LinuxPollEventWake();
                return total;
            }
            return kErrFault;
        }
        total += got;
        remaining -= ugot;
        // A slave read is one line-discipline read: reading again could join
        // two canonical lines or swallow a VEOF behind a full chunk.
        if (snap.vfs_subkind == kDevPtsSubkindSlave || static_cast<usize>(got) < want)
        {
            break;
        }
    }
    if (total > 0)
    {
        internal::LinuxPollEventWake();
    }
    return total;
}

i64 LinuxDevPtsWrite(const core::Process::LinuxFd& snap, u64 user_buf, u64 count)
{
    if (!LinuxDevPtsIsFd(snap))
    {
        return kDevPtsErrBadf;
    }
    if (snap.vfs_subkind == kDevPtsSubkindDir)
    {
        return kErrIsdir;
    }
    const DevPtsHandle handle = LinuxDevPtsDecodeHandle(snap);
    if (!handle.IsValid())
    {
        return kDevPtsErrBadf;
    }
    if (count == 0ull)
    {
        DevPtsHandleInfo info{};
        return DevPtsGetHandleInfo(handle, &info) ? 0 : kDevPtsErrBadf;
    }
    const u64 capped = (count > kMaxIoPerCall) ? kMaxIoPerCall : count;
    if (user_buf == 0ull || user_buf > (~u64{0} - capped))
    {
        return kErrFault;
    }

    u8 kbuf[kIoChunkBytes];
    i64 total = 0;
    u64 remaining = capped;
    while (remaining > 0ull)
    {
        const usize want = (remaining > kIoChunkBytes) ? kIoChunkBytes : static_cast<usize>(remaining);
        if (!mm::CopyFromUser(kbuf, reinterpret_cast<const void*>(user_buf + static_cast<u64>(total)),
                              static_cast<u64>(want)))
        {
            if (total > 0)
            {
                internal::LinuxPollEventWake();
                return total;
            }
            return kErrFault;
        }
        const i64 put = DevPtsWrite(handle, kbuf, want);
        if (put < 0)
        {
            if (total > 0)
            {
                internal::LinuxPollEventWake();
                return total;
            }
            return put;
        }
        if (put == 0)
        {
            break;
        }
        const u64 uput = static_cast<u64>(put);
        total += put;
        remaining -= uput;
        if (static_cast<usize>(put) < want)
        {
            break;
        }
    }
    if (total > 0)
    {
        internal::LinuxPollEventWake();
    }
    return total;
}

i64 LinuxDevPtsIoctl(const core::Process::LinuxFd& snap, u64 cmd, u64 user_arg)
{
    if (!LinuxDevPtsIsFd(snap))
    {
        return kDevPtsErrNotty;
    }
    if (snap.vfs_subkind == kDevPtsSubkindDir)
    {
        return kDevPtsErrNotty;
    }
    const DevPtsHandle handle = LinuxDevPtsDecodeHandle(snap);
    if (!handle.IsValid())
    {
        return kDevPtsErrBadf;
    }

    DevPtsHandleInfo info{};
    if (!DevPtsGetHandleInfo(handle, &info))
    {
        return kDevPtsErrBadf;
    }

    u32 req = 0u;
    if (!NormalizeIoctlCmd(cmd, &req))
    {
        return kDevPtsErrNotty;
    }

    switch (req)
    {
    case kLinuxIoctlTcgets:
    {
        if (user_arg == 0ull)
        {
            return kErrFault;
        }
        LinuxTermiosAbi linux_t{};
        const i64 rc = LinuxDevPtsIoctlRaw(snap.vfs_subkind, handle, req, &linux_t, sizeof(linux_t));
        if (rc < 0)
        {
            return rc;
        }
        return mm::CopyToUser(reinterpret_cast<void*>(user_arg), &linux_t, sizeof(linux_t)) ? kDevPtsOk : kErrFault;
    }

    case kLinuxIoctlTcsets:
    case kLinuxIoctlTcsetsw:
    case kLinuxIoctlTcsetsf:
    {
        if (user_arg == 0ull)
        {
            return kErrFault;
        }
        LinuxTermiosAbi linux_t{};
        if (!mm::CopyFromUser(&linux_t, reinterpret_cast<const void*>(user_arg), sizeof(linux_t)))
        {
            return kErrFault;
        }
        const i64 rc = LinuxDevPtsIoctlRaw(snap.vfs_subkind, handle, req, &linux_t, sizeof(linux_t));
        if (rc == kDevPtsOk && req == kLinuxIoctlTcsetsf)
        {
            internal::LinuxPollEventWake();
        }
        return rc;
    }

    case kLinuxIoctlTiocgwinsz:
    {
        if (user_arg == 0ull)
        {
            return kErrFault;
        }
        LinuxWinsizeAbi ws{};
        const i64 rc = LinuxDevPtsIoctlRaw(snap.vfs_subkind, handle, req, &ws, sizeof(ws));
        if (rc < 0)
        {
            return rc;
        }
        return mm::CopyToUser(reinterpret_cast<void*>(user_arg), &ws, sizeof(ws)) ? kDevPtsOk : kErrFault;
    }

    case kLinuxIoctlTiocswinsz:
    {
        if (user_arg == 0ull)
        {
            return kErrFault;
        }
        LinuxWinsizeAbi ws{};
        if (!mm::CopyFromUser(&ws, reinterpret_cast<const void*>(user_arg), sizeof(ws)))
        {
            return kErrFault;
        }
        return LinuxDevPtsIoctlRaw(snap.vfs_subkind, handle, req, &ws, sizeof(ws));
    }

    case kLinuxIoctlFionread:
    {
        if (user_arg == 0ull)
        {
            return kErrFault;
        }
        u32 val = 0u;
        const i64 rc = LinuxDevPtsIoctlRaw(snap.vfs_subkind, handle, req, &val, sizeof(val));
        if (rc < 0)
        {
            return rc;
        }
        return mm::CopyToUser(reinterpret_cast<void*>(user_arg), &val, sizeof(val)) ? kDevPtsOk : kErrFault;
    }

    case kLinuxIoctlTiocgptn:
    {
        if (info.kind != DevPtsHandleKind::Master)
        {
            return kDevPtsErrNotty;
        }
        if (user_arg == 0ull)
        {
            return kErrFault;
        }
        u32 val = 0u;
        const i64 rc = LinuxDevPtsIoctlRaw(snap.vfs_subkind, handle, req, &val, sizeof(val));
        if (rc < 0)
        {
            return rc;
        }
        return mm::CopyToUser(reinterpret_cast<void*>(user_arg), &val, sizeof(val)) ? kDevPtsOk : kErrFault;
    }

    case kLinuxIoctlTiocsptlck:
    {
        if (info.kind != DevPtsHandleKind::Master)
        {
            return kDevPtsErrNotty;
        }
        if (user_arg == 0ull)
        {
            return kErrFault;
        }
        u32 lock_val = 0u;
        if (!mm::CopyFromUser(&lock_val, reinterpret_cast<const void*>(user_arg), sizeof(lock_val)))
        {
            return kErrFault;
        }
        const i64 rc = LinuxDevPtsIoctlRaw(snap.vfs_subkind, handle, req, &lock_val, sizeof(lock_val));
        if (rc == kDevPtsOk && lock_val == 0u)
        {
            internal::LinuxPollEventWake();
        }
        return rc;
    }

    default:
        return kDevPtsErrNotty;
    }
}

i64 LinuxDevPtsStat(const char* canon_path, u64 user_stat_buf)
{
    u8 sbuf[144];
    const i64 rc = LinuxDevPtsStatRaw(canon_path, sbuf);
    if (rc < 0)
    {
        return rc;
    }
    if (user_stat_buf == 0ull || !mm::CopyToUser(reinterpret_cast<void*>(user_stat_buf), sbuf, sizeof(sbuf)))
    {
        return kErrFault;
    }
    return kDevPtsOk;
}

i64 LinuxDevPtsFstat(const core::Process::LinuxFd& snap, u64 user_stat_buf)
{
    if (!LinuxDevPtsIsFd(snap))
    {
        return kDevPtsErrBadf;
    }
    u8 sbuf[144];
    const i64 rc = LinuxDevPtsFstatRaw(snap.vfs_subkind, LinuxDevPtsDecodeHandle(snap), sbuf);
    if (rc < 0)
    {
        return rc;
    }
    if (user_stat_buf == 0ull || !mm::CopyToUser(reinterpret_cast<void*>(user_stat_buf), sbuf, sizeof(sbuf)))
    {
        return kErrFault;
    }
    return kDevPtsOk;
}

i64 LinuxDevPtsGetdents64(const core::Process::LinuxFd& snap, u64 user_dirp, u64 count, u64* cursor)
{
    if (!LinuxDevPtsIsFd(snap) || snap.vfs_subkind != kDevPtsSubkindDir)
    {
        return kErrNotdir;
    }
    if (cursor == nullptr)
    {
        return kDevPtsErrInval;
    }
    u8 stage[kGetdentsStageBytes];
    const u64 capped = (count > kGetdentsStageBytes) ? kGetdentsStageBytes : count;
    u64 next_cursor = *cursor;
    const i64 emitted = LinuxDevPtsGetdents64Raw(snap.vfs_subkind, stage, capped, &next_cursor);
    if (emitted <= 0)
    {
        return emitted;
    }
    const u64 uemitted = static_cast<u64>(emitted);
    if (user_dirp == 0ull || user_dirp > (~u64{0} - uemitted) ||
        !mm::CopyToUser(reinterpret_cast<void*>(user_dirp), stage, uemitted))
    {
        return kErrFault;
    }
    *cursor = next_cursor;
    return emitted;
}

u32 LinuxDevPtsPollMask(const core::Process::LinuxFd& snap)
{
    if (!LinuxDevPtsIsFd(snap))
    {
        return 0u;
    }
    return LinuxDevPtsPollMaskRaw(snap.vfs_subkind, LinuxDevPtsDecodeHandle(snap));
}

bool LinuxDevPtsOnFdDup(const core::Process::LinuxFd& snap)
{
    if (!LinuxDevPtsIsFd(snap))
    {
        return true;
    }
    return LinuxDevPtsOnFdDupRaw(snap.vfs_subkind, LinuxDevPtsDecodeHandle(snap));
}

void LinuxDevPtsOnFdClose(const core::Process::LinuxFd& snap)
{
    if (!LinuxDevPtsIsFd(snap))
    {
        return;
    }
    const DevPtsHandle handle = LinuxDevPtsDecodeHandle(snap);
    drivers::tty::PtyId closed_pty_id = kInvalidPtyId;
    if (snap.vfs_subkind == kDevPtsSubkindMaster && handle.IsValid())
    {
        DevPtsHandleInfo info{};
        if (DevPtsGetHandleInfo(handle, &info))
        {
            closed_pty_id = info.pty_id;
        }
    }
    LinuxDevPtsOnFdCloseRaw(snap.vfs_subkind, handle);
    if (snap.vfs_subkind == kDevPtsSubkindMaster && closed_pty_id < kMaxPtyPairs)
    {
        DevPtsHandleInfo still_live{};
        if (!DevPtsGetHandleInfo(handle, &still_live))
        {
            __atomic_store_n(&g_pts_fg_pid[closed_pty_id], 0ull, __ATOMIC_RELEASE);
        }
    }
    if (snap.vfs_subkind != kDevPtsSubkindDir)
    {
        internal::LinuxPollEventWake();
    }
}

#endif // !defined(DUETOS_HOST_TEST) && !defined(DUETOS_HOSTED_TEST)

// ===========================================================================
// Boot-Time & Hosted Self-Test
// ===========================================================================

void DevPtsLinuxSelfTest()
{
    const u32 base_handles = DevPtsActiveHandleCount();
    const u32 base_ptys = PtyActiveCount();

    u8 master_sk = 0u;
    DevPtsHandle master_h = kInvalidDevPtsHandle;
    u8 slave_sk = 0u;
    DevPtsHandle slave_h = kInvalidDevPtsHandle;
    bool extra_slave_dup = false;

    struct CleanupGuard
    {
        u8* m_sk;
        DevPtsHandle* m_h;
        u8* s_sk;
        DevPtsHandle* s_h;
        bool* extra_dup;
        ~CleanupGuard()
        {
            if (*extra_dup && s_h->IsValid())
            {
                LinuxDevPtsOnFdCloseRaw(*s_sk, *s_h);
                *extra_dup = false;
            }
            if (s_h->IsValid())
            {
                LinuxDevPtsOnFdCloseRaw(*s_sk, *s_h);
                *s_h = kInvalidDevPtsHandle;
            }
            if (m_h->IsValid())
            {
                LinuxDevPtsOnFdCloseRaw(*m_sk, *m_h);
                *m_h = kInvalidDevPtsHandle;
            }
        }
    };
    CleanupGuard cleanup{&master_sk, &master_h, &slave_sk, &slave_h, &extra_slave_dup};

    // 1. Path classification.
    u32 idx = kInvalidPtyId;
    if (!LinuxDevPtsIsPath("/dev/ptmx") || !LinuxDevPtsIsPath("/dev/pts") || !LinuxDevPtsIsPath("/dev/pts/") ||
        !LinuxDevPtsIsPath("/dev/pts/0") ||
        LinuxDevPtsClassifyPath("/dev/pts/12", &idx) != LinuxDevPtsPathKind::PtsSlave || idx != 12u ||
        LinuxDevPtsIsPath("/") || LinuxDevPtsIsPath("/0") || LinuxDevPtsIsPath("/dev/tty") ||
        LinuxDevPtsIsPath("/dev/pts/01") || LinuxDevPtsIsPath("/dev/pts/-1") || LinuxDevPtsIsPath("/dev/pts/.."))
    {
        EmitSelfTestFail("path");
        return;
    }

    // 2. Open /dev/pts dir (O_DIRECTORY ok, O_WRONLY -> -EISDIR), /dev/ptmx (O_DIRECTORY -> -ENOTDIR,
    //    O_ACCMODE==3 -> -EINVAL, O_CREAT|O_EXCL -> -EEXIST).
    u8 dir_sk = 0u;
    DevPtsHandle dir_h = kInvalidDevPtsHandle;
    if (LinuxDevPtsOpenRaw(900u, "/dev/pts", kODirectory, &dir_sk, &dir_h) != kDevPtsOk ||
        dir_sk != kDevPtsSubkindDir || LinuxDevPtsOpenRaw(900u, "/dev/pts", kOWronly, &dir_sk, &dir_h) != kErrIsdir ||
        LinuxDevPtsOpenRaw(900u, "/dev/ptmx", kODirectory, &master_sk, &master_h) != kErrNotdir ||
        LinuxDevPtsOpenRaw(900u, "/dev/ptmx", kOAccmode, &master_sk, &master_h) != kDevPtsErrInval ||
        LinuxDevPtsOpenRaw(900u, "/dev/ptmx", kORdwr | kOCreat | kOExcl, &master_sk, &master_h) != kErrExist)
    {
        EmitSelfTestFail("open-flags");
        return;
    }

    if (LinuxDevPtsOpenRaw(900u, "/dev/ptmx", kORdwr, &master_sk, &master_h) != kDevPtsOk ||
        master_sk != kDevPtsSubkindMaster || !master_h.IsValid())
    {
        EmitSelfTestFail("open-ptmx");
        return;
    }

    // Encode/decode round-trip check.
    u8 enc_state = 0u;
    u8 enc_back = 0u;
    u8 enc_sk = 0u;
    u32 enc_fc = 0u;
    u32 enc_vol = 0u;
    LinuxDevPtsEncodeHandleRaw(master_sk, master_h, &enc_state, &enc_back, &enc_sk, &enc_fc, &enc_vol);
    if (!LinuxDevPtsIsFdRaw(enc_state, enc_back, enc_sk) ||
        LinuxDevPtsDecodeHandleRaw(enc_state, enc_back, enc_sk, enc_fc, enc_vol) != master_h)
    {
        EmitSelfTestFail("fd-encode");
        return;
    }

    // 3. TIOCGPTN -> locked slave rejected (-EACCES) -> TIOCSPTLCK(0) -> slave open succeeds.
    u32 pts_id = kInvalidPtyId;
    if (LinuxDevPtsIoctlRaw(master_sk, master_h, kLinuxIoctlTiocgptn, &pts_id, sizeof(pts_id)) != kDevPtsOk ||
        pts_id >= kMaxPtyPairs)
    {
        EmitSelfTestFail("tiocgptn");
        return;
    }

    char pts_path[32] = "/dev/pts/";
    (void)FormatU32Decimal(pts_id, pts_path + 9u, sizeof(pts_path) - 9u);

    if (LinuxDevPtsOpenRaw(900u, pts_path, kORdwr, &slave_sk, &slave_h) != kDevPtsErrAcces)
    {
        EmitSelfTestFail("locked-acces");
        return;
    }

    // Unlock, verify unprivileged foreign PID rejected (-EACCES), then open as owner.
    u32 unlock_val = 0u;
    if (LinuxDevPtsIoctlRaw(master_sk, master_h, kLinuxIoctlTiocsptlck, &unlock_val, sizeof(unlock_val)) != kDevPtsOk ||
        LinuxDevPtsOpenRaw(901u, pts_path, kORdwr, &slave_sk, &slave_h, false) != kDevPtsErrAcces ||
        LinuxDevPtsOpenRaw(900u, pts_path, kORdwr, &slave_sk, &slave_h, false) != kDevPtsOk ||
        slave_sk != kDevPtsSubkindSlave || !slave_h.IsValid())
    {
        EmitSelfTestFail("unlock-open");
        return;
    }

    // Verify poll mask on dir + live pair + AddRef/ReleaseRef pin.
    if (LinuxDevPtsPollMaskRaw(kDevPtsSubkindDir, kInvalidDevPtsHandle) != kDevPtsPollIn ||
        (LinuxDevPtsPollMaskRaw(master_sk, master_h) & kDevPtsPollOut) == 0u || !DevPtsAddRef(slave_h))
    {
        EmitSelfTestFail("poll-pin");
        return;
    }
    DevPtsReleaseRef(slave_h);

    // 4. Read/Write + FIONREAD + 36-byte Linux termios + 8-byte winsize.
    const u8 msg[] = {'o', 'k', '\n'};
    u8 rx[32] = {};
    u32 avail = 0u;
    if (LinuxDevPtsWriteRaw(slave_sk, slave_h, msg, sizeof(msg)) != 3 ||
        LinuxDevPtsIoctlRaw(master_sk, master_h, kLinuxIoctlFionread, &avail, sizeof(avail)) != kDevPtsOk ||
        avail != 4u || LinuxDevPtsReadRaw(master_sk, master_h, rx, sizeof(rx)) != 4 || !BytesEqual(rx, "ok\r\n", 4u))
    {
        EmitSelfTestFail("io");
        return;
    }

    LinuxTermiosAbi saved_t{};
    LinuxTermiosAbi raw_t{};
    LinuxTermiosAbi check_t{};
    if (LinuxDevPtsIoctlRaw(slave_sk, slave_h, kLinuxIoctlTcgets, &saved_t, sizeof(saved_t)) != kDevPtsOk ||
        (saved_t.c_lflag & kLinuxIcanon) == 0u ||
        LinuxDevPtsIoctlRaw(slave_sk, slave_h, kLinuxIoctlTcsetsw, &raw_t, sizeof(raw_t)) != kDevPtsOk ||
        LinuxDevPtsIoctlRaw(master_sk, master_h, kLinuxIoctlTcgets, &check_t, sizeof(check_t)) != kDevPtsOk ||
        check_t.c_lflag != 0u || check_t.c_oflag != 0u ||
        LinuxDevPtsIoctlRaw(slave_sk, slave_h, kLinuxIoctlTcsetsf, &saved_t, sizeof(saved_t)) != kDevPtsOk)
    {
        EmitSelfTestFail("termios36");
        return;
    }

    LinuxWinsizeAbi ws_set{40u, 120u, 0u, 0u};
    LinuxWinsizeAbi ws_get{};
    if (LinuxDevPtsIoctlRaw(master_sk, master_h, kLinuxIoctlTiocswinsz, &ws_set, sizeof(ws_set)) != kDevPtsOk ||
        LinuxDevPtsIoctlRaw(slave_sk, slave_h, kLinuxIoctlTiocgwinsz, &ws_get, sizeof(ws_get)) != kDevPtsOk ||
        ws_get.ws_row != static_cast<u16>(40u) || ws_get.ws_col != static_cast<u16>(120u))
    {
        EmitSelfTestFail("winsize");
        return;
    }

    // 5. Stat / Fstat / Getdents64.
    u8 stat_buf[144] = {};
    if (LinuxDevPtsStatRaw("/dev/ptmx", stat_buf) != kDevPtsOk ||
        LinuxDevPtsStatRaw("/dev/pts", stat_buf) != kDevPtsOk || LinuxDevPtsStatRaw(pts_path, stat_buf) != kDevPtsOk ||
        LinuxDevPtsStatRaw("/dev/pts/99", stat_buf) != kDevPtsErrNoent ||
        LinuxDevPtsFstatRaw(kDevPtsSubkindDir, kInvalidDevPtsHandle, stat_buf) != kDevPtsOk ||
        LinuxDevPtsFstatRaw(master_sk, master_h, stat_buf) != kDevPtsOk ||
        LinuxDevPtsFstatRaw(slave_sk, slave_h, stat_buf) != kDevPtsOk)
    {
        EmitSelfTestFail("stat");
        return;
    }

    u8 dents[256] = {};
    u64 cursor = 0ull;
    const i64 dbytes = LinuxDevPtsGetdents64Raw(kDevPtsSubkindDir, dents, sizeof(dents), &cursor);
    if (dbytes <= 0 || cursor < 3ull ||
        LinuxDevPtsGetdents64Raw(kDevPtsSubkindDir, dents, sizeof(dents), &cursor) != 0 ||
        LinuxDevPtsGetdents64Raw(master_sk, dents, sizeof(dents), &cursor) != kErrNotdir)
    {
        EmitSelfTestFail("getdents64");
        return;
    }

    // 6. Dup + Close + Leak check.
    if (!LinuxDevPtsOnFdDupRaw(slave_sk, slave_h))
    {
        EmitSelfTestFail("dup");
        return;
    }
    extra_slave_dup = true;
    LinuxDevPtsOnFdCloseRaw(slave_sk, slave_h);
    extra_slave_dup = false;

    // Slave still open (1 ref left), so master read yields -EAGAIN rather than EOF.
    if (LinuxDevPtsReadRaw(master_sk, master_h, rx, sizeof(rx)) != kDevPtsErrAgain)
    {
        EmitSelfTestFail("dup-live");
        return;
    }

    LinuxDevPtsOnFdCloseRaw(slave_sk, slave_h);
    slave_h = kInvalidDevPtsHandle;
    if (LinuxDevPtsReadRaw(master_sk, master_h, rx, sizeof(rx)) != 0)
    {
        EmitSelfTestFail("slave-eof");
        return;
    }

    LinuxDevPtsOnFdCloseRaw(master_sk, master_h);
    master_h = kInvalidDevPtsHandle;

    if (DevPtsActiveHandleCount() != base_handles || PtyActiveCount() != base_ptys)
    {
        EmitSelfTestFail("leak");
        return;
    }

    arch::SerialWrite("[devpts-linux-selftest] PASS (path+open+lock+io+termios36+winsz+stat+dents+dup)\n");
}

} // namespace duetos::subsystems::linux
