// Deep-pass wave 3, lane w3s-b4 (triage B-S20, B-S26, B-S28): Linux path
// policy. Compiled verbatim from the production sources via
// host_kernel_function:
//   syscall_file.cpp - DoOpenat2 and its RESOLVE_* walk (Openat2BaseDir,
//                      Openat2IsVirtualLink, Openat2IsMagicLink,
//                      Openat2PopComponent, Openat2Walk)
//                    - LinuxResolveReadlink, plus the small string / procfs
//                      matchers it shares with the walk
//   syscall_path.cpp - DoChdir
//
// Before the fix:
//   - B-S20: openat2 dropped `resolve` and never looked past byte 24 of
//     struct open_how, so RESOLVE_BENEATH("../x") opened a file outside the
//     directory the caller asked to stay under.
//   - B-S26: readlink of a real filesystem symlink skipped kCapFsRead, which
//     open / stat and the native SYS_FILE_READLINK all require.
//   - B-S28: chdir stored any non-empty string, so chdir("/nonexistent")
//     succeeded and a relative argument was stored relative.
//   - fu-readlink (owner decision 2026-12-13): the B-S26 gate refused every
//     real path, so a capless readlink of a regular file, /dev/null or a
//     /proc pseudo file was -EACCES and glibc realpath failed; and with the
//     cap, a VFS root that maps /dev onto a RamVol called /dev/null -ENOENT.
//     A non-link is now -EINVAL whatever the caps; -EACCES stays for a
//     symlink the caller may not read.
//
// The filesystem (a RamVol-shaped table), the cap set, the CWD and the fd
// table are fakes; OpenCanonicalPath and DoOpenat only record what they get.

#include "host_test_helper.h"

#include "fs/duetfs.h"
#include "fs/duetfs/include/duetfs.h"
#include "fs/file_route.h"
#include "fs/tmpfs.h"
#include "fs/vfs.h"
#include "log/klog.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "subsystems/linux/cgroup_linux.h"
#include "subsystems/linux/devpts_linux.h"
#include "subsystems/linux/syscall_internal.h"
#include "util/nospec.h"

#include <cstring>
#include <map>
#include <string>
#include <string_view>

namespace
{
using duetos::i64;
using duetos::u32;
using duetos::u64;
using duetos::u8;

enum class Kind
{
    Dir,
    File,
    Link,
};
struct Node
{
    Kind kind;
    std::string target; // Link only
};
std::map<std::string, Node> g_fs;

duetos::core::Process g_proc{};
bool g_fs_read = true;    // the caller holds kCapFsRead
u64 g_denials = 0;        // RecordSandboxDenial calls
std::string g_cwd = "/";  // ProcessSnapshotLinuxCwd / ProcessReplaceLinuxCwd
std::string g_dirfd_path; // path recorded on dirfd 3 (a state-11 directory fd)
std::string g_opened;     // canonical path OpenCanonicalPath received
u64 g_opened_flags = 0;   // flags OpenCanonicalPath received
bool g_opened_follow = false;
u64 g_opened_mode = 0;  // create mode OpenCanonicalPath received
u32 g_open_calls = 0;   // OpenCanonicalPath calls
u32 g_plain_openat = 0; // DoOpenat calls (openat2 with resolve == 0)

// Probe counters: a caller without kCapFsRead must not reach any of these
// from LinuxResolveReadlink (each could tell an existing path from a missing one,
// or read a link's target).
u32 g_ramvol_stat_calls = 0;     // fs::RamVolStat
u32 g_stat_probe_calls = 0;      // LinuxStatCanonicalPath
u32 g_duetfs_readlink_calls = 0; // fs::duetfs::duetfs_readlink

// The fake DuetFS mount's node ids and its one symlink's target.
constexpr u32 kDuetLinkId = 7;
constexpr u32 kDuetFileId = 8;
constexpr u32 kDuetDirId = 9;
constexpr std::string_view kDuetLinkTarget = "/etc/passwd";

const Node* Find(const std::string& path)
{
    const auto it = g_fs.find(path);
    return it == g_fs.end() ? nullptr : &it->second;
}

// True when `path` is `prefix` or lies under it.
bool HasPrefix(const char* path, const char* prefix)
{
    const std::size_t n = std::strlen(prefix);
    return std::strncmp(path, prefix, n) == 0 && (path[n] == '\0' || path[n] == '/');
}

void ResetFs()
{
    g_fs.clear();
    g_fs["/"] = {Kind::Dir, ""};
    g_fs["/d"] = {Kind::Dir, ""};
    g_fs["/d/sub"] = {Kind::Dir, ""};
    g_fs["/d/f"] = {Kind::File, ""};
    g_fs["/etc"] = {Kind::Dir, ""};
    g_fs["/etc/passwd"] = {Kind::File, ""};
    g_fs["/d/abs"] = {Kind::Link, "/etc"};          // absolute, leaves /d
    g_fs["/d/esc"] = {Kind::Link, "../etc/passwd"}; // relative, leaves /d
    g_fs["/d/rel"] = {Kind::Link, "sub"};           // relative, stays in /d
    g_fs["/d/up"] = {Kind::Link, ".."};             // the base's parent
    g_fs["/d/sub/back"] = {Kind::Link, "../f"};     // physical ".." -> /d/f
    g_fs["/ext"] = {Kind::Dir, ""};                 // the ext4 mount (stat probe arm)
    g_fs["/ext/f"] = {Kind::File, ""};
    g_fs["/rom"] = {Kind::Dir, ""}; // no backend target (stat probe arm)
    g_fs["/rom/f"] = {Kind::File, ""};
}
} // namespace

namespace duetos::core
{
Process* CurrentProcess()
{
    return &g_proc;
}
bool ProcessHasCap(const Process* process, Cap cap)
{
    return process != nullptr && cap == kCapFsRead && g_fs_read;
}
u64 RecordSandboxDenial(Cap)
{
    return ++g_denials;
}
bool ProcessSnapshotLinuxCwd(const Process*, LinuxCwdSnapshot* out)
{
    *out = LinuxCwdSnapshot{};
    std::memcpy(out->path, g_cwd.c_str(), g_cwd.size() + 1);
    out->length = g_cwd.size();
    return true;
}
bool ProcessReplaceLinuxCwd(Process*, const char* path, u64 length)
{
    g_cwd.assign(path, static_cast<std::size_t>(length));
    return true;
}
bool LinuxFdAcquire(Process* p, u32 fd, u8, LinuxFdAcquired* acquired)
{
    if (p == nullptr || fd != 3 || acquired == nullptr)
        return false;
    *acquired = LinuxFdAcquired{};
    acquired->snapshot.state = 11;
    std::memcpy(acquired->snapshot.path, g_dirfd_path.c_str(), g_dirfd_path.size() + 1);
    return true;
}
void LinuxFdAcquiredRelease(LinuxFdAcquired* acquired)
{
    if (acquired != nullptr)
        *acquired = LinuxFdAcquired{};
}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
} // namespace duetos::core

namespace duetos::mm
{
bool CopyFromUser(void* kernel_dst, const void* user_src, u64 len)
{
    if (kernel_dst == nullptr || user_src == nullptr)
        return false;
    std::memcpy(kernel_dst, user_src, static_cast<std::size_t>(len));
    return true;
}
bool CopyToUser(void* user_dst, const void* kernel_src, u64 len)
{
    if (user_dst == nullptr || kernel_src == nullptr)
        return false;
    std::memcpy(user_dst, kernel_src, static_cast<std::size_t>(len));
    return true;
}
UserStringCopyResult CopyUserCString(char* kernel_dst, u64 dst_cap, const void* user_src)
{
    if (kernel_dst == nullptr || user_src == nullptr || dst_cap == 0)
        return {UserStringCopyStatus::BadArgument, 0};
    const char* s = static_cast<const char*>(user_src);
    for (u64 i = 0; i < dst_cap; ++i)
    {
        kernel_dst[i] = s[i];
        if (s[i] == '\0')
            return {UserStringCopyStatus::Ok, i};
    }
    kernel_dst[dst_cap - 1] = '\0';
    return {UserStringCopyStatus::NoTerminator, dst_cap};
}
} // namespace duetos::mm

namespace duetos::fs
{
// Absolute paths map onto the one fake RamVol, as the trusted root does,
// except three test prefixes that reach the other LinuxResolveReadlink arms:
//   /duet/... -> a DuetFS mount (VfsResolveForProcess below gives the node)
//   /ext/...  -> an ext4 mount (not read by the resolver; stat probe arm)
//   /rom/...  -> no backend target at all (the map misses; stat probe arm)
bool VfsMapPathForProcess(const core::Process*, const char* path, u64, VfsBackendTarget* out)
{
    *out = VfsBackendTarget{};
    if (HasPrefix(path, "/rom"))
        return false;
    if (HasPrefix(path, "/duet"))
    {
        out->backend = VfsBackend::DuetFs;
        out->expected_block_generation = 1;
    }
    else if (HasPrefix(path, "/ext"))
        out->backend = VfsBackend::Ext4;
    else
        out->backend = VfsBackend::RamVol;
    std::strncpy(out->backend_path, path, sizeof(out->backend_path) - 1);
    return true;
}
// The DuetFS mount: a symlink, a file and a directory; anything else misses.
VfsNode VfsResolveForProcess(const core::Process*, const char* path, u64)
{
    VfsNode n{};
    const std::string s = path;
    u32 kind = 0;
    u32 id = 0;
    if (s == "/duet/link")
    {
        kind = duetfs::kKindSymlink;
        id = kDuetLinkId;
    }
    else if (s == "/duet/file")
    {
        kind = duetfs::kKindFile;
        id = kDuetFileId;
    }
    else if (s == "/duet" || s == "/duet/dir")
    {
        kind = duetfs::kKindDir;
        id = kDuetDirId;
    }
    else
    {
        return n; // backend Invalid: the lookup missed
    }
    n.backend = VfsBackend::DuetFs;
    n.duetfs_node_id = id;
    n.duetfs_kind = kind;
    n.expected_block_generation = 1;
    return n;
}
bool RamVolIsSymlink(const char* path)
{
    const Node* n = Find(path);
    return n != nullptr && n->kind == Kind::Link;
}
i64 RamVolReadlink(const char* path, char* out, u64 out_cap)
{
    const Node* n = Find(path);
    if (n == nullptr || n->kind != Kind::Link || out_cap == 0)
        return -1;
    const u64 len = (n->target.size() < out_cap - 1) ? n->target.size() : out_cap - 1;
    std::memcpy(out, n->target.c_str(), static_cast<std::size_t>(len));
    out[len] = '\0';
    return static_cast<i64>(len);
}
bool RamVolStat(const char* path, u64* size_out, bool* is_dir_out, bool* sealed_out)
{
    ++g_ramvol_stat_calls;
    const Node* n = Find(path);
    if (n == nullptr)
        return false;
    *size_out = 0;
    *is_dir_out = n->kind == Kind::Dir;
    *sealed_out = false;
    return true;
}
} // namespace duetos::fs

namespace duetos::fs::duetfs
{
namespace
{
i32 FakeDuetRead(void*, u32, u8*)
{
    return 0;
}
} // namespace
Device DeviceForMountHandle(u32)
{
    return Device{nullptr, 0, 1, &FakeDuetRead, nullptr, nullptr};
}
Device DeviceForMountHandleForGeneration(u32 block_handle, u32 expected_generation)
{
    if (block_handle != kBootHandleSentinel && expected_generation == 0u)
        return Device{nullptr, 0, 1, nullptr, nullptr, nullptr};
    return DeviceForMountHandle(block_handle);
}
// Reads the one DuetFS symlink; the file and the directory are not links.
extern "C" u32 duetfs_readlink(const Device*, u32 node_id, void* dst, usize dst_max, usize* copied)
{
    ++g_duetfs_readlink_calls;
    if (node_id == kDuetFileId || node_id == kDuetDirId)
        return kStatusNotASymlink;
    if (node_id != kDuetLinkId)
        return kStatusNotFound;
    const usize len = (kDuetLinkTarget.size() < dst_max) ? kDuetLinkTarget.size() : dst_max;
    std::memcpy(dst, kDuetLinkTarget.data(), len);
    *copied = len;
    return kStatusOk;
}
} // namespace duetos::fs::duetfs

namespace duetos::subsystems::linux
{
bool LinuxCgroupIsDirFd(const core::Process::LinuxFd&)
{
    return false;
}
} // namespace duetos::subsystems::linux

namespace duetos::subsystems::linux::internal
{
namespace
{
// Same values as syscall_file.cpp's file-local constants.
constexpr u64 kO_CREAT = 0x40;
constexpr u64 kO_NOFOLLOW = 0x20000;

// syscall_file.cpp's StrBuilder (a struct, so it cannot be extracted).
struct StrBuilder
{
    char* buf;
    u64 cap;
    u64 len;

    void PutChar(char c)
    {
        if (len + 1 < cap)
            buf[len] = c;
        ++len;
    }
    void PutStr(const char* s)
    {
        while (s != nullptr && *s != '\0')
            PutChar(*s++);
    }
    void PutU64(u64 v)
    {
        const std::string digits = std::to_string(v);
        PutStr(digits.c_str());
    }
    u64 Finish()
    {
        if (cap == 0)
            return 0;
        const u64 actual = (len < cap) ? len : (cap - 1);
        buf[actual] = '\0';
        return actual;
    }
};

#include "lpp_str_eq.inc"
#include "lpp_str_starts_with.inc"
#include "lpp_str_len.inc"
#include "lpp_copy_cstring_bounded.inc"
#include "lpp_parse_unsigned_decimal.inc"
#include "lpp_match_proc_self_tail.inc"
#include "lpp_match_proc_fd_index.inc"
#include "lpp_require_fs_read.inc"

// Hand copies of syscall_file.cpp's anonymous-namespace kDev* / kProc*
// subkinds (the "Virtual /dev/* subkinds" and "Virtual /proc/* subkinds"
// blocks at the top of that file); keep them in step if either list changes.
constexpr u8 kDevNull = 1;
constexpr u8 kDevZero = 2;
constexpr u8 kDevUrandom = 3;
constexpr u8 kDevRandom = 4;
constexpr u8 kDevTty = 5;
constexpr u8 kProcCpuinfo = 1;
constexpr u8 kProcMeminfo = 2;
constexpr u8 kProcUptime = 3;
constexpr u8 kProcSelfCmdline = 4;
constexpr u8 kProcSelfStatus = 5;
constexpr u8 kProcSelfStat = 6;
constexpr u8 kProcSelfMaps = 7;
#include "lpp_match_virtual_dev.inc"
#include "lpp_match_virtual_proc_file.inc"
#include "lpp_match_virtual_dir.inc"

// The open body: records what openat2 decided to open.
[[maybe_unused]] i64 OpenCanonicalPath(core::Process*, const char* canon, u64 flags, bool follow_final, u64 mode)
{
    ++g_open_calls;
    g_opened = canon;
    g_opened_flags = flags;
    g_opened_follow = follow_final;
    g_opened_mode = mode;
    return 9; // the fd number a successful open would bind
}
} // namespace

i64 DoOpenat(i64, u64, u64, u64)
{
    ++g_plain_openat;
    return 8;
}

// chdir's canonicalizer: lexical against the fake CWD (the real one also
// expands symlinks; that resolver has its own tests).
i64 CopyAndCanonicalizeLinuxPath(core::Process*, u64 user_path, char (&out)[256], bool)
{
    const char* raw = reinterpret_cast<const char*>(user_path);
    if (raw == nullptr)
        return kEFAULT;
    if (raw[0] == '\0')
        return kENOENT;
    return fs::VfsCanonicalizePath(g_cwd.c_str(), raw, out, sizeof(out)) ? 0 : kENAMETOOLONG;
}

// LinuxStatCanonicalPath's real-path arm: kCapFsRead, then the fake RamVol.
i64 LinuxStatCanonicalPath(core::Process*, const char* canon, bool, u8* out_stat_144)
{
    ++g_stat_probe_calls;
    if (!g_fs_read)
    {
        ++g_denials;
        return kEACCES;
    }
    const Node* n = Find(canon);
    if (n == nullptr)
        return kENOENT;
    std::memset(out_stat_144, 0, 144);
    const u32 mode = (n->kind == Kind::Dir) ? 0x41EDu : 0x81A4u;
    std::memcpy(out_stat_144 + 24, &mode, sizeof(mode));
    return 0;
}

#include "lpp_resolve_readlink.inc"
namespace
{
// Same values as syscall_file.cpp's openat2 constants.
constexpr u64 kOpenHowSizeVer0 = 24;
constexpr u64 kOpenHowSizeMax = 4096;
constexpr u64 kResolveNoXdev = 0x01;
constexpr u64 kResolveNoMagiclinks = 0x02;
constexpr u64 kResolveNoSymlinks = 0x04;
constexpr u64 kResolveBeneath = 0x08;
constexpr u64 kResolveInRoot = 0x10;
constexpr u64 kResolveCached = 0x20;
constexpr u64 kResolveValid = 0x3F;
constexpr u64 kValidOpenFlags = 0x7FFFC3;
constexpr u64 kO_TMPFILE_BIT = 0x400000;
constexpr u64 kSIallugo = 07777;
constexpr i64 kE2BIG = -7;
constexpr i64 kEXDEV = -18;
constexpr u32 kOpenat2MaxSymlinkHops = 8;
#include "lpp_openat2_base_dir.inc"
#include "lpp_openat2_is_virtual_link.inc"
#include "lpp_openat2_is_magic_link.inc"
#include "lpp_openat2_pop_component.inc"
#include "lpp_openat2_walk.inc"
} // namespace
#include "lpp_do_openat2.inc"
#include "lpp_do_chdir.inc"
namespace
{
#include "lpp_match_proc_self_or_pid_exe.inc"
} // namespace
#include "lpp_do_readlink.inc"
#include "lpp_do_readlinkat.inc"
} // namespace duetos::subsystems::linux::internal

namespace
{
using namespace duetos;
using namespace duetos::subsystems::linux::internal;

constexpr i64 kE2BIGv = -7;
constexpr i64 kEXDEVv = -18;
constexpr u64 kBeneath = 0x08;
constexpr u64 kInRoot = 0x10;
constexpr u64 kNoSymlinks = 0x04;
constexpr u64 kNoMagic = 0x02;

void Reset()
{
    ResetFs();
    g_proc.pid = 66;
    g_fs_read = true;
    g_denials = 0;
    g_cwd = "/";
    g_dirfd_path = "/d";
    g_opened.clear();
    g_opened_flags = 0;
    g_opened_follow = false;
    g_opened_mode = 0;
    g_open_calls = 0;
    g_plain_openat = 0;
    g_ramvol_stat_calls = 0;
    g_stat_probe_calls = 0;
    g_duetfs_readlink_calls = 0;
}

u64 Addr(const void* p)
{
    return reinterpret_cast<u64>(p);
}

struct How
{
    u64 flags;
    u64 mode;
    u64 resolve;
    u8 ext[16]; // bytes past OPEN_HOW_SIZE_VER0 (a "newer" struct)
};

// openat2(dirfd 3 = "/d", path, {flags, 0, resolve}, 24).
i64 Openat2(const char* path, u64 resolve, u64 flags = 0)
{
    How how{flags, 0, resolve, {}};
    return DoOpenat2(3, Addr(path), Addr(&how), 24);
}

// B-S20: every open_how field is validated.
void TestOpenat2StructValidation()
{
    Reset();
    How how{};
    EXPECT_EQ(DoOpenat2(3, Addr("f"), Addr(&how), 16), kEINVAL);
    EXPECT_EQ(DoOpenat2(3, Addr("f"), Addr(&how), 8192), kE2BIGv);
    how.ext[3] = 1; // a newer field this kernel does not know is set
    EXPECT_EQ(DoOpenat2(3, Addr("f"), Addr(&how), sizeof(how)), kE2BIGv);
    EXPECT_EQ(g_open_calls + g_plain_openat, 0u);
    how.ext[3] = 0; // all-zero extension bytes are accepted
    EXPECT_EQ(DoOpenat2(3, Addr("f"), Addr(&how), sizeof(how)), 8);
    EXPECT_EQ(g_plain_openat, 1u);

    Reset();
    EXPECT_EQ(Openat2("f", 0x40), kEINVAL);               // unknown resolve bit
    EXPECT_EQ(Openat2("f", 0, 1ull << 40), kEINVAL);      // unknown open flag
    EXPECT_EQ(Openat2("f", kBeneath | kInRoot), kEINVAL); // mutually exclusive scopes
    EXPECT_EQ(Openat2("f", 0x01), kEINVAL);               // RESOLVE_NO_XDEV: GAP, refused
    EXPECT_EQ(Openat2("f", 0x20), kEAGAIN);               // RESOLVE_CACHED: never cached
    How with_mode{0, 0644, 0, {}};
    EXPECT_EQ(DoOpenat2(3, Addr("f"), Addr(&with_mode), 24), kEINVAL); // mode without O_CREAT
    with_mode.flags = kO_CREAT;
    with_mode.mode = 010000; // beyond S_IALLUGO
    EXPECT_EQ(DoOpenat2(3, Addr("f"), Addr(&with_mode), 24), kEINVAL);
    EXPECT_EQ(g_open_calls + g_plain_openat, 0u);
    // fu-modes (owner decision 2026-12-13): a valid create mode reaches the
    // open body, where DuetFS stores it (it used to be dropped).
    How create_mode{kO_CREAT, 0640, kBeneath, {}};
    EXPECT_EQ(DoOpenat2(3, Addr("f"), Addr(&create_mode), 24), 9);
    EXPECT_EQ(g_open_calls, 1u);
    EXPECT_EQ(g_opened_mode, 0640ull);
}

// B-S20: RESOLVE_BENEATH never resolves outside the dirfd.
void TestOpenat2Beneath()
{
    Reset();
    EXPECT_EQ(Openat2("../etc/passwd", kBeneath), kEXDEVv);
    EXPECT_EQ(Openat2("/etc/passwd", kBeneath), kEXDEVv);
    EXPECT_EQ(Openat2("abs/passwd", kBeneath), kEXDEVv); // absolute symlink
    EXPECT_EQ(Openat2("esc", kBeneath), kEXDEVv);        // relative symlink climbing out
    EXPECT_EQ(Openat2("up/d/f", kBeneath), kEXDEVv);     // ".." target at the base
    EXPECT_EQ(Openat2("sub/../../d/f", kBeneath), kEXDEVv);
    EXPECT_EQ(g_open_calls, 0u);

    EXPECT_EQ(Openat2("f", kBeneath), 9);
    EXPECT_STREQ(g_opened.c_str(), "/d/f");
    EXPECT_EQ(Openat2("rel/../f", kBeneath), 9); // rel -> sub, then physical ".."
    EXPECT_STREQ(g_opened.c_str(), "/d/f");
    EXPECT_EQ(Openat2("sub/back", kBeneath), 9); // back -> ../f, resolved in /d/sub
    EXPECT_STREQ(g_opened.c_str(), "/d/f");
    EXPECT_TRUE(g_opened_follow);
    EXPECT_EQ(Openat2("sub/back", kBeneath, kO_NOFOLLOW), 9); // final link left for the open
    EXPECT_STREQ(g_opened.c_str(), "/d/sub/back");
    EXPECT_FALSE(g_opened_follow);
}

// B-S20: RESOLVE_IN_ROOT treats the dirfd as "/".
void TestOpenat2InRoot()
{
    Reset();
    EXPECT_EQ(Openat2("/f", kInRoot), 9);
    EXPECT_STREQ(g_opened.c_str(), "/d/f");
    EXPECT_EQ(Openat2("../../f", kInRoot), 9);
    EXPECT_STREQ(g_opened.c_str(), "/d/f");
    EXPECT_EQ(Openat2("abs/passwd", kInRoot), 9); // "/etc" re-rooted at /d
    EXPECT_STREQ(g_opened.c_str(), "/d/etc/passwd");
    EXPECT_EQ(Openat2("up/f", kInRoot), 9); // ".." clamps at the root
    EXPECT_STREQ(g_opened.c_str(), "/d/f");
}

// B-S20: RESOLVE_NO_SYMLINKS / RESOLVE_NO_MAGICLINKS.
void TestOpenat2SymlinkPolicy()
{
    Reset();
    EXPECT_EQ(Openat2("rel/x", kNoSymlinks), kELOOP);
    EXPECT_EQ(Openat2("sub/back", kNoSymlinks), kELOOP);
    EXPECT_EQ(Openat2("/proc/self/fd/0", kNoMagic), kELOOP);
    EXPECT_EQ(Openat2("/dev/stdin", kNoMagic), kELOOP); // -> /proc/self/fd/0
    EXPECT_EQ(Openat2("/proc/66/exe", kNoMagic), kELOOP);
    EXPECT_EQ(g_open_calls, 0u);
    EXPECT_EQ(Openat2("rel", kNoMagic), 9); // ordinary links still resolve
    EXPECT_STREQ(g_opened.c_str(), "/d/sub");
    EXPECT_EQ(Openat2("f", kNoSymlinks), 9);
    EXPECT_STREQ(g_opened.c_str(), "/d/f");

    // A caller without kCapFsRead cannot read filesystem links; the walk does
    // not probe them (no denial counted) and the open body still gates.
    Reset();
    g_fs_read = false;
    EXPECT_EQ(Openat2("/dev/null", kNoSymlinks), 9);
    EXPECT_STREQ(g_opened.c_str(), "/dev/null");
    EXPECT_EQ(g_denials, 0ull);
    EXPECT_EQ(Openat2("/dev/stdin", kNoSymlinks), kELOOP); // virtual link, still seen
}

// B-S26: readlink of a filesystem symlink needs kCapFsRead.
void TestReadlinkNeedsFsRead()
{
    char out[64];
    Reset();
    g_fs_read = false;
    EXPECT_EQ(LinuxResolveReadlink(&g_proc, "/d/abs", out, sizeof(out)), kEACCES);
    EXPECT_EQ(g_denials, 1ull);
    // The process's own virtual links stay readable without it.
    EXPECT_EQ(LinuxResolveReadlink(&g_proc, "/proc/self", out, sizeof(out)), 2);
    EXPECT_STREQ(out, "66");
    EXPECT_EQ(LinuxResolveReadlink(&g_proc, "/dev/stdin", out, sizeof(out)), 15);

    Reset();
    EXPECT_EQ(LinuxResolveReadlink(&g_proc, "/d/abs", out, sizeof(out)), 4);
    EXPECT_STREQ(out, "/etc");
    EXPECT_EQ(LinuxResolveReadlink(&g_proc, "/d/f", out, sizeof(out)), kEINVAL);
    EXPECT_EQ(LinuxResolveReadlink(&g_proc, "/d/none", out, sizeof(out)), kENOENT);
    g_cwd = "/d"; // relative paths resolve against the CWD snapshot
    EXPECT_EQ(LinuxResolveReadlink(&g_proc, "rel", out, sizeof(out)), 3);
    EXPECT_STREQ(out, "sub");
}

// fu-readlink: a path that is not a symlink is -EINVAL whatever the caller's
// caps (glibc realpath probes every component with readlink). Without
// kCapFsRead the answer never depends on whether a non-link exists: a missing
// RamVol path is -EINVAL too, and RamVolStat is never called.
void TestReadlinkNonLinkIsEinval()
{
    char out[64];
    Reset();
    g_fs_read = false;
    EXPECT_EQ(LinuxResolveReadlink(&g_proc, "/d/f", out, sizeof(out)), kEINVAL); // regular file
    EXPECT_EQ(LinuxResolveReadlink(&g_proc, "/d", out, sizeof(out)), kEINVAL);   // directory
    EXPECT_EQ(LinuxResolveReadlink(&g_proc, "/dev/null", out, sizeof(out)), kEINVAL);
    EXPECT_EQ(LinuxResolveReadlink(&g_proc, "/proc/cpuinfo", out, sizeof(out)), kEINVAL);
    EXPECT_EQ(LinuxResolveReadlink(&g_proc, "/proc/self/status", out, sizeof(out)), kEINVAL);
    EXPECT_EQ(LinuxResolveReadlink(&g_proc, "/proc/66", out, sizeof(out)), kEINVAL); // own pid dir
    EXPECT_EQ(LinuxResolveReadlink(&g_proc, "/d/none", out, sizeof(out)), kEINVAL);  // no oracle
    EXPECT_EQ(g_denials, 0ull); // asking whether a path is a link is no denial
    EXPECT_EQ(g_ramvol_stat_calls, 0u);
    // A symlink the caller may not read stays -EACCES, and is counted.
    EXPECT_EQ(LinuxResolveReadlink(&g_proc, "/d/rel", out, sizeof(out)), kEACCES);
    EXPECT_EQ(g_denials, 1ull);

    // With the cap: the fake root maps these paths onto a RamVol, the shape of
    // a pivoted root that has no /dev or /proc. Virtual nodes stay -EINVAL;
    // a missing real path is -ENOENT for a caller that could stat it.
    Reset();
    EXPECT_EQ(LinuxResolveReadlink(&g_proc, "/dev/null", out, sizeof(out)), kEINVAL);
    EXPECT_EQ(LinuxResolveReadlink(&g_proc, "/proc/self/status", out, sizeof(out)), kEINVAL);
    EXPECT_EQ(LinuxResolveReadlink(&g_proc, "/dev", out, sizeof(out)), kEINVAL);
    EXPECT_EQ(LinuxResolveReadlink(&g_proc, "/d/none", out, sizeof(out)), kENOENT);
    EXPECT_EQ(g_ramvol_stat_calls, 1u);
    EXPECT_EQ(g_denials, 0ull);

    // The kernel-private RamVol path is a wall, not a cap gate: -EACCES for
    // every caller, uncounted, before any probe (it tells nothing either way).
    Reset();
    EXPECT_EQ(LinuxResolveReadlink(&g_proc, "/run/guard-allowed", out, sizeof(out)), kEACCES);
    g_fs_read = false;
    EXPECT_EQ(LinuxResolveReadlink(&g_proc, "/run//GUARD-ALLOWED", out, sizeof(out)), kEACCES);
    EXPECT_EQ(g_denials, 0ull);
    EXPECT_EQ(g_ramvol_stat_calls, 0u);
}

// fu-readlink: the DuetFS arm (the root-boot backend) and the stat-probe arm
// (any other backend, or a path with no backend target) apply the same rule.
// Without kCapFsRead: a DuetFS symlink is a counted -EACCES and its target is
// never read; every other path, existing or not, is -EINVAL, and neither
// duetfs_readlink nor the stat probe runs.
void TestReadlinkBackendArms()
{
    char out[64];
    Reset();
    g_fs_read = false;
    EXPECT_EQ(LinuxResolveReadlink(&g_proc, "/duet/link", out, sizeof(out)), kEACCES);
    EXPECT_EQ(g_denials, 1ull);
    EXPECT_EQ(LinuxResolveReadlink(&g_proc, "/duet/file", out, sizeof(out)), kEINVAL);
    EXPECT_EQ(LinuxResolveReadlink(&g_proc, "/duet/dir", out, sizeof(out)), kEINVAL);
    EXPECT_EQ(LinuxResolveReadlink(&g_proc, "/duet/none", out, sizeof(out)), kEINVAL); // no oracle
    EXPECT_EQ(LinuxResolveReadlink(&g_proc, "/ext/f", out, sizeof(out)), kEINVAL);
    EXPECT_EQ(LinuxResolveReadlink(&g_proc, "/ext/none", out, sizeof(out)), kEINVAL); // no oracle
    EXPECT_EQ(LinuxResolveReadlink(&g_proc, "/rom/f", out, sizeof(out)), kEINVAL);
    EXPECT_EQ(LinuxResolveReadlink(&g_proc, "/rom/none", out, sizeof(out)), kEINVAL); // no oracle
    EXPECT_EQ(g_denials, 1ull);
    EXPECT_EQ(g_duetfs_readlink_calls, 0u);
    EXPECT_EQ(g_stat_probe_calls, 0u);

    // With the cap: the DuetFS target is read; a non-link is -EINVAL and a
    // missing path -ENOENT on every arm.
    Reset();
    EXPECT_EQ(LinuxResolveReadlink(&g_proc, "/duet/link", out, sizeof(out)), static_cast<i64>(kDuetLinkTarget.size()));
    EXPECT_STREQ(out, "/etc/passwd");
    EXPECT_EQ(LinuxResolveReadlink(&g_proc, "/duet/file", out, sizeof(out)), kEINVAL);
    EXPECT_EQ(LinuxResolveReadlink(&g_proc, "/duet/none", out, sizeof(out)), kENOENT);
    EXPECT_EQ(g_duetfs_readlink_calls, 2u); // the missing node never reaches it
    EXPECT_EQ(LinuxResolveReadlink(&g_proc, "/ext/f", out, sizeof(out)), kEINVAL);
    EXPECT_EQ(LinuxResolveReadlink(&g_proc, "/ext/none", out, sizeof(out)), kENOENT);
    EXPECT_EQ(LinuxResolveReadlink(&g_proc, "/rom/f", out, sizeof(out)), kEINVAL);
    EXPECT_EQ(LinuxResolveReadlink(&g_proc, "/rom/none", out, sizeof(out)), kENOENT);
    EXPECT_EQ(g_stat_probe_calls, 4u);
    EXPECT_EQ(g_denials, 0ull);
}

// B-S28: chdir resolves, requires an existing directory, stores it canonical.
void TestChdirValidates()
{
    Reset();
    EXPECT_EQ(DoChdir(Addr("/nonexistent")), kENOENT);
    EXPECT_STREQ(g_cwd.c_str(), "/");
    EXPECT_EQ(DoChdir(Addr("/d/f")), kENOTDIR);
    EXPECT_EQ(DoChdir(Addr("")), kENOENT);
    EXPECT_STREQ(g_cwd.c_str(), "/");
    EXPECT_EQ(DoChdir(Addr("/d//sub/..")), 0);
    EXPECT_STREQ(g_cwd.c_str(), "/d");
    EXPECT_EQ(DoChdir(Addr("sub")), 0); // relative to the CWD, stored absolute
    EXPECT_STREQ(g_cwd.c_str(), "/d/sub");

    // No kCapFsRead: a real path is refused (chdir is not an existence
    // oracle that stat would refuse); "/" needs no cap.
    Reset();
    g_fs_read = false;
    EXPECT_EQ(DoChdir(Addr("/d")), kEACCES);
    EXPECT_STREQ(g_cwd.c_str(), "/");
    g_cwd = "/d";
    EXPECT_EQ(DoChdir(Addr("/")), 0);
    EXPECT_STREQ(g_cwd.c_str(), "/");
}

// Linux readlink(2) / readlinkat(2) reject bufsiz <= 0 with -EINVAL before
// copying the path or touching dirfd / the filesystem.
void TestReadlinkBufsizNonPositive()
{
    Reset();
    g_proc.name = "app";
    g_proc.linux_task_name[0] = '\0';

    char buf[32];
    std::memset(buf, 0x5A, sizeof(buf));

    // bufsiz == 0 and negative 32-bit `int` bufsiz must fail with -EINVAL on
    // DoReadlink (Linux SYSCALL_DEFINE3 narrows the register to `int`).
    EXPECT_EQ(DoReadlink(Addr("/d/abs"), Addr(buf), 0), kEINVAL);
    EXPECT_EQ(DoReadlink(Addr("/d/abs"), Addr(buf), static_cast<u64>(-1)), kEINVAL);
    EXPECT_EQ(DoReadlink(Addr("/d/abs"), Addr(buf), 0x8000000000000000ull), kEINVAL);
    EXPECT_EQ(DoReadlink(Addr("/d/abs"), Addr(buf), 0x80000000ull), kEINVAL);
    EXPECT_EQ(DoReadlink(Addr("/d/abs"), Addr(buf), 0xFFFFFFFFull), kEINVAL);
    EXPECT_EQ(DoReadlink(Addr("/d/abs"), Addr(buf), 0x100000000ull), kEINVAL);
    EXPECT_EQ(DoReadlink(Addr("/proc/self/exe"), Addr(buf), 0), kEINVAL);
    EXPECT_EQ(DoReadlink(0, 0, 0), kEINVAL); // checked before user_path copy
    EXPECT_EQ(buf[0], 0x5A);

    // Same for DoReadlinkat (AT_FDCWD, absolute path, relative dirfd, bad dirfd).
    EXPECT_EQ(DoReadlinkat(kAtFdCwd, Addr("/d/abs"), Addr(buf), 0), kEINVAL);
    EXPECT_EQ(DoReadlinkat(kAtFdCwd, Addr("/d/abs"), Addr(buf), 0x80000000ull), kEINVAL);
    EXPECT_EQ(DoReadlinkat(kAtFdCwd, Addr("/d/abs"), Addr(buf), 0xFFFFFFFFull), kEINVAL);
    EXPECT_EQ(DoReadlinkat(kAtFdCwd, Addr("/d/abs"), Addr(buf), 0x100000000ull), kEINVAL);
    EXPECT_EQ(DoReadlinkat(3, Addr("abs"), Addr(buf), 0), kEINVAL);
    EXPECT_EQ(DoReadlinkat(3, Addr("abs"), Addr(buf), static_cast<u64>(-1)), kEINVAL);
    EXPECT_EQ(DoReadlinkat(3, Addr("abs"), Addr(buf), 0x8000000000000000ull), kEINVAL);
    EXPECT_EQ(DoReadlinkat(3, Addr("abs"), Addr(buf), 0x80000000ull), kEINVAL);
    EXPECT_EQ(DoReadlinkat(3, Addr("abs"), Addr(buf), 0xFFFFFFFFull), kEINVAL);
    EXPECT_EQ(DoReadlinkat(3, Addr("abs"), Addr(buf), 0x100000000ull), kEINVAL);
    EXPECT_EQ(DoReadlinkat(99, Addr("abs"), Addr(buf), 0), kEINVAL); // checked before dirfd
    EXPECT_EQ(buf[0], 0x5A);
    EXPECT_EQ(g_ramvol_stat_calls, 0u);

    // Upper-32-bit garbage with a positive low 32-bit int narrows to 2 bytes.
    std::memset(buf, 0x5A, sizeof(buf));
    EXPECT_EQ(DoReadlink(Addr("/d/abs"), Addr(buf), 0x100000002ull), 2);
    EXPECT_EQ(std::string_view(buf, 2), "/e");
    EXPECT_EQ(buf[2], 0x5A);
    std::memset(buf, 0x5A, sizeof(buf));
    EXPECT_EQ(DoReadlinkat(3, Addr("rel"), Addr(buf), 0x100000002ull), 2);
    EXPECT_EQ(std::string_view(buf, 2), "su");
    EXPECT_EQ(buf[2], 0x5A);

    // Positive controls: truncation and full reads still work.
    std::memset(buf, 0, sizeof(buf));
    EXPECT_EQ(DoReadlink(Addr("/d/abs"), Addr(buf), 2), 2);
    EXPECT_EQ(std::string_view(buf, 2), "/e");
    std::memset(buf, 0, sizeof(buf));
    EXPECT_EQ(DoReadlinkat(3, Addr("rel"), Addr(buf), sizeof(buf)), 3);
    EXPECT_EQ(std::string_view(buf, 3), "sub");
    std::memset(buf, 0, sizeof(buf));
    EXPECT_EQ(DoReadlink(Addr("/proc/self/exe"), Addr(buf), sizeof(buf)), 4);
    EXPECT_EQ(std::string_view(buf, 4), "/app");
}

} // namespace

int main()
{
    TestOpenat2StructValidation();
    TestOpenat2Beneath();
    TestOpenat2InRoot();
    TestOpenat2SymlinkPolicy();
    TestReadlinkNeedsFsRead();
    TestReadlinkNonLinkIsEinval();
    TestReadlinkBackendArms();
    TestChdirValidates();
    TestReadlinkBufsizNonPositive();
    return duetos_host_test::finish_main("linux_path_policy_deep");
}
