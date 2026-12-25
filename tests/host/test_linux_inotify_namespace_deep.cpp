// Deep-pass B-S15 (+ review follow-up): inotify watches must be keyed in the
// caller's own namespace AND on the volume. Compiles
// kernel/subsystems/linux/inotify.cpp and kernel/fs/fs_watch.cpp verbatim.
//
// FS-mutation publishers emit BACKEND paths (the RamVol full path, or the
// volume-relative path for FAT32 / DuetFS / NTFS) and inotify matched them by
// string against the RAW path the watcher passed. Two consequences:
//   - a process jailed under a custom root (RamVol "/jail") that watched
//     "/tmp" received every GLOBAL "/tmp/<name>" create/delete, leaking file
//     names from outside its sandbox;
//   - a legacy sandbox-root process for which /tmp is not even visible got
//     the same global events.
// DoInotifyAddWatch now resolves the path exactly like the caller's open()
// (CopyAndCanonicalizeLinuxPath + VfsMapPathForProcess) and stores the backend
// path; watches that land in the immutable embedded ramfs never match.
//
// Review follow-up: backend paths are volume-relative for FAT32 / DuetFS /
// NTFS, so "/x" on any volume matched a watch on another volume's "/x", and a
// mount-root watch (/disk/0, keyed "/") saw children of every root ("/evil"
// on RamVol). Events now carry the volume (fs::FsWatchPublishOnVolume) and
// watches store the (backend, handle) VfsMapPathForProcess reported. Also:
// the watch key holds a full 256-byte backend path (deep jail prefixes used
// to hit -ENAMETOOLONG on a 64-byte key) and a missing path is -ENOENT.
//
// The VFS mapper / resolver, the canonicaliser, the fd table, KFile, the
// scheduler wait queues and the lock are host fakes. The fs_watch registry is
// the production one: InotifyFsWatchInit registers the production sink and
// the test publishes through FsWatchPublishOnVolume / FsWatchPublish, so the
// sink wiring is checked, not assumed.

#include "host_test_helper.h"

#include "fs/fs_watch.h"
#include "fs/vfs.h"
#include "ipc/kfile.h"
#include "log/klog.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "subsystems/linux/fanotify.h"
#include "subsystems/linux/inotify.h"
#include "subsystems/linux/syscall_internal.h"
#include "sync/spinlock.h"

#include <cstdio>
#include <cstring>
#include <map>
#include <string>
#include <utility>
#include <vector>

namespace
{
using duetos::i32;
using duetos::u32;
using duetos::u64;
using duetos::u8;

enum class Ns
{
    Trusted,       // global: /tmp RamVol, /disk/0 FAT32 vol 0, /disk/1 FAT32 vol 1, /duet DuetFS handle 5
    Jailed,        // custom VfsNode root on RamVol "/jail"
    LegacySandbox, // RamfsSandboxRoot with no visible /tmp mount
    DeepJail,      // custom VfsNode root on a RamVol directory with a long prefix
};

// 150-byte RamVol jail prefix: with a watched path it no longer fits the old
// 64-byte watch key.
const std::string kDeepJail = "/jails/" + std::string(143, 'd');

duetos::core::Process g_procs[4] = {};
Ns g_ns_of[4] = {Ns::Trusted, Ns::Jailed, Ns::LegacySandbox, Ns::DeepJail};
duetos::core::Process* g_current = nullptr;
std::map<const duetos::core::Process*, u32> g_inotify_idx;
u32 g_last_prepared_idx = 0xFFFFFFFFu;
bool g_last_follow = true;
duetos::ipc::KFile g_fake_kfile{};
u32 g_path_only_events = 0; // events seen by a legacy path-only sink

Ns NsOf(const duetos::core::Process* p)
{
    for (u32 i = 0; i < 4; ++i)
        if (p == &g_procs[i])
            return g_ns_of[i];
    return Ns::Trusted;
}

bool StartsWith(const char* s, const char* pfx)
{
    return std::strncmp(s, pfx, std::strlen(pfx)) == 0 && (s[std::strlen(pfx)] == '\0' || s[std::strlen(pfx)] == '/');
}

} // namespace

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
Process* CurrentProcess()
{
    return g_current;
}
bool ProcessHasCap(const Process* process, Cap cap)
{
    return process != nullptr && cap == kCapFsRead;
}
u64 RecordSandboxDenial(Cap)
{
    return 1;
}
bool LinuxFdPrepare(LinuxFdPrepared* prepared, const Process::LinuxFd& payload, ipc::KObject* owned_kfile,
                    u32 status_flags)
{
    (void)status_flags;
    if (prepared == nullptr)
        return false;
    prepared->snapshot = payload;
    prepared->kfile_ref = owned_kfile;
    g_last_prepared_idx = payload.first_cluster;
    return true;
}
void LinuxFdPreparedRelease(LinuxFdPrepared* prepared)
{
    if (prepared != nullptr)
        *prepared = LinuxFdPrepared{};
}
i32 LinuxFdBindLowest(Process* p, u32 lo, LinuxFdPrepared* prepared, bool cloexec, LinuxFdAcquired* acquired_out)
{
    (void)lo;
    (void)cloexec;
    (void)acquired_out;
    if (p == nullptr || prepared == nullptr)
        return -1;
    g_inotify_idx[p] = prepared->snapshot.first_cluster;
    *prepared = LinuxFdPrepared{};
    return 3;
}
bool LinuxFdAcquire(Process* p, u32 fd, u8 expected_state, LinuxFdAcquired* acquired)
{
    if (p == nullptr || fd != 3 || expected_state != 10 || acquired == nullptr || !g_inotify_idx.contains(p))
        return false;
    *acquired = LinuxFdAcquired{};
    acquired->snapshot.state = 10;
    acquired->snapshot.first_cluster = g_inotify_idx[p];
    return true;
}
void LinuxFdAcquiredRelease(LinuxFdAcquired* acquired)
{
    if (acquired != nullptr)
        *acquired = LinuxFdAcquired{};
}
} // namespace duetos::core

namespace duetos::mm
{
bool CopyToUser(void* user_dst, const void* kernel_src, u64 len)
{
    if (user_dst == nullptr || kernel_src == nullptr)
        return false;
    std::memcpy(user_dst, kernel_src, static_cast<std::size_t>(len));
    return true;
}
UserStringCopyResult CopyUserCString(char* kernel_dst, u64 dst_cap, const void* user_src)
{
    UserStringCopyResult r{};
    if (kernel_dst == nullptr || user_src == nullptr || dst_cap == 0)
    {
        r.status = UserStringCopyStatus::BadArgument;
        return r;
    }
    const char* s = static_cast<const char*>(user_src);
    const u64 n = std::strlen(s);
    if (n >= dst_cap)
    {
        r.status = UserStringCopyStatus::NoTerminator;
        return r;
    }
    std::memcpy(kernel_dst, s, static_cast<std::size_t>(n + 1));
    r.status = UserStringCopyStatus::Ok;
    r.length = n;
    return r;
}
} // namespace duetos::mm

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

namespace duetos::sched
{
WaitQueueBlockResult WaitQueueBlockIfSequenceUnchangedCancellable(WaitQueue*, const u64*, u64)
{
    return WaitQueueBlockResult::Woken;
}
WaitQueueBlockResult WaitQueueBlockTimeoutCancellable(WaitQueue*, u64)
{
    return WaitQueueBlockResult::Woken;
}
u64 WaitQueueWakeAll(WaitQueue*)
{
    return 0;
}
} // namespace duetos::sched

namespace duetos::ipc
{
::duetos::core::Result<KFile*> KFileCreate(KFileKind, u32, KFilePoolRelease, void*, u32)
{
    return &g_fake_kfile;
}
void KObjectRelease(KObject*) {}
} // namespace duetos::ipc

namespace duetos::fs
{
namespace
{
bool MapTrusted(const char* path, VfsBackendTarget* out_target)
{
    struct Mount
    {
        const char* point;
        VfsBackend backend;
        u32 handle;
    };
    static constexpr Mount kMounts[] = {
        {"/disk/0", VfsBackend::Fat32, 0},
        {"/disk/1", VfsBackend::Fat32, 1},
        {"/duet", VfsBackend::DuetFs, 5},
    };
    if (StartsWith(path, "/tmp"))
    {
        out_target->backend = VfsBackend::RamVol;
        std::snprintf(out_target->backend_path, sizeof(out_target->backend_path), "%s", path);
        return true;
    }
    for (const Mount& m : kMounts)
    {
        if (!StartsWith(path, m.point))
            continue;
        const char* sub = path + std::strlen(m.point);
        out_target->backend = m.backend;
        out_target->handle = m.handle;
        std::snprintf(out_target->backend_path, sizeof(out_target->backend_path), "%s", (sub[0] == '\0') ? "/" : sub);
        return true;
    }
    out_target->backend = VfsBackend::Ramfs;
    out_target->read_only = true;
    std::snprintf(out_target->backend_path, sizeof(out_target->backend_path), "%s", path);
    return true;
}
} // namespace

// Fake of the production mapper for the namespaces above.
bool VfsMapPathForProcess(const core::Process* proc, const char* path, u64 path_max, VfsBackendTarget* out_target)
{
    (void)path_max;
    if (proc == nullptr || path == nullptr || out_target == nullptr || path[0] != '/')
        return false;
    *out_target = VfsBackendTarget{};
    switch (NsOf(proc))
    {
    case Ns::Jailed:
    case Ns::DeepJail:
    {
        out_target->backend = VfsBackend::RamVol;
        out_target->custom_root = true;
        const std::string prefix = (NsOf(proc) == Ns::Jailed) ? std::string("/jail") : kDeepJail;
        const std::string full = prefix + ((path[1] == '\0') ? "" : path);
        if (full.size() >= sizeof(out_target->backend_path))
            return false;
        std::snprintf(out_target->backend_path, sizeof(out_target->backend_path), "%s", full.c_str());
        return true;
    }
    case Ns::LegacySandbox:
        out_target->backend = VfsBackend::Ramfs;
        out_target->read_only = true;
        std::snprintf(out_target->backend_path, sizeof(out_target->backend_path), "%s", path);
        return true;
    case Ns::Trusted:
        return MapTrusted(path, out_target);
    }
    return false;
}

// Existence fake: every path exists except those with a "missing" component.
VfsNode VfsResolveForProcess(const core::Process* proc, const char* path, u64 path_max)
{
    (void)path_max;
    VfsNode node{};
    node.backend = (proc != nullptr && path != nullptr && std::strstr(path, "/missing") == nullptr)
                       ? VfsBackend::RamVol
                       : VfsBackend::Invalid;
    return node;
}
bool VfsNodeIsValid(const VfsNode& n)
{
    return n.backend != VfsBackend::Invalid;
}
} // namespace duetos::fs

namespace duetos::subsystems::linux::internal
{
void FanotifyPublishFromInotify(fs::FsWatchVolume, const char*, u32) {}
void LinuxPollEventWake() {}
// Fake canonicaliser: absolute paths pass through, "/a/../b" style input is
// out of scope here (the production helper is covered by its own tests).
i64 CopyAndCanonicalizeLinuxPathAt(core::Process* p, i64 dirfd, u64 user_path, char (&out)[256],
                                   bool follow_final_symlink)
{
    (void)dirfd;
    if (p == nullptr)
        return kEIO;
    const char* s = reinterpret_cast<const char*>(user_path);
    if (s == nullptr)
        return kEFAULT;
    if (s[0] == '\0')
        return kENOENT;
    if (std::strlen(s) >= sizeof(out))
        return kENAMETOOLONG;
    g_last_follow = follow_final_symlink;
    std::snprintf(out, sizeof(out), "%s%s", (s[0] == '/') ? "" : "/", s);
    return 0;
}
i64 CopyAndCanonicalizeLinuxPath(core::Process* p, u64 user_path, char (&out)[256], bool follow_final_symlink)
{
    return CopyAndCanonicalizeLinuxPathAt(p, -100, user_path, out, follow_final_symlink);
}
} // namespace duetos::subsystems::linux::internal

namespace
{
using namespace duetos;
using namespace duetos::subsystems::linux::internal;

constexpr u32 kFsCreate = fs::FsWatchMask::kCreate;

u64 Addr(const char* s)
{
    return reinterpret_cast<u64>(s);
}

// Open an inotify instance for `who` and add one watch; returns the wd.
i64 Watch(core::Process* who, const char* path, u64 mask = kInCreate | kInDelete)
{
    g_current = who;
    if (!g_inotify_idx.contains(who))
    {
        const i64 fd = InotifyInit1(0x800 /* IN_NONBLOCK */);
        EXPECT_EQ(fd, 3);
    }
    return DoInotifyAddWatch(3, Addr(path), mask);
}

// Drain `who`'s queue; returns the event count and the first event name.
u32 Drain(core::Process* who, std::string* first_name = nullptr)
{
    u32 events = 0;
    u8 buf[256];
    // FIONREAD promises exactly what the reads below return.
    const u64 promised = InotifyBytesReady(g_inotify_idx[who]);
    u64 delivered = 0;
    while (true)
    {
        const i64 n = InotifyRead(g_inotify_idx[who], reinterpret_cast<u64>(buf), sizeof(buf), true);
        if (n <= 0)
            break;
        delivered += static_cast<u64>(n);
        u64 off = 0;
        while (off + 16 <= static_cast<u64>(n))
        {
            u32 name_len = 0;
            std::memcpy(&name_len, buf + off + 12, 4);
            if (events == 0 && first_name != nullptr)
                *first_name = (name_len > 0) ? std::string(reinterpret_cast<const char*>(buf + off + 16)) : "";
            ++events;
            off += 16 + name_len;
        }
    }
    EXPECT_EQ(delivered, promised);
    return events;
}

fs::FsWatchVolume Vol(fs::VfsBackend backend, u32 handle)
{
    return fs::FsWatchVolume{static_cast<u32>(backend), handle};
}

void PathOnlySink(const char*, u32)
{
    ++g_path_only_events;
}

void TestNamespaceIsolation()
{
    core::Process* trusted = &g_procs[0];
    core::Process* jailed = &g_procs[1];
    core::Process* legacy = &g_procs[2];
    trusted->pid = 0x10;
    jailed->pid = 0x20;
    legacy->pid = 0x30;

    fs::FsWatchResetForTest();
    InotifyFsWatchInit();
    EXPECT_TRUE(fs::FsWatchRegisterSink(&PathOnlySink));
    EXPECT_EQ(fs::FsWatchSinkCount(), 2u);

    EXPECT_TRUE(Watch(trusted, "/tmp") > 0);
    EXPECT_TRUE(Watch(jailed, "/tmp") > 0);
    EXPECT_TRUE(Watch(legacy, "/tmp") > 0);

    // A GLOBAL create in /tmp (what RamVolCreate's publisher emits).
    fs::FsWatchPublishOnVolume(Vol(fs::VfsBackend::RamVol, 0), "/tmp/secret-name", kFsCreate);
    std::string name;
    EXPECT_EQ(Drain(trusted, &name), 1u);
    EXPECT_EQ(name, std::string("secret-name"));
    // The jailed and the legacy-sandbox watchers must not see it.
    EXPECT_EQ(Drain(jailed), 0u);
    EXPECT_EQ(Drain(legacy), 0u);
    // Path-only sinks (Win32 dir notify) still get volume-tagged events.
    EXPECT_EQ(g_path_only_events, 1u);

    // A create inside the jail's own /tmp reaches the jailed watcher only.
    fs::FsWatchPublishOnVolume(Vol(fs::VfsBackend::RamVol, 0), "/jail/tmp/mine", kFsCreate);
    name.clear();
    EXPECT_EQ(Drain(jailed, &name), 1u);
    EXPECT_EQ(name, std::string("mine"));
    EXPECT_EQ(Drain(trusted), 0u);
    EXPECT_EQ(Drain(legacy), 0u);
}

void TestEventsStayOnTheirVolume()
{
    // A trusted watcher of a FAT32 directory is keyed on (FAT32 vol 0, "/docs").
    core::Process* trusted = &g_procs[0];
    EXPECT_TRUE(Watch(trusted, "/disk/0/docs") > 0);
    // The same volume-relative path on other volumes must not match.
    fs::FsWatchPublishOnVolume(Vol(fs::VfsBackend::Fat32, 1), "/docs/other-vol.txt", kFsCreate);
    fs::FsWatchPublishOnVolume(Vol(fs::VfsBackend::DuetFs, 5), "/docs/duet.txt", kFsCreate);
    fs::FsWatchPublishOnVolume(Vol(fs::VfsBackend::RamVol, 0), "/docs/ramvol.txt", kFsCreate);
    EXPECT_EQ(Drain(trusted), 0u);
    fs::FsWatchPublishOnVolume(Vol(fs::VfsBackend::Fat32, 0), "/docs/a.txt", kFsCreate);
    std::string name;
    EXPECT_EQ(Drain(trusted, &name), 1u);
    EXPECT_EQ(name, std::string("a.txt"));
}

void TestMountRootWatchSeesOnlyItsVolume()
{
    // A watch on the mount root /disk/1 is keyed "/" on FAT32 vol 1. Children
    // of the RamVol root or of another volume's root must not reach it.
    core::Process* trusted = &g_procs[0];
    EXPECT_TRUE(Watch(trusted, "/disk/1") > 0);
    fs::FsWatchPublishOnVolume(Vol(fs::VfsBackend::RamVol, 0), "/evil", kFsCreate);
    fs::FsWatchPublishOnVolume(Vol(fs::VfsBackend::Fat32, 0), "/top0.txt", kFsCreate);
    EXPECT_EQ(Drain(trusted), 0u);
    fs::FsWatchPublishOnVolume(Vol(fs::VfsBackend::Fat32, 1), "/top1.txt", kFsCreate);
    std::string name;
    EXPECT_EQ(Drain(trusted, &name), 1u);
    EXPECT_EQ(name, std::string("top1.txt"));
}

void TestLegacyPathOnlyEventsStillDelivered()
{
    // Publishers not yet converted (FsWatchPublish, volume unknown) keep the
    // old path-only matching so their events are not lost.
    core::Process* trusted = &g_procs[0];
    fs::FsWatchPublish("/tmp/legacy", kFsCreate);
    std::string name;
    EXPECT_EQ(Drain(trusted, &name), 1u);
    EXPECT_EQ(name, std::string("legacy"));
}

void TestDeepJailPrefix()
{
    // Jail prefix 150 bytes + "/tmp": refused with -ENAMETOOLONG by the old
    // 64-byte key; now a normal watch that sees the jail's own events.
    core::Process* deep = &g_procs[3];
    deep->pid = 0x40;
    EXPECT_TRUE(Watch(deep, "/tmp") > 0);
    const std::string event = kDeepJail + "/tmp/deep-file";
    fs::FsWatchPublishOnVolume(Vol(fs::VfsBackend::RamVol, 0), event.c_str(), kFsCreate);
    std::string name;
    EXPECT_EQ(Drain(deep, &name), 1u);
    EXPECT_EQ(name, std::string("deep-file"));
    // An event under a sibling directory sharing the first 63 bytes must not
    // match (it did when keys were truncated).
    const std::string sibling = kDeepJail + "/tmq/x";
    fs::FsWatchPublishOnVolume(Vol(fs::VfsBackend::RamVol, 0), sibling.c_str(), kFsCreate);
    EXPECT_EQ(Drain(deep), 0u);
}

// Drain `who`'s queue as (mask, cookie) pairs.
std::vector<std::pair<u32, u32>> DrainMaskCookie(core::Process* who)
{
    std::vector<std::pair<u32, u32>> out;
    u8 buf[256];
    while (true)
    {
        const i64 n = InotifyRead(g_inotify_idx[who], reinterpret_cast<u64>(buf), sizeof(buf), true);
        if (n <= 0)
            break;
        u64 off = 0;
        while (off + 16 <= static_cast<u64>(n))
        {
            u32 mask = 0;
            u32 cookie = 0;
            u32 name_len = 0;
            std::memcpy(&mask, buf + off + 4, 4);
            std::memcpy(&cookie, buf + off + 8, 4);
            std::memcpy(&name_len, buf + off + 12, 4);
            out.emplace_back(mask, cookie);
            off += 16 + name_len;
        }
    }
    return out;
}

// B50: the two halves of a rename carry one non-zero cookie, distinct renames
// carry distinct cookies, and every other event has cookie 0.
void TestRenameCookie()
{
    core::Process* trusted = &g_procs[0];
    EXPECT_TRUE(Watch(trusted, "/disk/0/mv", kInMovedFrom | kInMovedTo | kInCreate) > 0);
    (void)Drain(trusted);
    const fs::FsWatchVolume vol = Vol(fs::VfsBackend::Fat32, 0);
    fs::FsWatchPublishRename(vol, "/mv/a.txt", "/mv/b.txt");
    fs::FsWatchPublishRename(vol, "/mv/c.txt", "/mv/d.txt");
    fs::FsWatchPublishOnVolume(vol, "/mv/e.txt", kFsCreate);
    const auto ev = DrainMaskCookie(trusted);
    EXPECT_EQ(ev.size(), 5u);
    if (ev.size() == 5)
    {
        EXPECT_EQ(ev[0].first, kInMovedFrom);
        EXPECT_EQ(ev[1].first, kInMovedTo);
        EXPECT_TRUE(ev[0].second != 0u);
        EXPECT_EQ(ev[0].second, ev[1].second);
        EXPECT_TRUE(ev[2].second != 0u);
        EXPECT_EQ(ev[2].second, ev[3].second);
        EXPECT_TRUE(ev[0].second != ev[2].second);
        EXPECT_EQ(ev[4].second, 0u);
    }
}

// A burst of identical events merges into one (Linux fsnotify), so IN_MODIFY
// writes cannot overflow the ring and hide a later create or rename.
void TestIdenticalEventsCoalesce()
{
    core::Process* trusted = &g_procs[0];
    constexpr u32 kInModify = 0x2;
    EXPECT_TRUE(Watch(trusted, "/disk/0/co", kInModify | kInCreate) > 0);
    (void)Drain(trusted);
    const fs::FsWatchVolume vol = Vol(fs::VfsBackend::Fat32, 0);
    for (int i = 0; i < 100; ++i)
        fs::FsWatchPublishOnVolume(vol, "/co/a.txt", fs::FsWatchMask::kModify);
    fs::FsWatchPublishOnVolume(vol, "/co/b.txt", kFsCreate);
    fs::FsWatchPublishOnVolume(vol, "/co/a.txt", fs::FsWatchMask::kModify);
    fs::FsWatchPublishOnVolume(vol, "/co/c.txt", fs::FsWatchMask::kModify);
    const auto ev = DrainMaskCookie(trusted);
    EXPECT_EQ(ev.size(), 4u);
    if (ev.size() == 4)
    {
        EXPECT_EQ(ev[0].first, kInModify);
        EXPECT_EQ(ev[1].first, static_cast<u32>(kInCreate));
        EXPECT_EQ(ev[2].first, kInModify);
        EXPECT_EQ(ev[3].first, kInModify);
    }
}

// g-linux-events: poll and epoll see queued events, and every new event or
// read changes the edge-trigger token.
void TestPollState()
{
    core::Process* trusted = &g_procs[0];
    EXPECT_TRUE(Watch(trusted, "/disk/0/poll", kInCreate) > 0);
    (void)Drain(trusted);
    const u32 idx = g_inotify_idx[trusted];
    const fs::FsWatchVolume vol = Vol(fs::VfsBackend::Fat32, 0);
    u64 empty = 0;
    u64 one = 0;
    u64 two = 0;
    u64 drained = 0;
    EXPECT_FALSE(InotifyPollState(idx, &empty));
    fs::FsWatchPublishOnVolume(vol, "/poll/a", kFsCreate);
    EXPECT_TRUE(InotifyPollState(idx, &one));
    EXPECT_NE(one, empty);
    fs::FsWatchPublishOnVolume(vol, "/poll/b", kFsCreate);
    EXPECT_TRUE(InotifyPollState(idx, &two));
    EXPECT_NE(two, one);
    (void)Drain(trusted);
    EXPECT_FALSE(InotifyPollState(idx, &drained));
    EXPECT_NE(drained, two);
}

// IN_CLOSE_WRITE is how a watcher learns that a file is complete.
void TestCloseWrite()
{
    core::Process* trusted = &g_procs[0];
    const fs::FsWatchVolume vol = Vol(fs::VfsBackend::Fat32, 0);
    EXPECT_TRUE(Watch(trusted, "/disk/0/closed", kInCloseWrite) > 0);
    (void)Drain(trusted);
    fs::FsWatchPublishOnVolume(vol, "/closed/a", kFsCreate);
    EXPECT_EQ(Drain(trusted), 0u);
    fs::FsWatchPublishOnVolume(vol, "/closed/a", 1u << 7 /* FsWatchMask::kCloseWrite */);
    u8 record[64] = {};
    EXPECT_TRUE(InotifyRead(g_inotify_idx[trusted], reinterpret_cast<u64>(record), sizeof(record), true) > 16);
    u32 mask = 0;
    std::memcpy(&mask, record + 4, sizeof(mask));
    EXPECT_EQ(mask, kInCloseWrite);
    EXPECT_EQ(std::strcmp(reinterpret_cast<const char*>(record + 16), "a"), 0);
}

void TestDontFollowAndErrors()
{
    core::Process* trusted = &g_procs[0];
    constexpr u64 kInDontFollow = 0x02000000;
    g_last_follow = true;
    EXPECT_TRUE(Watch(trusted, "/tmp/link", kInCreate | kInDontFollow) > 0);
    EXPECT_FALSE(g_last_follow);
    EXPECT_TRUE(Watch(trusted, "/tmp/other", kInCreate) > 0);
    EXPECT_TRUE(g_last_follow);

    EXPECT_EQ(Watch(trusted, ""), kENOENT);
    // Linux: inotify_add_watch on a path that does not exist is -ENOENT.
    EXPECT_EQ(Watch(trusted, "/tmp/missing"), kENOENT);
    EXPECT_EQ(Watch(trusted, "/disk/0/missing/deeper"), kENOENT);
    // A 100-byte backend path (over the old 64-byte key) is accepted.
    EXPECT_TRUE(
        Watch(trusted,
              "/tmp/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") >
        0);
}

} // namespace

int main()
{
    TestNamespaceIsolation();
    TestEventsStayOnTheirVolume();
    TestMountRootWatchSeesOnlyItsVolume();
    TestLegacyPathOnlyEventsStillDelivered();
    TestDeepJailPrefix();
    TestRenameCookie();
    TestIdenticalEventsCoalesce();
    TestPollState();
    TestCloseWrite();
    TestDontFollowAndErrors();
    return duetos_host_test::finish_main("linux_inotify_namespace_deep");
}
