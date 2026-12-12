// Deep-pass B-S15: inotify watches must be keyed in the caller's own
// namespace. Compiles kernel/subsystems/linux/inotify.cpp verbatim.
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
// The VFS mapper, the canonicaliser, the fd table, KFile, the scheduler wait
// queues and the lock are host fakes; the sink registered through
// FsWatchRegisterSink is captured so the test publishes events through the
// production InotifyPublish.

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

namespace
{
using duetos::i32;
using duetos::u32;
using duetos::u64;
using duetos::u8;

enum class Ns
{
    Trusted,       // global namespace: /tmp is the RamVol mount, /disk/0 a FAT32 volume
    Jailed,        // custom VfsNode root on RamVol "/jail"
    LegacySandbox, // RamfsSandboxRoot with no visible /tmp mount
};

duetos::core::Process g_procs[3] = {};
Ns g_ns_of[3] = {Ns::Trusted, Ns::Jailed, Ns::LegacySandbox};
duetos::core::Process* g_current = nullptr;
std::map<const duetos::core::Process*, u32> g_inotify_idx;
u32 g_last_prepared_idx = 0xFFFFFFFFu;
duetos::fs::FsWatchSinkFn g_sink = nullptr;
bool g_last_follow = true;
duetos::ipc::KFile g_fake_kfile{};

Ns NsOf(const duetos::core::Process* p)
{
    for (u32 i = 0; i < 3; ++i)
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
bool FsWatchRegisterSink(FsWatchSinkFn fn)
{
    g_sink = fn;
    return true;
}
void FsWatchPublish(const char* path, u32 mask)
{
    if (g_sink != nullptr)
        g_sink(path, mask);
}

// Fake of the production mapper for the three namespaces above.
bool VfsMapPathForProcess(const core::Process* proc, const char* path, u64 path_max, VfsBackendTarget* out_target)
{
    (void)path_max;
    if (proc == nullptr || path == nullptr || out_target == nullptr || path[0] != '/')
        return false;
    *out_target = VfsBackendTarget{};
    switch (NsOf(proc))
    {
    case Ns::Jailed:
        out_target->backend = VfsBackend::RamVol;
        out_target->custom_root = true;
        std::snprintf(out_target->backend_path, sizeof(out_target->backend_path), "/jail%s",
                      (path[1] == '\0') ? "" : path);
        return true;
    case Ns::LegacySandbox:
        out_target->backend = VfsBackend::Ramfs;
        out_target->read_only = true;
        std::snprintf(out_target->backend_path, sizeof(out_target->backend_path), "%s", path);
        return true;
    case Ns::Trusted:
        if (StartsWith(path, "/tmp"))
        {
            out_target->backend = VfsBackend::RamVol;
            std::snprintf(out_target->backend_path, sizeof(out_target->backend_path), "%s", path);
            return true;
        }
        if (StartsWith(path, "/disk/0"))
        {
            const char* sub = path + std::strlen("/disk/0");
            out_target->backend = VfsBackend::Fat32;
            std::snprintf(out_target->backend_path, sizeof(out_target->backend_path), "%s",
                          (sub[0] == '\0') ? "/" : sub);
            return true;
        }
        out_target->backend = VfsBackend::Ramfs;
        out_target->read_only = true;
        std::snprintf(out_target->backend_path, sizeof(out_target->backend_path), "%s", path);
        return true;
    }
    return false;
}
} // namespace duetos::fs

namespace duetos::subsystems::linux::internal
{
void FanotifyPublishFromInotify(const char*, u32) {}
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
    while (true)
    {
        const i64 n = InotifyRead(g_inotify_idx[who], reinterpret_cast<u64>(buf), sizeof(buf), true);
        if (n <= 0)
            break;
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
    return events;
}

void TestNamespaceIsolation()
{
    core::Process* trusted = &g_procs[0];
    core::Process* jailed = &g_procs[1];
    core::Process* legacy = &g_procs[2];
    trusted->pid = 0x10;
    jailed->pid = 0x20;
    legacy->pid = 0x30;

    InotifyFsWatchInit();
    EXPECT_TRUE(g_sink != nullptr);

    EXPECT_TRUE(Watch(trusted, "/tmp") > 0);
    EXPECT_TRUE(Watch(jailed, "/tmp") > 0);
    EXPECT_TRUE(Watch(legacy, "/tmp") > 0);

    // A GLOBAL create in /tmp (what RamVolCreate's publisher emits).
    fs::FsWatchPublish("/tmp/secret-name", kFsCreate);
    std::string name;
    EXPECT_EQ(Drain(trusted, &name), 1u);
    EXPECT_EQ(name, std::string("secret-name"));
    // The jailed and the legacy-sandbox watchers must not see it.
    EXPECT_EQ(Drain(jailed), 0u);
    EXPECT_EQ(Drain(legacy), 0u);

    // A create inside the jail's own /tmp reaches the jailed watcher only.
    fs::FsWatchPublish("/jail/tmp/mine", kFsCreate);
    name.clear();
    EXPECT_EQ(Drain(jailed, &name), 1u);
    EXPECT_EQ(name, std::string("mine"));
    EXPECT_EQ(Drain(trusted), 0u);
    EXPECT_EQ(Drain(legacy), 0u);
}

void TestMountPathKeyedOnBackendPath()
{
    // A trusted watcher of a FAT32 mount directory is keyed on the
    // volume-relative path the FAT32 publisher emits ("/docs/<leaf>").
    core::Process* trusted = &g_procs[0];
    EXPECT_TRUE(Watch(trusted, "/disk/0/docs") > 0);
    fs::FsWatchPublish("/docs/a.txt", kFsCreate);
    std::string name;
    EXPECT_EQ(Drain(trusted, &name), 1u);
    EXPECT_EQ(name, std::string("a.txt"));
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
    // A backend path too long for the 64-byte watch key is refused, not truncated.
    EXPECT_EQ(Watch(trusted, "/tmp/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
              kENAMETOOLONG);
}

} // namespace

int main()
{
    TestNamespaceIsolation();
    TestMountPathKeyedOnBackendPath();
    TestDontFollowAndErrors();
    return duetos_host_test::finish_main("linux_inotify_namespace_deep");
}
