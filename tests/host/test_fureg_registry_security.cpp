// Hosted ASan + UBSan test, follow-up lane fu-reg (Win32 registry
// security, review items [w3b-g]). kernel/subsystems/win32/registry.cpp
// and registry_hive.cpp are compiled verbatim and driven through the
// SYS_REGISTRY dispatcher (DoRegistry) against an in-memory FAT32 root.
//
//   Flush gate:   NtFlushKey wrote REGISTRY.HIV for a caller without
//                 kCapFsWrite; every other path into the save is gated.
//   Create undo:  a create whose handle could not be handed out (full
//                 per-process handle table, faulting out pointer) left the
//                 key and its auto-created parents in the global pool.
//   Delete gen:   DeleteKey(parent handle, subkey) did not re-check the
//                 parent's generation, so a parent deleted and re-created
//                 in the window let it delete a same-named key under the
//                 new parent.
//   Canonical:    "A\\\\B" created keys "A\\" and "A\\\\B" that are not
//                 children of "A", so "A" could be deleted over them; a hive
//                 record with an empty path component was restored as-is.
//   Quota:        one process could claim all 64 (persisted) dynamic slots.
//   Threads:      concurrent creates / deletes / value writes from several
//                 processes, with the spinlocks mapped onto a real mutex,
//                 leave no orphan or non-canonical key and respect the quota.
//
//   cl-sec:       a create rollback that frees every claimed key re-saves
//                 the hive (a save by another thread in the window had
//                 persisted them); the kept-keys path saves and signals the
//                 watchers; the key quota is charged to the spawn-tree
//                 ResourceDomain, so a child cannot reset its parent's share.
//
// The interleaving tests hook the spinlock fake: ArmLockHook(n, fn) runs
// `fn` immediately before the n-th spinlock acquisition after arming, i.e.
// in a window where the syscall under test holds no lock.

#ifndef DUETOS_HOST_TEST
#define DUETOS_HOST_TEST 1
#endif

#include "host_test_helper.h"

#include "arch/x86_64/traps.h"
#include "fs/fat32.h"
#include "ipc/handle_table.h"
#include "ipc/kevent.h"
#include "ipc/kobject.h"
#include "log/klog.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "security/auth.h"
#include "subsystems/win32/registry.h"
#include "sync/spinlock.h"
#include "util/crc32.h"

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

using namespace duetos;

namespace
{

namespace reg = duetos::subsystems::win32::registry;
namespace fat = duetos::fs::fat32;

constexpr u64 kStatusSuccess = 0;
constexpr u64 kStatusObjectNameNotFound = 0xC0000034u;
constexpr u64 kStatusInvalidHandle = 0xC0000008u;
constexpr u64 kStatusInvalidParameter = 0xC000000Du;
constexpr u64 kStatusInsufficientResources = 0xC000009Au;
constexpr u64 kStatusAccessDenied = 0xC0000022u;
constexpr u64 kStatusCannotDelete = 0xC0000121u;
constexpr u64 kStatusKeyDeleted = 0xC000017Cu;

core::Process g_proc{};
core::Process g_proc2{};
thread_local core::Process* g_current = nullptr;

bool g_deny_fs_write = false;              // ProcessHasCap(kCapFsWrite) fails
const void* g_fail_copy_to_user = nullptr; // CopyToUser to this address faults
std::atomic<bool> g_volume_present{true};  // false: no FAT32 root (saves are NoVolume)
std::string g_auth_user;                   // empty = no authenticated session active

// Watch event plumbing (cl-sec): HandleTableLookupRef hands out this event
// while g_watch_event_live is set, and KEventSet records every signal.
ipc::KEvent g_watch_event{};
bool g_watch_event_live = false;
std::vector<ipc::KEvent*> g_events_set;

// Spinlock fake: one recursive mutex stands in for every SpinLock, so the
// threaded test really serialises the registry's critical sections (one
// lock cannot deadlock, and recursion covers any same-thread nesting).
std::recursive_mutex g_lock_mu;
int g_hook_countdown = 0;
std::function<void()> g_lock_hook;

void ArmLockHook(int nth_acquire, std::function<void()> fn)
{
    g_hook_countdown = nth_acquire;
    g_lock_hook = std::move(fn);
}

// In-memory FAT32 root (same contract as test_w3b_registry_key_lifecycle).
fat::Volume g_vol{};
std::map<std::string, std::vector<u8>> g_files;
std::set<std::string> g_fail_create;

std::string Key(const char* path)
{
    while (*path == '/')
        ++path;
    return std::string(path);
}

} // namespace

// ---------------------------------------------------------------------------
// Kernel fakes.
// ---------------------------------------------------------------------------
namespace duetos::core
{
Process* CurrentProcess()
{
    return g_current;
}
bool ProcessHasCap(const Process* process, Cap cap)
{
    if (process == nullptr)
        return false;
    return !(cap == kCapFsWrite && g_deny_fs_write);
}
u64 RecordSandboxDenial(Cap)
{
    return 0;
}
AuthSessionSnapshot AuthCurrentSessionUser(char* out_user, u32 out_cap)
{
    if (out_user != nullptr && out_cap > 0)
    {
        if (g_auth_user.empty())
        {
            out_user[0] = '\0';
        }
        else
        {
            const std::size_t n = std::min<std::size_t>(g_auth_user.size(), static_cast<std::size_t>(out_cap - 1));
            std::memcpy(out_user, g_auth_user.data(), n);
            out_user[n] = '\0';
        }
    }
    return AuthSessionSnapshot{!g_auth_user.empty(), g_auth_user.empty() ? AuthRole::Guest : AuthRole::User,
                               AuthChannel::Local, g_auth_user.empty() ? 0ULL : 1ULL};
}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
[[noreturn]] void Panic(const char*, const char*)
{
    std::abort();
}
} // namespace duetos::core

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    if (g_lock_hook && --g_hook_countdown == 0)
    {
        std::function<void()> hook = std::move(g_lock_hook);
        g_lock_hook = nullptr;
        hook();
    }
    g_lock_mu.lock();
    return IrqFlags{};
}
void SpinLockRelease(SpinLock&, IrqFlags)
{
    g_lock_mu.unlock();
}
} // namespace duetos::sync

// CurrentTask() == nullptr makes the hive's HiveMutexGuard a no-op; the
// threaded phase therefore runs with no volume, so no save touches the
// hive buffers or g_files concurrently.
namespace duetos::sched
{
Task* CurrentTask()
{
    return nullptr;
}
void MutexLock(Mutex*) {}
void MutexUnlock(Mutex*) {}
} // namespace duetos::sched

namespace duetos::arch
{
void SerialWrite(const char*) {}
} // namespace duetos::arch

namespace duetos::mm
{
void* KMalloc(u64 bytes)
{
    return bytes == 0 ? nullptr : std::malloc(static_cast<std::size_t>(bytes));
}
void KFree(void* ptr)
{
    std::free(ptr);
}
bool CopyToUser(void* user_dst, const void* kernel_src, u64 len)
{
    if (user_dst == nullptr || kernel_src == nullptr || user_dst == g_fail_copy_to_user)
        return false;
    std::memcpy(user_dst, kernel_src, static_cast<std::size_t>(len));
    return true;
}
bool CopyFromUser(void* kernel_dst, const void* user_src, u64 len)
{
    if (kernel_dst == nullptr || user_src == nullptr)
        return false;
    std::memcpy(kernel_dst, user_src, static_cast<std::size_t>(len));
    return true;
}
} // namespace duetos::mm

// Change-notification plumbing: only the async watch path is driven (the
// cl-sec kept-keys test registers one); the sync path stays unreachable.
namespace duetos::ipc
{
::duetos::core::Result<KEvent*> KEventCreate(bool, bool)
{
    return ::duetos::core::Err{::duetos::core::ErrorCode::OutOfMemory};
}
void KEventSet(KEvent* ev)
{
    g_events_set.push_back(ev);
}
KEventWaitResult KEventWait(KEvent*)
{
    return KEventWaitResult::Signaled;
}
bool KEventIsSignaled(KEvent*)
{
    return false;
}
bool KObjectAcquire(KObject*)
{
    return false;
}
void KObjectRelease(KObject*) {}
u32 KObjectRefcount(const KObject*)
{
    return 0;
}
KObject* HandleTableLookupRef(HandleTable&, Handle, KObjectType type, u64)
{
    return (g_watch_event_live && type == KObjectType::Event) ? &g_watch_event.base : nullptr;
}
} // namespace duetos::ipc

namespace duetos::time
{
u64 RealtimeFiletime()
{
    return 0x01DB000000000000ULL;
}
} // namespace duetos::time

namespace duetos::mm
{
UserStringCopyResult CopyUserCString(char* kernel_dst, u64 dst_cap, const void* user_src)
{
    const char* src = static_cast<const char*>(user_src);
    for (u64 i = 0; i < dst_cap; ++i)
    {
        kernel_dst[i] = src[i];
        if (src[i] == '\0')
            return UserStringCopyResult{UserStringCopyStatus::Ok, i};
    }
    return UserStringCopyResult{UserStringCopyStatus::NoTerminator, dst_cap};
}
} // namespace duetos::mm

namespace duetos::fs::fat32
{
const Volume* Fat32Volume(u32 index)
{
    return (index == 0 && g_volume_present.load()) ? &g_vol : nullptr;
}
bool Fat32LookupPath(const Volume*, const char* path, DirEntry* out)
{
    const auto it = g_files.find(Key(path));
    if (it == g_files.end())
        return false;
    *out = DirEntry{};
    out->attributes = 0x20;
    out->size_bytes = static_cast<u32>(it->second.size());
    std::strncpy(out->name, it->first.c_str(), sizeof(out->name) - 1);
    return true;
}
i64 Fat32ReadAt(const Volume*, const DirEntry* e, u64 offset, void* out, u64 len)
{
    const auto it = g_files.find(e->name);
    if (it == g_files.end() || offset > it->second.size())
        return -1;
    const u64 take = (len < it->second.size() - offset) ? len : it->second.size() - offset;
    std::memcpy(out, it->second.data() + offset, take);
    return static_cast<i64>(take);
}
bool Fat32DeleteAtPath(const Volume*, const char* path)
{
    return g_files.erase(Key(path)) == 1;
}
i64 Fat32CreateAtPath(const Volume*, const char* path, const void* buf, u64 len)
{
    const std::string k = Key(path);
    if (g_fail_create.count(k) != 0 || g_files.count(k) != 0)
        return -1;
    const auto* b = static_cast<const u8*>(buf);
    g_files[k] = std::vector<u8>(b, b + len);
    return static_cast<i64>(len);
}
Fat32ReplaceStatus Fat32ReplaceAtPathPreservingOld(const Volume* v, const char* final_path, const char* staging_path,
                                                   const void* buf, u64 len)
{
    const auto matches = [&](const char* p)
    {
        const auto it = g_files.find(Key(p));
        return it != g_files.end() && it->second.size() == len && std::memcmp(it->second.data(), buf, len) == 0;
    };
    if (g_files.count(Key(staging_path)) != 0)
    {
        if (!matches(staging_path))
            return g_files.count(Key(final_path)) ? Fat32ReplaceStatus::OldPreserved : Fat32ReplaceStatus::Invalid;
    }
    else if (Fat32CreateAtPath(v, staging_path, buf, len) != static_cast<i64>(len))
    {
        return Fat32ReplaceStatus::OldPreserved;
    }
    if (g_files.count(Key(final_path)) != 0 && !Fat32DeleteAtPath(v, final_path))
        return Fat32ReplaceStatus::RecoveryStaged;
    if (Fat32CreateAtPath(v, final_path, buf, len) != static_cast<i64>(len))
        return Fat32ReplaceStatus::RecoveryStaged;
    if (!Fat32DeleteAtPath(v, staging_path))
        return Fat32ReplaceStatus::CommittedStagingRetained;
    return Fat32ReplaceStatus::Committed;
}
} // namespace duetos::fs::fat32

#define CHECK_EQ(a, b)                                                                                                 \
    do                                                                                                                 \
    {                                                                                                                  \
        const unsigned long long _ca = static_cast<unsigned long long>(a);                                             \
        const unsigned long long _cb = static_cast<unsigned long long>(b);                                             \
        if (_ca != _cb)                                                                                                \
        {                                                                                                              \
            std::fprintf(stderr, "%s:%d: FAIL: %s == %s (0x%llx vs 0x%llx)\n", __FILE__, __LINE__, #a, #b, _ca, _cb);  \
            ++::duetos_host_test::failure_count();                                                                     \
        }                                                                                                              \
    } while (0)

namespace
{

u64 Sys(u64 op, u64 rsi = 0, u64 rdx = 0, u64 r10 = 0, u64 r8 = 0, u64 r9 = 0)
{
    arch::TrapFrame f{};
    f.rdi = op;
    f.rsi = rsi;
    f.rdx = rdx;
    f.r10 = r10;
    f.r8 = r8;
    f.r9 = r9;
    reg::DoRegistry(&f);
    return f.rax;
}

u64 Va(const void* p)
{
    return reinterpret_cast<u64>(p);
}

u64 Create(u64 parent, const char* path, u64* handle)
{
    return Sys(reg::kOpCreateKey, parent, Va(path), Va(handle), 0);
}

u64 Open(u64 parent, const char* path, u64* handle)
{
    return Sys(reg::kOpOpenKey, parent, Va(path), Va(handle));
}

u64 Close(u64 handle)
{
    return Sys(reg::kOpClose, handle);
}

u64 DeleteKey(u64 parent, const char* path)
{
    return Sys(reg::kOpDeleteKey, parent, Va(path));
}

u64 SetDword(u64 handle, const char* name, u32 value)
{
    return Sys(reg::kOpSetValue, handle, Va(name), Va(&value), sizeof(value), reg::kRegDword);
}

u64 Flush(u64 handle)
{
    return Sys(reg::kOpFlushKey, handle);
}

// Register an async REG_NOTIFY_CHANGE_NAME watch on all of HKCU for the
// current process, backed by g_watch_event.
u64 WatchHkcuSubtree()
{
    u64 event_handle = 0;
    if (!ipc::HandleEncodeTagged(ipc::HandleEncode(1, 1), static_cast<u32>(core::Process::kWin32EventBase),
                                 &event_handle))
        return ~0ull;
    g_watch_event_live = true;
    return Sys(reg::kOpNotifyChangeKey, reg::kHkeyCurrentUser, 0x3 /* subtree | async */, 0x1 /* name */, event_handle);
}

// True iff (HKCU, path) can be opened by the current process.
bool Exists(const char* path)
{
    u64 h = 0;
    if (Open(reg::kHkeyCurrentUser, path, &h) != kStatusSuccess)
        return false;
    CHECK_EQ(Close(h), kStatusSuccess);
    return true;
}

// Live dynamic keys, read through the hive snapshot API.
std::vector<std::string> DynKeyPaths()
{
    std::vector<std::string> out;
    for (u32 i = 0; i < reg::detail::kDynKeyPoolSize; ++i)
    {
        reg::detail::HiveKeySnapshot k{};
        if (reg::detail::DynKeySnapshotAt(i, &k) && k.active)
            out.emplace_back(k.path);
    }
    return out;
}

bool HiveHas(const char* needle)
{
    const auto it = g_files.find("REGISTRY.HIV");
    return it != g_files.end() && std::string(it->second.begin(), it->second.end()).find(needle) != std::string::npos;
}

// Every live dynamic key is canonical and its parent exists (no orphan).
void CheckPoolInvariants()
{
    const std::vector<std::string> paths = DynKeyPaths();
    for (const std::string& p : paths)
    {
        const bool canonical =
            !p.empty() && p.front() != '\\' && p.back() != '\\' && p.find("\\\\") == std::string::npos;
        if (!canonical)
            std::fprintf(stderr, "non-canonical key '%s'\n", p.c_str());
        EXPECT_TRUE(canonical);
        const std::size_t cut = p.rfind('\\');
        if (cut == std::string::npos)
            continue;
        const std::string parent = p.substr(0, cut);
        const bool parent_ok = Exists(parent.c_str());
        if (!parent_ok)
            std::fprintf(stderr, "orphan key '%s'\n", p.c_str());
        EXPECT_TRUE(parent_ok);
    }
}

// Flush: the hive write needs kCapFsWrite; the handle check does not.
void TestFlushNeedsFsWrite()
{
    u64 h = 0;
    CHECK_EQ(Create(reg::kHkeyCurrentUser, "Software\\FuFlush", &h), kStatusSuccess);
    // Leave RAM ahead of the disk: the save behind this write fails.
    g_fail_create = {"REGISTRY.TMP", "REGISTRY.HIV"};
    CHECK_EQ(SetDword(h, "FuPending", 7u), kStatusSuccess);
    g_fail_create.clear();
    EXPECT_TRUE(!HiveHas("FuPending"));

    g_deny_fs_write = true;
    CHECK_EQ(Flush(0x600 + 7), kStatusInvalidHandle); // handle validated first
    CHECK_EQ(Flush(h), kStatusAccessDenied);
    CHECK_EQ(Flush(reg::kHkeyCurrentUser), kStatusAccessDenied);
    EXPECT_TRUE(!HiveHas("FuPending")); // no root-volume write happened
    g_deny_fs_write = false;

    CHECK_EQ(Flush(h), kStatusSuccess);
    EXPECT_TRUE(HiveHas("FuPending"));
    CHECK_EQ(Close(h), kStatusSuccess);
    CHECK_EQ(DeleteKey(reg::kHkeyCurrentUser, "Software\\FuFlush"), kStatusSuccess);
}

// Create undo, leg 1: the per-process handle table is full, so the new key
// (and its auto-created parents) must not stay in the pool.
void TestCreateRollsBackWhenHandleTableFull()
{
    const std::size_t before = DynKeyPaths().size();
    std::vector<u64> held;
    for (u64 i = 0; i < core::Process::kWin32RegistryCap; ++i)
    {
        u64 h = 0;
        CHECK_EQ(Open(reg::kHkeyCurrentUser, "Software", &h), kStatusSuccess);
        held.push_back(h);
    }
    u64 h = 0;
    CHECK_EQ(Create(reg::kHkeyCurrentUser, "Software\\FuRb\\A\\B", &h), kStatusInsufficientResources);
    CHECK_EQ(DynKeyPaths().size(), before);
    for (u64 x : held)
        CHECK_EQ(Close(x), kStatusSuccess);
    EXPECT_TRUE(!Exists("Software\\FuRb\\A\\B"));
    EXPECT_TRUE(!Exists("Software\\FuRb"));
}

// Create undo, leg 2: the out-handle write faults.
void TestCreateRollsBackWhenOutPointerFaults()
{
    const std::size_t before = DynKeyPaths().size();
    u64 h = 0;
    g_fail_copy_to_user = &h;
    CHECK_EQ(Create(reg::kHkeyCurrentUser, "Software\\FuFault\\Leaf", &h), kStatusInvalidParameter);
    g_fail_copy_to_user = nullptr;
    CHECK_EQ(DynKeyPaths().size(), before);
    EXPECT_TRUE(!Exists("Software\\FuFault"));
    // The handle the failed create allocated was released: all 8 open.
    std::vector<u64> held;
    for (u64 i = 0; i < core::Process::kWin32RegistryCap; ++i)
    {
        u64 x = 0;
        CHECK_EQ(Open(reg::kHkeyCurrentUser, "Software", &x), kStatusSuccess);
        held.push_back(x);
    }
    for (u64 x : held)
        CHECK_EQ(Close(x), kStatusSuccess);
}

// Create undo keeps what another process built on the new keys meanwhile:
// between the claim and the handle allocation, process 2 gives the new
// leaf a subkey. The leaf and its parent then stay (and are persisted).
void TestCreateRollbackKeepsKeysOthersBuiltOn()
{
    std::vector<u64> held;
    for (u64 i = 0; i < core::Process::kWin32RegistryCap; ++i)
    {
        u64 x = 0;
        CHECK_EQ(Open(reg::kHkeyCurrentUser, "Software", &x), kStatusSuccess);
        held.push_back(x);
    }
    u64 inner_status = ~0ull;
    u64 watch_status = ~0ull;
    bool hive_had_keys = true;
    // Acquisition 1 is DoCreateKey's g_sidecar_lock hold; 2 is
    // OpAllocateSlot's handle lock (which then finds the table full).
    ArmLockHook(2,
                [&inner_status, &watch_status, &hive_had_keys]
                {
                    g_current = &g_proc2;
                    // cl-sec: the inner create's own save finds no volume, so
                    // only the outer create's kept-keys path can persist the
                    // keys; the watch registered after it can only be signalled
                    // by that path too.
                    g_volume_present = false;
                    u64 c = 0;
                    inner_status = Create(reg::kHkeyCurrentUser, "Software\\FuKeep\\Leaf\\Child", &c);
                    (void)Close(c);
                    g_volume_present = true;
                    hive_had_keys = HiveHas("FuKeep");
                    watch_status = WatchHkcuSubtree();
                    g_current = &g_proc;
                });
    u64 h = 0;
    CHECK_EQ(Create(reg::kHkeyCurrentUser, "Software\\FuKeep\\Leaf", &h), kStatusInsufficientResources);
    CHECK_EQ(inner_status, kStatusSuccess);
    CHECK_EQ(watch_status, kStatusSuccess);
    EXPECT_TRUE(!hive_had_keys);
    EXPECT_TRUE(HiveHas("Software\\FuKeep\\Leaf\\Child")); // the kept keys were saved
    CHECK_EQ(g_events_set.size(), 1u);                     // and the watcher was told
    EXPECT_TRUE(!g_events_set.empty() && g_events_set.back() == &g_watch_event);
    g_watch_event_live = false;
    g_events_set.clear();
    for (u64 x : held)
        CHECK_EQ(Close(x), kStatusSuccess);
    EXPECT_TRUE(Exists("Software\\FuKeep\\Leaf\\Child"));
    EXPECT_TRUE(Exists("Software\\FuKeep\\Leaf"));
    EXPECT_TRUE(Exists("Software\\FuKeep"));
    CheckPoolInvariants();
    CHECK_EQ(DeleteKey(reg::kHkeyCurrentUser, "Software\\FuKeep\\Leaf\\Child"), kStatusSuccess);
    CHECK_EQ(DeleteKey(reg::kHkeyCurrentUser, "Software\\FuKeep\\Leaf"), kStatusSuccess);
    CHECK_EQ(DeleteKey(reg::kHkeyCurrentUser, "Software\\FuKeep"), kStatusSuccess);
}

// cl-sec (6a): the rollback frees every key the create claimed, but process
// 2 saved the hive while they sat in the pool, so the hive on disk lists
// them. The rollback must re-save; it used to save only when a key was kept.
void TestCreateRollbackFreedKeysResavesHive()
{
    std::vector<u64> held;
    for (u64 i = 0; i < core::Process::kWin32RegistryCap; ++i)
    {
        u64 x = 0;
        CHECK_EQ(Open(reg::kHkeyCurrentUser, "Software", &x), kStatusSuccess);
        held.push_back(x);
    }
    const std::size_t before = DynKeyPaths().size(); // before arming: it takes the lock
    u64 inner_status = ~0ull;
    bool phantom_persisted = false;
    ArmLockHook(2,
                [&inner_status, &phantom_persisted]
                {
                    g_current = &g_proc2;
                    u64 c = 0;
                    inner_status = Create(reg::kHkeyCurrentUser, "Software\\FuOther", &c);
                    (void)Close(c);
                    phantom_persisted = HiveHas("Software\\FuGone\\Leaf");
                    g_current = &g_proc;
                });
    u64 h = 0;
    CHECK_EQ(Create(reg::kHkeyCurrentUser, "Software\\FuGone\\Leaf", &h), kStatusInsufficientResources);
    CHECK_EQ(inner_status, kStatusSuccess);
    EXPECT_TRUE(phantom_persisted);             // the window really was observable
    CHECK_EQ(DynKeyPaths().size(), before + 1); // FuGone + Leaf freed, FuOther stays
    EXPECT_TRUE(!HiveHas("FuGone"));
    EXPECT_TRUE(HiveHas("Software\\FuOther"));
    for (u64 x : held)
        CHECK_EQ(Close(x), kStatusSuccess);
    CHECK_EQ(DeleteKey(reg::kHkeyCurrentUser, "Software\\FuOther"), kStatusSuccess);
    CheckPoolInvariants();
}

// cl-sec (6b): the per-process share is charged to the spawn-tree
// ResourceDomain. A child (same inherited domain, new pid) used to start a
// fresh 16-key share, so a process could fill the pool by spawning children.
void TestKeyQuotaChargedToSpawnTree()
{
    constexpr u32 kQuota = reg::detail::kDynKeyPoolSize / 4;
    static core::Process parent{};
    static core::Process child{};
    static core::Process stranger{};
    parent.pid = 70;
    parent.resource_domain = core::ResourceDomainKey{5u, 9u};
    child.pid = 71;
    child.resource_domain = parent.resource_domain; // inherited at spawn
    stranger.pid = 72;
    stranger.resource_domain = core::ResourceDomainKey{6u, 3u};
    std::vector<std::string> made;
    u64 h = 0;
    // "Software\\FuDom" (auto-created) + 7 leaves by the parent = 8 slots,
    // 8 more leaves by the child = the domain's 16.
    for (u32 i = 0; i + 1 < kQuota; ++i)
    {
        g_current = (i < kQuota / 2 - 1) ? &parent : &child;
        const std::string p = "Software\\FuDom\\K" + std::to_string(i);
        CHECK_EQ(Create(reg::kHkeyCurrentUser, p.c_str(), &h), kStatusSuccess);
        CHECK_EQ(Close(h), kStatusSuccess);
        made.push_back(p);
    }
    g_current = &child;
    CHECK_EQ(Create(reg::kHkeyCurrentUser, "Software\\FuDom\\Over", &h), kStatusInsufficientResources);
    g_current = &parent;
    CHECK_EQ(Create(reg::kHkeyCurrentUser, "Software\\FuDom\\Over", &h), kStatusInsufficientResources);
    EXPECT_TRUE(!Exists("Software\\FuDom\\Over"));
    // Another spawn tree keeps its own share.
    g_current = &stranger;
    CHECK_EQ(Create(reg::kHkeyCurrentUser, "Software\\FuDom\\Stranger", &h), kStatusSuccess);
    CHECK_EQ(Close(h), kStatusSuccess);
    made.push_back("Software\\FuDom\\Stranger");
    g_current = &g_proc;
    for (const std::string& p : made)
        CHECK_EQ(DeleteKey(reg::kHkeyCurrentUser, p.c_str()), kStatusSuccess);
    CHECK_EQ(DeleteKey(reg::kHkeyCurrentUser, "Software\\FuDom"), kStatusSuccess);
    CheckPoolInvariants();
}

// Delete gen: DeleteKey(parent handle, "Victim") while the parent is
// deleted and re-created (with a new "Victim") in the window must fail with
// STATUS_KEY_DELETED, not delete the new parent's child.
void TestDeleteRechecksParentGeneration()
{
    u64 hp = 0;
    CHECK_EQ(Create(reg::kHkeyCurrentUser, "Software\\FuDel", &hp), kStatusSuccess);
    u64 del_status = ~0ull;
    u64 create_status = ~0ull;
    // Acquisitions: 1-2 SlotForHandle(parent), 3 the parent path
    // snapshot, 4 the hold that performs the delete.
    ArmLockHook(4,
                [&del_status, &create_status]
                {
                    del_status = DeleteKey(reg::kHkeyCurrentUser, "Software\\FuDel");
                    u64 hv = 0;
                    create_status = Create(reg::kHkeyCurrentUser, "Software\\FuDel\\Victim", &hv);
                    (void)Close(hv);
                });
    CHECK_EQ(DeleteKey(hp, "Victim"), kStatusKeyDeleted);
    CHECK_EQ(del_status, kStatusSuccess);
    CHECK_EQ(create_status, kStatusSuccess);
    EXPECT_TRUE(Exists("Software\\FuDel\\Victim"));
    CHECK_EQ(Close(hp), kStatusSuccess);
    CHECK_EQ(DeleteKey(reg::kHkeyCurrentUser, "Software\\FuDel\\Victim"), kStatusSuccess);
    CHECK_EQ(DeleteKey(reg::kHkeyCurrentUser, "Software\\FuDel"), kStatusSuccess);
}

// Canonical: doubled and trailing separators collapse, so the key is a
// real child of its parent and the parent cannot be deleted over it.
void TestDoubledSeparatorsAreCanonicalised()
{
    u64 h = 0;
    CHECK_EQ(Create(reg::kHkeyCurrentUser, "Software\\FuNorm\\\\B\\", &h), kStatusSuccess);
    CHECK_EQ(Close(h), kStatusSuccess);
    EXPECT_TRUE(Exists("Software\\FuNorm\\B"));
    EXPECT_TRUE(Exists("Software\\\\FuNorm\\B\\")); // open canonicalises the same way
    CheckPoolInvariants();
    CHECK_EQ(DeleteKey(reg::kHkeyCurrentUser, "Software\\FuNorm"), kStatusCannotDelete);
    // Relative to an open parent handle, too.
    u64 hp = 0;
    CHECK_EQ(Open(reg::kHkeyCurrentUser, "Software\\FuNorm", &hp), kStatusSuccess);
    u64 hc = 0;
    CHECK_EQ(Create(hp, "\\\\C\\\\", &hc), kStatusSuccess);
    CHECK_EQ(Close(hc), kStatusSuccess);
    EXPECT_TRUE(Exists("Software\\FuNorm\\C"));
    CHECK_EQ(DeleteKey(hp, "C\\"), kStatusSuccess);
    CHECK_EQ(Close(hp), kStatusSuccess);
    CHECK_EQ(DeleteKey(reg::kHkeyCurrentUser, "Software\\FuNorm\\B"), kStatusSuccess);
    CHECK_EQ(DeleteKey(reg::kHkeyCurrentUser, "Software\\FuNorm"), kStatusSuccess);
    CheckPoolInvariants();
}

void PutU32(std::vector<u8>& v, u32 x)
{
    for (u32 i = 0; i < 4; ++i)
        v.push_back(static_cast<u8>(x >> (8 * i)));
}

// Canonical at load: a hive record with an empty path component is
// refused; a well-formed record next to it is restored.
void TestHiveLoadRejectsNonCanonicalKeys()
{
    const std::string payload = "# DuetOS registry sidecar v1\n"
                                "k|80000001|Software\\FuGood\n"
                                "k|80000001|Software\\FuBad\\\\X\n"
                                "k|80000001|Software\\FuTrail\\\n";
    std::vector<u8> file;
    PutU32(file, 0x56494844u); // "DHIV"
    PutU32(file, 1u);
    PutU32(file, static_cast<u32>(payload.size()));
    PutU32(file, util::Crc32(reinterpret_cast<const u8*>(payload.data()), payload.size()));
    file.insert(file.end(), payload.begin(), payload.end());
    g_files.clear();
    g_files["REGISTRY.HIV"] = file;
    reg::RegistryHiveLoad();
    EXPECT_TRUE(Exists("Software\\FuGood"));
    EXPECT_TRUE(!Exists("Software\\FuBad"));
    EXPECT_TRUE(!Exists("Software\\FuTrail"));
    CheckPoolInvariants();
    CHECK_EQ(DeleteKey(reg::kHkeyCurrentUser, "Software\\FuGood"), kStatusSuccess);
}

// Quota: one process gets at most a quarter of the 64-slot pool
// (auto-created parents included); another process is unaffected, and a
// delete returns the slot to its creator's share.
void TestPerProcessKeyQuota()
{
    constexpr u32 kQuota = reg::detail::kDynKeyPoolSize / 4;
    std::vector<std::string> made;
    u64 h = 0;
    // "Software\\FuQ" (auto-created) + 15 leaves = 16 slots.
    for (u32 i = 0; i + 1 < kQuota; ++i)
    {
        const std::string p = "Software\\FuQ\\K" + std::to_string(i);
        CHECK_EQ(Create(reg::kHkeyCurrentUser, p.c_str(), &h), kStatusSuccess);
        CHECK_EQ(Close(h), kStatusSuccess);
        made.push_back(p);
    }
    CHECK_EQ(Create(reg::kHkeyCurrentUser, "Software\\FuQ\\Over", &h), kStatusInsufficientResources);
    EXPECT_TRUE(!Exists("Software\\FuQ\\Over"));

    g_current = &g_proc2;
    CHECK_EQ(Create(reg::kHkeyCurrentUser, "Software\\FuQ\\Other", &h), kStatusSuccess);
    CHECK_EQ(Close(h), kStatusSuccess);
    CHECK_EQ(DeleteKey(reg::kHkeyCurrentUser, "Software\\FuQ\\Other"), kStatusSuccess);
    // Process 2 deletes one of process 1's keys: the slot is free again
    // and leaves process 1's share.
    CHECK_EQ(DeleteKey(reg::kHkeyCurrentUser, made.back().c_str()), kStatusSuccess);
    made.pop_back();
    g_current = &g_proc;

    CHECK_EQ(Create(reg::kHkeyCurrentUser, "Software\\FuQ\\Over", &h), kStatusSuccess);
    CHECK_EQ(Close(h), kStatusSuccess);
    made.push_back("Software\\FuQ\\Over");
    for (const std::string& p : made)
        CHECK_EQ(DeleteKey(reg::kHkeyCurrentUser, p.c_str()), kStatusSuccess);
    CHECK_EQ(DeleteKey(reg::kHkeyCurrentUser, "Software\\FuQ"), kStatusSuccess);
}

// Threads: real concurrency over the registry's locks (no hive volume, so
// saves are NoVolume and never touch the shared hive buffers).
//  Phase 1: four threads of ONE process race to create distinct keys; the
//           process's share is exactly kQuota slots (parent included).
//  Phase 2: four processes churn create / set / delete in their own
//           subtrees and poke each other's keys; afterwards the pool holds
//           no orphan and no non-canonical key.
void TestConcurrentCreateDeleteKeepsPoolConsistent()
{
    constexpr u32 kThreads = 4;
    constexpr u32 kQuota = reg::detail::kDynKeyPoolSize / 4;
    g_volume_present = false;

    static core::Process quota_proc{};
    quota_proc.pid = 50;
    std::atomic<u32> created{0};
    std::atomic<u32> unexpected{0};
    std::vector<std::thread> threads;
    for (u32 t = 0; t < kThreads; ++t)
    {
        threads.emplace_back(
            [t, &created, &unexpected]
            {
                g_current = &quota_proc;
                for (u32 i = 0; i < 10; ++i)
                {
                    const std::string p = "Software\\FuThrQ\\T" + std::to_string(t) + "K" + std::to_string(i);
                    u64 h = 0;
                    const u64 st = Create(reg::kHkeyCurrentUser, p.c_str(), &h);
                    if (st == kStatusSuccess)
                    {
                        created.fetch_add(1);
                        if (Close(h) != kStatusSuccess)
                            unexpected.fetch_add(1);
                    }
                    else if (st != kStatusInsufficientResources)
                    {
                        unexpected.fetch_add(1);
                    }
                }
            });
    }
    for (std::thread& th : threads)
        th.join();
    threads.clear();
    CHECK_EQ(created.load(), kQuota - 1); // + the auto-created parent
    CHECK_EQ(unexpected.load(), 0u);
    u32 under_parent = 0;
    for (const std::string& p : DynKeyPaths())
        under_parent += p.rfind("Software\\FuThrQ", 0) == 0 ? 1u : 0u;
    CHECK_EQ(under_parent, kQuota);

    static core::Process churn_procs[kThreads] = {};
    for (u32 t = 0; t < kThreads; ++t)
    {
        churn_procs[t].pid = 60 + t;
        threads.emplace_back(
            [t, &unexpected]
            {
                g_current = &churn_procs[t];
                const std::string mine = "Software\\FuChurn\\T" + std::to_string(t);
                const std::string theirs = "Software\\FuChurn\\T" + std::to_string((t + 1) % kThreads) + "\\K0";
                for (u32 i = 0; i < 300; ++i)
                {
                    const std::string leaf = mine + "\\\\K" + std::to_string(i % 4) + "\\";
                    u64 h = 0;
                    u64 st = Create(reg::kHkeyCurrentUser, leaf.c_str(), &h);
                    if (st == kStatusSuccess)
                    {
                        st = SetDword(h, "V", i);
                        if (st != kStatusSuccess && st != kStatusKeyDeleted)
                            unexpected.fetch_add(1);
                        // Empty subkey relative to the handle: the leaf itself.
                        st = DeleteKey(h, "");
                        if (st != kStatusSuccess && st != kStatusKeyDeleted)
                            unexpected.fetch_add(1);
                        (void)Close(h);
                    }
                    else if (st != kStatusInsufficientResources && st != kStatusKeyDeleted)
                    {
                        unexpected.fetch_add(1);
                    }
                    const char* victims[] = {theirs.c_str(), mine.c_str(), "Software\\FuChurn"};
                    st = DeleteKey(reg::kHkeyCurrentUser, victims[i % 3]);
                    if (st != kStatusSuccess && st != kStatusObjectNameNotFound && st != kStatusCannotDelete)
                        unexpected.fetch_add(1);
                }
            });
    }
    for (std::thread& th : threads)
        th.join();
    CHECK_EQ(unexpected.load(), 0u);
    g_volume_present = true;
    g_current = &g_proc;
    CheckPoolInvariants();
}

// cl-sec 6b: durable cross-boot ownership persisted in REGISTRY.HIV so a
// writer cannot defeat kDynKeysPerProcess by rebooting 4 times (either as
// an authenticated user or as an unauthenticated/renamed process).
void TestDurableOwnerQuotaPersistsAcrossReload()
{
    constexpr u32 kQuota = reg::detail::kDynKeyPoolSize / 4;
    reg::detail::SidecarReset();
    reg::detail::DynKeysReset();
    g_files.clear();
    g_volume_present = true;

    // 1. Authenticated user "alice" fills her 16-key quota, saves, and reboots
    //    into a brand-new PID and ResourceDomain. Restored keys still count
    //    against "u:alice", while another user "bob" still gets his share.
    g_auth_user = "alice";
    core::Process alice_boot1{};
    alice_boot1.pid = 101;
    alice_boot1.resource_domain = core::ResourceDomainKey{1u, 1u};
    g_current = &alice_boot1;
    u64 h = 0;
    for (u32 i = 0; i + 1 < kQuota; ++i)
    {
        const std::string p = "Software\\DurAlice\\K" + std::to_string(i);
        CHECK_EQ(Create(reg::kHkeyCurrentUser, p.c_str(), &h), kStatusSuccess);
        CHECK_EQ(Close(h), kStatusSuccess);
    }
    CHECK_EQ(Create(reg::kHkeyCurrentUser, "Software\\DurAlice\\Over1", &h), kStatusInsufficientResources);
    EXPECT_TRUE(reg::RegistryHiveSave() == reg::HiveSaveResult::Saved ||
                reg::RegistryHiveSave() == reg::HiveSaveResult::Unchanged);

    // Simulate reboot: wipe live pools and reload from REGISTRY.HIV.
    reg::detail::SidecarReset();
    reg::detail::DynKeysReset();
    reg::RegistryHiveLoad();

    core::Process alice_boot2{};
    alice_boot2.pid = 202;
    alice_boot2.resource_domain = core::ResourceDomainKey{2u, 2u};
    g_current = &alice_boot2;
    CHECK_EQ(Create(reg::kHkeyCurrentUser, "Software\\DurAlice\\Boot2Over", &h), kStatusInsufficientResources);
    EXPECT_TRUE(!Exists("Software\\DurAlice\\Boot2Over"));

    // User "bob" is unaffected and can create keys on boot 2.
    g_auth_user = "bob";
    core::Process bob_boot2{};
    bob_boot2.pid = 203;
    bob_boot2.resource_domain = core::ResourceDomainKey{3u, 3u};
    g_current = &bob_boot2;
    CHECK_EQ(Create(reg::kHkeyCurrentUser, "Software\\DurBob\\K0", &h), kStatusSuccess);
    CHECK_EQ(Close(h), kStatusSuccess);
    CHECK_EQ(DeleteKey(reg::kHkeyCurrentUser, "Software\\DurBob\\K0"), kStatusSuccess);
    CHECK_EQ(DeleteKey(reg::kHkeyCurrentUser, "Software\\DurBob"), kStatusSuccess);

    // Deleting one of alice's restored keys returns 1 slot to "u:alice".
    g_auth_user = "alice";
    g_current = &alice_boot2;
    CHECK_EQ(DeleteKey(reg::kHkeyCurrentUser, "Software\\DurAlice\\K0"), kStatusSuccess);
    CHECK_EQ(Create(reg::kHkeyCurrentUser, "Software\\DurAlice\\Boot2Replacement", &h), kStatusSuccess);
    CHECK_EQ(Close(h), kStatusSuccess);

    // Clean up alice's keys.
    reg::detail::SidecarReset();
    reg::detail::DynKeysReset();
    g_files.clear();

    // 2. Unauthenticated named writer "evil1.exe" fills 16 keys, saves, and
    //    reboots as renamed "evil2.exe" (still unauthenticated): blocked!
    g_auth_user.clear();
    core::Process evil1{};
    evil1.pid = 301;
    evil1.name = "evil1.exe";
    evil1.resource_domain = core::ResourceDomainKey{4u, 4u};
    g_current = &evil1;
    for (u32 i = 0; i + 1 < kQuota; ++i)
    {
        const std::string p = "Software\\DurEvil\\K" + std::to_string(i);
        CHECK_EQ(Create(reg::kHkeyCurrentUser, p.c_str(), &h), kStatusSuccess);
        CHECK_EQ(Close(h), kStatusSuccess);
    }
    EXPECT_TRUE(reg::RegistryHiveSave() == reg::HiveSaveResult::Saved ||
                reg::RegistryHiveSave() == reg::HiveSaveResult::Unchanged);
    reg::detail::SidecarReset();
    reg::detail::DynKeysReset();
    reg::RegistryHiveLoad();

    core::Process evil2{};
    evil2.pid = 302;
    evil2.name = "evil2.exe";
    evil2.resource_domain = core::ResourceDomainKey{5u, 5u};
    g_current = &evil2;
    CHECK_EQ(Create(reg::kHkeyCurrentUser, "Software\\DurEvil\\Boot2Over", &h), kStatusInsufficientResources);

    // 3. Malformed owner tags (including bare prefixes, bad hex, non-printable hex,
    //    and prefixless tokens) are rejected on load, while legacy ownerless v1
    //    records load as "legacy" and count against unauthenticated callers.
    std::string payload = "# DuetOS registry sidecar v1\n";
    payload += "k|80000001|Software\\DurBadOwner|bad owner!\n";
    payload += "k|80000001|Software\\DurExtraPipe|u:alice|extra\n";
    payload += "k|80000001|Software\\DurBareU|u:\n";
    payload += "k|80000001|Software\\DurBareP|p:\n";
    payload += "k|80000001|Software\\DurBareUh|uh:\n";
    payload += "k|80000001|Software\\DurOddUh|uh:6\n";
    payload += "k|80000001|Software\\DurNonHexUh|uh:zz\n";
    payload += "k|80000001|Software\\DurCtrlUh|uh:00\n";
    payload += "k|80000001|Software\\DurNoPrefix|bogus\n";
    payload += "k|80000001|Software\\DurLegacy\n";
    for (u32 i = 0; i + 1 < kQuota; ++i)
        payload += "k|80000001|Software\\DurLegacy\\L" + std::to_string(i) + "\n";
    std::vector<u8> file;
    PutU32(file, 0x56494844u);
    PutU32(file, 1u);
    PutU32(file, static_cast<u32>(payload.size()));
    PutU32(file, util::Crc32(reinterpret_cast<const u8*>(payload.data()), payload.size()));
    file.insert(file.end(), payload.begin(), payload.end());
    g_files.clear();
    g_files["REGISTRY.HIV"] = file;
    reg::detail::SidecarReset();
    reg::detail::DynKeysReset();
    reg::RegistryHiveLoad();
    EXPECT_TRUE(!Exists("Software\\DurBadOwner"));
    EXPECT_TRUE(!Exists("Software\\DurExtraPipe"));
    EXPECT_TRUE(!Exists("Software\\DurBareU"));
    EXPECT_TRUE(!Exists("Software\\DurBareP"));
    EXPECT_TRUE(!Exists("Software\\DurBareUh"));
    EXPECT_TRUE(!Exists("Software\\DurOddUh"));
    EXPECT_TRUE(!Exists("Software\\DurNonHexUh"));
    EXPECT_TRUE(!Exists("Software\\DurCtrlUh"));
    EXPECT_TRUE(!Exists("Software\\DurNoPrefix"));
    EXPECT_TRUE(Exists("Software\\DurLegacy\\L0"));
    CHECK_EQ(Create(reg::kHkeyCurrentUser, "Software\\DurLegacy\\Over", &h), kStatusInsufficientResources);

    // 4. B2: Distinct valid printable-ASCII usernames ("a+b" vs "a_b") must
    //    encode reversibly and NEVER collide onto the same quota bucket, live
    //    or across reload.
    reg::detail::SidecarReset();
    reg::detail::DynKeysReset();
    g_files.clear();
    core::Process u_plus{};
    u_plus.pid = 401;
    u_plus.name = "tool.exe";
    u_plus.resource_domain = core::ResourceDomainKey{6u, 6u};
    g_auth_user = "a+b";
    g_current = &u_plus;
    for (u32 i = 0; i + 1 < kQuota; ++i)
    {
        const std::string p = "Software\\DurPlus\\K" + std::to_string(i);
        CHECK_EQ(Create(reg::kHkeyCurrentUser, p.c_str(), &h), kStatusSuccess);
        CHECK_EQ(Close(h), kStatusSuccess);
    }
    CHECK_EQ(Create(reg::kHkeyCurrentUser, "Software\\DurPlus\\Over", &h), kStatusInsufficientResources);

    core::Process u_under{};
    u_under.pid = 402;
    u_under.name = "tool.exe";
    u_under.resource_domain = core::ResourceDomainKey{7u, 7u};
    g_auth_user = "a_b";
    g_current = &u_under;
    // Live distinct user "a_b" must not be blocked by "a+b"'s full quota.
    CHECK_EQ(Create(reg::kHkeyCurrentUser, "Software\\DurUnder\\LiveOk", &h), kStatusSuccess);
    CHECK_EQ(Close(h), kStatusSuccess);

    EXPECT_TRUE(reg::RegistryHiveSave() == reg::HiveSaveResult::Saved ||
                reg::RegistryHiveSave() == reg::HiveSaveResult::Unchanged);
    reg::detail::SidecarReset();
    reg::detail::DynKeysReset();
    reg::RegistryHiveLoad();

    // After reload: "a+b" is still at 16/16; "a_b" still has headroom.
    core::Process u_plus2{};
    u_plus2.pid = 403;
    u_plus2.name = "tool.exe";
    u_plus2.resource_domain = core::ResourceDomainKey{8u, 8u};
    g_auth_user = "a+b";
    g_current = &u_plus2;
    CHECK_EQ(Create(reg::kHkeyCurrentUser, "Software\\DurPlus\\Boot2Over", &h), kStatusInsufficientResources);

    core::Process u_under2{};
    u_under2.pid = 404;
    u_under2.name = "tool.exe";
    u_under2.resource_domain = core::ResourceDomainKey{9u, 9u};
    g_auth_user = "a_b";
    g_current = &u_under2;
    CHECK_EQ(Create(reg::kHkeyCurrentUser, "Software\\DurUnder\\Boot2Ok", &h), kStatusSuccess);
    CHECK_EQ(Close(h), kStatusSuccess);

    // 5. B1: Cross-owner slot reuse + out-of-order hive k| reload must NEVER
    //    transfer a parent key's durable_owner to its child's creator.
    reg::detail::SidecarReset();
    reg::detail::DynKeysReset();
    g_files.clear();
    g_auth_user = "alice";
    g_current = &alice_boot1;
    // Occupy slot 0 with a temp key, create Alice's parent in slot 1, delete
    // slot 0 so Bob's child claims slot 0 (lower slot index than parent!).
    CHECK_EQ(Create(reg::kHkeyCurrentUser, "Software\\TempSlot0", &h), kStatusSuccess);
    CHECK_EQ(Close(h), kStatusSuccess);
    CHECK_EQ(Create(reg::kHkeyCurrentUser, "Software\\SharedParent", &h), kStatusSuccess);
    CHECK_EQ(Close(h), kStatusSuccess);
    CHECK_EQ(DeleteKey(reg::kHkeyCurrentUser, "Software\\TempSlot0"), kStatusSuccess);

    g_auth_user = "bob";
    g_current = &bob_boot2;
    CHECK_EQ(Create(reg::kHkeyCurrentUser, "Software\\SharedParent\\BobChild", &h), kStatusSuccess);
    CHECK_EQ(Close(h), kStatusSuccess);

    EXPECT_TRUE(reg::RegistryHiveSave() == reg::HiveSaveResult::Saved ||
                reg::RegistryHiveSave() == reg::HiveSaveResult::Unchanged);
    reg::detail::SidecarReset();
    reg::detail::DynKeysReset();
    reg::RegistryHiveLoad();

    // Verify slot-order save+reload preserved Alice's ownership of SharedParent
    // and Bob's ownership of SharedParent\BobChild (each has 1 key, so each can
    // create 15 more keys -> 16 total, while the 16th hits quota).
    g_auth_user = "bob";
    core::Process bob_check{};
    bob_check.pid = 501;
    bob_check.name = "bob.exe";
    bob_check.resource_domain = core::ResourceDomainKey{10u, 10u};
    g_current = &bob_check;
    for (u32 i = 0; i < kQuota - 1u; ++i)
    {
        const std::string p = "Software\\SharedParent\\BobExtra" + std::to_string(i);
        CHECK_EQ(Create(reg::kHkeyCurrentUser, p.c_str(), &h), kStatusSuccess);
        CHECK_EQ(Close(h), kStatusSuccess);
    }
    CHECK_EQ(Create(reg::kHkeyCurrentUser, "Software\\SharedParent\\BobOver", &h), kStatusInsufficientResources);

    g_auth_user = "alice";
    core::Process alice_check{};
    alice_check.pid = 503;
    alice_check.name = "alice.exe";
    alice_check.resource_domain = core::ResourceDomainKey{12u, 12u};
    g_current = &alice_check;
    for (u32 i = 0; i < kQuota - 1u; ++i)
    {
        const std::string p = "Software\\SharedParent\\AliceExtra" + std::to_string(i);
        CHECK_EQ(Create(reg::kHkeyCurrentUser, p.c_str(), &h), kStatusSuccess);
        CHECK_EQ(Close(h), kStatusSuccess);
    }
    CHECK_EQ(Create(reg::kHkeyCurrentUser, "Software\\SharedParent\\AliceOver", &h), kStatusInsufficientResources);

    // Also test a raw reversed-order hive file (child k| emitted BEFORE parent k|,
    // using legacy u: tags) to prove DynKeyRestore overwrites auto-created parent owner.
    std::string rev_payload = "# DuetOS registry sidecar v1\n";
    rev_payload += "k|80000001|Software\\RevParent\\BobChild|u:bob\n";
    rev_payload += "k|80000001|Software\\RevParent|u:alice\n";
    std::vector<u8> rev_file;
    PutU32(rev_file, 0x56494844u);
    PutU32(rev_file, 1u);
    PutU32(rev_file, static_cast<u32>(rev_payload.size()));
    PutU32(rev_file, util::Crc32(reinterpret_cast<const u8*>(rev_payload.data()), rev_payload.size()));
    rev_file.insert(rev_file.end(), rev_payload.begin(), rev_payload.end());
    g_files.clear();
    g_files["REGISTRY.HIV"] = rev_file;
    reg::detail::SidecarReset();
    reg::detail::DynKeysReset();
    reg::RegistryHiveLoad();

    // Alice owns RevParent (1 key) -> 15 more succeed, 16th hits quota!
    g_auth_user = "alice";
    core::Process alice_rev{};
    alice_rev.pid = 502;
    alice_rev.name = "alice.exe";
    alice_rev.resource_domain = core::ResourceDomainKey{11u, 11u};
    g_current = &alice_rev;
    for (u32 i = 0; i < kQuota - 1u; ++i)
    {
        const std::string p = "Software\\RevParent\\AliceExtra" + std::to_string(i);
        CHECK_EQ(Create(reg::kHkeyCurrentUser, p.c_str(), &h), kStatusSuccess);
        CHECK_EQ(Close(h), kStatusSuccess);
    }
    CHECK_EQ(Create(reg::kHkeyCurrentUser, "Software\\RevParent\\AliceOver", &h), kStatusInsufficientResources);

    reg::detail::SidecarReset();
    reg::detail::DynKeysReset();
    g_files.clear();
    g_auth_user.clear();
    g_current = &g_proc;
    CheckPoolInvariants();
}

} // namespace

int main()
{
    g_proc.pid = 7;
    g_proc2.pid = 8;
    g_current = &g_proc;

    TestFlushNeedsFsWrite();
    TestCreateRollsBackWhenHandleTableFull();
    TestCreateRollsBackWhenOutPointerFaults();
    TestCreateRollbackKeepsKeysOthersBuiltOn();
    TestCreateRollbackFreedKeysResavesHive();
    TestKeyQuotaChargedToSpawnTree();
    TestDeleteRechecksParentGeneration();
    TestDoubledSeparatorsAreCanonicalised();
    TestPerProcessKeyQuota();
    TestHiveLoadRejectsNonCanonicalKeys();
    TestDurableOwnerQuotaPersistsAcrossReload();
    TestConcurrentCreateDeleteKeepsPoolConsistent();

    return duetos_host_test::finish_main("fureg_registry_security");
}
