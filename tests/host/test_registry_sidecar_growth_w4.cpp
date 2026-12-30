// Hosted test for Wave 4 lane W4-5: growable, bounded, per-process
// quota-checked Win32 registry sidecar store.
//
// Compiles kernel/subsystems/win32/registry.cpp and registry_hive.cpp
// verbatim and drives them exclusively through DoRegistry, RegistryHiveSave,
// RegistryHiveLoad, and the pre-existing detail::{Sidecar,DynKeys}Reset
// boundary so the exact same source builds against the pre-fix 32-slot code
// for the RED run.
//
// Properties verified:
//   1. Growth beyond 32 slots (inline 32-slot chunk -> on-demand KMalloc
//      chunks up to kSidecarPoolSize = 512), read-back, QueryKey/EnumerateValue,
//      and full REGISTRY.HIV save/reset/reload round-trip with >32 values.
//   2. Per-spawn-tree value quota (kSidecarValuesPerProcess = 128):
//      - Parent and child inheriting the same ResourceDomain share one quota.
//      - Overwriting an existing value at quota succeeds (no new slot).
//      - Deleting an untouched built-in static value at quota fails with
//        STATUS_INSUFFICIENT_RESOURCES (tombstones cannot bypass quota).
//      - Deleting a non-static value (or its parent dynamic key) returns the
//        slot to its creator's quota even when deleted by another process.
//      - Distinct ResourceDomains are unaffected.
//      - Values restored from REGISTRY.HIV carry durable owner tags (cl-sec 6b)
//        so restored entries keep counting against their authenticated user (or
//        unauthenticated writers for restored non-user/legacy slots) while
//        leaving distinct authenticated users their full 128-slot share.
//   3. Global exhaustion (4 domains x 128 = 512 -> 5th domain gets
//      STATUS_INSUFFICIENT_RESOURCES with zero partial state), plus simulated
//      KMalloc OOM at the 32 -> 64 chunk growth boundary (fails cleanly with
//      STATUS_INSUFFICIENT_RESOURCES, existing 32 values intact, recovers when
//      KMalloc succeeds again).
//   4. Preserved 16-key per-process dynamic key share and kCapFsWrite
//      kernel-owned write gate.
//   5. Multi-threaded growth/overwrite/delete stress proving KMalloc and
//      KFree are NEVER invoked while g_sidecar_lock is held and SidecarReset
//      frees every dynamic chunk with zero leaks.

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
#include "mm/kheap.h"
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
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

using namespace duetos;

namespace
{

namespace reg = duetos::subsystems::win32::registry;
namespace fat = duetos::fs::fat32;

constexpr u64 kStatusSuccess = 0;
constexpr u64 kStatusAccessDenied = 0xC0000022u;
constexpr u64 kStatusObjectNameNotFound = 0xC0000034u;
constexpr u64 kStatusInsufficientResources = 0xC000009Au;
constexpr u64 kStatusNoMoreEntries = 0x8000001Au;

// Expected W4-5 bounds.
constexpr u32 kExpectedPoolCap = 512u;
constexpr u32 kExpectedValueQuota = 128u;
constexpr u32 kExpectedDynKeyQuota = 16u;

thread_local core::Process* g_current = nullptr;
thread_local bool g_deny_fs_write = false;
thread_local u32 g_spinlock_depth = 0;

std::mutex g_lock_mu;
std::mutex g_hive_mu;
std::mutex g_fat_mu;

std::atomic<u32> g_replace_calls{0};
std::atomic<bool> g_fail_replace{false};
std::atomic<bool> g_fail_kmalloc{false};
std::atomic<u64> g_kmalloc_calls{0};
std::atomic<u64> g_kfree_calls{0};
std::atomic<i64> g_live_allocs{0};
std::atomic<u64> g_kmalloc_under_lock{0};
std::atomic<u64> g_kfree_under_lock{0};

fat::Volume g_vol{};
bool g_have_volume = true;
std::map<std::string, std::vector<u8>> g_files;
std::string g_auth_user;

std::string NormPath(const char* path)
{
    while (*path == '/')
        ++path;
    return std::string(path);
}

} // namespace

// ---------------------------------------------------------------------------
// Kernel fakes (matching test_fureg_registry_security + tracked KMalloc/KFree)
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
    g_lock_mu.lock();
    ++g_spinlock_depth;
    return IrqFlags{};
}
void SpinLockRelease(SpinLock&, IrqFlags)
{
    --g_spinlock_depth;
    g_lock_mu.unlock();
}
} // namespace duetos::sync

namespace duetos::sched
{
Task* CurrentTask()
{
    return nullptr;
}
void MutexLock(Mutex*)
{
    g_hive_mu.lock();
}
void MutexUnlock(Mutex*)
{
    g_hive_mu.unlock();
}
} // namespace duetos::sched

namespace duetos::arch
{
void SerialWrite(const char*) {}
} // namespace duetos::arch

namespace duetos::mm
{
void* KMalloc(u64 bytes)
{
    if (g_spinlock_depth != 0)
        g_kmalloc_under_lock.fetch_add(1, std::memory_order_relaxed);
    g_kmalloc_calls.fetch_add(1, std::memory_order_relaxed);
    if (bytes == 0 || g_fail_kmalloc.load(std::memory_order_relaxed))
        return nullptr;
    void* p = std::malloc(static_cast<std::size_t>(bytes));
    if (p != nullptr)
        g_live_allocs.fetch_add(1, std::memory_order_relaxed);
    return p;
}
void KFree(void* ptr)
{
    if (ptr == nullptr)
        return;
    if (g_spinlock_depth != 0)
        g_kfree_under_lock.fetch_add(1, std::memory_order_relaxed);
    g_kfree_calls.fetch_add(1, std::memory_order_relaxed);
    g_live_allocs.fetch_sub(1, std::memory_order_relaxed);
    std::free(ptr);
}
bool CopyToUser(void* user_dst, const void* kernel_src, u64 len)
{
    if (user_dst == nullptr || kernel_src == nullptr)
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

namespace duetos::ipc
{
::duetos::core::Result<KEvent*> KEventCreate(bool, bool)
{
    return ::duetos::core::Err{::duetos::core::ErrorCode::OutOfMemory};
}
void KEventSet(KEvent*) {}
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
KObject* HandleTableLookupRef(HandleTable&, Handle, KObjectType, u64)
{
    return nullptr;
}
} // namespace duetos::ipc

namespace duetos::time
{
u64 RealtimeFiletime()
{
    return 0x01DB000000000000ULL;
}
} // namespace duetos::time

namespace duetos::fs::fat32
{
const Volume* Fat32Volume(u32 idx)
{
    return (idx == 0 && g_have_volume) ? &g_vol : nullptr;
}
bool Fat32LookupPath(const Volume*, const char* path, DirEntry* out)
{
    std::lock_guard<std::mutex> g(g_fat_mu);
    auto it = g_files.find(NormPath(path));
    if (it == g_files.end())
        return false;
    *out = DirEntry{};
    const std::string k = NormPath(path);
    std::strncpy(out->name, k.c_str(), sizeof(out->name) - 1);
    out->size_bytes = static_cast<u32>(it->second.size());
    return true;
}
i64 Fat32ReadAt(const Volume*, const DirEntry* entry, u64 offset, void* dst, u64 len)
{
    std::lock_guard<std::mutex> g(g_fat_mu);
    auto it = g_files.find(entry->name);
    if (it == g_files.end() || offset + len > it->second.size())
        return -1;
    std::memcpy(dst, it->second.data() + offset, static_cast<std::size_t>(len));
    return static_cast<i64>(len);
}
bool Fat32DeleteAtPath(const Volume*, const char* path)
{
    std::lock_guard<std::mutex> g(g_fat_mu);
    return g_files.erase(NormPath(path)) != 0;
}
Fat32ReplaceStatus Fat32ReplaceAtPathPreservingOld(const Volume*, const char* final_path, const char* staging_path,
                                                   const void* buf, u64 len)
{
    std::lock_guard<std::mutex> g(g_fat_mu);
    const std::string f = NormPath(final_path);
    const std::string s = NormPath(staging_path);
    g_replace_calls.fetch_add(1, std::memory_order_relaxed);
    if (g_fail_replace.load(std::memory_order_relaxed))
        return Fat32ReplaceStatus::OldPreserved;
    std::vector<u8> bytes(static_cast<const u8*>(buf), static_cast<const u8*>(buf) + len);
    g_files[s] = bytes;
    g_files[f] = std::move(bytes);
    g_files.erase(s);
    return Fat32ReplaceStatus::Committed;
}
} // namespace duetos::fs::fat32

namespace
{

u64 Call(u64 op, u64 rsi = 0, u64 rdx = 0, u64 r10 = 0, u64 r8 = 0, u64 r9 = 0)
{
    arch::TrapFrame f{};
    f.rdi = op;
    f.rsi = rsi;
    f.rdx = rdx;
    f.r10 = r10;
    f.r8 = r8;
    f.r9 = r9;
    reg::DoRegistry(&f);
    return static_cast<u64>(static_cast<u32>(f.rax));
}

u64 OpenKey(u64 root, const char* sub, u64* out_h)
{
    return Call(reg::kOpOpenKey, root, reinterpret_cast<u64>(sub), reinterpret_cast<u64>(out_h));
}
u64 CloseKey(u64 h)
{
    return Call(reg::kOpClose, h);
}
u64 CreateKey(u64 parent, const char* sub, u64* out_h)
{
    return Call(reg::kOpCreateKey, parent, reinterpret_cast<u64>(sub), reinterpret_cast<u64>(out_h));
}
u64 DeleteKey(u64 parent, const char* sub)
{
    return Call(reg::kOpDeleteKey, parent, reinterpret_cast<u64>(sub));
}
u64 SetDword(u64 h, const char* name, u32 val)
{
    return Call(reg::kOpSetValue, h, reinterpret_cast<u64>(name), reinterpret_cast<u64>(&val), sizeof(val),
                reg::kRegDword);
}
u64 QueryDword(u64 h, const char* name, u32* val_out)
{
    u64 packed = 0;
    const u64 st = Call(reg::kOpQueryValue, h, reinterpret_cast<u64>(name), reinterpret_cast<u64>(val_out),
                        sizeof(*val_out), reinterpret_cast<u64>(&packed));
    if (st == kStatusSuccess)
    {
        const u32 sz = static_cast<u32>(packed >> 32);
        const u32 ty = static_cast<u32>(packed & 0xFFFFFFFFu);
        if (sz != sizeof(u32) || ty != reg::kRegDword)
            return kStatusObjectNameNotFound;
    }
    return st;
}
u64 DeleteValue(u64 h, const char* name)
{
    return Call(reg::kOpDeleteValue, h, reinterpret_cast<u64>(name));
}
u64 QueryKeyInfo(u64 h, u64* subkeys_out, u64* values_out)
{
    u64 packed[5] = {};
    const u64 st = Call(reg::kOpQueryKey, h, reinterpret_cast<u64>(packed), sizeof(packed));
    if (st == kStatusSuccess)
    {
        if (subkeys_out != nullptr)
            *subkeys_out = packed[0];
        if (values_out != nullptr)
            *values_out = packed[1];
    }
    return st;
}
u64 FlushKey(u64 h)
{
    return Call(reg::kOpFlushKey, h);
}

void ResetAll()
{
    g_fail_kmalloc.store(false, std::memory_order_relaxed);
    g_have_volume = true;
    reg::detail::SidecarReset();
    reg::detail::DynKeysReset();
    {
        std::lock_guard<std::mutex> g(g_fat_mu);
        g_files.clear();
    }
    g_kmalloc_calls.store(0, std::memory_order_relaxed);
    g_kfree_calls.store(0, std::memory_order_relaxed);
    g_kmalloc_under_lock.store(0, std::memory_order_relaxed);
    g_kfree_under_lock.store(0, std::memory_order_relaxed);
}

core::Process MakeProc(u64 pid, u32 dom_slot, u64 dom_gen)
{
    core::Process p{};
    p.pid = pid;
    p.resource_domain = core::ResourceDomainKey{dom_slot, dom_gen};
    return p;
}

// 1. Growth beyond 32 slots, zero heap use while <= 32, on-demand chunk growth
//    past 32, enumeration, and full REGISTRY.HIV save + reset + reload.
void TestGrowthBeyond32AndHiveRoundTrip()
{
    ResetAll();
    EXPECT_EQ(reg::detail::kSidecarPoolSize, kExpectedPoolCap);
    EXPECT_EQ(g_live_allocs.load(), 0);

    core::Process p1 = MakeProc(101, 1, 1);
    core::Process p2 = MakeProc(102, 2, 1);

    g_current = &p1;
    u64 h1 = 0;
    EXPECT_EQ(CreateKey(reg::kHkeyCurrentUser, "Software\\W4Grow", &h1), kStatusSuccess);

    // First 32 values fit inside the static inline chunk (0 KMalloc calls).
    for (u32 i = 0; i < 32; ++i)
    {
        const std::string name = "V" + std::to_string(i);
        EXPECT_EQ(SetDword(h1, name.c_str(), 1000u + i), kStatusSuccess);
    }
    EXPECT_EQ(g_kmalloc_calls.load(), 0u);
    EXPECT_EQ(g_live_allocs.load(), 0);

    // First 32 values were written unauthenticated above; now sign in as
    // "alice" for #33..#99 (68 values) so post-reboot quota enforcement
    // (cl-sec 6b) keeps them charged to alice while leaving a distinct
    // post-reboot user ("carol") with her full 128-slot share.
    g_auth_user = "alice";
    // Writing value #33..#99 grows dynamically via KMalloc chunks (64 -> 96 -> 128).
    for (u32 i = 32; i < 100; ++i)
    {
        const std::string name = "V" + std::to_string(i);
        EXPECT_EQ(SetDword(h1, name.c_str(), 1000u + i), kStatusSuccess);
    }
    EXPECT_EQ(g_live_allocs.load(), 3); // chunks 1, 2, 3 (total capacity 128)
    EXPECT_EQ(g_kmalloc_under_lock.load(), 0u);
    EXPECT_EQ(CloseKey(h1), kStatusSuccess);

    // Second user ("bob") writes 80 more values (180 total > 128).
    g_auth_user = "bob";
    g_current = &p2;
    u64 h2 = 0;
    EXPECT_EQ(OpenKey(reg::kHkeyCurrentUser, "Software\\W4Grow", &h2), kStatusSuccess);
    for (u32 i = 100; i < 180; ++i)
    {
        const std::string name = "V" + std::to_string(i);
        EXPECT_EQ(SetDword(h2, name.c_str(), 1000u + i), kStatusSuccess);
    }
    EXPECT_EQ(g_live_allocs.load(), 5); // 6 chunks total (192 capacity)

    // QueryKey + read-back of all 180 values.
    u64 subkeys = 99, values = 0;
    EXPECT_EQ(QueryKeyInfo(h2, &subkeys, &values), kStatusSuccess);
    EXPECT_EQ(subkeys, 0u);
    EXPECT_EQ(values, 180u);
    for (u32 i = 0; i < 180; ++i)
    {
        const std::string name = "V" + std::to_string(i);
        u32 got = 0;
        EXPECT_EQ(QueryDword(h2, name.c_str(), &got), kStatusSuccess);
        EXPECT_EQ(got, 1000u + i);
    }

    // EnumerateValue reaches index 179 and stops cleanly at 180.
    u8 ebuf[128] = {};
    EXPECT_EQ(Call(reg::kOpEnumerateValue, h2, 179, reinterpret_cast<u64>(ebuf), sizeof(ebuf)), kStatusSuccess);
    EXPECT_EQ(Call(reg::kOpEnumerateValue, h2, 180, reinterpret_cast<u64>(ebuf), sizeof(ebuf)), kStatusNoMoreEntries);

    EXPECT_EQ(FlushKey(h2), kStatusSuccess);
    EXPECT_EQ(CloseKey(h2), kStatusSuccess);

    // Simulate reboot: wipe RAM state, verify all dynamic chunks freed, reload hive.
    reg::detail::SidecarReset();
    reg::detail::DynKeysReset();
    EXPECT_EQ(g_live_allocs.load(), 0);
    EXPECT_EQ(g_kfree_under_lock.load(), 0u);

    reg::RegistryHiveLoad();
    EXPECT_EQ(g_live_allocs.load(), 5); // reloaded 180 values -> 5 dynamic chunks

    g_current = &p1;
    EXPECT_EQ(OpenKey(reg::kHkeyCurrentUser, "Software\\W4Grow", &h1), kStatusSuccess);
    for (u32 i = 0; i < 180; ++i)
    {
        const std::string name = "V" + std::to_string(i);
        u32 got = 0;
        EXPECT_EQ(QueryDword(h1, name.c_str(), &got), kStatusSuccess);
        EXPECT_EQ(got, 1000u + i);
    }

    // cl-sec 6b durable owner: alice's first 32 values were written unauthenticated
    // ("p:...") and 68 as "uh:<hex(alice)>", while bob wrote 80 as "uh:<hex(bob)>". A distinct
    // authenticated user ("carol") gets her full 128-slot share on top of the
    // 180 restored entries (total 308 <= 512), while unauthenticated callers are
    // capped by the restored non-user entries.
    g_auth_user = "carol";
    for (u32 i = 0; i < kExpectedValueQuota; ++i)
    {
        const std::string name = "PostBoot" + std::to_string(i);
        EXPECT_EQ(SetDword(h1, name.c_str(), 9000u + i), kStatusSuccess);
    }
    EXPECT_EQ(SetDword(h1, "PostBootOver", 1u), kStatusInsufficientResources);
    g_auth_user.clear();
    EXPECT_EQ(CloseKey(h1), kStatusSuccess);
}

// 2. Per-spawn-tree value quota: shared across parent + child in the same
//    ResourceDomain, overwrite in-place allowed at quota, static-value
//    tombstone refused at quota, delete returns slot to creator's share,
//    key deletion returns all attached value slots, distinct domain unaffected.
void TestPerSpawnTreeValueQuota()
{
    ResetAll();
    // Skip FAT32 writes during quota stress so the loop stays fast.
    g_have_volume = false;

    core::Process parent = MakeProc(201, 7, 11);
    core::Process child = MakeProc(202, 7, 11); // inherited domain
    core::Process stranger = MakeProc(203, 8, 1);

    g_current = &parent;
    u64 hp_dyn = 0, hp_static = 0;
    EXPECT_EQ(CreateKey(reg::kHkeyCurrentUser, "Software\\W4Quota", &hp_dyn), kStatusSuccess);
    EXPECT_EQ(OpenKey(reg::kHkeyLocalMachine, "Software\\Microsoft\\Windows NT\\CurrentVersion", &hp_static),
              kStatusSuccess);

    // Parent writes half the quota (64), child writes the other half (64).
    for (u32 i = 0; i < kExpectedValueQuota / 2; ++i)
    {
        const std::string name = "P" + std::to_string(i);
        EXPECT_EQ(SetDword(hp_dyn, name.c_str(), i), kStatusSuccess);
    }
    g_current = &child;
    u64 hc_dyn = 0;
    EXPECT_EQ(OpenKey(reg::kHkeyCurrentUser, "Software\\W4Quota", &hc_dyn), kStatusSuccess);
    for (u32 i = 0; i < kExpectedValueQuota / 2; ++i)
    {
        const std::string name = "C" + std::to_string(i);
        EXPECT_EQ(SetDword(hc_dyn, name.c_str(), 500u + i), kStatusSuccess);
    }

    // Both parent and child are now at the 128-value quota.
    EXPECT_EQ(SetDword(hc_dyn, "ChildOver", 1u), kStatusInsufficientResources);
    u32 tmp = 0;
    EXPECT_EQ(QueryDword(hc_dyn, "ChildOver", &tmp), kStatusObjectNameNotFound);

    g_current = &parent;
    EXPECT_EQ(SetDword(hp_dyn, "ParentOver", 1u), kStatusInsufficientResources);

    // Tombstone on an untouched static value cannot bypass the value quota.
    EXPECT_EQ(DeleteValue(hp_static, "ProductName"), kStatusInsufficientResources);

    // Overwriting an existing value at quota succeeds in-place.
    EXPECT_EQ(SetDword(hp_dyn, "P0", 0xCAFEBABEu), kStatusSuccess);
    EXPECT_EQ(QueryDword(hp_dyn, "P0", &tmp), kStatusSuccess);
    EXPECT_EQ(tmp, 0xCAFEBABEu);

    // Stranger (distinct ResourceDomain) is unaffected.
    g_current = &stranger;
    u64 hs_dyn = 0;
    EXPECT_EQ(OpenKey(reg::kHkeyCurrentUser, "Software\\W4Quota", &hs_dyn), kStatusSuccess);
    EXPECT_EQ(SetDword(hs_dyn, "StrangerVal", 42u), kStatusSuccess);

    // Stranger deletes one of parent's values: slot returns to parent's share.
    EXPECT_EQ(DeleteValue(hs_dyn, "P1"), kStatusSuccess);
    g_current = &parent;
    EXPECT_EQ(SetDword(hp_dyn, "ParentAfterFree", 77u), kStatusSuccess);
    EXPECT_EQ(SetDword(hp_dyn, "ParentOverAgain", 78u), kStatusInsufficientResources);

    // Deleting a dynamic key returns all of its attached values to their creator's share.
    u64 hp_temp = 0;
    EXPECT_EQ(CreateKey(reg::kHkeyCurrentUser, "Software\\W4QuotaSub", &hp_temp), kStatusSuccess);
    // Free 3 values from W4Quota, create 3 on W4QuotaSub (back at 128).
    EXPECT_EQ(DeleteValue(hp_dyn, "P2"), kStatusSuccess);
    EXPECT_EQ(DeleteValue(hp_dyn, "P3"), kStatusSuccess);
    EXPECT_EQ(DeleteValue(hp_dyn, "P4"), kStatusSuccess);
    EXPECT_EQ(SetDword(hp_temp, "S0", 1u), kStatusSuccess);
    EXPECT_EQ(SetDword(hp_temp, "S1", 2u), kStatusSuccess);
    EXPECT_EQ(SetDword(hp_temp, "S2", 3u), kStatusSuccess);
    EXPECT_EQ(SetDword(hp_temp, "SOver", 4u), kStatusInsufficientResources);
    EXPECT_EQ(CloseKey(hp_temp), kStatusSuccess);

    // Stranger deletes W4QuotaSub -> 3 slots return to parent's domain.
    g_current = &stranger;
    EXPECT_EQ(DeleteKey(reg::kHkeyCurrentUser, "Software\\W4QuotaSub"), kStatusSuccess);

    g_current = &parent;
    EXPECT_EQ(SetDword(hp_dyn, "R0", 10u), kStatusSuccess);
    EXPECT_EQ(SetDword(hp_dyn, "R1", 11u), kStatusSuccess);
    EXPECT_EQ(SetDword(hp_dyn, "R2", 12u), kStatusSuccess);
    EXPECT_EQ(SetDword(hp_dyn, "R3Over", 13u), kStatusInsufficientResources);

    EXPECT_EQ(CloseKey(hp_dyn), kStatusSuccess);
    EXPECT_EQ(CloseKey(hp_static), kStatusSuccess);
    g_current = &child;
    EXPECT_EQ(CloseKey(hc_dyn), kStatusSuccess);
    g_current = &stranger;
    EXPECT_EQ(CloseKey(hs_dyn), kStatusSuccess);
}

// 3. Global exhaustion (4 domains x 128 = 512, 5th domain gets
//    STATUS_INSUFFICIENT_RESOURCES) + KMalloc OOM at the 32 -> 64 boundary.
void TestGlobalExhaustionAndOom()
{
    ResetAll();
    g_have_volume = false;

    core::Process procs[5];
    for (u32 i = 0; i < 5; ++i)
        procs[i] = MakeProc(300 + i, 20 + i, 1);

    g_current = &procs[0];
    u64 h0 = 0;
    EXPECT_EQ(CreateKey(reg::kHkeyCurrentUser, "Software\\W4Full", &h0), kStatusSuccess);

    // First test KMalloc OOM right at the inline -> dynamic chunk boundary (32 -> 33).
    for (u32 i = 0; i < 32; ++i)
    {
        const std::string name = "Oom" + std::to_string(i);
        EXPECT_EQ(SetDword(h0, name.c_str(), i), kStatusSuccess);
    }
    g_fail_kmalloc.store(true, std::memory_order_relaxed);
    EXPECT_EQ(SetDword(h0, "OomFail33", 999u), kStatusInsufficientResources);
    u32 got = 0;
    EXPECT_EQ(QueryDword(h0, "OomFail33", &got), kStatusObjectNameNotFound);
    // Existing 32 values remain completely intact and updatable in-place.
    EXPECT_EQ(QueryDword(h0, "Oom0", &got), kStatusSuccess);
    EXPECT_EQ(got, 0u);
    EXPECT_EQ(SetDword(h0, "Oom0", 1234u), kStatusSuccess);
    EXPECT_EQ(QueryDword(h0, "Oom0", &got), kStatusSuccess);
    EXPECT_EQ(got, 1234u);

    // Once KMalloc recovers, value #33 succeeds and allocates chunk 1.
    g_fail_kmalloc.store(false, std::memory_order_relaxed);
    EXPECT_EQ(SetDword(h0, "Oom33", 33u), kStatusSuccess);
    EXPECT_EQ(CloseKey(h0), kStatusSuccess);

    // Now test global 512-slot cap exhaustion across 4 independent domains.
    ResetAll();
    g_have_volume = false;

    g_current = &procs[0];
    EXPECT_EQ(CreateKey(reg::kHkeyCurrentUser, "Software\\W4Cap", &h0), kStatusSuccess);
    EXPECT_EQ(CloseKey(h0), kStatusSuccess);

    for (u32 d = 0; d < 4; ++d)
    {
        g_current = &procs[d];
        u64 hd = 0;
        EXPECT_EQ(OpenKey(reg::kHkeyCurrentUser, "Software\\W4Cap", &hd), kStatusSuccess);
        for (u32 i = 0; i < kExpectedValueQuota; ++i)
        {
            const std::string name = "D" + std::to_string(d) + "_" + std::to_string(i);
            EXPECT_EQ(SetDword(hd, name.c_str(), d * 1000u + i), kStatusSuccess);
        }
        EXPECT_EQ(CloseKey(hd), kStatusSuccess);
    }
    EXPECT_EQ(g_live_allocs.load(), 15); // 1 inline + 15 KMalloc chunks = 512 slots

    // 5th domain owns 0 slots (well below its 128 quota) but global pool is full.
    g_current = &procs[4];
    u64 h4 = 0;
    EXPECT_EQ(OpenKey(reg::kHkeyCurrentUser, "Software\\W4Cap", &h4), kStatusSuccess);
    EXPECT_EQ(SetDword(h4, "GlobalOverflow", 1u), kStatusInsufficientResources);
    EXPECT_EQ(QueryDword(h4, "GlobalOverflow", &got), kStatusObjectNameNotFound);

    // Deleting one value frees a global slot so domain 5 succeeds.
    EXPECT_EQ(DeleteValue(h4, "D0_0"), kStatusSuccess);
    EXPECT_EQ(SetDword(h4, "GlobalAfterFree", 555u), kStatusSuccess);
    EXPECT_EQ(QueryDword(h4, "GlobalAfterFree", &got), kStatusSuccess);
    EXPECT_EQ(got, 555u);
    EXPECT_EQ(SetDword(h4, "GlobalOverflow2", 2u), kStatusInsufficientResources);
    EXPECT_EQ(CloseKey(h4), kStatusSuccess);

    // Hive load with 512 + 1 values restores 512 and refuses the 513th without
    // leaving an orphan dynamic key behind for the rejected 513th entry.
    g_have_volume = true;
    EXPECT_EQ(reg::RegistryHiveSave(), reg::HiveSaveResult::Saved);
    std::string payload = "# DuetOS registry sidecar v1\n";
    for (u32 i = 0; i < kExpectedPoolCap; ++i)
    {
        payload += "v|80000001|Software\\W4Cap|H" + std::to_string(i) + "|4|01000000\n";
    }
    payload += "v|80000001|Software\\W4OrphanKey|Extra513|4|02000000\n";
    std::vector<u8> hive;
    auto put32 = [&hive](u32 v)
    {
        for (u32 b = 0; b < 4; ++b)
            hive.push_back(static_cast<u8>((v >> (8 * b)) & 0xFFu));
    };
    put32(0x56494844u); // "DHIV"
    put32(1u);
    put32(static_cast<u32>(payload.size()));
    put32(util::Crc32(reinterpret_cast<const u8*>(payload.data()), payload.size()));
    hive.insert(hive.end(), payload.begin(), payload.end());
    {
        std::lock_guard<std::mutex> g(g_fat_mu);
        g_files.clear();
        g_files["REGISTRY.HIV"] = std::move(hive);
    }
    reg::RegistryHiveLoad();
    EXPECT_EQ(g_live_allocs.load(), 15); // 512 values -> 15 dynamic chunks
    u64 h_orphan = 0;
    EXPECT_EQ(OpenKey(reg::kHkeyCurrentUser, "Software\\W4OrphanKey", &h_orphan), kStatusObjectNameNotFound);
    u64 h_cap = 0;
    EXPECT_EQ(OpenKey(reg::kHkeyCurrentUser, "Software\\W4Cap", &h_cap), kStatusSuccess);
    EXPECT_EQ(QueryDword(h_cap, "H511", &got), kStatusSuccess);
    EXPECT_EQ(got, 1u);
    EXPECT_EQ(CloseKey(h_cap), kStatusSuccess);
}

// 4. 16-key per-process share preserved + kCapFsWrite kernel-owned gate.
void TestKeyQuotaAndCapGatePreserved()
{
    ResetAll();
    g_have_volume = false;

    EXPECT_EQ(reg::detail::kDynKeyPoolSize / 4u, kExpectedDynKeyQuota);

    core::Process p = MakeProc(401, 30, 1);
    g_current = &p;

    // 1 auto-created parent ("Software\\W4K") + 15 leaves = 16 keys.
    for (u32 i = 0; i + 1 < kExpectedDynKeyQuota; ++i)
    {
        u64 h = 0;
        const std::string path = "Software\\W4K\\L" + std::to_string(i);
        EXPECT_EQ(CreateKey(reg::kHkeyCurrentUser, path.c_str(), &h), kStatusSuccess);
        EXPECT_EQ(CloseKey(h), kStatusSuccess);
    }
    u64 h_over = 0;
    EXPECT_EQ(CreateKey(reg::kHkeyCurrentUser, "Software\\W4K\\Over17", &h_over), kStatusInsufficientResources);

    // Without kCapFsWrite, all mutations fail with STATUS_ACCESS_DENIED.
    u64 hk = 0;
    EXPECT_EQ(OpenKey(reg::kHkeyCurrentUser, "Software\\W4K\\L0", &hk), kStatusSuccess);
    g_deny_fs_write = true;
    EXPECT_EQ(SetDword(hk, "DeniedVal", 1u), kStatusAccessDenied);
    EXPECT_EQ(DeleteValue(hk, "DeniedVal"), kStatusAccessDenied);
    EXPECT_EQ(CreateKey(reg::kHkeyCurrentUser, "Software\\W4K\\DeniedSub", &h_over), kStatusAccessDenied);
    EXPECT_EQ(DeleteKey(reg::kHkeyCurrentUser, "Software\\W4K\\L0"), kStatusAccessDenied);
    EXPECT_EQ(FlushKey(hk), kStatusAccessDenied);
    g_deny_fs_write = false;
    EXPECT_EQ(CloseKey(hk), kStatusSuccess);
}

// 5. Multi-threaded growth/overwrite/delete stress: verifies KMalloc/KFree are
//    never called under g_sidecar_lock and zero leaks remain after reset.
void TestThreadedGrowthAndLockOrder()
{
    ResetAll();
    g_have_volume = false;

    core::Process setup = MakeProc(500, 40, 1);
    g_current = &setup;
    u64 hs = 0;
    EXPECT_EQ(CreateKey(reg::kHkeyCurrentUser, "Software\\W4MT", &hs), kStatusSuccess);
    EXPECT_EQ(CloseKey(hs), kStatusSuccess);

    constexpr u32 kThreads = 4;
    constexpr u32 kPerThread = 60; // 240 concurrent values across 4 domains -> grows to 8 chunks
    std::atomic<u32> failures{0};
    std::vector<std::thread> workers;
    workers.reserve(kThreads);

    for (u32 t = 0; t < kThreads; ++t)
    {
        workers.emplace_back(
            [t, &failures]()
            {
                core::Process proc = MakeProc(510 + t, 41 + t, 1);
                g_current = &proc;
                g_deny_fs_write = false;
                u64 h = 0;
                if (OpenKey(reg::kHkeyCurrentUser, "Software\\W4MT", &h) != kStatusSuccess)
                {
                    failures.fetch_add(1, std::memory_order_relaxed);
                    return;
                }
                for (u32 i = 0; i < kPerThread; ++i)
                {
                    const std::string name = "T" + std::to_string(t) + "_" + std::to_string(i);
                    const u32 v1 = (t << 16) | i;
                    const u32 v2 = v1 ^ 0x5A5Au;
                    if (SetDword(h, name.c_str(), v1) != kStatusSuccess ||
                        SetDword(h, name.c_str(), v2) != kStatusSuccess)
                    {
                        failures.fetch_add(1, std::memory_order_relaxed);
                        continue;
                    }
                    u32 got = 0;
                    if (QueryDword(h, name.c_str(), &got) != kStatusSuccess || got != v2)
                    {
                        failures.fetch_add(1, std::memory_order_relaxed);
                    }
                }
                // Delete every even value, then verify odd values survive.
                for (u32 i = 0; i < kPerThread; i += 2)
                {
                    const std::string name = "T" + std::to_string(t) + "_" + std::to_string(i);
                    if (DeleteValue(h, name.c_str()) != kStatusSuccess)
                        failures.fetch_add(1, std::memory_order_relaxed);
                }
                for (u32 i = 1; i < kPerThread; i += 2)
                {
                    const std::string name = "T" + std::to_string(t) + "_" + std::to_string(i);
                    u32 got = 0;
                    const u32 want = ((t << 16) | i) ^ 0x5A5Au;
                    if (QueryDword(h, name.c_str(), &got) != kStatusSuccess || got != want)
                        failures.fetch_add(1, std::memory_order_relaxed);
                }
                (void)CloseKey(h);
            });
    }
    for (auto& w : workers)
        w.join();

    EXPECT_EQ(failures.load(), 0u);
    EXPECT_EQ(g_kmalloc_under_lock.load(), 0u);
    EXPECT_EQ(g_kfree_under_lock.load(), 0u);

    // Clean reset must free every dynamically allocated chunk.
    reg::detail::SidecarReset();
    reg::detail::DynKeysReset();
    EXPECT_EQ(g_live_allocs.load(), 0);
    EXPECT_EQ(g_kfree_under_lock.load(), 0u);
}

// 6. Cross-boot durable value ownership (cl-sec 6b): restored values keep
//    their persisted owner and continue counting against their durable quota.
void TestDurableValueOwnerQuotaPersistsAcrossReload()
{
    ResetAll();
    g_have_volume = true;
    g_auth_user = "alice";

    core::Process alice1 = MakeProc(601, 41, 1);
    g_current = &alice1;
    u64 hk = 0;
    EXPECT_EQ(CreateKey(reg::kHkeyCurrentUser, "Software\\W4DurVal", &hk), kStatusSuccess);
    for (u32 i = 0; i < kExpectedValueQuota; ++i)
    {
        const std::string name = "V" + std::to_string(i);
        EXPECT_EQ(SetDword(hk, name.c_str(), i), kStatusSuccess);
    }
    EXPECT_EQ(SetDword(hk, "OverBoot1", 1u), kStatusInsufficientResources);
    EXPECT_EQ(CloseKey(hk), kStatusSuccess);
    EXPECT_TRUE(reg::RegistryHiveSave() == reg::HiveSaveResult::Saved ||
                reg::RegistryHiveSave() == reg::HiveSaveResult::Unchanged);

    // Reboot into fresh pools + fresh PID/domain for "alice".
    reg::detail::SidecarReset();
    reg::detail::DynKeysReset();
    reg::RegistryHiveLoad();

    core::Process alice2 = MakeProc(602, 42, 2);
    g_current = &alice2;
    EXPECT_EQ(OpenKey(reg::kHkeyCurrentUser, "Software\\W4DurVal", &hk), kStatusSuccess);
    EXPECT_EQ(SetDword(hk, "OverBoot2", 2u), kStatusInsufficientResources);

    // Different authenticated user "bob" still gets his share.
    g_auth_user = "bob";
    core::Process bob2 = MakeProc(603, 43, 3);
    g_current = &bob2;
    u64 hbob = 0;
    EXPECT_EQ(OpenKey(reg::kHkeyCurrentUser, "Software\\W4DurVal", &hbob), kStatusSuccess);
    EXPECT_EQ(SetDword(hbob, "BobVal", 77u), kStatusSuccess);
    EXPECT_EQ(CloseKey(hbob), kStatusSuccess);

    // Deleting one restored value returns 1 slot to "alice".
    g_auth_user = "alice";
    g_current = &alice2;
    EXPECT_EQ(DeleteValue(hk, "V0"), kStatusSuccess);
    EXPECT_EQ(SetDword(hk, "Replacement", 88u), kStatusSuccess);
    EXPECT_EQ(CloseKey(hk), kStatusSuccess);

    g_auth_user.clear();
    ResetAll();
}

} // namespace

namespace
{

// w-win-misc: with the lazy writer a burst of changes is one save, two seconds
// after the first of them; RegFlushKey still saves before it returns.
std::atomic<u32> g_lazy_wakes{0};

void TestLazyWriter()
{
    ResetAll();
    reg::RegistryHiveLoad();
    core::Process p = MakeProc(700, 7, 1);
    g_current = &p;
    g_replace_calls.store(0);
    g_lazy_wakes.store(0);
    reg::RegistryHiveSetLazyWriter([]() { g_lazy_wakes.fetch_add(1); });
    EXPECT_EQ(reg::RegistryHiveLazyStep(1000), reg::kHiveLazyIdle);

    u64 h = 0;
    EXPECT_EQ(CreateKey(reg::kHkeyCurrentUser, "Software\\Lazy", &h), kStatusSuccess);
    for (u32 i = 0; i < 100; ++i)
        EXPECT_EQ(SetDword(h, ("L" + std::to_string(i)).c_str(), i), kStatusSuccess);
    EXPECT_EQ(g_replace_calls.load(), 0u);
    EXPECT_EQ(g_lazy_wakes.load(), 101u);
    EXPECT_EQ(reg::RegistryHiveLazyStep(10000), reg::kHiveLazyDelayMs);
    EXPECT_EQ(reg::RegistryHiveLazyStep(11999), 1u);
    EXPECT_EQ(g_replace_calls.load(), 0u);
    EXPECT_EQ(reg::RegistryHiveLazyStep(12000), reg::kHiveLazyIdle);
    EXPECT_EQ(g_replace_calls.load(), 1u);

    // The next change waits for the interval; without a change nothing is due.
    EXPECT_EQ(reg::RegistryHiveLazyStep(12500), reg::kHiveLazyIdle);
    EXPECT_EQ(DeleteValue(h, "L99"), kStatusSuccess);
    EXPECT_EQ(reg::RegistryHiveLazyStep(13000), 4000u);
    EXPECT_EQ(reg::RegistryHiveLazyStep(17000), reg::kHiveLazyIdle);
    EXPECT_EQ(g_replace_calls.load(), 2u);

    // RegFlushKey does not wait, and leaves the writer nothing to write.
    EXPECT_EQ(SetDword(h, "L0", 4711), kStatusSuccess);
    EXPECT_EQ(FlushKey(h), kStatusSuccess);
    EXPECT_EQ(g_replace_calls.load(), 3u);
    EXPECT_EQ(reg::RegistryHiveLazyStep(30000), reg::kHiveLazyDelayMs);
    EXPECT_EQ(reg::RegistryHiveLazyStep(32000), reg::kHiveLazyIdle);
    EXPECT_EQ(g_replace_calls.load(), 3u);

    // A save that fails is tried again, without a new change.
    g_fail_replace.store(true);
    EXPECT_EQ(SetDword(h, "L1", 4712), kStatusSuccess);
    EXPECT_EQ(reg::RegistryHiveLazyStep(40000), reg::kHiveLazyDelayMs);
    EXPECT_EQ(reg::RegistryHiveLazyStep(42000), reg::kHiveLazyRetryMs);
    g_fail_replace.store(false);
    EXPECT_EQ(reg::RegistryHiveLazyStep(72000), reg::kHiveLazyIdle);

    // A change while the writer saves is not taken for saved: a program writes
    // while it steps, and after its last step the disk has every value.
    std::atomic<bool> done{false};
    std::thread writer(
        [&]()
        {
            for (u64 now = 100000; !done.load(); now += 1000)
                (void)reg::RegistryHiveLazyStep(now);
        });
    for (u32 round = 0; round < 20; ++round)
        for (u32 i = 0; i < 99; ++i)
            EXPECT_EQ(SetDword(h, ("L" + std::to_string(i)).c_str(), round * 1000 + i), kStatusSuccess);
    done.store(true);
    writer.join();
    u64 now = 1ull << 40;
    for (u64 wait = 0; wait != reg::kHiveLazyIdle; now += wait)
        wait = reg::RegistryHiveLazyStep(now);
    EXPECT_EQ(CloseKey(h), kStatusSuccess);

    reg::RegistryHiveSetLazyWriter(nullptr);
    reg::detail::SidecarReset();
    reg::detail::DynKeysReset();
    reg::RegistryHiveLoad();
    EXPECT_EQ(OpenKey(reg::kHkeyCurrentUser, "Software\\Lazy", &h), kStatusSuccess);
    for (u32 i = 0; i < 99; ++i)
    {
        u32 got = 0;
        EXPECT_EQ(QueryDword(h, ("L" + std::to_string(i)).c_str(), &got), kStatusSuccess);
        EXPECT_EQ(got, 19000u + i);
    }
    // Without a writer each change is saved at once, as before.
    const u32 before = g_replace_calls.load();
    EXPECT_EQ(SetDword(h, "L0", 1), kStatusSuccess);
    EXPECT_EQ(g_replace_calls.load(), before + 1u);
    EXPECT_EQ(CloseKey(h), kStatusSuccess);
}

} // namespace

int main()
{
    TestLazyWriter();
    TestGrowthBeyond32AndHiveRoundTrip();
    TestPerSpawnTreeValueQuota();
    TestGlobalExhaustionAndOom();
    TestKeyQuotaAndCapGatePreserved();
    TestThreadedGrowthAndLockOrder();
    TestDurableValueOwnerQuotaPersistsAcrossReload();
    return duetos_host_test::finish_main("registry_sidecar_growth_w4");
}
