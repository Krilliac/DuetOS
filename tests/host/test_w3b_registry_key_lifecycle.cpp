// Hosted ASan + UBSan test, wave-3 lane w3b-g (deep-pass findings B16, B17,
// B42, B51, B52). kernel/subsystems/win32/registry.cpp and
// registry_hive.cpp are compiled verbatim and driven through the
// SYS_REGISTRY dispatcher (DoRegistry) against an in-memory FAT32 root.
// Only the syscall surface plus RegistryHiveLoad are used, so the same file
// builds against the pre-fix sources for the RED run.
//
//   B42: deleting a key that still has subkeys orphaned them; now refused
//        with STATUS_CANNOT_DELETE.
//   B17: a handle kept the RegKey* of a deleted dynamic key; it then read
//        and wrote whatever key reused the slot. Now STATUS_KEY_DELETED.
//   B51: a built-in value with a sidecar override was enumerated twice and
//        counted twice by QueryKey.
//   B16: app-created keys (and so their values) and empty keys were lost on
//        reboot: the hive held values only and load looked up keys that do
//        not exist on a fresh boot.
//   B52: FlushKey returned success for any handle and for a failed save.
//   Create: an oversized path left orphan intermediate keys behind.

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

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <set>
#include <string>
#include <vector>

using namespace duetos;

namespace
{

namespace reg = duetos::subsystems::win32::registry;
namespace fat = duetos::fs::fat32;

constexpr u64 kStatusSuccess = 0;
constexpr u64 kStatusObjectNameNotFound = 0xC0000034u;
constexpr u64 kStatusInvalidHandle = 0xC0000008u;
constexpr u64 kStatusInsufficientResources = 0xC000009Au;
constexpr u64 kStatusCannotDelete = 0xC0000121u;
constexpr u64 kStatusKeyDeleted = 0xC000017Cu;
constexpr u64 kStatusRegistryIoFailed = 0xC000014Du;
constexpr u64 kStatusNoMoreEntries = 0x8000001Au;

core::Process g_proc{};
core::Process* g_current = nullptr;

// In-memory FAT32 root (same contract as test_w2k_registry_hive_atomic).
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
bool ProcessHasCap(const Process* process, Cap)
{
    return process != nullptr;
}
u64 RecordSandboxDenial(Cap)
{
    return 0;
}
AuthSessionSnapshot AuthCurrentSessionUser(char* out_user, u32 out_cap)
{
    if (out_user != nullptr && out_cap > 0)
        out_user[0] = '\0';
    return AuthSessionSnapshot{false, AuthRole::Guest, AuthChannel::Local, 0};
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
    return IrqFlags{};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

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
} // namespace duetos::mm

// Change-notification plumbing: linked, never reached (no watch is
// registered here).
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
    return index == 0 ? &g_vol : nullptr;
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

// EXPECT_EQ that prints both values (registry statuses are easier to read
// in hex).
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

u64 SetString(u64 handle, const char* name, const char* value)
{
    return Sys(reg::kOpSetValue, handle, Va(name), Va(value), std::strlen(value) + 1, reg::kRegSz);
}

u64 QueryDword(u64 handle, const char* name, u32* value)
{
    u64 type_size = 0;
    return Sys(reg::kOpQueryValue, handle, Va(name), Va(value), sizeof(*value), Va(&type_size));
}

u64 Flush(u64 handle)
{
    return Sys(reg::kOpFlushKey, handle);
}

// Enumerate every value name of `handle`; returns how many there are and
// how many are named `name`.
u32 EnumValues(u64 handle, const char* name, u32* name_hits)
{
    u32 n = 0;
    *name_hits = 0;
    for (u32 idx = 0; idx < 256; ++idx)
    {
        u8 buf[32 + 128] = {};
        const u64 st = Sys(reg::kOpEnumerateValue, handle, idx, Va(buf), sizeof(buf));
        if (st == kStatusNoMoreEntries)
            break;
        CHECK_EQ(st, kStatusSuccess);
        if (st != kStatusSuccess)
            break;
        ++n;
        if (std::strcmp(reinterpret_cast<const char*>(buf + 32), name) == 0)
            ++*name_hits;
    }
    return n;
}

u64 QueryValueCount(u64 handle)
{
    u64 packed[5] = {};
    CHECK_EQ(Sys(reg::kOpQueryKey, handle, Va(packed), sizeof(packed)), kStatusSuccess);
    return packed[1];
}

// B42: a key with a subkey cannot be deleted; its child stays reachable.
void TestDeleteRefusesKeyWithChildren()
{
    u64 child = 0;
    CHECK_EQ(Create(reg::kHkeyCurrentUser, "Software\\W3bTree\\Child", &child), kStatusSuccess);
    CHECK_EQ(Close(child), kStatusSuccess);

    CHECK_EQ(DeleteKey(reg::kHkeyCurrentUser, "Software\\W3bTree"), kStatusCannotDelete);
    u64 reopened = 0;
    CHECK_EQ(Open(reg::kHkeyCurrentUser, "Software\\W3bTree\\Child", &reopened), kStatusSuccess);
    CHECK_EQ(Close(reopened), kStatusSuccess);

    // Children first, then the parent: both succeed.
    CHECK_EQ(DeleteKey(reg::kHkeyCurrentUser, "Software\\W3bTree\\Child"), kStatusSuccess);
    CHECK_EQ(DeleteKey(reg::kHkeyCurrentUser, "Software\\W3bTree"), kStatusSuccess);
    u64 gone = 0;
    CHECK_EQ(Open(reg::kHkeyCurrentUser, "Software\\W3bTree", &gone), kStatusObjectNameNotFound);
}

// B17: a handle on a deleted key fails; it never reaches the key that
// reuses the freed slot.
void TestStaleHandleAfterDelete()
{
    u64 old_handle = 0;
    CHECK_EQ(Create(reg::kHkeyCurrentUser, "Software\\W3bStale", &old_handle), kStatusSuccess);
    CHECK_EQ(SetDword(old_handle, "Before", 1u), kStatusSuccess);
    CHECK_EQ(DeleteKey(reg::kHkeyCurrentUser, "Software\\W3bStale"), kStatusSuccess);

    u32 v = 0;
    CHECK_EQ(QueryDword(old_handle, "Before", &v), kStatusKeyDeleted);
    CHECK_EQ(SetDword(old_handle, "Orphan", 2u), kStatusKeyDeleted);

    // A new key takes the freed slot; the old handle must not alias it.
    u64 fresh = 0;
    CHECK_EQ(Create(reg::kHkeyCurrentUser, "Software\\W3bFresh", &fresh), kStatusSuccess);
    CHECK_EQ(SetDword(old_handle, "Alias", 3u), kStatusKeyDeleted);
    CHECK_EQ(QueryDword(fresh, "Alias", &v), kStatusObjectNameNotFound);
    u64 child = 0;
    CHECK_EQ(Create(old_handle, "Sub", &child), kStatusKeyDeleted);
    CHECK_EQ(Flush(old_handle), kStatusKeyDeleted);

    // Closing the stale handle still frees its slot.
    CHECK_EQ(Close(old_handle), kStatusSuccess);
    CHECK_EQ(Close(fresh), kStatusSuccess);
    CHECK_EQ(DeleteKey(reg::kHkeyCurrentUser, "Software\\W3bFresh"), kStatusSuccess);
}

// B51: an overridden built-in value is listed and counted once.
void TestOverrideEnumeratedOnce()
{
    u64 h = 0;
    CHECK_EQ(Open(reg::kHkeyLocalMachine, "Software\\Microsoft\\Windows NT\\CurrentVersion", &h), kStatusSuccess);
    u32 hits = 0;
    const u32 before = EnumValues(h, "ProductName", &hits);
    CHECK_EQ(hits, 1u);
    CHECK_EQ(QueryValueCount(h), static_cast<u64>(before));

    CHECK_EQ(SetString(h, "ProductName", "DuetOS Override"), kStatusSuccess);
    const u32 after = EnumValues(h, "ProductName", &hits);
    CHECK_EQ(hits, 1u);
    CHECK_EQ(after, before);
    CHECK_EQ(QueryValueCount(h), static_cast<u64>(before));
    CHECK_EQ(Close(h), kStatusSuccess);
}

// Create: an oversized path fails without leaving its parents behind.
void TestCreateIsAllOrNothing()
{
    std::string path = "Software\\W3bLong\\";
    path.append(150, 'x');
    u64 h = 0;
    CHECK_EQ(Create(reg::kHkeyCurrentUser, path.c_str(), &h), kStatusInsufficientResources);
    u64 parent = 0;
    CHECK_EQ(Open(reg::kHkeyCurrentUser, "Software\\W3bLong", &parent), kStatusObjectNameNotFound);
}

// B16: app-created keys survive a reboot -- with their values, and empty.
// "Reboot" = delete the keys in RAM (the registry then holds exactly what a
// fresh boot holds), put the saved hive back, and load it.
void TestDynamicKeysSurviveReload()
{
    u64 h = 0;
    CHECK_EQ(Create(reg::kHkeyCurrentUser, "Software\\W3bPersist", &h), kStatusSuccess);
    CHECK_EQ(SetDword(h, "Answer", 42u), kStatusSuccess);
    CHECK_EQ(Close(h), kStatusSuccess);
    u64 empty = 0;
    CHECK_EQ(Create(reg::kHkeyCurrentUser, "Software\\W3bEmpty\\Leaf", &empty), kStatusSuccess);
    CHECK_EQ(Close(empty), kStatusSuccess);
    CHECK_EQ(Flush(reg::kHkeyCurrentUser), kStatusSuccess);
    const auto saved_disk = g_files;
    EXPECT_TRUE(saved_disk.count("REGISTRY.HIV") == 1);

    CHECK_EQ(DeleteKey(reg::kHkeyCurrentUser, "Software\\W3bPersist"), kStatusSuccess);
    CHECK_EQ(DeleteKey(reg::kHkeyCurrentUser, "Software\\W3bEmpty\\Leaf"), kStatusSuccess);
    CHECK_EQ(DeleteKey(reg::kHkeyCurrentUser, "Software\\W3bEmpty"), kStatusSuccess);
    CHECK_EQ(Open(reg::kHkeyCurrentUser, "Software\\W3bPersist", &h), kStatusObjectNameNotFound);

    g_files = saved_disk;
    reg::RegistryHiveLoad();

    CHECK_EQ(Open(reg::kHkeyCurrentUser, "Software\\W3bPersist", &h), kStatusSuccess);
    u32 v = 0;
    CHECK_EQ(QueryDword(h, "Answer", &v), kStatusSuccess);
    CHECK_EQ(v, 42u);
    CHECK_EQ(Close(h), kStatusSuccess);
    CHECK_EQ(Open(reg::kHkeyCurrentUser, "Software\\W3bEmpty\\Leaf", &empty), kStatusSuccess);
    CHECK_EQ(Close(empty), kStatusSuccess);
    CHECK_EQ(Open(reg::kHkeyCurrentUser, "Software\\W3bEmpty", &empty), kStatusSuccess);
    CHECK_EQ(Close(empty), kStatusSuccess);
}

// B52: FlushKey validates its handle and reports a hive write that failed.
void TestFlushReportsStatus()
{
    CHECK_EQ(Flush(0x12345), kStatusInvalidHandle);
    CHECK_EQ(Flush(0x600 + 7), kStatusInvalidHandle); // in range, never opened

    u64 h = 0;
    CHECK_EQ(Create(reg::kHkeyCurrentUser, "Software\\W3bFlush", &h), kStatusSuccess);
    // Neither hive name can be created: the value change stands in RAM (as
    // on Windows) but the flush must not claim it reached the disk.
    g_fail_create = {"REGISTRY.TMP", "REGISTRY.HIV"};
    CHECK_EQ(SetDword(h, "Pending", 7u), kStatusSuccess);
    CHECK_EQ(Flush(h), kStatusRegistryIoFailed);
    const auto hive = g_files.find("REGISTRY.HIV");
    EXPECT_TRUE(hive != g_files.end() &&
                std::string(hive->second.begin(), hive->second.end()).find("Pending") == std::string::npos);

    // Once the disk works again the flush retries the save and succeeds.
    g_fail_create.clear();
    CHECK_EQ(Flush(h), kStatusSuccess);
    const auto saved = g_files.find("REGISTRY.HIV");
    EXPECT_TRUE(saved != g_files.end() &&
                std::string(saved->second.begin(), saved->second.end()).find("Pending") != std::string::npos);
    CHECK_EQ(Close(h), kStatusSuccess);
}

} // namespace

int main()
{
    g_proc.pid = 7;
    g_current = &g_proc;

    TestDeleteRefusesKeyWithChildren();
    TestStaleHandleAfterDelete();
    TestOverrideEnumeratedOnce();
    TestCreateIsAllOrNothing();
    TestDynamicKeysSurviveReload();
    TestFlushReportsStatus();

    return duetos_host_test::finish_main("w3b_registry_key_lifecycle");
}
