// Hosted ASan + UBSan test, lane L09 C7 (win32-subsystem:registry-volatile-no-fat,
// owner decision OD-15): with no FAT32 volume 0 the registry hive persists on
// the DuetFS system volume, and RegFlushKey fails while the registry is
// volatile. kernel/subsystems/win32/registry_hive.cpp is compiled verbatim
// with no FAT32 volume and an in-memory, fault-injecting system-volume store
// registered through RegistryHiveSetSystemStore.
//
// Before the fix every save with no FAT32 volume 0 returned NoVolume (RAM
// only) and DoFlushKey mapped NoVolume to STATUS_SUCCESS. A volume that
// mounted after load was also overwritten blind.

#ifndef DUETOS_HOST_TEST
#define DUETOS_HOST_TEST 1
#endif

#include "host_test_helper.h"

#include "drivers/storage/block.h"
#include "fs/duetfs.h"
#include "fs/duetfs/include/duetfs.h"
#include "fs/fat32.h"
#include "log/klog.h"
#include "sched/sched.h"
#include "subsystems/win32/registry.h"
#include "subsystems/win32/registry_hive_store.h"

#include <cstdlib>
#include <cstring>
#include <map>
#include <string>
#include <vector>

using namespace duetos;

namespace
{

namespace reg = duetos::subsystems::win32::registry;

// ---------------------------------------------------------------------------
// In-memory system-volume store with fault injection.
// ---------------------------------------------------------------------------
struct Disk
{
    std::map<std::string, std::vector<char>> files;
    bool fail_write = false;  // write_whole truncates, then fails (a crash mid-write)
    bool fail_rename = false; // rename fails (a crash after the unlink)
    bool available = true;    // resolver reports the volume
};

Disk g_disk;

reg::HiveFileRead DRead(void* c, const char* p, char* b, u64 cap, u64* n)
{
    auto* d = static_cast<Disk*>(c);
    const auto it = d->files.find(p);
    if (it == d->files.end())
        return reg::HiveFileRead::Missing;
    if (it->second.size() > cap)
        return reg::HiveFileRead::TooLarge;
    if (!it->second.empty())
        std::memcpy(b, it->second.data(), it->second.size());
    *n = it->second.size();
    return reg::HiveFileRead::Read;
}
reg::HiveFileProbe DProbe(void* c, const char* p)
{
    return static_cast<Disk*>(c)->files.count(p) != 0 ? reg::HiveFileProbe::File : reg::HiveFileProbe::Absent;
}
bool DWrite(void* c, const char* p, const char* b, u64 n)
{
    auto* d = static_cast<Disk*>(c);
    d->files[p].clear();
    if (d->fail_write)
        return false;
    d->files[p].assign(b, b + n);
    return true;
}
reg::HiveUnlink DUnlink(void* c, const char* p)
{
    return static_cast<Disk*>(c)->files.erase(p) != 0 ? reg::HiveUnlink::Removed : reg::HiveUnlink::Absent;
}
bool DRename(void* c, const char* f, const char* t)
{
    auto* d = static_cast<Disk*>(c);
    if (d->fail_rename || d->files.count(f) == 0 || d->files.count(t) != 0)
        return false;
    d->files[t] = d->files[f];
    d->files.erase(f);
    return true;
}
bool DSync(void*)
{
    return true;
}

reg::HiveFileOps OpsFor(Disk& d)
{
    return reg::HiveFileOps{&d, &DRead, &DProbe, &DWrite, &DUnlink, &DRename, &DSync};
}

bool Resolve(reg::HiveFileOps* out)
{
    if (!g_disk.available)
        return false;
    *out = OpsFor(g_disk);
    return true;
}

std::string Text(const Disk& d, const char* name)
{
    const auto it = d.files.find(name);
    return it == d.files.end() ? std::string() : std::string(it->second.begin(), it->second.end());
}

// ---------------------------------------------------------------------------
// Sidecar pool owned by registry.cpp in the kernel; a plain array here.
// ---------------------------------------------------------------------------
reg::detail::HiveSnapshot g_pool[reg::detail::kSidecarPoolSize];

void PlantValue(u32 slot, const char* name, u32 dword)
{
    reg::detail::HiveSnapshot s{};
    s.active = true;
    s.root = reg::kHkeyLocalMachine;
    std::strncpy(s.path, "Software\\DuetOS", sizeof(s.path) - 1);
    std::strncpy(s.name, name, sizeof(s.name) - 1);
    s.type = reg::kRegDword;
    s.size = 4;
    std::memcpy(s.data, &dword, 4);
    g_pool[slot] = s;
}

bool PoolHas(const char* name, u32 dword)
{
    for (const auto& s : g_pool)
    {
        u32 v = 0;
        std::memcpy(&v, s.data, 4);
        if (s.active && std::strcmp(s.name, name) == 0 && v == dword)
            return true;
    }
    return false;
}

void ClearPool()
{
    for (auto& s : g_pool)
        s = reg::detail::HiveSnapshot{};
}

} // namespace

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

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
[[noreturn]] void Panic(const char*, const char*)
{
    std::abort();
}
} // namespace duetos::core

namespace duetos::subsystems::win32::registry::detail
{
bool SidecarSnapshotAt(u32 idx, HiveSnapshot* out)
{
    if (idx >= kSidecarPoolSize)
    {
        *out = HiveSnapshot{};
        return false;
    }
    *out = g_pool[idx];
    return out->active;
}
bool SidecarRestoreOne(const HiveSnapshot* in)
{
    for (auto& s : g_pool)
    {
        if (!s.active)
        {
            s = *in;
            return true;
        }
    }
    return false;
}
void SidecarReset()
{
    ClearPool();
}
bool DynKeySnapshotAt(u32 idx, HiveKeySnapshot* out)
{
    *out = HiveKeySnapshot{};
    return idx < kDynKeyPoolSize;
}
bool DynKeyRestore(const HiveKeySnapshot*)
{
    return false;
}
void DynKeysReset() {}
} // namespace duetos::subsystems::win32::registry::detail

// No FAT32 volume 0 on this machine: every FAT32 entry point is unreachable
// except Fat32Volume, which reports none.
namespace duetos::fs::fat32
{
const Volume* Fat32Volume(u32)
{
    return nullptr;
}
bool Fat32LookupPath(const Volume*, const char*, DirEntry*)
{
    std::abort();
}
i64 Fat32ReadAt(const Volume*, const DirEntry*, u64, void*, u64)
{
    std::abort();
}
bool Fat32DeleteAtPath(const Volume*, const char*)
{
    std::abort();
}
Fat32ReplaceStatus Fat32ReplaceAtPathPreservingOld(const Volume*, const char*, const char*, const void*, u64)
{
    std::abort();
}
} // namespace duetos::fs::fat32

// ---------------------------------------------------------------------------
// Fake DuetFS mount table + block-device generation table for exercising the
// real RegistryHiveResolveDuetFsSystemStore and its SysVol* I/O ops (L09 r3 B4).
// ---------------------------------------------------------------------------
namespace
{

struct MockDuetMount
{
    u32 handle = 0;
    u32 generation = 0;
    bool installed = true;
    bool read_only = false;
};

std::vector<MockDuetMount> g_mock_mounts;
std::map<u32, u32> g_mock_block_gens;
u32 g_sysvol_io_calls = 0;

extern "C" i32 StubDuetBlockRead(void*, u32, u8*)
{
    return 0;
}
extern "C" i32 StubDuetBlockWrite(void*, u32, const u8*)
{
    return 0;
}

} // namespace

namespace duetos::drivers::storage
{
u32 BlockDeviceGeneration(u32 handle)
{
    const auto it = g_mock_block_gens.find(handle);
    return it == g_mock_block_gens.end() ? 0u : it->second;
}
} // namespace duetos::drivers::storage

namespace duetos::fs::duetfs
{
u32 DiskMountCount()
{
    return static_cast<u32>(g_mock_mounts.size());
}

u32 DiskMountHandle(u32 index)
{
    return index < g_mock_mounts.size() ? g_mock_mounts[index].handle : kBootHandleSentinel;
}

Device DeviceForMountHandle(u32 block_handle)
{
    for (const auto& m : g_mock_mounts)
    {
        if (m.handle == block_handle)
        {
            Device d{};
            d.cookie = reinterpret_cast<void*>(static_cast<uptr>(block_handle + 1u));
            d.block_count = 64u;
            d.read_only = m.read_only ? 1u : 0u;
            d.read = &StubDuetBlockRead;
            d.write = &StubDuetBlockWrite;
            return d;
        }
    }
    return Device{};
}

bool DiskMountFlush(u32)
{
    ++g_sysvol_io_calls;
    return true;
}

u32 DuetFsUnlinkPathTracked(const Device*, u32, const u8*, usize)
{
    ++g_sysvol_io_calls;
    return kStatusOk;
}

extern "C"
{
    u32 duetfs_lookup(const Device* dev, const u8* path, usize, LookupResult* out)
    {
        const u32 handle = static_cast<u32>(reinterpret_cast<uptr>(dev->cookie) - 1u);
        const char* p = reinterpret_cast<const char*>(path);
        if (std::strcmp(p, "/etc/installed") == 0)
        {
            for (const auto& m : g_mock_mounts)
            {
                if (m.handle == handle && m.installed)
                {
                    out->kind = kKindFile;
                    out->node_id = 1u;
                    out->size_bytes = 0u;
                    return kStatusOk;
                }
            }
            return kStatusNotFound;
        }
        ++g_sysvol_io_calls;
        out->kind = kKindFile;
        out->node_id = 2u;
        out->size_bytes = 4u;
        return kStatusOk;
    }

    u32 duetfs_read_file(const Device*, u32, u32, void* dst, usize dst_max, usize* out_copied)
    {
        ++g_sysvol_io_calls;
        const usize n = dst_max < 4u ? dst_max : 4u;
        std::memcpy(dst, "HIV0", n);
        *out_copied = n;
        return kStatusOk;
    }

    u32 duetfs_create_path(const Device*, const u8*, usize, u32, u32* out_node_id)
    {
        ++g_sysvol_io_calls;
        *out_node_id = 2u;
        return kStatusOk;
    }

    u32 duetfs_truncate(const Device*, u32, u32)
    {
        ++g_sysvol_io_calls;
        return kStatusOk;
    }

    u32 duetfs_write_at(const Device*, u32, u32, const void*, usize src_max, usize* out_written)
    {
        ++g_sysvol_io_calls;
        *out_written = src_max;
        return kStatusOk;
    }

    u32 duetfs_rename_noreplace(const Device*, const u8*, usize, const u8*, usize)
    {
        ++g_sysvol_io_calls;
        return kStatusOk;
    }
}
} // namespace duetos::fs::duetfs

namespace
{

constexpr const char kHive[] = "REGISTRY.HIV";
constexpr const char kTmp[] = "REGISTRY.TMP";

void TestReplaceProtocol()
{
    char verify[256];
    const std::vector<char> frame_new = {'N', 'E', 'W', '1'};
    const std::vector<char> frame_old = {'O', 'L', 'D', '0'};

    // (a) Promotion of the only verified copy never rewrites it: with every
    // write failing (it would truncate first), the TMP is still promoted.
    {
        Disk d;
        d.files[kTmp] = frame_new;
        d.fail_write = true;
        EXPECT_TRUE(reg::HiveReplaceViaFileOps(OpsFor(d), kHive, kTmp, frame_new.data(), frame_new.size(), verify,
                                               sizeof(verify)) == reg::HiveReplace::Committed);
        EXPECT_TRUE(d.files[kHive] == frame_new);
        EXPECT_EQ(d.files.count(kTmp), 0u);
    }
    // (b) A TMP holding different bytes may be the only durable copy: Rejected,
    // TMP and HIV untouched.
    {
        Disk d;
        d.files[kTmp] = frame_old;
        d.files[kHive] = frame_old;
        EXPECT_TRUE(reg::HiveReplaceViaFileOps(OpsFor(d), kHive, kTmp, frame_new.data(), frame_new.size(), verify,
                                               sizeof(verify)) == reg::HiveReplace::Rejected);
        EXPECT_TRUE(d.files[kTmp] == frame_old);
        EXPECT_TRUE(d.files[kHive] == frame_old);
    }
    // (c) A TMP this call created that cannot be written is removed again and
    // the old HIV is preserved.
    {
        Disk d;
        d.files[kHive] = frame_old;
        d.fail_write = true;
        EXPECT_TRUE(reg::HiveReplaceViaFileOps(OpsFor(d), kHive, kTmp, frame_new.data(), frame_new.size(), verify,
                                               sizeof(verify)) == reg::HiveReplace::OldPreserved);
        EXPECT_TRUE(d.files[kHive] == frame_old);
        EXPECT_EQ(d.files.count(kTmp), 0u);
    }
    // (d) A crash between the unlink and the rename leaves the verified TMP.
    {
        Disk d;
        d.files[kHive] = frame_old;
        d.fail_rename = true;
        EXPECT_TRUE(reg::HiveReplaceViaFileOps(OpsFor(d), kHive, kTmp, frame_new.data(), frame_new.size(), verify,
                                               sizeof(verify)) == reg::HiveReplace::RecoveryStaged);
        EXPECT_EQ(d.files.count(kHive), 0u);
        EXPECT_TRUE(d.files[kTmp] == frame_new);
    }
    // (e) A frame larger than the verify buffer is refused up front.
    {
        Disk d;
        const reg::HiveReplace r =
            reg::HiveReplaceViaFileOps(OpsFor(d), kHive, kTmp, frame_new.data(), frame_new.size(), verify, 2);
        EXPECT_TRUE(r == reg::HiveReplace::Rejected);
        EXPECT_TRUE(d.files.empty());
    }
}

// L09 r3 (B4): real RegistryHiveResolveDuetFsSystemStore must latch BOTH the
// numeric mount_handle AND BlockDeviceGeneration(handle), refusing store
// substitution and refusing every SysVol* I/O op if a replacement volume
// reuses the same numeric handle with a new generation (or detaches to gen=0).
void TestSystemStoreGenerationLatch()
{
    reg::HiveFileOps ops{};
    g_sysvol_io_calls = 0;

    // 1. Ambiguous dual installed volumes: fails closed, latches nothing.
    g_mock_mounts = {{0u, 1u, true, false}, {1u, 1u, true, false}};
    g_mock_block_gens = {{0u, 1u}, {1u, 1u}};
    EXPECT_FALSE(reg::RegistryHiveResolveDuetFsSystemStore(&ops));

    // 2. Single installed volume with detached generation (0): fails closed.
    g_mock_mounts = {{0u, 0u, true, false}};
    g_mock_block_gens = {{0u, 0u}};
    EXPECT_FALSE(reg::RegistryHiveResolveDuetFsSystemStore(&ops));

    // 3. Single installed volume (handle=0, gen=1): resolves and latches (0, 1).
    g_mock_mounts = {{0u, 1u, true, false}};
    g_mock_block_gens = {{0u, 1u}};
    EXPECT_TRUE(reg::RegistryHiveResolveDuetFsSystemStore(&ops));

    char buf[16]{};
    u64 got = 0;
    EXPECT_TRUE(ops.probe(ops.ctx, kHive) == reg::HiveFileProbe::File);
    EXPECT_TRUE(ops.read(ops.ctx, kHive, buf, sizeof(buf), &got) == reg::HiveFileRead::Read);
    EXPECT_EQ(got, 4u);
    EXPECT_TRUE(ops.write_whole(ops.ctx, kTmp, "ABCD", 4u));
    EXPECT_TRUE(ops.unlink(ops.ctx, kHive) == reg::HiveUnlink::Removed);
    EXPECT_TRUE(ops.rename(ops.ctx, kTmp, kHive));
    EXPECT_TRUE(ops.sync(ops.ctx));
    EXPECT_TRUE(g_sysvol_io_calls > 0u);

    // 4. Same numeric handle 0 replaced with a new device incarnation (gen=2):
    // resolve MUST refuse substitution AND every cached I/O callback MUST fail
    // closed without issuing any DuetFS/flush call.
    g_mock_mounts = {{0u, 2u, true, false}};
    g_mock_block_gens = {{0u, 2u}};
    EXPECT_FALSE(reg::RegistryHiveResolveDuetFsSystemStore(&ops));
    const u32 calls_before = g_sysvol_io_calls;
    EXPECT_TRUE(ops.probe(ops.ctx, kHive) == reg::HiveFileProbe::Error);
    EXPECT_TRUE(ops.read(ops.ctx, kHive, buf, sizeof(buf), &got) == reg::HiveFileRead::Unreadable);
    EXPECT_FALSE(ops.write_whole(ops.ctx, kTmp, "EFGH", 4u));
    EXPECT_TRUE(ops.unlink(ops.ctx, kHive) == reg::HiveUnlink::Failed);
    EXPECT_FALSE(ops.rename(ops.ctx, kTmp, kHive));
    EXPECT_FALSE(ops.sync(ops.ctx));
    EXPECT_EQ(g_sysvol_io_calls, calls_before);

    // 5. Different numeric handle (handle=1, gen=1): also refused.
    g_mock_mounts = {{1u, 1u, true, false}};
    g_mock_block_gens = {{1u, 1u}};
    EXPECT_FALSE(reg::RegistryHiveResolveDuetFsSystemStore(&ops));

    // 6. Original incarnation (handle=0, gen=1) still resolves and operates.
    g_mock_mounts = {{0u, 1u, true, false}};
    g_mock_block_gens = {{0u, 1u}};
    EXPECT_TRUE(reg::RegistryHiveResolveDuetFsSystemStore(&ops));
    EXPECT_TRUE(ops.sync(ops.ctx));
}

} // namespace

int main()
{
    // 0. The flush mapping DoFlushKey uses: only a durable save succeeds.
    EXPECT_FALSE(reg::HiveFlushReportsSuccess(reg::HiveSaveResult::NoVolume));
    EXPECT_FALSE(reg::HiveFlushReportsSuccess(reg::HiveSaveResult::Blocked));
    EXPECT_FALSE(reg::HiveFlushReportsSuccess(reg::HiveSaveResult::Failed));
    EXPECT_TRUE(reg::HiveFlushReportsSuccess(reg::HiveSaveResult::Saved));
    EXPECT_TRUE(reg::HiveFlushReportsSuccess(reg::HiveSaveResult::Unchanged));

    TestReplaceProtocol();
    TestSystemStoreGenerationLatch();

    // 1. No FAT32 volume 0 and no system volume: volatile, NoVolume.
    reg::RegistryHiveLoad();
    PlantValue(0, "Alpha", 0x11111111u);
    EXPECT_TRUE(reg::RegistryHiveSave() == reg::HiveSaveResult::NoVolume);

    // 2. Boot 1 of a DuetFS-only install: the system-volume store is
    // registered before load; the first save lands REGISTRY.HIV there.
    reg::RegistryHiveSetSystemStore(&Resolve);
    ClearPool();
    reg::RegistryHiveLoad(); // first boot: neither file exists
    PlantValue(0, "Alpha", 0x11111111u);
    EXPECT_TRUE(reg::RegistryHiveSave() == reg::HiveSaveResult::Saved);
    EXPECT_TRUE(reg::RegistryHiveSave() == reg::HiveSaveResult::Unchanged);
    EXPECT_TRUE(Text(g_disk, kHive).find("Alpha") != std::string::npos);
    EXPECT_EQ(g_disk.files.count(kTmp), 0u);

    // 3. Boot 2: the value comes back from the system volume.
    ClearPool();
    reg::RegistryHiveLoad();
    EXPECT_TRUE(PoolHas("Alpha", 0x11111111u));

    // 4. A crash after the unlink (rename fails): the save reports Failed,
    // the verified TMP is the recovery copy, and the next boot applies and
    // promotes it.
    PlantValue(1, "Beta", 0x22222222u);
    g_disk.fail_rename = true;
    EXPECT_TRUE(reg::RegistryHiveSave() == reg::HiveSaveResult::Failed);
    g_disk.fail_rename = false;
    EXPECT_EQ(g_disk.files.count(kHive), 0u);
    EXPECT_TRUE(Text(g_disk, kTmp).find("Beta") != std::string::npos);
    ClearPool();
    reg::RegistryHiveLoad();
    EXPECT_TRUE(PoolHas("Alpha", 0x11111111u));
    EXPECT_TRUE(PoolHas("Beta", 0x22222222u));
    EXPECT_TRUE(Text(g_disk, kHive).find("Beta") != std::string::npos);
    EXPECT_EQ(g_disk.files.count(kTmp), 0u);

    // 5. The latched system volume goes away mid-boot: NoVolume (the flush
    // fails), and nothing is written anywhere.
    const auto before = g_disk.files;
    g_disk.available = false;
    PlantValue(2, "Gamma", 0x33333333u);
    EXPECT_TRUE(reg::RegistryHiveSave() == reg::HiveSaveResult::NoVolume);
    EXPECT_FALSE(reg::HiveFlushReportsSuccess(reg::HiveSaveResult::NoVolume));
    EXPECT_TRUE(g_disk.files == before);

    // 6. Boot 3 loads with no store; a store that then appears and already
    // holds a hive is never overwritten blind: the save is Blocked.
    ClearPool();
    reg::RegistryHiveLoad(); // volatile: store unavailable
    g_disk.available = true;
    PlantValue(0, "Delta", 0x44444444u);
    EXPECT_TRUE(reg::RegistryHiveSave() == reg::HiveSaveResult::Blocked);
    EXPECT_TRUE(g_disk.files == before);

    return duetos_host_test::finish_main("registry_hive_sysvol");
}
