#pragma once

// In-memory world for host tests that link the REAL kernel/fs/installer.cpp
// and kernel/fs/boot_slot.cpp: fake block devices that count every write, a
// GPT layer that turns a written table into partition views, and FAT32 volumes
// that are a path -> bytes map. Nothing here knows the install rules; a test
// sets the world up, calls Install* and looks at the writes and files left.
//
// Include from exactly one TU per test executable (it defines the kernel
// symbols installer.cpp links against).

#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "boot_slot_spinlock_shim.h"
#include "core/boot_cmdline.h"
#include "diag/runtime_checker.h"
#include "drivers/storage/block.h"
#include "drivers/storage/owned_write_registry.h"
#include "fs/boot_slot.h"
#include "fs/duetfs.h"
#include "fs/duetfs/include/duetfs.h"
#include "fs/exfat.h"
#include "fs/fat32.h"
#include "fs/fat32_internal.h"
#include "fs/gpt.h"
#include "fs/installer.h"
#include "fs/mount.h"
#include "fs/ramfs.h"
#include "fs/system_volume.h"
#include "log/klog.h"
#include "sched/sched.h"
#include "security/auth.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace world
{
using duetos::i32;
using duetos::i64;
using duetos::u32;
using duetos::u64;
using duetos::u8;

struct Dev
{
    std::string name;
    u64 sectors = 0;
    u32 sector_size = 512;
    bool writable = true;
    bool alive = true;
    bool ram = false;
    bool has_data = false; // LBA 0 is not all zero
    u64 data_byte = ~0ull; // the one other byte that is not zero
    std::string iso_id;    // volume id of an ISO image written to the disk, "" = none
    u32 gen = 0;
    bool partition = false;
    u32 parent = 0;
    u64 first = 0;
    u32 writes = 0;       // every write that reached this device or a partition of it
    u64 bad_byte = ~0ull; // reads that cover this byte offset fail
};

struct Vol
{
    duetos::fs::fat32::Volume v{};
    bool live = false;
    std::set<std::string> dirs;
    std::map<std::string, std::vector<u8>> files;
};

struct World
{
    std::vector<Dev> devs;
    std::vector<Vol> vols;
    std::vector<duetos::fs::MountEntry> mounts;
    std::vector<duetos::fs::gpt::Disk> tables; // GPT records of disks that carry one
    std::vector<u32> gpt_views;                // views of the last probed table, in table order
    std::vector<u8> kernel;                    // the build-embedded kernel ELF ("" = embed OFF)
    std::vector<u8> loader;                    // the build-embedded BOOTX64.EFI
    duetos::core::AuthSessionSnapshot session{true, duetos::core::AuthRole::Admin, duetos::core::AuthChannel::Local, 7};
    duetos::core::AuthChannel line = duetos::core::AuthChannel::Local;
    // What GRUB passed; the ISO's menu by default.
    std::string cmdline = "boot=desktop install-media=1";
    std::string flaky; // appends to and reads of paths that start like this fail this many times
    u32 flaky_appends = 0;
    u32 flaky_reads = 0;
    u32 system_volume = ~0u; // index into vols, ~0u = none selected
    u32 esp_volume = ~0u;    // likewise
    u32 grants = 0;          // install grants taken
    bool gpt_write_fails = false;
    duetos::drivers::storage::OwnedWriteRegistry owned; // the real one, driven as block.cpp does
    // What another storage pass did while the install waited for its turn.
    void (*before_storage_pass)() = nullptr;
    u32 appends = 0;
    u64 ticks = 0;         // the scheduler clock, 100 Hz
    u64 ticks_per_kib = 0; // what moving 1 KiB of file data costs
    // The disk never takes this file (created or replaced).
    std::string refused;
    std::vector<duetos::fs::gpt::PartitionSpec> written_specs; // of the last table written
    bool umount_fails = false;
    bool deletes_fail = false;          // the disk takes no more changes to a directory
    std::string mount_refused;          // VfsMountPinned fails for this point
    std::string hidden_by_error;        // reading the directory entry of this file fails ...
    std::string hidden_once;            // ... as soon as this one exists
    bool duetfs_sentinel_fails = false; // writes to a DuetFS file fail
    bool duetfs_formatted = false;
    bool duetfs_sentinel = false; // /etc/installed exists
    // File data the disk still takes; every file write fails once it is used up.
    u64 file_bytes_left = ~0ull;
};

inline World g;

inline void Reset()
{
    g = World{};
    g.vols.resize(8);
    g.kernel.resize(300 * 1024);
    for (std::size_t i = 0; i < g.kernel.size(); ++i)
        g.kernel[i] = static_cast<u8>(i * 7 + (i >> 9));
    g.loader.assign(5000, 0x4D);
}

// Never reused, across Reset() too: block.cpp hands out a slot's generations once
// per boot, and installer.cpp keeps some for that long.
inline u32 NextGeneration()
{
    static u32 last = 0;
    return last += 16; // room for a test to count a few reattaches
}

inline u32 AddDisk(const char* name, u64 bytes, u32 sector_size = 512)
{
    Dev d;
    d.gen = NextGeneration();
    d.name = name;
    d.sector_size = sector_size;
    d.sectors = bytes / sector_size;
    g.devs.push_back(d);
    return static_cast<u32>(g.devs.size() - 1);
}

inline u32 AddPartition(u32 parent, u64 first, u64 count)
{
    Dev d;
    d.gen = NextGeneration();
    d.name = g.devs[parent].name + "p" + std::to_string(g.devs.size());
    d.sectors = count;
    d.partition = true;
    d.parent = parent;
    d.first = first;
    g.devs.push_back(d);
    return static_cast<u32>(g.devs.size() - 1);
}

inline void Write(u32 h, u32 n = 1)
{
    g.devs[h].writes += n;
    if (g.devs[h].partition)
        g.devs[g.devs[h].parent].writes += n;
}

inline u32 AddVolume(u32 handle)
{
    for (u32 i = 0; i < g.vols.size(); ++i)
    {
        if (g.vols[i].live)
            continue;
        g.vols[i] = Vol{};
        g.vols[i].live = true;
        g.vols[i].dirs.insert("/");
        g.vols[i].v.block_handle = handle;
        g.vols[i].v.block_generation = g.devs[handle].gen;
        g.vols[i].v.mount_incarnation = 100 + i;
        g.vols[i].v.bytes_per_sector = 512;
        g.vols[i].v.sectors_per_cluster = 8;
        return i;
    }
    return ~0u;
}

inline void AddMount(const char* point, duetos::fs::FsType type, u32 key)
{
    duetos::fs::MountEntry e{};
    std::snprintf(e.mount_point, sizeof(e.mount_point), "%s", point);
    e.fs_type = type;
    e.block_handle = key;
    static u32 seq = 0; // never reused, as in fs/mount.cpp
    e.mount_seq = ++seq;
    e.in_use = true;
    g.mounts.push_back(e);
}

// One transfer that the disk drops, as USB sticks do.
inline bool Dropped(const char* path, u32& budget)
{
    if (budget == 0 || g.flaky.empty() || std::strncmp(path, g.flaky.c_str(), g.flaky.size()) != 0)
        return false;
    --budget;
    return true;
}

// False when the disk has stopped taking file data.
inline bool TakesFileData(u64 len)
{
    if (len > g.file_bytes_left)
    {
        g.file_bytes_left = 0;
        return false;
    }
    g.file_bytes_left -= len;
    return true;
}

inline Vol* Of(const duetos::fs::fat32::Volume* v)
{
    for (Vol& x : g.vols)
        if (&x.v == v && x.live)
            return &x;
    return nullptr;
}

inline bool HasFile(u32 vol, const char* path, const std::vector<u8>& want)
{
    const auto it = g.vols[vol].files.find(path);
    return it != g.vols[vol].files.end() && it->second == want;
}

inline bool ParentExists(const Vol& vol, const std::string& path)
{
    const std::size_t slash = path.rfind('/');
    return vol.dirs.count(slash == 0 ? "/" : path.substr(0, slash)) != 0;
}
} // namespace world

namespace duetos::util
{
void SatLogClamp(const char*, u64, u64, void*) {}
} // namespace duetos::util

namespace duetos::arch
{
void SerialWrite(const char*) {}
} // namespace duetos::arch

namespace duetos::core
{
[[noreturn]] void Panic(const char* sub, const char* msg)
{
    std::fprintf(stderr, "Panic(%s): %s\n", sub, msg);
    std::abort();
}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
u64 RandomU64()
{
    static u64 s = 0x9E3779B97F4A7C15ULL;
    s = s * 6364136223846793005ULL + 1442695040888963407ULL;
    return s;
}
const char* FindBootCmdline(duetos::uptr)
{
    return world::g.cmdline.empty() ? nullptr : world::g.cmdline.c_str();
}
bool CmdlineMatches(const char* cmdline, const char* key, const char* want)
{
    return cmdline != nullptr &&
           (" " + std::string(cmdline) + " ").find(" " + std::string(key) + "=" + want + " ") != std::string::npos;
}
AuthSessionSnapshot AuthCurrentSession()
{
    return world::g.session;
}
AuthChannel AuthTaskChannelOr(u64, AuthChannel)
{
    return world::g.line;
}
BootSectorInstallWindow::BootSectorInstallWindow(u32 handle) : m_handle(handle), m_locked(false) {}
BootSectorInstallWindow::~BootSectorInstallWindow()
{
    (void)m_handle;
    (void)m_locked;
}
} // namespace duetos::core

namespace duetos::sched
{
u64 CurrentTaskId()
{
    return 42;
}
u64 SchedNowTicks()
{
    return world::g.ticks;
}
} // namespace duetos::sched

namespace duetos::drivers::storage
{
u32 BlockDeviceCount()
{
    return static_cast<u32>(world::g.devs.size());
}
bool BlockDeviceIsAlive(u32 h)
{
    return h < world::g.devs.size() && world::g.devs[h].alive;
}
u32 BlockDeviceGeneration(u32 h)
{
    return h < world::g.devs.size() ? world::g.devs[h].gen : 0u;
}
const char* BlockDeviceName(u32 h)
{
    return h < world::g.devs.size() ? world::g.devs[h].name.c_str() : "";
}
u32 BlockDeviceSectorSize(u32 h)
{
    return h < world::g.devs.size() ? world::g.devs[h].sector_size : 0u;
}
u64 BlockDeviceSectorCount(u32 h)
{
    return h < world::g.devs.size() ? world::g.devs[h].sectors : 0u;
}
bool BlockDeviceIsWritable(u32 h)
{
    return h < world::g.devs.size() && world::g.devs[h].writable;
}
bool BlockDeviceIsRamBacked(u32 h)
{
    return h < world::g.devs.size() && world::g.devs[h].ram;
}
bool BlockDeviceIsPartition(u32 h)
{
    return h < world::g.devs.size() && world::g.devs[h].partition;
}
bool BlockDevicePartitionOf(u32 h, u32* parent, u64* first)
{
    if (!BlockDeviceIsPartition(h))
        return false;
    *parent = world::g.devs[h].parent;
    *first = world::g.devs[h].first;
    return true;
}
i32 BlockDeviceReadForGeneration(u32 h, u32 gen, u64 lba, u32 count, void* buf)
{
    if (!BlockDeviceIsAlive(h) || BlockDeviceGeneration(h) != gen)
        return -1;
    const u64 from = lba * world::g.devs[h].sector_size;
    const u64 bytes = static_cast<u64>(count) * world::g.devs[h].sector_size;
    if (world::g.devs[h].bad_byte >= from && world::g.devs[h].bad_byte - from < bytes)
        return -1;
    std::memset(buf, 0, static_cast<std::size_t>(bytes));
    if (lba == 0 && world::g.devs[h].has_data)
        static_cast<u8*>(buf)[510] = 0x55;
    const u64 data = world::g.devs[h].data_byte;
    if (data >= from && data - from < bytes)
        static_cast<u8*>(buf)[data - from] = 0x5F;
    const std::string& id = world::g.devs[h].iso_id;
    if (!id.empty() && lba * world::g.devs[h].sector_size == 32768)
    {
        // ISO 9660 primary volume descriptor: type 1, "CD001", version 1, volume id at 40.
        u8* pvd = static_cast<u8*>(buf);
        const u8 magic[7] = {1, 'C', 'D', '0', '0', '1', 1};
        std::memcpy(pvd, magic, sizeof(magic));
        std::memset(pvd + 40, ' ', 32);
        std::memcpy(pvd + 40, id.data(), id.size());
    }
    return 0;
}
bool BlockDeviceUnregister(u32 h)
{
    world::g.devs[h].alive = false;
    (void)world::g.owned.InvalidateHandle(h);
    return true;
}
bool BlockDeviceUnregisterForGeneration(u32 h, u32 gen)
{
    return world::g.devs[h].gen == gen && BlockDeviceUnregister(h);
}
u64 BlockOwnedRegionSnapshot()
{
    return world::g.owned.next_serial;
}
void BlockOwnedRegionRollback(u64 snapshot, u32 handle)
{
    world::g.owned.Rollback(snapshot, handle);
}
bool BlockOwnedRegionAddForGeneration(u32 h, u32 gen, u64 first, u64 count, const char* tag)
{
    if (!BlockDeviceIsAlive(h) || BlockDeviceGeneration(h) != gen || !world::g.owned.Add(h, first, count, tag))
        return false;
    const world::Dev& d = world::g.devs[h];
    return !d.partition || world::g.owned.Add(d.parent, d.first + first, count, tag);
}
BlockInstallGrant::BlockInstallGrant(u32 h, u32 gen) : m_handle(h), m_generation(gen), m_held(true)
{
    ++world::g.grants;
}
BlockInstallGrant::~BlockInstallGrant()
{
    (void)m_handle;
    (void)m_generation;
    (void)m_owner_task;
}
} // namespace duetos::drivers::storage

namespace duetos::fs
{
SystemVolumeStoragePassScope::SystemVolumeStoragePassScope()
{
    if (world::g.before_storage_pass != nullptr)
        world::g.before_storage_pass();
}
SystemVolumeStoragePassScope::~SystemVolumeStoragePassScope() = default;
// The system volume's record first, then the ESP's, as system_volume.cpp does.
bool SystemVolumeRecordInstallPinned(const fat32::Volume* esp, u32, u32, u64, const fat32::Volume* system, u32, u32,
                                     u64)
{
    if (system != nullptr)
    {
        if (!world::TakesFileData(64))
            return false;
        world::Of(system)->files["/SYSVOL.DAT"].assign(64, 1);
    }
    if (world::g.refused == "/SYSVOL.DAT" || !world::TakesFileData(64))
        return false;
    world::Of(esp)->files["/SYSVOL.DAT"].assign(64, 1);
    return true;
}
const u8* RamfsBootX64EfiBytes()
{
    return world::g.loader.empty() ? nullptr : world::g.loader.data();
}
u64 RamfsBootX64EfiSize()
{
    return world::g.loader.size();
}
const u8* RamfsKernelElfBytes()
{
    return world::g.kernel.empty() ? nullptr : world::g.kernel.data();
}
u64 RamfsKernelElfSize()
{
    return world::g.kernel.size();
}
MountId VfsMountPinned(const char* point, FsType type, u32 key, u32, u64)
{
    if (world::g.mount_refused == point)
        return kInvalidMountId;
    for (const MountEntry& e : world::g.mounts)
        if (e.in_use && std::strcmp(e.mount_point, point) == 0)
            return kInvalidMountId; // one mount per point, as fs/mount.cpp
    world::AddMount(point, type, key);
    return static_cast<MountId>(world::g.mounts.size());
}
bool VfsUmount(MountId id)
{
    if (id == 0 || id > world::g.mounts.size() || world::g.umount_fails)
        return false;
    world::g.mounts[id - 1].in_use = false;
    return true;
}
void VfsMountEnumerate(VfsMountEnumCb cb, void* cookie)
{
    for (std::size_t i = 0; i < world::g.mounts.size(); ++i)
        if (world::g.mounts[i].in_use && !cb(world::g.mounts[i], static_cast<MountId>(i + 1), cookie))
            return;
}
} // namespace duetos::fs

namespace duetos::fs::gpt
{
u32 GptDiskCount()
{
    return static_cast<u32>(world::g.tables.size());
}
const Disk* GptDisk(u32 i)
{
    // A record of a disk that is gone or was replaced is stale, as in gpt.cpp.
    return i < world::g.tables.size() && world::g.tables[i].block_generation ==
                                             drivers::storage::BlockDeviceGeneration(world::g.tables[i].block_handle)
               ? &world::g.tables[i]
               : nullptr;
}
bool GptInitDiskForGeneration(u32 h, u32 gen, u64, const u8*, const PartitionSpec* parts, u32 count)
{
    if (drivers::storage::BlockDeviceGeneration(h) != gen)
        return false;
    world::Write(h, 67);
    if (world::g.gpt_write_fails)
        return false;
    world::g.gpt_views.clear();
    world::g.written_specs.assign(parts, parts + count);
    for (u32 i = 0; i < count; ++i)
        world::g.gpt_views.push_back(
            world::AddPartition(h, parts[i].first_lba, parts[i].last_lba - parts[i].first_lba + 1));
    return true;
}
// Keeps the record, as gpt.cpp does: it outlives a rolled-back install, since
// only the partition views go and the disk's generation stays.
bool GptProbeForGeneration(u32 h, u32 gen, u32* out)
{
    Disk table{};
    table.block_handle = h;
    table.block_generation = gen;
    table.partition_count = static_cast<u32>(world::g.written_specs.size());
    for (u32 i = 0; i < table.partition_count; ++i)
        std::memcpy(table.partitions[i].type_guid, world::g.written_specs[i].type_guid, kGuidBytes);
    for (u32 i = 0; i < world::g.tables.size(); ++i)
    {
        if (world::g.tables[i].block_handle == h)
        {
            world::g.tables[i] = table;
            *out = i;
            return true;
        }
    }
    world::g.tables.push_back(table);
    *out = static_cast<u32>(world::g.tables.size() - 1);
    return true;
}
bool GptPartitionBlockHandle(u32, u32 part, u32* out, u32* gen)
{
    if (part >= world::g.gpt_views.size())
        return false;
    *out = world::g.gpt_views[part];
    if (gen != nullptr)
        *gen = world::g.devs[*out].gen;
    return true;
}
} // namespace duetos::fs::gpt

namespace duetos::fs::exfat
{
const Volume* ExfatVolumeByIndex(u32)
{
    return nullptr;
}
} // namespace duetos::fs::exfat

namespace duetos::fs::duetfs
{
Device MakeBlockHandleDeviceForGeneration(u32 h, u32 gen)
{
    Device d{};
    if (drivers::storage::BlockDeviceGeneration(h) != gen)
        return d;
    d.block_count = static_cast<u32>(world::g.devs[h].sectors / 8);
    d.read = [](void*, u32, u8*) -> i32 { return 0; };
    d.write = [](void*, u32, const u8*) -> i32 { return 0; };
    return d;
}
extern "C"
{
    u32 duetfs_forget_mounts(void)
    {
        return 0;
    }
    u32 duetfs_probe(const Device*)
    {
        return world::g.duetfs_formatted ? 1 : 0;
    }
    u32 duetfs_mkfs(const Device*)
    {
        world::g.duetfs_formatted = true;
        return kStatusOk;
    }
    u32 duetfs_lookup(const Device*, const u8*, usize, LookupResult*)
    {
        return kStatusNotFound;
    }
    u32 duetfs_create_path(const Device*, const u8* path, usize, u32, u32* node)
    {
        if (std::strcmp(reinterpret_cast<const char*>(path), "/etc/installed") == 0)
            world::g.duetfs_sentinel = true;
        *node = 1;
        return kStatusOk;
    }
    u32 duetfs_unlink_path(const Device*, const u8* path, usize)
    {
        if (world::g.deletes_fail || std::strcmp(reinterpret_cast<const char*>(path), "/etc/installed") != 0 ||
            !world::g.duetfs_sentinel)
            return kStatusNotFound;
        world::g.duetfs_sentinel = false;
        return kStatusOk;
    }
    u32 duetfs_write_at(const Device*, u32, u32, const void*, usize len, usize* written)
    {
        *written = world::g.duetfs_sentinel_fails ? 0 : len;
        return kStatusOk;
    }
}
} // namespace duetos::fs::duetfs

namespace duetos::fs::fat32
{
Fat32PinnedVolumeGuard::Fat32PinnedVolumeGuard(const Volume* v, u32 h, u32, u64)
    : m_slot(0), m_owns(false), m_valid(world::Of(v) != nullptr && v->block_handle == h)
{
}
Fat32PinnedVolumeGuard::~Fat32PinnedVolumeGuard()
{
    (void)m_slot;
    (void)m_owns;
}
bool Fat32FormatForGeneration(u32 h, u32, u64, Fat32FormatProgressFn progress, void* ctx)
{
    world::Write(h, 100);
    for (u64 done = 1; progress != nullptr && done <= 100; ++done)
        progress(ctx, done * 512, 100 * 512);
    return true;
}
bool Fat32ProbeForGeneration(u32 h, u32, u32* out, u64* inc)
{
    const u32 i = world::AddVolume(h);
    if (i == ~0u)
        return false;
    *out = i;
    *inc = world::g.vols[i].v.mount_incarnation;
    return true;
}
bool Fat32ForgetVolume(u32 h)
{
    for (world::Vol& x : world::g.vols)
        if (x.live && x.v.block_handle == h)
            x.live = false;
    return true;
}
bool Fat32ForgetVolumeForGeneration(u32 h, u32)
{
    return Fat32ForgetVolume(h);
}
u32 Fat32VolumeCount()
{
    u32 n = 0;
    for (u32 i = 0; i < world::g.vols.size(); ++i)
        if (world::g.vols[i].live)
            n = i + 1;
    return n;
}
const Volume* Fat32Volume(u32 i)
{
    return i < world::g.vols.size() && world::g.vols[i].live ? &world::g.vols[i].v : nullptr;
}
const Volume* Fat32SystemVolume()
{
    return Fat32Volume(world::g.system_volume);
}
const Volume* Fat32EspVolume()
{
    return Fat32Volume(world::g.esp_volume);
}
bool Fat32VolumeIsReadOnly(const Volume*)
{
    return false;
}
bool Fat32BeginBestEffortForVolume(const Volume*, u64)
{
    return true;
}
void Fat32EndBestEffortForVolume(const Volume*) {}
bool Fat32Sync(const Volume*)
{
    return true;
}
bool Fat32LookupPath(const Volume* v, const char* path, DirEntry* out)
{
    world::Vol* x = world::Of(v);
    if (x == nullptr)
        return false;
    *out = DirEntry{};
    std::snprintf(out->name, sizeof(out->name), "%s", path);
    if (x->dirs.count(path) != 0)
    {
        out->attributes = 0x10;
        return true;
    }
    const auto it = x->files.find(path);
    if (it == x->files.end() || (world::g.hidden_by_error == path && x->files.count(world::g.hidden_once) != 0))
        return false;
    out->size_bytes = static_cast<u32>(it->second.size());
    return true;
}
bool Fat32MkdirAtPath(const Volume* v, const char* path)
{
    world::Vol* x = world::Of(v);
    if (x == nullptr || !world::ParentExists(*x, path) || !x->dirs.insert(path).second)
        return false;
    world::Write(v->block_handle);
    return true;
}
bool Fat32DeleteAtPath(const Volume* v, const char* path)
{
    world::Vol* x = world::Of(v);
    if (x == nullptr || world::g.deletes_fail)
        return false;
    const world::Dev& dev = world::g.devs[v->block_handle];
    if (dev.partition && !world::g.devs[dev.parent].alive)
        return false; // pulled out
    return x->files.erase(path) != 0;
}
i64 Fat32ReadAt(const Volume* v, const DirEntry* e, u64 off, void* out, u64 len)
{
    world::Vol* x = world::Of(v);
    if (x == nullptr || x->files.count(e->name) == 0 || world::Dropped(e->name, world::g.flaky_reads))
        return -1;
    const std::vector<u8>& f = x->files[e->name];
    if (off >= f.size())
        return 0;
    const u64 n = len < f.size() - off ? len : f.size() - off;
    std::memcpy(out, f.data() + off, n);
    world::g.ticks += n * world::g.ticks_per_kib / 1024;
    return static_cast<i64>(n);
}
i64 Fat32ReadFile(const Volume* v, const DirEntry* e, void* out, u64 max)
{
    return Fat32ReadAt(v, e, 0, out, max);
}
i64 Fat32CreateAtPath(const Volume* v, const char* path, const void* buf, u64 len)
{
    world::Vol* x = world::Of(v);
    if (x == nullptr || !world::ParentExists(*x, path) || x->files.count(path) != 0 || world::g.refused == path ||
        !world::TakesFileData(len))
        return -1;
    const u8* b = static_cast<const u8*>(buf);
    x->files[path].assign(b, b + len);
    world::Write(v->block_handle);
    world::g.ticks += len * world::g.ticks_per_kib / 1024;
    return static_cast<i64>(len);
}
i64 Fat32AppendAtPath(const Volume* v, const char* path, const void* buf, u64 len)
{
    world::Vol* x = world::Of(v);
    if (x == nullptr || x->files.count(path) == 0 || world::Dropped(path, world::g.flaky_appends) ||
        !world::TakesFileData(len))
        return -1;
    const u8* b = static_cast<const u8*>(buf);
    x->files[path].insert(x->files[path].end(), b, b + len);
    world::Write(v->block_handle);
    ++world::g.appends;
    world::g.ticks += len * world::g.ticks_per_kib / 1024;
    return static_cast<i64>(len);
}
Fat32ReplaceStatus Fat32ReplaceAtPathPreservingOld(const Volume* v, const char* path, const char*, const void* buf,
                                                   u64 len)
{
    world::Vol* x = world::Of(v);
    if (x == nullptr || !world::ParentExists(*x, path) || world::g.refused == path || !world::TakesFileData(len))
        return Fat32ReplaceStatus::OldPreserved;
    const u8* b = static_cast<const u8*>(buf);
    x->files[path].assign(b, b + len);
    world::Write(v->block_handle);
    return Fat32ReplaceStatus::Committed;
}
} // namespace duetos::fs::fat32
