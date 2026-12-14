// Hosted ASan + UBSan test, wave-2 lane w2k (B-B15): REGISTRY.HIV is never
// deleted before its replacement is durable. kernel/subsystems/win32/
// registry_hive.cpp is compiled verbatim against an in-memory FAT32 root
// with create-failure injection.
//
// Before the fix RegistryHiveSave deleted REGISTRY.HIV and then created the
// replacement, so a failed create (or a power cut between the two) left the
// volume with no hive at all. The fix stages the new payload at
// REGISTRY.TMP, verifies it, and only then replaces the final name; load
// recovers from REGISTRY.TMP when the final name is gone.
//
// Review follow-up: both files carry a header (magic, version, length,
// CRC-32). A torn or corrupt REGISTRY.HIV is never applied and never causes
// the verified REGISTRY.TMP to be deleted; when neither verifies both are
// kept; a read error on REGISTRY.HIV never falls back (and blocks saves);
// after RecoveryStaged with REGISTRY.HIV absent, later saves still land.

#ifndef DUETOS_HOST_TEST
#define DUETOS_HOST_TEST 1
#endif

#include "host_test_helper.h"

#include "fs/fat32.h"
#include "log/klog.h"
#include "sched/sched.h"
#include "subsystems/win32/registry.h"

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

// ---------------------------------------------------------------------------
// In-memory FAT32 root: name -> bytes, plus create-failure injection.
// ---------------------------------------------------------------------------
fat::Volume g_vol{};
std::map<std::string, std::vector<u8>> g_files;
// Every create of a name in this set fails (empty = no injection).
std::set<std::string> g_fail_create;
// Every read of a name in this set comes back one byte short (I/O error).
std::set<std::string> g_short_read;

std::string Key(const char* path)
{
    while (*path == '/')
        ++path;
    return std::string(path);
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

std::string FileText(const char* name)
{
    const auto it = g_files.find(name);
    if (it == g_files.end())
        return std::string();
    return std::string(it->second.begin(), it->second.end());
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
    for (auto& s : g_pool)
        s = HiveSnapshot{};
}
// No dynamic keys in this fixture: the key-record path is covered by
// test_w3b_registry_key_lifecycle against the real registry.cpp.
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
    u64 take = (len < it->second.size() - offset) ? len : it->second.size() - offset;
    if (g_short_read.count(it->first) != 0 && take != 0)
        --take;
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
// Same contract and step order as kernel/fs/fat32_create.cpp: stage +
// verify, delete old final, create + verify final, drop staging.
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

int main()
{
    // 1. Baseline save lands REGISTRY.HIV.
    PlantValue(0, "Alpha", 0x11111111u);
    EXPECT_TRUE(reg::RegistryHiveSave() == reg::HiveSaveResult::Saved);
    // An unchanged pool skips the write and says so.
    EXPECT_TRUE(reg::RegistryHiveSave() == reg::HiveSaveResult::Unchanged);
    const std::string v1 = FileText("REGISTRY.HIV");
    EXPECT_FALSE(v1.empty());
    EXPECT_TRUE(v1.find("Alpha") != std::string::npos);

    // 2. Every create fails: the previous hive must survive untouched.
    PlantValue(1, "Beta", 0x22222222u);
    g_fail_create = {"REGISTRY.HIV", "REGISTRY.TMP"};
    EXPECT_TRUE(reg::RegistryHiveSave() == reg::HiveSaveResult::Failed);
    EXPECT_TRUE(FileText("REGISTRY.HIV") == v1);
    EXPECT_EQ(g_files.count("REGISTRY.TMP"), 0u);

    // 2b. Only the final-name create fails (the old delete-then-create
    //     order lost the hive here). A recoverable copy of the new payload
    //     must remain.
    g_fail_create = {"REGISTRY.HIV"};
    EXPECT_TRUE(reg::RegistryHiveSave() == reg::HiveSaveResult::Failed);
    const bool hive_or_staging = g_files.count("REGISTRY.HIV") != 0 || g_files.count("REGISTRY.TMP") != 0;
    EXPECT_TRUE(hive_or_staging);
    g_fail_create.clear();

    // 3. Boot after that interrupted save: load recovers Beta from the
    //    staging copy and promotes it back to REGISTRY.HIV.
    reg::detail::SidecarReset();
    reg::RegistryHiveLoad();
    EXPECT_TRUE(PoolHas("Alpha", 0x11111111u));
    EXPECT_TRUE(PoolHas("Beta", 0x22222222u));
    EXPECT_TRUE(FileText("REGISTRY.HIV").find("Beta") != std::string::npos);
    EXPECT_EQ(g_files.count("REGISTRY.TMP"), 0u);

    // 4. A stale REGISTRY.TMP next to a live hive does not wedge later saves.
    g_files["REGISTRY.TMP"] = std::vector<u8>{'s', 't', 'a', 'l', 'e'};
    PlantValue(2, "Gamma", 0x33333333u);
    reg::RegistryHiveSave();
    EXPECT_TRUE(FileText("REGISTRY.HIV").find("Gamma") != std::string::npos);
    EXPECT_EQ(g_files.count("REGISTRY.TMP"), 0u);

    // 5. With both names present, load trusts REGISTRY.HIV and drops the
    //    staging leftover.
    g_files["REGISTRY.TMP"] = std::vector<u8>{'#', '\n'};
    reg::detail::SidecarReset();
    reg::RegistryHiveLoad();
    EXPECT_TRUE(PoolHas("Gamma", 0x33333333u));
    EXPECT_EQ(g_files.count("REGISTRY.TMP"), 0u);

    // ---- Verified frames ----------------------------------------------
    // 6. A clean save of Delta gives the reference frame.
    reg::detail::SidecarReset();
    PlantValue(0, "Delta", 0x44444444u);
    reg::RegistryHiveSave();
    const std::vector<u8> delta = g_files["REGISTRY.HIV"];
    EXPECT_TRUE(delta.size() > 16u);
    std::vector<u8> torn = delta;
    torn.resize(delta.size() / 2);
    std::vector<u8> corrupt = delta;
    corrupt[delta.size() - 3] ^= 0x01;

    // 7. Torn REGISTRY.HIV + verified REGISTRY.TMP: load applies TMP and
    //    promotes it; the verified copy is not deleted before that.
    g_files["REGISTRY.HIV"] = torn;
    g_files["REGISTRY.TMP"] = delta;
    reg::detail::SidecarReset();
    reg::RegistryHiveLoad();
    EXPECT_TRUE(PoolHas("Delta", 0x44444444u));
    EXPECT_TRUE(g_files["REGISTRY.HIV"] == delta);
    EXPECT_EQ(g_files.count("REGISTRY.TMP"), 0u);

    // 8. Corrupt (bit-flipped, right size) REGISTRY.HIV + verified TMP.
    g_files["REGISTRY.HIV"] = corrupt;
    g_files["REGISTRY.TMP"] = delta;
    reg::detail::SidecarReset();
    reg::RegistryHiveLoad();
    EXPECT_TRUE(PoolHas("Delta", 0x44444444u));
    EXPECT_TRUE(g_files["REGISTRY.HIV"] == delta);
    EXPECT_EQ(g_files.count("REGISTRY.TMP"), 0u);

    // 9. Verified HIV + corrupt TMP: HIV applied, TMP dropped.
    g_files["REGISTRY.TMP"] = corrupt;
    reg::detail::SidecarReset();
    reg::RegistryHiveLoad();
    EXPECT_TRUE(PoolHas("Delta", 0x44444444u));
    EXPECT_EQ(g_files.count("REGISTRY.TMP"), 0u);

    // 10. Neither verifies: nothing applied, both files kept byte-exact.
    g_files["REGISTRY.HIV"] = corrupt;
    g_files["REGISTRY.TMP"] = torn;
    reg::detail::SidecarReset();
    reg::RegistryHiveLoad();
    EXPECT_FALSE(PoolHas("Delta", 0x44444444u));
    EXPECT_TRUE(g_files["REGISTRY.HIV"] == corrupt);
    EXPECT_TRUE(g_files["REGISTRY.TMP"] == torn);
    // A legacy / headerless hive is not trusted either.
    g_files.erase("REGISTRY.TMP");
    g_files["REGISTRY.HIV"] = std::vector<u8>(delta.begin() + 16, delta.end());
    reg::RegistryHiveLoad();
    EXPECT_FALSE(PoolHas("Delta", 0x44444444u));

    // 11. A later save supersedes unverified files with the live pool.
    g_files["REGISTRY.HIV"] = corrupt;
    g_files["REGISTRY.TMP"] = torn;
    PlantValue(1, "Eps", 0x55555555u);
    reg::RegistryHiveSave();
    EXPECT_EQ(g_files.count("REGISTRY.TMP"), 0u);
    reg::detail::SidecarReset();
    reg::RegistryHiveLoad();
    EXPECT_TRUE(PoolHas("Eps", 0x55555555u));

    // 12. After RecoveryStaged (REGISTRY.HIV absent, verified TMP), a save
    //     with no intervening load still lands.
    g_files.erase("REGISTRY.HIV");
    g_files["REGISTRY.TMP"] = delta;
    PlantValue(2, "Zeta", 0x66666666u);
    reg::RegistryHiveSave();
    EXPECT_EQ(g_files.count("REGISTRY.TMP"), 0u);
    reg::detail::SidecarReset();
    reg::RegistryHiveLoad();
    EXPECT_TRUE(PoolHas("Zeta", 0x66666666u));
    const std::vector<u8> zeta = g_files["REGISTRY.HIV"];

    // 12b. REGISTRY.HIV missing (or corrupt) and REGISTRY.TMP unreadable at
    //      load: TMP's contents never reached the pool, so a later save must
    //      not promote TMP and then overwrite it with the pool.
    const std::vector<u8> zeta_frame = g_files["REGISTRY.HIV"];
    g_files.erase("REGISTRY.HIV");
    g_files["REGISTRY.TMP"] = zeta_frame;
    g_short_read = {"REGISTRY.TMP"};
    reg::detail::SidecarReset();
    reg::RegistryHiveLoad();
    EXPECT_FALSE(PoolHas("Zeta", 0x66666666u));
    g_short_read.clear();
    PlantValue(4, "Theta", 0x88888888u);
    reg::RegistryHiveSave();
    EXPECT_EQ(g_files.count("REGISTRY.HIV"), 0u);
    EXPECT_TRUE(g_files["REGISTRY.TMP"] == zeta_frame);
    g_files.erase("REGISTRY.TMP");
    g_files["REGISTRY.HIV"] = zeta_frame;

    // 13. A short read of a valid REGISTRY.HIV is a read error, not
    //     corruption: no fallback to TMP, nothing deleted, saves blocked.
    g_files["REGISTRY.TMP"] = delta;
    g_short_read = {"REGISTRY.HIV"};
    reg::detail::SidecarReset();
    reg::RegistryHiveLoad();
    EXPECT_FALSE(PoolHas("Delta", 0x44444444u));
    EXPECT_TRUE(g_files["REGISTRY.HIV"] == zeta);
    EXPECT_TRUE(g_files["REGISTRY.TMP"] == delta);
    g_short_read.clear();
    PlantValue(3, "Eta", 0x77777777u);
    EXPECT_TRUE(reg::RegistryHiveSave() == reg::HiveSaveResult::Blocked);
    EXPECT_TRUE(g_files["REGISTRY.HIV"] == zeta);
    EXPECT_TRUE(g_files["REGISTRY.TMP"] == delta);

    return duetos_host_test::finish_main("w2k_registry_hive_atomic");
}
