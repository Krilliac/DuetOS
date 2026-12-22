// Hosted test: what the periodic KERNEL.THK flush does to the volume
// (kernel/diag/selfthink_persist.cpp, compiled as is).
//
// The flush runs for the life of the system, so it must write only when the
// causal ring has something new, and it must never remove the file it is
// replacing before the new bytes are safely on disk.
#include "debug/probes.h"
#include "diag/selfthink_persist.h"
#include "fs/fat32.h"
#include "host_test_helper.h"
#include "log/klog.h"

#include <cstring>
#include <map>
#include <string>
#include <vector>

namespace
{
std::map<std::string, std::vector<duetos::u8>> g_files;
std::vector<duetos::diag::selfthink::CausalEntry> g_ring; // oldest first
duetos::u32 g_writes = 0;                                 // calls that change the volume
duetos::u32 g_final_deletes = 0;                          // KERNEL.THK removed on its own
duetos::u32 g_only_copy_deletes = 0;                      // KERNEL.THN removed with no KERNEL.THK
bool g_cut_replace = false;                               // the replace stops after removing KERNEL.THK
alignas(8) unsigned char g_volume_storage[sizeof(duetos::fs::fat32::Volume)] = {};

constexpr const char* kFinal = "KERNEL.THK";
constexpr const char* kStaging = "KERNEL.THN";
constexpr duetos::u64 kHeaderBytes = 16;
} // namespace

namespace duetos::fs::fat32
{
u32 Fat32VolumeCount()
{
    return 1;
}
const Volume* Fat32Volume(u32)
{
    return reinterpret_cast<const Volume*>(g_volume_storage);
}
bool Fat32LookupPath(const Volume*, const char* path, DirEntry* out)
{
    const auto it = g_files.find(path);
    if (it == g_files.end())
        return false;
    *out = DirEntry{};
    std::strncpy(out->name, path, sizeof(out->name) - 1);
    out->size_bytes = static_cast<u32>(it->second.size());
    return true;
}
i64 Fat32ReadFile(const Volume*, const DirEntry* e, void* out, u64 max)
{
    const auto& bytes = g_files.at(e->name);
    const u64 n = bytes.size() < max ? bytes.size() : max;
    std::memcpy(out, bytes.data(), n);
    return static_cast<i64>(n);
}
i64 Fat32CreateAtPath(const Volume*, const char* path, const void* buf, u64 len)
{
    ++g_writes;
    if (g_files.count(path) != 0)
        return -1;
    const auto* p = static_cast<const u8*>(buf);
    g_files[path].assign(p, p + len);
    return static_cast<i64>(len);
}
bool Fat32DeleteAtPath(const Volume*, const char* path)
{
    if (g_files.erase(path) == 0)
        return false;
    ++g_writes;
    if (std::strcmp(path, kFinal) == 0)
        ++g_final_deletes;
    if (std::strcmp(path, kStaging) == 0 && g_files.count(kFinal) == 0)
        ++g_only_copy_deletes;
    return true;
}
bool Fat32RenameAtPath(const Volume*, const char* src_path, const char* dst_path)
{
    if (g_files.count(src_path) == 0 || g_files.count(dst_path) != 0)
        return false;
    ++g_writes;
    g_files[dst_path] = g_files[src_path];
    g_files.erase(src_path);
    return true;
}
Fat32ReplaceStatus Fat32ReplaceAtPathPreservingOld(const Volume*, const char* final_path, const char* staging_path,
                                                   const void* buf, u64 len)
{
    ++g_writes;
    // The real call refuses a leftover staging file with other contents.
    if (g_files.count(staging_path) != 0)
        return Fat32ReplaceStatus::OldPreserved;
    const auto* p = static_cast<const u8*>(buf);
    if (g_cut_replace)
    {
        g_files[staging_path].assign(p, p + len);
        g_files.erase(final_path);
        return Fat32ReplaceStatus::RecoveryStaged;
    }
    g_files[final_path].assign(p, p + len);
    return Fat32ReplaceStatus::Committed;
}
} // namespace duetos::fs::fat32

namespace duetos::diag::selfthink
{
u32 CausalRingWalk(bool (*cb)(const CausalEntry& e, void* ctx), void* ctx)
{
    u32 visited = 0;
    for (auto it = g_ring.rbegin(); it != g_ring.rend(); ++it)
    {
        ++visited;
        if (!cb(*it, ctx))
            break;
    }
    return visited;
}
u64 CausalRingTotal()
{
    return g_ring.size();
}
} // namespace duetos::diag::selfthink

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
} // namespace duetos::core

namespace duetos::debug
{
void ProbeFire(ProbeId, u64, u64) {}
} // namespace duetos::debug

namespace
{

namespace persist = duetos::diag::selfthink::persist;
using duetos::diag::selfthink::CausalEntry;

void Record(duetos::u64 value)
{
    CausalEntry e{};
    e.tick = g_ring.size() + 1;
    e.value = value;
    g_ring.push_back(e);
}

// A KERNEL.THK image holding one entry with `value`.
std::vector<duetos::u8> ImageWithOneEntry(duetos::u64 value)
{
    const duetos::u32 header[4] = {persist::kPersistMagic, persist::kPersistVersion, 1, 0};
    CausalEntry e{};
    e.value = value;
    std::vector<duetos::u8> image(kHeaderBytes + sizeof(e));
    std::memcpy(image.data(), header, kHeaderBytes);
    std::memcpy(image.data() + kHeaderBytes, &e, sizeof(e));
    return image;
}

// A replace cut off between removing the old file and writing the new one
// leaves only the staging copy: the next boot reads that.
void TestInstallRecoversFromStagingCopy()
{
    g_files[kStaging] = ImageWithOneEntry(77);
    persist::Install();
    EXPECT_EQ(persist::PriorEntryCount(), 1u);
    EXPECT_TRUE(g_files.count(kFinal) == 1);
    EXPECT_TRUE(g_files.count(kStaging) == 0);
}

void TestUnchangedRingIsNotRewritten()
{
    Record(1);
    g_writes = 0;
    persist::Flush();
    EXPECT_TRUE(g_writes > 0);
    EXPECT_EQ(g_files[kFinal].size(), kHeaderBytes + sizeof(CausalEntry));

    g_writes = 0;
    persist::Flush();
    persist::Flush();
    EXPECT_EQ(g_writes, 0u);
}

void TestNewRecordIsWrittenOnceWithoutRemovingTheOldFile()
{
    Record(2);
    g_writes = 0;
    g_final_deletes = 0;
    persist::Flush();
    EXPECT_TRUE(g_writes > 0);
    EXPECT_EQ(g_final_deletes, 0u);
    EXPECT_EQ(g_files[kFinal].size(), kHeaderBytes + 2 * sizeof(CausalEntry));
    g_writes = 0;
    persist::Flush();
    EXPECT_EQ(g_writes, 0u);
}

// A staging file left behind by an interrupted replace must not stop every
// later flush.
void TestLeftoverStagingFileDoesNotWedgeTheFlush()
{
    g_files[kStaging] = ImageWithOneEntry(5);
    Record(3);
    persist::Flush();
    EXPECT_EQ(g_files[kFinal].size(), kHeaderBytes + 3 * sizeof(CausalEntry));
}

// A replace that stops after removing KERNEL.THK leaves the staging copy as
// the only one: the next flush must not remove it before new bytes are down.
void TestOnlyStagedCopyIsNotDeletedByTheNextFlush()
{
    Record(4);
    g_cut_replace = true;
    persist::Flush();
    g_cut_replace = false;
    EXPECT_TRUE(g_files.count(kFinal) == 0);
    EXPECT_TRUE(g_files.count(kStaging) == 1);

    g_only_copy_deletes = 0;
    persist::Flush();
    EXPECT_EQ(g_only_copy_deletes, 0u);
    EXPECT_EQ(g_files[kFinal].size(), kHeaderBytes + 4 * sizeof(CausalEntry));
    EXPECT_TRUE(g_files.count(kStaging) == 0);
}

} // namespace

int main()
{
    TestInstallRecoversFromStagingCopy();
    TestUnchangedRingIsNotRewritten();
    TestNewRecordIsWrittenOnceWithoutRemovingTheOldFile();
    TestLeftoverStagingFileDoesNotWedgeTheFlush();
    TestOnlyStagedCopyIsNotDeletedByTheNextFlush();
    return ::duetos_host_test::finish_main("selfthink_persist_flush");
}
