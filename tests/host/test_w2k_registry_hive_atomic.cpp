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
#include "util/crc32.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <set>
#include <string>
#include <utility>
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

// A hive frame of format `version` holding one value "T" of `type`.
std::vector<u8> TextHive(u32 version, u32 type, const std::string& data)
{
    std::string payload = "v|80000002|Software\\DuetOS|T|" + std::to_string(type) + "|";
    for (const char c : data)
    {
        char hex[3];
        std::snprintf(hex, sizeof(hex), "%02X", static_cast<unsigned>(static_cast<u8>(c)));
        payload += hex;
    }
    payload += "\n";
    std::vector<u8> file;
    const u32 crc = duetos::util::Crc32(reinterpret_cast<const u8*>(payload.data()), payload.size());
    for (const u32 v : {0x56494844u, version, static_cast<u32>(payload.size()), crc})
        for (u32 i = 0; i < 4; ++i)
            file.push_back(static_cast<u8>(v >> (8 * i)));
    file.insert(file.end(), payload.begin(), payload.end());
    return file;
}

// What "T" holds after such a hive is loaded.
std::string LoadText(u32 version, u32 type, const std::string& data)
{
    g_files.clear();
    g_files["REGISTRY.HIV"] = TextHive(version, type, data);
    reg::detail::SidecarReset();
    reg::RegistryHiveLoad();
    for (const auto& s : g_pool)
    {
        if (s.active && std::strcmp(s.name, "T") == 0)
            return std::string(reinterpret_cast<const char*>(s.data), s.size);
    }
    return "(missing)";
}

std::string Utf16(const std::u16string& text)
{
    std::string out;
    for (const char16_t c : text)
    {
        out += static_cast<char>(c & 0xFF);
        out += static_cast<char>(c >> 8);
    }
    return out;
}

#define LIT(x) std::string(x, sizeof(x) - 1)

// Which encoding version 1 text has is a judgement, so the file it was made from
// stays, under a name that nothing overwrites.
void TestLegacyFileIsKept()
{
    const std::string text = Utf16(std::u16string(u"a", 2));
    const std::vector<u8> v1 = TextHive(1, 1, text);
    const std::vector<u8> other = {'o', 'l', 'd'};
    const auto version = []() { return static_cast<u32>(g_files["REGISTRY.HIV"][4]); };

    (void)LoadText(1, 1, text);
    EXPECT_EQ(g_files.size(), 1u); // the load writes nothing
    EXPECT_TRUE(reg::RegistryHiveSave() == reg::HiveSaveResult::Saved);
    EXPECT_TRUE(g_files["REGISTRY.V1"] == v1);
    EXPECT_EQ(version(), 2u);
    EXPECT_EQ(g_files.size(), 2u);
    PlantValue(9, "Later", 1u);
    EXPECT_TRUE(reg::RegistryHiveSave() == reg::HiveSaveResult::Saved);
    EXPECT_EQ(g_files.size(), 2u);

    // The same copy from a save that was cut off is enough; another one stays.
    (void)LoadText(1, 1, text);
    g_files["REGISTRY.V1"] = v1;
    EXPECT_TRUE(reg::RegistryHiveSave() == reg::HiveSaveResult::Saved);
    EXPECT_EQ(g_files.size(), 2u);
    (void)LoadText(1, 1, text);
    g_files["REGISTRY.V1"] = other;
    g_files["REGISTRY.V1T"] = other; // torn staging copy
    EXPECT_TRUE(reg::RegistryHiveSave() == reg::HiveSaveResult::Saved);
    EXPECT_TRUE(g_files["REGISTRY.V1"] == other);
    EXPECT_TRUE(g_files["REGISTRY.V1B"] == v1);
    EXPECT_EQ(g_files.count("REGISTRY.V1T"), 0u);

    // No copy, no conversion on the disk; a later save tries again.
    (void)LoadText(1, 1, text);
    g_fail_create = {"REGISTRY.V1", "REGISTRY.V1T"};
    EXPECT_TRUE(reg::RegistryHiveSave() == reg::HiveSaveResult::Failed);
    EXPECT_TRUE(g_files["REGISTRY.HIV"] == v1);
    EXPECT_EQ(g_files.size(), 1u);
    g_fail_create.clear();
    for (const char* name : {"REGISTRY.V1", "REGISTRY.V1B", "REGISTRY.V1C", "REGISTRY.V1D"})
        g_files[name] = other;
    EXPECT_TRUE(reg::RegistryHiveSave() == reg::HiveSaveResult::Failed);
    EXPECT_TRUE(g_files["REGISTRY.HIV"] == v1);
    g_files.erase("REGISTRY.V1C");
    EXPECT_TRUE(reg::RegistryHiveSave() == reg::HiveSaveResult::Saved);
    EXPECT_TRUE(g_files["REGISTRY.V1C"] == v1);
    EXPECT_EQ(version(), 2u);

    // Recovered from REGISTRY.TMP: that is the version 1 file then.
    g_files.clear();
    g_files["REGISTRY.TMP"] = v1;
    reg::RegistryHiveLoad();
    EXPECT_TRUE(reg::RegistryHiveSave() == reg::HiveSaveResult::Saved);
    EXPECT_TRUE(g_files["REGISTRY.V1"] == v1);

    // A version 2 hive leaves no copy.
    (void)LoadText(2, 1, "x");
    PlantValue(9, "Later", 1u);
    EXPECT_TRUE(reg::RegistryHiveSave() == reg::HiveSaveResult::Saved);
    EXPECT_EQ(g_files.size(), 1u);
}

// Version 1 hives hold what the 64-bit DLLs were given: UTF-16 from W callers,
// bytes from A callers and from 32-bit programs. Version 2 holds UTF-8.
void TestTextConversion()
{
    const std::map<std::string, std::vector<u8>> files = g_files;
    // Written by a 64-bit W caller.
    EXPECT_TRUE(LoadText(1, 1, Utf16(std::u16string(u"DuetOS", 7))) == LIT("DuetOS\0"));
    EXPECT_TRUE(LoadText(1, 1, Utf16(u"DuetOS")) == "DuetOS");
    EXPECT_TRUE(LoadText(1, 2, Utf16(std::u16string(u"%TEMP%\\\u00E9", 9))) == LIT("%TEMP%\\\xC3\xA9\0"));
    EXPECT_TRUE(LoadText(1, 1, Utf16(std::u16string(u"\u041F\u0440\u0438", 4))) == LIT("\xD0\x9F\xD1\x80\xD0\xB8\0"));
    EXPECT_TRUE(LoadText(1, 1, Utf16(std::u16string(u"\u65E5\u672C", 3))) == LIT("\xE6\x97\xA5\xE6\x9C\xAC\0"));
    EXPECT_TRUE(LoadText(1, 1, Utf16(u"\u65E5\u672C")) == "\xE6\x97\xA5\xE6\x9C\xAC");
    EXPECT_TRUE(LoadText(1, 1, Utf16(std::u16string(u"\U0001F600", 3))) == LIT("\xF0\x9F\x98\x80\0"));
    EXPECT_TRUE(LoadText(1, 1, Utf16(std::u16string(u"\u4E2D", 2))) == LIT("\xE4\xB8\xAD\0")); // bytes "-N\0\0"
    // Bytes "Sb\0_\0\0": a 0 inside a character is no end of the string.
    EXPECT_TRUE(LoadText(1, 1, Utf16(std::u16string(u"\u6253\u5F00", 3))) == LIT("\xE6\x89\x93\xE5\xBC\x80\0"));
    EXPECT_TRUE(LoadText(1, 1, Utf16(std::u16string(1, u'\0'))) == LIT("\0"));
    EXPECT_TRUE(LoadText(1, 7, Utf16(std::u16string(u"ab\0c\0", 6))) == LIT("ab\0c\0\0"));
    const std::u16string lone = {u'a', u'b', u'c', u'd', char16_t{0xD800}, u'c', u'\0'};
    EXPECT_TRUE(LoadText(1, 1, Utf16(lone)) == LIT("abcd\xED\xA0\x80"
                                                   "c\0"));
    // The largest value that version 1 could hold, three bytes a unit in UTF-8.
    const std::string big = LoadText(1, 1, Utf16(std::u16string(128, u'\u65E5')));
    EXPECT_EQ(big.size(), 384u);
    // UTF-16 with words in it, and with room after the string.
    EXPECT_TRUE(LoadText(1, 1, Utf16(std::u16string(u"\u5927 1", 4))) == LIT("\xE5\xA4\xA7 1\0"));
    EXPECT_TRUE(LoadText(1, 1, Utf16(std::u16string(u"\u4F60a", 3))) == LIT("\xE4\xBD\xA0"
                                                                            "a\0"));
    EXPECT_TRUE(LoadText(1, 1, Utf16(std::u16string(u"\u3042\u3044", 3))) == LIT("\xE3\x81\x82\xE3\x81\x84\0"));
    EXPECT_TRUE(LoadText(1, 1, Utf16(std::u16string(u"\uD55C\uAE00", 3))) == LIT("\xED\x95\x9C\xEA\xB8\x80\0"));
    EXPECT_TRUE(LoadText(1, 1, Utf16(std::u16string(u"\u0391\u03B8\u03AE\u03BD\u03B1", 6))) ==
                LIT("\xCE\x91\xCE\xB8\xCE\xAE\xCE\xBD\xCE\xB1\0"));
    EXPECT_TRUE(LoadText(1, 1, Utf16(std::u16string(u"\u05E9\u05DC\u05D5\u05DD", 5))) ==
                LIT("\xD7\xA9\xD7\x9C\xD7\x95\xD7\x9D\0"));
    EXPECT_TRUE(LoadText(1, 1, Utf16(std::u16string(u"C:\\\u6587\u6863\\a", 8))) ==
                LIT("C:\\\xE6\x96\x87\xE6\xA1\xA3\\a\0"));
    EXPECT_TRUE(LoadText(1, 1, Utf16(std::u16string(u"\u6587\u6863\u6587\u4EF6\u5939", 5))) ==
                "\xE6\x96\x87\xE6\xA1\xA3\xE6\x96\x87\xE4\xBB\xB6\xE5\xA4\xB9"); // no terminator
    EXPECT_TRUE(LoadText(1, 1, Utf16(std::u16string(u"ab\0\0\0\0", 6))).substr(0, 3) == LIT("ab\0"));
    EXPECT_TRUE(LoadText(1, 7, Utf16(std::u16string(u"\u65E5\u672C\0\u4E2D\0\0", 6))) ==
                LIT("\xE6\x97\xA5\xE6\x9C\xAC\0\xE4\xB8\xAD\0\0"));
    EXPECT_TRUE(LoadText(1, 7, Utf16(std::u16string(u"\0", 2))) == LIT("\0\0"));

    // Written by an A caller or a 32-bit program: Windows-1252, which is ASCII or
    // becomes UTF-8. {stored, wanted}, REG_SZ first.
    const std::pair<std::string, std::string> single[] = {
        {LIT("DuetOS\0"), LIT("DuetOS\0")},
        {LIT("abc\0"), LIT("abc\0")},
        {LIT("a\0"), LIT("a\0")},
        {LIT("a"), LIT("a")},
        {LIT("ab"), LIT("ab")},
        {LIT("abcd"), LIT("abcd")},
        {LIT("1000"), LIT("1000")},
        {LIT("_0_0"), LIT("_0_0")},
        {LIT("A0B0C0"), LIT("A0B0C0")},
        {LIT("{5F-7E}~~"), LIT("{5F-7E}~~")},
        {LIT("\0"), LIT("\0")},
        {LIT(""), LIT("")},
        {LIT("caf\xE9\0"), LIT("caf\xC3\xA9\0")},
        {LIT("bl\xE9\0"), LIT("bl\xC3\xA9\0")},
        {LIT("abc\0\0\0\0\0"), LIT("abc\0\0\0\0\0")},
        {LIT("abcd\0\0"), LIT("abcd\0\0")},
        {LIT("C:\\Program Files\\A\0"), LIT("C:\\Program Files\\A\0")},
        {LIT("C:\\Caf\xE9\\A1"), LIT("C:\\Caf\xC3\xA9\\A1")},
        {LIT("P\xE8re\0\0"), LIT("P\xC3\xA8re\0\0")},
        {LIT("\xC9"
             "cole\0\0\0"),
         LIT("\xC3\x89"
             "cole\0\0\0")},
        {LIT("Zo\xE9"
             "a"),
         LIT("Zo\xC3\xA9"
             "a")},
        {LIT("H\xE9l\xE8ne"), LIT("H\xC3\xA9l\xC3\xA8ne")},
        {LIT("\xC9milie"), LIT("\xC3\x89milie")},
        {LIT("NUM\xC9RO"), LIT("NUM\xC3\x89RO")},
        {LIT("M\xFCller\0\0"), LIT("M\xC3\xBCller\0\0")},
        {LIT("\xD2\xB8"
             "b\0"),
         LIT("\xC3\x92\xC2\xB8"
             "b\0")}, // valid UTF-8 by chance
        {LIT("\x80\x81\0"), LIT("\xE2\x82\xAC\xC2\x81\0")},
    };
    for (const auto& [stored, wanted] : single)
        EXPECT_TRUE(LoadText(1, 1, stored) == wanted);
    const std::pair<std::string, std::string> multi[] = {
        {LIT("ab\0cd\0\0"), LIT("ab\0cd\0\0")},
        {LIT("abcd\0\0"), LIT("abcd\0\0")},
        {LIT("1000\0\0"), LIT("1000\0\0")},
        {LIT("A0B0\0\0"), LIT("A0B0\0\0")},
        {LIT("a\0bc\0\0"), LIT("a\0bc\0\0")},
        {LIT("M\xFCller\0Jon\0\0"), LIT("M\xC3\xBCller\0Jon\0\0")},
        {LIT("C:\\Donn\xE9"
             "es\0D:\\ab\0\0"),
         LIT("C:\\Donn\xC3\xA9"
             "es\0D:\\ab\0\0")},
        {LIT("Z\xFCrich\0K\xF6ln\0Graz\0\0"), LIT("Z\xC3\xBCrich\0K\xC3\xB6ln\0Graz\0\0")},
        {LIT("\0\0"), LIT("\0")}, // the same empty list in either reading
    };
    for (const auto& [stored, wanted] : multi)
        EXPECT_TRUE(LoadText(1, 7, stored) == wanted);
    // The largest byte value of version 1 at its longest in UTF-8.
    EXPECT_EQ(LoadText(1, 1, std::string(255, '\x80') + '\0').size(), 255u * 3u + 1u);
    // Other types and version 2 are never touched.
    EXPECT_TRUE(LoadText(1, 3, Utf16(u"DuetOS")) == Utf16(u"DuetOS"));
    EXPECT_TRUE(LoadText(1, 4, LIT("a\0b\0")) == LIT("a\0b\0"));
    EXPECT_TRUE(LoadText(2, 1, LIT("a\0b\0")) == LIT("a\0b\0"));
    // A version from the future is not read, and not overwritten by the load.
    EXPECT_TRUE(LoadText(3, 1, "x") == "(missing)");
    EXPECT_EQ(g_files.count("REGISTRY.HIV"), 1u);

    // The conversion happens once: the first save writes version 2, and a second
    // load leaves the converted text alone.
    const std::string once = LoadText(1, 1, Utf16(std::u16string(u"a", 2)));
    EXPECT_TRUE(once == LIT("a\0"));
    EXPECT_TRUE(reg::RegistryHiveSave() == reg::HiveSaveResult::Saved);
    EXPECT_EQ(static_cast<u32>(g_files["REGISTRY.HIV"][4]), 2u);
    reg::RegistryHiveLoad();
    EXPECT_TRUE(FileText("REGISTRY.HIV").find("|T|1|6100") != std::string::npos);
    TestLegacyFileIsKept();

    g_files = files;
    reg::RegistryHiveLoad();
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

    TestTextConversion(); // before a failed read blocks saves for good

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
