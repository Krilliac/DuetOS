// Deep Pass FIX-dp-sec-core-diag host regressions:
//   - db:s36:00: AuditAppend holds SystemFileWriteScope for /AUDIT.LOG mutations;
//                scope.cpp refuses audit.log staging siblings (audit.log.tmp / ~).
//   - db:s36:01: AuditAppend preserves existing /AUDIT.LOG on read error, short read,
//                or create failure, and uses bounded append fast-path when room exists.
//   - db:s10:02: FixJournalPersistFlush preserves prior KERNEL.FIX on create failure.
//   - gm:s10:01: introspect::LoadPriorDigest never holds a SpinLock across FAT32 I/O.

#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "diag/fix_journal.h"
#include "diag/fix_journal_persist.h"
#include "diag/introspect.h"
#include "drivers/storage/nvme.h"
#include "fs/fat32.h"
#include "fs/system_reserved.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "sched/sched.h"
#include "security/privilege/audit.h"
#include "security/privilege/scope.h"
#include "sync/adaptive_mutex.h"
#include "sync/spinlock.h"

#include <atomic>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <map>
#include <mutex>
#include <string>
#include <vector>

using namespace duetos;

namespace
{

std::string NormFatKey(const char* p)
{
    if (p == nullptr)
        return {};
    while (*p == '/')
        ++p;
    std::string out;
    while (*p != '\0')
    {
        out.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(*p))));
        ++p;
    }
    return out;
}

fs::fat32::Volume g_vol{};
bool g_vol_present = true;
std::map<std::string, std::vector<u8>> g_files;

bool g_fail_create = false;
bool g_fail_replace = false;
bool g_fail_read = false;
u64 g_short_read_cap = ~u64{0};

std::atomic<u32> g_spinlock_depth{0};
std::atomic<u32> g_sys_write_scope_depth{0};
u32 g_unscoped_audit_mutations = 0;
u32 g_fat_append_calls = 0;
u32 g_fat_delete_calls = 0;
u32 g_fat_replace_calls = 0;
u32 g_fat_io_under_spinlock = 0;

std::vector<diag::FixRecord> g_ring;

void ResetWorld()
{
    g_vol_present = true;
    g_files.clear();
    g_fail_create = false;
    g_fail_replace = false;
    g_fail_read = false;
    g_short_read_cap = ~u64{0};
    g_spinlock_depth.store(0);
    g_sys_write_scope_depth.store(0);
    g_unscoped_audit_mutations = 0;
    g_fat_append_calls = 0;
    g_fat_delete_calls = 0;
    g_fat_replace_calls = 0;
    g_fat_io_under_spinlock = 0;
    g_ring.clear();
}

void NoteAuditScopeCheck(const char* path)
{
    const std::string key = NormFatKey(path);
    if (key == "AUDIT.LOG" || key.rfind("AUDIT.LOG.", 0) == 0 || key.rfind("AUDIT.LOG~", 0) == 0)
    {
        if (g_sys_write_scope_depth.load() == 0)
            ++g_unscoped_audit_mutations;
    }
}

void NoteFatIoSpinCheck()
{
    if (g_spinlock_depth.load() > 0)
        ++g_fat_io_under_spinlock;
}

} // namespace

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
SerialLineGuard::SerialLineGuard() {}
SerialLineGuard::~SerialLineGuard() {}
} // namespace duetos::arch

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
} // namespace duetos::core

namespace duetos::debug
{
void ProbeFire(ProbeId, u64, u64) {}
} // namespace duetos::debug

namespace duetos::mm
{
void* KMalloc(u64 bytes)
{
    return std::malloc(static_cast<std::size_t>(bytes == 0 ? 1 : bytes));
}
void KFree(void* p)
{
    std::free(p);
}
} // namespace duetos::mm

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    g_spinlock_depth.fetch_add(1u);
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock&, IrqFlags)
{
    g_spinlock_depth.fetch_sub(1u);
}
void AdaptiveMutexLock(AdaptiveMutex&) {}
void AdaptiveMutexUnlock(AdaptiveMutex&) {}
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

namespace duetos::drivers::storage
{
bool NvmeAvailable()
{
    return false;
}
bool NvmePanicWriteFixJournal(const u8*, u64)
{
    return false;
}
} // namespace duetos::drivers::storage

namespace duetos::diag
{
void FixJournalDrainTrapPending() {}
u64 FixJournalSnapshot(FixRecord* out, u64 cap)
{
    const u64 n = (g_ring.size() < cap) ? g_ring.size() : cap;
    for (u64 i = 0; i < n; ++i)
        out[i] = g_ring[g_ring.size() - 1 - i];
    return n;
}
u64 FixJournalSnapshotPanicSafe(FixRecord* out, u64 cap)
{
    return FixJournalSnapshot(out, cap);
}
// The sink's dirty check: one interned record per ring entry, no dedup hits.
FixJournalStats FixJournalGetStats()
{
    FixJournalStats st{};
    st.records_recorded = g_ring.size();
    st.records_unique = g_ring.size();
    return st;
}
} // namespace duetos::diag

namespace duetos::fs
{
SystemFileWriteScope::SystemFileWriteScope(const fat32::Volume* volume)
    : m_volume(volume), m_slot(0), m_ownsLock(volume != nullptr)
{
    if (m_ownsLock)
        g_sys_write_scope_depth.fetch_add(1u);
}
SystemFileWriteScope::~SystemFileWriteScope()
{
    if (m_ownsLock)
        g_sys_write_scope_depth.fetch_sub(1u);
}
} // namespace duetos::fs

namespace duetos::fs::fat32
{
const Volume* Fat32Volume(u32 idx)
{
    return (idx == 0 && g_vol_present) ? &g_vol : nullptr;
}
bool Fat32LookupPath(const Volume* v, const char* path, DirEntry* out)
{
    NoteFatIoSpinCheck();
    if (v == nullptr || path == nullptr)
        return false;
    const std::string key = NormFatKey(path);
    auto it = g_files.find(key);
    if (it == g_files.end())
        return false;
    if (out != nullptr)
    {
        *out = DirEntry{};
        std::size_t n = key.size() < sizeof(out->name) - 1 ? key.size() : sizeof(out->name) - 1;
        std::memcpy(out->name, key.data(), n);
        out->name[n] = '\0';
        out->size_bytes = static_cast<u32>(it->second.size());
        out->attributes = 0x20;
    }
    return true;
}
i64 Fat32ReadAt(const Volume* v, const DirEntry* e, u64 offset, void* out, u64 len)
{
    NoteFatIoSpinCheck();
    if (v == nullptr || e == nullptr || out == nullptr)
        return -1;
    if (g_fail_read)
        return -1;
    const std::string key = NormFatKey(e->name);
    auto it = g_files.find(key);
    if (it == g_files.end())
        return -1;
    if (offset >= it->second.size())
        return 0;
    u64 avail = it->second.size() - offset;
    u64 take = (len < avail) ? len : avail;
    if (take > g_short_read_cap)
        take = g_short_read_cap;
    std::memcpy(out, it->second.data() + offset, static_cast<std::size_t>(take));
    return static_cast<i64>(take);
}
bool Fat32DeleteAtPath(const Volume* v, const char* path)
{
    NoteFatIoSpinCheck();
    NoteAuditScopeCheck(path);
    ++g_fat_delete_calls;
    if (v == nullptr || path == nullptr)
        return false;
    return g_files.erase(NormFatKey(path)) > 0;
}
i64 Fat32CreateAtPath(const Volume* v, const char* path, const void* buf, u64 len)
{
    NoteFatIoSpinCheck();
    NoteAuditScopeCheck(path);
    if (v == nullptr || path == nullptr || g_fail_create)
        return -1;
    const std::string key = NormFatKey(path);
    const auto* src = static_cast<const u8*>(buf);
    g_files[key] = std::vector<u8>(src, src + len);
    return static_cast<i64>(len);
}
i64 Fat32AppendInRoot(const Volume* v, const char* name, const void* buf, u64 len)
{
    NoteFatIoSpinCheck();
    NoteAuditScopeCheck(name);
    ++g_fat_append_calls;
    if (v == nullptr || name == nullptr || g_fail_create)
        return -1;
    const std::string key = NormFatKey(name);
    auto it = g_files.find(key);
    if (it == g_files.end() || it->second.empty())
        return -1;
    const auto* src = static_cast<const u8*>(buf);
    it->second.insert(it->second.end(), src, src + len);
    return static_cast<i64>(len);
}
bool Fat32RenameAtPath(const Volume* v, const char* src, const char* dst)
{
    NoteFatIoSpinCheck();
    if (v == nullptr || src == nullptr || dst == nullptr)
        return false;
    const std::string sk = NormFatKey(src);
    const std::string dk = NormFatKey(dst);
    auto it = g_files.find(sk);
    if (it == g_files.end())
        return false;
    g_files[dk] = std::move(it->second);
    g_files.erase(it);
    return true;
}
Fat32ReplaceStatus Fat32ReplaceAtPathPreservingOld(const Volume* v, const char* final_path, const char* staging_path,
                                                   const void* buf, u64 len)
{
    NoteFatIoSpinCheck();
    NoteAuditScopeCheck(final_path);
    NoteAuditScopeCheck(staging_path);
    ++g_fat_replace_calls;
    if (v == nullptr || final_path == nullptr || staging_path == nullptr)
        return Fat32ReplaceStatus::Invalid;
    const std::string fk = NormFatKey(final_path);
    const std::string sk = NormFatKey(staging_path);
    if (g_fail_create || g_fail_replace)
        return Fat32ReplaceStatus::OldPreserved;
    // Mirror real Fat32ReplaceAtPathPreservingOld: refuse non-matching leftover staging.
    auto sit = g_files.find(sk);
    if (sit != g_files.end())
    {
        const auto* src = static_cast<const u8*>(buf);
        if (sit->second.size() != len || (len > 0 && std::memcmp(sit->second.data(), src, len) != 0))
            return g_files.count(fk) ? Fat32ReplaceStatus::OldPreserved : Fat32ReplaceStatus::Invalid;
    }
    const auto* src = static_cast<const u8*>(buf);
    g_files[fk] = std::vector<u8>(src, src + len);
    g_files.erase(sk);
    return Fat32ReplaceStatus::Committed;
}
} // namespace duetos::fs::fat32

namespace
{

security::privilege::AuditEntry MakeAuditEntry(const char* args)
{
    return security::privilege::AuditEntry{
        .iso8601 = "2026-12-21T07:00:00Z",
        .client = "browser",
        .origin = "https://example.test",
        .tab = 1,
        .cap = "fs.write",
        .argsSummary = args,
        .ok = true,
    };
}

// db:s36:00 -- AuditAppend must hold SystemFileWriteScope; scope.cpp refuses audit.log siblings.
void TestDbS3600AuditSystemWriteScopeAndBrokerSiblings()
{
    ResetWorld();
    security::privilege::AuditAppend(MakeAuditEntry("first"));
    EXPECT_TRUE(g_files.count("AUDIT.LOG") == 1u);
    EXPECT_EQ(g_unscoped_audit_mutations, 0u);

    security::privilege::AuditAppend(MakeAuditEntry("second"));
    EXPECT_EQ(g_unscoped_audit_mutations, 0u);

    security::privilege::Roots roots{};
    roots.root[0] = "/home";
    roots.count = 1;
    char out[128] = {};
    EXPECT_FALSE(security::privilege::CanonicalizeAndContain("/home/audit.log", roots, out, sizeof(out)));
    EXPECT_FALSE(security::privilege::CanonicalizeAndContain("/home/audit.log.tmp", roots, out, sizeof(out)));
    EXPECT_FALSE(security::privilege::CanonicalizeAndContain("/home/AUDIT.LOG~", roots, out, sizeof(out)));
    EXPECT_TRUE(security::privilege::CanonicalizeAndContain("/home/notes.txt", roots, out, sizeof(out)));
}

// db:s36:01 -- AuditAppend preserves existing /AUDIT.LOG on read error, short read,
// and create failure; uses bounded append fast-path when room remains.
void TestDbS3601AuditAppendPreservesExistingOnFailure()
{
    ResetWorld();
    const std::string seed = "{\"seed\":1}\n";
    g_files["AUDIT.LOG"] = std::vector<u8>(seed.begin(), seed.end());

    // Case 1: small append uses bounded Fat32AppendInRoot without deleting /AUDIT.LOG.
    g_fat_append_calls = 0;
    g_fat_delete_calls = 0;
    security::privilege::AuditAppend(MakeAuditEntry("fast-append"));
    EXPECT_TRUE(g_fat_append_calls >= 1u);
    EXPECT_EQ(g_fat_delete_calls, 0u);
    const std::string after_fast(g_files["AUDIT.LOG"].begin(), g_files["AUDIT.LOG"].end());
    EXPECT_TRUE(after_fast.find("{\"seed\":1}\n") == 0u);
    EXPECT_TRUE(after_fast.find("fast-append") != std::string::npos);

    // Case 2: trim/rotation path (file near 256 KiB cap) + Fat32ReadAt error (-1)
    // must NOT delete or truncate the existing /AUDIT.LOG.
    std::string big(256u * 1024u - 16u, 'A');
    big.back() = '\n';
    g_files["AUDIT.LOG"] = std::vector<u8>(big.begin(), big.end());
    g_fail_read = true;
    security::privilege::AuditAppend(MakeAuditEntry("read-error-entry"));
    g_fail_read = false;
    EXPECT_TRUE(g_files.count("AUDIT.LOG") == 1u);
    EXPECT_EQ(g_files["AUDIT.LOG"].size(), big.size());
    if (g_files["AUDIT.LOG"].size() == big.size())
        EXPECT_EQ(std::memcmp(g_files["AUDIT.LOG"].data(), big.data(), big.size()), 0);

    // Case 3: trim/rotation path + short Fat32ReadAt must preserve existing /AUDIT.LOG.
    g_short_read_cap = 32;
    security::privilege::AuditAppend(MakeAuditEntry("short-read-entry"));
    g_short_read_cap = ~u64{0};
    EXPECT_TRUE(g_files.count("AUDIT.LOG") == 1u);
    EXPECT_EQ(g_files["AUDIT.LOG"].size(), big.size());
    if (g_files["AUDIT.LOG"].size() == big.size())
        EXPECT_EQ(std::memcmp(g_files["AUDIT.LOG"].data(), big.data(), big.size()), 0);

    // Case 4: trim/rotation path + create/replace failure (disk full) must preserve old /AUDIT.LOG.
    g_fail_create = true;
    security::privilege::AuditAppend(MakeAuditEntry("enospc-entry"));
    g_fail_create = false;
    EXPECT_TRUE(g_files.count("AUDIT.LOG") == 1u);
    EXPECT_EQ(g_files["AUDIT.LOG"].size(), big.size());
    if (g_files["AUDIT.LOG"].size() == big.size())
        EXPECT_EQ(std::memcmp(g_files["AUDIT.LOG"].data(), big.data(), big.size()), 0);
}

// db:s10:02 -- Failed KERNEL.FIX rewrite must preserve the prior persisted KERNEL.FIX.
void TestDbS1002FixJournalRewritePreservesPrior()
{
    ResetWorld();
    diag::FixRecord rec{};
    rec.magic = diag::kFixRecordMagic;
    rec.seq = 1;
    rec.detector = static_cast<u8>(diag::FixDetector::GapMarker);
    rec.repeat_count = 1;
    std::memcpy(rec.source_pin, "pin.boot1", 10);
    g_ring.push_back(rec);

    EXPECT_TRUE(diag::FixJournalPersistInstall());
    EXPECT_TRUE(g_files.count("KERNEL.FIX") == 1u);
    const std::vector<u8> saved_first = g_files["KERNEL.FIX"];
    EXPECT_EQ(saved_first.size(), 16u + sizeof(diag::FixRecord));

    // Add a second record and fail creation on flush. Prior KERNEL.FIX MUST survive.
    diag::FixRecord rec2 = rec;
    rec2.seq = 2;
    std::memcpy(rec2.source_pin, "pin.boot2", 10);
    g_ring.push_back(rec2);

    g_fail_create = true;
    EXPECT_FALSE(diag::FixJournalPersistFlush());
    g_fail_create = false;

    EXPECT_TRUE(g_files.count("KERNEL.FIX") == 1u);
    EXPECT_EQ(g_files["KERNEL.FIX"].size(), saved_first.size());
    EXPECT_EQ(std::memcmp(g_files["KERNEL.FIX"].data(), saved_first.data(), saved_first.size()), 0);

    // Subsequent healthy flush succeeds and updates KERNEL.FIX to 2 records.
    EXPECT_TRUE(diag::FixJournalPersistFlush());
    EXPECT_EQ(g_files["KERNEL.FIX"].size(), 16u + 2u * sizeof(diag::FixRecord));
}

// gm:s10:01 -- introspect::LoadPriorDigest must NEVER hold a SpinLock across FAT32 I/O.
void TestGmS1001IntrospectLoadPriorDigestNoSpinlockAcrossFat32()
{
    ResetWorld();
    // Build a valid KERNEL.F0 payload (16-byte header + 1 FixRecord).
    struct Header
    {
        u32 magic;
        u32 version;
        u32 count;
        u32 reserved;
    } hdr{0x4A584946u, 1u, 1u, 0u};

    diag::FixRecord rec{};
    rec.magic = diag::kFixRecordMagic;
    rec.seq = 1;
    rec.repeat_count = 3;
    rec.detector = static_cast<u8>(diag::FixDetector::GapMarker);
    std::memcpy(rec.source_pin, "prior.pin", 10);

    std::vector<u8> blob(sizeof(hdr) + sizeof(rec));
    std::memcpy(blob.data(), &hdr, sizeof(hdr));
    std::memcpy(blob.data() + sizeof(hdr), &rec, sizeof(rec));
    g_files["KERNEL.F0"] = blob;

    g_fat_io_under_spinlock = 0;
    diag::introspect::LoadPriorDigest();
    EXPECT_EQ(g_fat_io_under_spinlock, 0u);
    const auto stats = diag::introspect::GetStats();
    EXPECT_EQ(stats.prior_present, 1u);
    EXPECT_EQ(stats.prior_loaded, 1u);
}

} // namespace

int main()
{
    TestDbS3600AuditSystemWriteScopeAndBrokerSiblings();
    TestDbS3601AuditAppendPreservesExistingOnFailure();
    TestDbS1002FixJournalRewritePreservesPrior();
    TestGmS1001IntrospectLoadPriorDigestNoSpinlockAcrossFat32();
    return duetos_host_test::finish_main("dp_sec_audit_diag");
}
