#include "diag/fix_journal_persist.h"

#include "arch/x86_64/serial.h"
#include "diag/fix_journal.h"
#include "drivers/storage/nvme.h"
#include "fs/fat32.h"
#include "log/klog.h"
#include "sched/sched.h"

/*
 * fix journal persistence — FAT32 sink implementation.
 *
 * Strategy: full rewrite per flush. The ring is bounded at
 * kFixJournalCapacity (1024) records of 128 bytes each = 128 KiB
 * max, plus a 16-byte header. Writing the whole snapshot is simple
 * and consistent (no need to track which records were dirty since
 * last flush, no append-vs-update split).
 *
 * Rotation runs only on install. Mid-boot the file is overwritten
 * in place — its size is monotonic in the ring's used slots, never
 * decreases mid-boot, and is bounded above. There's no scenario
 * where a "live cap" rotation would help.
 */

namespace duetos::diag
{

namespace
{

constinit bool g_installed = false;

// Gate for the heartbeat-cadence persist. Off until
// FixJournalPersistEnablePeriodic() runs at bringup-complete, so
// the boot self-test storm doesn't get amplified by repeated
// KERNEL.FIX rewrites. Explicit flushes (self-test, dfix, panic)
// ignore this and go straight through FixJournalPersistFlush.
constinit bool g_periodic_enabled = false;

// Snapshot scratch — kFixJournalCapacity * sizeof(FixRecord) = 128 KiB,
// way too large for a kernel stack, so it lives in .bss. The flush path
// is NOT single-threaded: the 1 Hz housekeeping tick, the shell's
// `dfix flush`, the persist self-test and install all rewrite KERNEL.FIX
// through it. g_flush_mutex serialises every user of this scratch,
// g_file_scratch and the failure back-off counters (B48).
FixRecord g_snapshot_scratch[kFixJournalCapacity] = {};

// Sleeping mutex: the holder does FAT32 I/O. Task context only. The
// panic writer (FixJournalPanicWriteToNvme) uses its own scratch and
// never takes it.
constinit sched::Mutex g_flush_mutex{};

// Holds g_flush_mutex for one scope. Before the scheduler has a current
// task nothing can race, so the caller proceeds unlocked.
struct FlushLockScope
{
    bool held = false;
    FlushLockScope()
    {
        if (sched::CurrentTask() == nullptr)
            return;
        sched::MutexLock(&g_flush_mutex);
        held = true;
    }
    ~FlushLockScope()
    {
        if (held)
            sched::MutexUnlock(&g_flush_mutex);
    }
    FlushLockScope(const FlushLockScope&) = delete;
    FlushLockScope& operator=(const FlushLockScope&) = delete;
};

// Persistent-failure back-off. Without this, an underlying FAT32
// volume that's structurally damaged (e.g. corrupt FAT chain from
// a prior boot, missing free clusters, a bad sector under the
// directory cluster) gets hammered every periodic tick — the
// boot log fills with the same "create KERNEL.FIX payload
// failed" warning indefinitely. After kMaxConsecutiveFailures
// the sink quiesces; one warning fires explaining why, and the
// periodic flush short-circuits to a no-op. Explicit flush
// callers (panic, dfix, self-test) still attempt one final
// write — the back-off is only on the autonomic flush path.
constinit u32 g_consecutive_failures = 0;
constexpr u32 kMaxConsecutiveFailures = 3;
constinit bool g_back_off_logged = false;

// Dirty-skip tracking (guarded by g_flush_mutex). The 1 Hz periodic tick
// previously rewrote KERNEL.FIX to FAT32 every second even when zero
// records had been added since the last flush, churning NVMe I/O and
// holding the FAT32 driver mutex continuously. Explicit flushes (install,
// dfix flush, self-test) set g_force_next_write so they always persist.
constinit u64 g_last_flushed_recorded = 0;
constinit u64 g_last_flushed_unique = 0;
constinit u64 g_last_flushed_audit_marks = 0;
constinit bool g_has_flushed_once = false;
constinit bool g_force_next_write = false;

// File header — 16 bytes, prepended once before the FixRecord
// concatenation. Format documented in fix_journal_persist.h.
struct FixFileHeader
{
    u32 magic;   // kFixFileMagic
    u32 version; // kFixFileVersion
    u32 record_count;
    u32 reserved; // must be zero
};
static_assert(sizeof(FixFileHeader) == 16, "FixFileHeader is part of the on-disk format");

u8 g_file_scratch[sizeof(FixFileHeader) + kFixJournalCapacity * sizeof(FixRecord)] = {};

// Build "KERNEL.F<digit>" into `out`. Caller-supplied buffer must
// hold at least 11 bytes ("KERNEL.F" + 1 digit + NUL).
void FormatRotPath(char* out, u32 idx)
{
    out[0] = 'K';
    out[1] = 'E';
    out[2] = 'R';
    out[3] = 'N';
    out[4] = 'E';
    out[5] = 'L';
    out[6] = '.';
    out[7] = 'F';
    out[8] = static_cast<char>('0' + (idx % 10));
    out[9] = '\0';
}

// Promote KERNEL.FIX -> KERNEL.F0, KERNEL.F0 -> KERNEL.F1, ...,
// dropping the oldest. Mirrors RotateLogChain in klog_persist.cpp
// but for the fix-journal chain.
void RotateChain(const fs::fat32::Volume* v)
{
    namespace fat = fs::fat32;

    char dst_path[11];
    char src_path[11];

    // Drop the oldest archive so the next rename can land.
    FormatRotPath(dst_path, kFixRotationDepth - 1);
    fat::DirEntry oldest;
    if (fat::Fat32LookupPath(v, dst_path, &oldest))
    {
        fat::Fat32DeleteAtPath(v, dst_path);
    }

    for (u32 i = kFixRotationDepth - 1; i > 0; --i)
    {
        FormatRotPath(src_path, i - 1);
        FormatRotPath(dst_path, i);
        fat::DirEntry src;
        if (fat::Fat32LookupPath(v, src_path, &src))
        {
            if (!fat::Fat32RenameAtPath(v, src_path, dst_path))
            {
                KLOG_WARN("diag/fix-journal-persist", "rotate archive promotion failed");
            }
        }
    }

    // Finally, KERNEL.FIX -> KERNEL.F0 (or orphaned KERNEL.TMP if a prior
    // crash landed between delete and rename).
    FormatRotPath(dst_path, 0);
    fat::DirEntry pre;
    if (fat::Fat32LookupPath(v, kFixJournalPath, &pre))
    {
        if (!fat::Fat32RenameAtPath(v, kFixJournalPath, dst_path))
        {
            // Live -> .F0 rotation failed; delete fallback so a
            // future boot doesn't append to a stale tail. Klog
            // the data loss so it's visible in dmesg.
            KLOG_WARN("diag/fix-journal-persist", "rotate KERNEL.FIX -> KERNEL.F0 failed; dropping");
            fat::Fat32DeleteAtPath(v, kFixJournalPath);
        }
        fat::DirEntry stale_tmp;
        if (fat::Fat32LookupPath(v, "KERNEL.TMP", &stale_tmp))
            (void)fat::Fat32DeleteAtPath(v, "KERNEL.TMP");
    }
    else if (fat::Fat32LookupPath(v, "KERNEL.TMP", &pre))
    {
        if (!fat::Fat32RenameAtPath(v, "KERNEL.TMP", dst_path))
            (void)fat::Fat32DeleteAtPath(v, "KERNEL.TMP");
    }
}

constexpr const char* kFixJournalTmpPath = "KERNEL.TMP";

// Write the current ring to KERNEL.FIX without destroying the prior
// snapshot if staging or creation fails. Returns true on success.
bool WriteRingSnapshot(const fs::fat32::Volume* v)
{
    namespace fat = fs::fat32;

    const FixJournalStats cur_stats = FixJournalGetStats();
    if (g_has_flushed_once && !g_force_next_write && cur_stats.records_recorded == g_last_flushed_recorded &&
        cur_stats.records_unique == g_last_flushed_unique && cur_stats.audit_marks == g_last_flushed_audit_marks)
    {
        return true;
    }

    // Snapshot the entire ring into the static scratch up-front so
    // the header's record_count matches what we're about to write.
    // The snapshot is most-recent-first; we want oldest-first on
    // disk so a streaming reader sees records in seq order.
    const u64 n = FixJournalSnapshot(g_snapshot_scratch, kFixJournalCapacity);

    FixFileHeader hdr = {};
    hdr.magic = kFixFileMagic;
    hdr.version = kFixFileVersion;
    hdr.record_count = static_cast<u32>(n);
    hdr.reserved = 0;

    // Build one contiguous payload before touching disk.
    auto* file = g_file_scratch;
    for (u64 i = 0; i < sizeof(hdr); ++i)
    {
        file[i] = reinterpret_cast<const u8*>(&hdr)[i];
    }
    for (u64 i = 0; i < n; ++i)
    {
        const FixRecord& rec = g_snapshot_scratch[n - 1 - i];
        const auto* src = reinterpret_cast<const u8*>(&rec);
        u8* dst = file + sizeof(hdr) + i * sizeof(FixRecord);
        for (u64 j = 0; j < sizeof(FixRecord); ++j)
        {
            dst[j] = src[j];
        }
    }

    // If KERNEL.FIX is already present and a leftover KERNEL.TMP remains from
    // an earlier CommittedStagingRetained or aborted write, clear the stale
    // staging file first so Fat32ReplaceAtPathPreservingOld can stage cleanly.
    fat::DirEntry live_e;
    fat::DirEntry tmp_e;
    if (fat::Fat32LookupPath(v, kFixJournalPath, &live_e) && fat::Fat32LookupPath(v, kFixJournalTmpPath, &tmp_e))
    {
        (void)fat::Fat32DeleteAtPath(v, kFixJournalTmpPath);
    }

    const u64 file_len = sizeof(hdr) + n * sizeof(FixRecord);
    const fat::Fat32ReplaceStatus st =
        fat::Fat32ReplaceAtPathPreservingOld(v, kFixJournalPath, kFixJournalTmpPath, file, file_len);
    if (st != fat::Fat32ReplaceStatus::Committed && st != fat::Fat32ReplaceStatus::CommittedStagingRetained)
    {
        // Only emit the WARN on the first few failures -- repeated
        // failures get swallowed once the back-off kicks in so the
        // boot log isn't flooded.
        if (g_consecutive_failures < kMaxConsecutiveFailures)
            KLOG_WARN("diag/fix-journal-persist", "replace KERNEL.FIX payload failed");
        return false;
    }
    g_last_flushed_recorded = cur_stats.records_recorded;
    g_last_flushed_unique = cur_stats.records_unique;
    g_last_flushed_audit_marks = cur_stats.audit_marks;
    g_has_flushed_once = true;
    g_force_next_write = false;
    return true;
}

} // namespace

bool FixJournalPersistInstall()
{
    namespace fat = fs::fat32;
    const fat::Volume* v = fat::Fat32Volume(0);
    if (v == nullptr)
    {
        arch::SerialWrite("[fix-journal-persist] no FAT32 volume — skipping\n");
        return false;
    }

    // Age the prior session's file into KERNEL.F0 (and shift the
    // existing archive chain back one slot each). Then write a
    // fresh KERNEL.FIX from the current ring.
    FlushLockScope lock;
    RotateChain(v);

    g_force_next_write = true;
    if (!WriteRingSnapshot(v))
    {
        return false;
    }

    g_installed = true;
    KLOG_INFO("diag/fix-journal-persist", "online — fix journal -> KERNEL.FIX");
    return true;
}

bool FixJournalPersistFlush()
{
    if (!g_installed)
    {
        return false;
    }
    namespace fat = fs::fat32;
    const fat::Volume* v = fat::Fat32Volume(0);
    if (v == nullptr)
    {
        // FAT32 disappeared. Mark uninstalled so we don't keep
        // hammering a missing volume on every tick.
        g_installed = false;
        KLOG_WARN("diag/fix-journal-persist", "FAT32 volume gone — sink offline");
        return false;
    }
    FlushLockScope lock;
    g_force_next_write = true;
    if (!WriteRingSnapshot(v))
    {
        return false;
    }
    // An explicit flush that lands re-arms the periodic sink after a
    // back-off (the contract FixJournalPersistPeriodicTick documents).
    g_consecutive_failures = 0;
    g_back_off_logged = false;
    return true;
}

void FixJournalPersistPeriodicTick()
{
    // Promote trap-context records into the ring every tick, before any
    // of the sink gates below: the drain must run whether or not the
    // KERNEL.FIX sink is online (U19 — it previously had no caller).
    FixJournalDrainTrapPending();
    if (!g_periodic_enabled)
        return;
    FlushLockScope lock;
    // Back-off: after kMaxConsecutiveFailures the volume is
    // structurally damaged (or its FAT chain is corrupted from a
    // prior boot). Stop the autonomic flush rather than fill the
    // boot log with the same warning every tick. The sink
    // re-arms on the next explicit flush attempt (panic / dfix /
    // self-test) — those callers ignore the back-off.
    if (g_consecutive_failures >= kMaxConsecutiveFailures)
    {
        if (!g_back_off_logged)
        {
            KLOG_WARN("diag/fix-journal-persist",
                      "periodic flush quiesced after consecutive failures — FAT32 volume likely damaged");
            g_back_off_logged = true;
        }
        return;
    }
    if (!g_installed)
        return;
    namespace fat = fs::fat32;
    const fat::Volume* v = fat::Fat32Volume(0);
    if (v == nullptr)
        return;
    if (WriteRingSnapshot(v))
    {
        // Successful write resets the failure window so a transient
        // FAT hiccup doesn't permanently disable the sink.
        g_consecutive_failures = 0;
        g_back_off_logged = false;
    }
    else
    {
        ++g_consecutive_failures;
    }
}

void FixJournalPersistEnablePeriodic()
{
    g_periodic_enabled = true;
}

bool FixJournalPersistInstalled()
{
    return g_installed;
}

void FixJournalPersistSelfTest()
{
    namespace fat = fs::fat32;
    using arch::SerialWrite;

    const fat::Volume* v = fat::Fat32Volume(0);
    if (v == nullptr)
    {
        SerialWrite("[fix-journal-persist] self-test SKIP: no FAT32 volume\n");
        return;
    }
    if (!g_installed)
    {
        SerialWrite("[fix-journal-persist] self-test SKIP: not installed\n");
        return;
    }

    // Force a flush so the on-disk file is current.
    FixJournalPersistFlush();

    // Look up the file and read the header back.
    fat::DirEntry e;
    if (!fat::Fat32LookupPath(v, kFixJournalPath, &e))
    {
        SerialWrite("[fix-journal-persist] self-test FAILED (no KERNEL.FIX)\n");
        return;
    }

    FixFileHeader hdr = {};
    const i64 n = fat::Fat32ReadAt(v, &e, 0, &hdr, sizeof(hdr));
    if (n < 0 || static_cast<u64>(n) != sizeof(hdr))
    {
        SerialWrite("[fix-journal-persist] self-test FAILED (header read short)\n");
        return;
    }
    if (hdr.magic != kFixFileMagic)
    {
        SerialWrite("[fix-journal-persist] self-test FAILED (bad magic)\n");
        return;
    }
    if (hdr.version != kFixFileVersion)
    {
        SerialWrite("[fix-journal-persist] self-test FAILED (bad version)\n");
        return;
    }

    // Cross-check record_count against ring snapshot.
    FixRecord scratch[8] = {};
    const u64 ring_n = FixJournalSnapshot(scratch, 8);
    // The selftest may run when the ring already holds more than 8
    // records (slice-1 selftest injects 6, plus whatever else has
    // been recorded by then). The header should reflect the ring's
    // total `records_unique`, which is what FixJournalSnapshot
    // returns up to the cap.
    if (hdr.record_count == 0 && ring_n > 0)
    {
        SerialWrite("[fix-journal-persist] self-test FAILED (header count zero, ring not empty)\n");
        return;
    }

    // Validate the file size matches: header + record_count * 128.
    const u64 expected_size = sizeof(FixFileHeader) + static_cast<u64>(hdr.record_count) * sizeof(FixRecord);
    if (e.size_bytes != expected_size)
    {
        KLOG_ERROR_2V("diag/fix-journal-persist", "self-test FAILED: size mismatch", "expected", expected_size, "got",
                      e.size_bytes);
        return;
    }

    KLOG_INFO_V("smoke", "fix_journal_persist=ok records", static_cast<u64>(hdr.record_count));
}

namespace
{

// Panic-time scratch — same shape as the FAT32 file (header +
// concatenated records), but assembled in BSS so the panic path
// doesn't allocate. Sized to hold the worst-case ring snapshot
// (1024 records * 128 B + 16 B header = 128 KiB + 16 B).
constexpr u64 kPanicScratchBytes = sizeof(FixFileHeader) + kFixJournalCapacity * sizeof(FixRecord);
u8 g_panic_scratch[kPanicScratchBytes] = {};

} // namespace

bool FixJournalPanicWriteToNvme()
{
    namespace stor = ::duetos::drivers::storage;
    if (!stor::NvmeAvailable())
    {
        ::duetos::arch::SerialWrite("[fix-journal-persist] NVMe unavailable — skipping panic write\n");
        return false;
    }

    // Lock-free snapshot — `FixJournalSnapshotPanicSafe` skips the
    // SpinLock acquire so a hard crash that trapped inside a
    // recorder (g_lock held on this CPU) doesn't self-deadlock.
    // Other CPUs are NMI-halted by the time we land here, so a
    // torn read across cores is also vanishingly rare. The reader
    // (gen-fix-report.py) validates magic per record; torn rows
    // get filtered.
    FixRecord* records = reinterpret_cast<FixRecord*>(g_panic_scratch + sizeof(FixFileHeader));
    const u64 n = FixJournalSnapshotPanicSafe(records, kFixJournalCapacity);

    // Records arrive most-recent-first from FixJournalSnapshot;
    // reverse in place so the on-disk file is oldest-first
    // (matching the FAT32 sink's order). Two-pointer swap.
    if (n > 1)
    {
        for (u64 i = 0, j = n - 1; i < j; ++i, --j)
        {
            const FixRecord tmp = records[i];
            records[i] = records[j];
            records[j] = tmp;
        }
    }

    FixFileHeader* hdr = reinterpret_cast<FixFileHeader*>(g_panic_scratch);
    hdr->magic = kFixFileMagic;
    hdr->version = kFixFileVersion;
    hdr->record_count = static_cast<u32>(n);
    hdr->reserved = 0;

    const u64 payload_bytes = sizeof(FixFileHeader) + n * sizeof(FixRecord);
    const bool ok = stor::NvmePanicWriteFixJournal(g_panic_scratch, payload_bytes);
    if (ok)
    {
        ::duetos::arch::SerialWrite("[fix-journal-persist] panic write -> NVMe ok\n");
    }
    else
    {
        ::duetos::arch::SerialWrite("[fix-journal-persist] panic write -> NVMe FAILED (partial or device error)\n");
    }
    return ok;
}

} // namespace duetos::diag
