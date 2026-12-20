#include "security/seal_update_floor.h"

#include "drivers/tpm/tpm.h"
#include "drivers/tpm/tpm_baseline_store.h"
#include "drivers/tpm/tpm_nv.h"
#include "fs/fat32.h"
#include "fs/system_reserved.h"
#include "fs/system_volume.h"
#include "fs/updater.h"
#include "log/klog.h"
#include "sched/sched.h"
#include "security/seal_boot.h"
#include "security/update_floor.h"

namespace duetos::security
{

namespace
{

namespace tpm = drivers::tpm;
namespace uf = update_floor;

constexpr char kMacLabel[] = "duetos-update-floor-v1";
constexpr u32 kNvBusyAttempts = 5;
constexpr u64 kNvBusyRetryTicks = 2;
constexpr u32 kGuardAttempts = 200; // bounded wait for a concurrent apply (about 2 s at 100 Hz)

constinit bool g_registered = false;
constinit bool g_counterless = false; // no TPM: the MAC'd UPDFLOOR.DAT is the whole record
constinit bool g_busy = false;        // serialises concurrent applies; a waiter retries, then fails closed

// Same bounded retry as tpm_baseline_boot.cpp RetryNvBusy: NvBusy means the
// TPM did not execute the command, so re-issuing it is safe.
template <typename Fn> auto RetryNvBusy(Fn fn) -> decltype(fn())
{
    auto r = fn();
    for (u32 attempt = 1; attempt < kNvBusyAttempts && !r.has_value() && r.error() == tpm::TpmNvError::NvBusy;
         ++attempt)
    {
        ::duetos::sched::SchedSleepTicks(kNvBusyRetryTicks);
        r = fn();
    }
    return r;
}

i32 ReadCounter(void*, u64* out)
{
    bool proven = false;
    const auto r = RetryNvBusy(
        [&proven]
        {
            bool attempt_proven = false;
            auto a = tpm::TpmNvCounterReadAnchored(tpm::nv::kNvIndexUpdateFloorCounter, &attempt_proven);
            proven = proven || attempt_proven;
            return a;
        });
    if (r.has_value())
    {
        *out = r.value();
        return 0;
    }
    // Undefined / never written, and ReadPublic did not prove our counter: absent.
    if (tpm::TpmBaselineEpochAbsent(r.error()) && !proven)
        return 1;
    return -1;
}

bool AdvanceCounter(void*, u64* out_new)
{
    const auto ensured = RetryNvBusy([] { return tpm::TpmNvCounterEnsure(tpm::nv::kNvIndexUpdateFloorCounter); });
    if (!ensured.has_value())
        return false;
    const auto r = RetryNvBusy([] { return tpm::TpmNvCounterIncrement(tpm::nv::kNvIndexUpdateFloorCounter); });
    if (!r.has_value())
        return false;
    *out_new = r.value();
    return true;
}

i32 ReadFile(void*, u8* buf, u32 cap, u32* len)
{
    const fs::fat32::Volume* v = SealBootBoundVolume();
    if (v == nullptr)
    {
        // No bound system volume. With a TPM that is a failure (the counter may prove a floor exists).
        // Without one there is no key and no record either, unless the volume went missing under us.
        return (g_counterless && !fs::SystemVolumeUnavailable()) ? 1 : -1;
    }
    fs::fat32::DirEntry e{};
    const fs::SystemFileLookup found = fs::SystemVolumeLookupRootFile(v, uf::kRecordFile, &e);
    if (found == fs::SystemFileLookup::Absent)
        return 1;
    if (found != fs::SystemFileLookup::Found)
        return -1;
    if (e.size_bytes > cap)
    {
        // Oversized: not our record. Report it as a forged one (len > record size).
        *len = e.size_bytes;
        return 0;
    }
    if (fs::fat32::Fat32ReadAt(v, &e, 0, buf, e.size_bytes) != static_cast<i64>(e.size_bytes))
        return -1;
    *len = e.size_bytes;
    return 0;
}

bool WriteFile(void*, const u8* buf, u32 len)
{
    const fs::fat32::Volume* v = SealBootBoundVolume();
    if (v == nullptr)
        return false;
    fs::SystemFileWriteScope scope(v); // reserved name: this TU is a kernel writer
    fs::fat32::DirEntry e{};
    const fs::SystemFileLookup found = fs::SystemVolumeLookupRootFile(v, uf::kRecordFile, &e);
    if (found == fs::SystemFileLookup::Error)
        return false;
    if (found == fs::SystemFileLookup::Found && !fs::fat32::Fat32DeleteAtPath(v, uf::kRecordFile))
        return false;
    if (fs::fat32::Fat32CreateAtPath(v, uf::kRecordFile, buf, len) != static_cast<i64>(len))
        return false;
    // Read back and compare (the record carries no plaintext secret).
    u8 back[uf::kRecordBytes] = {};
    if (len > sizeof(back) || fs::SystemVolumeLookupRootFile(v, uf::kRecordFile, &e) != fs::SystemFileLookup::Found ||
        e.size_bytes != len || fs::fat32::Fat32ReadAt(v, &e, 0, back, len) != static_cast<i64>(len))
        return false;
    bool same = true;
    for (u32 i = 0; i < len; ++i)
        same = same && back[i] == buf[i];
    return same && fs::fat32::Fat32SyncStatus(v) != fs::fat32::Fat32SyncResult::Failed;
}

bool MacKey(void*, u8 out[32])
{
    return SealBootDeriveSubkey(kMacLabel, out);
}

uf::Ops MakeOps()
{
    uf::Ops ops{};
    ops.ctx = nullptr;
    ops.counterless = g_counterless;
    ops.read_counter = ReadCounter;
    ops.advance_counter = AdvanceCounter;
    ops.read_file = ReadFile;
    ops.write_file = WriteFile;
    ops.mac_key = MacKey;
    return ops;
}

struct BusyGuard
{
    bool ok;
    // Two applies (local console and drsh) can overlap: the second waits for the first instead of
    // failing, so the durable floor never lags the epoch that was applied.
    BusyGuard() : ok(false)
    {
        for (u32 attempt = 0; attempt < kGuardAttempts; ++attempt)
        {
            if (!__atomic_exchange_n(&g_busy, true, __ATOMIC_ACQUIRE))
            {
                ok = true;
                return;
            }
            ::duetos::sched::SchedSleepTicks(kNvBusyRetryTicks);
        }
    }
    ~BusyGuard()
    {
        if (ok)
            __atomic_store_n(&g_busy, false, __ATOMIC_RELEASE);
    }
};

fs::updater::FloorRead StoreRead(void*, u64* out_floor)
{
    BusyGuard guard;
    if (!guard.ok)
        return fs::updater::FloorRead::Error;
    const uf::Ops ops = MakeOps();
    switch (uf::Read(ops, out_floor))
    {
    case uf::ReadResult::Ok:
        return fs::updater::FloorRead::Ok;
    case uf::ReadResult::Absent:
        return fs::updater::FloorRead::Absent;
    case uf::ReadResult::Tampered:
        KLOG_WARN("seal", "update floor record tampered or its seal key changed: updates refused; "
                          "`update floor-reset confirm` from the local console repairs it");
        return fs::updater::FloorRead::Error;
    case uf::ReadResult::RolledBack:
        KLOG_WARN("seal", "update floor record ROLLED BACK (an older UPDFLOOR.DAT was put back): updates refused");
        return fs::updater::FloorRead::Error;
    case uf::ReadResult::Error:
        break;
    }
    KLOG_WARN("seal", "update floor unreadable (TPM or volume error): updates refused");
    return fs::updater::FloorRead::Error;
}

bool StoreRaise(void*, u64 epoch)
{
    BusyGuard guard;
    if (!guard.ok)
        return false;
    const uf::Ops ops = MakeOps();
    return uf::Raise(ops, epoch);
}

const fs::updater::EpochFloorStore kStore = {nullptr, StoreRead, StoreRaise};

} // namespace

void SealUpdateFloorRegister()
{
    // Always registered, whatever state the seal store is in. The MAC key is fetched lazily on every
    // read and raise, so a locked, downgraded or missing store makes a TPM-backed floor read as an
    // error (updates refused) instead of leaving no store registered, which would silently fall back
    // to the attacker-writable ESP record.
    const bool tpm_present = tpm::TpmPresent();
    __atomic_store_n(&g_counterless, !tpm_present, __ATOMIC_RELEASE);
    fs::updater::UpdaterSetEpochFloorStore(&kStore);
    __atomic_store_n(&g_registered, true, __ATOMIC_RELEASE);
    if (tpm_present)
        KLOG_INFO("seal", "update anti-rollback floor registered (TPM NV counter + MAC'd UPDFLOOR.DAT; fail closed)");
    else
        KLOG_INFO("seal", "update anti-rollback floor registered without a TPM (MAC'd UPDFLOOR.DAT alone; "
                          "rollback of that file is not detected)");
}

FloorResetResult SealUpdateFloorReset(u64 floor, u64* applied_floor)
{
    if (!__atomic_load_n(&g_registered, __ATOMIC_ACQUIRE))
        return FloorResetResult::NotRegistered;
    BusyGuard guard;
    if (!guard.ok)
        return FloorResetResult::Failed;
    const uf::Ops ops = MakeOps();
    u64 current = 0;
    const uf::ReadResult before = uf::Read(ops, &current);
    if (before == uf::ReadResult::Ok || before == uf::ReadResult::Absent)
        return FloorResetResult::NotNeeded;
    return uf::Reset(ops, floor, applied_floor) ? FloorResetResult::Done : FloorResetResult::Failed;
}

} // namespace duetos::security
