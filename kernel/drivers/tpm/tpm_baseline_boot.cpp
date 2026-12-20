/*
 * DuetOS -- kernel binding of the sealed measured-boot baseline check.
 *
 * Runs once at boot as the `drivers/tpm.sealed-baseline` initcall
 * (Phase::Userland: after TpmInit/TpmMeasureBoot and after the FAT32 volumes
 * are probed) and feeds `TpmRunSealedBaselineCheck` with:
 *   - TPMBASE.DAT on the DuetOS-owned FAT32 volume (load; create-only save),
 *   - the live PCR bank (`TpmPcrRead` x24),
 *   - `TpmUnseal` / `TpmSeal` / `TpmGetRandom` for the manifest key,
 *   - the NV monotonic counter `nv::kNvIndexBaselineCounter` as the
 *     rollback epoch (read every boot; defined + incremented only when
 *     provisioning),
 *   - the firmware TCG2 event log mapped from the ACPI TPM2 table's
 *     LASA/LAML (bounded to kMaxEventLogBytes, unmapped afterwards).
 * The verdict is folded into `TpmBootIntegrity()` via
 * `TpmApplySealedBaselineOutcome`; the boot never stops on it (tripwire).
 *
 * Thread affinity: `g_scratch` is shared by the boot initcall and the
 * owner-authorised TpmReprovisionSealedBaseline (shell, admin + local console);
 * `g_scratch_claimed` (atomic exchange) serialises them, so neither assumes it
 * runs on the boot thread. Kernel build only (host tests drive the pure logic in
 * tpm_baseline_store.cpp with injected operations).
 */

#if !defined(DUETOS_HOST_TEST) && !defined(DUETOS_HOSTED_TEST)

#include "acpi/acpi.h"
#include "arch/x86_64/serial.h"
#include "core/boot_cmdline.h"
#include "core/init.h"
#include "crypto/wipe.h"
#include "drivers/tpm/tpm.h"
#include "drivers/tpm/tpm_baseline_store.h"
#include "drivers/tpm/tpm_crb.h"
#include "fs/fat32.h"
#include "fs/system_reserved.h"
#include "fs/system_volume.h"
#include "log/klog.h"
#include "mm/paging.h"
#include "sched/sched.h"
#include "util/result.h"

namespace duetos::drivers::tpm
{

namespace
{

constexpr u32 kMaxEventLogBytes = 256u * 1024u;

constinit TpmBaselineScratch g_scratch{};
// One user of g_scratch at a time (boot initcall, TpmReprovisionSealedBaseline).
constinit bool g_scratch_claimed = false;

// Revoke after the check (system_volume.h SystemVolumeOnRevoke): the verdict
// may have come from a volume that is no longer trusted. `g_checked` is set
// once the initcall published its outcome; `g_republished` makes the
// re-publish happen once whichever of the hook and the initcall sees the
// revoke last.
constinit bool g_checked = false;
constinit bool g_revoked = false;
constinit bool g_republished = false;

void RepublishUnavailable()
{
    if (__atomic_exchange_n(&g_republished, true, __ATOMIC_ACQ_REL))
        return;
    KLOG_WARN("drivers/tpm", "sealed baseline UNAVAILABLE: the system volume it was read from was revoked "
                             "(possible tampering); boot integrity re-published as CHANGED");
    arch::SerialWrite("[tpm-baseline] baseline=UNAVAILABLE system-volume=revoked possible-tampering\n");
    TpmApplySealedBaselineOutcome(TpmSealedBaselineOutcome::Error);
}

void OnSystemVolumeRevoked()
{
    __atomic_store_n(&g_revoked, true, __ATOMIC_SEQ_CST);
    if (__atomic_load_n(&g_checked, __ATOMIC_SEQ_CST))
        RepublishUnavailable();
}

// The install-recorded system volume (fat32.h Fat32SystemVolume,
// fs/system_volume.h); nullptr means no persistence this boot.
const fs::fat32::Volume* FindDuetOsVolume()
{
    return fs::fat32::Fat32SystemVolume();
}

TpmStoreLoad LoadStore(void*, u8* buf, u32 cap, u32* out_len)
{
    *out_len = 0u;
    const auto* vol = FindDuetOsVolume();
    if (vol == nullptr)
    {
        // DuetOS volumes exist but none can be trusted (ambiguous / revoked
        // selection): the store is unreadable, not absent. Absent would
        // read as "no baseline" (NoStore, verdict UNPINNED), so a crafted
        // stick could silence detection; IoError fails closed (Error ->
        // boot integrity CHANGED). The initcall says why.
        return fs::SystemVolumeUnavailable() ? TpmStoreLoad::IoError : TpmStoreLoad::Absent;
    }
    fs::fat32::DirEntry entry{};
    if (!fs::fat32::Fat32LookupPath(vol, kTpmBaselineStoreFile, &entry))
        return TpmStoreLoad::Absent;
    *out_len = entry.size_bytes;
    if (entry.size_bytes == 0u || entry.size_bytes > cap)
        return TpmStoreLoad::Loaded; // undecodable size -> StoreCorrupt
    const i64 got = fs::fat32::Fat32ReadFile(vol, &entry, buf, entry.size_bytes);
    if (got < 0 || static_cast<u64>(got) != entry.size_bytes)
        return TpmStoreLoad::IoError;
    return TpmStoreLoad::Loaded;
}

bool SaveStore(void*, const u8* buf, u32 len)
{
    const auto* vol = FindDuetOsVolume();
    if (vol == nullptr)
        return false;
    // TPMBASE.DAT is system-reserved (fs/system_reserved.h); the scope also
    // holds the volume lock so the absence check and the create are atomic.
    fs::SystemFileWriteScope system_scope(vol);
    fs::fat32::DirEntry entry{};
    if (fs::fat32::Fat32LookupPath(vol, kTpmBaselineStoreFile, &entry))
        return false; // create-only: an existing store is never overwritten
    const i64 created = fs::fat32::Fat32CreateInRoot(vol, kTpmBaselineStoreFile, buf, len);
    if (created < 0 || static_cast<u64>(created) != len)
        return false;
    return fs::fat32::Fat32Sync(vol);
}

bool ReadPcrs(void*, u8 out[kTpmMeasurePcrCount][kTpmMeasureDigestBytes])
{
    for (u32 i = 0; i < kTpmMeasurePcrCount; ++i)
    {
        if (!TpmPcrRead(i, out[i]).has_value())
            return false;
    }
    return true;
}

TpmUnsealResult UnsealKey(void*, const SealedBlob& blob, u8 out_key[kTpmMeasureDigestBytes])
{
    u16 n = 0;
    const auto r = TpmUnseal(blob, out_key, kTpmMeasureDigestBytes, &n);
    if (!r.has_value())
    {
        crypto::VolatileZero(out_key, kTpmMeasureDigestBytes);
        return (r.error() == ::duetos::core::ErrorCode::PermissionDenied) ? TpmUnsealResult::PolicyMismatch
                                                                          : TpmUnsealResult::Error;
    }
    if (n != kTpmMeasureDigestBytes)
    {
        crypto::VolatileZero(out_key, kTpmMeasureDigestBytes);
        return TpmUnsealResult::Error;
    }
    return TpmUnsealResult::Ok;
}

bool SealKey(void*, u32 pcr_mask, const u8 key[kTpmMeasureDigestBytes], SealedBlob* out_blob)
{
    return TpmSeal(pcr_mask, key, static_cast<u16>(kTpmMeasureDigestBytes), out_blob).has_value();
}

bool GetRandom(void*, u8* out, u32 len)
{
    return TpmGetRandom(out, len).has_value();
}

// NvBusy (TPM_RC_RETRY / YIELDED / TESTING / NV_RATE / NV_UNAVAILABLE) means
// the TPM did not execute the command, so re-issuing it is safe. Retry a few
// times, kNvBusyRetryTicks apart (100 Hz tick; the boot thread may sleep this
// late), so a transient busy does not flip the verdict to Error. Worst case
// adds (kNvBusyAttempts - 1) * kNvBusyRetryTicks ticks per call. The
// constants live in the body so the host test compiles this verbatim.
template <typename Fn> auto RetryNvBusy(Fn fn) -> decltype(fn())
{
    constexpr u32 kNvBusyAttempts = 5;
    constexpr u64 kNvBusyRetryTicks = 2;
    auto r = fn();
    for (u32 attempt = 1; attempt < kNvBusyAttempts && !r.has_value() && r.error() == TpmNvError::NvBusy; ++attempt)
    {
        ::duetos::sched::SchedSleepTicks(kNvBusyRetryTicks);
        r = fn();
    }
    return r;
}

TpmNvError ReadEpoch(void*, u64* out_epoch, bool* out_anchor_proven)
{
    *out_epoch = 0u;
    // Proof from any attempt stands: NV_ReadPublic matched our written
    // counter during this boot even if a later NvBusy retry did not get
    // that far again.
    bool proven = false;
    const auto r = RetryNvBusy(
        [&proven]
        {
            bool attempt_proven = false;
            auto attempt = TpmNvCounterReadAnchored(nv::kNvIndexBaselineCounter, &attempt_proven);
            proven = proven || attempt_proven;
            return attempt;
        });
    *out_anchor_proven = proven;
    if (!r.has_value())
        return r.error();
    *out_epoch = r.value();
    return TpmNvError::None;
}

TpmNvError AdvanceEpoch(void*, u64* out_epoch)
{
    *out_epoch = 0u;
    const auto ensured = RetryNvBusy([] { return TpmNvCounterEnsure(nv::kNvIndexBaselineCounter); });
    if (!ensured.has_value())
        return ensured.error();
    const auto r = RetryNvBusy([] { return TpmNvCounterIncrement(nv::kNvIndexBaselineCounter); });
    if (!r.has_value())
        return r.error();
    *out_epoch = r.value();
    return TpmNvError::None;
}

struct MappedEventLog
{
    const u8* bytes;
    u32 len;
    void* virt;
    u64 map_len;
};

/// Map the firmware TCG2 event log published through the ACPI TPM2 table
/// (LAML/LASA). Returns an empty mapping when there is none.
MappedEventLog MapFirmwareEventLog()
{
    MappedEventLog out{};
    u64 phys = 0;
    u32 length = 0;
    if (!acpi::AcpiFindTablePhys("TPM2", &phys, &length) || length < crb::kAcpiTpm2MinLength ||
        length > crb::kAcpiTpm2MaxLength)
        return out;
    const void* table = acpi::AcpiMapTable(phys, length);
    if (table == nullptr)
        return out;
    crb::AcpiTpm2Info info{};
    if (!crb::ParseAcpiTpm2Table(static_cast<const u8*>(table), static_cast<usize>(length), &info).has_value() ||
        !info.has_log_area || info.log_area_min_len == 0u || info.log_area_start_pa == 0u)
        return out;
    const u32 len = (info.log_area_min_len > kMaxEventLogBytes) ? kMaxEventLogBytes : info.log_area_min_len;
    void* virt = mm::MapMmio(info.log_area_start_pa, len);
    if (virt == nullptr)
        return out;
    out.bytes = static_cast<const u8*>(virt);
    out.len = len;
    out.virt = virt;
    out.map_len = len;
    return out;
}

// The kernel's real TPM / FAT32 / NV bindings. `log` outlives the returned ops.
TpmBaselineBootOps MakeBootOps(const MappedEventLog& log)
{
    TpmBaselineBootOps ops{};
    ops.ctx = nullptr;
    ops.load_store = LoadStore;
    ops.save_store = SaveStore;
    ops.read_pcrs = ReadPcrs;
    ops.unseal_key = UnsealKey;
    ops.seal_key = SealKey;
    ops.get_random = GetRandom;
    ops.read_epoch = ReadEpoch;
    ops.advance_epoch = AdvanceEpoch;
    ops.event_log = log.bytes;
    ops.event_log_len = log.len;
    return ops;
}

::duetos::core::Result<void> SealedBaselineInitcall()
{
    if (!TpmPresent())
        return {};
    const char* cmdline = ::duetos::core::FindBootCmdline(0);
    const bool provision = ::duetos::core::CmdlineMatches(cmdline, "tpm.baseline", "seal");
    // tpm.baseline=require: a missing store is StoreMissing (Changed) even
    // when nothing proves the machine was provisioned. Without it, that case
    // (counter undefined, foreign, or its ReadPublic failed) is NoStore; a
    // counter proven to exist makes a missing store StoreMissing either way.
    const bool require = ::duetos::core::CmdlineMatches(cmdline, "tpm.baseline", "require");

    if (__atomic_exchange_n(&g_scratch_claimed, true, __ATOMIC_ACQ_REL))
    {
        // Nothing else can run before the boot check publishes g_checked, but
        // fail closed rather than share the scratch if that ever changes.
        KLOG_WARN("drivers/tpm", "sealed baseline check skipped: scratch busy");
        return {};
    }

    const MappedEventLog log = MapFirmwareEventLog();
    const TpmBaselineBootOps ops = MakeBootOps(log);

    // Before the check: a revoke while it runs (or later) re-publishes.
    if (!fs::SystemVolumeOnRevoke(&OnSystemVolumeRevoked))
        KLOG_WARN("drivers/tpm", "no system-volume revoke hook slot; a later revoke will not re-publish");
    if (fs::SystemVolumeUnavailable())
    {
        KLOG_WARN("drivers/tpm", "sealed baseline UNAVAILABLE: system volume undecided (several DuetOS installs "
                                 "present) or revoked (possible tampering); reporting a failed check, not \"no "
                                 "baseline\"");
        arch::SerialWrite(
            "[tpm-baseline] baseline=UNAVAILABLE system-volume=ambiguous-or-revoked possible-tampering\n");
    }

    TpmSealedBaselineReport report{};
    const TpmSealedBaselineOutcome outcome = TpmRunSealedBaselineCheck(ops, provision, &g_scratch, &report, require);
    if (log.virt != nullptr)
        mm::UnmapMmio(log.virt, log.map_len);
    __atomic_store_n(&g_scratch_claimed, false, __ATOMIC_RELEASE);

    arch::SerialWrite("[tpm-baseline] outcome=");
    arch::SerialWrite(TpmSealedBaselineOutcomeName(outcome));
    arch::SerialWrite(" verify=");
    arch::SerialWrite(TpmBaselineVerifyStatusName(report.verify_status));
    arch::SerialWrite(" event-log=");
    arch::SerialWrite(TcgLogStatusName(report.log_status));
    arch::SerialWrite(report.event_log == TpmEventLogCheck::Consistent  ? " consistent"
                      : report.event_log == TpmEventLogCheck::Divergent ? " DIVERGENT"
                                                                        : " unavailable");
    arch::SerialWrite(" events=");
    arch::SerialWriteHex(report.log_events);
    arch::SerialWrite(" nv-epoch=");
    if (report.epoch_error == TpmNvError::None)
        arch::SerialWriteHex(report.nv_epoch);
    else
        arch::SerialWrite(TpmNvErrorName(report.epoch_error));
    arch::SerialWrite("\n");
    if (report.reprovision_refused)
    {
        KLOG_WARN_S("drivers/tpm",
                    "tpm.baseline=seal REFUSED: the TPM NV epoch counter exists or could not be checked; "
                    "re-provision from the local console with an admin session: `tpm baseline reseal`",
                    "nv", TpmNvErrorName(report.epoch_error));
        arch::SerialWrite("[tpm-baseline] reseal=REFUSED nv-counter=present-or-unverifiable "
                          "owner-authorisation-required\n");
    }
    else if (outcome == TpmSealedBaselineOutcome::Mismatch &&
             report.verify_status == TpmBaselineVerifyStatus::RollbackRejected)
        KLOG_WARN("drivers/tpm", "sealed baseline ROLLED BACK: TPMBASE.DAT is older than the TPM NV epoch counter "
                                 "(an older store and OS image were restored)");
    else if (outcome == TpmSealedBaselineOutcome::Mismatch && report.anchor_missing)
        KLOG_WARN("drivers/tpm", "sealed baseline has no TPM NV anchor: TPMBASE.DAT predates the epoch counter or the "
                                 "counter was removed; to re-provision, run `tpm baseline reseal` from the local "
                                 "console in an admin session");
    else if (outcome == TpmSealedBaselineOutcome::Error && report.epoch_error != TpmNvError::None &&
             !TpmBaselineEpochAbsent(report.epoch_error))
        KLOG_WARN_S("drivers/tpm", "sealed baseline epoch counter unusable", "nv", TpmNvErrorName(report.epoch_error));
    else if (outcome == TpmSealedBaselineOutcome::StoreMissing && report.anchor_proven &&
             report.epoch_error != TpmNvError::None)
        KLOG_WARN_S("drivers/tpm",
                    "sealed baseline store MISSING: the TPM NV epoch counter exists (ReadPublic matched) but its "
                    "value could not be read",
                    "nv", TpmNvErrorName(report.epoch_error));
    else if (outcome == TpmSealedBaselineOutcome::NoStore && report.epoch_error != TpmNvError::None &&
             !TpmBaselineEpochAbsent(report.epoch_error))
        KLOG_WARN_S("drivers/tpm",
                    "sealed baseline epoch counter foreign or unverifiable and no TPMBASE.DAT: reported as never "
                    "provisioned (no-store); provisioned machines must boot with tpm.baseline=require",
                    "nv", TpmNvErrorName(report.epoch_error));
    if (provision && outcome != TpmSealedBaselineOutcome::Provisioned && !report.reprovision_refused)
        KLOG_WARN("drivers/tpm", "tpm.baseline=seal ignored: a sealed baseline already exists or sealing failed");

    TpmApplySealedBaselineOutcome(outcome);
    __atomic_store_n(&g_checked, true, __ATOMIC_SEQ_CST);
    // A revoke that landed during the check (its hook saw g_checked false).
    if (__atomic_load_n(&g_revoked, __ATOMIC_SEQ_CST) && outcome != TpmSealedBaselineOutcome::Error)
        RepublishUnavailable();
    return {};
}

} // namespace

KERNEL_INITCALL(Userland, "drivers/tpm.sealed-baseline", SealedBaselineInitcall)

::duetos::core::Result<TpmSealedBaselineOutcome> TpmReprovisionSealedBaseline()
{
    using ::duetos::core::Err;
    using ::duetos::core::ErrorCode;
    // Only after the boot check published its verdict: it owns g_scratch and
    // the volume view until then.
    if (!__atomic_load_n(&g_checked, __ATOMIC_ACQUIRE))
        return Err{ErrorCode::BadState};
    if (!TpmPresent())
        return Err{ErrorCode::NoDevice};
    const auto* vol = FindDuetOsVolume();
    if (vol == nullptr || fs::SystemVolumeUnavailable())
        return Err{ErrorCode::NotReady};
    if (__atomic_exchange_n(&g_scratch_claimed, true, __ATOMIC_ACQ_REL))
        return Err{ErrorCode::Busy};

    {
        // TPMBASE.DAT is system-reserved; the scope holds the volume lock.
        fs::SystemFileWriteScope system_scope(vol);
        fs::fat32::DirEntry entry{};
        if (fs::fat32::Fat32LookupPath(vol, kTpmBaselineStoreFile, &entry) &&
            !fs::fat32::Fat32DeleteAtPath(vol, kTpmBaselineStoreFile))
        {
            __atomic_store_n(&g_scratch_claimed, false, __ATOMIC_RELEASE);
            return Err{ErrorCode::IoError};
        }
    }

    const MappedEventLog log = MapFirmwareEventLog();
    const TpmBaselineBootOps ops = MakeBootOps(log);
    TpmSealedBaselineReport report{};
    const TpmSealedBaselineOutcome outcome =
        TpmRunSealedBaselineCheck(ops, /*provision_requested=*/true, &g_scratch, &report,
                                  /*store_required=*/false, /*reprovision_authorised=*/true);
    if (log.virt != nullptr)
        mm::UnmapMmio(log.virt, log.map_len);
    __atomic_store_n(&g_scratch_claimed, false, __ATOMIC_RELEASE);

    arch::SerialWrite("[tpm-baseline] reseal outcome=");
    arch::SerialWrite(TpmSealedBaselineOutcomeName(outcome));
    arch::SerialWrite("\n");
    // A failed seal leaves no store: the next boot reports StoreMissing (fail
    // closed). The verdict is applied either way.
    if (outcome != TpmSealedBaselineOutcome::Provisioned)
        KLOG_WARN_S("drivers/tpm", "owner re-seal failed; no baseline store exists (next boot: store-missing)", "nv",
                    TpmNvErrorName(report.epoch_error));
    TpmApplySealedBaselineOutcome(outcome);
    return outcome;
}

} // namespace duetos::drivers::tpm

#endif
