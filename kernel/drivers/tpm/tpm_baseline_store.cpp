#include "drivers/tpm/tpm_baseline_store.h"

#include "crypto/sha256.h"
#include "crypto/wipe.h"

namespace duetos::drivers::tpm
{

namespace
{

void PutBe16(u8* p, u16 v)
{
    p[0] = static_cast<u8>(v >> 8u);
    p[1] = static_cast<u8>(v & 0xFFu);
}

void PutBe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v >> 24u);
    p[1] = static_cast<u8>((v >> 16u) & 0xFFu);
    p[2] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[3] = static_cast<u8>(v & 0xFFu);
}

void PutBe64(u8* p, u64 v)
{
    PutBe32(p, static_cast<u32>(v >> 32u));
    PutBe32(p + 4u, static_cast<u32>(v & 0xFFFFFFFFu));
}

u16 GetBe16(const u8* p)
{
    return static_cast<u16>(static_cast<u16>(static_cast<u16>(p[0]) << 8u) | static_cast<u16>(p[1]));
}

u32 GetBe32(const u8* p)
{
    return (static_cast<u32>(p[0]) << 24u) | (static_cast<u32>(p[1]) << 16u) | (static_cast<u32>(p[2]) << 8u) |
           static_cast<u32>(p[3]);
}

u64 GetBe64(const u8* p)
{
    return (static_cast<u64>(GetBe32(p)) << 32u) | static_cast<u64>(GetBe32(p + 4u));
}

void Copy(u8* dst, const u8* src, u32 n)
{
    for (u32 i = 0u; i < n; ++i)
    {
        dst[i] = src[i];
    }
}

TpmEventLogCheck CheckEventLog(const TpmBaselineBootOps& ops, TpmBaselineScratch* scratch, TpmSealedBaselineReport& rep)
{
    if (ops.event_log == nullptr || ops.event_log_len == 0u)
    {
        return TpmEventLogCheck::Unavailable;
    }
    TcgLogParseInfo info{};
    rep.log_status =
        TpmParseTcg2EventLog(ops.event_log, ops.event_log_len, scratch->events, kTpmEventLogMaxEntries, &info);
    switch (rep.log_status)
    {
    case TcgLogStatus::Ok:
        break;
    case TcgLogStatus::NotCryptoAgile:
    case TcgLogStatus::NoSha256Bank:
    case TcgLogStatus::TooManyEvents:
    case TcgLogStatus::InvalidArgument:
        return TpmEventLogCheck::Unavailable;
    case TcgLogStatus::Truncated:
    case TcgLogStatus::Malformed:
    case TcgLogStatus::InvalidPcrIndex:
        return TpmEventLogCheck::Divergent;
    }
    rep.log_events = info.extend_events;
    if (info.extend_events == 0u)
    {
        return TpmEventLogCheck::Unavailable;
    }

    TpmPcrBankSnapshot bank{};
    const u8 locality = info.has_startup_locality ? info.startup_locality : 0u;
    rep.replay_status =
        TpmReplayEventLogToPcr(scratch->events, info.extend_events, info.extend_events, &bank, nullptr, 0u, locality);
    if (rep.replay_status != TpmReplayStatus::Ok)
    {
        return TpmEventLogCheck::Divergent;
    }
    // Firmware PCRs only: the OS-owned PCRs (10/11) are covered by the manifest.
    rep.log_replay_mask = bank.extended_mask & 0xFFu;
    if (rep.log_replay_mask == 0u)
    {
        return TpmEventLogCheck::Unavailable;
    }
    rep.replay_status = TpmReplayEventLogToPcr(scratch->events, info.extend_events, info.extend_events, &bank,
                                               scratch->pcrs, rep.log_replay_mask, locality);
    return (rep.replay_status == TpmReplayStatus::Ok) ? TpmEventLogCheck::Consistent : TpmEventLogCheck::Divergent;
}

TpmSealedBaselineOutcome Provision(const TpmBaselineBootOps& ops, TpmBaselineScratch* scratch,
                                   TpmSealedBaselineReport& rep)
{
    u8 key[kTpmMeasureDigestBytes] = {};
    u8 salt[kTpmBaselineSaltBytes] = {};
    crypto::ScopeWipe wipe_key{key, sizeof(key)};
    crypto::ScopeWipe wipe_salt{salt, sizeof(salt)};
    if (!ops.get_random(ops.ctx, key, sizeof(key)) || !ops.get_random(ops.ctx, salt, sizeof(salt)))
    {
        return TpmSealedBaselineOutcome::Error;
    }
    scratch->blob = SealedBlob{};
    if (!ops.seal_key(ops.ctx, kTpmBaselinePcrMask, key, &scratch->blob) ||
        scratch->blob.pcr_mask != kTpmBaselinePcrMask)
    {
        return TpmSealedBaselineOutcome::Error;
    }
    // (A failure after the increment leaves a written counter with no store: the
    // next boot reports StoreMissing and a cmdline `seal` is refused, so
    // recovery is the owner-authorised `tpm baseline reseal`. A failure before
    // the increment leaves an unwritten counter, which still reads absent.)
    // Advance the rollback anchor before the store is written: the new store
    // carries the new value, so every copy sealed before it now reads as
    // rolled back. No anchor, no store (fail closed, nothing written). A
    // failure after this point leaves the counter advanced with no store,
    // which the next ordinary boot reports as StoreMissing (fail closed).
    u64 epoch = 0u;
    rep.epoch_error = ops.advance_epoch(ops.ctx, &epoch);
    if (rep.epoch_error != TpmNvError::None)
    {
        return TpmSealedBaselineOutcome::Error;
    }
    rep.nv_epoch = epoch;
    if (!TpmSealGoldenBaseline(scratch->pcrs, kTpmBaselinePcrMask, epoch, key, salt, rep.log_events,
                               kTpmBaselineFlagImmutablePcrBound, &scratch->manifest))
    {
        return TpmSealedBaselineOutcome::Error;
    }
    u32 len = 0u;
    if (!TpmEncodeBaselineStore(scratch->manifest, scratch->blob, scratch->store,
                                static_cast<u32>(sizeof(scratch->store)), &len) ||
        !ops.save_store(ops.ctx, scratch->store, len))
    {
        return TpmSealedBaselineOutcome::Error;
    }
    return TpmSealedBaselineOutcome::Provisioned;
}

} // namespace

bool TpmEncodeBaselineStore(const TpmSealedBaselineManifest& manifest, const SealedBlob& blob, u8* out, u32 cap,
                            u32* out_len)
{
    if (out_len != nullptr)
    {
        *out_len = 0u;
    }
    if (out == nullptr || out_len == nullptr || blob.private_len > wire::kMaxPrivateBlobBytes ||
        blob.public_len > wire::kMaxPublicBlobBytes)
    {
        return false;
    }
    const u32 total = kTpmBaselineStoreHeaderBytes + kTpmBaselineManifestWireBytes + kTpmBaselineBlobHeaderBytes +
                      blob.private_len + blob.public_len + kTpmMeasureDigestBytes;
    if (cap < total)
    {
        return false;
    }
    u32 o = 0u;
    PutBe32(out + o, kTpmBaselineStoreMagic);
    PutBe16(out + o + 4u, kTpmBaselineStoreVersion);
    PutBe16(out + o + 6u, 0u);
    o += kTpmBaselineStoreHeaderBytes;

    PutBe32(out + o, manifest.magic);
    PutBe16(out + o + 4u, manifest.version);
    PutBe16(out + o + 6u, manifest.flags);
    PutBe32(out + o + 8u, manifest.pcr_mask);
    PutBe32(out + o + 12u, manifest.event_count);
    PutBe64(out + o + 16u, manifest.policy_epoch);
    o += 24u;
    Copy(out + o, manifest.salt, kTpmBaselineSaltBytes);
    o += kTpmBaselineSaltBytes;
    Copy(out + o, manifest.expected_composite_digest, kTpmMeasureDigestBytes);
    o += kTpmMeasureDigestBytes;
    Copy(out + o, manifest.pcr_policy_digest, kTpmMeasureDigestBytes);
    o += kTpmMeasureDigestBytes;
    Copy(out + o, manifest.hmac_tag, kTpmMeasureDigestBytes);
    o += kTpmMeasureDigestBytes;

    PutBe32(out + o, blob.pcr_mask);
    PutBe16(out + o + 4u, blob.private_len);
    PutBe16(out + o + 6u, blob.public_len);
    o += kTpmBaselineBlobHeaderBytes;
    Copy(out + o, blob.private_blob, blob.private_len);
    o += blob.private_len;
    Copy(out + o, blob.public_blob, blob.public_len);
    o += blob.public_len;

    crypto::Sha256Hash(out, o, out + o);
    o += kTpmMeasureDigestBytes;
    *out_len = o;
    return true;
}

bool TpmDecodeBaselineStore(const u8* buf, u32 len, TpmSealedBaselineManifest* out_manifest, SealedBlob* out_blob)
{
    if (out_manifest != nullptr)
    {
        *out_manifest = TpmSealedBaselineManifest{};
    }
    if (out_blob != nullptr)
    {
        *out_blob = SealedBlob{};
    }
    if (buf == nullptr || out_manifest == nullptr || out_blob == nullptr)
    {
        return false;
    }
    constexpr u32 kFixed = kTpmBaselineStoreHeaderBytes + kTpmBaselineManifestWireBytes + kTpmBaselineBlobHeaderBytes;
    if (len < kFixed + kTpmMeasureDigestBytes || len > kTpmBaselineStoreMaxBytes)
    {
        return false;
    }
    if (GetBe32(buf) != kTpmBaselineStoreMagic || GetBe16(buf + 4u) != kTpmBaselineStoreVersion ||
        GetBe16(buf + 6u) != 0u)
    {
        return false;
    }
    const u8* b = buf + kTpmBaselineStoreHeaderBytes + kTpmBaselineManifestWireBytes;
    const u32 private_len = GetBe16(b + 4u);
    const u32 public_len = GetBe16(b + 6u);
    if (private_len > wire::kMaxPrivateBlobBytes || public_len > wire::kMaxPublicBlobBytes ||
        len != kFixed + private_len + public_len + kTpmMeasureDigestBytes)
    {
        return false;
    }
    u8 sum[kTpmMeasureDigestBytes];
    crypto::Sha256Hash(buf, len - kTpmMeasureDigestBytes, sum);
    if (!crypto::ConstTimeEqual(sum, buf + len - kTpmMeasureDigestBytes, kTpmMeasureDigestBytes))
    {
        return false;
    }

    const u8* m = buf + kTpmBaselineStoreHeaderBytes;
    TpmSealedBaselineManifest man{};
    man.magic = GetBe32(m);
    man.version = GetBe16(m + 4u);
    man.flags = GetBe16(m + 6u);
    man.pcr_mask = GetBe32(m + 8u);
    man.event_count = GetBe32(m + 12u);
    man.policy_epoch = GetBe64(m + 16u);
    u32 o = 24u;
    Copy(man.salt, m + o, kTpmBaselineSaltBytes);
    o += kTpmBaselineSaltBytes;
    Copy(man.expected_composite_digest, m + o, kTpmMeasureDigestBytes);
    o += kTpmMeasureDigestBytes;
    Copy(man.pcr_policy_digest, m + o, kTpmMeasureDigestBytes);
    o += kTpmMeasureDigestBytes;
    Copy(man.hmac_tag, m + o, kTpmMeasureDigestBytes);

    out_blob->pcr_mask = GetBe32(b);
    out_blob->private_len = static_cast<u16>(private_len);
    out_blob->public_len = static_cast<u16>(public_len);
    Copy(out_blob->private_blob, b + kTpmBaselineBlobHeaderBytes, private_len);
    Copy(out_blob->public_blob, b + kTpmBaselineBlobHeaderBytes + private_len, public_len);
    *out_manifest = man;
    return true;
}

TpmSealedBaselineOutcome TpmRunSealedBaselineCheck(const TpmBaselineBootOps& ops, bool provision_requested,
                                                   TpmBaselineScratch* scratch, TpmSealedBaselineReport* out_report,
                                                   bool store_required, bool reprovision_authorised)
{
    TpmSealedBaselineReport rep{};
    rep.verify_status = TpmBaselineVerifyStatus::InvalidArgument;
    rep.log_status = TcgLogStatus::InvalidArgument;
    rep.replay_status = TpmReplayStatus::InvalidArgument;
    rep.event_log = TpmEventLogCheck::Unavailable;
    rep.epoch_error = TpmNvError::NoDevice;
    rep.nv_epoch = 0u;
    auto finish = [&](TpmSealedBaselineOutcome outcome) -> TpmSealedBaselineOutcome
    {
        rep.outcome = outcome;
        if (out_report != nullptr)
        {
            *out_report = rep;
        }
        return outcome;
    };

    if (scratch == nullptr || ops.load_store == nullptr || ops.save_store == nullptr || ops.read_pcrs == nullptr ||
        ops.unseal_key == nullptr || ops.seal_key == nullptr || ops.get_random == nullptr ||
        ops.read_epoch == nullptr || ops.advance_epoch == nullptr)
    {
        return finish(TpmSealedBaselineOutcome::Error);
    }
    if (!ops.read_pcrs(ops.ctx, scratch->pcrs))
    {
        return finish(TpmSealedBaselineOutcome::Error);
    }

    rep.event_log = CheckEventLog(ops, scratch, rep);

    // Read-only: never defines or increments anything on a check.
    u64 floor_epoch = 0u;
    bool anchor_proven = false;
    rep.epoch_error = ops.read_epoch(ops.ctx, &floor_epoch, &anchor_proven);
    rep.anchor_proven = anchor_proven || rep.epoch_error == TpmNvError::None;
    if (rep.epoch_error == TpmNvError::None)
    {
        rep.nv_epoch = floor_epoch;
    }
    // Absent means no provisioning ever defined + incremented the counter. A
    // NotDefined / Uninitialized from the value read AFTER ReadPublic proved
    // our written counter is a TPM contradicting itself: a failure, not absence.
    const bool epoch_absent = TpmBaselineEpochAbsent(rep.epoch_error) && !rep.anchor_proven;

    u32 len = 0u;
    const TpmStoreLoad loaded = ops.load_store(ops.ctx, scratch->store, static_cast<u32>(sizeof(scratch->store)), &len);
    if (loaded == TpmStoreLoad::IoError)
    {
        return finish(TpmSealedBaselineOutcome::Error);
    }
    if (loaded == TpmStoreLoad::Absent)
    {
        // A provisioned machine whose store vanished: deleted (rollback
        // attempt) or lost. Fail closed and do NOT re-seal this boot.
        if (store_required)
        {
            return finish(TpmSealedBaselineOutcome::StoreMissing);
        }
        if (!provision_requested)
        {
            // The counter is defined only by provisioning: it outlives a
            // deleted TPMBASE.DAT, so deletion is caught without `require`,
            // including when ReadPublic proved the counter but its value
            // read failed (busy after retries, bus, auth, malformed).
            if (rep.anchor_proven)
            {
                return finish(TpmSealedBaselineOutcome::StoreMissing);
            }
            // No store and no proven anchor (undefined, foreign index, never
            // incremented, or ReadPublic itself failed): never provisioned as
            // far as this boot can prove. Owner decision 2026-12-13: NoStore
            // (verdict stays Unpinned, loud WARN), not Error. `epoch_error`
            // keeps the cause; `tpm.baseline=require` makes it StoreMissing.
            return finish(TpmSealedBaselineOutcome::NoStore);
        }
        // `seal` provisions only a machine the TPM shows was never
        // provisioned (counter undefined or never written). A counter that
        // exists outlives the deleted store it anchored: re-sealing now would
        // rebind the baseline to whatever image is booting (a restored older
        // one included). Re-provisioning over an existing counter needs the
        // owner path (TpmReprovisionSealedBaseline: admin password + local
        // console presence). Refused before anything is sealed, incremented
        // or written. Unverifiable existence fails closed as Error (never
        // "proven", never "absent": owner decision 2026-12-13).
        if (!epoch_absent && !reprovision_authorised)
        {
            rep.reprovision_refused = true;
            return finish(rep.anchor_proven ? TpmSealedBaselineOutcome::StoreMissing : TpmSealedBaselineOutcome::Error);
        }
        // Never seal a boot whose own firmware log contradicts its PCRs.
        if (rep.event_log == TpmEventLogCheck::Divergent)
        {
            return finish(TpmSealedBaselineOutcome::Mismatch);
        }
        return finish(Provision(ops, scratch, rep));
    }

    if (len > static_cast<u32>(sizeof(scratch->store)) ||
        !TpmDecodeBaselineStore(scratch->store, len, &scratch->manifest, &scratch->blob) ||
        scratch->manifest.pcr_mask != kTpmBaselinePcrMask || scratch->blob.pcr_mask != kTpmBaselinePcrMask)
    {
        return finish(TpmSealedBaselineOutcome::StoreCorrupt);
    }

    u8 key[kTpmMeasureDigestBytes] = {};
    crypto::ScopeWipe wipe_key{key, sizeof(key)};
    const TpmUnsealResult unsealed = ops.unseal_key(ops.ctx, scratch->blob, key);
    if (unsealed == TpmUnsealResult::PolicyMismatch)
    {
        return finish(TpmSealedBaselineOutcome::Mismatch);
    }
    if (unsealed != TpmUnsealResult::Ok)
    {
        return finish(TpmSealedBaselineOutcome::Error);
    }

    // A store exists, so provisioning defined the counter. Undefined now means
    // the anchor was removed (owner undefine) or the store predates the
    // anchor (upgrade): never fall back to floor 0.
    if (epoch_absent)
    {
        rep.anchor_missing = true;
        return finish(TpmSealedBaselineOutcome::Mismatch);
    }
    if (rep.epoch_error != TpmNvError::None)
    {
        return finish(TpmSealedBaselineOutcome::Error);
    }
    rep.verify_status =
        TpmVerifySealedBaseline(scratch->manifest, scratch->pcrs, key, floor_epoch, kTpmBaselinePcrMask);
    if (rep.verify_status != TpmBaselineVerifyStatus::Verified || rep.event_log == TpmEventLogCheck::Divergent)
    {
        return finish(TpmSealedBaselineOutcome::Mismatch);
    }
    return finish(TpmSealedBaselineOutcome::Verified);
}

} // namespace duetos::drivers::tpm
