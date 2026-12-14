#include "drivers/tpm/tpm_measure.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "crypto/hmac.h"
#include "crypto/sha256.h"
#include "crypto/wipe.h"
#include "drivers/tpm/tpm.h"
#include "drivers/tpm/tpm_seal.h"
#include "drivers/tpm/tpm_wire.h"
#if defined(DUETOS_HOST_TEST) || defined(DUETOS_HOSTED_TEST)
#ifndef DUETOS_GIT_HASH
#define DUETOS_GIT_HASH "host-test"
#endif
#ifndef DUETOS_GIT_BRANCH
#define DUETOS_GIT_BRANCH "host-branch"
#endif
#else
#include "duetos_build_info.h"
#endif
#include "log/klog.h"
#include "util/cmdline.h"

namespace duetos::drivers::tpm
{

namespace
{

// Boot-integrity state and sealed-baseline outcome. Written by the measure
// initcall, the sealed-baseline initcall and the system-volume revoke hook
// (another task: the settle task or a probing one), read by the shell: one
// byte each, accessed atomically.
constinit u8 g_state = static_cast<u8>(BootIntegrity::NoTpm);
constinit u8 g_digest[wire::kSha256DigestSize] = {};
constinit bool g_have_digest = false;
constinit u8 g_sealed_outcome = static_cast<u8>(TpmSealedBaselineOutcome::NotChecked);

BootIntegrity LoadState()
{
    return static_cast<BootIntegrity>(__atomic_load_n(&g_state, __ATOMIC_ACQUIRE));
}

void StoreState(BootIntegrity state)
{
    __atomic_store_n(&g_state, static_cast<u8>(state), __ATOMIC_RELEASE);
}

// Match unless something already set Changed (a concurrent fail-closed
// verdict must win, so this is a compare-exchange, not check-then-store).
void StoreMatchUnlessChanged()
{
    u8 seen = __atomic_load_n(&g_state, __ATOMIC_ACQUIRE);
    while (seen != static_cast<u8>(BootIntegrity::Changed) &&
           !__atomic_compare_exchange_n(&g_state, &seen, static_cast<u8>(BootIntegrity::Match), /*weak=*/false,
                                        __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
    {
    }
}

/// PCR 10 carries the kernel's identity, PCR 11 its configuration. The
/// split matters: it lets an operator see WHICH of the two changed by
/// reading the individual PCRs, instead of only that something did.
///
/// NOT 8 and 9, which are the obvious OS-owned choice: GRUB's `tpm`
/// module already measures its own commands into PCR 8 and the files it
/// loads into PCR 9, and the commands it measures include the RAW
/// kernel command line — baseline token and all. Folding those into the
/// composite would make the digest depend on the baseline being pinned,
/// so pinning it would change it and a match could never occur. That is
/// not hypothetical: it was observed, with two boots differing only in
/// the baseline value producing two different digests.
constexpr u32 kPcrKernelIdentity = 10;
constexpr u32 kPcrKernelCmdline = 11;

/// Hard bound on the command-line bytes scanned for the measurement (a
/// runaway / unterminated buffer must not walk off). Far above any real
/// command line; a longer one is NOT measured (boot integrity is reported
/// NotMeasured) rather than measured as a prefix, which would let a
/// tail-appended argument slip past the tripwire.
constexpr u32 kMaxCmdlineScanBytes = 64u * 1024u;

/// The key of the baseline tokens. Only a pinned digest is excluded from
/// the measurement; `seal` / `require` are measured as the `require`
/// policy -- see `HashCmdlineForMeasurement`.
constexpr char kBaselineKey[] = "tpm.baseline=";
constexpr u32 kBaselineKeyLength = sizeof(kBaselineKey) - 1;

u32 StringLength(const char* s, u32 cap)
{
    u32 n = 0;
    while (n < cap && s[n] != '\0')
        ++n;
    return n;
}

bool TokenStartsWithBaselineKey(const char* token, const char* end)
{
    if (static_cast<u32>(end - token) < kBaselineKeyLength)
        return false;
    for (u32 i = 0; i < kBaselineKeyLength; ++i)
    {
        if (token[i] != kBaselineKey[i])
            return false;
    }
    return true;
}

/// What a `tpm.baseline=` token asks for, by its value.
enum class BaselineToken : u8
{
    NotBaseline, // some other token: measured verbatim
    Digest,      // `tpm.baseline=<64 hex digits>`: the pin itself, excluded
    Seal,        // `tpm.baseline=seal`: provisioning request, measured as Require
    Require,     // `tpm.baseline=require`: measured (canonical form)
    Other,       // any other value: measured verbatim (fail closed)
};

bool ValueEquals(const char* v, const char* end, const char* want)
{
    const char* p = v;
    for (; p < end && *want != '\0'; ++p, ++want)
    {
        if (*p != *want)
            return false;
    }
    return p == end && *want == '\0';
}

bool IsHexDigitChar(char c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

BaselineToken ClassifyBaselineToken(const char* token, const char* end)
{
    if (!TokenStartsWithBaselineKey(token, end))
        return BaselineToken::NotBaseline;
    const char* v = token + kBaselineKeyLength;
    if (ValueEquals(v, end, "seal"))
        return BaselineToken::Seal;
    if (ValueEquals(v, end, "require"))
        return BaselineToken::Require;
    if (static_cast<u32>(end - v) == wire::kSha256DigestSize * 2u)
    {
        bool hex = true;
        for (const char* c = v; c < end && hex; ++c)
            hex = IsHexDigitChar(*c);
        if (hex)
            return BaselineToken::Digest;
    }
    return BaselineToken::Other;
}

/// The first `tpm.baseline=<64 hex digits>` pin on the command line,
/// decoded into `out`. Other `tpm.baseline=` tokens (seal / require) may
/// stand anywhere around it. `*malformed` is set when a `tpm.baseline=`
/// value is neither a digest nor seal / require: such a value is never
/// treated as a pin (a short hex string would leave the comparison
/// buffer partly unwritten) and is measured verbatim.
bool FindPinnedDigest(const char* cmdline, u8 out[wire::kSha256DigestSize], bool* malformed)
{
    *malformed = false;
    if (cmdline == nullptr)
        return false;
    bool found = false;
    const char* p = cmdline;
    while (*p != '\0')
    {
        while (*p == ' ' || *p == '\t')
            ++p;
        if (*p == '\0')
            break;
        const char* token = p;
        while (*p != '\0' && *p != ' ' && *p != '\t')
            ++p;
        const BaselineToken kind = ClassifyBaselineToken(token, p);
        if (kind == BaselineToken::Other)
            *malformed = true;
        if (kind == BaselineToken::Digest && !found)
            found = ::duetos::core::HexDecode(token + kBaselineKeyLength, wire::kSha256DigestSize * 2u, out,
                                              wire::kSha256DigestSize);
    }
    return found;
}

/// Canonical form of the sealed-baseline policy in the measurement.
constexpr char kMeasuredRequire[] = "tpm.baseline=require";

/// SHA-256 of `cmdline` in its PCR 11 measured form, excluding only what
/// cannot be measured. False (and `out` zeroed) when the line is longer than
/// `kMaxCmdlineScanBytes`: the caller must then report NotMeasured.
///
/// `tpm.baseline=<digest>` is dropped: PCR 11 feeds the composite, so
/// pinning the composite ON the command line would change the very
/// digest being pinned; excluding the token makes the measurement stable
/// across the act of pinning it.
///
/// `tpm.baseline=require` is MEASURED: it is the policy that turns a
/// deleted TPMBASE.DAT into a failure, so removing it must change PCR 11
/// (and with it the composite and the sealed PCR set) rather than
/// silently downgrading the check. `tpm.baseline=seal` -- present only
/// on the provisioning boot -- is measured as if it were `require`, so
/// the PCRs sealed by `seal` are the PCRs of the `require` boots that
/// follow it. Both are measured position-independently: they are removed
/// where they stand and, if either was present, one canonical
/// `tpm.baseline=require` is appended. Any other `tpm.baseline=` value
/// is measured verbatim.
///
/// The cmdline `tpm.baseline=` token shares storage with the command line it
/// measures, so an attacker with boot-config write access can re-pin a raw
/// digest. The sealed baseline (tpm_baseline_store.h, applied through
/// `TpmApplySealedBaselineOutcome`) is the isolated check.
bool HashCmdlineForMeasurement(const char* cmdline, u8 out[wire::kSha256DigestSize])
{
    // Streams the measured form token by token into SHA-256: the whole
    // stripped command line is hashed with no intermediate buffer, so its
    // length is not capped by a stack array (the old 1024-byte copy measured
    // only a prefix of a longer line). The measured byte string is: the kept
    // tokens joined by single spaces, then " tpm.baseline=require" (or that
    // token alone) when a seal / require token was present.
    crypto::Sha256Ctx ctx;
    crypto::Sha256Init(ctx);
    bool first = true;
    bool require = false;
    auto emit = [&](const char* t, const char* end)
    {
        if (!first)
        {
            const u8 space = ' ';
            crypto::Sha256Update(ctx, &space, 1);
        }
        crypto::Sha256Update(ctx, reinterpret_cast<const u8*>(t), static_cast<u32>(end - t));
        first = false;
    };
    if (cmdline != nullptr)
    {
        // Index-based scan: never forms a pointer past the string's end.
        u32 i = 0;
        while (i < kMaxCmdlineScanBytes && cmdline[i] != '\0')
        {
            while (i < kMaxCmdlineScanBytes && (cmdline[i] == ' ' || cmdline[i] == '\t'))
                ++i;
            if (i == kMaxCmdlineScanBytes || cmdline[i] == '\0')
                break;

            const u32 token = i;
            while (i < kMaxCmdlineScanBytes && cmdline[i] != '\0' && cmdline[i] != ' ' && cmdline[i] != '\t')
                ++i;

            switch (ClassifyBaselineToken(cmdline + token, cmdline + i))
            {
            case BaselineToken::Digest:
                continue;
            case BaselineToken::Seal:
            case BaselineToken::Require:
                require = true;
                continue;
            case BaselineToken::NotBaseline:
            case BaselineToken::Other:
            default:
                emit(cmdline + token, cmdline + i);
                break;
            }
        }
        if (i == kMaxCmdlineScanBytes)
        {
            // Longer than the scan bound: refuse to measure a prefix.
            crypto::Sha256Final(ctx, out);
            crypto::VolatileZero(out, wire::kSha256DigestSize);
            return false;
        }
    }
    if (require)
        emit(kMeasuredRequire, kMeasuredRequire + sizeof(kMeasuredRequire) - 1);
    crypto::Sha256Final(ctx, out);
    return true;
}

/// Extend one PCR with SHA-256 over `data`.
bool MeasureInto(u32 pcr_index, const u8* data, u32 length)
{
    u8 digest[wire::kSha256DigestSize];
    crypto::Sha256Hash(data, length, digest);
    return TpmPcrExtend(pcr_index, digest).has_value();
}

/// Extend one PCR with an already computed SHA-256 measurement.
bool MeasureDigestInto(u32 pcr_index, const u8 digest[wire::kSha256DigestSize])
{
    return TpmPcrExtend(pcr_index, digest).has_value();
}

/// Fold the composite PCR set into one digest, reading each value back
/// from the chip rather than trusting our own arithmetic — that is what
/// makes anything ELSE that extended a PCR visible.
bool ComputeCompositeDigest(u8 out[wire::kSha256DigestSize])
{
    crypto::Sha256Ctx ctx;
    crypto::Sha256Init(ctx);

    for (u32 i = 0; i < kMeasuredPcrCount; ++i)
    {
        const u32 pcr = kMeasuredPcrs[i];
        u8 value[wire::kSha256DigestSize];
        if (!TpmPcrRead(pcr, value).has_value())
        {
            KLOG_WARN_V("drivers/tpm", "composite boot digest abandoned: PCR read failed", pcr);
            return false;
        }
        // Per-PCR prefix, so an operator chasing an unexpected CHANGED
        // can see WHICH measurement moved instead of only that the
        // composite did. Debug-gated; a clean boot stays quiet.
        u64 prefix = 0;
        for (u32 b = 0; b < 8; ++b)
            prefix = (prefix << 8) | value[b];
        KLOG_DEBUG_V("drivers/tpm", "composite PCR index", pcr);
        KLOG_DEBUG_V("drivers/tpm", "composite PCR prefix", prefix);

        crypto::Sha256Update(ctx, value, wire::kSha256DigestSize);
    }

    crypto::Sha256Final(ctx, out);
    return true;
}

bool DigestsEqual(const u8* a, const u8* b)
{
    return crypto::ConstTimeEqual(a, b, wire::kSha256DigestSize);
}

constexpr u32 kBaselineMacLabelBytes = 22u;
constexpr u8 kBaselineMacLabel[kBaselineMacLabelBytes] = {'d', 'u', 'e', 't', 'o', 's', '-', 't', 'p', 'm', '-',
                                                          'b', 'a', 's', 'e', 'l', 'i', 'n', 'e', '-', 'v', '1'};
constexpr u32 kBaselineCanonicalMacBytes = 104u;

void CopyBytesLocal(u8* dst, const u8* src, u32 len)
{
    for (u32 i = 0u; i < len; ++i)
    {
        dst[i] = src[i];
    }
}

u16 ReadBe16Local(const u8* p)
{
    return static_cast<u16>((static_cast<u16>(p[0]) << 8u) | static_cast<u16>(p[1]));
}

u32 ReadBe32Local(const u8* p)
{
    return (static_cast<u32>(p[0]) << 24u) | (static_cast<u32>(p[1]) << 16u) | (static_cast<u32>(p[2]) << 8u) |
           static_cast<u32>(p[3]);
}

void WriteBe16Local(u8* p, u16 v)
{
    p[0] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[1] = static_cast<u8>(v & 0xFFu);
}

void WriteBe32Local(u8* p, u32 v)
{
    p[0] = static_cast<u8>((v >> 24u) & 0xFFu);
    p[1] = static_cast<u8>((v >> 16u) & 0xFFu);
    p[2] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[3] = static_cast<u8>(v & 0xFFu);
}

void WriteBe64Local(u8* p, u64 v)
{
    WriteBe32Local(p + 0u, static_cast<u32>((v >> 32u) & 0xFFFFFFFFULL));
    WriteBe32Local(p + 4u, static_cast<u32>(v & 0xFFFFFFFFULL));
}

/// Reset `bank` to platform-reset PCR values: all-0xFF for the DRTM PCRs
/// 17-22, all-zero for every other PCR, no events replayed.
void ResetReplayBank(TpmPcrBankSnapshot* bank)
{
    crypto::VolatileZero(bank, sizeof(*bank));
    for (u32 p = kTpmDrtmPcrFirst; p <= kTpmDrtmPcrLast; ++p)
    {
        for (u32 b = 0u; b < kTpmMeasureDigestBytes; ++b)
        {
            bank->values[p][b] = 0xFFu;
        }
    }
}

void ExtendPcrValue(u8 pcr_value[kTpmMeasureDigestBytes], const u8 measurement[kTpmMeasureDigestBytes])
{
    crypto::Sha256Ctx ctx;
    u8 next[kTpmMeasureDigestBytes];
    crypto::Sha256Init(ctx);
    crypto::Sha256Update(ctx, pcr_value, kTpmMeasureDigestBytes);
    crypto::Sha256Update(ctx, measurement, kTpmMeasureDigestBytes);
    crypto::Sha256Final(ctx, next);
    CopyBytesLocal(pcr_value, next, kTpmMeasureDigestBytes);
}

bool ComputeBankCompositeAndPolicy(const u8 hardware_pcrs[kTpmMeasurePcrCount][kTpmMeasureDigestBytes], u32 pcr_mask,
                                   u8 out_composite[kTpmMeasureDigestBytes], u8 out_policy[kTpmMeasureDigestBytes])
{
    if (hardware_pcrs == nullptr || out_composite == nullptr || out_policy == nullptr ||
        PopcountPcrMask(pcr_mask) == 0u)
    {
        return false;
    }

    crypto::Sha256Ctx ctx;
    crypto::Sha256Init(ctx);
    for (u32 p = 0u; p < kTpmMeasurePcrCount; ++p)
    {
        if ((pcr_mask & (1u << p)) != 0u)
        {
            crypto::Sha256Update(ctx, hardware_pcrs[p], kTpmMeasureDigestBytes);
        }
    }
    crypto::Sha256Final(ctx, out_composite);

    return ComputePcrPolicyDigest(pcr_mask, out_composite, out_policy);
}

void DeriveBaselineMacKey(const u8 sealed_key[kTpmMeasureDigestBytes], const u8 salt[kTpmBaselineSaltBytes],
                          const u8 policy_digest[kTpmMeasureDigestBytes], u8 out_mac_key[kTpmMeasureDigestBytes])
{
    constexpr u32 kKdfInBytes = kBaselineMacLabelBytes + kTpmBaselineSaltBytes + kTpmMeasureDigestBytes;
    u8 kdf_in[kKdfInBytes];
    crypto::ScopeWipe wipe_in{kdf_in, sizeof(kdf_in)};

    u32 pos = 0u;
    CopyBytesLocal(kdf_in + pos, kBaselineMacLabel, kBaselineMacLabelBytes);
    pos += kBaselineMacLabelBytes;
    CopyBytesLocal(kdf_in + pos, salt, kTpmBaselineSaltBytes);
    pos += kTpmBaselineSaltBytes;
    CopyBytesLocal(kdf_in + pos, policy_digest, kTpmMeasureDigestBytes);
    pos += kTpmMeasureDigestBytes;

    crypto::HmacSha256(sealed_key, kTpmMeasureDigestBytes, kdf_in, pos, out_mac_key);
}

void SerializeBaselineForMac(const TpmSealedBaselineManifest& manifest, u8 out[kBaselineCanonicalMacBytes])
{
    u32 pos = 0u;
    WriteBe32Local(out + pos, manifest.magic);
    pos += 4u;
    WriteBe16Local(out + pos, manifest.version);
    pos += 2u;
    WriteBe16Local(out + pos, manifest.flags);
    pos += 2u;
    WriteBe32Local(out + pos, manifest.pcr_mask);
    pos += 4u;
    WriteBe32Local(out + pos, manifest.event_count);
    pos += 4u;
    WriteBe64Local(out + pos, manifest.policy_epoch);
    pos += 8u;
    CopyBytesLocal(out + pos, manifest.salt, kTpmBaselineSaltBytes);
    pos += kTpmBaselineSaltBytes;
    CopyBytesLocal(out + pos, manifest.expected_composite_digest, kTpmMeasureDigestBytes);
    pos += kTpmMeasureDigestBytes;
    CopyBytesLocal(out + pos, manifest.pcr_policy_digest, kTpmMeasureDigestBytes);
}

void SerialWriteDigest(const u8* digest)
{
    char text[wire::kSha256DigestSize * 2 + 1];
    for (u32 i = 0; i < wire::kSha256DigestSize; ++i)
    {
        const u8 hi = static_cast<u8>(digest[i] >> 4);
        const u8 lo = static_cast<u8>(digest[i] & 0xF);
        text[i * 2] = static_cast<char>(hi < 10 ? '0' + hi : 'a' + hi - 10);
        text[i * 2 + 1] = static_cast<char>(lo < 10 ? '0' + lo : 'a' + lo - 10);
    }
    text[wire::kSha256DigestSize * 2] = '\0';
    arch::SerialWrite(text);
}

} // namespace

const char* BootIntegrityName(BootIntegrity state)
{
    switch (state)
    {
    case BootIntegrity::NoTpm:
        return "no-tpm";
    case BootIntegrity::NotMeasured:
        return "not-measured";
    case BootIntegrity::Unpinned:
        return "unpinned";
    case BootIntegrity::Match:
        return "match";
    case BootIntegrity::Changed:
        return "CHANGED";
    }
    return "<unknown>";
}

BootIntegrity TpmBootIntegrity()
{
    return LoadState();
}

bool TpmBootDigest(u8 out[32])
{
    if (!g_have_digest || out == nullptr)
        return false;
    for (u32 i = 0; i < wire::kSha256DigestSize; ++i)
        out[i] = g_digest[i];
    return true;
}

void TpmMeasureBoot(const char* cmdline)
{
    if (!TpmPresent())
    {
        StoreState(BootIntegrity::NoTpm);
        arch::SerialWrite("[tpm-measure] boot-integrity=no-tpm\n");
        return;
    }

    // 1. Kernel identity. The git hash pins the source; the branch
    //    disambiguates two builds of the same commit on different
    //    lanes. The build TIMESTAMP is deliberately excluded — it
    //    changes on every rebuild of identical source and would make
    //    the tripwire fire on a no-op recompile.
    const char* identity = DUETOS_GIT_HASH " " DUETOS_GIT_BRANCH;
    if (!MeasureInto(kPcrKernelIdentity, reinterpret_cast<const u8*>(identity), StringLength(identity, 256)))
    {
        StoreState(BootIntegrity::NotMeasured);
        arch::SerialWrite("[tpm-measure] boot-integrity=not-measured (kernel identity extend failed)\n");
        return;
    }

    // 2. Kernel command line, minus a pinned baseline digest (the
    //    seal / require policy IS measured).
    u8 cmdline_digest[wire::kSha256DigestSize];
    if (!HashCmdlineForMeasurement(cmdline, cmdline_digest))
    {
        StoreState(BootIntegrity::NotMeasured);
        KLOG_WARN_V("drivers/tpm", "command line longer than the measurement scan bound", kMaxCmdlineScanBytes);
        arch::SerialWrite("[tpm-measure] boot-integrity=not-measured (cmdline too long)\n");
        return;
    }
    if (!MeasureDigestInto(kPcrKernelCmdline, cmdline_digest))
    {
        StoreState(BootIntegrity::NotMeasured);
        arch::SerialWrite("[tpm-measure] boot-integrity=not-measured (cmdline extend failed)\n");
        return;
    }

    // 3. Composite over PCR 0..9, read back from the chip so that
    //    firmware's own measurements are included and so that anything
    //    else that touched a PCR shows up.
    if (!ComputeCompositeDigest(g_digest))
    {
        StoreState(BootIntegrity::NotMeasured);
        arch::SerialWrite("[tpm-measure] boot-integrity=not-measured (composite read failed)\n");
        return;
    }
    g_have_digest = true;

    // 4. Compare against the pinned baseline, if the operator gave one.
    //    Only a full 64-hex-digit token is a pin, wherever it stands
    //    relative to tpm.baseline=require / seal.
    u8 baseline[wire::kSha256DigestSize] = {};
    bool malformed_pin = false;
    const bool have_baseline = FindPinnedDigest(cmdline, baseline, &malformed_pin);
    if (malformed_pin)
    {
        KLOG_WARN("drivers/tpm", "tpm.baseline= value is not a 64-hex-digit digest, seal or require: ignored as a "
                                 "pin and measured as written");
    }

    if (!have_baseline)
    {
        StoreState(BootIntegrity::Unpinned);
        arch::SerialWrite("[tpm-measure] boot-integrity=unpinned digest=");
        SerialWriteDigest(g_digest);
        arch::SerialWrite("\n[tpm-measure] pin it with tpm.baseline=<that digest> to arm the tripwire\n");
        arch::SerialWrite("[tpm-measure] note: this only holds if editing the boot config leaves the\n");
        arch::SerialWrite("[tpm-measure]   boot IMAGE unchanged, since PCR 4 measures that image\n");
        return;
    }

    if (DigestsEqual(g_digest, baseline))
    {
        StoreState(BootIntegrity::Match);
        arch::SerialWrite("[tpm-measure] boot-integrity=match\n");
        return;
    }

    // A changed boot chain is the whole reason this exists, so it is
    // loud — but it is a WARN, not a panic. The tripwire's job is to
    // tell the machine's owner, not to decide for them whether the
    // change was legitimate. Refusing to boot on a PCR mismatch is
    // precisely the lock-out behaviour this design set out to avoid.
    StoreState(BootIntegrity::Changed);
    KLOG_WARN("drivers/tpm", "measured boot: the boot chain has CHANGED since the pinned baseline");
    arch::SerialWrite("[tpm-measure] boot-integrity=CHANGED digest=");
    SerialWriteDigest(g_digest);
    arch::SerialWrite("\n");
}

const char* TpmSealedBaselineOutcomeName(TpmSealedBaselineOutcome outcome)
{
    switch (outcome)
    {
    case TpmSealedBaselineOutcome::NotChecked:
        return "not-checked";
    case TpmSealedBaselineOutcome::NoStore:
        return "no-store";
    case TpmSealedBaselineOutcome::Verified:
        return "verified";
    case TpmSealedBaselineOutcome::Provisioned:
        return "provisioned";
    case TpmSealedBaselineOutcome::Mismatch:
        return "MISMATCH";
    case TpmSealedBaselineOutcome::StoreCorrupt:
        return "STORE-CORRUPT";
    case TpmSealedBaselineOutcome::Error:
        return "error";
    case TpmSealedBaselineOutcome::StoreMissing:
        return "STORE-MISSING";
    }
    return "<unknown>";
}

void TpmApplySealedBaselineOutcome(TpmSealedBaselineOutcome outcome)
{
    __atomic_store_n(&g_sealed_outcome, static_cast<u8>(outcome), __ATOMIC_RELEASE);
    if (LoadState() == BootIntegrity::NoTpm)
    {
        return;
    }
    switch (outcome)
    {
    case TpmSealedBaselineOutcome::Verified:
        StoreMatchUnlessChanged();
        arch::SerialWrite("[tpm-measure] sealed-baseline=verified\n");
        return;
    case TpmSealedBaselineOutcome::Mismatch:
    case TpmSealedBaselineOutcome::StoreCorrupt:
    case TpmSealedBaselineOutcome::StoreMissing:
    case TpmSealedBaselineOutcome::Error:
        StoreState(BootIntegrity::Changed);
        KLOG_WARN("drivers/tpm", "measured boot: sealed baseline check FAILED");
        arch::SerialWrite("[tpm-measure] boot-integrity=CHANGED sealed-baseline=");
        arch::SerialWrite(TpmSealedBaselineOutcomeName(outcome));
        arch::SerialWrite("\n");
        return;
    case TpmSealedBaselineOutcome::NoStore:
        // No TPMBASE.DAT AND no proven baseline NV epoch counter (undefined,
        // foreign, never incremented, or its NV_ReadPublic failed): nothing
        // proves this TPM was ever provisioned (a deleted store next to a
        // counter proven to exist is StoreMissing). Still loud: an owner who
        // undefined the counter as well, or a ReadPublic that fails, looks
        // the same, which `tpm.baseline=require` catches.
        KLOG_WARN("drivers/tpm", "measured boot: NO sealed baseline (no TPMBASE.DAT, no proven NV epoch counter); "
                                 "verdict stays UNPINNED");
        arch::SerialWrite("[tpm-measure] sealed-baseline=no-store boot-integrity stays UNPINNED: never\n");
        arch::SerialWrite("[tpm-measure]   provisioned (no TPMBASE.DAT, no proven NV epoch counter); provisioned\n");
        arch::SerialWrite("[tpm-measure]   machines should boot with tpm.baseline=require\n");
        return;
    case TpmSealedBaselineOutcome::NotChecked:
    case TpmSealedBaselineOutcome::Provisioned:
        arch::SerialWrite("[tpm-measure] sealed-baseline=");
        arch::SerialWrite(TpmSealedBaselineOutcomeName(outcome));
        arch::SerialWrite("\n");
        return;
    }
}

TpmSealedBaselineOutcome TpmSealedBaselineLastOutcome()
{
    return static_cast<TpmSealedBaselineOutcome>(__atomic_load_n(&g_sealed_outcome, __ATOMIC_ACQUIRE));
}

const char* TpmReplayStatusName(TpmReplayStatus status)
{
    switch (status)
    {
    case TpmReplayStatus::Ok:
        return "ok";
    case TpmReplayStatus::InvalidArgument:
        return "invalid-argument";
    case TpmReplayStatus::TruncatedLog:
        return "truncated-log";
    case TpmReplayStatus::InvalidPcrIndex:
        return "invalid-pcr-index";
    case TpmReplayStatus::EventLimitExceeded:
        return "event-limit-exceeded";
    case TpmReplayStatus::PcrDivergence:
        return "pcr-divergence";
    case TpmReplayStatus::MalformedLog:
        return "malformed-log";
    }
    return "<unknown>";
}

const char* TpmBaselineVerifyStatusName(TpmBaselineVerifyStatus status)
{
    switch (status)
    {
    case TpmBaselineVerifyStatus::Verified:
        return "verified";
    case TpmBaselineVerifyStatus::InvalidArgument:
        return "invalid-argument";
    case TpmBaselineVerifyStatus::MalformedManifest:
        return "malformed-manifest";
    case TpmBaselineVerifyStatus::RollbackRejected:
        return "rollback-rejected";
    case TpmBaselineVerifyStatus::PcrMaskMismatch:
        return "pcr-mask-mismatch";
    case TpmBaselineVerifyStatus::PcrDigestDivergence:
        return "pcr-digest-divergence";
    case TpmBaselineVerifyStatus::PolicyDigestDivergence:
        return "policy-digest-divergence";
    case TpmBaselineVerifyStatus::HmacTamper:
        return "hmac-tamper";
    case TpmBaselineVerifyStatus::EventLogDivergence:
        return "event-log-divergence";
    }
    return "<unknown>";
}

TpmReplayStatus TpmReplayEventLogToPcr(const TpmEventLogEntry* entries, u32 entry_count, u32 expected_entry_count,
                                       TpmPcrBankSnapshot* out_bank, const u8 (*hardware_pcrs)[kTpmMeasureDigestBytes],
                                       u32 verify_pcr_mask, u8 pcr0_startup_locality)
{
    if (out_bank == nullptr)
    {
        return TpmReplayStatus::InvalidArgument;
    }
    ResetReplayBank(out_bank);
    if (pcr0_startup_locality > 4u)
    {
        return TpmReplayStatus::InvalidArgument;
    }
    out_bank->values[0][kTpmMeasureDigestBytes - 1u] = pcr0_startup_locality;

    if ((verify_pcr_mask >> kTpmMeasurePcrCount) != 0u)
    {
        return TpmReplayStatus::InvalidPcrIndex;
    }
    if (expected_entry_count > kTpmEventLogMaxEntries || entry_count > kTpmEventLogMaxEntries)
    {
        return TpmReplayStatus::EventLimitExceeded;
    }
    if (expected_entry_count == 0u || entry_count != expected_entry_count)
    {
        return TpmReplayStatus::TruncatedLog;
    }
    if (entries == nullptr)
    {
        return TpmReplayStatus::InvalidArgument;
    }

    for (u32 i = 0u; i < entry_count; ++i)
    {
        const u32 pcr = entries[i].pcr_index;
        if (pcr >= kTpmMeasurePcrCount)
        {
            crypto::VolatileZero(out_bank, sizeof(*out_bank));
            return TpmReplayStatus::InvalidPcrIndex;
        }
        ExtendPcrValue(out_bank->values[pcr], entries[i].digest);
        out_bank->extended_mask |= (1u << pcr);
        ++out_bank->replayed_events;
    }

    if (hardware_pcrs != nullptr)
    {
        const u32 check_mask = (verify_pcr_mask != 0u) ? verify_pcr_mask : out_bank->extended_mask;
        if (check_mask == 0u)
        {
            return TpmReplayStatus::PcrDivergence;
        }
        for (u32 p = 0u; p < kTpmMeasurePcrCount; ++p)
        {
            if ((check_mask & (1u << p)) != 0u)
            {
                if (!crypto::ConstTimeEqual(out_bank->values[p], hardware_pcrs[p], kTpmMeasureDigestBytes))
                {
                    return TpmReplayStatus::PcrDivergence;
                }
            }
        }
    }

    return TpmReplayStatus::Ok;
}

TpmReplayStatus TpmReplaySerializedEventLogToPcr(const u8* buf, u32 len, TpmPcrBankSnapshot* out_bank,
                                                 const u8 (*hardware_pcrs)[kTpmMeasureDigestBytes], u32 verify_pcr_mask)
{
    if (out_bank == nullptr)
    {
        return TpmReplayStatus::InvalidArgument;
    }
    ResetReplayBank(out_bank);

    if (buf == nullptr)
    {
        return TpmReplayStatus::InvalidArgument;
    }
    if ((verify_pcr_mask >> kTpmMeasurePcrCount) != 0u)
    {
        return TpmReplayStatus::InvalidPcrIndex;
    }
    if (len < kTpmEventLogHeaderWireBytes)
    {
        return TpmReplayStatus::TruncatedLog;
    }

    const u32 magic = ReadBe32Local(buf + 0u);
    const u16 version = ReadBe16Local(buf + 4u);
    const u16 reserved = ReadBe16Local(buf + 6u);
    const u32 expected_count = ReadBe32Local(buf + 8u);

    if (magic != kTpmEventLogMagic || version != kTpmEventLogVersion || reserved != 0u)
    {
        return TpmReplayStatus::MalformedLog;
    }
    if (expected_count == 0u)
    {
        return TpmReplayStatus::TruncatedLog;
    }
    if (expected_count > kTpmEventLogMaxEntries)
    {
        return TpmReplayStatus::EventLimitExceeded;
    }

    const u32 required_bytes = kTpmEventLogHeaderWireBytes + expected_count * kTpmEventLogEntryWireBytes;
    if (len < required_bytes)
    {
        return TpmReplayStatus::TruncatedLog;
    }
    if (len > required_bytes)
    {
        return TpmReplayStatus::MalformedLog;
    }

    for (u32 i = 0u; i < expected_count; ++i)
    {
        const u32 off = kTpmEventLogHeaderWireBytes + i * kTpmEventLogEntryWireBytes;
        const u32 pcr = ReadBe32Local(buf + off);
        if (pcr >= kTpmMeasurePcrCount)
        {
            crypto::VolatileZero(out_bank, sizeof(*out_bank));
            return TpmReplayStatus::InvalidPcrIndex;
        }
        ExtendPcrValue(out_bank->values[pcr], buf + off + 8u);
        out_bank->extended_mask |= (1u << pcr);
        ++out_bank->replayed_events;
    }

    if (hardware_pcrs != nullptr)
    {
        const u32 check_mask = (verify_pcr_mask != 0u) ? verify_pcr_mask : out_bank->extended_mask;
        if (check_mask == 0u)
        {
            return TpmReplayStatus::PcrDivergence;
        }
        for (u32 p = 0u; p < kTpmMeasurePcrCount; ++p)
        {
            if ((check_mask & (1u << p)) != 0u)
            {
                if (!crypto::ConstTimeEqual(out_bank->values[p], hardware_pcrs[p], kTpmMeasureDigestBytes))
                {
                    return TpmReplayStatus::PcrDivergence;
                }
            }
        }
    }

    return TpmReplayStatus::Ok;
}

bool TpmSealGoldenBaseline(const u8 hardware_pcrs[kTpmMeasurePcrCount][kTpmMeasureDigestBytes], u32 pcr_mask,
                           u64 policy_epoch, const u8 sealed_key[kTpmMeasureDigestBytes],
                           const u8 salt[kTpmBaselineSaltBytes], u32 event_count, u16 flags,
                           TpmSealedBaselineManifest* out_manifest)
{
    if (out_manifest != nullptr)
    {
        crypto::VolatileZero(out_manifest, sizeof(*out_manifest));
    }
    if (hardware_pcrs == nullptr || sealed_key == nullptr || salt == nullptr || out_manifest == nullptr)
    {
        return false;
    }
    if (PopcountPcrMask(pcr_mask) == 0u || (flags & ~kTpmBaselineFlagValidMask) != 0u ||
        event_count > kTpmEventLogMaxEntries)
    {
        return false;
    }
    if ((flags & kTpmBaselineFlagRequireEventLog) != 0u && event_count == 0u)
    {
        return false;
    }

    u8 composite[kTpmMeasureDigestBytes];
    u8 policy_digest[kTpmMeasureDigestBytes];
    if (!ComputeBankCompositeAndPolicy(hardware_pcrs, pcr_mask, composite, policy_digest))
    {
        return false;
    }

    out_manifest->magic = kTpmBaselineMagic;
    out_manifest->version = kTpmBaselineVersion;
    out_manifest->flags = flags;
    out_manifest->pcr_mask = pcr_mask;
    out_manifest->event_count = event_count;
    out_manifest->policy_epoch = policy_epoch;
    CopyBytesLocal(out_manifest->salt, salt, kTpmBaselineSaltBytes);
    CopyBytesLocal(out_manifest->expected_composite_digest, composite, kTpmMeasureDigestBytes);
    CopyBytesLocal(out_manifest->pcr_policy_digest, policy_digest, kTpmMeasureDigestBytes);

    u8 mac_key[kTpmMeasureDigestBytes];
    u8 canonical[kBaselineCanonicalMacBytes];
    crypto::ScopeWipe wipe_mac_key{mac_key, sizeof(mac_key)};
    crypto::ScopeWipe wipe_canonical{canonical, sizeof(canonical)};

    DeriveBaselineMacKey(sealed_key, out_manifest->salt, out_manifest->pcr_policy_digest, mac_key);
    SerializeBaselineForMac(*out_manifest, canonical);
    crypto::HmacSha256(mac_key, kTpmMeasureDigestBytes, canonical, kBaselineCanonicalMacBytes, out_manifest->hmac_tag);
    return true;
}

TpmBaselineVerifyStatus TpmVerifySealedBaseline(const TpmSealedBaselineManifest& manifest,
                                                const u8 hardware_pcrs[kTpmMeasurePcrCount][kTpmMeasureDigestBytes],
                                                const u8 sealed_key[kTpmMeasureDigestBytes], u64 min_epoch,
                                                u32 required_pcr_mask, const TpmEventLogEntry* event_log,
                                                u32 event_log_count)
{
    if (hardware_pcrs == nullptr || sealed_key == nullptr)
    {
        return TpmBaselineVerifyStatus::InvalidArgument;
    }
    if ((required_pcr_mask >> kTpmMeasurePcrCount) != 0u)
    {
        return TpmBaselineVerifyStatus::InvalidArgument;
    }
    if (manifest.magic != kTpmBaselineMagic || manifest.version != kTpmBaselineVersion ||
        (manifest.flags & ~kTpmBaselineFlagValidMask) != 0u || PopcountPcrMask(manifest.pcr_mask) == 0u ||
        manifest.event_count > kTpmEventLogMaxEntries)
    {
        return TpmBaselineVerifyStatus::MalformedManifest;
    }
    if ((manifest.flags & kTpmBaselineFlagRequireEventLog) != 0u && manifest.event_count == 0u)
    {
        return TpmBaselineVerifyStatus::MalformedManifest;
    }
    if (manifest.policy_epoch < min_epoch)
    {
        return TpmBaselineVerifyStatus::RollbackRejected;
    }
    if (required_pcr_mask != 0u && (manifest.pcr_mask & required_pcr_mask) != required_pcr_mask)
    {
        return TpmBaselineVerifyStatus::PcrMaskMismatch;
    }

    u8 live_composite[kTpmMeasureDigestBytes];
    u8 live_policy_digest[kTpmMeasureDigestBytes];
    if (!ComputeBankCompositeAndPolicy(hardware_pcrs, manifest.pcr_mask, live_composite, live_policy_digest))
    {
        return TpmBaselineVerifyStatus::MalformedManifest;
    }

    if (!crypto::ConstTimeEqual(live_composite, manifest.expected_composite_digest, kTpmMeasureDigestBytes))
    {
        return TpmBaselineVerifyStatus::PcrDigestDivergence;
    }
    if (!crypto::ConstTimeEqual(live_policy_digest, manifest.pcr_policy_digest, kTpmMeasureDigestBytes))
    {
        return TpmBaselineVerifyStatus::PolicyDigestDivergence;
    }

    u8 mac_key[kTpmMeasureDigestBytes];
    u8 canonical[kBaselineCanonicalMacBytes];
    crypto::ScopeWipe wipe_mac_key{mac_key, sizeof(mac_key)};
    crypto::ScopeWipe wipe_canonical{canonical, sizeof(canonical)};

    DeriveBaselineMacKey(sealed_key, manifest.salt, live_policy_digest, mac_key);
    SerializeBaselineForMac(manifest, canonical);
    if (!crypto::HmacSha256Verify(mac_key, kTpmMeasureDigestBytes, canonical, kBaselineCanonicalMacBytes,
                                  manifest.hmac_tag, kTpmMeasureDigestBytes))
    {
        return TpmBaselineVerifyStatus::HmacTamper;
    }

    if ((manifest.flags & kTpmBaselineFlagRequireEventLog) != 0u || event_log != nullptr)
    {
        TpmPcrBankSnapshot replayed{};
        const TpmReplayStatus replay_status = TpmReplayEventLogToPcr(event_log, event_log_count, manifest.event_count,
                                                                     &replayed, hardware_pcrs, manifest.pcr_mask);
        if (replay_status != TpmReplayStatus::Ok)
        {
            return TpmBaselineVerifyStatus::EventLogDivergence;
        }
    }

    return TpmBaselineVerifyStatus::Verified;
}

void TpmMeasureSelfTest()
{
    // Composite folding must be order-sensitive and value-sensitive:
    // a digest that ignored either would report "match" across a real
    // change, which is the one failure mode that matters here.
    u8 pcrs_a[kMeasuredPcrCount][wire::kSha256DigestSize] = {};
    u8 pcrs_b[kMeasuredPcrCount][wire::kSha256DigestSize] = {};
    pcrs_b[3][0] = 1;

    crypto::Sha256Ctx ctx;
    u8 digest_a[wire::kSha256DigestSize];
    u8 digest_b[wire::kSha256DigestSize];

    crypto::Sha256Init(ctx);
    for (u32 i = 0; i < kMeasuredPcrCount; ++i)
        crypto::Sha256Update(ctx, pcrs_a[i], wire::kSha256DigestSize);
    crypto::Sha256Final(ctx, digest_a);

    crypto::Sha256Init(ctx);
    for (u32 i = 0; i < kMeasuredPcrCount; ++i)
        crypto::Sha256Update(ctx, pcrs_b[i], wire::kSha256DigestSize);
    crypto::Sha256Final(ctx, digest_b);

    KASSERT(!DigestsEqual(digest_a, digest_b), "drivers/tpm", "composite digest changes when one PCR changes");
    KASSERT(DigestsEqual(digest_a, digest_a), "drivers/tpm", "composite digest is stable");

    // The measured command line must be identical with and without the
    // baseline token, or pinning a baseline would change the digest
    // being pinned and a match could never happen. This is the property
    // that makes the tripwire usable at all, so it gets a guard.
    u8 without[wire::kSha256DigestSize];
    u8 with[wire::kSha256DigestSize];
    KASSERT(HashCmdlineForMeasurement("loglevel=debug selftests=full", without), "drivers/tpm", "cmdline measured");
    KASSERT(HashCmdlineForMeasurement(
                "loglevel=debug tpm.baseline=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff "
                "selftests=full",
                with),
            "drivers/tpm", "cmdline measured");
    KASSERT(DigestsEqual(without, with), "drivers/tpm", "measured cmdline is stable across pinning");

    // ...but a real configuration change must still move it.
    u8 changed[wire::kSha256DigestSize];
    KASSERT(HashCmdlineForMeasurement("loglevel=debug selftests=full evil=1", changed), "drivers/tpm",
            "cmdline measured");
    KASSERT(!DigestsEqual(changed, without), "drivers/tpm", "an added token still changes the measured cmdline");

    // ...and so must the sealed-baseline policy: dropping
    // tpm.baseline=require may not be invisible to the measurement.
    u8 required[wire::kSha256DigestSize];
    KASSERT(HashCmdlineForMeasurement("loglevel=debug tpm.baseline=require selftests=full", required), "drivers/tpm",
            "cmdline measured");
    KASSERT(!DigestsEqual(required, without), "drivers/tpm", "tpm.baseline=require is measured");

    // The baseline decoder must reject malformed operator input rather
    // than decode it into something that silently never matches.
    u8 decoded[wire::kSha256DigestSize];
    KASSERT(::duetos::core::HexDecode("00ff", 4, decoded, static_cast<u32>(sizeof(decoded))), "drivers/tpm",
            "hex decode accepts hex");
    KASSERT(decoded[0] == 0x00 && decoded[1] == 0xFF, "drivers/tpm", "hex decode is correct");
    KASSERT(!::duetos::core::HexDecode("00fg", 4, decoded, static_cast<u32>(sizeof(decoded))), "drivers/tpm",
            "hex decode rejects non-hex");
    KASSERT(!::duetos::core::HexDecode("0", 1, decoded, static_cast<u32>(sizeof(decoded))), "drivers/tpm",
            "hex decode rejects odd length");

    // Wave 25: PCR extend-chain replay + HMAC-SHA256 PCR-bound golden manifest.
    static TpmPcrBankSnapshot replay_snap;
    TpmEventLogEntry log[2] = {};
    log[0].pcr_index = 0u;
    log[0].event_type = 1u;
    crypto::Sha256Hash(reinterpret_cast<const u8*>("uefi-fw"), 7u, log[0].digest);
    log[1].pcr_index = 7u;
    log[1].event_type = 2u;
    crypto::Sha256Hash(reinterpret_cast<const u8*>("secure-boot"), 11u, log[1].digest);

    KASSERT(TpmReplayEventLogToPcr(log, 2u, 2u, &replay_snap) == TpmReplayStatus::Ok, "drivers/tpm",
            "event log replay succeeds");
    KASSERT(TpmReplayEventLogToPcr(log, 1u, 2u, &replay_snap) == TpmReplayStatus::TruncatedLog, "drivers/tpm",
            "truncated event log rejected");

    // Re-replay cleanly so replay_snap holds the valid hardware PCR baseline.
    KASSERT(TpmReplayEventLogToPcr(log, 2u, 2u, &replay_snap) == TpmReplayStatus::Ok, "drivers/tpm",
            "event log replay restores snapshot");

    u8 sealed_key[kTpmMeasureDigestBytes];
    u8 salt[kTpmBaselineSaltBytes];
    crypto::ScopeWipe wipe_key{sealed_key, sizeof(sealed_key)};
    for (u32 i = 0u; i < kTpmMeasureDigestBytes; ++i)
        sealed_key[i] = static_cast<u8>(0x3Au + i);
    for (u32 i = 0u; i < kTpmBaselineSaltBytes; ++i)
        salt[i] = static_cast<u8>(0x91u + i);

    const u32 mask = (1u << 0u) | (1u << 7u);
    TpmSealedBaselineManifest manifest{};
    KASSERT(TpmSealGoldenBaseline(replay_snap.values, mask, 4ULL, sealed_key, salt, 2u,
                                  kTpmBaselineFlagRequireEventLog | kTpmBaselineFlagImmutablePcrBound, &manifest),
            "drivers/tpm", "seal golden baseline succeeds");
    KASSERT(TpmVerifySealedBaseline(manifest, replay_snap.values, sealed_key, 4ULL, mask, log, 2u) ==
                TpmBaselineVerifyStatus::Verified,
            "drivers/tpm", "sealed baseline verifies against matching PCRs + log");

    manifest.hmac_tag[0] = static_cast<u8>(manifest.hmac_tag[0] ^ 0x01u);
    KASSERT(TpmVerifySealedBaseline(manifest, replay_snap.values, sealed_key, 4ULL, mask, log, 2u) ==
                TpmBaselineVerifyStatus::HmacTamper,
            "drivers/tpm", "single-bit HMAC tamper rejected");
    manifest.hmac_tag[0] = static_cast<u8>(manifest.hmac_tag[0] ^ 0x01u);

    replay_snap.values[7][0] = static_cast<u8>(replay_snap.values[7][0] ^ 0x80u);
    KASSERT(TpmVerifySealedBaseline(manifest, replay_snap.values, sealed_key, 4ULL, mask, log, 2u) ==
                TpmBaselineVerifyStatus::PcrDigestDivergence,
            "drivers/tpm", "single-bit PCR divergence rejected");

    arch::SerialWrite("[tpm-measure-selftest] PASS\n");
}

} // namespace duetos::drivers::tpm
