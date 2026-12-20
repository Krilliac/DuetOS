#include "drivers/tpm/tpm_crb_fde.h"

#include "arch/x86_64/serial.h"
#include "crypto/hmac.h"
#include "crypto/wipe.h"
#include "debug/probes.h"
#include "util/wrap_arith.h"

namespace duetos::drivers::tpm::crb
{

using ::duetos::core::Err;
using ::duetos::core::ErrorCode;
using ::duetos::core::Result;

namespace
{

#if defined(__clang__) || defined(__GNUC__)
#define DUETOS_CRB_FDE_NOINLINE __attribute__((noinline))
#elif defined(_MSC_VER)
#define DUETOS_CRB_FDE_NOINLINE __declspec(noinline)
#else
#define DUETOS_CRB_FDE_NOINLINE
#endif

constexpr u32 kVmkKdfLabelBytes = 17u;
constexpr u8 kVmkKdfLabel[kVmkKdfLabelBytes] = {'d', 'u', 'e', 't', 'o', 's', '-', 'f', 'd',
                                                'e', '-', 'v', 'm', 'k', '-', 'v', '1'};

constexpr u32 kNonceKdfLabelBytes = 19u;
constexpr u8 kNonceKdfLabel[kNonceKdfLabelBytes] = {'d', 'u', 'e', 't', 'o', 's', '-', 'f', 'd', 'e',
                                                    '-', 'n', 'o', 'n', 'c', 'e', '-', 'v', '1'};

void CopyBytes(u8* dst, const u8* src, usize len)
{
    for (usize i = 0u; i < len; ++i)
    {
        dst[i] = src[i];
    }
}

void WriteBe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>((v >> 24u) & 0xFFu);
    p[1] = static_cast<u8>((v >> 16u) & 0xFFu);
    p[2] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[3] = static_cast<u8>(v & 0xFFu);
}

void WriteBe64(u8* p, u64 v)
{
    WriteBe32(p + 0u, static_cast<u32>((v >> 32u) & 0xFFFFFFFFULL));
    WriteBe32(p + 4u, static_cast<u32>(v & 0xFFFFFFFFULL));
}

// ---------------------------------------------------------------------------
// Constant-time NIST SP 800-38D GHASH + CTR32 primitives for AES-256-GCM
// ---------------------------------------------------------------------------

void Xor16(u8 dst[16], const u8 a[16], const u8 b[16])
{
    for (u32 i = 0u; i < 16u; ++i)
    {
        dst[i] = static_cast<u8>(a[i] ^ b[i]);
    }
}

void GfMul(u8 z_out[16], const u8 x_in[16], const u8 y_in[16])
{
    u8 v_reg[16];
    crypto::ScopeWipe wipe_v{v_reg, sizeof(v_reg)};
    for (u32 i = 0u; i < 16u; ++i)
    {
        z_out[i] = 0u;
        v_reg[i] = x_in[i];
    }

    for (u32 byte_idx = 0u; byte_idx < 16u; ++byte_idx)
    {
        for (u32 bit_idx = 0u; bit_idx < 8u; ++bit_idx)
        {
            const u8 y_bit = static_cast<u8>((y_in[byte_idx] >> (7u - bit_idx)) & 1u);
            const u8 y_mask = crypto::ConstTimeBarrierU8(util::MaskFromBit8(y_bit));
            for (u32 i = 0u; i < 16u; ++i)
            {
                z_out[i] = static_cast<u8>(z_out[i] ^ static_cast<u8>(v_reg[i] & y_mask));
            }
            const u8 v_lsb = static_cast<u8>(v_reg[15] & 1u);
            for (u32 i = 16u; i-- > 1u;)
            {
                v_reg[i] = static_cast<u8>((v_reg[i] >> 1u) | static_cast<u8>((v_reg[i - 1u] & 1u) << 7u));
            }
            v_reg[0] = static_cast<u8>(v_reg[0] >> 1u);
            const u8 r_mask = crypto::ConstTimeBarrierU8(util::MaskFromBit8(v_lsb));
            v_reg[0] = static_cast<u8>(v_reg[0] ^ static_cast<u8>(0xE1u & r_mask));
        }
    }
}

void GhashBlock(u8 y_acc[16], const u8 h_subkey[16], const u8 block[16])
{
    Xor16(y_acc, y_acc, block);
    u8 tmp[16];
    crypto::ScopeWipe wipe_tmp{tmp, sizeof(tmp)};
    GfMul(tmp, y_acc, h_subkey);
    for (u32 i = 0u; i < 16u; ++i)
    {
        y_acc[i] = tmp[i];
    }
}

void GhashConsume(u8 y_acc[16], const u8 h_subkey[16], const u8* data, u32 len)
{
    u32 off = 0u;
    while ((len - off) >= 16u)
    {
        GhashBlock(y_acc, h_subkey, data + off);
        off += 16u;
    }
    if (off < len)
    {
        u8 padded[16] = {};
        crypto::ScopeWipe wipe_pad{padded, sizeof(padded)};
        for (u32 i = 0u; i < (len - off); ++i)
        {
            padded[i] = data[off + i];
        }
        GhashBlock(y_acc, h_subkey, padded);
    }
}

void GhashCompute(const u8 h_subkey[16], const u8* aad, u32 aad_len, const u8* ct, u32 ct_len, u8 out[16])
{
    u8 y_acc[16] = {};
    crypto::ScopeWipe wipe_y{y_acc, sizeof(y_acc)};
    if (aad_len > 0u)
    {
        GhashConsume(y_acc, h_subkey, aad, aad_len);
    }
    if (ct_len > 0u)
    {
        GhashConsume(y_acc, h_subkey, ct, ct_len);
    }

    u8 len_block[16] = {};
    WriteBe64(len_block + 0u, static_cast<u64>(aad_len) * 8ULL);
    WriteBe64(len_block + 8u, static_cast<u64>(ct_len) * 8ULL);
    GhashBlock(y_acc, h_subkey, len_block);
    CopyBytes(out, y_acc, 16u);
}

void Inc32(u8 ctr[16])
{
    for (u32 i = 16u; i-- > 12u;)
    {
        ctr[i] = static_cast<u8>(ctr[i] + 1u);
        if (ctr[i] != 0u)
        {
            return;
        }
    }
}

void Ctr32(const crypto::AesCtx& ctx, const u8 j0[16], const u8* in, u32 len, u8* out)
{
    u8 ctr[16];
    u8 ks[16];
    crypto::ScopeWipe wipe_ctr{ctr, sizeof(ctr)};
    crypto::ScopeWipe wipe_ks{ks, sizeof(ks)};

    CopyBytes(ctr, j0, 16u);
    Inc32(ctr);

    u32 off = 0u;
    while (off < len)
    {
        crypto::AesEncryptBlock(ctx, ctr, ks);
        const u32 rem = len - off;
        const u32 take = (rem >= 16u) ? 16u : rem;
        for (u32 i = 0u; i < take; ++i)
        {
            out[off + i] = static_cast<u8>(in[off + i] ^ ks[i]);
        }
        Inc32(ctr);
        off += take;
    }
}

// ---------------------------------------------------------------------------
// FDE header validation, KDF, AAD, and policy helpers
// ---------------------------------------------------------------------------

bool ValidateFdeHeaderFields(const FdeVolumeKeyHeader& hdr)
{
    if (hdr.magic != kFdeHeaderMagic || hdr.version != kFdeHeaderVersion)
    {
        return false;
    }
    if ((hdr.policy_flags & ~kFdePolicyValidMask) != 0u)
    {
        return false;
    }
    if (PopcountPcrMask(hdr.pcr_mask) == 0u)
    {
        return false;
    }
    if (hdr.sealed_vmk_len < kFdeSealedVmkMinWireBytes || hdr.sealed_vmk_len > kEnvelopeMaxWireBytes)
    {
        return false;
    }
    return true;
}

u32 BuildFdeAad(const FdeVolumeKeyHeader& hdr, u8 out_aad[kFdeAadMaxBytes])
{
    wire::Writer w(out_aad, kFdeAadMaxBytes);
    w.U32(hdr.magic);
    w.U16(hdr.version);
    w.U32(hdr.policy_flags);
    w.U32(hdr.pcr_mask);
    w.U32(static_cast<u32>((hdr.epoch >> 32u) & 0xFFFFFFFFULL));
    w.U32(static_cast<u32>(hdr.epoch & 0xFFFFFFFFULL));
    w.Bytes(hdr.volume_uuid, kFdeVolumeUuidBytes);
    w.Bytes(hdr.gcm_nonce, kFdeGcmNonceBytes);
    w.U16(hdr.sealed_vmk_len);
    w.Bytes(hdr.sealed_vmk_wire, hdr.sealed_vmk_len);
    const u32 expected = kFdeAadFixedBytes + static_cast<u32>(hdr.sealed_vmk_len);
    return (!w.Overflowed() && w.Length() == expected) ? w.Length() : 0u;
}

void DeriveFdeVmk(const u8 tpm_master_key[kDigestBytes], const u8 volume_uuid[kFdeVolumeUuidBytes], u64 epoch,
                  u32 pcr_mask, u32 policy_flags, const u8 salt[kEnvelopeSaltBytes], u8 out_vmk[kFdeVmkBytes])
{
    constexpr u32 kInBytes = kVmkKdfLabelBytes + kFdeVolumeUuidBytes + 8u + 4u + 4u + kEnvelopeSaltBytes;
    u8 kdf_in[kInBytes];
    crypto::ScopeWipe wipe_in{kdf_in, sizeof(kdf_in)};

    u32 pos = 0u;
    CopyBytes(kdf_in + pos, kVmkKdfLabel, kVmkKdfLabelBytes);
    pos += kVmkKdfLabelBytes;
    CopyBytes(kdf_in + pos, volume_uuid, kFdeVolumeUuidBytes);
    pos += kFdeVolumeUuidBytes;
    WriteBe64(kdf_in + pos, epoch);
    pos += 8u;
    WriteBe32(kdf_in + pos, pcr_mask);
    pos += 4u;
    WriteBe32(kdf_in + pos, policy_flags);
    pos += 4u;
    CopyBytes(kdf_in + pos, salt, kEnvelopeSaltBytes);
    pos += kEnvelopeSaltBytes;

    crypto::HmacSha256(tpm_master_key, kDigestBytes, kdf_in, pos, out_vmk);
}

void DeriveFdeNonce(const u8 vmk[kFdeVmkBytes], const u8 volume_uuid[kFdeVolumeUuidBytes], u64 epoch,
                    const u8 salt[kEnvelopeSaltBytes], u8 out_nonce[kFdeGcmNonceBytes])
{
    constexpr u32 kInBytes = kNonceKdfLabelBytes + kFdeVolumeUuidBytes + 8u + kEnvelopeSaltBytes;
    u8 nonce_in[kInBytes];
    u8 digest[kDigestBytes];
    crypto::ScopeWipe wipe_in{nonce_in, sizeof(nonce_in)};
    crypto::ScopeWipe wipe_digest{digest, sizeof(digest)};

    u32 pos = 0u;
    CopyBytes(nonce_in + pos, kNonceKdfLabel, kNonceKdfLabelBytes);
    pos += kNonceKdfLabelBytes;
    CopyBytes(nonce_in + pos, volume_uuid, kFdeVolumeUuidBytes);
    pos += kFdeVolumeUuidBytes;
    WriteBe64(nonce_in + pos, epoch);
    pos += 8u;
    CopyBytes(nonce_in + pos, salt, kEnvelopeSaltBytes);
    pos += kEnvelopeSaltBytes;

    crypto::HmacSha256(vmk, kFdeVmkBytes, nonce_in, pos, digest);
    CopyBytes(out_nonce, digest, kFdeGcmNonceBytes);
}

bool ValidateProbeConsistency(const CrbAcpiProbeResult& probe_res, const CrbRegOps* ops)
{
    if (!probe_res.present)
    {
        return false;
    }
    if (!IsCrbStartMethod(probe_res.acpi.start_method))
    {
        return false;
    }
    const bool expected_acpi_start = UsesAcpiStartMethod(probe_res.acpi.start_method);
    if (probe_res.uses_acpi_start != expected_acpi_start)
    {
        return false;
    }
    if (expected_acpi_start)
    {
        if (probe_res.status != CrbAcpiProbeStatus::ReadyCrbAcpiStart || !probe_res.acpi_start_hook_ready)
        {
            return false;
        }
        if (ops != nullptr && ops->acpi_start_hook == nullptr)
        {
            return false;
        }
    }
    else
    {
        if (probe_res.status != CrbAcpiProbeStatus::ReadyCrb)
        {
            return false;
        }
    }

    const u32 did_vid =
        static_cast<u32>(probe_res.device.vendor_id) | (static_cast<u32>(probe_res.device.device_id) << 16u);
    if (!CrbDidVidIsResponder(did_vid))
    {
        return false;
    }
    if (probe_res.device.cmd_pa == 0ULL || probe_res.device.rsp_pa == 0ULL ||
        probe_res.device.cmd_size < wire::kCommandHeaderSize || probe_res.device.cmd_size > kMaxCrbBufferBytes ||
        probe_res.device.rsp_size < wire::kResponseHeaderSize || probe_res.device.rsp_size > kMaxCrbBufferBytes)
    {
        return false;
    }
    return true;
}

DUETOS_CRB_FDE_NOINLINE Result<void> RunCrbHealthCheck(const CrbRegOps& ops, const CrbAcpiProbeResult& probe_res,
                                                       u32 poll_limit)
{
    u8 cmd[32] = {};
    u8 rsp[64] = {};
    u8 rnd[16] = {};
    crypto::ScopeWipe wipe_cmd{cmd, sizeof(cmd)};
    crypto::ScopeWipe wipe_rsp{rsp, sizeof(rsp)};
    crypto::ScopeWipe wipe_rnd{rnd, sizeof(rnd)};

    const u32 cmd_len = wire::BuildGetRandom(cmd, static_cast<u32>(sizeof(cmd)), 16u);
    if (cmd_len == 0u)
    {
        return Err{ErrorCode::BadState};
    }

    RESULT_TRY_ASSIGN(const u32 rsp_len, CrbTransact(ops, probe_res.device, probe_res.acpi.start_method, cmd, cmd_len,
                                                     rsp, static_cast<u32>(sizeof(rsp)), poll_limit));

    u16 rnd_len = 0u;
    if (!wire::ParseGetRandom(rsp, rsp_len, rnd, static_cast<u32>(sizeof(rnd)), &rnd_len) || rnd_len != 16u)
    {
        return Err{ErrorCode::IoError};
    }
    if (crypto::ConstTimeIsZero(rnd, sizeof(rnd)))
    {
        return Err{ErrorCode::IoError};
    }
    return {};
}

DUETOS_CRB_FDE_NOINLINE Result<void> VerifyFdeLocalQuote(const CrbPcrBank& bank, const FdeVolumeKeyHeader& hdr)
{
    QuoteParams qp{};
    qp.pcr_mask = hdr.pcr_mask;
    qp.nonce = hdr.volume_uuid;
    qp.nonce_len = static_cast<u16>(kFdeVolumeUuidBytes);
    qp.qualified_signer = nullptr;
    qp.qualified_signer_len = 0u;
    qp.clock = hdr.epoch;
    qp.reset_count = 1u;
    qp.restart_count = 0u;
    qp.safe = true;
    qp.firmware_version = static_cast<u64>(hdr.version);

    u8 body[kMaxQuoteBodyBytes] = {};
    crypto::ScopeWipe wipe_body{body, sizeof(body)};
    RESULT_TRY_ASSIGN(const QuoteBuildResult built, BuildQuoteDigest(bank, qp, body, static_cast<u32>(sizeof(body))));

    return VerifyQuoteDigest(body, built.body_len, built.quote_digest, hdr.volume_uuid,
                             static_cast<u16>(kFdeVolumeUuidBytes), hdr.pcr_mask, bank);
}

// ---------------------------------------------------------------------------
// Self-test helpers (each DUETOS_CRB_FDE_NOINLINE so every stack frame < 2 KiB)
// ---------------------------------------------------------------------------

void BuildSelfTestAcpiTpm2(u8 out_table[52], u64 control_area_pa, u32 start_method)
{
    crypto::VolatileZero(out_table, 52u);
    out_table[0] = 'T';
    out_table[1] = 'P';
    out_table[2] = 'M';
    out_table[3] = '2';
    out_table[4] = 52u;
    out_table[8] = 4u;
    for (u32 i = 0u; i < 8u; ++i)
    {
        out_table[40u + i] = static_cast<u8>((control_area_pa >> (i * 8u)) & 0xFFu);
    }
    out_table[48] = static_cast<u8>(start_method & 0xFFu);
    out_table[49] = static_cast<u8>((start_method >> 8u) & 0xFFu);
    out_table[50] = static_cast<u8>((start_method >> 16u) & 0xFFu);
    out_table[51] = static_cast<u8>((start_method >> 24u) & 0xFFu);

    u32 sum = 0u;
    for (u32 i = 0u; i < 52u; ++i)
    {
        sum += static_cast<u32>(out_table[i]);
    }
    out_table[9] = static_cast<u8>((256u - (sum & 0xFFu)) & 0xFFu);
}

DUETOS_CRB_FDE_NOINLINE bool SelfTestAcpiCrbProbe()
{
    u8 sim_buf[128] = {};
    CrbSimulatedDevice dev{};
    dev.Init(sim_buf, static_cast<u32>(sizeof(sim_buf)), sim_buf, static_cast<u32>(sizeof(sim_buf)));
    const CrbRegOps ops = dev.MakeOps();

    u8 tbl[52];
    CrbAcpiProbeResult res{};

    // 1. CRB MMIO (start_method = 7) succeeds.
    BuildSelfTestAcpiTpm2(tbl, 0xFED40040ULL, static_cast<u32>(AcpiStartMethod::CrbMmio));
    if (!TpmCrbProbeFromAcpiTable(tbl, sizeof(tbl), ops, &res) || !res.present ||
        res.status != CrbAcpiProbeStatus::ReadyCrb || res.uses_acpi_start)
    {
        return false;
    }

    // 2. CRB + ACPI Start (start_method = 8) succeeds with hook, fails without hook.
    BuildSelfTestAcpiTpm2(tbl, 0xFED40040ULL, static_cast<u32>(AcpiStartMethod::CrbCrbAndAcpiStart));
    if (!TpmCrbProbeFromAcpiTable(tbl, sizeof(tbl), ops, &res) || !res.present ||
        res.status != CrbAcpiProbeStatus::ReadyCrbAcpiStart || !res.uses_acpi_start || !res.acpi_start_hook_ready)
    {
        return false;
    }

    CrbRegOps no_hook_ops = ops;
    no_hook_ops.acpi_start_hook = nullptr;
    const Result<void> missing_hook = TpmCrbProbeFromAcpiTable(tbl, sizeof(tbl), no_hook_ops, &res);
    if (missing_hook.has_value() || missing_hook.error() != ErrorCode::NotReady || res.present ||
        res.status != CrbAcpiProbeStatus::MissingAcpiStartHook)
    {
        return false;
    }

    // 3. Non-CRB method (FIFO MMIO = 6) rejected cleanly with NonCrbMethod + Unsupported.
    BuildSelfTestAcpiTpm2(tbl, 0ULL, static_cast<u32>(AcpiStartMethod::FifoMmio));
    const Result<void> non_crb = TpmCrbProbeFromAcpiTable(tbl, sizeof(tbl), ops, &res);
    if (non_crb.has_value() || non_crb.error() != ErrorCode::Unsupported || res.present ||
        res.status != CrbAcpiProbeStatus::NonCrbMethod)
    {
        return false;
    }

    // 4. Absent/all-0xFF hardware fails closed with NoResponder + NoDevice.
    dev.intf_id = 0xFFFFFFFFFFFFFFFFULL;
    BuildSelfTestAcpiTpm2(tbl, 0xFED40040ULL, static_cast<u32>(AcpiStartMethod::CrbMmio));
    const Result<void> absent = TpmCrbProbeFromAcpiTable(tbl, sizeof(tbl), ops, &res);
    if (absent.has_value() || absent.error() != ErrorCode::NoDevice || res.present ||
        res.status != CrbAcpiProbeStatus::NoResponder)
    {
        return false;
    }

    return true;
}

DUETOS_CRB_FDE_NOINLINE bool SelfTestFdeProvisionAndUnlock()
{
    static CrbPcrBank bank;
    static FdeVolumeKeyHeader hdr;
    static FdeVolumeKeyHeader decoded;
    static u8 wire_buf[kFdeHeaderMaxWireBytes];

    bank.Reset();
    const u8 m0[4] = {'u', 'e', 'f', 'i'};
    const u8 m7[4] = {'s', 'b', 'o', 't'};
    if (!bank.ExtendData(0u, m0, 4u) || !bank.ExtendData(7u, m7, 4u))
    {
        return false;
    }

    u8 sim_buf[128] = {};
    CrbSimulatedDevice dev{};
    dev.Init(sim_buf, static_cast<u32>(sizeof(sim_buf)), sim_buf, static_cast<u32>(sizeof(sim_buf)));
    const CrbRegOps ops = dev.MakeOps();

    u8 tbl[52];
    BuildSelfTestAcpiTpm2(tbl, 0xFED40040ULL, static_cast<u32>(AcpiStartMethod::CrbMmio));
    CrbAcpiProbeResult probe{};
    if (!TpmCrbProbeFromAcpiTable(tbl, sizeof(tbl), ops, &probe))
    {
        return false;
    }

    u8 master_key[kDigestBytes];
    u8 root_fdek[kFdeRootKeyBytes];
    u8 unlocked_fdek[kFdeRootKeyBytes];
    crypto::ScopeWipe wipe_master{master_key, sizeof(master_key)};
    crypto::ScopeWipe wipe_root{root_fdek, sizeof(root_fdek)};
    crypto::ScopeWipe wipe_unlocked{unlocked_fdek, sizeof(unlocked_fdek)};

    for (u32 i = 0u; i < kDigestBytes; ++i)
    {
        master_key[i] = static_cast<u8>(0x21u + i);
        root_fdek[i] = static_cast<u8>(0xA0u + i);
    }
    u8 salt[kEnvelopeSaltBytes];
    u8 uuid[kFdeVolumeUuidBytes];
    for (u32 i = 0u; i < kEnvelopeSaltBytes; ++i)
    {
        salt[i] = static_cast<u8>(0x55u + i);
        uuid[i] = static_cast<u8>(0x10u + i);
    }

    const u32 pcr_mask = (1u << 0u) | (1u << 7u);
    const u32 policy = kFdePolicyCheckCrbHealth | kFdePolicyVerifyLocalQuote;
    if (!FdeProvisionRootKey(bank, pcr_mask, master_key, salt, root_fdek, 7ULL, uuid, &hdr, policy))
    {
        return false;
    }

    const Result<u32> enc = FdeEncodeHeader(hdr, wire_buf, static_cast<u32>(sizeof(wire_buf)));
    if (!enc)
    {
        return false;
    }
    if (!FdeDecodeHeader(wire_buf, enc.value(), &decoded))
    {
        return false;
    }

    if (!FdeEvaluateAndUnlock(probe, &ops, bank, master_key, decoded, 7ULL, pcr_mask, unlocked_fdek))
    {
        return false;
    }
    if (!crypto::ConstTimeEqual(unlocked_fdek, root_fdek, kFdeRootKeyBytes))
    {
        return false;
    }

    FdeScrubHeader(&hdr);
    FdeScrubHeader(&decoded);
    return true;
}

DUETOS_CRB_FDE_NOINLINE bool SelfTestFdeSecurityRefusals()
{
    static CrbPcrBank bank;
    static FdeVolumeKeyHeader hdr;

    bank.Reset();
    const u8 m0[4] = {'k', 'e', 'r', 'n'};
    if (!bank.ExtendData(0u, m0, 4u))
    {
        return false;
    }

    u8 sim_buf[128] = {};
    CrbSimulatedDevice dev{};
    dev.Init(sim_buf, static_cast<u32>(sizeof(sim_buf)), sim_buf, static_cast<u32>(sizeof(sim_buf)));
    const CrbRegOps ops = dev.MakeOps();

    u8 tbl[52];
    BuildSelfTestAcpiTpm2(tbl, 0xFED40040ULL, static_cast<u32>(AcpiStartMethod::CrbMmio));
    CrbAcpiProbeResult probe{};
    if (!TpmCrbProbeFromAcpiTable(tbl, sizeof(tbl), ops, &probe))
    {
        return false;
    }

    u8 master_key[kDigestBytes];
    u8 root_fdek[kFdeRootKeyBytes];
    u8 out_fdek[kFdeRootKeyBytes];
    crypto::ScopeWipe wipe_master{master_key, sizeof(master_key)};
    crypto::ScopeWipe wipe_root{root_fdek, sizeof(root_fdek)};
    crypto::ScopeWipe wipe_out{out_fdek, sizeof(out_fdek)};

    for (u32 i = 0u; i < kDigestBytes; ++i)
    {
        master_key[i] = static_cast<u8>(0x44u + i);
        root_fdek[i] = static_cast<u8>(0x77u + i);
    }
    u8 salt[kEnvelopeSaltBytes];
    u8 uuid[kFdeVolumeUuidBytes];
    for (u32 i = 0u; i < kEnvelopeSaltBytes; ++i)
    {
        salt[i] = static_cast<u8>(0x88u + i);
        uuid[i] = static_cast<u8>(0x33u + i);
    }

    const u32 pcr_mask = (1u << 0u) | (1u << 4u);
    if (!FdeProvisionRootKey(bank, pcr_mask, master_key, salt, root_fdek, 5ULL, uuid, &hdr))
    {
        return false;
    }

    // 1. Anti-rollback: hdr.epoch (5) < min_epoch (6) -> PermissionDenied + scrubbed out_fdek.
    for (u32 i = 0u; i < kFdeRootKeyBytes; ++i)
    {
        out_fdek[i] = 0xCCu;
    }
    const Result<void> rb = FdeEvaluateAndUnlock(probe, &ops, bank, master_key, hdr, 6ULL, pcr_mask, out_fdek);
    if (rb.has_value() || rb.error() != ErrorCode::PermissionDenied ||
        !crypto::ConstTimeIsZero(out_fdek, kFdeRootKeyBytes))
    {
        return false;
    }

    // 2. AES-256-GCM ciphertext tamper -> Corrupt + scrubbed out_fdek.
    hdr.wrapped_fdek[0] = static_cast<u8>(hdr.wrapped_fdek[0] ^ 0x01u);
    for (u32 i = 0u; i < kFdeRootKeyBytes; ++i)
    {
        out_fdek[i] = 0xCCu;
    }
    const Result<void> ct_bad = FdeEvaluateAndUnlock(probe, &ops, bank, master_key, hdr, 5ULL, pcr_mask, out_fdek);
    if (ct_bad.has_value() || ct_bad.error() != ErrorCode::Corrupt ||
        !crypto::ConstTimeIsZero(out_fdek, kFdeRootKeyBytes))
    {
        return false;
    }
    hdr.wrapped_fdek[0] = static_cast<u8>(hdr.wrapped_fdek[0] ^ 0x01u);

    // 3. AAD tamper (volume_uuid flip) -> Corrupt + scrubbed out_fdek.
    hdr.volume_uuid[0] = static_cast<u8>(hdr.volume_uuid[0] ^ 0x80u);
    const Result<void> aad_bad = FdeEvaluateAndUnlock(probe, &ops, bank, master_key, hdr, 5ULL, pcr_mask, out_fdek);
    if (aad_bad.has_value() || aad_bad.error() != ErrorCode::Corrupt ||
        !crypto::ConstTimeIsZero(out_fdek, kFdeRootKeyBytes))
    {
        return false;
    }
    hdr.volume_uuid[0] = static_cast<u8>(hdr.volume_uuid[0] ^ 0x80u);

    // 4. Evil-maid PCR tamper across PCR 0/4/7/8 -> PermissionDenied + scrubbed out_fdek.
    {
        static CrbPcrBank bank_4pcr;
        static FdeVolumeKeyHeader hdr_4pcr;
        bank_4pcr.Reset();
        const u8 p0[4] = {'f', 'w', '0', '0'};
        const u8 p4[4] = {'i', 'm', 'g', '4'};
        const u8 p7[4] = {'s', 'b', '0', '7'};
        const u8 p8[4] = {'c', 'm', 'd', '8'};
        if (!bank_4pcr.ExtendData(0u, p0, 4u) || !bank_4pcr.ExtendData(4u, p4, 4u) ||
            !bank_4pcr.ExtendData(7u, p7, 4u) || !bank_4pcr.ExtendData(8u, p8, 4u))
        {
            return false;
        }
        if (!FdeProvisionRootKey(bank_4pcr, kFdeRecommendedPcrMask, master_key, salt, root_fdek, 5ULL, uuid, &hdr_4pcr))
        {
            return false;
        }
        FdePcrPolicyGateResult diag{};
        if (!FdeVerifyPcrPolicyGate(bank_4pcr, hdr_4pcr, kFdeRecommendedPcrMask, nullptr, 0u, &diag) ||
            !diag.policy_matched)
        {
            FdeScrubHeader(&hdr_4pcr);
            return false;
        }
        if (!bank_4pcr.ExtendData(8u, p8, 4u))
        {
            FdeScrubHeader(&hdr_4pcr);
            return false;
        }
        const Result<void> gate_bad =
            FdeVerifyPcrPolicyGate(bank_4pcr, hdr_4pcr, kFdeRecommendedPcrMask, nullptr, 0u, &diag);
        if (gate_bad.has_value() || gate_bad.error() != ErrorCode::PermissionDenied || diag.policy_matched)
        {
            FdeScrubHeader(&hdr_4pcr);
            return false;
        }
        FdeScrubHeader(&hdr_4pcr);
    }

    if (!bank.ExtendData(0u, m0, 4u))
    {
        return false;
    }
    const Result<void> pcr_bad = FdeEvaluateAndUnlock(probe, &ops, bank, master_key, hdr, 5ULL, pcr_mask, out_fdek);
    if (pcr_bad.has_value() || pcr_bad.error() != ErrorCode::PermissionDenied ||
        !crypto::ConstTimeIsZero(out_fdek, kFdeRootKeyBytes))
    {
        return false;
    }

    FdeScrubHeader(&hdr);
    return true;
}

} // namespace

// ---------------------------------------------------------------------------
// ACPI "TPM2" CRB / ACPI-Start auto-probe adapter
// ---------------------------------------------------------------------------

Result<void> TpmCrbProbeFromAcpiTable(const u8* tpm2_table, usize len, const CrbRegOps& ops, CrbAcpiProbeResult* out,
                                      u32 poll_limit)
{
    if (out != nullptr)
    {
        crypto::VolatileZero(out, sizeof(*out));
        out->status = CrbAcpiProbeStatus::InvalidTable;
    }
    if (tpm2_table == nullptr || out == nullptr || poll_limit == 0u)
    {
        return Err{ErrorCode::InvalidArgument};
    }

    const Result<void> parsed = ParseAcpiTpm2Table(tpm2_table, len, &out->acpi);
    if (!parsed)
    {
        out->status = CrbAcpiProbeStatus::InvalidTable;
        out->present = false;
        return Err{parsed.error(), parsed.location()};
    }

    if (!IsCrbStartMethod(out->acpi.start_method))
    {
        out->status = CrbAcpiProbeStatus::NonCrbMethod;
        out->present = false;
        return Err{ErrorCode::Unsupported};
    }

    out->uses_acpi_start = UsesAcpiStartMethod(out->acpi.start_method);
    out->acpi_start_hook_ready = (ops.acpi_start_hook != nullptr);

    const Result<CrbDeviceInfo> probed = CrbProbe(ops, poll_limit);
    if (!probed)
    {
        out->status = (probed.error() == ErrorCode::NoDevice) ? CrbAcpiProbeStatus::NoResponder
                                                              : CrbAcpiProbeStatus::HardwareFault;
        out->present = false;
        return Err{probed.error(), probed.location()};
    }

    out->device = probed.value();

    if (out->uses_acpi_start && !out->acpi_start_hook_ready)
    {
        out->status = CrbAcpiProbeStatus::MissingAcpiStartHook;
        out->present = false;
        return Err{ErrorCode::NotReady};
    }

    out->present = true;
    out->status = out->uses_acpi_start ? CrbAcpiProbeStatus::ReadyCrbAcpiStart : CrbAcpiProbeStatus::ReadyCrb;
    return {};
}

// ---------------------------------------------------------------------------
// Constant-time AES-256-GCM (NIST SP 800-38D)
// ---------------------------------------------------------------------------

DUETOS_CRB_FDE_NOINLINE bool FdeAesGcm256Encrypt(const u8 key[crypto::kAes256KeyBytes], const u8 iv[kFdeGcmNonceBytes],
                                                 const u8* aad, u32 aad_len, const u8* pt, u32 pt_len, u8* ct,
                                                 u8 tag[kFdeGcmTagBytes])
{
    if (key == nullptr || iv == nullptr || tag == nullptr)
    {
        return false;
    }
    if (pt_len > 0u && (pt == nullptr || ct == nullptr))
    {
        return false;
    }
    if (aad_len > 0u && aad == nullptr)
    {
        return false;
    }
    if (pt_len > 0x80000000u || aad_len > 0x80000000u)
    {
        return false;
    }

    crypto::AesCtx ctx{};
    u8 h_subkey[16] = {};
    u8 j0[16] = {};
    u8 s_hash[16] = {};
    u8 ej0[16] = {};
    crypto::ScopeWipe wipe_ctx{&ctx, sizeof(ctx)};
    crypto::ScopeWipe wipe_h{h_subkey, sizeof(h_subkey)};
    crypto::ScopeWipe wipe_j0{j0, sizeof(j0)};
    crypto::ScopeWipe wipe_s{s_hash, sizeof(s_hash)};
    crypto::ScopeWipe wipe_ej0{ej0, sizeof(ej0)};

    crypto::AesKeyExpand256(ctx, key);
    crypto::AesEncryptBlock(ctx, h_subkey, h_subkey);

    CopyBytes(j0, iv, kFdeGcmNonceBytes);
    j0[12] = 0u;
    j0[13] = 0u;
    j0[14] = 0u;
    j0[15] = 1u;

    if (pt_len > 0u)
    {
        Ctr32(ctx, j0, pt, pt_len, ct);
    }
    GhashCompute(h_subkey, aad, aad_len, ct, pt_len, s_hash);
    crypto::AesEncryptBlock(ctx, j0, ej0);
    for (u32 i = 0u; i < kFdeGcmTagBytes; ++i)
    {
        tag[i] = static_cast<u8>(ej0[i] ^ s_hash[i]);
    }
    return true;
}

DUETOS_CRB_FDE_NOINLINE bool FdeAesGcm256Decrypt(const u8 key[crypto::kAes256KeyBytes], const u8 iv[kFdeGcmNonceBytes],
                                                 const u8* aad, u32 aad_len, const u8* ct, u32 ct_len,
                                                 const u8 tag[kFdeGcmTagBytes], u8* pt)
{
    if (key == nullptr || iv == nullptr || tag == nullptr)
    {
        return false;
    }
    if (ct_len > 0x80000000u || aad_len > 0x80000000u)
    {
        return false;
    }
    if (ct_len > 0u && (ct == nullptr || pt == nullptr))
    {
        return false;
    }
    if (aad_len > 0u && aad == nullptr)
    {
        return false;
    }

    crypto::AesCtx ctx{};
    u8 h_subkey[16] = {};
    u8 j0[16] = {};
    u8 s_hash[16] = {};
    u8 expected_tag[16] = {};
    u8 ej0[16] = {};
    crypto::ScopeWipe wipe_ctx{&ctx, sizeof(ctx)};
    crypto::ScopeWipe wipe_h{h_subkey, sizeof(h_subkey)};
    crypto::ScopeWipe wipe_j0{j0, sizeof(j0)};
    crypto::ScopeWipe wipe_s{s_hash, sizeof(s_hash)};
    crypto::ScopeWipe wipe_expected{expected_tag, sizeof(expected_tag)};
    crypto::ScopeWipe wipe_ej0{ej0, sizeof(ej0)};

    crypto::AesKeyExpand256(ctx, key);
    crypto::AesEncryptBlock(ctx, h_subkey, h_subkey);

    CopyBytes(j0, iv, kFdeGcmNonceBytes);
    j0[12] = 0u;
    j0[13] = 0u;
    j0[14] = 0u;
    j0[15] = 1u;

    // Authenticate (AAD || CT) BEFORE decrypting any plaintext bytes.
    GhashCompute(h_subkey, aad, aad_len, ct, ct_len, s_hash);
    crypto::AesEncryptBlock(ctx, j0, ej0);
    for (u32 i = 0u; i < kFdeGcmTagBytes; ++i)
    {
        expected_tag[i] = static_cast<u8>(ej0[i] ^ s_hash[i]);
    }
    if (!crypto::ConstTimeEqual(expected_tag, tag, kFdeGcmTagBytes))
    {
        return false;
    }

    if (ct_len > 0u)
    {
        Ctr32(ctx, j0, ct, ct_len, pt);
    }
    return true;
}

// ---------------------------------------------------------------------------
// FDE header codec
// ---------------------------------------------------------------------------

Result<u32> FdeEncodeHeader(const FdeVolumeKeyHeader& hdr, u8* out, u32 out_cap)
{
    if (out == nullptr)
    {
        return Err{ErrorCode::InvalidArgument};
    }
    if (!ValidateFdeHeaderFields(hdr))
    {
        return Err{ErrorCode::Corrupt};
    }

    const u32 total = kFdeHeaderFixedWireBytes + static_cast<u32>(hdr.sealed_vmk_len);
    if (out_cap < total)
    {
        return Err{ErrorCode::BufferTooSmall};
    }

    wire::Writer w(out, out_cap);
    w.U32(hdr.magic);
    w.U16(hdr.version);
    w.U32(hdr.policy_flags);
    w.U32(hdr.pcr_mask);
    w.U32(static_cast<u32>((hdr.epoch >> 32u) & 0xFFFFFFFFULL));
    w.U32(static_cast<u32>(hdr.epoch & 0xFFFFFFFFULL));
    w.Bytes(hdr.volume_uuid, kFdeVolumeUuidBytes);
    w.Bytes(hdr.gcm_nonce, kFdeGcmNonceBytes);
    w.Bytes(hdr.wrapped_fdek, kFdeRootKeyBytes);
    w.Bytes(hdr.gcm_tag, kFdeGcmTagBytes);
    w.U16(hdr.sealed_vmk_len);
    w.Bytes(hdr.sealed_vmk_wire, hdr.sealed_vmk_len);

    if (w.Overflowed() || w.Length() != total)
    {
        return Err{ErrorCode::BufferTooSmall};
    }
    return total;
}

Result<void> FdeDecodeHeader(const u8* buf, u32 len, FdeVolumeKeyHeader* out)
{
    if (out != nullptr)
    {
        FdeScrubHeader(out);
    }
    if (buf == nullptr || out == nullptr)
    {
        return Err{ErrorCode::InvalidArgument};
    }
    if (len < kFdeHeaderFixedWireBytes)
    {
        return Err{ErrorCode::Truncated};
    }
    if (len > kFdeHeaderMaxWireBytes)
    {
        return Err{ErrorCode::Corrupt};
    }

    wire::Reader r(buf, len);
    out->magic = r.U32();
    out->version = r.U16();
    out->policy_flags = r.U32();
    out->pcr_mask = r.U32();
    const u64 epoch_hi = static_cast<u64>(r.U32());
    const u64 epoch_lo = static_cast<u64>(r.U32());
    out->epoch = (epoch_hi << 32u) | epoch_lo;

    if (!r.Bytes(out->volume_uuid, kFdeVolumeUuidBytes, kFdeVolumeUuidBytes) ||
        !r.Bytes(out->gcm_nonce, kFdeGcmNonceBytes, kFdeGcmNonceBytes) ||
        !r.Bytes(out->wrapped_fdek, kFdeRootKeyBytes, kFdeRootKeyBytes) ||
        !r.Bytes(out->gcm_tag, kFdeGcmTagBytes, kFdeGcmTagBytes))
    {
        FdeScrubHeader(out);
        return Err{ErrorCode::Truncated};
    }

    out->sealed_vmk_len = r.U16();
    if (r.Overflowed() || !ValidateFdeHeaderFields(*out))
    {
        FdeScrubHeader(out);
        return Err{ErrorCode::Corrupt};
    }

    const u32 expected_len = kFdeHeaderFixedWireBytes + static_cast<u32>(out->sealed_vmk_len);
    if (len < expected_len)
    {
        FdeScrubHeader(out);
        return Err{ErrorCode::Truncated};
    }
    if (len > expected_len)
    {
        FdeScrubHeader(out);
        return Err{ErrorCode::Corrupt};
    }

    if (!r.Bytes(out->sealed_vmk_wire, out->sealed_vmk_len, kEnvelopeMaxWireBytes) || r.Remaining() != 0u ||
        r.Overflowed())
    {
        FdeScrubHeader(out);
        return Err{ErrorCode::Corrupt};
    }

    // Structurally validate the embedded PCR-bound sealed envelope.
    CrbSealedEnvelope env{};
    crypto::ScopeWipe wipe_env{&env, sizeof(env)};
    const Result<void> env_ok = DecodeSealedEnvelope(out->sealed_vmk_wire, out->sealed_vmk_len, &env);
    if (!env_ok || env.pcr_mask != out->pcr_mask || env.secret_len != kFdeVmkBytes)
    {
        FdeScrubHeader(out);
        return Err{ErrorCode::Corrupt};
    }

    return {};
}

// ---------------------------------------------------------------------------
// FDE provisioning & PCR-bound unlock policy engine
// ---------------------------------------------------------------------------

Result<void> FdeProvisionRootKey(const CrbPcrBank& bank, u32 pcr_mask, const u8 tpm_master_key[kDigestBytes],
                                 const u8 salt[kEnvelopeSaltBytes], const u8 root_fdek[kFdeRootKeyBytes], u64 epoch,
                                 const u8 volume_uuid[kFdeVolumeUuidBytes], FdeVolumeKeyHeader* out_hdr,
                                 u32 policy_flags)
{
    if (out_hdr != nullptr)
    {
        FdeScrubHeader(out_hdr);
    }
    if (tpm_master_key == nullptr || salt == nullptr || root_fdek == nullptr || volume_uuid == nullptr ||
        out_hdr == nullptr || PopcountPcrMask(pcr_mask) == 0u || (policy_flags & ~kFdePolicyValidMask) != 0u)
    {
        return Err{ErrorCode::InvalidArgument};
    }

    u8 vmk[kFdeVmkBytes] = {};
    crypto::ScopeWipe wipe_vmk{vmk, sizeof(vmk)};
    DeriveFdeVmk(tpm_master_key, volume_uuid, epoch, pcr_mask, policy_flags, salt, vmk);

    CrbSealedEnvelope env{};
    crypto::ScopeWipe wipe_env{&env, sizeof(env)};
    const Result<void> sealed =
        SealEnvelope(bank, pcr_mask, tpm_master_key, salt, vmk, static_cast<u16>(kFdeVmkBytes), &env);
    if (!sealed)
    {
        FdeScrubHeader(out_hdr);
        return Err{sealed.error(), sealed.location()};
    }

    const Result<u32> env_wire_len =
        EncodeSealedEnvelope(env, out_hdr->sealed_vmk_wire, static_cast<u32>(sizeof(out_hdr->sealed_vmk_wire)));
    if (!env_wire_len || env_wire_len.value() > kEnvelopeMaxWireBytes)
    {
        FdeScrubHeader(out_hdr);
        return Err{env_wire_len ? ErrorCode::Corrupt : env_wire_len.error()};
    }

    out_hdr->magic = kFdeHeaderMagic;
    out_hdr->version = kFdeHeaderVersion;
    out_hdr->sealed_vmk_len = static_cast<u16>(env_wire_len.value());
    out_hdr->policy_flags = policy_flags;
    out_hdr->pcr_mask = pcr_mask;
    out_hdr->epoch = epoch;
    CopyBytes(out_hdr->volume_uuid, volume_uuid, kFdeVolumeUuidBytes);
    DeriveFdeNonce(vmk, volume_uuid, epoch, salt, out_hdr->gcm_nonce);

    u8 aad[kFdeAadMaxBytes] = {};
    crypto::ScopeWipe wipe_aad{aad, sizeof(aad)};
    const u32 aad_len = BuildFdeAad(*out_hdr, aad);
    if (aad_len == 0u)
    {
        FdeScrubHeader(out_hdr);
        return Err{ErrorCode::Corrupt};
    }

    if (!FdeAesGcm256Encrypt(vmk, out_hdr->gcm_nonce, aad, aad_len, root_fdek, kFdeRootKeyBytes, out_hdr->wrapped_fdek,
                             out_hdr->gcm_tag))
    {
        FdeScrubHeader(out_hdr);
        return Err{ErrorCode::Corrupt};
    }

    return {};
}

Result<void> FdeExtractSealedPolicyDigest(const FdeVolumeKeyHeader& hdr, u8 out_policy_digest[kDigestBytes])
{
    if (out_policy_digest == nullptr)
    {
        return Err{ErrorCode::InvalidArgument};
    }
    crypto::VolatileZero(out_policy_digest, kDigestBytes);
    if (!ValidateFdeHeaderFields(hdr))
    {
        return Err{ErrorCode::Corrupt};
    }

    CrbSealedEnvelope env{};
    crypto::ScopeWipe wipe_env{&env, sizeof(env)};
    RESULT_TRY(DecodeSealedEnvelope(hdr.sealed_vmk_wire, hdr.sealed_vmk_len, &env));
    if (env.pcr_mask != hdr.pcr_mask || env.secret_len != kFdeVmkBytes)
    {
        return Err{ErrorCode::Corrupt};
    }
    CopyBytes(out_policy_digest, env.policy_digest, kDigestBytes);
    return {};
}

Result<void> FdeVerifyPcrPolicyGate(const CrbPcrBank& bank, const FdeVolumeKeyHeader& hdr, u32 required_pcr_mask,
                                    const u8* pinned_policy_digest, u32 pinned_policy_digest_len,
                                    FdePcrPolicyGateResult* out_diag)
{
    if (out_diag != nullptr)
    {
        crypto::VolatileZero(out_diag, sizeof(*out_diag));
    }
    if (PopcountPcrMask(required_pcr_mask) == 0u)
    {
        return Err{ErrorCode::InvalidArgument};
    }
    // The pinned digest is compared as exactly kDigestBytes; refuse any other
    // declared length instead of reading past (or short of) the caller's buffer.
    if ((pinned_policy_digest == nullptr) ? (pinned_policy_digest_len != 0u)
                                          : (pinned_policy_digest_len != kDigestBytes))
    {
        return Err{ErrorCode::InvalidArgument};
    }
    if (!ValidateFdeHeaderFields(hdr))
    {
        return Err{ErrorCode::Corrupt};
    }

    const u32 missing = required_pcr_mask & ~hdr.pcr_mask;
    if (out_diag != nullptr)
    {
        out_diag->evaluated_pcr_mask = hdr.pcr_mask;
        out_diag->missing_required_pcrs = missing;
    }
    if (missing != 0u)
    {
        return Err{ErrorCode::PermissionDenied};
    }

    CrbSealedEnvelope env{};
    crypto::ScopeWipe wipe_env{&env, sizeof(env)};
    RESULT_TRY(DecodeSealedEnvelope(hdr.sealed_vmk_wire, hdr.sealed_vmk_len, &env));
    if (env.pcr_mask != hdr.pcr_mask || env.secret_len != kFdeVmkBytes)
    {
        return Err{ErrorCode::Corrupt};
    }

    u8 actual_policy[kDigestBytes] = {};
    crypto::ScopeWipe wipe_actual{actual_policy, sizeof(actual_policy)};
    RESULT_TRY(bank.ComputePolicyDigest(hdr.pcr_mask, actual_policy));

    if (out_diag != nullptr)
    {
        CopyBytes(out_diag->expected_policy_digest, env.policy_digest, kDigestBytes);
        CopyBytes(out_diag->actual_policy_digest, actual_policy, kDigestBytes);
    }

    if (!crypto::ConstTimeEqual(actual_policy, env.policy_digest, kDigestBytes))
    {
        return Err{ErrorCode::PermissionDenied};
    }
    if (pinned_policy_digest != nullptr && !crypto::ConstTimeEqual(actual_policy, pinned_policy_digest, kDigestBytes))
    {
        return Err{ErrorCode::PermissionDenied};
    }

    if (out_diag != nullptr)
    {
        out_diag->policy_matched = true;
    }
    return {};
}

Result<void> FdeEvaluateAndUnlockWithPinnedPolicy(const CrbAcpiProbeResult& probe_res, const CrbRegOps* ops,
                                                  const CrbPcrBank& bank, const u8 tpm_master_key[kDigestBytes],
                                                  const FdeVolumeKeyHeader& hdr, u64 min_epoch, u32 required_pcr_mask,
                                                  const u8* pinned_policy_digest, u32 pinned_policy_digest_len,
                                                  u8 out_fdek[kFdeRootKeyBytes], FdePcrPolicyGateResult* out_diag,
                                                  u32 caller_policy_flags, u32 poll_limit)
{
    if (out_fdek != nullptr)
    {
        FdeScrubKey(out_fdek);
    }
    if (out_diag != nullptr)
    {
        crypto::VolatileZero(out_diag, sizeof(*out_diag));
    }
    if (tpm_master_key == nullptr || out_fdek == nullptr || poll_limit == 0u ||
        PopcountPcrMask(required_pcr_mask) == 0u || (caller_policy_flags & ~kFdePolicyValidMask) != 0u)
    {
        return Err{ErrorCode::InvalidArgument};
    }
    if (!ValidateFdeHeaderFields(hdr))
    {
        return Err{ErrorCode::Corrupt};
    }

    // 1. Enforce valid hardware TPM CRB probe or explicit dual-opt-in software fallback.
    if (probe_res.present)
    {
        if (!ValidateProbeConsistency(probe_res, ops))
        {
            return Err{ErrorCode::BadState};
        }
    }
    else
    {
        if ((caller_policy_flags & kFdePolicyAllowSoftwareFallback) == 0u)
        {
            return Err{ErrorCode::NoDevice};
        }
        if ((hdr.policy_flags & kFdePolicyAllowSoftwareFallback) == 0u)
        {
            return Err{ErrorCode::PermissionDenied};
        }
    }

    // 2. Enforce anti-rollback epoch floor.
    if (hdr.epoch < min_epoch)
    {
        return Err{ErrorCode::PermissionDenied};
    }

    // 3. Enforce required PCR mask coverage AND PCR-policy digest gate BEFORE
    //    attempting any hardware command or key unseal.
    RESULT_TRY(
        FdeVerifyPcrPolicyGate(bank, hdr, required_pcr_mask, pinned_policy_digest, pinned_policy_digest_len, out_diag));

    const u32 effective_policy = hdr.policy_flags | caller_policy_flags;

    // 4. Optional live CRB hardware health check (allow-listed TPM2_GetRandom).
    if (probe_res.present && (effective_policy & kFdePolicyCheckCrbHealth) != 0u)
    {
        if (ops == nullptr)
        {
            return Err{ErrorCode::InvalidArgument};
        }
        RESULT_TRY(RunCrbHealthCheck(*ops, probe_res, poll_limit));
    }

    // 5. Optional local in-memory TPMS_ATTEST quote verification over the PCR bank.
    if ((effective_policy & kFdePolicyVerifyLocalQuote) != 0u)
    {
        RESULT_TRY(VerifyFdeLocalQuote(bank, hdr));
    }

    // 6. Decode and unseal the PCR-bound VMK envelope (fails closed on PCR mismatch).
    CrbSealedEnvelope env{};
    crypto::ScopeWipe wipe_env{&env, sizeof(env)};
    RESULT_TRY(DecodeSealedEnvelope(hdr.sealed_vmk_wire, hdr.sealed_vmk_len, &env));
    if (env.pcr_mask != hdr.pcr_mask || env.secret_len != kFdeVmkBytes)
    {
        return Err{ErrorCode::Corrupt};
    }

    u8 vmk[kFdeVmkBytes] = {};
    crypto::ScopeWipe wipe_vmk{vmk, sizeof(vmk)};
    u16 vmk_len = 0u;
    RESULT_TRY(UnsealEnvelope(bank, tpm_master_key, env, vmk, kFdeVmkBytes, &vmk_len));
    if (vmk_len != kFdeVmkBytes)
    {
        return Err{ErrorCode::Corrupt};
    }

    // 7. Authenticate metadata AAD and unwrap root_fdek with AES-256-GCM.
    u8 aad[kFdeAadMaxBytes] = {};
    crypto::ScopeWipe wipe_aad{aad, sizeof(aad)};
    const u32 aad_len = BuildFdeAad(hdr, aad);
    if (aad_len == 0u)
    {
        return Err{ErrorCode::Corrupt};
    }

    u8 unwrapped[kFdeRootKeyBytes] = {};
    crypto::ScopeWipe wipe_unwrapped{unwrapped, sizeof(unwrapped)};
    if (!FdeAesGcm256Decrypt(vmk, hdr.gcm_nonce, aad, aad_len, hdr.wrapped_fdek, kFdeRootKeyBytes, hdr.gcm_tag,
                             unwrapped))
    {
        FdeScrubKey(out_fdek);
        return Err{ErrorCode::Corrupt};
    }

    CopyBytes(out_fdek, unwrapped, kFdeRootKeyBytes);
    return {};
}

Result<void> FdeEvaluateAndUnlock(const CrbAcpiProbeResult& probe_res, const CrbRegOps* ops, const CrbPcrBank& bank,
                                  const u8 tpm_master_key[kDigestBytes], const FdeVolumeKeyHeader& hdr, u64 min_epoch,
                                  u32 required_pcr_mask, u8 out_fdek[kFdeRootKeyBytes], u32 caller_policy_flags,
                                  u32 poll_limit)
{
    return FdeEvaluateAndUnlockWithPinnedPolicy(probe_res, ops, bank, tpm_master_key, hdr, min_epoch, required_pcr_mask,
                                                nullptr, 0u, out_fdek, nullptr, caller_policy_flags, poll_limit);
}

void FdeScrubKey(u8 key[kFdeRootKeyBytes])
{
    crypto::VolatileZero(key, kFdeRootKeyBytes);
}

void FdeScrubHeader(FdeVolumeKeyHeader* hdr)
{
    if (hdr != nullptr)
    {
        crypto::VolatileZero(hdr, sizeof(*hdr));
    }
}

// ---------------------------------------------------------------------------
// Boot self-test
// ---------------------------------------------------------------------------

void TpmCrbFdeSelfTest()
{
    if (!SelfTestAcpiCrbProbe() || !SelfTestFdeProvisionAndUnlock() || !SelfTestFdeSecurityRefusals())
    {
        arch::SerialWrite("[tpm-crb-fde-selftest] FAIL\n");
        KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, 0x2103u);
        return;
    }

    arch::SerialWrite("[tpm-crb-fde-selftest] PASS (acpi-probe+fde-seal-unseal+policy+anti-rollback)\n");
}

} // namespace duetos::drivers::tpm::crb
