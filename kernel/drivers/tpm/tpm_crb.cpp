#include "drivers/tpm/tpm_crb.h"

#include "arch/x86_64/serial.h"
#include "crypto/hmac.h"
#include "crypto/wipe.h"
#include "debug/probes.h"
#include "drivers/tpm/tpm_measure.h"

namespace duetos::drivers::tpm::crb
{

using ::duetos::core::Err;
using ::duetos::core::ErrorCode;
using ::duetos::core::Result;

namespace
{

#if defined(__clang__) || defined(__GNUC__)
#define DUETOS_CRB_NOINLINE __attribute__((noinline))
#elif defined(_MSC_VER)
#define DUETOS_CRB_NOINLINE __declspec(noinline)
#else
#define DUETOS_CRB_NOINLINE
#endif

constexpr u32 kTpmRcCancelled = 0x00000909u;
constexpr u32 kEnvelopeKdfLabelBytes = 22u;
constexpr u8 kEncKdfLabel[kEnvelopeKdfLabelBytes] = {'d', 'u', 'e', 't', 'o', 's', '-', 'c', 'r', 'b', '-',
                                                     's', 'e', 'a', 'l', '-', 'e', 'n', 'c', '-', 'v', '1'};
constexpr u8 kMacKdfLabel[kEnvelopeKdfLabelBytes] = {'d', 'u', 'e', 't', 'o', 's', '-', 'c', 'r', 'b', '-',
                                                     's', 'e', 'a', 'l', '-', 'm', 'a', 'c', '-', 'v', '1'};

void ZeroBytes(void* dst, usize len)
{
    u8* p = static_cast<u8*>(dst);
    for (usize i = 0u; i < len; ++i)
    {
        p[i] = 0u;
    }
}

void CopyBytes(u8* dst, const u8* src, usize len)
{
    for (usize i = 0u; i < len; ++i)
    {
        dst[i] = src[i];
    }
}

u16 ReadLe16(const u8* p)
{
    return static_cast<u16>(static_cast<u16>(p[0]) | (static_cast<u16>(p[1]) << 8u));
}

u32 ReadLe32(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8u) | (static_cast<u32>(p[2]) << 16u) |
           (static_cast<u32>(p[3]) << 24u);
}

u64 ReadLe64(const u8* p)
{
    const u64 lo = static_cast<u64>(ReadLe32(p));
    const u64 hi = static_cast<u64>(ReadLe32(p + 4u));
    return lo | (hi << 32u);
}

u32 ReadBe32(const u8* p)
{
    return (static_cast<u32>(p[0]) << 24u) | (static_cast<u32>(p[1]) << 16u) | (static_cast<u32>(p[2]) << 8u) |
           static_cast<u32>(p[3]);
}

void WriteBe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>((v >> 24u) & 0xFFu);
    p[1] = static_cast<u8>((v >> 16u) & 0xFFu);
    p[2] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[3] = static_cast<u8>(v & 0xFFu);
}

void WriteBe16(u8* p, u16 v)
{
    p[0] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[1] = static_cast<u8>(v & 0xFFu);
}

bool DecodeStartMethod(u32 raw, AcpiStartMethod* out_method)
{
    switch (raw)
    {
    case static_cast<u32>(AcpiStartMethod::AcpiStart):
        *out_method = AcpiStartMethod::AcpiStart;
        return true;
    case static_cast<u32>(AcpiStartMethod::FifoMmio):
        *out_method = AcpiStartMethod::FifoMmio;
        return true;
    case static_cast<u32>(AcpiStartMethod::CrbMmio):
        *out_method = AcpiStartMethod::CrbMmio;
        return true;
    case static_cast<u32>(AcpiStartMethod::CrbCrbAndAcpiStart):
        *out_method = AcpiStartMethod::CrbCrbAndAcpiStart;
        return true;
    case static_cast<u32>(AcpiStartMethod::ArmSmc):
        *out_method = AcpiStartMethod::ArmSmc;
        return true;
    default:
        return false;
    }
}

bool HasBasicRegOps(const CrbRegOps& ops)
{
    return ops.read32 != nullptr && ops.write32 != nullptr && ops.read64 != nullptr;
}

bool HasFullTransactOps(const CrbRegOps& ops)
{
    return HasBasicRegOps(ops) && ops.write_cmd_buf != nullptr && ops.read_rsp_buf != nullptr;
}

// ---------------------------------------------------------------------------
// Synthetic CRB backend trampolines
// ---------------------------------------------------------------------------

void SimWriteSimpleResponse(CrbSimulatedDevice* dev, u32 rc)
{
    if (dev->rsp_storage == nullptr || dev->rsp_storage_cap < wire::kResponseHeaderSize)
    {
        dev->last_rsp_len = 0u;
        return;
    }
    WriteBe16(dev->rsp_storage + 0u, wire::kStNoSessions);
    WriteBe32(dev->rsp_storage + 2u, wire::kResponseHeaderSize);
    WriteBe32(dev->rsp_storage + 6u, rc);
    dev->last_rsp_len = wire::kResponseHeaderSize;
}

void SimExecuteCommand(CrbSimulatedDevice* dev)
{
    ++dev->commands_executed;
    if (dev->inject_fatal_error)
    {
        dev->ctrl_sts |= kCtrlStsError;
        dev->inject_fatal_error = false;
        return;
    }

    if (dev->command_handler != nullptr)
    {
        dev->last_rsp_len = dev->command_handler(dev->handler_ctx, dev->cmd_storage, dev->last_cmd_len,
                                                 dev->rsp_storage, dev->rsp_storage_cap);
        return;
    }

    // Default deterministic responder: read header fields before writing response
    // so shared cmd/rsp buffers alias safely.
    if (dev->cmd_storage == nullptr || dev->last_cmd_len < wire::kCommandHeaderSize || dev->rsp_storage == nullptr ||
        dev->rsp_storage_cap < wire::kResponseHeaderSize)
    {
        dev->ctrl_sts |= kCtrlStsError;
        dev->last_rsp_len = 0u;
        return;
    }

    const u32 cc = ReadBe32(dev->cmd_storage + 6u);
    if (cc == wire::kCcGetRandom && dev->last_cmd_len >= 12u)
    {
        const u16 req_bytes =
            static_cast<u16>((static_cast<u16>(dev->cmd_storage[10]) << 8u) | static_cast<u16>(dev->cmd_storage[11]));
        u32 avail = 0u;
        if (dev->rsp_storage_cap > 12u)
        {
            avail = dev->rsp_storage_cap - 12u;
        }
        u32 n = static_cast<u32>(req_bytes);
        if (n > 32u)
        {
            n = 32u;
        }
        if (n > avail)
        {
            n = avail;
        }
        const u32 total = 12u + n;
        WriteBe16(dev->rsp_storage + 0u, wire::kStNoSessions);
        WriteBe32(dev->rsp_storage + 2u, total);
        WriteBe32(dev->rsp_storage + 6u, wire::kRcSuccess);
        WriteBe16(dev->rsp_storage + 10u, static_cast<u16>(n));
        for (u32 i = 0u; i < n; ++i)
        {
            dev->rsp_storage[12u + i] = static_cast<u8>(0xA5u ^ ((i * 13u + 7u) & 0xFFu));
        }
        dev->last_rsp_len = total;
        return;
    }

    SimWriteSimpleResponse(dev, wire::kRcSuccess);
}

u32 SimRead32(void* ctx, u32 offset)
{
    CrbSimulatedDevice* dev = static_cast<CrbSimulatedDevice*>(ctx);
    if (dev == nullptr)
    {
        return 0xFFFFFFFFu;
    }

    switch (offset)
    {
    case kRegLocState:
        return dev->loc_state;
    case kRegLocSts:
        return dev->loc_sts;
    case kRegIntfIdLo:
        return static_cast<u32>(dev->intf_id & 0xFFFFFFFFULL);
    case kRegIntfIdHi:
        return static_cast<u32>((dev->intf_id >> 32u) & 0xFFFFFFFFULL);
    case kRegCtrlReq:
        return dev->ctrl_req;
    case kRegCtrlSts:
        return dev->ctrl_sts;
    case kRegCtrlCancel:
        return dev->ctrl_cancel;
    case kRegCtrlStart:
        if ((dev->ctrl_start & kCtrlStartBit) != 0u && !dev->inject_stuck_start &&
            (!dev->wait_for_acpi_start || dev->acpi_start_armed))
        {
            if (dev->pending_polls > 0u)
            {
                --dev->pending_polls;
            }
            if (dev->pending_polls == 0u)
            {
                SimExecuteCommand(dev);
                dev->ctrl_start = 0u;
            }
        }
        return dev->ctrl_start;
    case kRegCmdSize:
        return dev->cmd_size;
    case kRegCmdAddrLo:
        return static_cast<u32>(dev->cmd_pa & 0xFFFFFFFFULL);
    case kRegCmdAddrHi:
        return static_cast<u32>((dev->cmd_pa >> 32u) & 0xFFFFFFFFULL);
    case kRegRspSize:
        return dev->rsp_size;
    case kRegRspAddrLo:
        return static_cast<u32>(dev->rsp_pa & 0xFFFFFFFFULL);
    case kRegRspAddrHi:
        return static_cast<u32>((dev->rsp_pa >> 32u) & 0xFFFFFFFFULL);
    default:
        return 0u;
    }
}

u64 SimRead64(void* ctx, u32 offset)
{
    CrbSimulatedDevice* dev = static_cast<CrbSimulatedDevice*>(ctx);
    if (dev == nullptr)
    {
        return 0xFFFFFFFFFFFFFFFFULL;
    }
    if (offset == kRegIntfIdLo)
    {
        return dev->intf_id;
    }
    if (offset == kRegCmdAddrLo)
    {
        return dev->cmd_pa;
    }
    if (offset == kRegRspAddrLo)
    {
        return dev->rsp_pa;
    }
    const u64 lo = static_cast<u64>(SimRead32(ctx, offset));
    const u64 hi = static_cast<u64>(SimRead32(ctx, offset + 4u));
    return lo | (hi << 32u);
}

void SimWrite32(void* ctx, u32 offset, u32 value)
{
    CrbSimulatedDevice* dev = static_cast<CrbSimulatedDevice*>(ctx);
    if (dev == nullptr)
    {
        return;
    }

    switch (offset)
    {
    case kRegLocCtrl:
        if ((value & kLocCtrlRequestAccess) != 0u)
        {
            if (!dev->reject_locality)
            {
                dev->loc_state = kLocStateValid | kLocStateAssigned;
                dev->loc_sts = kLocStsGranted;
                ++dev->locality_acquires;
            }
        }
        else if ((value & kLocCtrlRelinquish) != 0u)
        {
            dev->loc_state = kLocStateValid;
            dev->loc_sts = 0u;
            ++dev->locality_releases;
        }
        break;

    case kRegCtrlReq:
        if ((value & kCtrlReqCmdReady) != 0u)
        {
            if ((dev->ctrl_sts & kCtrlStsError) != 0u)
            {
                dev->ctrl_sts &= ~kCtrlStsError;
                ++dev->error_recovery_count;
            }
            dev->ctrl_sts &= ~kCtrlStsIdle;
            dev->ctrl_req &= ~kCtrlReqCmdReady;
            ++dev->ready_transitions;
        }
        else if ((value & kCtrlReqGoIdle) != 0u)
        {
            dev->ctrl_sts |= kCtrlStsIdle;
            dev->ctrl_req &= ~kCtrlReqGoIdle;
            ++dev->idle_transitions;
        }
        break;

    case kRegCtrlCancel:
        dev->ctrl_cancel = value & kCtrlCancelSet;
        if (dev->ctrl_cancel == kCtrlCancelSet)
        {
            ++dev->cancel_count;
            if ((dev->ctrl_start & kCtrlStartBit) != 0u)
            {
                dev->ctrl_start = 0u;
                SimWriteSimpleResponse(dev, kTpmRcCancelled);
            }
        }
        break;

    case kRegCtrlStart:
        if ((value & kCtrlStartBit) != 0u)
        {
            const bool loc_ok = (dev->loc_state & kLocStateAssigned) != 0u;
            const bool ready_ok = (dev->ctrl_sts & (kCtrlStsIdle | kCtrlStsError)) == 0u;
            if (loc_ok && ready_ok)
            {
                dev->ctrl_start = kCtrlStartBit;
                dev->pending_polls = dev->exec_delay_polls;
                dev->acpi_start_armed = false;
                if (!dev->wait_for_acpi_start && !dev->inject_stuck_start && dev->pending_polls == 0u)
                {
                    SimExecuteCommand(dev);
                    dev->ctrl_start = 0u;
                }
            }
        }
        break;

    default:
        break;
    }
}

bool SimWriteCmdBuf(void* ctx, u64 pa, const u8* src, u32 len)
{
    CrbSimulatedDevice* dev = static_cast<CrbSimulatedDevice*>(ctx);
    if (dev == nullptr || src == nullptr || dev->cmd_storage == nullptr)
    {
        return false;
    }
    if (pa != dev->cmd_pa || len > dev->cmd_storage_cap || len > dev->cmd_size || len > kMaxCrbBufferBytes)
    {
        return false;
    }
    CopyBytes(dev->cmd_storage, src, len);
    dev->last_cmd_len = len;
    return true;
}

bool SimReadRspBuf(void* ctx, u64 pa, u8* dst, u32 len)
{
    CrbSimulatedDevice* dev = static_cast<CrbSimulatedDevice*>(ctx);
    if (dev == nullptr || dst == nullptr || dev->rsp_storage == nullptr)
    {
        return false;
    }
    if (pa != dev->rsp_pa || len > dev->rsp_storage_cap || len > dev->rsp_size || len > kMaxCrbBufferBytes)
    {
        return false;
    }
    CopyBytes(dst, dev->rsp_storage, len);
    return true;
}

bool SimAcpiStartHook(void* ctx)
{
    CrbSimulatedDevice* dev = static_cast<CrbSimulatedDevice*>(ctx);
    if (dev == nullptr)
    {
        return false;
    }
    ++dev->acpi_start_count;
    if (dev->fail_acpi_start)
    {
        return false;
    }
    if ((dev->ctrl_start & kCtrlStartBit) != 0u && dev->wait_for_acpi_start && !dev->inject_stuck_start)
    {
        dev->acpi_start_armed = true;
        if (dev->pending_polls == 0u)
        {
            SimExecuteCommand(dev);
            dev->ctrl_start = 0u;
        }
    }
    return true;
}

// ---------------------------------------------------------------------------
// Sealed envelope helpers
// ---------------------------------------------------------------------------

void DeriveEnvelopeSubkey(const u8 master_key[kDigestBytes], const u8 label[kEnvelopeKdfLabelBytes], u32 pcr_mask,
                          const u8 salt[kEnvelopeSaltBytes], const u8 policy_digest[kDigestBytes],
                          u8 out_key[kDigestBytes])
{
    u8 kdf_input[kEnvelopeKdfLabelBytes + 4u + kEnvelopeSaltBytes + kDigestBytes];
    crypto::ScopeWipe wipe_in{kdf_input, sizeof(kdf_input)};

    u32 pos = 0u;
    CopyBytes(kdf_input + pos, label, kEnvelopeKdfLabelBytes);
    pos += kEnvelopeKdfLabelBytes;
    WriteBe32(kdf_input + pos, pcr_mask);
    pos += 4u;
    CopyBytes(kdf_input + pos, salt, kEnvelopeSaltBytes);
    pos += kEnvelopeSaltBytes;
    CopyBytes(kdf_input + pos, policy_digest, kDigestBytes);
    pos += kDigestBytes;

    crypto::HmacSha256(master_key, kDigestBytes, kdf_input, pos, out_key);
}

void ApplyEnvelopeKeystream(const u8 enc_key[kDigestBytes], const u8 salt[kEnvelopeSaltBytes], const u8* in, u8* out,
                            u16 len)
{
    u8 ctr_in[kDigestBytes + kEnvelopeSaltBytes + 4u];
    u8 ks_block[kDigestBytes];
    crypto::ScopeWipe wipe_ctr{ctr_in, sizeof(ctr_in)};
    crypto::ScopeWipe wipe_ks{ks_block, sizeof(ks_block)};

    CopyBytes(ctr_in, enc_key, kDigestBytes);
    CopyBytes(ctr_in + kDigestBytes, salt, kEnvelopeSaltBytes);

    u32 done = 0u;
    u32 block_idx = 0u;
    while (done < static_cast<u32>(len))
    {
        WriteBe32(ctr_in + kDigestBytes + kEnvelopeSaltBytes, block_idx);
        crypto::Sha256Hash(ctr_in, static_cast<u32>(sizeof(ctr_in)), ks_block);
        const u32 rem = static_cast<u32>(len) - done;
        const u32 take = (rem < kDigestBytes) ? rem : kDigestBytes;
        for (u32 i = 0u; i < take; ++i)
        {
            out[done + i] = static_cast<u8>(in[done + i] ^ ks_block[i]);
        }
        done += take;
        ++block_idx;
    }
}

u32 BuildEnvelopeAuthBuffer(const CrbSealedEnvelope& env, u8 out_buf[kEnvelopeHeaderBytes + kMaxEnvelopeSecretBytes])
{
    wire::Writer w(out_buf, kEnvelopeHeaderBytes + kMaxEnvelopeSecretBytes);
    w.U32(env.magic);
    w.U16(env.version);
    w.U16(env.secret_len);
    w.U32(env.pcr_mask);
    w.Bytes(env.salt, kEnvelopeSaltBytes);
    w.Bytes(env.policy_digest, kDigestBytes);
    w.Bytes(env.ciphertext, env.secret_len);
    return w.Overflowed() ? 0u : w.Length();
}

bool ValidateEnvelopeHeaderFields(const CrbSealedEnvelope& env)
{
    if (env.magic != kSealedEnvelopeMagic || env.version != kSealedEnvelopeVersion)
    {
        return false;
    }
    if (env.secret_len == 0u || env.secret_len > kMaxEnvelopeSecretBytes)
    {
        return false;
    }
    if (PopcountPcrMask(env.pcr_mask) == 0u)
    {
        return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// Self-test helpers (each DUETOS_CRB_NOINLINE so every stack frame < 2 KiB)
// ---------------------------------------------------------------------------

DUETOS_CRB_NOINLINE bool SelfTestAcpi()
{
    u8 table[52];
    ZeroBytes(table, sizeof(table));
    table[0] = 'T';
    table[1] = 'P';
    table[2] = 'M';
    table[3] = '2';
    // Length = 52 (LE)
    table[4] = 52u;
    // Revision = 4
    table[8] = 4u;
    // Platform class = 0 (Client), control_area_pa = 0xFED40040 (LE)
    const u64 pa = 0xFED40040ULL;
    for (u32 i = 0u; i < 8u; ++i)
    {
        table[40u + i] = static_cast<u8>((pa >> (i * 8u)) & 0xFFu);
    }
    // Start method = 7 (CrbMmio)
    table[48] = static_cast<u8>(AcpiStartMethod::CrbMmio);

    u32 sum = 0u;
    for (u32 i = 0u; i < static_cast<u32>(sizeof(table)); ++i)
    {
        sum += static_cast<u32>(table[i]);
    }
    table[9] = static_cast<u8>((256u - (sum & 0xFFu)) & 0xFFu);

    AcpiTpm2Info info{};
    const Result<void> ok = ParseAcpiTpm2Table(table, sizeof(table), &info);
    if (!ok || info.control_area_pa != pa || info.start_method != AcpiStartMethod::CrbMmio || info.platform_class != 0u)
    {
        return false;
    }

    // Corrupt checksum must fail closed.
    table[9] = static_cast<u8>(table[9] ^ 0xFFu);
    if (ParseAcpiTpm2Table(table, sizeof(table), &info).has_value())
    {
        return false;
    }
    return true;
}

DUETOS_CRB_NOINLINE bool SelfTestCrbTransport()
{
    if (!CrbProbeNoDeviceCheck())
    {
        return false;
    }

    u8 sim_buf[128];
    ZeroBytes(sim_buf, sizeof(sim_buf));
    CrbSimulatedDevice dev{};
    dev.Init(sim_buf, static_cast<u32>(sizeof(sim_buf)), sim_buf, static_cast<u32>(sizeof(sim_buf)));
    dev.exec_delay_polls = 2u;

    const Result<CrbDeviceInfo> probed = CrbProbeSimulated(dev);
    if (!probed || probed.value().vendor_id != 0x15D1u || probed.value().cmd_size != sizeof(sim_buf))
    {
        return false;
    }

    const CrbRegOps ops = dev.MakeOps();
    u8 cmd[32];
    u8 rsp[64];
    const u32 cmd_len = wire::BuildGetRandom(cmd, static_cast<u32>(sizeof(cmd)), 16u);
    if (cmd_len == 0u)
    {
        return false;
    }

    const Result<u32> tx =
        CrbTransact(ops, probed.value(), AcpiStartMethod::CrbMmio, cmd, cmd_len, rsp, static_cast<u32>(sizeof(rsp)));
    if (!tx || tx.value() != 28u)
    {
        return false;
    }

    u8 rnd[16];
    u16 rnd_len = 0u;
    if (!wire::ParseGetRandom(rsp, tx.value(), rnd, static_cast<u32>(sizeof(rnd)), &rnd_len) || rnd_len != 16u)
    {
        return false;
    }

    // Exercise timeout -> cancel -> recovery path.
    dev.inject_stuck_start = true;
    const Result<u32> stuck = CrbTransact(ops, probed.value(), AcpiStartMethod::CrbMmio, cmd, cmd_len, rsp,
                                          static_cast<u32>(sizeof(rsp)), 4u);
    if (stuck.has_value() || stuck.error() != ErrorCode::Timeout || dev.cancel_count == 0u)
    {
        return false;
    }

    // Clear fault, inject fatal error, verify recovery + subsequent clean tx.
    dev.inject_stuck_start = false;
    dev.inject_fatal_error = true;
    const Result<u32> err_tx =
        CrbTransact(ops, probed.value(), AcpiStartMethod::CrbMmio, cmd, cmd_len, rsp, static_cast<u32>(sizeof(rsp)));
    if (err_tx.has_value() || err_tx.error() != ErrorCode::IoError || dev.error_recovery_count == 0u)
    {
        return false;
    }

    const Result<u32> post_tx =
        CrbTransact(ops, probed.value(), AcpiStartMethod::CrbMmio, cmd, cmd_len, rsp, static_cast<u32>(sizeof(rsp)));
    return post_tx.has_value() && post_tx.value() == 28u;
}

DUETOS_CRB_NOINLINE bool SelfTestQuote()
{
    static CrbPcrBank bank;
    bank.Reset();

    const u8 m0[4] = {'b', 'o', 'o', 't'};
    const u8 m7[4] = {'s', 'e', 'c', 'b'};
    if (!bank.ExtendData(0u, m0, 4u) || !bank.ExtendData(7u, m7, 4u))
    {
        return false;
    }

    const u8 nonce[16] = {1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u, 9u, 10u, 11u, 12u, 13u, 14u, 15u, 16u};
    const u32 pcr_mask = (1u << 0u) | (1u << 7u);
    QuoteParams params{};
    params.pcr_mask = pcr_mask;
    params.nonce = nonce;
    params.nonce_len = static_cast<u16>(sizeof(nonce));
    params.clock = 12345ULL;
    params.reset_count = 1u;
    params.restart_count = 0u;
    params.safe = true;
    params.firmware_version = 0x00010002ULL;

    u8 body[kMaxQuoteBodyBytes];
    const Result<QuoteBuildResult> built = BuildQuoteDigest(bank, params, body, static_cast<u32>(sizeof(body)));
    if (!built)
    {
        return false;
    }

    if (!VerifyQuoteDigest(body, built.value().body_len, built.value().quote_digest, nonce,
                           static_cast<u16>(sizeof(nonce)), pcr_mask, bank))
    {
        return false;
    }

    // Wrong nonce must fail.
    u8 bad_nonce[16];
    CopyBytes(bad_nonce, nonce, sizeof(nonce));
    bad_nonce[0] = static_cast<u8>(bad_nonce[0] ^ 0x01u);
    if (VerifyQuoteDigest(body, built.value().body_len, built.value().quote_digest, bad_nonce,
                          static_cast<u16>(sizeof(bad_nonce)), pcr_mask, bank)
            .has_value())
    {
        return false;
    }

    // Extending PCR 7 invalidates the quote.
    if (!bank.ExtendData(7u, m0, 4u))
    {
        return false;
    }
    if (VerifyQuoteDigest(body, built.value().body_len, built.value().quote_digest, nonce,
                          static_cast<u16>(sizeof(nonce)), pcr_mask, bank)
            .has_value())
    {
        return false;
    }
    return true;
}

DUETOS_CRB_NOINLINE bool SelfTestSeal()
{
    static CrbPcrBank bank;
    bank.Reset();
    const u8 m0[4] = {'k', 'e', 'r', 'n'};
    if (!bank.ExtendData(0u, m0, 4u))
    {
        return false;
    }

    u8 master_key[kDigestBytes];
    crypto::ScopeWipe wipe_master(master_key, sizeof(master_key));
    for (u32 i = 0u; i < kDigestBytes; ++i)
    {
        master_key[i] = static_cast<u8>(0x30u + i);
    }
    u8 salt[kEnvelopeSaltBytes];
    for (u32 i = 0u; i < kEnvelopeSaltBytes; ++i)
    {
        salt[i] = static_cast<u8>(0x90u + i);
    }
    const u8 secret[16] = {'d', 'u', 'e', 't', 'o', 's', '-', 'f', 'd', 'e', '-', 'k', 'e', 'k', '0', '1'};
    const u32 mask = (1u << 0u) | (1u << 2u);

    CrbSealedEnvelope env{};
    if (!SealEnvelope(bank, mask, master_key, salt, secret, static_cast<u16>(sizeof(secret)), &env))
    {
        return false;
    }

    u8 wire_buf[kEnvelopeMaxWireBytes];
    const Result<u32> encoded = EncodeSealedEnvelope(env, wire_buf, static_cast<u32>(sizeof(wire_buf)));
    if (!encoded)
    {
        return false;
    }

    CrbSealedEnvelope decoded{};
    if (!DecodeSealedEnvelope(wire_buf, encoded.value(), &decoded))
    {
        return false;
    }

    u8 out_secret[32];
    crypto::ScopeWipe wipe_out(out_secret, sizeof(out_secret));
    u16 out_len = 0u;
    if (!UnsealEnvelope(bank, master_key, decoded, out_secret, static_cast<u32>(sizeof(out_secret)), &out_len))
    {
        return false;
    }
    if (out_len != sizeof(secret) || !crypto::ConstTimeEqual(out_secret, secret, sizeof(secret)))
    {
        return false;
    }

    // Tampered ciphertext must be rejected by HMAC verification before unseal.
    decoded.ciphertext[0] = static_cast<u8>(decoded.ciphertext[0] ^ 0x80u);
    if (UnsealEnvelope(bank, master_key, decoded, out_secret, static_cast<u32>(sizeof(out_secret)), &out_len)
            .has_value())
    {
        return false;
    }
    decoded.ciphertext[0] = static_cast<u8>(decoded.ciphertext[0] ^ 0x80u);

    // Mutating bound PCR must reject unseal.
    if (!bank.ExtendData(0u, m0, 4u))
    {
        return false;
    }
    if (UnsealEnvelope(bank, master_key, decoded, out_secret, static_cast<u32>(sizeof(out_secret)), &out_len)
            .has_value())
    {
        return false;
    }

    return true;
}

} // namespace

// ---------------------------------------------------------------------------
// ACPI "TPM2" table parser
// ---------------------------------------------------------------------------

Result<void> ParseAcpiTpm2Table(const u8* buf, usize len, AcpiTpm2Info* out)
{
    if (buf == nullptr || out == nullptr)
    {
        return Err{ErrorCode::InvalidArgument};
    }
    ZeroBytes(out, sizeof(*out));

    if (len < kAcpiTpm2MinLength)
    {
        return Err{ErrorCode::Truncated};
    }

    if (buf[0] != 'T' || buf[1] != 'P' || buf[2] != 'M' || buf[3] != '2')
    {
        return Err{ErrorCode::Corrupt};
    }

    const u32 table_length = ReadLe32(buf + 4u);
    if (table_length < kAcpiTpm2MinLength || table_length > kAcpiTpm2MaxLength)
    {
        return Err{ErrorCode::Corrupt};
    }
    if (static_cast<usize>(table_length) > len)
    {
        return Err{ErrorCode::Truncated};
    }

    u32 checksum = 0u;
    for (u32 i = 0u; i < table_length; ++i)
    {
        checksum += static_cast<u32>(buf[i]);
    }
    if ((checksum & 0xFFu) != 0u)
    {
        return Err{ErrorCode::Corrupt};
    }

    const u16 platform_class = ReadLe16(buf + 36u);
    if (platform_class > 1u)
    {
        return Err{ErrorCode::Corrupt};
    }

    const u64 control_area_pa = ReadLe64(buf + 40u);
    const u32 raw_start = ReadLe32(buf + 48u);
    AcpiStartMethod method = AcpiStartMethod::FifoMmio;
    if (!DecodeStartMethod(raw_start, &method))
    {
        return Err{ErrorCode::Unsupported};
    }

    if (IsCrbStartMethod(method))
    {
        if (control_area_pa == 0ULL || (control_area_pa & 0x3ULL) != 0ULL)
        {
            return Err{ErrorCode::Corrupt};
        }
    }

    out->table_length = table_length;
    out->revision = buf[8];
    out->platform_class = platform_class;
    out->control_area_pa = control_area_pa;
    out->start_method = method;
    out->raw_start_method = raw_start;

    if (table_length > kAcpiTpm2MinLength)
    {
        const u32 extra = table_length - static_cast<u32>(kAcpiTpm2MinLength);
        const u32 copy_len = (extra < kAcpiTpm2StartParamsMax) ? extra : static_cast<u32>(kAcpiTpm2StartParamsMax);
        out->start_params_len = static_cast<u8>(copy_len);
        CopyBytes(out->start_params, buf + kAcpiTpm2MinLength, copy_len);
    }

    if (table_length >= kAcpiTpm2LogAreaMinTableLen)
    {
        out->has_log_area = true;
        out->log_area_min_len = ReadLe32(buf + 64u);
        out->log_area_start_pa = ReadLe64(buf + 68u);
    }

    return {};
}

// ---------------------------------------------------------------------------
// CRB MMIO register block state machine
// ---------------------------------------------------------------------------

Result<void> CrbRequestLocality(const CrbRegOps& ops, u32 poll_limit)
{
    if (!HasBasicRegOps(ops) || poll_limit == 0u)
    {
        return Err{ErrorCode::InvalidArgument};
    }

    ops.write32(ops.ctx, kRegLocCtrl, kLocCtrlRequestAccess);
    for (u32 poll = 0u; poll < poll_limit; ++poll)
    {
        const u32 state = ops.read32(ops.ctx, kRegLocState);
        if (state == 0xFFFFFFFFu)
        {
            return Err{ErrorCode::NoDevice};
        }
        const u32 sts = ops.read32(ops.ctx, kRegLocSts);
        if (sts == 0xFFFFFFFFu)
        {
            return Err{ErrorCode::NoDevice};
        }
        const u32 active_loc = (state & kLocStateActiveMask) >> kLocStateActiveShift;
        if ((state & kLocStateValid) != 0u && (state & kLocStateAssigned) != 0u && active_loc == 0u &&
            (sts & kLocStsGranted) != 0u)
        {
            return {};
        }
    }
    return Err{ErrorCode::Timeout};
}

void CrbRelinquishLocality(const CrbRegOps& ops)
{
    if (ops.write32 != nullptr)
    {
        ops.write32(ops.ctx, kRegLocCtrl, kLocCtrlRelinquish);
    }
}

Result<void> CrbGoReady(const CrbRegOps& ops, u32 poll_limit)
{
    if (!HasBasicRegOps(ops) || poll_limit == 0u)
    {
        return Err{ErrorCode::InvalidArgument};
    }

    const u32 initial_sts = ops.read32(ops.ctx, kRegCtrlSts);
    if (initial_sts == 0xFFFFFFFFu)
    {
        return Err{ErrorCode::NoDevice};
    }
    if ((initial_sts & kCtrlStsError) != 0u)
    {
        return Err{ErrorCode::IoError};
    }
    const u32 initial_req = ops.read32(ops.ctx, kRegCtrlReq);
    if ((initial_sts & kCtrlStsIdle) == 0u && (initial_req & kCtrlReqCmdReady) == 0u)
    {
        return {};
    }

    ops.write32(ops.ctx, kRegCtrlReq, kCtrlReqCmdReady);
    for (u32 poll = 0u; poll < poll_limit; ++poll)
    {
        const u32 req = ops.read32(ops.ctx, kRegCtrlReq);
        const u32 sts = ops.read32(ops.ctx, kRegCtrlSts);
        if (req == 0xFFFFFFFFu || sts == 0xFFFFFFFFu)
        {
            return Err{ErrorCode::NoDevice};
        }
        if ((sts & kCtrlStsError) != 0u)
        {
            return Err{ErrorCode::IoError};
        }
        if ((req & kCtrlReqCmdReady) == 0u && (sts & kCtrlStsIdle) == 0u)
        {
            return {};
        }
    }
    return Err{ErrorCode::Timeout};
}

Result<void> CrbGoIdle(const CrbRegOps& ops, u32 poll_limit)
{
    if (!HasBasicRegOps(ops) || poll_limit == 0u)
    {
        return Err{ErrorCode::InvalidArgument};
    }

    const u32 initial_sts = ops.read32(ops.ctx, kRegCtrlSts);
    if (initial_sts == 0xFFFFFFFFu)
    {
        return Err{ErrorCode::NoDevice};
    }
    if ((initial_sts & kCtrlStsIdle) != 0u)
    {
        return {};
    }

    ops.write32(ops.ctx, kRegCtrlReq, kCtrlReqGoIdle);
    for (u32 poll = 0u; poll < poll_limit; ++poll)
    {
        const u32 req = ops.read32(ops.ctx, kRegCtrlReq);
        const u32 sts = ops.read32(ops.ctx, kRegCtrlSts);
        if (req == 0xFFFFFFFFu || sts == 0xFFFFFFFFu)
        {
            return Err{ErrorCode::NoDevice};
        }
        if ((req & kCtrlReqGoIdle) == 0u && (sts & kCtrlStsIdle) != 0u)
        {
            return {};
        }
    }
    return Err{ErrorCode::Timeout};
}

Result<void> CrbCancelCommand(const CrbRegOps& ops, u32 poll_limit)
{
    if (!HasBasicRegOps(ops) || poll_limit == 0u)
    {
        return Err{ErrorCode::InvalidArgument};
    }

    ops.write32(ops.ctx, kRegCtrlCancel, kCtrlCancelSet);
    bool cleared = false;
    bool bus_gone = false;
    for (u32 poll = 0u; poll < poll_limit; ++poll)
    {
        const u32 start = ops.read32(ops.ctx, kRegCtrlStart);
        if (start == 0xFFFFFFFFu)
        {
            bus_gone = true;
            break;
        }
        if ((start & kCtrlStartBit) == 0u)
        {
            cleared = true;
            break;
        }
    }
    ops.write32(ops.ctx, kRegCtrlCancel, kCtrlCancelClear);

    if (bus_gone)
    {
        return Err{ErrorCode::NoDevice};
    }
    return cleared ? Result<void>{} : Result<void>{Err{ErrorCode::Timeout}};
}

Result<void> CrbRecoverError(const CrbRegOps& ops, u32 poll_limit)
{
    if (!HasBasicRegOps(ops) || poll_limit == 0u)
    {
        return Err{ErrorCode::InvalidArgument};
    }

    const u32 start = ops.read32(ops.ctx, kRegCtrlStart);
    if (start == 0xFFFFFFFFu)
    {
        return Err{ErrorCode::NoDevice};
    }
    if ((start & kCtrlStartBit) != 0u)
    {
        RESULT_TRY(CrbCancelCommand(ops, poll_limit));
    }

    // TCG PTP §5.5.2.3.2: requesting cmdReady clears CTRL_STS.tpmSts and
    // returns the control area to the Ready state.
    ops.write32(ops.ctx, kRegCtrlReq, kCtrlReqCmdReady);
    for (u32 poll = 0u; poll < poll_limit; ++poll)
    {
        const u32 req = ops.read32(ops.ctx, kRegCtrlReq);
        const u32 sts = ops.read32(ops.ctx, kRegCtrlSts);
        if (req == 0xFFFFFFFFu || sts == 0xFFFFFFFFu)
        {
            return Err{ErrorCode::NoDevice};
        }
        if ((req & kCtrlReqCmdReady) == 0u && (sts & (kCtrlStsError | kCtrlStsIdle)) == 0u)
        {
            return {};
        }
    }
    return Err{ErrorCode::IoError};
}

Result<CrbDeviceInfo> CrbProbe(const CrbRegOps& ops, u32 poll_limit)
{
    if (!HasBasicRegOps(ops) || poll_limit == 0u)
    {
        return Err{ErrorCode::InvalidArgument};
    }

    const u64 intf_id = ops.read64(ops.ctx, kRegIntfIdLo);
    if (intf_id == 0xFFFFFFFFFFFFFFFFULL || intf_id == 0ULL)
    {
        return Err{ErrorCode::NoDevice};
    }

    const u32 did_vid = static_cast<u32>((intf_id >> 32u) & 0xFFFFFFFFULL);
    if (!CrbDidVidIsResponder(did_vid))
    {
        return Err{ErrorCode::NoDevice};
    }

    const u32 intf_lo = static_cast<u32>(intf_id & 0xFFFFFFFFULL);
    const u8 intf_type = static_cast<u8>(intf_lo & kIntfTypeMask);
    if (intf_type != kIntfTypeCrb)
    {
        return Err{ErrorCode::Unsupported};
    }

    RESULT_TRY(CrbRequestLocality(ops, poll_limit));

    const u32 raw_cmd_size = ops.read32(ops.ctx, kRegCmdSize);
    const u64 cmd_lo = static_cast<u64>(ops.read32(ops.ctx, kRegCmdAddrLo));
    const u64 cmd_hi = static_cast<u64>(ops.read32(ops.ctx, kRegCmdAddrHi));
    const u64 cmd_pa = cmd_lo | (cmd_hi << 32u);

    const u32 raw_rsp_size = ops.read32(ops.ctx, kRegRspSize);
    const u64 rsp_pa = ops.read64(ops.ctx, kRegRspAddrLo);

    CrbRelinquishLocality(ops);

    if (cmd_pa == 0ULL || rsp_pa == 0ULL || raw_cmd_size == 0xFFFFFFFFu || raw_rsp_size == 0xFFFFFFFFu)
    {
        return Err{ErrorCode::Corrupt};
    }
    if (raw_cmd_size < wire::kCommandHeaderSize || raw_rsp_size < wire::kResponseHeaderSize)
    {
        return Err{ErrorCode::Corrupt};
    }

    const u32 bounded_cmd_size = (raw_cmd_size > kMaxCrbBufferBytes) ? kMaxCrbBufferBytes : raw_cmd_size;
    const u32 bounded_rsp_size = (raw_rsp_size > kMaxCrbBufferBytes) ? kMaxCrbBufferBytes : raw_rsp_size;
    if (cmd_pa > (~0ULL - static_cast<u64>(bounded_cmd_size)) || rsp_pa > (~0ULL - static_cast<u64>(bounded_rsp_size)))
    {
        return Err{ErrorCode::Corrupt};
    }

    CrbDeviceInfo info{};
    info.vendor_id = static_cast<u16>(did_vid & 0xFFFFu);
    info.device_id = static_cast<u16>((did_vid >> 16u) & 0xFFFFu);
    info.revision_id = static_cast<u8>((intf_lo >> kIntfRidShift) & 0xFFu);
    info.interface_type = intf_type;
    info.interface_version = static_cast<u8>((intf_lo >> kIntfVersionShift) & kIntfVersionMask);
    info.idle_bypass = (intf_lo & kIntfCapIdleBypass) != 0u;
    info.cmd_pa = cmd_pa;
    info.cmd_size = bounded_cmd_size;
    info.rsp_pa = rsp_pa;
    info.rsp_size = bounded_rsp_size;
    return info;
}

Result<u32> CrbTransact(const CrbRegOps& ops, const CrbDeviceInfo& info, AcpiStartMethod start_method, const u8* cmd,
                        u32 cmd_len, u8* rsp, u32 rsp_cap, u32 poll_limit)
{
    if (!HasFullTransactOps(ops) || poll_limit == 0u || cmd == nullptr || rsp == nullptr)
    {
        return Err{ErrorCode::InvalidArgument};
    }
    if (!IsCrbStartMethod(start_method))
    {
        return Err{ErrorCode::Unsupported};
    }
    if (UsesAcpiStartMethod(start_method) && ops.acpi_start_hook == nullptr)
    {
        return Err{ErrorCode::Unsupported};
    }
    if (info.cmd_pa == 0ULL || info.rsp_pa == 0ULL || info.cmd_size < wire::kCommandHeaderSize ||
        info.cmd_size > kMaxCrbBufferBytes || info.rsp_size < wire::kResponseHeaderSize ||
        info.rsp_size > kMaxCrbBufferBytes)
    {
        return Err{ErrorCode::BadState};
    }
    if (cmd_len < wire::kCommandHeaderSize || cmd_len > info.cmd_size || cmd_len > kMaxCrbBufferBytes ||
        rsp_cap < wire::kResponseHeaderSize)
    {
        return Err{ErrorCode::InvalidArgument};
    }

    const u32 hdr_cmd_size = ReadBe32(cmd + 2u);
    if (hdr_cmd_size != cmd_len)
    {
        return Err{ErrorCode::InvalidArgument};
    }

    // Enforce DuetOS's mandatory TPM Sealing-Only command allow-list before
    // requesting locality or touching CRB MMIO (mirrors `tpm_tis.cpp`).
    // The gate checks the opcode and, for NV commands, the NV Index range.
    if (!wire::CommandBytesAllowed(cmd, cmd_len))
    {
        return Err{ErrorCode::PermissionDenied};
    }

    RESULT_TRY(CrbRequestLocality(ops, poll_limit));

    auto leave_clean = [&](ErrorCode err) -> Result<u32>
    {
        (void)CrbGoIdle(ops, poll_limit);
        CrbRelinquishLocality(ops);
        return Err{err};
    };

    const u32 pre_sts = ops.read32(ops.ctx, kRegCtrlSts);
    if (pre_sts == 0xFFFFFFFFu)
    {
        CrbRelinquishLocality(ops);
        return Err{ErrorCode::NoDevice};
    }
    if ((pre_sts & kCtrlStsError) != 0u)
    {
        const Result<void> rec = CrbRecoverError(ops, poll_limit);
        if (!rec)
        {
            return leave_clean(rec.error());
        }
    }
    else
    {
        const Result<void> ready = CrbGoReady(ops, poll_limit);
        if (!ready)
        {
            return leave_clean(ready.error());
        }
    }

    if (!ops.write_cmd_buf(ops.ctx, info.cmd_pa, cmd, cmd_len))
    {
        return leave_clean(ErrorCode::IoError);
    }

    ops.write32(ops.ctx, kRegCtrlStart, kCtrlStartBit);

    if (UsesAcpiStartMethod(start_method) && ops.acpi_start_hook != nullptr)
    {
        if (!ops.acpi_start_hook(ops.ctx))
        {
            (void)CrbCancelCommand(ops, poll_limit);
            return leave_clean(ErrorCode::IoError);
        }
    }

    bool done = false;
    for (u32 poll = 0u; poll < poll_limit; ++poll)
    {
        const u32 st = ops.read32(ops.ctx, kRegCtrlStart);
        if (st == 0xFFFFFFFFu)
        {
            CrbRelinquishLocality(ops);
            return Err{ErrorCode::NoDevice};
        }
        if ((st & kCtrlStartBit) == 0u)
        {
            done = true;
            break;
        }
    }
    if (!done)
    {
        (void)CrbCancelCommand(ops, poll_limit);
        return leave_clean(ErrorCode::Timeout);
    }

    const u32 post_sts = ops.read32(ops.ctx, kRegCtrlSts);
    if (post_sts == 0xFFFFFFFFu)
    {
        CrbRelinquishLocality(ops);
        return Err{ErrorCode::NoDevice};
    }
    if ((post_sts & kCtrlStsError) != 0u)
    {
        (void)CrbRecoverError(ops, poll_limit);
        return leave_clean(ErrorCode::IoError);
    }

    if (!ops.read_rsp_buf(ops.ctx, info.rsp_pa, rsp, wire::kResponseHeaderSize))
    {
        return leave_clean(ErrorCode::IoError);
    }

    const u32 claimed = ReadBe32(rsp + 2u);
    if (claimed < wire::kResponseHeaderSize || claimed > info.rsp_size || claimed > kMaxCrbBufferBytes)
    {
        return leave_clean(ErrorCode::Corrupt);
    }
    if (claimed > rsp_cap)
    {
        return leave_clean(ErrorCode::Truncated);
    }

    if (claimed > wire::kResponseHeaderSize)
    {
        if (!ops.read_rsp_buf(ops.ctx, info.rsp_pa, rsp, claimed))
        {
            return leave_clean(ErrorCode::IoError);
        }
        // MMIO TOCTOU defense: verify responseSize did not mutate between header & full reads.
        if (ReadBe32(rsp + 2u) != claimed)
        {
            return leave_clean(ErrorCode::Corrupt);
        }
    }

    (void)CrbGoIdle(ops, poll_limit);
    CrbRelinquishLocality(ops);
    return claimed;
}

void CrbSimulatedDevice::Init(u8* cmd_buf, u32 cmd_cap, u8* rsp_buf, u32 rsp_cap, u16 vendor_id, u16 device_id,
                              u8 revision_id)
{
    intf_id = MakeIntfId(vendor_id, device_id, revision_id);
    loc_state = kLocStateValid;
    loc_sts = 0u;
    ctrl_req = 0u;
    ctrl_sts = kCtrlStsIdle;
    ctrl_cancel = 0u;
    ctrl_start = 0u;
    cmd_pa = kCrbDefaultPhysBase + kRegDataBuffer;
    cmd_size = cmd_cap;
    rsp_pa = kCrbDefaultPhysBase + kRegDataBuffer;
    rsp_size = rsp_cap;

    cmd_storage = cmd_buf;
    cmd_storage_cap = cmd_cap;
    rsp_storage = rsp_buf;
    rsp_storage_cap = rsp_cap;
    last_cmd_len = 0u;
    last_rsp_len = 0u;

    exec_delay_polls = 0u;
    pending_polls = 0u;
    wait_for_acpi_start = false;
    acpi_start_armed = false;
    fail_acpi_start = false;
    inject_fatal_error = false;
    inject_stuck_start = false;
    reject_locality = false;

    acpi_start_count = 0u;
    cancel_count = 0u;
    error_recovery_count = 0u;
    ready_transitions = 0u;
    idle_transitions = 0u;
    locality_acquires = 0u;
    locality_releases = 0u;
    commands_executed = 0u;

    command_handler = nullptr;
    handler_ctx = nullptr;
}

CrbRegOps CrbSimulatedDevice::MakeOps()
{
    CrbRegOps ops{};
    ops.ctx = this;
    ops.read32 = &SimRead32;
    ops.write32 = &SimWrite32;
    ops.read64 = &SimRead64;
    ops.write_cmd_buf = &SimWriteCmdBuf;
    ops.read_rsp_buf = &SimReadRspBuf;
    ops.acpi_start_hook = &SimAcpiStartHook;
    return ops;
}

Result<CrbDeviceInfo> CrbProbeSimulated(CrbSimulatedDevice& dev, u32 poll_limit)
{
    return CrbProbe(dev.MakeOps(), poll_limit);
}

bool CrbProbeNoDeviceCheck()
{
    u8 dummy[32];
    ZeroBytes(dummy, sizeof(dummy));

    // 1. All-0xFFFFFFFF VID/DID with otherwise plausible INTF_ID low word.
    {
        CrbSimulatedDevice dev{};
        dev.Init(dummy, static_cast<u32>(sizeof(dummy)), dummy, static_cast<u32>(sizeof(dummy)), 0xFFFFu, 0xFFFFu, 0u);
        const Result<CrbDeviceInfo> r = CrbProbeSimulated(dev);
        if (r.has_value() || r.error() != ErrorCode::NoDevice)
        {
            return false;
        }
    }

    // 2. All-0x00000000 VID/DID.
    {
        CrbSimulatedDevice dev{};
        dev.Init(dummy, static_cast<u32>(sizeof(dummy)), dummy, static_cast<u32>(sizeof(dummy)), 0x0000u, 0x0000u, 0u);
        const Result<CrbDeviceInfo> r = CrbProbeSimulated(dev);
        if (r.has_value() || r.error() != ErrorCode::NoDevice)
        {
            return false;
        }
    }

    // 3. Full 64-bit all-ones (unbacked MMIO).
    {
        CrbSimulatedDevice dev{};
        dev.Init(dummy, static_cast<u32>(sizeof(dummy)), dummy, static_cast<u32>(sizeof(dummy)));
        dev.intf_id = 0xFFFFFFFFFFFFFFFFULL;
        const Result<CrbDeviceInfo> r = CrbProbeSimulated(dev);
        if (r.has_value() || r.error() != ErrorCode::NoDevice)
        {
            return false;
        }
    }

    // 4. Full 64-bit all-zeros (bus held low).
    {
        CrbSimulatedDevice dev{};
        dev.Init(dummy, static_cast<u32>(sizeof(dummy)), dummy, static_cast<u32>(sizeof(dummy)));
        dev.intf_id = 0ULL;
        const Result<CrbDeviceInfo> r = CrbProbeSimulated(dev);
        if (r.has_value() || r.error() != ErrorCode::NoDevice)
        {
            return false;
        }
    }

    return true;
}

// ---------------------------------------------------------------------------
// Software SHA-256 PCR bank
// ---------------------------------------------------------------------------

void CrbPcrBank::Reset()
{
    // Platform-reset values (TCG PC Client Platform TPM Profile): the DRTM
    // PCRs 17-22 start at all-0xFF and only a locality-4 dynamic launch resets
    // them to zero; every other PCR starts at all-zero. Same rule as the
    // event-log replay bank in tpm_measure.cpp.
    ZeroBytes(values, sizeof(values));
    for (u32 p = kTpmDrtmPcrFirst; p <= kTpmDrtmPcrLast; ++p)
    {
        for (u32 b = 0u; b < kDigestBytes; ++b)
        {
            values[p][b] = 0xFFu;
        }
    }
    update_counter = 0u;
}

Result<void> CrbPcrBank::Extend(u32 index, const u8 digest[kDigestBytes])
{
    if (index >= kPcrCount || digest == nullptr)
    {
        return Err{ErrorCode::InvalidArgument};
    }

    crypto::Sha256Ctx ctx;
    crypto::Sha256Init(ctx);
    crypto::Sha256Update(ctx, values[index], kDigestBytes);
    crypto::Sha256Update(ctx, digest, kDigestBytes);
    crypto::Sha256Final(ctx, values[index]);
    ++update_counter;
    return {};
}

Result<void> CrbPcrBank::ExtendData(u32 index, const u8* data, u32 len)
{
    if (index >= kPcrCount || (data == nullptr && len > 0u))
    {
        return Err{ErrorCode::InvalidArgument};
    }

    u8 digest[kDigestBytes];
    crypto::Sha256Hash(data, len, digest);
    return Extend(index, digest);
}

Result<void> CrbPcrBank::Read(u32 index, u8 out_digest[kDigestBytes]) const
{
    if (index >= kPcrCount || out_digest == nullptr)
    {
        return Err{ErrorCode::InvalidArgument};
    }
    CopyBytes(out_digest, values[index], kDigestBytes);
    return {};
}

Result<void> CrbPcrBank::ComputeCompositeDigest(u32 pcr_mask, u8 out_digest[kDigestBytes]) const
{
    if (PopcountPcrMask(pcr_mask) == 0u || out_digest == nullptr)
    {
        return Err{ErrorCode::InvalidArgument};
    }

    crypto::Sha256Ctx ctx;
    crypto::Sha256Init(ctx);
    for (u32 bit = 0u; bit < kPcrCount; ++bit)
    {
        if ((pcr_mask & (1u << bit)) != 0u)
        {
            crypto::Sha256Update(ctx, values[bit], kDigestBytes);
        }
    }
    crypto::Sha256Final(ctx, out_digest);
    return {};
}

Result<void> CrbPcrBank::ComputePolicyDigest(u32 pcr_mask, u8 out_policy[kDigestBytes]) const
{
    if (out_policy == nullptr)
    {
        return Err{ErrorCode::InvalidArgument};
    }
    u8 composite[kDigestBytes];
    RESULT_TRY(ComputeCompositeDigest(pcr_mask, composite));
    if (!ComputePcrPolicyDigest(pcr_mask, composite, out_policy))
    {
        return Err{ErrorCode::InvalidArgument};
    }
    return {};
}

// ---------------------------------------------------------------------------
// TPM2_Quote attestation body builder & verifier
// ---------------------------------------------------------------------------

Result<QuoteBuildResult> BuildQuoteDigest(const CrbPcrBank& bank, const QuoteParams& params, u8* out_body,
                                          u32 out_body_cap)
{
    if (out_body == nullptr || out_body_cap == 0u || PopcountPcrMask(params.pcr_mask) == 0u)
    {
        return Err{ErrorCode::InvalidArgument};
    }
    if (params.nonce == nullptr || params.nonce_len == 0u || params.nonce_len > kMaxQuoteNonceBytes)
    {
        return Err{ErrorCode::InvalidArgument};
    }
    if (params.qualified_signer_len > kMaxSignerNameBytes ||
        (params.qualified_signer == nullptr && params.qualified_signer_len > 0u))
    {
        return Err{ErrorCode::InvalidArgument};
    }

    QuoteBuildResult res{};
    RESULT_TRY(bank.ComputeCompositeDigest(params.pcr_mask, res.pcr_digest));

    wire::Writer w(out_body, out_body_cap);
    w.U32(kTpmGeneratedValue);
    w.U16(kTpmStAttestQuote);
    w.Buffer2B(params.qualified_signer, params.qualified_signer_len);
    w.Buffer2B(params.nonce, params.nonce_len);
    // TPMS_CLOCK_INFO: clock(u64 BE), resetCount(u32 BE), restartCount(u32 BE), safe(u8)
    w.U32(static_cast<u32>((params.clock >> 32u) & 0xFFFFFFFFULL));
    w.U32(static_cast<u32>(params.clock & 0xFFFFFFFFULL));
    w.U32(params.reset_count);
    w.U32(params.restart_count);
    w.U8(params.safe ? 1u : 0u);
    // firmwareVersion (u64 BE)
    w.U32(static_cast<u32>((params.firmware_version >> 32u) & 0xFFFFFFFFULL));
    w.U32(static_cast<u32>(params.firmware_version & 0xFFFFFFFFULL));
    // TPMS_QUOTE_INFO: pcrSelect + pcrDigest
    wire::WritePcrSelection(w, params.pcr_mask);
    w.Buffer2B(res.pcr_digest, static_cast<u16>(kDigestBytes));

    if (w.Overflowed())
    {
        return Err{ErrorCode::BufferTooSmall};
    }

    res.body_len = w.Length();
    crypto::Sha256Hash(out_body, res.body_len, res.quote_digest);
    return res;
}

Result<void> VerifyQuoteDigest(const u8* body, u32 body_len, const u8 expected_quote_digest[kDigestBytes],
                               const u8* expected_nonce, u16 expected_nonce_len, u32 expected_pcr_mask,
                               const CrbPcrBank& expected_bank)
{
    if (body == nullptr || body_len == 0u || expected_quote_digest == nullptr || expected_nonce == nullptr ||
        expected_nonce_len == 0u || expected_nonce_len > kMaxQuoteNonceBytes ||
        PopcountPcrMask(expected_pcr_mask) == 0u)
    {
        return Err{ErrorCode::InvalidArgument};
    }

    // 1. Verify attestation digest matches the exact raw body bytes.
    u8 computed_quote_digest[kDigestBytes];
    crypto::Sha256Hash(body, body_len, computed_quote_digest);
    if (!crypto::ConstTimeEqual(computed_quote_digest, expected_quote_digest, kDigestBytes))
    {
        return Err{ErrorCode::Corrupt};
    }

    // 2. Parse and validate TPMS_ATTEST wire structure.
    wire::Reader r(body, body_len);
    const u32 magic = r.U32();
    const u16 attest_type = r.U16();
    if (r.Overflowed() || magic != kTpmGeneratedValue || attest_type != kTpmStAttestQuote)
    {
        return Err{ErrorCode::Corrupt};
    }

    const u16 signer_len = r.U16();
    if (r.Overflowed() || signer_len > kMaxSignerNameBytes || !r.Skip(signer_len))
    {
        return Err{ErrorCode::Corrupt};
    }

    u8 got_nonce[kMaxQuoteNonceBytes];
    u16 got_nonce_len = 0u;
    if (!r.Buffer2B(got_nonce, kMaxQuoteNonceBytes, &got_nonce_len))
    {
        return Err{ErrorCode::Corrupt};
    }
    if (got_nonce_len != expected_nonce_len || !crypto::ConstTimeEqual(got_nonce, expected_nonce, expected_nonce_len))
    {
        return Err{ErrorCode::PermissionDenied};
    }

    // TPMS_CLOCK_INFO (17 bytes) + firmwareVersion (8 bytes).
    if (!r.Skip(16u))
    {
        return Err{ErrorCode::Corrupt};
    }
    const u8 safe_flag = r.U8();
    if (r.Overflowed() || safe_flag > 1u || !r.Skip(8u))
    {
        return Err{ErrorCode::Corrupt};
    }

    // TPML_PCR_SELECTION: require 1 SHA-256 selection of 3 bytes.
    const u32 sel_count = r.U32();
    const u16 hash_alg = r.U16();
    const u8 sizeof_select = r.U8();
    if (r.Overflowed() || sel_count != 1u || hash_alg != wire::kAlgSha256 || sizeof_select != wire::kPcrSelectBytes)
    {
        return Err{ErrorCode::Corrupt};
    }
    const u8 sel0 = r.U8();
    const u8 sel1 = r.U8();
    const u8 sel2 = r.U8();
    if (r.Overflowed())
    {
        return Err{ErrorCode::Corrupt};
    }
    const u32 got_pcr_mask = static_cast<u32>(sel0) | (static_cast<u32>(sel1) << 8u) | (static_cast<u32>(sel2) << 16u);
    if (got_pcr_mask != expected_pcr_mask)
    {
        return Err{ErrorCode::PermissionDenied};
    }

    // TPMS_QUOTE_INFO.pcrDigest (TPM2B_DIGEST, must be 32 bytes, zero trailing bytes).
    u8 got_pcr_digest[kDigestBytes];
    u16 got_pcr_digest_len = 0u;
    if (!r.Buffer2B(got_pcr_digest, kDigestBytes, &got_pcr_digest_len) || got_pcr_digest_len != kDigestBytes ||
        r.Remaining() != 0u || r.Overflowed())
    {
        return Err{ErrorCode::Corrupt};
    }

    u8 expected_pcr_digest[kDigestBytes];
    RESULT_TRY(expected_bank.ComputeCompositeDigest(expected_pcr_mask, expected_pcr_digest));
    if (!crypto::ConstTimeEqual(got_pcr_digest, expected_pcr_digest, kDigestBytes))
    {
        return Err{ErrorCode::PermissionDenied};
    }

    return {};
}

// ---------------------------------------------------------------------------
// Sealed-object envelope codec
// ---------------------------------------------------------------------------

Result<void> SealEnvelope(const CrbPcrBank& bank, u32 pcr_mask, const u8 master_key[kDigestBytes],
                          const u8 salt[kEnvelopeSaltBytes], const u8* secret, u16 secret_len,
                          CrbSealedEnvelope* out_env)
{
    if (master_key == nullptr || salt == nullptr || secret == nullptr || out_env == nullptr || secret_len == 0u ||
        secret_len > kMaxEnvelopeSecretBytes || PopcountPcrMask(pcr_mask) == 0u)
    {
        return Err{ErrorCode::InvalidArgument};
    }

    ZeroBytes(out_env, sizeof(*out_env));
    out_env->magic = kSealedEnvelopeMagic;
    out_env->version = kSealedEnvelopeVersion;
    out_env->secret_len = secret_len;
    out_env->pcr_mask = pcr_mask;
    CopyBytes(out_env->salt, salt, kEnvelopeSaltBytes);
    RESULT_TRY(bank.ComputePolicyDigest(pcr_mask, out_env->policy_digest));

    u8 enc_key[kDigestBytes];
    u8 mac_key[kDigestBytes];
    crypto::ScopeWipe wipe_enc{enc_key, sizeof(enc_key)};
    crypto::ScopeWipe wipe_mac{mac_key, sizeof(mac_key)};

    DeriveEnvelopeSubkey(master_key, kEncKdfLabel, pcr_mask, salt, out_env->policy_digest, enc_key);
    DeriveEnvelopeSubkey(master_key, kMacKdfLabel, pcr_mask, salt, out_env->policy_digest, mac_key);

    ApplyEnvelopeKeystream(enc_key, salt, secret, out_env->ciphertext, secret_len);

    u8 auth_buf[kEnvelopeHeaderBytes + kMaxEnvelopeSecretBytes];
    crypto::ScopeWipe wipe_auth{auth_buf, sizeof(auth_buf)};
    const u32 auth_len = BuildEnvelopeAuthBuffer(*out_env, auth_buf);
    if (auth_len != kEnvelopeHeaderBytes + static_cast<u32>(secret_len))
    {
        ZeroBytes(out_env, sizeof(*out_env));
        return Err{ErrorCode::Corrupt};
    }

    crypto::HmacSha256(mac_key, kDigestBytes, auth_buf, auth_len, out_env->mac_tag);
    return {};
}

Result<void> UnsealEnvelope(const CrbPcrBank& bank, const u8 master_key[kDigestBytes], const CrbSealedEnvelope& env,
                            u8* out_secret, u32 out_cap, u16* out_len)
{
    if (master_key == nullptr || out_secret == nullptr)
    {
        return Err{ErrorCode::InvalidArgument};
    }
    if (!ValidateEnvelopeHeaderFields(env))
    {
        return Err{ErrorCode::Corrupt};
    }
    if (out_cap < static_cast<u32>(env.secret_len))
    {
        return Err{ErrorCode::BufferTooSmall};
    }

    // 1. Verify current PCR policy digest matches the envelope's bound policy.
    u8 live_policy[kDigestBytes];
    crypto::ScopeWipe wipe_policy{live_policy, sizeof(live_policy)};
    RESULT_TRY(bank.ComputePolicyDigest(env.pcr_mask, live_policy));
    if (!crypto::ConstTimeEqual(live_policy, env.policy_digest, kDigestBytes))
    {
        return Err{ErrorCode::PermissionDenied};
    }

    // 2. Verify HMAC-SHA256 integrity tag BEFORE decrypting any bytes.
    u8 mac_key[kDigestBytes];
    crypto::ScopeWipe wipe_mac{mac_key, sizeof(mac_key)};
    DeriveEnvelopeSubkey(master_key, kMacKdfLabel, env.pcr_mask, env.salt, live_policy, mac_key);

    u8 auth_buf[kEnvelopeHeaderBytes + kMaxEnvelopeSecretBytes];
    crypto::ScopeWipe wipe_auth{auth_buf, sizeof(auth_buf)};
    const u32 auth_len = BuildEnvelopeAuthBuffer(env, auth_buf);
    if (auth_len != kEnvelopeHeaderBytes + static_cast<u32>(env.secret_len))
    {
        return Err{ErrorCode::Corrupt};
    }
    if (!crypto::HmacSha256Verify(mac_key, kDigestBytes, auth_buf, auth_len, env.mac_tag, kDigestBytes))
    {
        return Err{ErrorCode::Corrupt};
    }

    // 3. Tag & policy verified: derive encryption key and decrypt into caller buffer.
    u8 enc_key[kDigestBytes];
    crypto::ScopeWipe wipe_enc{enc_key, sizeof(enc_key)};
    DeriveEnvelopeSubkey(master_key, kEncKdfLabel, env.pcr_mask, env.salt, live_policy, enc_key);
    ApplyEnvelopeKeystream(enc_key, env.salt, env.ciphertext, out_secret, env.secret_len);

    if (out_len != nullptr)
    {
        *out_len = env.secret_len;
    }
    return {};
}

Result<u32> EncodeSealedEnvelope(const CrbSealedEnvelope& env, u8* out, u32 out_cap)
{
    if (out == nullptr)
    {
        return Err{ErrorCode::InvalidArgument};
    }
    if (!ValidateEnvelopeHeaderFields(env))
    {
        return Err{ErrorCode::Corrupt};
    }

    const u32 total = kEnvelopeHeaderBytes + static_cast<u32>(env.secret_len) + kDigestBytes;
    if (out_cap < total)
    {
        return Err{ErrorCode::BufferTooSmall};
    }

    wire::Writer w(out, out_cap);
    w.U32(env.magic);
    w.U16(env.version);
    w.U16(env.secret_len);
    w.U32(env.pcr_mask);
    w.Bytes(env.salt, kEnvelopeSaltBytes);
    w.Bytes(env.policy_digest, kDigestBytes);
    w.Bytes(env.ciphertext, env.secret_len);
    w.Bytes(env.mac_tag, kDigestBytes);

    if (w.Overflowed() || w.Length() != total)
    {
        return Err{ErrorCode::BufferTooSmall};
    }
    return total;
}

Result<void> DecodeSealedEnvelope(const u8* buf, u32 len, CrbSealedEnvelope* out)
{
    if (buf == nullptr || out == nullptr)
    {
        return Err{ErrorCode::InvalidArgument};
    }
    ZeroBytes(out, sizeof(*out));

    if (len < kEnvelopeHeaderBytes + 1u + kDigestBytes || len > kEnvelopeMaxWireBytes)
    {
        return Err{ErrorCode::Truncated};
    }

    wire::Reader r(buf, len);
    out->magic = r.U32();
    out->version = r.U16();
    out->secret_len = r.U16();
    out->pcr_mask = r.U32();

    if (r.Overflowed() || !ValidateEnvelopeHeaderFields(*out))
    {
        ZeroBytes(out, sizeof(*out));
        return Err{ErrorCode::Corrupt};
    }

    const u32 expected_len = kEnvelopeHeaderBytes + static_cast<u32>(out->secret_len) + kDigestBytes;
    if (len != expected_len)
    {
        ZeroBytes(out, sizeof(*out));
        return Err{ErrorCode::Truncated};
    }

    if (!r.Bytes(out->salt, kEnvelopeSaltBytes, kEnvelopeSaltBytes) ||
        !r.Bytes(out->policy_digest, kDigestBytes, kDigestBytes) ||
        !r.Bytes(out->ciphertext, out->secret_len, kMaxEnvelopeSecretBytes) ||
        !r.Bytes(out->mac_tag, kDigestBytes, kDigestBytes) || r.Remaining() != 0u || r.Overflowed())
    {
        ZeroBytes(out, sizeof(*out));
        return Err{ErrorCode::Corrupt};
    }
    return {};
}

// ---------------------------------------------------------------------------
// Boot self-test
// ---------------------------------------------------------------------------

void TpmCrbSelfTest()
{
    if (!SelfTestAcpi() || !SelfTestCrbTransport() || !SelfTestQuote() || !SelfTestSeal())
    {
        arch::SerialWrite("[tpm-crb-selftest] FAIL\n");
        KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, 0x2003u);
        return;
    }

    arch::SerialWrite("[tpm-crb-selftest] PASS (acpi+crb+pcr-quote+seal)\n");
}

} // namespace duetos::drivers::tpm::crb
