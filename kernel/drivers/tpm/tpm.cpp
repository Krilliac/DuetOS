#include "drivers/tpm/tpm.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "crypto/sha256.h"
#include "drivers/tpm/tpm_wire.h"

#if !defined(DUETOS_HOST_TEST)
#include "acpi/acpi.h"
#include "core/boot_cmdline.h"
#include "debug/probes.h"
#include "drivers/tpm/tpm_shutdown.h"
#include "drivers/tpm/tpm_tis.h"
#include "log/klog.h"
#include "mm/paging.h"
#include "sched/sched.h"
#include "sync/adaptive_mutex.h"
#include "util/random.h"
#endif

namespace duetos::drivers::tpm
{

using ::duetos::core::Err;
using ::duetos::core::ErrorCode;
using ::duetos::core::Result;

namespace
{

constinit TpmIdentity g_identity{};
constinit bool g_present = false;
constinit bool g_initialized = false;

constexpr u32 kMaxCapabilityProps = 64u;
constexpr u32 kMaxCapabilityPcrBanks = 16u;

u32 ReadBe32(const u8* p) noexcept
{
    return (static_cast<u32>(p[0]) << 24u) | (static_cast<u32>(p[1]) << 16u) | (static_cast<u32>(p[2]) << 8u) |
           static_cast<u32>(p[3]);
}

bool CrbHasBasicOps(const crb::CrbRegOps& ops) noexcept
{
    return ops.read32 != nullptr && ops.write32 != nullptr && ops.read64 != nullptr;
}

bool CrbHasFullOps(const crb::CrbRegOps& ops) noexcept
{
    return CrbHasBasicOps(ops) && ops.write_cmd_buf != nullptr && ops.read_rsp_buf != nullptr;
}

u32 SimGetCapHandler(void* /*user_ctx*/, const u8* cmd, u32 cmd_len, u8* rsp, u32 rsp_cap)
{
    if (cmd == nullptr || rsp == nullptr || cmd_len < 22u || rsp_cap < 48u)
    {
        return 0u;
    }
    const u32 cc = ReadBe32(cmd + 6u);
    if (cc != wire::kCcGetCapability)
    {
        return 0u;
    }
    const u32 cap = ReadBe32(cmd + 10u);
    wire::Writer w(rsp, rsp_cap);
    w.U16(wire::kStNoSessions);
    w.U32(0u); // responseSize patched below
    w.U32(wire::kRcSuccess);
    w.U8(0u); // moreData = NO
    w.U32(cap);
    if (cap == kTpmCapTpmProperties)
    {
        w.U32(2u); // 2 tagged properties
        w.U32(kTpmPtManufacturer);
        w.U32(kTpmMfgAmdSpace); // "AMD "
        w.U32(kTpmPtFirmwareVersion1);
        w.U32(0x00030052u);
    }
    else if (cap == kTpmCapPcrs)
    {
        w.U32(1u);            // 1 bank
        w.U16(kTpmAlgSha256); // SHA-256
        w.U8(3u);             // 24 PCRs
        w.U8(0xFFu);
        w.U8(0xFFu);
        w.U8(0xFFu);
    }
    else
    {
        w.U32(0u);
    }
    return wire::FinishCommand(w);
}

#if !defined(DUETOS_HOST_TEST)

constinit sync::AdaptiveMutex g_tpm_lock{};
constinit TpmTransport g_transport = TpmTransport::None;

// Set under g_tpm_lock once the chip accepted TPM2_Shutdown.
constinit bool g_shut_down = false;

/// Largest single GetRandom request. The TPM is free to return less;
/// 32 bytes is one SHA-256 digest's worth and is what every chip
/// satisfies in one shot.
constexpr u16 kRandomChunk = 32;

/// Bytes pulled at init to seed the kernel entropy pool: twice the
/// pool's 32-byte credit threshold (core::kRandomSeedCreditBytes) so a
/// pull that loses its credit to the health check is not the only one.
constexpr u32 kSeedBytes = 64;

/// SeedKernelEntropy runs once per boot; on a CPU without RDRAND it may
/// be the only hardware RNG, so a transient transport error gets retries.
constexpr u32 kSeedAttempts = 3;

// TCG ACPI Specification, "Start Method" field for FIFO interfaces.
constexpr u32 kStartMethodTis12Fifo = 2;
constexpr u32 kStartMethodFifoMmio = 6;

constexpr CrbHardenedTimeouts kKernelCrbTimeouts{
    .locality_polls = 50000u,
    .ready_polls = 50000u,
    .idle_polls = 50000u,
    .start_polls = 500000u,
    .cancel_polls = 50000u,
};

struct KernelCrbMmioState
{
    bool ready = false;
    u64 loc_phys = 0ULL;
    volatile u8* loc_virt = nullptr;
    u64 cmd_phys = 0ULL;
    volatile u8* cmd_virt = nullptr;
    u32 cmd_size = 0u;
    u64 rsp_phys = 0ULL;
    volatile u8* rsp_virt = nullptr;
    u32 rsp_size = 0u;
    crb::CrbDeviceInfo info{};
};

constinit KernelCrbMmioState g_crb_state{};

u32 KernelCrbRead32(void* ctx, u32 offset)
{
    const auto* st = static_cast<const KernelCrbMmioState*>(ctx);
    if (st == nullptr || st->loc_virt == nullptr || (offset & 0x3u) != 0u || offset + 4u > crb::kCrbLocalityBytes)
    {
        return 0xFFFFFFFFu;
    }
    return *reinterpret_cast<volatile const u32*>(st->loc_virt + offset);
}

void KernelCrbWrite32(void* ctx, u32 offset, u32 value)
{
    const auto* st = static_cast<const KernelCrbMmioState*>(ctx);
    if (st == nullptr || st->loc_virt == nullptr || (offset & 0x3u) != 0u || offset + 4u > crb::kCrbLocalityBytes)
    {
        return;
    }
    *reinterpret_cast<volatile u32*>(st->loc_virt + offset) = value;
}

u64 KernelCrbRead64(void* ctx, u32 offset)
{
    const u64 lo = static_cast<u64>(KernelCrbRead32(ctx, offset));
    const u64 hi = static_cast<u64>(KernelCrbRead32(ctx, offset + 4u));
    return lo | (hi << 32u);
}

bool KernelCrbWriteCmdBuf(void* ctx, u64 pa, const u8* src, u32 len)
{
    const auto* st = static_cast<const KernelCrbMmioState*>(ctx);
    if (st == nullptr || st->cmd_virt == nullptr || src == nullptr || pa != st->cmd_phys || len > st->cmd_size)
    {
        return false;
    }
    for (u32 i = 0u; i < len; ++i)
    {
        st->cmd_virt[i] = src[i];
    }
    return true;
}

bool KernelCrbReadRspBuf(void* ctx, u64 pa, u8* dst, u32 len)
{
    const auto* st = static_cast<const KernelCrbMmioState*>(ctx);
    if (st == nullptr || st->rsp_virt == nullptr || dst == nullptr || pa != st->rsp_phys || len > st->rsp_size)
    {
        return false;
    }
    for (u32 i = 0u; i < len; ++i)
    {
        dst[i] = st->rsp_virt[i];
    }
    return true;
}

crb::CrbRegOps MakeKernelCrbOps()
{
    crb::CrbRegOps ops{};
    ops.ctx = &g_crb_state;
    ops.read32 = &KernelCrbRead32;
    ops.write32 = &KernelCrbWrite32;
    ops.read64 = &KernelCrbRead64;
    ops.write_cmd_buf = &KernelCrbWriteCmdBuf;
    ops.read_rsp_buf = &KernelCrbReadRspBuf;
    ops.acpi_start_hook = nullptr;
    return ops;
}

volatile u8* MapCrbBufferWindow(u64 buf_pa, u32 buf_size)
{
    if (buf_pa == 0ULL || buf_size == 0u || buf_size > crb::kMaxCrbBufferBytes)
    {
        return nullptr;
    }
    // Reuse the locality 0 mapping when the buffer lies inside the same 4 KiB page.
    if (g_crb_state.loc_virt != nullptr && buf_pa >= g_crb_state.loc_phys)
    {
        const u64 rel = buf_pa - g_crb_state.loc_phys;
        if (rel < crb::kCrbLocalityBytes && static_cast<u64>(buf_size) <= (crb::kCrbLocalityBytes - rel))
        {
            return g_crb_state.loc_virt + rel;
        }
    }
    void* mapped = mm::MapMmio(buf_pa, buf_size);
    return static_cast<volatile u8*>(mapped);
}

struct AcpiTpm2Lookup
{
    bool table_present = false;
    bool valid = false;
    crb::AcpiTpm2Info info{};
};

AcpiTpm2Lookup ReadAcpiTpm2Table()
{
    AcpiTpm2Lookup out{};

    u64 phys = 0;
    u32 length = 0;
    if (!acpi::AcpiFindTablePhys("TPM2", &phys, &length))
        return out;
    out.table_present = true;

    if (length < crb::kAcpiTpm2MinLength || length > crb::kAcpiTpm2MaxLength)
    {
        KLOG_WARN_V("drivers/tpm", "ACPI TPM2 table length is out of spec range", length);
        return out;
    }

    const void* mapped = acpi::AcpiMapTable(phys, length);
    if (mapped == nullptr)
    {
        KLOG_WARN("drivers/tpm", "ACPI TPM2 table found but could not be mapped");
        return out;
    }

    const u8* bytes = static_cast<const u8*>(mapped);
    const Result<void> parsed = crb::ParseAcpiTpm2Table(bytes, static_cast<usize>(length), &out.info);
    if (!parsed.has_value())
    {
        KLOG_WARN_V("drivers/tpm", "ACPI TPM2 table failed validation; ignoring it", static_cast<u64>(parsed.error()));
        return out;
    }

    out.valid = true;
    return out;
}

bool StartMethodIsFifo(u32 start_method)
{
    return start_method == kStartMethodTis12Fifo || start_method == kStartMethodFifoMmio;
}

bool ProbeCrbMmioHardware(u64 control_area_pa)
{
    // Standard TCG PTP places CRB_CTRL_REQ at offset 0x40 inside locality 0.
    if (control_area_pa < crb::kRegCtrlReq || (control_area_pa & 0xFFFu) != crb::kRegCtrlReq)
    {
        KLOG_WARN_V("drivers/tpm", "CRB control area offset is non-standard; refusing probe", control_area_pa);
        return false;
    }

    const u64 loc_phys = control_area_pa - crb::kRegCtrlReq;
    void* loc_mapped = mm::MapMmio(loc_phys, crb::kCrbLocalityBytes);
    if (loc_mapped == nullptr)
    {
        KLOG_WARN_V("drivers/tpm", "could not map CRB locality 0 MMIO window", loc_phys);
        return false;
    }

    g_crb_state.loc_phys = loc_phys;
    g_crb_state.loc_virt = static_cast<volatile u8*>(loc_mapped);

    const crb::CrbRegOps ops = MakeKernelCrbOps();
    const Result<crb::CrbDeviceInfo> probed = crb::CrbProbe(ops, kKernelCrbTimeouts.locality_polls);
    if (!probed.has_value())
    {
        KLOG_WARN_V("drivers/tpm", "CRB probe failed", static_cast<u64>(probed.error()));
        g_crb_state.loc_virt = nullptr;
        return false;
    }

    const crb::CrbDeviceInfo info = probed.value();
    volatile u8* cmd_virt = MapCrbBufferWindow(info.cmd_pa, info.cmd_size);
    volatile u8* rsp_virt = (info.rsp_pa == info.cmd_pa && info.rsp_size <= info.cmd_size)
                                ? cmd_virt
                                : MapCrbBufferWindow(info.rsp_pa, info.rsp_size);
    if (cmd_virt == nullptr || rsp_virt == nullptr)
    {
        KLOG_WARN("drivers/tpm", "could not map CRB command/response buffer aperture");
        g_crb_state.loc_virt = nullptr;
        return false;
    }

    g_crb_state.info = info;
    g_crb_state.cmd_phys = info.cmd_pa;
    g_crb_state.cmd_virt = cmd_virt;
    g_crb_state.cmd_size = info.cmd_size;
    g_crb_state.rsp_phys = info.rsp_pa;
    g_crb_state.rsp_virt = rsp_virt;
    g_crb_state.rsp_size = info.rsp_size;
    g_crb_state.ready = true;
    return true;
}

bool TransportReady()
{
    if (g_transport == TpmTransport::FifoTis)
    {
        return TpmTisReady();
    }
    if (g_transport == TpmTransport::CrbMmio)
    {
        return g_crb_state.ready;
    }
    return false;
}

/// One command/response round trip over the active transport (TIS or CRB).
/// Caller holds `g_tpm_lock`.
Result<u32> Transact(const u8* command, u32 command_length, u8* response, u32 response_capacity, u32* out_response_code)
{
    if (g_shut_down)
        return Err{ErrorCode::BadState};

    Result<u32> read = Err{ErrorCode::NoDevice};
    if (g_transport == TpmTransport::FifoTis)
    {
        read = TpmTisTransact(command, command_length, response, response_capacity);
    }
    else if (g_transport == TpmTransport::CrbMmio && g_crb_state.ready)
    {
        const crb::CrbRegOps ops = MakeKernelCrbOps();
        read = TpmCrbTransactHardened(ops, g_crb_state.info, command, command_length, response, response_capacity,
                                      kKernelCrbTimeouts);
    }
    else
    {
        return Err{ErrorCode::NoDevice};
    }

    if (!read.has_value())
        return read;

    const wire::ResponseHeader header = wire::ParseResponseHeader(response, read.value());
    if (!header.valid)
        return Err{ErrorCode::Corrupt};

    if (out_response_code != nullptr)
        *out_response_code = header.code;

    if (header.code != wire::kRcSuccess)
    {
        KLOG_DEBUG_V("drivers/tpm", "command returned a non-success response code", header.code);
        return Err{ErrorCode::IoError};
    }
    return read.value();
}

/// TPM2_Startup(CLEAR). Firmware usually does this before handing off,
/// in which case the chip answers TPM_RC_INITIALIZE ("already
/// started"), which is success for our purposes.
bool StartupOrAlreadyStarted()
{
    u8 command[wire::kMaxCommandBytes];
    u8 response[wire::kMaxResponseBytes];

    const u32 length = wire::BuildStartup(command, sizeof(command), wire::kSuClear);
    if (length == 0)
        return false;

    u32 response_code = 0;
    const Result<u32> result = Transact(command, length, response, sizeof(response), &response_code);
    if (result.has_value())
        return true;

    if (response_code == wire::kRcInitialize)
    {
        KLOG_DEBUG("drivers/tpm", "TPM2_Startup reports the chip was already started by firmware");
        return true;
    }

    KLOG_WARN_2V("drivers/tpm", "TPM2_Startup failed", "transport", static_cast<u64>(result.error()), "tpm-rc",
                 response_code);
    KLOG_WARN_S("drivers/tpm", "TPM2_Startup transport error", "code", ::duetos::core::ErrorCodeName(result.error()));
    return false;
}

/// Read-only TPM2_GetCapability queries for manufacturer ID, firmware version,
/// and active PCR banks. Best-effort: does not fail init on minimal TPMs.
void QueryCapabilitiesBoot()
{
    u8 command[64];
    u8 response[256];

    const u32 prop_cmd_len =
        TpmBuildGetCapability(command, static_cast<u32>(sizeof(command)), kTpmCapTpmProperties, kTpmPtManufacturer, 8u);
    if (prop_cmd_len != 0u)
    {
        const Result<u32> rsp = Transact(command, prop_cmd_len, response, static_cast<u32>(sizeof(response)), nullptr);
        if (rsp.has_value())
        {
            TpmCapabilityProperties props{};
            if (TpmParseGetCapabilityProperties(response, rsp.value(), &props, nullptr))
            {
                if (props.has_manufacturer)
                {
                    g_identity.manufacturer_id = props.manufacturer_id;
                    g_identity.vendor_family = props.vendor_family;
                }
                if (props.has_firmware_version)
                {
                    g_identity.firmware_version_1 = props.firmware_version_1;
                    g_identity.firmware_version_2 = props.firmware_version_2;
                }
            }
        }
    }

    const u32 pcr_cmd_len =
        TpmBuildGetCapability(command, static_cast<u32>(sizeof(command)), kTpmCapPcrs, 0u, kMaxTpmPcrBanks);
    if (pcr_cmd_len != 0u)
    {
        const Result<u32> rsp = Transact(command, pcr_cmd_len, response, static_cast<u32>(sizeof(response)), nullptr);
        if (rsp.has_value())
        {
            TpmCapabilityPcrs pcrs{};
            if (TpmParseGetCapabilityPcrs(response, rsp.value(), &pcrs, nullptr))
            {
                g_identity.pcr_banks_mask = pcrs.bank_mask;
                g_identity.active_pcr_bank_count = static_cast<u8>(pcrs.bank_count);
            }
        }
    }
}

/// Did the last power-off end with TPM2_Shutdown? Logged once per boot.
void ReportLastShutdown()
{
    u8 command[64];
    u8 response[256];
    const u32 length =
        TpmBuildGetCapability(command, static_cast<u32>(sizeof(command)), kTpmCapTpmProperties, kTpmPtStartupClear, 1u);
    if (length == 0u)
        return;
    const Result<u32> rsp = Transact(command, length, response, static_cast<u32>(sizeof(response)), nullptr);
    TpmCapabilityProperties props{};
    if (!rsp.has_value() || !TpmParseGetCapabilityProperties(response, rsp.value(), &props, nullptr) ||
        !props.has_startup_clear)
        return;
    arch::SerialWrite((props.startup_clear & kTpmaStartupClearOrderly) != 0u ? "[tpm] last shutdown orderly=yes\n"
                                                                             : "[tpm] last shutdown orderly=no\n");
}

/// Volatile byte-zero so compiler dead-store elimination cannot elide
/// clearing transient secret or wire buffers off the stack.
void ScrubBytes(void* ptr, u32 len)
{
    volatile u8* p = static_cast<volatile u8*>(ptr);
    for (u32 i = 0; i < len; ++i)
        p[i] = 0;
}

struct BufferScrubGuard
{
    void* ptr;
    u32 len;
    ~BufferScrubGuard() { ScrubBytes(ptr, len); }
};

/// Best-effort transient handle flush. Caller holds `g_tpm_lock`.
void FlushHandleLocked(u32 handle)
{
    if (handle == 0)
        return;
    u8 cmd[wire::kMaxCommandBytes];
    u8 rsp[wire::kMaxResponseBytes];
    const u32 len = wire::BuildFlushContext(cmd, sizeof(cmd), handle);
    if (len != 0)
        (void)Transact(cmd, len, rsp, sizeof(rsp), nullptr);
}

/// `nv::NvTransport` binding over `Transact`. Caller holds `g_tpm_lock`
/// (the public TpmNvCounter* wrappers take it around the whole NV
/// sequence). False only when no valid response header arrived.
bool NvTransactLocked(void* /*ctx*/, const u8* command, u32 command_length, u8* response, u32 response_capacity,
                      u32* out_response_length, u32* out_response_code)
{
    u32 response_code = wire::kRcSuccess;
    const Result<u32> read = Transact(command, command_length, response, response_capacity, &response_code);
    if (read.has_value())
    {
        *out_response_length = read.value();
        *out_response_code = wire::kRcSuccess;
        return true;
    }
    if (response_code != wire::kRcSuccess)
    {
        // The TPM answered with an error code; the header is all there is.
        *out_response_length = wire::kResponseHeaderSize;
        *out_response_code = response_code;
        return true;
    }
    return false;
}

// TpmShutdownOutcome, written by the command thread, read by the hook.
constinit u8 g_shutdown_outcome = static_cast<u8>(TpmShutdownOutcome::Pending);

void TpmShutdownThread(void*)
{
    u8 command[wire::kMaxCommandBytes];
    u8 response[wire::kMaxResponseBytes];
    const u32 length = wire::BuildShutdownClear(command, sizeof(command));
    sync::AdaptiveMutexLock(g_tpm_lock);
    const Result<u32> result = Transact(command, length, response, sizeof(response), nullptr);
    g_shut_down = result.has_value();
    sync::AdaptiveMutexUnlock(g_tpm_lock);
    const TpmShutdownOutcome outcome =
        result.has_value() ? TpmShutdownOutcome::Acknowledged : TpmShutdownOutcome::Failed;
    __atomic_store_n(&g_shutdown_outcome, static_cast<u8>(outcome), __ATOMIC_RELEASE);
}

bool StartShutdownThread(void*)
{
    return sched::SchedCreate(&TpmShutdownThread, nullptr, "tpm-shutdown") != nullptr;
}

TpmShutdownOutcome PollShutdownThread(void*)
{
    return static_cast<TpmShutdownOutcome>(__atomic_load_n(&g_shutdown_outcome, __ATOMIC_ACQUIRE));
}

void SleepShutdownMs(void*, u32 ms)
{
    sched::SchedSleepTicks((ms + 9u) / 10u); // 100 Hz tick
}

/// `op` is any callable `Result<u64, TpmNvError>(const nv::NvTransport&, u32)`
/// (a plain nv:: function, or a lambda that forwards an out-parameter).
template <typename NvCounterOp> Result<u64, TpmNvError> RunNvCounterOp(NvCounterOp op, u32 nv_index)
{
    if (!g_present || !TransportReady())
        return Err{TpmNvError::NoDevice};
    const nv::NvTransport transport{nullptr, &NvTransactLocked};
    sync::AdaptiveMutexLock(g_tpm_lock);
    const Result<u64, TpmNvError> outcome = op(transport, nv_index);
    sync::AdaptiveMutexUnlock(g_tpm_lock);
    if (!outcome.has_value())
    {
        // Legitimate API outcomes (NotDefined on a first boot, AuthFailed
        // when another OS set an owner password) — the caller decides how
        // loud to be, so this stays at DEBUG.
        KLOG_DEBUG_V("drivers/tpm", "NV counter op failed; TpmNvError", static_cast<u32>(outcome.error()));
    }
    return outcome;
}

struct TransientHandleGuard
{
    u32 handle = 0;
    ~TransientHandleGuard() { FlushHandleLocked(handle); }
    void FlushNow()
    {
        FlushHandleLocked(handle);
        handle = 0;
    }
};

Result<u32> StartAuthSessionLocked(u8 session_type)
{
    u8 nonce[wire::kMinNonceBytes] = {};
    ::duetos::core::RandomFillBytes(nonce, sizeof(nonce));

    u8 cmd[wire::kMaxCommandBytes];
    u8 rsp[wire::kMaxResponseBytes];
    const u32 cmd_len = wire::BuildStartAuthSession(cmd, sizeof(cmd), session_type, nonce, sizeof(nonce));
    if (cmd_len == 0)
        return Err{ErrorCode::InvalidArgument};

    const Result<u32> read = Transact(cmd, cmd_len, rsp, sizeof(rsp), nullptr);
    if (!read.has_value())
        return Err{read.error()};

    u32 session_handle = 0;
    if (!wire::ParseStartAuthSession(rsp, read.value(), &session_handle))
        return Err{ErrorCode::Corrupt};
    return session_handle;
}

Result<u32> CreatePrimarySrkLocked()
{
    u8 cmd[wire::kMaxCommandBytes];
    u8 rsp[wire::kMaxResponseBytes];
    const u32 cmd_len = wire::BuildCreatePrimary(cmd, sizeof(cmd), wire::kRhOwner);
    if (cmd_len == 0)
        return Err{ErrorCode::InvalidArgument};

    const Result<u32> read = Transact(cmd, cmd_len, rsp, sizeof(rsp), nullptr);
    if (!read.has_value())
        return Err{read.error()};

    u32 handle = 0;
    if (!wire::ParseCreatePrimary(rsp, read.value(), &handle))
        return Err{ErrorCode::Corrupt};
    return handle;
}

Result<void> ApplyLivePolicyPcrLocked(u32 session_handle, u32 pcr_mask, u8* command, u32 command_cap, u8* response,
                                      u32 response_cap)
{
    const u32 pcr_cmd_len = wire::BuildPolicyPcr(command, command_cap, session_handle, pcr_mask, nullptr, 0);
    if (pcr_cmd_len == 0)
        return Err{ErrorCode::InvalidArgument};
    const Result<u32> pcr_res = Transact(command, pcr_cmd_len, response, response_cap, nullptr);
    if (!pcr_res.has_value())
        return Err{pcr_res.error()};
    if (!wire::ParsePolicyPcr(response, pcr_res.value()))
        return Err{ErrorCode::Corrupt};
    return {};
}

Result<void> DeriveLivePcrPolicyDigestLocked(u32 pcr_mask, u8 out_policy[wire::kSha256DigestSize], u8* command,
                                             u32 command_cap, u8* response, u32 response_cap)
{
    RESULT_TRY_ASSIGN(const u32 sess, StartAuthSessionLocked(wire::kSeTrial));
    TransientHandleGuard trial_guard{sess};

    const Result<void> pcr_res =
        ApplyLivePolicyPcrLocked(trial_guard.handle, pcr_mask, command, command_cap, response, response_cap);
    if (!pcr_res.has_value())
        return Err{pcr_res.error()};

    const u32 dig_cmd_len = wire::BuildPolicyGetDigest(command, command_cap, trial_guard.handle);
    if (dig_cmd_len == 0)
        return Err{ErrorCode::InvalidArgument};
    const Result<u32> dig_res = Transact(command, dig_cmd_len, response, response_cap, nullptr);
    if (!dig_res.has_value())
        return Err{dig_res.error()};
    if (!wire::ParsePolicyGetDigest(response, dig_res.value(), out_policy))
        return Err{ErrorCode::Corrupt};

    return {};
}

Result<void> TpmSealLocked(u32 pcr_mask, const u8* secret, u16 secret_len, SealedBlob* out_blob)
{
    u8 command[wire::kMaxCommandBytes];
    u8 response[wire::kMaxResponseBytes];
    u8 policy_digest[wire::kSha256DigestSize] = {};
    BufferScrubGuard scrub_cmd{command, sizeof(command)};
    BufferScrubGuard scrub_rsp{response, sizeof(response)};
    BufferScrubGuard scrub_pol{policy_digest, sizeof(policy_digest)};

    const Result<void> pol_res =
        DeriveLivePcrPolicyDigestLocked(pcr_mask, policy_digest, command, sizeof(command), response, sizeof(response));
    if (!pol_res.has_value())
        return Err{pol_res.error()};

    const Result<u32> srk = CreatePrimarySrkLocked();
    if (!srk.has_value())
        return Err{srk.error()};
    TransientHandleGuard srk_guard{srk.value()};

    const u32 create_len =
        wire::BuildCreateSealed(command, sizeof(command), srk_guard.handle, secret, secret_len, policy_digest);
    if (create_len == 0)
        return Err{ErrorCode::InvalidArgument};
    const Result<u32> create_res = Transact(command, create_len, response, sizeof(response), nullptr);
    if (!create_res.has_value())
        return Err{create_res.error()};

    SealedBlob staged{};
    staged.pcr_mask = pcr_mask;
    if (!wire::ParseCreate(response, create_res.value(), staged.private_blob, sizeof(staged.private_blob),
                           &staged.private_len, staged.public_blob, sizeof(staged.public_blob), &staged.public_len))
        return Err{ErrorCode::Corrupt};

    *out_blob = staged;
    return {};
}

Result<void> TpmUnsealLocked(const SealedBlob& blob, u8* out_secret, u32 out_capacity, u16* out_length)
{
    u8 command[wire::kMaxCommandBytes];
    u8 response[wire::kMaxResponseBytes];
    u8 staged_secret[wire::kMaxSealedSecretBytes] = {};
    BufferScrubGuard scrub_cmd{command, sizeof(command)};
    BufferScrubGuard scrub_rsp{response, sizeof(response)};
    BufferScrubGuard scrub_sec{staged_secret, sizeof(staged_secret)};

    const Result<u32> srk = CreatePrimarySrkLocked();
    if (!srk.has_value())
        return Err{srk.error()};
    TransientHandleGuard srk_guard{srk.value()};

    const u32 load_len = wire::BuildLoad(command, sizeof(command), srk_guard.handle, blob.private_blob,
                                         blob.private_len, blob.public_blob, blob.public_len);
    if (load_len == 0)
        return Err{ErrorCode::InvalidArgument};
    const Result<u32> load_res = Transact(command, load_len, response, sizeof(response), nullptr);
    if (!load_res.has_value())
        return Err{load_res.error()};

    u32 obj_handle = 0;
    if (!wire::ParseLoad(response, load_res.value(), &obj_handle))
        return Err{ErrorCode::Corrupt};
    TransientHandleGuard obj_guard{obj_handle};

    srk_guard.FlushNow();

    const Result<u32> sess = StartAuthSessionLocked(wire::kSePolicy);
    if (!sess.has_value())
        return Err{sess.error()};
    TransientHandleGuard policy_guard{sess.value()};

    const Result<void> pcr_res = ApplyLivePolicyPcrLocked(policy_guard.handle, blob.pcr_mask, command, sizeof(command),
                                                          response, sizeof(response));
    if (!pcr_res.has_value())
        return Err{pcr_res.error()};

    const u32 unseal_len = wire::BuildUnseal(command, sizeof(command), obj_guard.handle, policy_guard.handle);
    if (unseal_len == 0)
        return Err{ErrorCode::InvalidArgument};

    u32 tpm_rc = 0;
    const Result<u32> unseal_res = Transact(command, unseal_len, response, sizeof(response), &tpm_rc);
    if (!unseal_res.has_value())
    {
        if (tpm_rc == wire::kRcPolicyFail)
        {
            KLOG_WARN("drivers/tpm", "TPM2_Unseal refused: PCR policy mismatch");
            return Err{ErrorCode::PermissionDenied};
        }
        return Err{unseal_res.error()};
    }

    u16 secret_len = 0;
    if (!wire::ParseUnseal(response, unseal_res.value(), staged_secret, sizeof(staged_secret), &secret_len))
        return Err{ErrorCode::Corrupt};
    if (secret_len > out_capacity)
        return Err{ErrorCode::BufferTooSmall};

    for (u16 i = 0; i < secret_len; ++i)
        out_secret[i] = staged_secret[i];
    *out_length = secret_len;
    return {};
}

void SeedKernelEntropy()
{
    u8 seed[kSeedBytes];
    BufferScrubGuard scrub_seed{seed, sizeof(seed)};
    for (u32 attempt = 0; attempt < kSeedAttempts; ++attempt)
    {
        if (TpmGetRandom(seed, sizeof(seed)).has_value())
        {
            ::duetos::core::RandomMix(seed, sizeof(seed));
            KLOG_INFO_V("drivers/tpm", "mixed hardware RNG bytes into the kernel entropy pool", sizeof(seed));
            return;
        }
    }
    KLOG_WARN_V("drivers/tpm", "hardware RNG read failed; kernel pool keeps its existing seed; attempts",
                kSeedAttempts);
}

#endif // !defined(DUETOS_HOST_TEST)

} // namespace

// ---------------------------------------------------------------------------
// Hardened CRB Control State Machine & Capability Decoders (freestanding)
// ---------------------------------------------------------------------------

CrbControlState TpmCrbClassifyControlState(u32 ctrl_sts, u32 ctrl_start) noexcept
{
    if (ctrl_sts == 0xFFFFFFFFu || ctrl_start == 0xFFFFFFFFu)
    {
        return CrbControlState::Absent;
    }
    if ((ctrl_sts & crb::kCtrlStsError) != 0u)
    {
        return CrbControlState::Error;
    }
    if ((ctrl_start & crb::kCtrlStartBit) != 0u)
    {
        return CrbControlState::Executing;
    }
    if ((ctrl_sts & crb::kCtrlStsIdle) != 0u)
    {
        return CrbControlState::Idle;
    }
    return CrbControlState::Ready;
}

Result<void> TpmCrbAcquireLocalityHardened(const crb::CrbRegOps& ops, u32 poll_limit) noexcept
{
    if (!CrbHasBasicOps(ops) || poll_limit == 0u)
    {
        return Err{ErrorCode::InvalidArgument};
    }

    const u32 init_state = ops.read32(ops.ctx, crb::kRegLocState);
    const u32 init_sts = ops.read32(ops.ctx, crb::kRegLocSts);
    if (init_state == 0xFFFFFFFFu || init_sts == 0xFFFFFFFFu)
    {
        return Err{ErrorCode::NoDevice};
    }

    const u32 init_active = (init_state & crb::kLocStateActiveMask) >> crb::kLocStateActiveShift;
    const bool already_ours = (init_state & crb::kLocStateValid) != 0u && (init_state & crb::kLocStateAssigned) != 0u &&
                              init_active == 0u && (init_sts & crb::kLocStsGranted) != 0u &&
                              (init_state & crb::kLocStateBeenSeized) == 0u;
    if (already_ours)
    {
        return {};
    }

    ops.write32(ops.ctx, crb::kRegLocCtrl, crb::kLocCtrlRequestAccess);
    for (u32 poll = 0u; poll < poll_limit; ++poll)
    {
        const u32 state = ops.read32(ops.ctx, crb::kRegLocState);
        const u32 sts = ops.read32(ops.ctx, crb::kRegLocSts);
        if (state == 0xFFFFFFFFu || sts == 0xFFFFFFFFu)
        {
            return Err{ErrorCode::NoDevice};
        }
        const u32 active_loc = (state & crb::kLocStateActiveMask) >> crb::kLocStateActiveShift;
        if ((state & crb::kLocStateValid) != 0u && (state & crb::kLocStateAssigned) != 0u && active_loc == 0u &&
            (sts & crb::kLocStsGranted) != 0u)
        {
            return {};
        }
    }
    return Err{ErrorCode::Timeout};
}

Result<void> TpmCrbEnsureReadyHardened(const crb::CrbRegOps& ops, const CrbHardenedTimeouts& timeouts) noexcept
{
    if (!CrbHasBasicOps(ops) || timeouts.ready_polls == 0u || timeouts.cancel_polls == 0u)
    {
        return Err{ErrorCode::InvalidArgument};
    }

    const u32 pre_sts = ops.read32(ops.ctx, crb::kRegCtrlSts);
    const u32 pre_start = ops.read32(ops.ctx, crb::kRegCtrlStart);
    if (pre_sts == 0xFFFFFFFFu || pre_start == 0xFFFFFFFFu)
    {
        return Err{ErrorCode::NoDevice};
    }

    // If a prior boot stage or interrupted caller left CRB_CTRL_START armed,
    // cancel it cleanly before driving the control area to Ready.
    if ((pre_start & crb::kCtrlStartBit) != 0u)
    {
        RESULT_TRY(crb::CrbCancelCommand(ops, timeouts.cancel_polls));
    }

    const u32 cur_sts = ops.read32(ops.ctx, crb::kRegCtrlSts);
    const u32 cur_req = ops.read32(ops.ctx, crb::kRegCtrlReq);
    if (cur_sts == 0xFFFFFFFFu || cur_req == 0xFFFFFFFFu)
    {
        return Err{ErrorCode::NoDevice};
    }

    if ((cur_sts & crb::kCtrlStsError) != 0u)
    {
        // TCG PTP §5.5.2.3.2: request cmdReady to clear a latched tpmSts error
        // and return the CRB control area to the Ready state.
        ops.write32(ops.ctx, crb::kRegCtrlReq, crb::kCtrlReqCmdReady);
        for (u32 poll = 0u; poll < timeouts.ready_polls; ++poll)
        {
            const u32 req = ops.read32(ops.ctx, crb::kRegCtrlReq);
            const u32 sts = ops.read32(ops.ctx, crb::kRegCtrlSts);
            if (req == 0xFFFFFFFFu || sts == 0xFFFFFFFFu)
            {
                return Err{ErrorCode::NoDevice};
            }
            if ((req & crb::kCtrlReqCmdReady) == 0u && (sts & (crb::kCtrlStsError | crb::kCtrlStsIdle)) == 0u)
            {
                return {};
            }
        }
        return Err{ErrorCode::IoError};
    }

    if ((cur_sts & crb::kCtrlStsIdle) == 0u && (cur_req & crb::kCtrlReqCmdReady) == 0u)
    {
        return {};
    }

    ops.write32(ops.ctx, crb::kRegCtrlReq, crb::kCtrlReqCmdReady);
    for (u32 poll = 0u; poll < timeouts.ready_polls; ++poll)
    {
        const u32 req = ops.read32(ops.ctx, crb::kRegCtrlReq);
        const u32 sts = ops.read32(ops.ctx, crb::kRegCtrlSts);
        if (req == 0xFFFFFFFFu || sts == 0xFFFFFFFFu)
        {
            return Err{ErrorCode::NoDevice};
        }
        if ((sts & crb::kCtrlStsError) != 0u)
        {
            return Err{ErrorCode::IoError};
        }
        if ((req & crb::kCtrlReqCmdReady) == 0u && (sts & crb::kCtrlStsIdle) == 0u)
        {
            return {};
        }
    }
    return Err{ErrorCode::Timeout};
}

Result<void> TpmCrbTransitionIdleHardened(const crb::CrbRegOps& ops, bool idle_bypass,
                                          const CrbHardenedTimeouts& timeouts) noexcept
{
    if (!CrbHasBasicOps(ops) || timeouts.idle_polls == 0u)
    {
        return Err{ErrorCode::InvalidArgument};
    }
    if (idle_bypass)
    {
        return {};
    }

    const u32 init_sts = ops.read32(ops.ctx, crb::kRegCtrlSts);
    if (init_sts == 0xFFFFFFFFu)
    {
        return Err{ErrorCode::NoDevice};
    }
    if ((init_sts & crb::kCtrlStsIdle) != 0u)
    {
        return {};
    }

    ops.write32(ops.ctx, crb::kRegCtrlReq, crb::kCtrlReqGoIdle);
    for (u32 poll = 0u; poll < timeouts.idle_polls; ++poll)
    {
        const u32 req = ops.read32(ops.ctx, crb::kRegCtrlReq);
        const u32 sts = ops.read32(ops.ctx, crb::kRegCtrlSts);
        if (req == 0xFFFFFFFFu || sts == 0xFFFFFFFFu)
        {
            return Err{ErrorCode::NoDevice};
        }
        if ((req & crb::kCtrlReqGoIdle) == 0u && (sts & crb::kCtrlStsIdle) != 0u)
        {
            return {};
        }
    }
    return Err{ErrorCode::Timeout};
}

Result<u32> TpmCrbTransactHardened(const crb::CrbRegOps& ops, const crb::CrbDeviceInfo& info, const u8* cmd,
                                   u32 cmd_len, u8* rsp, u32 rsp_cap, const CrbHardenedTimeouts& timeouts) noexcept
{
    if (!CrbHasFullOps(ops) || cmd == nullptr || rsp == nullptr || timeouts.locality_polls == 0u ||
        timeouts.ready_polls == 0u || timeouts.idle_polls == 0u || timeouts.start_polls == 0u ||
        timeouts.cancel_polls == 0u)
    {
        return Err{ErrorCode::InvalidArgument};
    }
    if (info.cmd_pa == 0ULL || info.rsp_pa == 0ULL || info.cmd_size < wire::kCommandHeaderSize ||
        info.cmd_size > crb::kMaxCrbBufferBytes || info.rsp_size < wire::kResponseHeaderSize ||
        info.rsp_size > crb::kMaxCrbBufferBytes)
    {
        return Err{ErrorCode::BadState};
    }
    if (cmd_len < wire::kCommandHeaderSize || cmd_len > info.cmd_size || cmd_len > crb::kMaxCrbBufferBytes ||
        rsp_cap < wire::kResponseHeaderSize)
    {
        return Err{ErrorCode::InvalidArgument};
    }

    if (ReadBe32(cmd + 2u) != cmd_len)
    {
        return Err{ErrorCode::InvalidArgument};
    }

    // Enforce DuetOS's sealing-only command allow-list (opcode + NV Index
    // range, see wire::CommandBytesAllowed) before touching CRB MMIO.
    if (!wire::CommandBytesAllowed(cmd, cmd_len))
    {
        return Err{ErrorCode::PermissionDenied};
    }

    RESULT_TRY(TpmCrbAcquireLocalityHardened(ops, timeouts.locality_polls));

    auto finish_err = [&](ErrorCode err) -> Result<u32>
    {
        (void)TpmCrbTransitionIdleHardened(ops, info.idle_bypass, timeouts);
        crb::CrbRelinquishLocality(ops);
        return Err{err};
    };

    const Result<void> ready = TpmCrbEnsureReadyHardened(ops, timeouts);
    if (!ready.has_value())
    {
        if (ready.error() == ErrorCode::NoDevice)
        {
            crb::CrbRelinquishLocality(ops);
            return Err{ErrorCode::NoDevice};
        }
        return finish_err(ready.error());
    }

    if (!ops.write_cmd_buf(ops.ctx, info.cmd_pa, cmd, cmd_len))
    {
        return finish_err(ErrorCode::IoError);
    }

    ops.write32(ops.ctx, crb::kRegCtrlStart, crb::kCtrlStartBit);

    bool completed = false;
    for (u32 poll = 0u; poll < timeouts.start_polls; ++poll)
    {
        const u32 start_val = ops.read32(ops.ctx, crb::kRegCtrlStart);
        if (start_val == 0xFFFFFFFFu)
        {
            crb::CrbRelinquishLocality(ops);
            return Err{ErrorCode::NoDevice};
        }
        if ((start_val & crb::kCtrlStartBit) == 0u)
        {
            completed = true;
            break;
        }
    }
    if (!completed)
    {
        (void)crb::CrbCancelCommand(ops, timeouts.cancel_polls);
        return finish_err(ErrorCode::Timeout);
    }

    const u32 post_sts = ops.read32(ops.ctx, crb::kRegCtrlSts);
    if (post_sts == 0xFFFFFFFFu)
    {
        crb::CrbRelinquishLocality(ops);
        return Err{ErrorCode::NoDevice};
    }
    if ((post_sts & crb::kCtrlStsError) != 0u)
    {
        (void)crb::CrbRecoverError(ops, timeouts.ready_polls);
        return finish_err(ErrorCode::IoError);
    }

    if (!ops.read_rsp_buf(ops.ctx, info.rsp_pa, rsp, wire::kResponseHeaderSize))
    {
        return finish_err(ErrorCode::IoError);
    }

    const u32 claimed = ReadBe32(rsp + 2u);
    if (claimed < wire::kResponseHeaderSize || claimed > info.rsp_size || claimed > crb::kMaxCrbBufferBytes)
    {
        return finish_err(ErrorCode::Corrupt);
    }
    if (claimed > rsp_cap)
    {
        return finish_err(ErrorCode::Truncated);
    }

    if (claimed > wire::kResponseHeaderSize)
    {
        if (!ops.read_rsp_buf(ops.ctx, info.rsp_pa, rsp, claimed))
        {
            return finish_err(ErrorCode::IoError);
        }
        if (ReadBe32(rsp + 2u) != claimed)
        {
            return finish_err(ErrorCode::Corrupt);
        }
    }

    (void)TpmCrbTransitionIdleHardened(ops, info.idle_bypass, timeouts);
    crb::CrbRelinquishLocality(ops);
    return claimed;
}

TpmVendorFamily TpmDecodeManufacturer(u32 manufacturer_id) noexcept
{
    switch (manufacturer_id)
    {
    case kTpmMfgAmdNul:
    case kTpmMfgAmdSpace:
        return TpmVendorFamily::AmdFtpm;
    case kTpmMfgIntel:
        return TpmVendorFamily::IntelPtt;
    case kTpmMfgInfineonNul:
    case kTpmMfgInfineonSpace:
        return TpmVendorFamily::Infineon;
    case kTpmMfgNuvotonNul:
    case kTpmMfgNuvotonSpace:
        return TpmVendorFamily::Nuvoton;
    case kTpmMfgStMicroSpace:
    case kTpmMfgStMicroNul:
        return TpmVendorFamily::StMicro;
    case kTpmMfgSwTpm:
    case kTpmMfgIbmSpace:
    case kTpmMfgIbmNul:
        return TpmVendorFamily::SwTpm;
    case kTpmMfgMicrosoft:
        return TpmVendorFamily::MicrosoftSim;
    default:
        return TpmVendorFamily::Unknown;
    }
}

const char* TpmVendorFamilyName(TpmVendorFamily family) noexcept
{
    switch (family)
    {
    case TpmVendorFamily::AmdFtpm:
        return "amd-ftpm";
    case TpmVendorFamily::IntelPtt:
        return "intel-ptt";
    case TpmVendorFamily::Infineon:
        return "infineon";
    case TpmVendorFamily::Nuvoton:
        return "nuvoton";
    case TpmVendorFamily::StMicro:
        return "stmicro";
    case TpmVendorFamily::SwTpm:
        return "swtpm";
    case TpmVendorFamily::MicrosoftSim:
        return "msft-sim";
    case TpmVendorFamily::Unknown:
    default:
        return "unknown";
    }
}

void TpmFormatManufacturerId(u32 manufacturer_id, char out[5]) noexcept
{
    if (out == nullptr)
    {
        return;
    }
    for (u32 i = 0u; i < 4u; ++i)
    {
        const u8 b = static_cast<u8>((manufacturer_id >> (24u - i * 8u)) & 0xFFu);
        if (b >= 0x20u && b <= 0x7Eu)
        {
            out[i] = static_cast<char>(b);
        }
        else if (b == 0u)
        {
            out[i] = ' ';
        }
        else
        {
            out[i] = '.';
        }
    }
    out[4] = '\0';
}

u32 TpmPcrBankFlagFromAlg(u16 hash_alg) noexcept
{
    switch (hash_alg)
    {
    case kTpmAlgSha1:
        return kTpmPcrBankSha1;
    case kTpmAlgSha256:
        return kTpmPcrBankSha256;
    case kTpmAlgSha384:
        return kTpmPcrBankSha384;
    case kTpmAlgSha512:
        return kTpmPcrBankSha512;
    case kTpmAlgSm3_256:
        return kTpmPcrBankSm3;
    default:
        return 0u;
    }
}

u32 TpmBuildGetCapability(u8* out, u32 capacity, u32 capability, u32 property, u32 property_count) noexcept
{
    if (out == nullptr || property_count == 0u || property_count > kMaxCapabilityProps)
    {
        return 0u;
    }
    wire::Writer w(out, capacity);
    wire::BeginCommand(w, wire::kStNoSessions, wire::kCcGetCapability);
    w.U32(capability);
    w.U32(property);
    w.U32(property_count);
    return wire::FinishCommand(w);
}

bool TpmParseGetCapabilityProperties(const u8* data, u32 length, TpmCapabilityProperties* out,
                                     bool* out_more_data) noexcept
{
    if (data == nullptr || out == nullptr)
    {
        return false;
    }
    *out = TpmCapabilityProperties{};

    const wire::ResponseHeader header = wire::ParseResponseHeader(data, length);
    if (!header.valid || header.tag != wire::kStNoSessions || header.code != wire::kRcSuccess)
    {
        return false;
    }

    wire::Reader r(data, header.size);
    if (!r.Skip(wire::kResponseHeaderSize))
    {
        return false;
    }

    const u8 more_data = r.U8();
    const u32 cap = r.U32();
    const u32 prop_count = r.U32();
    if (r.Overflowed() || more_data > 1u || cap != kTpmCapTpmProperties || prop_count > kMaxCapabilityProps)
    {
        return false;
    }

    TpmCapabilityProperties parsed{};
    parsed.property_count = prop_count;
    for (u32 i = 0u; i < prop_count; ++i)
    {
        const u32 prop = r.U32();
        const u32 val = r.U32();
        if (r.Overflowed())
        {
            return false;
        }
        if (prop == kTpmPtManufacturer)
        {
            parsed.manufacturer_id = val;
            parsed.vendor_family = TpmDecodeManufacturer(val);
            parsed.has_manufacturer = true;
        }
        else if (prop == kTpmPtFirmwareVersion1)
        {
            parsed.firmware_version_1 = val;
            parsed.has_firmware_version = true;
        }
        else if (prop == kTpmPtFirmwareVersion2)
        {
            parsed.firmware_version_2 = val;
        }
        else if (prop == kTpmPtStartupClear)
        {
            parsed.startup_clear = val;
            parsed.has_startup_clear = true;
        }
    }

    if (r.Overflowed() || r.Remaining() != 0u)
    {
        return false;
    }

    *out = parsed;
    if (out_more_data != nullptr)
    {
        *out_more_data = (more_data != 0u);
    }
    return true;
}

bool TpmParseGetCapabilityPcrs(const u8* data, u32 length, TpmCapabilityPcrs* out, bool* out_more_data) noexcept
{
    if (data == nullptr || out == nullptr)
    {
        return false;
    }
    *out = TpmCapabilityPcrs{};

    const wire::ResponseHeader header = wire::ParseResponseHeader(data, length);
    if (!header.valid || header.tag != wire::kStNoSessions || header.code != wire::kRcSuccess)
    {
        return false;
    }

    wire::Reader r(data, header.size);
    if (!r.Skip(wire::kResponseHeaderSize))
    {
        return false;
    }

    const u8 more_data = r.U8();
    const u32 cap = r.U32();
    const u32 sel_count = r.U32();
    if (r.Overflowed() || more_data > 1u || cap != kTpmCapPcrs || sel_count > kMaxCapabilityPcrBanks)
    {
        return false;
    }

    TpmCapabilityPcrs parsed{};
    for (u32 i = 0u; i < sel_count; ++i)
    {
        const u16 hash_alg = r.U16();
        const u8 select_size = r.U8();
        if (r.Overflowed() || select_size > 4u)
        {
            return false;
        }

        u32 mask = 0u;
        for (u8 b = 0u; b < select_size; ++b)
        {
            const u8 sel_byte = r.U8();
            if (r.Overflowed())
            {
                return false;
            }
            mask |= static_cast<u32>(sel_byte) << (static_cast<u32>(b) * 8u);
        }

        if (mask != 0u)
        {
            const u32 flag = TpmPcrBankFlagFromAlg(hash_alg);
            parsed.bank_mask |= flag;
            if (hash_alg == kTpmAlgSha256)
            {
                parsed.has_sha256_bank = true;
            }
            if (parsed.bank_count < kMaxTpmPcrBanks)
            {
                TpmPcrBankInfo& slot = parsed.banks[parsed.bank_count++];
                slot.hash_alg = hash_alg;
                slot.select_size = select_size;
                slot.active_pcr_mask = mask;
            }
        }
    }

    if (r.Overflowed() || r.Remaining() != 0u)
    {
        return false;
    }

    *out = parsed;
    if (out_more_data != nullptr)
    {
        *out_more_data = (more_data != 0u);
    }
    return true;
}

// ---------------------------------------------------------------------------
// Kernel TPM 2.0 Command Layer
// ---------------------------------------------------------------------------

void TpmPcrExtendSoftware(u8 pcr[32], const u8 digest[32])
{
    crypto::Sha256Ctx ctx;
    crypto::Sha256Init(ctx);
    crypto::Sha256Update(ctx, pcr, wire::kSha256DigestSize);
    crypto::Sha256Update(ctx, digest, wire::kSha256DigestSize);
    crypto::Sha256Final(ctx, pcr);
}

bool TpmPresent()
{
    return g_present;
}

#if !defined(DUETOS_HOST_TEST)
void TpmShutdownPrepare(::duetos::power::ShutdownKind /*kind*/)
{
    if (!g_present || !TransportReady())
        return;
    switch (TpmShutdownRun({nullptr, &StartShutdownThread, &PollShutdownThread, &SleepShutdownMs}))
    {
    case TpmShutdownOutcome::Acknowledged:
        arch::SerialWrite("[tpm] shutdown clear rc=0\n");
        break;
    case TpmShutdownOutcome::TimedOut:
        arch::SerialWrite("[tpm] shutdown clear timed out; powering off anyway\n");
        break;
    default:
        arch::SerialWrite("[tpm] shutdown clear failed; powering off anyway\n");
        break;
    }
}
#endif

TpmIdentity TpmGetIdentity()
{
    return g_present ? g_identity : TpmIdentity{};
}

Result<void> TpmGetRandom(u8* out, u32 length)
{
    if (out == nullptr)
        return Err{ErrorCode::InvalidArgument};
#if defined(DUETOS_HOST_TEST)
    (void)length;
    return Err{ErrorCode::NoDevice};
#else
    if (!TransportReady())
        return Err{ErrorCode::NoDevice};

    sync::AdaptiveMutexLock(g_tpm_lock);

    u8 command[wire::kMaxCommandBytes];
    u8 response[wire::kMaxResponseBytes];
    u8 chunk[kRandomChunk];
    BufferScrubGuard scrub_cmd{command, sizeof(command)};
    BufferScrubGuard scrub_rsp{response, sizeof(response)};
    BufferScrubGuard scrub_chunk{chunk, sizeof(chunk)};

    u32 filled = 0;
    u32 barren_rounds = 0;
    Result<void> outcome{};

    while (filled < length)
    {
        u32 want = length - filled;
        if (want > kRandomChunk)
            want = kRandomChunk;

        const u32 command_length = wire::BuildGetRandom(command, sizeof(command), static_cast<u16>(want));
        if (command_length == 0)
        {
            outcome = Err{ErrorCode::InvalidArgument};
            break;
        }

        const Result<u32> read = Transact(command, command_length, response, sizeof(response), nullptr);
        if (!read.has_value())
        {
            outcome = Err{read.error()};
            break;
        }

        u16 got = 0;
        if (!wire::ParseGetRandom(response, read.value(), chunk, sizeof(chunk), &got))
        {
            outcome = Err{ErrorCode::Corrupt};
            break;
        }

        if (got == 0)
        {
            if (++barren_rounds >= 2)
            {
                outcome = Err{ErrorCode::IoError};
                break;
            }
            continue;
        }
        barren_rounds = 0;

        for (u16 i = 0; i < got && filled < length; ++i)
            out[filled++] = chunk[i];
    }

    sync::AdaptiveMutexUnlock(g_tpm_lock);
    return outcome;
#endif
}

Result<void> TpmPcrRead(u32 index, u8 out_digest[32])
{
    if (out_digest == nullptr || index >= wire::kPcrCount)
        return Err{ErrorCode::InvalidArgument};
#if defined(DUETOS_HOST_TEST)
    return Err{ErrorCode::NoDevice};
#else
    if (!TransportReady())
        return Err{ErrorCode::NoDevice};

    sync::AdaptiveMutexLock(g_tpm_lock);

    u8 command[wire::kMaxCommandBytes];
    u8 response[wire::kMaxResponseBytes];

    Result<void> outcome{};
    const u32 command_length = wire::BuildPcrRead(command, sizeof(command), 1u << index);
    if (command_length == 0)
    {
        outcome = Err{ErrorCode::InvalidArgument};
    }
    else
    {
        const Result<u32> read = Transact(command, command_length, response, sizeof(response), nullptr);
        if (!read.has_value())
            outcome = Err{read.error()};
        else if (!wire::ParsePcrReadSingle(response, read.value(), out_digest, nullptr))
            outcome = Err{ErrorCode::Corrupt};
    }

    sync::AdaptiveMutexUnlock(g_tpm_lock);
    return outcome;
#endif
}

Result<void> TpmPcrExtend(u32 index, const u8 digest[32])
{
    if (digest == nullptr || index >= wire::kPcrCount)
        return Err{ErrorCode::InvalidArgument};
#if defined(DUETOS_HOST_TEST)
    return Err{ErrorCode::NoDevice};
#else
    if (!TransportReady())
        return Err{ErrorCode::NoDevice};

    sync::AdaptiveMutexLock(g_tpm_lock);

    u8 command[wire::kMaxCommandBytes];
    u8 response[wire::kMaxResponseBytes];

    Result<void> outcome{};
    const u32 command_length = wire::BuildPcrExtend(command, sizeof(command), index, digest);
    if (command_length == 0)
    {
        outcome = Err{ErrorCode::InvalidArgument};
    }
    else
    {
        const Result<u32> written = Transact(command, command_length, response, sizeof(response), nullptr);
        if (!written.has_value())
            outcome = Err{written.error()};
    }

    sync::AdaptiveMutexUnlock(g_tpm_lock);
    return outcome;
#endif
}

Result<void> TpmSeal(u32 pcr_mask, const u8* secret, u16 secret_len, SealedBlob* out_blob)
{
    if (PopcountPcrMask(pcr_mask) == 0 || secret == nullptr || secret_len == 0 ||
        secret_len > wire::kMaxSealedSecretBytes || out_blob == nullptr)
        return Err{ErrorCode::InvalidArgument};
#if defined(DUETOS_HOST_TEST)
    return Err{ErrorCode::NoDevice};
#else
    if (!TransportReady())
        return Err{ErrorCode::NoDevice};

    sync::AdaptiveMutexLock(g_tpm_lock);
    const Result<void> outcome = TpmSealLocked(pcr_mask, secret, secret_len, out_blob);
    sync::AdaptiveMutexUnlock(g_tpm_lock);
    return outcome;
#endif
}

Result<void> TpmUnseal(const SealedBlob& blob, u8* out_secret, u32 out_capacity, u16* out_length)
{
    if (PopcountPcrMask(blob.pcr_mask) == 0 || blob.private_len == 0 || blob.private_len > wire::kMaxPrivateBlobBytes ||
        blob.public_len == 0 || blob.public_len > wire::kMaxPublicBlobBytes || out_secret == nullptr ||
        out_capacity == 0 || out_length == nullptr)
        return Err{ErrorCode::InvalidArgument};
#if defined(DUETOS_HOST_TEST)
    return Err{ErrorCode::NoDevice};
#else
    if (!TransportReady())
        return Err{ErrorCode::NoDevice};

    sync::AdaptiveMutexLock(g_tpm_lock);
    const Result<void> outcome = TpmUnsealLocked(blob, out_secret, out_capacity, out_length);
    sync::AdaptiveMutexUnlock(g_tpm_lock);
    return outcome;
#endif
}

Result<u64, TpmNvError> TpmNvCounterEnsure(u32 nv_index)
{
#if defined(DUETOS_HOST_TEST)
    (void)nv_index;
    return Err{TpmNvError::NoDevice};
#else
    return RunNvCounterOp(&nv::NvCounterEnsure, nv_index);
#endif
}

Result<u64, TpmNvError> TpmNvCounterRead(u32 nv_index)
{
#if defined(DUETOS_HOST_TEST)
    (void)nv_index;
    return Err{TpmNvError::NoDevice};
#else
    return RunNvCounterOp(&nv::NvCounterRead, nv_index);
#endif
}

Result<u64, TpmNvError> TpmNvCounterReadAnchored(u32 nv_index, bool* out_anchor_proven)
{
    if (out_anchor_proven != nullptr)
        *out_anchor_proven = false;
#if defined(DUETOS_HOST_TEST)
    (void)nv_index;
    return Err{TpmNvError::NoDevice};
#else
    return RunNvCounterOp([out_anchor_proven](const nv::NvTransport& transport, u32 index)
                          { return nv::NvCounterReadAnchored(transport, index, out_anchor_proven); }, nv_index);
#endif
}

Result<u64, TpmNvError> TpmNvCounterIncrement(u32 nv_index)
{
#if defined(DUETOS_HOST_TEST)
    (void)nv_index;
    return Err{TpmNvError::NoDevice};
#else
    return RunNvCounterOp(&nv::NvCounterIncrement, nv_index);
#endif
}

void TpmInit()
{
    if (g_initialized)
        return;
    g_initialized = true;

#if !defined(DUETOS_HOST_TEST)
    const AcpiTpm2Lookup acpi_tbl = ReadAcpiTpm2Table();
    if (acpi_tbl.table_present && acpi_tbl.valid)
    {
        if (acpi_tbl.info.start_method == crb::AcpiStartMethod::CrbMmio)
        {
            if (!ProbeCrbMmioHardware(acpi_tbl.info.control_area_pa))
            {
                arch::SerialWrite("[tpm] present=no (CRB MMIO probe failed)\n");
                return;
            }
            g_transport = TpmTransport::CrbMmio;
            g_identity.vendor_id = g_crb_state.info.vendor_id;
            g_identity.device_id = g_crb_state.info.device_id;
            g_identity.revision_id = g_crb_state.info.revision_id;
            g_identity.transport = TpmTransport::CrbMmio;
        }
        else if (!StartMethodIsFifo(acpi_tbl.info.raw_start_method))
        {
            KLOG_WARN_V("drivers/tpm", "ACPI reports an unsupported TPM2 start method; driver stands down",
                        acpi_tbl.info.raw_start_method);
            arch::SerialWrite("[tpm] present=no (ACPI reports unsupported TPM2 start method)\n");
            return;
        }
    }

    if (g_transport == TpmTransport::None)
    {
        const Result<TisIdentity> probe = TpmTisProbe();
        if (!probe.has_value())
        {
            arch::SerialWrite("[tpm] present=no (no TIS responder at 0xFED40000)\n");
            return;
        }
        g_transport = TpmTransport::FifoTis;
        g_identity.vendor_id = probe.value().vendor_id;
        g_identity.device_id = probe.value().device_id;
        g_identity.revision_id = probe.value().revision_id;
        g_identity.transport = TpmTransport::FifoTis;
    }

    if (!StartupOrAlreadyStarted())
    {
        g_transport = TpmTransport::None;
        g_crb_state.ready = false;
        arch::SerialWrite("[tpm] present=no (TPM responded but TPM2_Startup failed)\n");
        return;
    }

    QueryCapabilitiesBoot();
    ReportLastShutdown();

    g_identity.started = true;
    g_present = true;

    char mfg_str[5]{};
    TpmFormatManufacturerId(g_identity.manufacturer_id, mfg_str);
    KLOG_INFO_2V("drivers/tpm", "TPM 2.0 present", "vendor", g_identity.vendor_id, "device", g_identity.device_id);
    KLOG_INFO_S("drivers/tpm", "TPM 2.0 vendor family", "family", TpmVendorFamilyName(g_identity.vendor_family));
    arch::SerialWrite("[tpm] present=yes transport=");
    arch::SerialWrite(g_identity.transport == TpmTransport::CrbMmio ? "crb" : "tis");
    arch::SerialWrite(" family=");
    arch::SerialWrite(TpmVendorFamilyName(g_identity.vendor_family));
    if (g_identity.manufacturer_id != 0u)
    {
        arch::SerialWrite(" mfg=");
        arch::SerialWrite(mfg_str);
    }
    arch::SerialWrite("\n");

    SeedKernelEntropy();
#endif
}

#if !defined(DUETOS_HOST_TEST)
namespace
{

/// `kBootSelftestFail` probe values for the NV counter self-test:
/// 0x4E56 ("NV") << 8 | step.
constexpr u32 kNvSelfTestProbeBase = 0x4E5600u;

/// TPM answers that say "this TPM will not give us a counter" rather
/// than "DuetOS is broken": an owner password set by another OS, an NV
/// store that is full or busy, DA lockout, or our index already taken by
/// other owner software. Those skip loudly; everything else fails.
bool NvSelfTestRefusalIsEnvironmental(TpmNvError error)
{
    return error == TpmNvError::AuthFailed || error == TpmNvError::Lockout || error == TpmNvError::NvSpaceExhausted ||
           error == TpmNvError::IndexMismatch || error == TpmNvError::NvBusy;
}

void NvSelfTestReport(u32 step, TpmNvError error)
{
    if (NvSelfTestRefusalIsEnvironmental(error))
    {
        KLOG_WARN_S("drivers/tpm", "NV counter self-test skipped; TPM refused", "reason", TpmNvErrorName(error));
        arch::SerialWrite("[tpm-nv-selftest] self-test SKIP (");
        arch::SerialWrite(TpmNvErrorName(error));
        arch::SerialWrite(")\n");
        return;
    }
    KLOG_WARN_S("drivers/tpm", "NV counter self-test FAILED", "error", TpmNvErrorName(error));
    KLOG_DEBUG_V("drivers/tpm", "NV counter self-test failing step", step);
    KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, kNvSelfTestProbeBase | step);
    arch::SerialWrite("[tpm-nv-selftest] FAIL (step ");
    arch::SerialWriteHex(step);
    arch::SerialWrite(", ");
    arch::SerialWrite(TpmNvErrorName(error));
    arch::SerialWrite(")\n");
}

/// Live NV counter round trip on the self-test Index (never the rollback
/// Index): Ensure, Increment, Read, and check the TPM moved it by exactly
/// one (Part 3 §31.8). The PASS line prints both values so two boots
/// against the same TPM state show the counter persisted and grew.
///
/// Opt-in via `tpm_nv_selftest=1`: the first run permanently defines an
/// owner NV Index and every run writes NV, which is owner-NV space and
/// wear on a TPM the machine shares with other OSes. Without the token
/// this sends no NV command at all.
void NvCounterSelfTestLive()
{
    if (!::duetos::core::CmdlineMatches(::duetos::core::FindBootCmdline(0), "tpm_nv_selftest", "1"))
    {
        arch::SerialWrite("[tpm-nv-selftest] self-test SKIP (opt-in: tpm_nv_selftest=1)\n");
        return;
    }
    const u32 index = nv::kNvIndexSelfTestCounter;
    const Result<u64, TpmNvError> before = TpmNvCounterEnsure(index);
    if (!before.has_value())
    {
        NvSelfTestReport(1, before.error());
        return;
    }
    const Result<u64, TpmNvError> after = TpmNvCounterIncrement(index);
    if (!after.has_value())
    {
        NvSelfTestReport(2, after.error());
        return;
    }
    const Result<u64, TpmNvError> reread = TpmNvCounterRead(index);
    if (!reread.has_value())
    {
        NvSelfTestReport(3, reread.error());
        return;
    }
    if (after.value() != before.value() + 1 || reread.value() != after.value())
    {
        KLOG_DEBUG_V("drivers/tpm", "NV self-test counter before", before.value());
        KLOG_DEBUG_V("drivers/tpm", "NV self-test counter after", after.value());
        KLOG_DEBUG_V("drivers/tpm", "NV self-test counter reread", reread.value());
        NvSelfTestReport(4, TpmNvError::Corrupt);
        return;
    }

    arch::SerialWrite("[tpm-nv-selftest] PASS (index=");
    arch::SerialWriteHex(index);
    arch::SerialWrite(" before=");
    arch::SerialWriteHex(before.value());
    arch::SerialWrite(" after=");
    arch::SerialWriteHex(after.value());
    arch::SerialWrite(")\n");
}

} // namespace
#endif // !defined(DUETOS_HOST_TEST)

void TpmSelfTest()
{
#if !defined(DUETOS_HOST_TEST)
    // Always-meaningful half: the marshalling and the refusal gate.
    TpmTisSelfTest();
#endif

    // Software PCR extend must match the TPM's rule exactly.
    u8 pcr[32] = {};
    const u8 zero_digest[32] = {};
    TpmPcrExtendSoftware(pcr, zero_digest);

    u8 expected[32];
    const u8 sixty_four_zeros[64] = {};
    crypto::Sha256Hash(sixty_four_zeros, static_cast<u32>(sizeof(sixty_four_zeros)), expected);

    for (u32 i = 0; i < 32; ++i)
        KASSERT(pcr[i] == expected[i], "drivers/tpm", "software PCR extend matches SHA256(old||new)");

    // Sealing wire builders & PCR policy builder self-checks (pure; no hardware).
    {
        u8 cmd[wire::kMaxCommandBytes];
        u8 dummy_policy[wire::kSha256DigestSize] = {};
        u8 dummy_secret[16] = {};
        const u32 cmd_cap = static_cast<u32>(sizeof(cmd));
        KASSERT(wire::BuildCreatePrimary(cmd, cmd_cap) > 0, "drivers/tpm", "CreatePrimary marshals");
        KASSERT(wire::BuildCreateSealed(cmd, cmd_cap, 0x80000000u, dummy_secret, static_cast<u16>(sizeof(dummy_secret)),
                                        dummy_policy) > 0,
                "drivers/tpm", "CreateSealed marshals");
        KASSERT(wire::BuildUnseal(cmd, cmd_cap, 0x80000001u, 0x03000000u) > 0, "drivers/tpm", "Unseal marshals");
        KASSERT(wire::BuildUnseal(cmd, cmd_cap, 0x80000001u, wire::kRsPw) == 0, "drivers/tpm",
                "Unseal rejects password auth");

        const u8 pcrs[1][wire::kSha256DigestSize] = {{}};
        u8 comp[wire::kSha256DigestSize] = {};
        u8 pol[wire::kSha256DigestSize] = {};
        KASSERT(ComputePcrCompositeDigest(1u << 0, pcrs, 1, comp), "drivers/tpm", "composite PCR digest computes");
        KASSERT(ComputePcrPolicyDigest(1u << 0, comp, pol), "drivers/tpm", "PCR policy digest computes");
    }

    // NV submission gate + response-code normalisation (pure; no hardware).
    {
        u8 nv_cmd[14] = {0x80, 0x01, 0x00, 0x00, 0x00, 0x0E, 0x00, 0x00, 0x01, 0x69, 0x01, 0x8D, 0x0E, 0x01};
        KASSERT(wire::CommandBytesAllowed(nv_cmd, 14u), "drivers/tpm", "NV_ReadPublic of our index is allowed");
        nv_cmd[11] = 0xC0; // 01 C0 0E 01: TCG-assigned range (EK certificates live here)
        KASSERT(!wire::CommandBytesAllowed(nv_cmd, 14u), "drivers/tpm", "NV_ReadPublic outside owner range refused");
        KASSERT(!wire::CommandBytesAllowed(nv_cmd, 13u), "drivers/tpm", "truncated NV command refused");
        KASSERT(wire::NormalizeResponseCode(0x18Bu) == wire::kRcHandle, "drivers/tpm", "RC handle-number stripped");
        KASSERT(wire::NormalizeResponseCode(wire::kRcNvSpace) == wire::kRcNvSpace, "drivers/tpm",
                "format-zero RC unchanged");
    }

    // Wave 23: CRB hardened state machine + TPM2_GetCapability + manufacturer decode.
    {
        KASSERT(TpmDecodeManufacturer(kTpmMfgAmdSpace) == TpmVendorFamily::AmdFtpm, "drivers/tpm",
                "AMD fTPM manufacturer decode");
        KASSERT(TpmDecodeManufacturer(kTpmMfgIntel) == TpmVendorFamily::IntelPtt, "drivers/tpm",
                "Intel PTT manufacturer decode");
        KASSERT(TpmDecodeManufacturer(kTpmMfgInfineonSpace) == TpmVendorFamily::Infineon, "drivers/tpm",
                "Infineon manufacturer decode");
        KASSERT(TpmDecodeManufacturer(kTpmMfgNuvotonSpace) == TpmVendorFamily::Nuvoton, "drivers/tpm",
                "Nuvoton manufacturer decode");

        u8 sim_buf[128]{};
        crb::CrbSimulatedDevice dev{};
        dev.Init(sim_buf, static_cast<u32>(sizeof(sim_buf)), sim_buf, static_cast<u32>(sizeof(sim_buf)));
        dev.command_handler = &SimGetCapHandler;

        const Result<crb::CrbDeviceInfo> probed = crb::CrbProbeSimulated(dev);
        KASSERT(probed.has_value(), "drivers/tpm", "hardened CRB synthetic probe");

        u8 cap_cmd[32]{};
        u8 cap_rsp[96]{};
        const u32 cap_cmd_sz = static_cast<u32>(sizeof(cap_cmd));
        const u32 cap_rsp_sz = static_cast<u32>(sizeof(cap_rsp));
        const u32 prop_len = TpmBuildGetCapability(cap_cmd, cap_cmd_sz, kTpmCapTpmProperties, kTpmPtManufacturer, 4u);
        KASSERT(prop_len == 22u, "drivers/tpm", "TPM2_GetCapability command length");

        const crb::CrbRegOps ops = dev.MakeOps();
        const Result<u32> tx = TpmCrbTransactHardened(ops, probed.value(), cap_cmd, prop_len, cap_rsp, cap_rsp_sz);
        KASSERT(tx.has_value(), "drivers/tpm", "hardened CRB GetCapability properties tx");

        TpmCapabilityProperties props{};
        KASSERT(TpmParseGetCapabilityProperties(cap_rsp, tx.value(), &props, nullptr), "drivers/tpm",
                "parse GetCapability properties");
        KASSERT(props.has_manufacturer && props.vendor_family == TpmVendorFamily::AmdFtpm, "drivers/tpm",
                "CRB GetCapability AMD fTPM decode");

        const u32 pcr_len = TpmBuildGetCapability(cap_cmd, cap_cmd_sz, kTpmCapPcrs, 0u, 4u);
        const Result<u32> tx2 = TpmCrbTransactHardened(ops, probed.value(), cap_cmd, pcr_len, cap_rsp, cap_rsp_sz);
        KASSERT(tx2.has_value(), "drivers/tpm", "hardened CRB GetCapability PCRs tx");

        TpmCapabilityPcrs pcr_caps{};
        KASSERT(TpmParseGetCapabilityPcrs(cap_rsp, tx2.value(), &pcr_caps, nullptr), "drivers/tpm",
                "parse GetCapability PCRs");
        KASSERT(pcr_caps.has_sha256_bank && (pcr_caps.bank_mask & kTpmPcrBankSha256) != 0u, "drivers/tpm",
                "CRB GetCapability SHA-256 bank decode");
    }

    if (!g_present)
    {
        arch::SerialWrite("[tpm-selftest] PASS (wire only, no TPM present)\n");
        return;
    }

    // Live half: prove the chip actually answers, and that two RNG
    // reads differ (a chip stuck returning a constant is broken in a
    // way a single read cannot see).
    u8 first[16] = {};
    u8 second[16] = {};
    const bool got_first = TpmGetRandom(first, static_cast<u32>(sizeof(first))).has_value();
    const bool got_second = TpmGetRandom(second, static_cast<u32>(sizeof(second))).has_value();
    KASSERT(got_first && got_second, "drivers/tpm", "hardware RNG answered twice");

    bool differ = false;
    for (u32 i = 0; i < static_cast<u32>(sizeof(first)); ++i)
    {
        if (first[i] != second[i])
        {
            differ = true;
            break;
        }
    }
    KASSERT(differ, "drivers/tpm", "hardware RNG is not returning a constant");

    u8 pcr0[32] = {};
    KASSERT(TpmPcrRead(0, pcr0).has_value(), "drivers/tpm", "PCR 0 read");

    arch::SerialWrite("[tpm-selftest] PASS (live: rng + pcr read)\n");

#if !defined(DUETOS_HOST_TEST)
    NvCounterSelfTestLive();
#endif
}

} // namespace duetos::drivers::tpm
