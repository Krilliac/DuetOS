#include "drivers/pci/smbus_i2c.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "debug/probes.h"

#if !defined(DUETOS_HOST_TEST)
#include "arch/x86_64/cpu.h"
#include "log/klog.h"
#include "mm/paging.h"
#endif

namespace duetos::drivers::pci
{

using ::duetos::core::Err;
using ::duetos::core::ErrorCode;
using ::duetos::core::Result;

namespace
{

constinit SmbusI2cControllerInfo g_controllers[kMaxSmbusI2cControllers]{};
constinit u32 g_controller_count = 0u;
constinit bool g_probe_done = false;

#if !defined(DUETOS_HOST_TEST)
constexpr u32 kDwMmioCapBytes = 0x1000u;
#endif

constexpr u32 ByteSwap32(u32 v) noexcept
{
    return ((v & 0x000000FFu) << 24u) | ((v & 0x0000FF00u) << 8u) | ((v & 0x00FF0000u) >> 8u) |
           ((v & 0xFF000000u) >> 24u);
}

constexpr DwI2cSpeed SpeedFromBits(u32 bits) noexcept
{
    switch (bits & 0x3u)
    {
    case 1u:
        return DwI2cSpeed::Standard100k;
    case 2u:
        return DwI2cSpeed::Fast400k;
    case 3u:
        return DwI2cSpeed::High3400k;
    default:
        return DwI2cSpeed::Reserved;
    }
}

constexpr u8 ApbWidthBitsFromCode(u32 code) noexcept
{
    switch (code & 0x3u)
    {
    case 0u:
        return 8u;
    case 1u:
        return 16u;
    case 2u:
        return 32u;
    default:
        return 0u;
    }
}

#if !defined(DUETOS_HOST_TEST)
struct MmioDwCtx
{
    volatile const u8* base;
    u64 size;
};

u32 MmioDwRead32(void* ctx, u32 offset)
{
    const auto* mm = static_cast<const MmioDwCtx*>(ctx);
    if (mm == nullptr || mm->base == nullptr || (offset & 0x3u) != 0u || static_cast<u64>(offset) + 4ULL > mm->size)
    {
        return 0xFFFFFFFFu;
    }
    return *reinterpret_cast<volatile const u32*>(mm->base + offset);
}
#endif

struct SynthDwHw
{
    u32 comp_type;
    u32 comp_version;
    u32 comp_param1;
    u32 ic_con;
    u32 ic_status;
    u32 read_count;
};

u32 SynthDwRead32(void* ctx, u32 offset)
{
    auto* hw = static_cast<SynthDwHw*>(ctx);
    if (hw == nullptr)
    {
        return 0xFFFFFFFFu;
    }
    ++hw->read_count;
    switch (offset)
    {
    case dw_i2c_reg::kIcCompType:
        return hw->comp_type;
    case dw_i2c_reg::kIcCompVersion:
        return hw->comp_version;
    case dw_i2c_reg::kIcCompParam1:
        return hw->comp_param1;
    case dw_i2c_reg::kIcCon:
        return hw->ic_con;
    case dw_i2c_reg::kIcStatus:
        return hw->ic_status;
    default:
        return 0u;
    }
}

void EmitSelftestPass(const char* detail)
{
    arch::SerialWrite("[smbus-i2c-selftest] PASS (");
    arch::SerialWrite(detail);
    arch::SerialWrite(")\n");
}

void EmitSelftestFail(const char* detail)
{
    arch::SerialWrite("[smbus-i2c-selftest] FAIL (");
    arch::SerialWrite(detail);
    arch::SerialWrite(")\n");
    KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x2301u);
}

} // namespace

// ---------------------------------------------------------------------------
// Pure classification, decoding, framing & hardware-safety helpers
// ---------------------------------------------------------------------------

BusControllerKind ClassifyBusController(u16 vendor_id, u16 /*device_id*/, u8 class_code, u8 subclass, u8 /*prog_if*/,
                                        u8 header_type) noexcept
{
    if ((header_type & 0x7Fu) != 0u)
    {
        return BusControllerKind::Unknown;
    }
    if (class_code != kPciClassSerialBus)
    {
        return BusControllerKind::Unknown;
    }
    if (subclass == kPciSubclassSmbus)
    {
        if (vendor_id == kSmbusVendorIntel)
        {
            return BusControllerKind::IntelI801Smbus;
        }
        if (vendor_id == kSmbusVendorAmd)
        {
            return BusControllerKind::AmdPiix4Smbus;
        }
        return BusControllerKind::Unknown;
    }
    if (subclass == kPciSubclassSerialOther)
    {
        if (vendor_id == kSmbusVendorIntel)
        {
            return BusControllerKind::IntelLpssDesignWareI2c;
        }
        if (vendor_id == kSmbusVendorAmd)
        {
            return BusControllerKind::AmdDesignWareI2c;
        }
        return BusControllerKind::Unknown;
    }
    return BusControllerKind::Unknown;
}

const char* BusControllerKindName(BusControllerKind kind) noexcept
{
    switch (kind)
    {
    case BusControllerKind::IntelI801Smbus:
        return "intel-i801-smbus";
    case BusControllerKind::AmdPiix4Smbus:
        return "amd-piix4-smbus";
    case BusControllerKind::IntelLpssDesignWareI2c:
        return "intel-lpss-dw-i2c";
    case BusControllerKind::AmdDesignWareI2c:
        return "amd-dw-i2c";
    case BusControllerKind::Unknown:
    default:
        return "unknown";
    }
}

const char* SmbusTxStateName(SmbusTxState state) noexcept
{
    switch (state)
    {
    case SmbusTxState::Idle:
        return "idle";
    case SmbusTxState::Busy:
        return "busy";
    case SmbusTxState::Complete:
        return "complete";
    case SmbusTxState::DeviceError:
        return "dev-err";
    case SmbusTxState::BusCollision:
        return "bus-collision";
    case SmbusTxState::Failed:
        return "failed";
    case SmbusTxState::Absent:
    default:
        return "absent";
    }
}

const char* DwI2cSpeedName(DwI2cSpeed speed) noexcept
{
    switch (speed)
    {
    case DwI2cSpeed::Standard100k:
        return "std-100k";
    case DwI2cSpeed::Fast400k:
        return "fast-400k";
    case DwI2cSpeed::High3400k:
        return "high-3.4m";
    case DwI2cSpeed::Reserved:
    default:
        return "reserved";
    }
}

SmbusStatusDecoded DecodeSmbusStatus(u8 hst_sts, bool is_i801) noexcept
{
    SmbusStatusDecoded out{};
    out.raw_status = hst_sts;

    if (hst_sts == 0xFFu)
    {
        out.state = SmbusTxState::Absent;
        out.error_any = true;
        return out;
    }

    out.host_busy = (hst_sts & smbus_reg::kStsHostBusy) != 0u;
    out.intr = (hst_sts & smbus_reg::kStsIntr) != 0u;
    out.dev_err = (hst_sts & smbus_reg::kStsDevErr) != 0u;
    out.bus_err = (hst_sts & smbus_reg::kStsBusErr) != 0u;
    out.failed = (hst_sts & smbus_reg::kStsFailed) != 0u;
    if (is_i801)
    {
        out.smbalert = (hst_sts & smbus_reg::kStsSmbalert) != 0u;
        out.inuse = (hst_sts & smbus_reg::kStsInuse) != 0u;
        out.byte_done = (hst_sts & smbus_reg::kStsByteDone) != 0u;
    }

    out.error_any = out.failed || out.bus_err || out.dev_err;

    if (out.failed)
    {
        out.state = SmbusTxState::Failed;
    }
    else if (out.bus_err)
    {
        out.state = SmbusTxState::BusCollision;
    }
    else if (out.dev_err)
    {
        out.state = SmbusTxState::DeviceError;
    }
    else if (out.host_busy)
    {
        out.state = SmbusTxState::Busy;
    }
    else if (out.intr)
    {
        out.state = SmbusTxState::Complete;
    }
    else
    {
        out.state = SmbusTxState::Idle;
    }

    return out;
}

SmbusAddrClass ClassifySmbusAddress(u8 addr_7bit) noexcept
{
    if (addr_7bit < 0x08u || addr_7bit >= 0x78u)
    {
        return SmbusAddrClass::ReservedInvalid;
    }
    if ((addr_7bit >= 0x50u && addr_7bit <= 0x57u) || (addr_7bit >= 0x30u && addr_7bit <= 0x37u))
    {
        return SmbusAddrClass::SpdEepromProtected;
    }
    if ((addr_7bit >= 0x08u && addr_7bit <= 0x0Fu) || (addr_7bit >= 0x48u && addr_7bit <= 0x4Fu))
    {
        return SmbusAddrClass::PmicProtected;
    }
    return SmbusAddrClass::Safe;
}

bool SmbusAddressValid7Bit(u8 addr_7bit) noexcept
{
    return addr_7bit >= 0x08u && addr_7bit < 0x78u;
}

bool BuildSmbusReadOnlySlva(u8 addr_7bit, u8* out_slva) noexcept
{
    if (out_slva == nullptr || !SmbusAddressValid7Bit(addr_7bit))
    {
        return false;
    }
    *out_slva = static_cast<u8>((addr_7bit << 1u) | smbus_reg::kSlvaReadBit);
    return true;
}

bool SmbusTransactionAllowedSafe(u8 xmit_slva, u8 hst_cnt) noexcept
{
    const u8 addr_7bit = static_cast<u8>((xmit_slva >> 1u) & 0x7Fu);
    const SmbusAddrClass addr_class = ClassifySmbusAddress(addr_7bit);
    if (addr_class == SmbusAddrClass::ReservedInvalid)
    {
        return false;
    }

    const bool is_read = (xmit_slva & smbus_reg::kSlvaReadBit) != 0u;
    const u8 proto = static_cast<u8>(hst_cnt & smbus_reg::kCntProtoMask);

    // Quick-write (proto == 0, is_read == false) can trigger SPD write-protect
    // latches or corrupt PMIC/EEPROM internal state machines; forbid quick writes
    // and any write command to protected SPD/PMIC address ranges.
    if (!is_read)
    {
        if (proto == smbus_reg::kCntProtoQuick)
        {
            return false;
        }
        if (addr_class == SmbusAddrClass::SpdEepromProtected || addr_class == SmbusAddrClass::PmicProtected)
        {
            return false;
        }
    }
    return true;
}

u32 EncodeDwIcCon(DwI2cSpeed speed, bool master_mode, bool restart_en, bool slave_disable, bool ten_bit_master) noexcept
{
    if (speed == DwI2cSpeed::Reserved)
    {
        return 0u;
    }
    u32 reg = (static_cast<u32>(speed) & 0x3u) << dw_i2c_reg::kConSpeedShift;
    if (master_mode)
    {
        reg |= dw_i2c_reg::kConMasterMode;
    }
    if (restart_en)
    {
        reg |= dw_i2c_reg::kConRestartEn;
    }
    if (slave_disable)
    {
        reg |= dw_i2c_reg::kConSlaveDisable;
    }
    if (ten_bit_master)
    {
        reg |= dw_i2c_reg::kCon10BitMaster;
    }
    return reg;
}

DwIcConDecoded DecodeDwIcCon(u32 raw) noexcept
{
    DwIcConDecoded out{};
    out.raw = raw;
    out.master_mode = (raw & dw_i2c_reg::kConMasterMode) != 0u;
    out.speed = SpeedFromBits((raw & dw_i2c_reg::kConSpeedMask) >> dw_i2c_reg::kConSpeedShift);
    out.ten_bit_slave = (raw & dw_i2c_reg::kCon10BitSlave) != 0u;
    out.ten_bit_master = (raw & dw_i2c_reg::kCon10BitMaster) != 0u;
    out.restart_enabled = (raw & dw_i2c_reg::kConRestartEn) != 0u;
    out.slave_disabled = (raw & dw_i2c_reg::kConSlaveDisable) != 0u;
    return out;
}

bool EncodeDwIcTar(u16 target_addr, bool ten_bit, u32* out_reg) noexcept
{
    if (out_reg == nullptr)
    {
        return false;
    }
    if (ten_bit)
    {
        if (target_addr > dw_i2c_reg::kTarAddr10Mask)
        {
            return false;
        }
        *out_reg = (static_cast<u32>(target_addr) & dw_i2c_reg::kTarAddr10Mask) | dw_i2c_reg::kTar10BitMaster;
        return true;
    }
    if (target_addr > 0x7Fu || !SmbusAddressValid7Bit(static_cast<u8>(target_addr)))
    {
        return false;
    }
    *out_reg = static_cast<u32>(target_addr) & dw_i2c_reg::kTarAddr7Mask;
    return true;
}

u32 EncodeDwDataCmdRead(bool send_stop, bool send_restart) noexcept
{
    u32 cmd = dw_i2c_reg::kDataCmdRead;
    if (send_stop)
    {
        cmd |= dw_i2c_reg::kDataCmdStop;
    }
    if (send_restart)
    {
        cmd |= dw_i2c_reg::kDataCmdRestart;
    }
    return cmd;
}

u32 EncodeDwDataCmdWrite(u8 data_byte, bool send_stop, bool send_restart) noexcept
{
    u32 cmd = static_cast<u32>(data_byte) & dw_i2c_reg::kDataCmdDataMask;
    if (send_stop)
    {
        cmd |= dw_i2c_reg::kDataCmdStop;
    }
    if (send_restart)
    {
        cmd |= dw_i2c_reg::kDataCmdRestart;
    }
    return cmd;
}

bool BuildDwReadOnlyFrame(u8 addr_7bit, bool emit_reg_index, u8 reg_index, u32 read_len, u32* out_cmds, u32 out_cap,
                          u32* out_count) noexcept
{
    if (out_cmds == nullptr || out_count == nullptr || read_len == 0u)
    {
        return false;
    }
    *out_count = 0u;

    const SmbusAddrClass addr_class = ClassifySmbusAddress(addr_7bit);
    if (addr_class == SmbusAddrClass::ReservedInvalid)
    {
        return false;
    }
    // Never write even a 1-byte pointer/index to SPD write-protect / page-select
    // (`0x30..0x37`) or PMIC/VRM addresses (`0x08..0x0F`, `0x48..0x4F`) during
    // read-only probing; those addresses interpret single-byte writes as commands.
    if (emit_reg_index &&
        (addr_class == SmbusAddrClass::SpdEepromProtected || addr_class == SmbusAddrClass::PmicProtected))
    {
        return false;
    }

    const u32 needed = read_len + (emit_reg_index ? 1u : 0u);
    if (needed < read_len || needed > out_cap)
    {
        return false;
    }

    u32 pos = 0u;
    if (emit_reg_index)
    {
        out_cmds[pos++] = EncodeDwDataCmdWrite(reg_index, false, false);
    }
    for (u32 i = 0u; i < read_len; ++i)
    {
        const bool is_first_after_write = (i == 0u && emit_reg_index);
        const bool is_last = (i + 1u == read_len);
        out_cmds[pos++] = EncodeDwDataCmdRead(is_last, is_first_after_write);
    }
    *out_count = pos;
    return true;
}

DwIcStatusDecoded DecodeDwIcStatus(u32 raw) noexcept
{
    DwIcStatusDecoded out{};
    out.raw = raw;
    if (raw == 0xFFFFFFFFu)
    {
        out.absent = true;
        return out;
    }
    out.activity = (raw & dw_i2c_reg::kStatusActivity) != 0u;
    out.tx_fifo_not_full = (raw & dw_i2c_reg::kStatusTfnf) != 0u;
    out.tx_fifo_empty = (raw & dw_i2c_reg::kStatusTfe) != 0u;
    out.rx_fifo_not_empty = (raw & dw_i2c_reg::kStatusRfne) != 0u;
    out.rx_fifo_full = (raw & dw_i2c_reg::kStatusRff) != 0u;
    out.master_activity = (raw & dw_i2c_reg::kStatusMstActivity) != 0u;
    out.slave_activity = (raw & dw_i2c_reg::kStatusSlvActivity) != 0u;
    return out;
}

DwI2cCaps DecodeDwCapabilities(u32 comp_type, u32 comp_version, u32 comp_param1, u32 ic_con, u32 ic_status) noexcept
{
    DwI2cCaps out{};
    if (comp_type == 0xFFFFFFFFu || comp_type == 0u)
    {
        return out;
    }

    bool swapped = false;
    if (comp_type == dw_i2c_reg::kCompTypeByteSwapped)
    {
        swapped = true;
        comp_type = ByteSwap32(comp_type);
        comp_version = ByteSwap32(comp_version);
        comp_param1 = ByteSwap32(comp_param1);
        ic_con = ByteSwap32(ic_con);
        ic_status = ByteSwap32(ic_status);
    }
    if (comp_type != dw_i2c_reg::kCompTypeExpected)
    {
        return out;
    }

    out.valid = true;
    out.byte_swapped = swapped;
    out.comp_type = comp_type;
    out.comp_version = comp_version;
    out.has_encoded_params = (comp_param1 & dw_i2c_reg::kCompParamEncodedFlag) != 0u;
    if (out.has_encoded_params)
    {
        out.apb_data_width_bits = ApbWidthBitsFromCode(comp_param1 & dw_i2c_reg::kCompParamApbWidthMask);
        out.max_speed =
            SpeedFromBits((comp_param1 >> dw_i2c_reg::kCompParamMaxSpeedShift) & dw_i2c_reg::kCompParamMaxSpeedMask);
        out.rx_fifo_depth = static_cast<u16>(((comp_param1 >> dw_i2c_reg::kCompParamRxBufShift) & 0xFFu) + 1u);
        out.tx_fifo_depth = static_cast<u16>(((comp_param1 >> dw_i2c_reg::kCompParamTxBufShift) & 0xFFu) + 1u);
    }
    out.ic_con = DecodeDwIcCon(ic_con);
    out.ic_status = DecodeDwIcStatus(ic_status);
    return out;
}

Result<void> ProbeDwI2cReadOnly(const DwI2cReadOps& ops, DwI2cCaps* out) noexcept
{
    if (ops.read32 == nullptr || out == nullptr)
    {
        return Err{ErrorCode::InvalidArgument};
    }
    *out = DwI2cCaps{};

    const u32 comp_type = ops.read32(ops.ctx, dw_i2c_reg::kIcCompType);
    if (comp_type == 0xFFFFFFFFu || comp_type == 0u)
    {
        return Err{ErrorCode::NoDevice};
    }
    if (comp_type != dw_i2c_reg::kCompTypeExpected && comp_type != dw_i2c_reg::kCompTypeByteSwapped)
    {
        return Err{ErrorCode::Unsupported};
    }

    const u32 comp_ver = ops.read32(ops.ctx, dw_i2c_reg::kIcCompVersion);
    const u32 comp_param1 = ops.read32(ops.ctx, dw_i2c_reg::kIcCompParam1);
    const u32 ic_con = ops.read32(ops.ctx, dw_i2c_reg::kIcCon);
    const u32 ic_status = ops.read32(ops.ctx, dw_i2c_reg::kIcStatus);

    const DwI2cCaps caps = DecodeDwCapabilities(comp_type, comp_ver, comp_param1, ic_con, ic_status);
    if (!caps.valid)
    {
        return Err{ErrorCode::Unsupported};
    }
    *out = caps;
    return {};
}

// ---------------------------------------------------------------------------
// DesignWare I2C master transfers
// ---------------------------------------------------------------------------

namespace
{

constexpr u64 kDwBusIdleLimitUs = 25'000u;  // SMBus slave time-out: a held clock ends by then
constexpr u64 kDwDisableLimitUs = 25'000u;  // the block finishes the current byte first
constexpr u64 kDwAbortLimitUs = 1'000u;     // STOP goes out within a byte time
constexpr u64 kDwTransferBaseUs = 100'000u; // room for clock stretching and scheduler ticks
constexpr u64 kDwTransferByteUs = 250u;     // 9 bits at 36 kHz
constexpr u32 kDwFastByteUs = 23u;          // 9 bits at 400 kHz
constexpr u32 kDwStandardByteUs = 90u;      // 9 bits at 100 kHz

} // namespace

DwI2cTiming DwI2cTimingForUnknownClock(DwI2cSpeed speed) noexcept
{
    // Cycles at 216 MHz. High and low times are at least the I2C minimums plus
    // 300 ns for the falling edge (0.6 / 1.3 us fast, 4.0 / 4.7 us standard),
    // and the period alone is no shorter than 2.5 / 10 us.
    DwI2cTiming t{};
    if (speed == DwI2cSpeed::Standard100k)
    {
        t.speed = DwI2cSpeed::Standard100k;
        t.hcnt = 1000u;
        t.lcnt = 1160u;
    }
    else
    {
        t.speed = DwI2cSpeed::Fast400k;
        t.hcnt = 195u;
        t.lcnt = 346u;
    }
    t.sda_hold = 65u; // 300 ns at 216 MHz, 650 ns at 100 MHz; 900 ns is the limit
    return t;
}

Result<void> DwI2cMaster::Init(const DwI2cMasterOps& ops, const DwI2cTiming& timing) noexcept
{
    m_ready = false;
    m_target_count = 0u;
    if (ops.read32 == nullptr || ops.write32 == nullptr || ops.now_us == nullptr || ops.pause == nullptr)
        return Err{ErrorCode::InvalidArgument};
    if ((timing.speed != DwI2cSpeed::Standard100k && timing.speed != DwI2cSpeed::Fast400k) || timing.hcnt == 0u ||
        timing.lcnt == 0u)
        return Err{ErrorCode::InvalidArgument};
    if (ops.read32(ops.ctx, dw_i2c_reg::kIcCompType) != dw_i2c_reg::kCompTypeExpected)
        return Err{ErrorCode::NoDevice};

    // A part built without the encoded parameters still has at least the two
    // entries the smallest configuration allows.
    const u32 param = ops.read32(ops.ctx, dw_i2c_reg::kIcCompParam1);
    const bool encoded = (param & dw_i2c_reg::kCompParamEncodedFlag) != 0u;
    m_tx_depth = encoded ? ((param >> dw_i2c_reg::kCompParamTxBufShift) & 0xFFu) + 1u : 2u;
    m_rx_depth = encoded ? ((param >> dw_i2c_reg::kCompParamRxBufShift) & 0xFFu) + 1u : 2u;
    m_ops = ops;
    m_timing = timing;
    m_ready = true;
    return {};
}

Result<void> DwI2cMaster::AllowTarget(u16 addr) noexcept
{
    if (!m_ready)
        return Err{ErrorCode::BadState};
    if (addr > 0x7Fu || ClassifySmbusAddress(static_cast<u8>(addr)) != SmbusAddrClass::Safe)
        return Err{ErrorCode::PermissionDenied};
    if (Allowed(addr))
        return {};
    if (m_target_count >= kDwI2cMaxTargets)
        return Err{ErrorCode::Overflow};
    m_targets[m_target_count++] = static_cast<u8>(addr);
    return {};
}

bool DwI2cMaster::Allowed(u16 addr) const noexcept
{
    for (u32 i = 0u; i < m_target_count; ++i)
    {
        if (m_targets[i] == addr)
            return true;
    }
    return false;
}

template <typename Done> Result<void> DwI2cMaster::WaitFor(u64 limit_us, Done done) const noexcept
{
    const u64 start = m_ops.now_us(m_ops.ctx);
    while (!done())
    {
        if (m_ops.now_us(m_ops.ctx) - start > limit_us)
            return Err{ErrorCode::Timeout};
        m_ops.pause(m_ops.ctx, 0u);
    }
    return {};
}

Result<void> DwI2cMaster::Disable() const noexcept
{
    Write(dw_i2c_reg::kIcEnable, 0u);
    return WaitFor(kDwDisableLimitUs,
                   [this]() { return (Read(dw_i2c_reg::kIcEnableStatus) & dw_i2c_reg::kEnableOn) == 0u; });
}

// End a transaction that is still on the bus with a STOP, so the target does
// not hold SDA for whoever uses the bus next.
void DwI2cMaster::AbortTransfer() const noexcept
{
    Write(dw_i2c_reg::kIcEnable, dw_i2c_reg::kEnableOn | dw_i2c_reg::kEnableAbort);
    (void)WaitFor(kDwAbortLimitUs, [this]() { return (Read(dw_i2c_reg::kIcEnable) & dw_i2c_reg::kEnableAbort) == 0u; });
}

Result<void> DwI2cMaster::Transfer(u16 addr, const u8* wr, u32 wr_len, u8* rd, u32 rd_len) noexcept
{
    if (!m_ready)
        return Err{ErrorCode::BadState};
    if (!Allowed(addr))
        return Err{ErrorCode::PermissionDenied};
    if (wr_len + rd_len == 0u || wr_len > kDwI2cMaxTransferBytes || rd_len > kDwI2cMaxTransferBytes ||
        (wr_len != 0u && wr == nullptr) || (rd_len != 0u && rd == nullptr))
        return Err{ErrorCode::InvalidArgument};
    if (Read(dw_i2c_reg::kIcCompType) != dw_i2c_reg::kCompTypeExpected)
        return Err{ErrorCode::NoDevice};

    if (!WaitFor(kDwBusIdleLimitUs,
                 [this]() { return (Read(dw_i2c_reg::kIcStatus) & dw_i2c_reg::kStatusActivity) == 0u; })
             .has_value())
        return Err{ErrorCode::Busy};
    RESULT_TRY(Disable());

    const bool fast = m_timing.speed == DwI2cSpeed::Fast400k;
    Write(dw_i2c_reg::kIcIntrMask, 0u); // polled: this driver has no interrupt handler
    Write(dw_i2c_reg::kIcCon, EncodeDwIcCon(m_timing.speed));
    Write(fast ? dw_i2c_reg::kIcFsSclHcnt : dw_i2c_reg::kIcSsSclHcnt, m_timing.hcnt);
    Write(fast ? dw_i2c_reg::kIcFsSclLcnt : dw_i2c_reg::kIcSsSclLcnt, m_timing.lcnt);
    if (m_timing.sda_hold != 0u)
        Write(dw_i2c_reg::kIcSdaHold, m_timing.sda_hold);
    Write(dw_i2c_reg::kIcRxTl, 0u);
    Write(dw_i2c_reg::kIcTxTl, 0u);
    u32 tar = 0u;
    if (!EncodeDwIcTar(addr, false, &tar))
        return Err{ErrorCode::PermissionDenied};
    Write(dw_i2c_reg::kIcTar, tar);
    Write(dw_i2c_reg::kIcEnable, dw_i2c_reg::kEnableOn);
    (void)Read(dw_i2c_reg::kIcClrIntr);

    const Result<void> done = Run(wr, wr_len, rd, rd_len);
    const Result<void> off = Disable();
    if (!done.has_value())
        return done;
    return off;
}

Result<void> DwI2cMaster::Run(const u8* wr, u32 wr_len, u8* rd, u32 rd_len) const noexcept
{
    const u32 total = wr_len + rd_len;
    const u64 limit = kDwTransferBaseUs + static_cast<u64>(total) * kDwTransferByteUs;
    const u32 byte_us = m_timing.speed == DwI2cSpeed::Fast400k ? kDwFastByteUs : kDwStandardByteUs;
    const u64 start = m_ops.now_us(m_ops.ctx);
    u32 queued = 0u;
    u32 received = 0u;
    // For the wait while part of the transfer is still to be queued: when the
    // bus last took a command or gave a byte, and what was queued and in the
    // transmit FIFO after the pass before.
    u64 moved_at = start;
    u32 queued_before = 0u;
    u32 waiting_before = 0u;
    for (;;)
    {
        const u32 intr = Read(dw_i2c_reg::kIcRawIntrStat);
        if (intr == 0xFFFFFFFFu)
            return Err{ErrorCode::NoDevice};
        if ((intr & dw_i2c_reg::kIntrTxAbrt) != 0u)
        {
            const u32 why = Read(dw_i2c_reg::kIcTxAbrtSource);
            (void)Read(dw_i2c_reg::kIcClrTxAbrt);
            if ((why & (dw_i2c_reg::kAbrtAddr7Nack | dw_i2c_reg::kAbrtDataNack)) != 0u)
                return Err{ErrorCode::NotReady};
            return Err{(why & dw_i2c_reg::kAbrtArbLost) != 0u ? ErrorCode::Busy : ErrorCode::IoError};
        }
        if ((intr & dw_i2c_reg::kIntrRxOver) != 0u)
            return Err{ErrorCode::IoError};

        const u32 received_before = received;
        for (u32 n = Read(dw_i2c_reg::kIcRxflr); n > 0u && received < rd_len; --n)
            rd[received++] = static_cast<u8>(Read(dw_i2c_reg::kIcDataCmd) & dw_i2c_reg::kDataCmdDataMask);

        u32 waiting = Read(dw_i2c_reg::kIcTxflr); // commands the bus has not got to yet
        const bool bus_moved = waiting != waiting_before || received != received_before;
        for (; waiting < m_tx_depth && queued < total; ++waiting, ++queued)
        {
            const bool last = queued + 1u == total;
            if (queued < wr_len)
            {
                Write(dw_i2c_reg::kIcDataCmd, EncodeDwDataCmdWrite(wr[queued], last));
                continue;
            }
            // Never ask for more than the receive FIFO can take.
            if (queued - wr_len - received >= m_rx_depth)
                break;
            Write(dw_i2c_reg::kIcDataCmd, EncodeDwDataCmdRead(last, queued == wr_len && wr_len != 0u));
        }

        if (queued == total && received == rd_len && (intr & dw_i2c_reg::kIntrStopDet) != 0u)
            return {};
        const u64 now = m_ops.now_us(m_ops.ctx);
        const u64 elapsed = now - start;
        if (elapsed > limit)
        {
            AbortTransfer();
            return Err{ErrorCode::Timeout};
        }
        if (bus_moved || queued != queued_before)
            moved_at = now;
        queued_before = queued;
        waiting_before = waiting;
        // With everything queued, what is left is those commands and the byte
        // on the wire. The receive FIFO has room for all of it. A device that
        // holds the clock makes that estimate useless: then expect as long
        // again as it has taken so far.
        u32 quiet_us = 0u;
        if (queued == total)
        {
            quiet_us = (waiting + 1u) * byte_us;
            if (elapsed > quiet_us)
                quiet_us = static_cast<u32>(elapsed); // below `limit`
        }
        else
        {
            // More to queue than the FIFOs take: a short wait while the bus
            // works. If it stands still (the device holds the clock), expect
            // as long again as it has stood, so a caller can give up the CPU.
            quiet_us = static_cast<u32>(now - moved_at); // below `limit`
        }
        m_ops.pause(m_ops.ctx, quiet_us);
    }
}

// ---------------------------------------------------------------------------
// Kernel PCI discovery, inventory & boot self-test
// ---------------------------------------------------------------------------

void SmbusI2cProbe()
{
    if (g_probe_done)
    {
        return;
    }
    g_probe_done = true;

#if !defined(DUETOS_HOST_TEST)
    const u64 pci_count = PciDeviceCount();
    for (u64 idx = 0u; idx < pci_count && g_controller_count < kMaxSmbusI2cControllers; ++idx)
    {
        const Device& dev = PciDevice(idx);
        const BusControllerKind kind = ClassifyBusController(dev.vendor_id, dev.device_id, dev.class_code, dev.subclass,
                                                             dev.prog_if, dev.header_type);
        if (kind == BusControllerKind::Unknown)
        {
            continue;
        }

        SmbusI2cControllerInfo info{};
        info.live = true;
        info.kind = kind;
        info.vendor_id = dev.vendor_id;
        info.device_id = dev.device_id;
        info.bus = dev.addr.bus;
        info.device = dev.addr.device;
        info.function = dev.addr.function;
        info.class_code = dev.class_code;
        info.subclass = dev.subclass;
        info.prog_if = dev.prog_if;
        info.revision_id = dev.revision_id;

        if (kind == BusControllerKind::IntelI801Smbus)
        {
            // Read-only HOSTC status check (offset 0x40, bit 0 = HST_EN).
            const u8 hostc = PciConfigRead8(dev.addr, smbus_reg::kI801CfgHostc);
            info.host_enabled = (hostc & smbus_reg::kI801HostcHstEn) != 0u;

            // Intel i801 exposes SMB_BASE in BAR4 (I/O) and optionally BAR0 (MMIO).
            Bar bar = PciReadBar(dev.addr, 4u);
            if (bar.size == 0ULL)
            {
                bar = PciReadBar(dev.addr, 0u);
            }
            info.is_io = bar.is_io;
            info.bar_phys = bar.address;
            info.bar_size = bar.size;

            if (info.host_enabled && bar.size != 0ULL)
            {
                if (bar.is_io && bar.address != 0ULL && bar.address <= 0xFFFFULL)
                {
                    const u8 sts = arch::Inb(static_cast<u16>(bar.address + smbus_reg::kHstSts));
                    info.smbus_status = DecodeSmbusStatus(sts, true);
                }
                else if (!bar.is_io && bar.address != 0ULL)
                {
                    const u64 map_len = (bar.size > kDwMmioCapBytes) ? kDwMmioCapBytes : bar.size;
                    void* virt = mm::MapMmio(bar.address, map_len);
                    if (virt != nullptr)
                    {
                        const u8 sts = *static_cast<volatile const u8*>(virt);
                        mm::UnmapMmio(virt, map_len);
                        info.smbus_status = DecodeSmbusStatus(sts, true);
                    }
                }
            }
        }
        else if (kind == BusControllerKind::AmdPiix4Smbus)
        {
            // AMD FCH PIIX4 SMBus: inspect assigned PCI BARs strictly read-only.
            // Never write PMIO 0xCD6/0xCD7 during discovery to avoid racing firmware.
            Bar bar = PciReadBar(dev.addr, 4u);
            if (bar.size == 0ULL)
            {
                bar = PciReadBar(dev.addr, 0u);
            }
            info.is_io = bar.is_io;
            info.bar_phys = bar.address;
            info.bar_size = bar.size;
            info.host_enabled = (bar.size != 0ULL);

            if (bar.size != 0ULL && bar.is_io && bar.address != 0ULL && bar.address <= 0xFFFFULL)
            {
                const u8 sts = arch::Inb(static_cast<u16>(bar.address + smbus_reg::kHstSts));
                info.smbus_status = DecodeSmbusStatus(sts, false);
            }
        }
        else
        {
            // Intel LPSS / AMD DesignWare I2C: verify IC_COMP_TYPE strictly read-only
            // before accepting (class 0x0C/0x80 can also host LPSS SPI/GSPI).
            const Bar bar0 = PciReadBar(dev.addr, 0u);
            if (bar0.size < 0x100ULL || bar0.is_io || bar0.address == 0ULL)
            {
                continue;
            }
            const u64 map_len = (bar0.size > kDwMmioCapBytes) ? kDwMmioCapBytes : bar0.size;
            void* virt = mm::MapMmio(bar0.address, map_len);
            if (virt == nullptr)
            {
                continue;
            }
            MmioDwCtx mm_ctx{static_cast<volatile const u8*>(virt), map_len};
            DwI2cReadOps ops{&mm_ctx, &MmioDwRead32};
            DwI2cCaps caps{};
            const bool probe_ok = ProbeDwI2cReadOnly(ops, &caps).has_value();
            mm::UnmapMmio(virt, map_len);
            if (!probe_ok)
            {
                continue;
            }
            info.is_io = false;
            info.bar_phys = bar0.address;
            info.bar_size = bar0.size;
            info.host_enabled = !caps.ic_status.absent;
            info.dw_caps = caps;
        }

        arch::SerialWrite("[smbus-i2c] kind=");
        arch::SerialWrite(BusControllerKindName(info.kind));
        arch::SerialWrite(" vid=");
        arch::SerialWriteHex(info.vendor_id);
        arch::SerialWrite(" did=");
        arch::SerialWriteHex(info.device_id);
        arch::SerialWrite(" bar=");
        arch::SerialWriteHex(info.bar_phys);
        if (kind == BusControllerKind::IntelI801Smbus || kind == BusControllerKind::AmdPiix4Smbus)
        {
            arch::SerialWrite(" smbus_state=");
            arch::SerialWrite(SmbusTxStateName(info.smbus_status.state));
        }
        else
        {
            arch::SerialWrite(" dw_ver=");
            arch::SerialWriteHex(info.dw_caps.comp_version);
            arch::SerialWrite(" speed=");
            arch::SerialWrite(DwI2cSpeedName(info.dw_caps.ic_con.speed));
            arch::SerialWrite(" rx_fifo=");
            arch::SerialWriteHex(info.dw_caps.rx_fifo_depth);
            arch::SerialWrite(" tx_fifo=");
            arch::SerialWriteHex(info.dw_caps.tx_fifo_depth);
        }
        arch::SerialWrite("\n");

        g_controllers[g_controller_count++] = info;
    }

    if (g_controller_count == 0u)
    {
        KLOG_INFO("drivers/pci", "smbus/i2c: no chipset SMBus or DesignWare I2C controllers present");
    }
    else
    {
        KLOG_INFO_V("drivers/pci", "smbus/i2c: controllers probed (read-only)", g_controller_count);
    }
#endif
}

u32 SmbusI2cControllerCount()
{
    return g_controller_count;
}

const SmbusI2cControllerInfo& SmbusI2cController(u32 index)
{
    KASSERT(index < g_controller_count, "drivers/pci", "SmbusI2cController index out of range");
    return g_controllers[index];
}

void SmbusI2cSelfTest()
{
    // 1. PCI classification coverage: Intel i801, AMD PIIX4, Intel LPSS DW I2C, AMD DW I2C.
    if (ClassifyBusController(kSmbusVendorIntel, 0x2930u, 0x0Cu, 0x05u, 0x00u) != BusControllerKind::IntelI801Smbus ||
        ClassifyBusController(kSmbusVendorAmd, 0x790Bu, 0x0Cu, 0x05u, 0x00u) != BusControllerKind::AmdPiix4Smbus ||
        ClassifyBusController(kSmbusVendorIntel, 0x51E8u, 0x0Cu, 0x80u, 0x00u) !=
            BusControllerKind::IntelLpssDesignWareI2c ||
        ClassifyBusController(kSmbusVendorAmd, 0x15E6u, 0x0Cu, 0x80u, 0x00u) != BusControllerKind::AmdDesignWareI2c ||
        ClassifyBusController(kSmbusVendorIntel, 0x2930u, 0x0Cu, 0x03u, 0x30u) != BusControllerKind::Unknown ||
        ClassifyBusController(kSmbusVendorIntel, 0x2930u, 0x0Cu, 0x05u, 0x00u, 0x01u) != BusControllerKind::Unknown)
    {
        EmitSelftestFail("pci-classify");
        return;
    }

    // 2. SMBus status decoder + priority ordering + absent bus detection.
    const SmbusStatusDecoded st_idle = DecodeSmbusStatus(0x00u, true);
    const SmbusStatusDecoded st_done = DecodeSmbusStatus(smbus_reg::kStsIntr | smbus_reg::kStsInuse, true);
    const SmbusStatusDecoded st_err = DecodeSmbusStatus(smbus_reg::kStsHostBusy | smbus_reg::kStsDevErr, false);
    const SmbusStatusDecoded st_abs = DecodeSmbusStatus(0xFFu, true);
    if (st_idle.state != SmbusTxState::Idle || st_done.state != SmbusTxState::Complete || !st_done.inuse ||
        st_err.state != SmbusTxState::DeviceError || !st_err.error_any || st_abs.state != SmbusTxState::Absent)
    {
        EmitSelftestFail("smbus-status");
        return;
    }

    // 3. Hardware-safety guards: SPD EEPROM / WP / PMIC write refusals, read-only allows.
    if (ClassifySmbusAddress(0x50u) != SmbusAddrClass::SpdEepromProtected ||
        ClassifySmbusAddress(0x36u) != SmbusAddrClass::SpdEepromProtected ||
        ClassifySmbusAddress(0x48u) != SmbusAddrClass::PmicProtected ||
        ClassifySmbusAddress(0x00u) != SmbusAddrClass::ReservedInvalid ||
        ClassifySmbusAddress(0x2Cu) != SmbusAddrClass::Safe)
    {
        EmitSelftestFail("addr-safety");
        return;
    }
    u8 slva = 0u;
    if (!BuildSmbusReadOnlySlva(0x50u, &slva) || slva != 0xA1u ||
        !SmbusTransactionAllowedSafe(slva, smbus_reg::kCntProtoByteData) ||
        SmbusTransactionAllowedSafe(0xA0u, smbus_reg::kCntProtoByteData) ||
        SmbusTransactionAllowedSafe(0x90u, smbus_reg::kCntProtoByteData))
    {
        EmitSelftestFail("smbus-safety-gate");
        return;
    }

    // 4. DesignWare IC_CON / IC_TAR / IC_DATA_CMD / IC_STATUS / read-only capability probe.
    const u32 con = EncodeDwIcCon(DwI2cSpeed::Fast400k, true, true, true, false);
    const DwIcConDecoded con_dec = DecodeDwIcCon(con);
    u32 tar = 0u;
    u32 cmds[4]{};
    u32 cmd_count = 0u;
    if (!con_dec.master_mode || con_dec.speed != DwI2cSpeed::Fast400k || !con_dec.restart_enabled ||
        !con_dec.slave_disabled || !EncodeDwIcTar(0x2Cu, false, &tar) || tar != 0x2Cu ||
        EncodeDwIcTar(0x02u, false, &tar) || !BuildDwReadOnlyFrame(0x2Cu, true, 0x01u, 2u, cmds, 4u, &cmd_count) ||
        cmd_count != 3u || (cmds[0] & dw_i2c_reg::kDataCmdRead) != 0u ||
        (cmds[1] & dw_i2c_reg::kDataCmdRestart) == 0u || (cmds[2] & dw_i2c_reg::kDataCmdStop) == 0u ||
        BuildDwReadOnlyFrame(0x50u, true, 0x00u, 2u, cmds, 4u, &cmd_count))
    {
        EmitSelftestFail("dw-framing");
        return;
    }

    SynthDwHw hw{};
    hw.comp_type = dw_i2c_reg::kCompTypeExpected;
    hw.comp_version = 0x3132312Au; // "121*"
    hw.comp_param1 = 0x003F3F8Au;  // 32-bit APB, Fast max, encoded=1, RX=64, TX=64
    hw.ic_con = con;
    hw.ic_status = dw_i2c_reg::kStatusTfnf | dw_i2c_reg::kStatusTfe;
    DwI2cReadOps ops{&hw, &SynthDwRead32};
    DwI2cCaps caps{};
    if (!ProbeDwI2cReadOnly(ops, &caps).has_value() || !caps.valid || caps.rx_fifo_depth != 64u ||
        caps.tx_fifo_depth != 64u || caps.apb_data_width_bits != 32u || !caps.ic_status.tx_fifo_empty)
    {
        EmitSelftestFail("dw-probe");
        return;
    }

    EmitSelftestPass("i801+piix4+dw-i2c+safety");
}

} // namespace duetos::drivers::pci
