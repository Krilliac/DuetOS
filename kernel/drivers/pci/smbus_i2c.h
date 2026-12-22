#pragma once

#include "drivers/pci/pci.h"
#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS — Motherboard Chipset SMBus (Intel i801 / AMD FCH PIIX4) &
 * Synopsys DesignWare APB I2C (Intel LPSS / AMD FCH) controller discovery,
 * register framing, and read-only capability diagnostics.
 *
 * HARDWARE-SAFETY CONTRACT:
 *   - Transfers exist only on DesignWare controllers, through `DwI2cMaster`,
 *     and only to addresses its caller put on the allow-list with
 *     `AllowTarget`. That list refuses every reserved, SPD and PMIC address,
 *     and a transfer to an address that is not on it touches no register.
 *     The one caller (drivers/input/i2c_hid_task.cpp) takes its addresses
 *     from ACPI PNP0C50 devices. There is no SMBus transfer path.
 *   - Discovery and capability probes ONLY read PCI config headers, BAR
 *     descriptors, and read-only controller status/parameter registers
 *     (`HST_STS`, `IC_CON`, `IC_STATUS`, `IC_COMP_PARAM_1`, `IC_COMP_VERSION`,
 *     `IC_COMP_TYPE`).
 *   - NEVER writes destructive commands to SPD EEPROMs (`0x50..0x57`),
 *     DDR4/DDR5 SPD write-protect / page-select addresses (`0x30..0x37`),
 *     PMIC / VRM / thermal controllers (`0x08..0x0F`, `0x48..0x4F`), or
 *     firmware fuses.
 *   - Pure register-framing helpers (`EncodeDwIcCon`, `EncodeDwIcTar`,
 *     `EncodeDwDataCmd*`, `DecodeSmbusStatus`, `DecodeDwIcStatus`,
 *     `DecodeDwCapabilities`, `ClassifySmbusAddress`) enforce address-safety
 *     gates and run identically in freestanding kernel and hosted tests.
 *
 * Context: kernel boot bring-up (`SmbusI2cProbe`, `SmbusI2cSelfTest`) and
 * freestanding hosted unit tests (`DUETOS_HOST_TEST`).
 */

namespace duetos::drivers::pci
{

// ---------------------------------------------------------------------------
// PCI vendor & serial-bus class constants
// ---------------------------------------------------------------------------

inline constexpr u16 kSmbusVendorIntel = 0x8086u;
inline constexpr u16 kSmbusVendorAmd = 0x1022u;

inline constexpr u8 kPciClassSerialBus = 0x0Cu;
inline constexpr u8 kPciSubclassSmbus = 0x05u;
inline constexpr u8 kPciSubclassSerialOther = 0x80u;

inline constexpr u32 kMaxSmbusI2cControllers = 16u;

// ---------------------------------------------------------------------------
// SMBus i801 / AMD PIIX4 register offsets & status bits
// ---------------------------------------------------------------------------

namespace smbus_reg
{

inline constexpr u32 kHstSts = 0x00u;     // Host Status (i801 & PIIX4)
inline constexpr u32 kHstCnt = 0x02u;     // Host Control
inline constexpr u32 kHstCmd = 0x03u;     // Host Command
inline constexpr u32 kXmitSlva = 0x04u;   // Transmit Slave Address ([7:1]=addr, [0]=1 read / 0 write)
inline constexpr u32 kHstD0 = 0x05u;      // Host Data 0
inline constexpr u32 kHstD1 = 0x06u;      // Host Data 1
inline constexpr u32 kHstBlkDat = 0x07u;  // Host Block Data
inline constexpr u32 kI801AuxSts = 0x0Cu; // Auxiliary Status (i801)
inline constexpr u32 kI801AuxCtl = 0x0Du; // Auxiliary Control (i801)

// Intel i801 PCI config space HOSTC register (offset 0x40).
inline constexpr u8 kI801CfgHostc = 0x40u;
inline constexpr u8 kI801HostcHstEn = 1u << 0u;
inline constexpr u8 kI801HostcSmiEn = 1u << 1u;
inline constexpr u8 kI801HostcI2cEn = 1u << 2u;

// HST_STS bit definitions (common low 5 bits for Intel i801 & AMD PIIX4).
inline constexpr u8 kStsHostBusy = 1u << 0u; // 0x01: transaction in progress
inline constexpr u8 kStsIntr = 1u << 1u;     // 0x02: transaction completed
inline constexpr u8 kStsDevErr = 1u << 2u;   // 0x04: NACK / timeout / illegal cmd
inline constexpr u8 kStsBusErr = 1u << 3u;   // 0x08: bus collision / arbitration loss
inline constexpr u8 kStsFailed = 1u << 4u;   // 0x10: failed / killed bus transaction
inline constexpr u8 kStsSmbalert = 1u << 5u; // 0x20: SMBALERT# asserted (i801)
inline constexpr u8 kStsInuse = 1u << 6u;    // 0x40: hardware semaphore (i801)
inline constexpr u8 kStsByteDone = 1u << 7u; // 0x80: byte done status (i801)

// XMIT_SLVA direction bit (bit 0).
inline constexpr u8 kSlvaReadBit = 1u << 0u;

// HST_CNT command protocol encodings (bits [4:2]).
inline constexpr u8 kCntProtoMask = 0x1Cu;
inline constexpr u8 kCntProtoQuick = 0x00u;
inline constexpr u8 kCntProtoByte = 0x04u;
inline constexpr u8 kCntProtoByteData = 0x08u;
inline constexpr u8 kCntProtoWordData = 0x0Cu;
inline constexpr u8 kCntProtoBlock = 0x14u;
inline constexpr u8 kCntStart = 1u << 6u;

} // namespace smbus_reg

// ---------------------------------------------------------------------------
// Synopsys DesignWare APB I2C register offsets & bitfields
// ---------------------------------------------------------------------------

namespace dw_i2c_reg
{

inline constexpr u32 kIcCon = 0x00u;          // Control Register
inline constexpr u32 kIcTar = 0x04u;          // Target Address Register
inline constexpr u32 kIcDataCmd = 0x10u;      // Rx/Tx Data Buffer and Command Register
inline constexpr u32 kIcSsSclHcnt = 0x14u;    // Standard Speed SCL High Count
inline constexpr u32 kIcSsSclLcnt = 0x18u;    // Standard Speed SCL Low Count
inline constexpr u32 kIcFsSclHcnt = 0x1Cu;    // Fast Speed SCL High Count
inline constexpr u32 kIcFsSclLcnt = 0x20u;    // Fast Speed SCL Low Count
inline constexpr u32 kIcIntrStat = 0x2Cu;     // Interrupt Status (masked)
inline constexpr u32 kIcIntrMask = 0x30u;     // Interrupt Mask
inline constexpr u32 kIcRawIntrStat = 0x34u;  // Raw Interrupt Status
inline constexpr u32 kIcRxTl = 0x38u;         // Receive FIFO Threshold
inline constexpr u32 kIcTxTl = 0x3Cu;         // Transmit FIFO Threshold
inline constexpr u32 kIcClrIntr = 0x40u;      // Clear Combined and Individual Interrupt
inline constexpr u32 kIcClrTxAbrt = 0x54u;    // Clear TX_ABRT Interrupt
inline constexpr u32 kIcEnable = 0x6Cu;       // Controller Enable
inline constexpr u32 kIcStatus = 0x70u;       // Controller Status
inline constexpr u32 kIcTxflr = 0x74u;        // Transmit FIFO Level
inline constexpr u32 kIcRxflr = 0x78u;        // Receive FIFO Level
inline constexpr u32 kIcSdaHold = 0x7Cu;      // SDA Hold Time Length
inline constexpr u32 kIcTxAbrtSource = 0x80u; // Transmit Abort Source
inline constexpr u32 kIcEnableStatus = 0x9Cu; // Enable Status
inline constexpr u32 kIcCompParam1 = 0xF4u;   // Component Parameter Register 1
inline constexpr u32 kIcCompVersion = 0xF8u;  // Component Version Register
inline constexpr u32 kIcCompType = 0xFCu;     // Component Type Register ("DW\x01\x40")

inline constexpr u32 kCompTypeExpected = 0x44570140u;
inline constexpr u32 kCompTypeByteSwapped = 0x40015744u;

// IC_CON bits
inline constexpr u32 kConMasterMode = 1u << 0u;
inline constexpr u32 kConSpeedShift = 1u;
inline constexpr u32 kConSpeedMask = 0x3u << kConSpeedShift;
inline constexpr u32 kCon10BitSlave = 1u << 3u;
inline constexpr u32 kCon10BitMaster = 1u << 4u;
inline constexpr u32 kConRestartEn = 1u << 5u;
inline constexpr u32 kConSlaveDisable = 1u << 6u;

// IC_ENABLE / IC_ENABLE_STATUS bits
inline constexpr u32 kEnableOn = 1u << 0u;
inline constexpr u32 kEnableAbort = 1u << 1u; // reads back 0 when the abort is done

// IC_RAW_INTR_STAT bits
inline constexpr u32 kIntrRxOver = 1u << 1u;
inline constexpr u32 kIntrTxAbrt = 1u << 6u;
inline constexpr u32 kIntrStopDet = 1u << 9u;

// IC_TX_ABRT_SOURCE bits
inline constexpr u32 kAbrtAddr7Nack = 1u << 0u;
inline constexpr u32 kAbrtDataNack = 1u << 3u;
inline constexpr u32 kAbrtArbLost = 1u << 12u;

// IC_TAR bits
inline constexpr u32 kTarAddr7Mask = 0x7Fu;
inline constexpr u32 kTarAddr10Mask = 0x3FFu;
inline constexpr u32 kTar10BitMaster = 1u << 12u;

// IC_DATA_CMD bits
inline constexpr u32 kDataCmdDataMask = 0xFFu;
inline constexpr u32 kDataCmdRead = 1u << 8u;
inline constexpr u32 kDataCmdStop = 1u << 9u;
inline constexpr u32 kDataCmdRestart = 1u << 10u;

// IC_STATUS bits
inline constexpr u32 kStatusActivity = 1u << 0u;
inline constexpr u32 kStatusTfnf = 1u << 1u; // TX FIFO Not Full
inline constexpr u32 kStatusTfe = 1u << 2u;  // TX FIFO Empty
inline constexpr u32 kStatusRfne = 1u << 3u; // RX FIFO Not Empty
inline constexpr u32 kStatusRff = 1u << 4u;  // RX FIFO Full
inline constexpr u32 kStatusMstActivity = 1u << 5u;
inline constexpr u32 kStatusSlvActivity = 1u << 6u;

// IC_COMP_PARAM_1 fields
inline constexpr u32 kCompParamApbWidthMask = 0x3u;
inline constexpr u32 kCompParamMaxSpeedShift = 2u;
inline constexpr u32 kCompParamMaxSpeedMask = 0x3u;
inline constexpr u32 kCompParamEncodedFlag = 1u << 7u;
inline constexpr u32 kCompParamRxBufShift = 8u;
inline constexpr u32 kCompParamTxBufShift = 16u;

} // namespace dw_i2c_reg

// ---------------------------------------------------------------------------
// Enums & Decoded Structures
// ---------------------------------------------------------------------------

enum class BusControllerKind : u8
{
    Unknown = 0u,
    IntelI801Smbus = 1u,
    AmdPiix4Smbus = 2u,
    IntelLpssDesignWareI2c = 3u,
    AmdDesignWareI2c = 4u,
};

enum class SmbusTxState : u8
{
    Idle = 0u,
    Busy = 1u,
    Complete = 2u,
    DeviceError = 3u,
    BusCollision = 4u,
    Failed = 5u,
    Absent = 6u,
};

enum class SmbusAddrClass : u8
{
    Safe = 0u,
    ReservedInvalid = 1u,
    SpdEepromProtected = 2u, // 0x50..0x57 SPD EEPROMs & 0x30..0x37 SPD WP/page-select
    PmicProtected = 3u,      // 0x08..0x0F host/PMIC & 0x48..0x4F DDR5 PMIC / VRM / thermal
};

enum class DwI2cSpeed : u8
{
    Reserved = 0u,
    Standard100k = 1u,
    Fast400k = 2u,
    High3400k = 3u,
};

struct SmbusStatusDecoded
{
    u8 raw_status = 0u;
    SmbusTxState state = SmbusTxState::Idle;
    bool host_busy = false;
    bool intr = false;
    bool dev_err = false;
    bool bus_err = false;
    bool failed = false;
    bool smbalert = false;
    bool inuse = false;
    bool byte_done = false;
    bool error_any = false;
};

struct DwIcConDecoded
{
    u32 raw = 0u;
    DwI2cSpeed speed = DwI2cSpeed::Reserved;
    bool master_mode = false;
    bool ten_bit_slave = false;
    bool ten_bit_master = false;
    bool restart_enabled = false;
    bool slave_disabled = false;
};

struct DwIcStatusDecoded
{
    u32 raw = 0u;
    bool absent = false;
    bool activity = false;
    bool tx_fifo_not_full = false;
    bool tx_fifo_empty = false;
    bool rx_fifo_not_empty = false;
    bool rx_fifo_full = false;
    bool master_activity = false;
    bool slave_activity = false;
};

struct DwI2cCaps
{
    bool valid = false;
    bool byte_swapped = false;
    bool has_encoded_params = false;
    u32 comp_type = 0u;
    u32 comp_version = 0u;
    u8 apb_data_width_bits = 0u;
    DwI2cSpeed max_speed = DwI2cSpeed::Reserved;
    u16 rx_fifo_depth = 0u;
    u16 tx_fifo_depth = 0u;
    DwIcConDecoded ic_con{};
    DwIcStatusDecoded ic_status{};
};

/// Abstract strictly read-only register callback for DesignWare I2C probing.
/// Guarantees zero writes during discovery and enables deterministic hosted tests.
struct DwI2cReadOps
{
    void* ctx = nullptr;
    u32 (*read32)(void* ctx, u32 offset) = nullptr;
};

struct SmbusI2cControllerInfo
{
    bool live = false;
    BusControllerKind kind = BusControllerKind::Unknown;
    u16 vendor_id = 0u;
    u16 device_id = 0u;
    u8 bus = 0u;
    u8 device = 0u;
    u8 function = 0u;
    u8 class_code = 0u;
    u8 subclass = 0u;
    u8 prog_if = 0u;
    u8 revision_id = 0u;
    bool is_io = false;
    bool host_enabled = false;
    u64 bar_phys = 0ULL;
    u64 bar_size = 0ULL;
    SmbusStatusDecoded smbus_status{};
    DwI2cCaps dw_caps{};
};

// ---------------------------------------------------------------------------
// Pure classification, decoding, framing & hardware-safety helpers
// ---------------------------------------------------------------------------

/// Classify a PCI endpoint into a supported chipset SMBus or DesignWare I2C
/// controller kind. Non-endpoint headers or unknown classes return `Unknown`.
BusControllerKind ClassifyBusController(u16 vendor_id, u16 device_id, u8 class_code, u8 subclass, u8 prog_if,
                                        u8 header_type = 0u) noexcept;

/// Stable short tag for a `BusControllerKind`.
const char* BusControllerKindName(BusControllerKind kind) noexcept;

/// Stable short tag for an `SmbusTxState`.
const char* SmbusTxStateName(SmbusTxState state) noexcept;

/// Stable short tag for a `DwI2cSpeed`.
const char* DwI2cSpeedName(DwI2cSpeed speed) noexcept;

/// Decode an Intel i801 or AMD PIIX4 `HST_STS` byte into structured flags and
/// a prioritized transaction state. `0xFF` decodes as `SmbusTxState::Absent`.
SmbusStatusDecoded DecodeSmbusStatus(u8 hst_sts, bool is_i801 = true) noexcept;

/// Classify a 7-bit SMBus/I2C target address against DuetOS's hardware-safety
/// protection policy (SPD EEPROMs, SPD WP/page-select, PMICs, reserved ranges).
SmbusAddrClass ClassifySmbusAddress(u8 addr_7bit) noexcept;

/// True iff `addr_7bit` is legal and safe for a read-only probe (not reserved).
bool SmbusAddressValid7Bit(u8 addr_7bit) noexcept;

/// Build a read-only `XMIT_SLVA` byte (`(addr_7bit << 1) | 1`) for a valid 7-bit
/// target address. Returns false for reserved/out-of-range addresses.
bool BuildSmbusReadOnlySlva(u8 addr_7bit, u8* out_slva) noexcept;

/// True iff an SMBus transaction targeting `xmit_slva` with `hst_cnt` obeys the
/// non-destructive safety contract (refuses ALL write transactions to protected
/// SPD/PMIC addresses and ALL transactions to reserved 7-bit addresses).
bool SmbusTransactionAllowedSafe(u8 xmit_slva, u8 hst_cnt) noexcept;

/// Frame a DesignWare `IC_CON` register value. Returns 0 if `speed` is Reserved.
u32 EncodeDwIcCon(DwI2cSpeed speed, bool master_mode = true, bool restart_en = true, bool slave_disable = true,
                  bool ten_bit_master = false) noexcept;

/// Decode a DesignWare `IC_CON` register value.
DwIcConDecoded DecodeDwIcCon(u32 raw) noexcept;

/// Frame a DesignWare `IC_TAR` target address register value. Rejects reserved
/// 7-bit addresses (`< 0x08` or `>= 0x78`) and out-of-range 10-bit addresses.
bool EncodeDwIcTar(u16 target_addr, bool ten_bit, u32* out_reg) noexcept;

/// Frame a DesignWare `IC_DATA_CMD` read command word.
u32 EncodeDwDataCmdRead(bool send_stop, bool send_restart = false) noexcept;

/// Frame a DesignWare `IC_DATA_CMD` write command word.
u32 EncodeDwDataCmdWrite(u8 data_byte, bool send_stop, bool send_restart = false) noexcept;

/// Build a strictly read-only DesignWare I2C `IC_DATA_CMD` command sequence
/// (optional 1-byte register index write + `read_len` read commands with STOP
/// on the final byte). Refuses reserved 7-bit addresses and refuses writes
/// (`!has_read_phase`) to protected SPD/PMIC targets.
bool BuildDwReadOnlyFrame(u8 addr_7bit, bool emit_reg_index, u8 reg_index, u32 read_len, u32* out_cmds, u32 out_cap,
                          u32* out_count) noexcept;

/// Decode a DesignWare `IC_STATUS` register value (`0xFFFFFFFF` -> `absent`).
DwIcStatusDecoded DecodeDwIcStatus(u32 raw) noexcept;

/// Decode DesignWare I2C capabilities from read-only component/status registers.
DwI2cCaps DecodeDwCapabilities(u32 comp_type, u32 comp_version, u32 comp_param1, u32 ic_con, u32 ic_status) noexcept;

/// Execute a strictly read-only DesignWare I2C capability probe through `ops`.
/// Returns `NoDevice` on unbacked `0xFFFFFFFF`/`0x00000000` `IC_COMP_TYPE`,
/// `Unsupported` if `IC_COMP_TYPE` does not match DesignWare I2C, or `Ok` with
/// decoded capabilities populated in `*out`.
::duetos::core::Result<void> ProbeDwI2cReadOnly(const DwI2cReadOps& ops, DwI2cCaps* out) noexcept;

// ---------------------------------------------------------------------------
// DesignWare I2C master transfers (polled, allow-listed targets only)
// ---------------------------------------------------------------------------

inline constexpr u32 kDwI2cMaxTargets = 4u;
inline constexpr u32 kDwI2cMaxTransferBytes = 8192u; // write + read, one direction each

/// Register and time access for `DwI2cMaster`. All four callbacks are needed.
struct DwI2cMasterOps
{
    void* ctx = nullptr;
    u32 (*read32)(void* ctx, u32 offset) = nullptr;
    void (*write32)(void* ctx, u32 offset, u32 value) = nullptr;
    u64 (*now_us)(void* ctx) = nullptr;
    /// Called once per polling pass. `quiet_us` is about how long the bus still
    /// needs without anything from this side: a caller may give up the CPU for
    /// that time, or longer if it does not mind the delay. 0: the wait must be
    /// a few microseconds.
    void (*pause)(void* ctx, u32 quiet_us) = nullptr;
};

/// Bus speed and SCL counts (in controller clock cycles).
struct DwI2cTiming
{
    DwI2cSpeed speed = DwI2cSpeed::Fast400k; // Standard100k or Fast400k
    u16 hcnt = 0u;
    u16 lcnt = 0u;
    u32 sda_hold = 0u; // 0 = keep what the firmware set
};

/// Counts for a controller whose clock is not known. They are right for the
/// fastest clock these blocks are fed (216 MHz, Intel Cannon Lake and later);
/// a slower clock only makes the bus slower, never faster than the standard.
DwI2cTiming DwI2cTimingForUnknownClock(DwI2cSpeed speed) noexcept;

/// Polled master on one DesignWare controller.
///
/// Ownership: holds copies of the ops and no memory. Thread affinity: one task;
/// there is no lock. No allocation. Every wait is bounded by `now_us`.
/// Errors: PermissionDenied (address not allowed; no register was touched),
/// InvalidArgument, BadState (not initialised), NoDevice (not a DesignWare
/// block, or it stopped decoding), Busy (another master holds the bus, or
/// arbitration was lost), NotReady (the target did not acknowledge),
/// Timeout, IoError (any other controller abort).
class DwI2cMaster
{
  public:
    DwI2cMaster() = default;
    DwI2cMaster(const DwI2cMaster&) = delete;
    DwI2cMaster& operator=(const DwI2cMaster&) = delete;

    /// Check that the block is a DesignWare I2C controller (reads only) and
    /// take over its FIFO sizes. Clears the allow-list.
    ::duetos::core::Result<void> Init(const DwI2cMasterOps& ops, const DwI2cTiming& timing) noexcept;

    /// Permit transfers to one 7-bit address. Refuses reserved, SPD and PMIC
    /// addresses, whatever the caller's source for the address was.
    ::duetos::core::Result<void> AllowTarget(u16 addr) noexcept;

    /// One bus transaction: `wr_len` bytes out, then (repeated start) `rd_len`
    /// bytes in, then STOP. Either length may be 0, not both. The controller
    /// is disabled again on every return.
    ::duetos::core::Result<void> Transfer(u16 addr, const u8* wr, u32 wr_len, u8* rd, u32 rd_len) noexcept;

  private:
    bool Allowed(u16 addr) const noexcept;
    u32 Read(u32 offset) const noexcept { return m_ops.read32(m_ops.ctx, offset); }
    void Write(u32 offset, u32 value) const noexcept { m_ops.write32(m_ops.ctx, offset, value); }
    template <typename Done>::duetos::core::Result<void> WaitFor(u64 limit_us, Done done) const noexcept;
    ::duetos::core::Result<void> Disable() const noexcept;
    void AbortTransfer() const noexcept;
    ::duetos::core::Result<void> Run(const u8* wr, u32 wr_len, u8* rd, u32 rd_len) const noexcept;

    DwI2cMasterOps m_ops{};
    DwI2cTiming m_timing{};
    u32 m_tx_depth = 0u;
    u32 m_rx_depth = 0u;
    u8 m_targets[kDwI2cMaxTargets] = {};
    u32 m_target_count = 0u;
    bool m_ready = false;
};

// ---------------------------------------------------------------------------
// Kernel PCI discovery, inventory & boot self-test
// ---------------------------------------------------------------------------

/// Walk the PCI device cache, discover Intel i801 SMBus, AMD FCH PIIX4 SMBus,
/// and Intel LPSS / AMD DesignWare I2C controllers, perform strictly read-only
/// capability/status inspection, and log each discovered controller.
/// Idempotent: subsequent calls return immediately.
void SmbusI2cProbe();

/// Number of SMBus / DesignWare I2C controllers discovered by `SmbusI2cProbe`.
u32 SmbusI2cControllerCount();

/// Accessor for a discovered controller record. Panics on out-of-range index.
const SmbusI2cControllerInfo& SmbusI2cController(u32 index);

/// Pure + synthetic boot self-test for SMBus & DesignWare I2C classification,
/// status decoding, hardware-safety guards, and register framing.
/// Emits `[smbus-i2c-selftest] PASS (...)\n` or `FAIL` + probe `0x2301`.
void SmbusI2cSelfTest();

} // namespace duetos::drivers::pci
