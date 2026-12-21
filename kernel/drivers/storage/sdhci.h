#pragma once

#include "util/types.h"

/*
 * DuetOS — SD/MMC SDHCI v3/v4 Host Controller State Machine & ADMA2 Engine.
 *
 * Freestanding C++23 driver core with zero direct hardware MMIO so bare-metal
 * kernel bring-up and hosted unit tests exercise the exact same register
 * protocol, fail-closed 0xFFFFFFFF absence detection, SD/SDHC/SDXC card init
 * state machine, CSD v1/v2 capacity decoder, and 32-bit/64-bit ADMA2
 * descriptor table builder.
 */

namespace duetos::drivers::storage::sdhci
{

// ---------------------------------------------------------------------------
// SDHCI Standard Register Offsets (SD Host Controller Simplified Spec v3/v4)
// ---------------------------------------------------------------------------
namespace reg
{

inline constexpr u32 kSdmaSysAddr = 0x00u;       // 32-bit (SDMA addr or v4 32-bit block count)
inline constexpr u32 kBlockSize = 0x04u;         // 16-bit
inline constexpr u32 kBlockCount = 0x06u;        // 16-bit
inline constexpr u32 kArgument = 0x08u;          // 32-bit
inline constexpr u32 kTransferMode = 0x0Cu;      // 16-bit
inline constexpr u32 kCommand = 0x0Eu;           // 16-bit
inline constexpr u32 kResponse0 = 0x10u;         // 32-bit
inline constexpr u32 kResponse1 = 0x14u;         // 32-bit
inline constexpr u32 kResponse2 = 0x18u;         // 32-bit
inline constexpr u32 kResponse3 = 0x1Cu;         // 32-bit
inline constexpr u32 kBufferDataPort = 0x20u;    // 32-bit
inline constexpr u32 kPresentState = 0x24u;      // 32-bit
inline constexpr u32 kHostControl1 = 0x28u;      // 8-bit
inline constexpr u32 kPowerControl = 0x29u;      // 8-bit
inline constexpr u32 kBlockGapControl = 0x2Au;   // 8-bit
inline constexpr u32 kWakeupControl = 0x2Bu;     // 8-bit
inline constexpr u32 kClockControl = 0x2Cu;      // 16-bit
inline constexpr u32 kTimeoutControl = 0x2Eu;    // 8-bit
inline constexpr u32 kSoftwareReset = 0x2Fu;     // 8-bit
inline constexpr u32 kNormalIntStatus = 0x30u;   // 16-bit
inline constexpr u32 kErrorIntStatus = 0x32u;    // 16-bit
inline constexpr u32 kNormalIntStatusEn = 0x34u; // 16-bit
inline constexpr u32 kErrorIntStatusEn = 0x36u;  // 16-bit
inline constexpr u32 kNormalIntSignalEn = 0x38u; // 16-bit
inline constexpr u32 kErrorIntSignalEn = 0x3Au;  // 16-bit
inline constexpr u32 kAutoCmdError = 0x3Cu;      // 16-bit
inline constexpr u32 kHostControl2 = 0x3Eu;      // 16-bit
inline constexpr u32 kCapabilities0 = 0x40u;     // 32-bit (low dword)
inline constexpr u32 kCapabilities1 = 0x44u;     // 32-bit (high dword)
inline constexpr u32 kMaxCurrentCap0 = 0x48u;    // 32-bit
inline constexpr u32 kAdmaErrorStatus = 0x54u;   // 8-bit
inline constexpr u32 kAdmaSysAddrLow = 0x58u;    // 32-bit
inline constexpr u32 kAdmaSysAddrHigh = 0x5Cu;   // 32-bit
inline constexpr u32 kHostControllerVer = 0xFEu; // 16-bit

} // namespace reg

// ---------------------------------------------------------------------------
// Register Bitfields
// ---------------------------------------------------------------------------
namespace spec_ver
{

inline constexpr u8 kV100 = 0u;
inline constexpr u8 kV200 = 1u;
inline constexpr u8 kV300 = 2u;
inline constexpr u8 kV400 = 3u;
inline constexpr u8 kV410 = 4u;
inline constexpr u8 kV420 = 5u;

} // namespace spec_ver

namespace cap0
{

inline constexpr u32 kBaseClkShift = 8u;
inline constexpr u32 kBaseClkMaskV3 = 0xFFu;
inline constexpr u32 kBaseClkMaskV1 = 0x3Fu;
inline constexpr u32 kMaxBlkLenShift = 16u;
inline constexpr u32 kMaxBlkLenMask = 0x3u;
inline constexpr u32 kAdma2Support = (1u << 19u);
inline constexpr u32 kHighSpeedSupport = (1u << 21u);
inline constexpr u32 kSdmaSupport = (1u << 22u);
inline constexpr u32 kVoltage3v3 = (1u << 24u);
inline constexpr u32 kVoltage3v0 = (1u << 25u);
inline constexpr u32 kVoltage1v8 = (1u << 26u);
inline constexpr u32 kSysBus64BitV4 = (1u << 27u);
inline constexpr u32 kSysBus64BitV3 = (1u << 28u);

} // namespace cap0

namespace cap1
{

inline constexpr u32 kSdr50Support = (1u << 0u);
inline constexpr u32 kSdr104Support = (1u << 1u);
inline constexpr u32 kDdr50Support = (1u << 2u);
inline constexpr u32 kUseTuningForSdr50 = (1u << 13u);
inline constexpr u32 kClockMultShift = 16u;
inline constexpr u32 kClockMultMask = 0xFFu;
inline constexpr u32 kAdma3Support = (1u << 27u);

} // namespace cap1

namespace present_state
{

inline constexpr u32 kCmdInhibitCmd = (1u << 0u);
inline constexpr u32 kCmdInhibitDat = (1u << 1u);
inline constexpr u32 kDatLineActive = (1u << 2u);
inline constexpr u32 kCardInserted = (1u << 16u);
inline constexpr u32 kCardStateStable = (1u << 17u);
inline constexpr u32 kCardDetectPin = (1u << 18u);
inline constexpr u32 kWriteProtectPin = (1u << 19u);
inline constexpr u32 kDat0LineLevel = (1u << 20u);
inline constexpr u32 kDat3To0LineMask = 0x00F00000u;

} // namespace present_state

namespace host_ctrl1
{

inline constexpr u8 kLedOn = (1u << 0u);
inline constexpr u8 kDataWidth4Bit = (1u << 1u);
inline constexpr u8 kHighSpeedEn = (1u << 2u);
inline constexpr u8 kDmaSelectMask = (0x3u << 3u);
inline constexpr u8 kDmaSelectSdma = (0x0u << 3u);
inline constexpr u8 kDmaSelectAdma2_32 = (0x2u << 3u);
inline constexpr u8 kDmaSelectAdma2_64 = (0x3u << 3u);
inline constexpr u8 kExtDataWidth8Bit = (1u << 5u);

} // namespace host_ctrl1

namespace host_ctrl2
{

inline constexpr u16 kUhsModeMask = 0x0007u;
inline constexpr u16 kUhsSdr12 = 0x0000u;
inline constexpr u16 kUhsSdr25 = 0x0001u;
inline constexpr u16 kUhsSdr50 = 0x0002u;
inline constexpr u16 kUhsSdr104 = 0x0003u;
inline constexpr u16 kUhsDdr50 = 0x0004u;
inline constexpr u16 kSignaling1v8En = (1u << 3u);
inline constexpr u16 kExecuteTuning = (1u << 6u);
inline constexpr u16 kSamplingClkSel = (1u << 7u);
inline constexpr u16 kAdma2Len26Bit = (1u << 10u);
inline constexpr u16 kHostVer4En = (1u << 12u);
inline constexpr u16 kAddr64BitEn = (1u << 13u);

} // namespace host_ctrl2

namespace power_ctrl
{

inline constexpr u8 kBusPowerOn = (1u << 0u);
inline constexpr u8 kVoltage1v8 = (0x5u << 1u);
inline constexpr u8 kVoltage3v0 = (0x6u << 1u);
inline constexpr u8 kVoltage3v3 = (0x7u << 1u);

} // namespace power_ctrl

namespace clock_ctrl
{

inline constexpr u16 kIntClkEn = (1u << 0u);
inline constexpr u16 kIntClkStable = (1u << 1u);
inline constexpr u16 kSdClkEn = (1u << 2u);

} // namespace clock_ctrl

namespace sw_reset
{

inline constexpr u8 kResetAll = (1u << 0u);
inline constexpr u8 kResetCmd = (1u << 1u);
inline constexpr u8 kResetDat = (1u << 2u);

} // namespace sw_reset

namespace normal_int
{

inline constexpr u16 kCmdComplete = (1u << 0u);
inline constexpr u16 kTransferComplete = (1u << 1u);
inline constexpr u16 kBlockGapEvent = (1u << 2u);
inline constexpr u16 kDmaInterrupt = (1u << 3u);
inline constexpr u16 kBufferWriteReady = (1u << 4u);
inline constexpr u16 kBufferReadReady = (1u << 5u);
inline constexpr u16 kCardInsertion = (1u << 6u);
inline constexpr u16 kCardRemoval = (1u << 7u);
inline constexpr u16 kErrorInterrupt = (1u << 15u);

} // namespace normal_int

namespace error_int
{

inline constexpr u16 kCmdTimeout = (1u << 0u);
inline constexpr u16 kCmdCrc = (1u << 1u);
inline constexpr u16 kCmdEndBit = (1u << 2u);
inline constexpr u16 kCmdIndex = (1u << 3u);
inline constexpr u16 kDataTimeout = (1u << 4u);
inline constexpr u16 kDataCrc = (1u << 5u);
inline constexpr u16 kDataEndBit = (1u << 6u);
inline constexpr u16 kCurrentLimit = (1u << 7u);
inline constexpr u16 kAutoCmd = (1u << 8u);
inline constexpr u16 kAdmaError = (1u << 9u);

} // namespace error_int

namespace xfer_mode
{

inline constexpr u16 kDmaEn = (1u << 0u);
inline constexpr u16 kBlockCountEn = (1u << 1u);
inline constexpr u16 kAutoCmd12 = (1u << 2u);
inline constexpr u16 kAutoCmd23 = (2u << 2u);
inline constexpr u16 kDataRead = (1u << 4u);
inline constexpr u16 kMultiBlock = (1u << 5u);

} // namespace xfer_mode

namespace cmd_reg
{

inline constexpr u16 kRespNone = 0x0000u;
inline constexpr u16 kResp136 = 0x0001u;
inline constexpr u16 kResp48 = 0x0002u;
inline constexpr u16 kResp48Busy = 0x0003u;
inline constexpr u16 kCrcCheckEn = (1u << 3u);
inline constexpr u16 kIndexCheckEn = (1u << 4u);
inline constexpr u16 kDataPresent = (1u << 5u);

inline constexpr u16 Make(u8 index, u16 flags)
{
    return static_cast<u16>((static_cast<u32>(index & 0x3Fu) << 8u) | (static_cast<u32>(flags) & 0x00FFu));
}

} // namespace cmd_reg

// Standard SD Command Indices
inline constexpr u8 kCmdGoIdleState = 0u;      // CMD0
inline constexpr u8 kCmdAllSendCid = 2u;       // CMD2
inline constexpr u8 kCmdSendRelativeAddr = 3u; // CMD3
inline constexpr u8 kCmdSwitchFunc = 6u;       // CMD6
inline constexpr u8 kCmdSelectCard = 7u;       // CMD7
inline constexpr u8 kCmdSendIfCond = 8u;       // CMD8
inline constexpr u8 kCmdSendCsd = 9u;          // CMD9
inline constexpr u8 kCmdVoltageSwitch = 11u;   // CMD11 (UHS-I 1.8V signaling switch)
inline constexpr u8 kCmdSendTuningBlock = 19u; // CMD19 (UHS-I SDR50/SDR104 tuning)
inline constexpr u8 kCmdAppCmd = 55u;          // CMD55
inline constexpr u8 kAcmdSetBusWidth = 6u;     // ACMD6
inline constexpr u8 kAcmdSdSendOpCond = 41u;   // ACMD41

// CMD6 SWITCH_FUNC status block: 512 bits on DAT, most significant byte first.
// Function group 1 (access mode) result sits in bits 379:376 = byte 16 low nibble.
inline constexpr u32 kSdSwitchStatusBytes = 64u;
inline constexpr u32 kSdSwitchStatusFg1Byte = 16u;

// OCR Bits (ACMD41)
inline constexpr u32 kOcrVoltage3v2To3v4 = 0x00300000u;
inline constexpr u32 kOcrVoltageWindow = 0x00FF8000u; // 2.7V..3.6V
inline constexpr u32 kOcrS18r = (1u << 24u);          // Switching to 1.8V Request/Accepted
inline constexpr u32 kOcrHcsCcs = (1u << 30u);        // Host/Card Capacity Status (SDHC/SDXC)
inline constexpr u32 kOcrPowerUpDone = (1u << 31u);   // Card power-up status bit (busy=0, ready=1)

// SDHC/SDXC capacity threshold: > 32 GiB in 512B blocks -> SDXC.
inline constexpr u64 kSdhcMaxBlocks512 = 67108864ULL;

// ADMA2 Descriptor Flags & Constants
inline constexpr u16 kAdma2Valid = 0x0001u;
inline constexpr u16 kAdma2End = 0x0002u;
inline constexpr u16 kAdma2Int = 0x0004u;
inline constexpr u16 kAdma2ActNop = 0x0000u;
inline constexpr u16 kAdma2ActTran = 0x0020u;
inline constexpr u16 kAdma2ActLink = 0x0030u;
inline constexpr u32 kAdma2MaxChunkBytes = 65536u;

inline constexpr u32 kDefaultPollCap = 1024u;
inline constexpr u32 kMaxAcmd41Retries = 64u;

// SDHCI / SD Physical Layer wall-clock polling budgets used on kernel builds
// (host tests keep bounded `kDefaultPollCap` iterations for deterministic speed).
inline constexpr u64 kSdhciResetTimeoutNs = 100ULL * 1000ULL * 1000ULL; // 100 ms: SW reset, clock stable, UHS DAT
inline constexpr u64 kSdhciCmdTimeoutNs = 500ULL * 1000ULL * 1000ULL;   // 500 ms: CMD inhibit/complete/busy, CMD6
inline constexpr u64 kSdhciXferTimeoutNs = 2000ULL * 1000ULL * 1000ULL; // 2000 ms: ADMA2 data transfer, DAT idle flush

// ---------------------------------------------------------------------------
// Types & Register Abstraction
// ---------------------------------------------------------------------------
enum class SdhciStatus : u8
{
    Ok = 0,
    InvalidArg,
    DeviceAbsent,
    NoCard,
    ResetTimeout,
    ClockTimeout,
    CmdTimeout,
    CmdError,
    VoltageMismatch,
    InvalidResponse,
    InvalidCsd,
    NotProbed,
    InvalidAlignment,
    AddressOverflow,
    DescriptorOverflow,
};

enum class SdhciCardState : u8
{
    Uninitialized = 0,
    Probed,
    Idle,
    IfCondChecked,
    OcrReady,
    Identified,
    Standby,
    Transfer,
    BusWidth4Bit,
    Ready,
    Faulted,
};

enum class SdhciCardKind : u8
{
    Unknown = 0,
    Sdsc,
    Sdhc,
    Sdxc,
};

enum class SdhciSpeedMode : u8
{
    DefaultSpeed = 0, // 25 MHz
    HighSpeed,        // 50 MHz (3.3V)
    UhsSdr12,         // 25 MHz (1.8V)
    UhsSdr25,         // 50 MHz (1.8V)
    UhsSdr50,         // 100 MHz (1.8V)
    UhsDdr50,         // 50 MHz DDR (1.8V)
    UhsSdr104,        // 208 MHz (1.8V)
};

/// Abstract register I/O ops — zero direct MMIO in freestanding/host paths.
struct SdhciRegOps
{
    void* ctx;
    u8 (*read8)(void* ctx, u32 offset);
    u16 (*read16)(void* ctx, u32 offset);
    u32 (*read32)(void* ctx, u32 offset);
    void (*write8)(void* ctx, u32 offset, u8 value);
    void (*write16)(void* ctx, u32 offset, u16 value);
    void (*write32)(void* ctx, u32 offset, u32 value);
};

struct Capabilities
{
    u32 raw_cap0;
    u32 raw_cap1;
    u16 raw_host_ver;
    u8 spec_version;
    u8 clock_multiplier;
    u16 max_block_len;
    u32 base_clock_mhz;
    bool v4_capable;
    bool supports_adma2;
    bool supports_adma3;
    bool supports_high_speed;
    bool supports_sdma;
    bool supports_3v3;
    bool supports_3v0;
    bool supports_1v8;
    bool supports_64bit_v3;
    bool supports_64bit_v4;
    bool supports_64bit_adma;
    bool supports_sdr50;
    bool supports_sdr104;
    bool supports_ddr50;
};

struct SdhciCsdInfo
{
    u8 csd_structure; // 0 = CSD v1.0 (SDSC), 1 = CSD v2.0 (SDHC/SDXC)
    u8 read_bl_len;
    u8 c_size_mult;
    u32 c_size;
    u64 capacity_blocks_512;
};

struct SdhciCardInfo
{
    SdhciCardKind kind;
    SdhciSpeedMode speed_mode;
    u32 ocr;
    u32 cid[4];
    u32 csd[4];
    u16 rca;
    u8 bus_width;
    bool v2_if_cond;
    bool is_sdhc;
    bool uhs_1v8_accepted;
    u64 capacity_blocks_512;
};

struct SdhciController
{
    const SdhciRegOps* ops;
    Capabilities host_caps;
    SdhciCardInfo card;
    SdhciCardState state;
    u32 active_clock_khz;
    u16 last_error_int;
    bool probed;
    bool online;
    bool v4_enabled;
    bool addr64_enabled;
};

// ---------------------------------------------------------------------------
// ADMA2 Descriptors (SDHCI v3 32-bit & v4 128-bit 64-bit addressing)
// ---------------------------------------------------------------------------
struct Adma2Desc32
{
    u16 attr;
    u16 length; // 0 represents 65536 bytes
    u32 addr;
};
static_assert(sizeof(Adma2Desc32) == 8u, "Adma2Desc32 must be 8 bytes");

struct Adma2Desc64
{
    u16 attr;
    u16 length; // 0 represents 65536 bytes
    u32 addr_lo;
    u32 addr_hi;
    u32 reserved;
};
static_assert(sizeof(Adma2Desc64) == 16u, "Adma2Desc64 (v4 128-bit) must be 16 bytes");

/// SDHCI v3 96-bit (12-byte) 64-bit-addressing ADMA2 descriptor.
struct Adma2Desc64V3
{
    u16 attr;
    u16 length; // 0 represents 65536 bytes
    u32 addr_lo;
    u32 addr_hi;
};
static_assert(sizeof(Adma2Desc64V3) == 12u, "Adma2Desc64V3 (v3 96-bit) must be 12 bytes");

enum class Adma2Mode : u8
{
    None = 0,
    Bit32 = 1,
    Bit64V3 = 2,
    Bit64V4 = 3,
};

// ---------------------------------------------------------------------------
// PCI SDHCI & Realtek rtsx_pci Card-Reader Classification + Quirks
// ---------------------------------------------------------------------------
inline constexpr u8 kPciClassBaseSystem = 0x08u;
inline constexpr u8 kPciSubClassSdhci = 0x05u;
inline constexpr u8 kPciClassUnassigned = 0xFFu;

inline constexpr u16 kPciVendorRealtek = 0x10ECu;
inline constexpr u16 kRtsxDev5227 = 0x5227u;
inline constexpr u16 kRtsxDev5229 = 0x5229u;
inline constexpr u16 kRtsxDev522A = 0x522Au;
inline constexpr u16 kRtsxDev525A = 0x525Au;
inline constexpr u16 kRtsxDev5260 = 0x5260u;
inline constexpr u16 kRtsxDev5287 = 0x5287u;
inline constexpr u16 kRtsxDev5289 = 0x5289u;

namespace quirk
{

inline constexpr u32 kNone = 0u;
inline constexpr u32 kRealtekRtsxCommandRing = (1u << 0u);
inline constexpr u32 kBroken64BitDma = (1u << 1u);
inline constexpr u32 kNo1v8Signaling = (1u << 2u);
inline constexpr u32 kNeedsClockDelay = (1u << 3u);
inline constexpr u32 kSupportsUhsSdr104 = (1u << 4u);
inline constexpr u32 kSupportsUhsDdr50 = (1u << 5u);
inline constexpr u32 kNeedsL1SubstateDisable = (1u << 6u);

} // namespace quirk

enum class SdCardReaderKind : u8
{
    None = 0,
    StandardSdhci = 1,
    RealtekRtsxPci = 2,
};

enum class RtsxChipFamily : u8
{
    Unknown = 0,
    Rts5227,
    Rts5229,
    Rts522A,
    Rts525A,
    Rts5260,
    Rts5287,
    Rts5289,
};

struct PciSdReaderMatch
{
    SdCardReaderKind kind;
    RtsxChipFamily rtsx_family;
    u16 vendor_id;
    u16 device_id;
    u8 pci_class;
    u8 pci_subclass;
    u8 pci_prog_if;
    u32 quirks;
    const char* name;
};

// Realtek rtsx_pci Host Command Ring & SDMMC register framing constants.
namespace rtsx
{

inline constexpr u32 kRegHcbar = 0x0000u;
inline constexpr u32 kRegHcbctlr = 0x0004u;
inline constexpr u32 kRegBipr = 0x0014u;
inline constexpr u32 kCardExistSd = (1u << 25u);
inline constexpr u32 kHcbStartCmd = (1u << 31u);
inline constexpr u32 kHcbStopCmd = (1u << 28u);

inline constexpr u16 kSdCfg1 = 0xFDA0u;
inline constexpr u16 kSdCfg2 = 0xFDA1u;
inline constexpr u16 kSdCfg3 = 0xFDA2u;
inline constexpr u16 kSdStat1 = 0xFDA3u;
inline constexpr u16 kSdStat2 = 0xFDA4u;
inline constexpr u16 kSdBusStat = 0xFDA5u;
inline constexpr u16 kSdCmd0 = 0xFDA9u;
inline constexpr u16 kSdCmd1 = 0xFDAAu;
inline constexpr u16 kSdCmd2 = 0xFDABu;
inline constexpr u16 kSdCmd3 = 0xFDACu;
inline constexpr u16 kSdCmd4 = 0xFDADu;
inline constexpr u16 kSdTransfer = 0xFDB3u;

inline constexpr u8 kSdTransferStart = 0x80u;
inline constexpr u8 kSdTransferEnd = 0x40u;
inline constexpr u8 kSdTmCmdRsp = 0x01u;

inline constexpr u8 kSdRspTypeR0 = 0x00u;
inline constexpr u8 kSdRspTypeR1 = 0x01u;
inline constexpr u8 kSdRspTypeR1b = 0x09u;
inline constexpr u8 kSdRspTypeR2 = 0x02u;
inline constexpr u8 kSdRspTypeR3 = 0x05u;
inline constexpr u8 kSdRspNoCheckCrc7 = 0x20u;
inline constexpr u8 kSdCalculateCrc7 = 0x00u;

inline constexpr u32 kCmdOpReadReg = 0u;
inline constexpr u32 kCmdOpWriteReg = 1u;
inline constexpr u32 kCmdOpCheckReg = 2u;

inline constexpr u32 PackReadReg(u16 reg_addr)
{
    return (kCmdOpReadReg << 30u) | ((static_cast<u32>(reg_addr) & 0x3FFFu) << 16u);
}

inline constexpr u32 PackWriteReg(u16 reg_addr, u8 mask, u8 value)
{
    return (kCmdOpWriteReg << 30u) | ((static_cast<u32>(reg_addr) & 0x3FFFu) << 16u) | (static_cast<u32>(mask) << 8u) |
           static_cast<u32>(value);
}

inline constexpr u32 PackCheckReg(u16 reg_addr, u8 mask, u8 expected)
{
    return (kCmdOpCheckReg << 30u) | ((static_cast<u32>(reg_addr) & 0x3FFFu) << 16u) | (static_cast<u32>(mask) << 8u) |
           static_cast<u32>(expected);
}

} // namespace rtsx

struct RtsxSdCommandFrame
{
    u32 cmds[16];
    u32 count;
    u8 sd_cmd_index;
    u32 sd_arg;
    u8 rsp_type;
};

// ---------------------------------------------------------------------------
// UHS-I Capability Evaluation & 1.8V Voltage Switch Sequence (CMD11)
// ---------------------------------------------------------------------------
struct UhsCapabilities
{
    bool can_switch_1v8;
    bool supports_sdr50;
    bool supports_ddr50;
    bool supports_sdr104;
    bool tuning_required_sdr50;
    SdhciSpeedMode best_mode;
    u32 best_clock_khz;
};

enum class UhsSwitchStage : u8
{
    NotStarted = 0,
    Cmd11Sent,
    ClockStopped,
    DatLowConfirmed,
    Signaling1v8Latched,
    ClockRestarted,
    DatHighConfirmed,
    Complete,
    Failed,
};

struct UhsVoltageSwitchResult
{
    SdhciStatus status;
    UhsSwitchStage reached_stage;
    SdhciSpeedMode negotiated_mode;
    u32 negotiated_clock_khz;
    bool signaling_1v8_active;
};

struct Adma2ScatterSegment
{
    u64 phys_addr;
    u32 length;
};

inline constexpr u16 Adma2EncodeLength16(u32 chunk_bytes)
{
    return (chunk_bytes == kAdma2MaxChunkBytes) ? 0u : static_cast<u16>(chunk_bytes & 0xFFFFu);
}

inline constexpr u32 Adma2DecodeLength16(u16 raw_len)
{
    return (raw_len == 0u) ? kAdma2MaxChunkBytes : static_cast<u32>(raw_len);
}

// ---------------------------------------------------------------------------
// Controller, CSD & ADMA2 APIs
// ---------------------------------------------------------------------------

/// Reset a controller struct to a clean unprobed state.
void ResetController(SdhciController* ctrl);

/// Decode Capabilities from raw CAP0, CAP1, and Host Controller Version.
/// Fails closed if registers indicate an absent/unplugged 0xFFFFFFFF device.
SdhciStatus DecodeCapabilities(u32 raw_cap0, u32 raw_cap1, u16 raw_host_ver, Capabilities* out);

/// Probe controller registers through `ops`, validating non-0xFFFFFFFF decode
/// and caching decoded v3/v4 capabilities.
SdhciStatus ProbeController(SdhciController* ctrl, const SdhciRegOps* ops);

/// Execute a single SD command through `ctrl->ops` (wait inhibit, write arg/cmd,
/// poll NormalIntStatus/ErrorIntStatus, fail closed on 0xFFFFFFFF).
SdhciStatus SendCommand(SdhciController* ctrl, u8 cmd_index, u32 arg, u16 cmd_flags, u32 out_resp[4]);

/// Decode SDHCI R2 CSD response words `resp[0..3]` (bits [127:8] shifted right
/// by 8 bits per SDHCI §2.2.10) into CSD v1.0 / v2.0 512-byte block capacity.
SdhciStatus DecodeCsdCapacity(const u32 resp[4], SdhciCsdInfo* out);

/// Run the full SD/SDHC/SDXC card initialization FSM:
/// CMD0 -> CMD8 -> ACMD41 -> CMD2 -> CMD3 -> CMD9 -> CMD7 -> ACMD6 -> UHS/HS.
SdhciStatus InitCard(SdhciController* ctrl);

/// Build a 32-bit ADMA2 descriptor table from scatter-gather segments.
/// Splits segments > 64 KiB using `length == 0` for 65536-byte chunks and
/// rejects addresses > 4 GiB, unaligned buffers, or descriptor overflow.
SdhciStatus BuildAdma2Descriptors32(const Adma2ScatterSegment* segs, u32 seg_count, Adma2Desc32* out_descs,
                                    u32 max_descs, u32* out_count, bool interrupt_on_end = true);

/// Build a 64-bit (SDHCI v4 128-bit) ADMA2 descriptor table from scatter-gather
/// segments. Splits > 64 KiB chunks with `length == 0` meaning 65536 bytes.
SdhciStatus BuildAdma2Descriptors64(const Adma2ScatterSegment* segs, u32 seg_count, Adma2Desc64* out_descs,
                                    u32 max_descs, u32* out_count, bool interrupt_on_end = true);

/// Convenience single-contiguous-buffer 32-bit ADMA2 builder (handles > 64 KiB).
SdhciStatus BuildAdma2Table32(u64 phys_addr, u64 total_bytes, Adma2Desc32* out_descs, u32 max_descs, u32* out_count,
                              bool interrupt_on_end = true);

/// Convenience single-contiguous-buffer 64-bit ADMA2 builder (handles > 64 KiB).
SdhciStatus BuildAdma2Table64(u64 phys_addr, u64 total_bytes, Adma2Desc64* out_descs, u32 max_descs, u32* out_count,
                              bool interrupt_on_end = true);

/// Compute total transfer bytes encoded in a validated 32-bit ADMA2 chain.
u64 Adma2TotalBytes32(const Adma2Desc32* descs, u32 count);

/// Compute total transfer bytes encoded in a validated 64-bit ADMA2 chain.
u64 Adma2TotalBytes64(const Adma2Desc64* descs, u32 count);

/// Select the highest safe ADMA2 descriptor format for `caps` and `v4_enabled`.
Adma2Mode SelectAdma2Mode(const Capabilities& caps, bool v4_enabled);

/// Build an SDHCI v3 96-bit (12-byte) 64-bit ADMA2 descriptor table from
/// scatter-gather segments.
SdhciStatus BuildAdma2Descriptors64V3(const Adma2ScatterSegment* segs, u32 seg_count, Adma2Desc64V3* out_descs,
                                      u32 max_descs, u32* out_count, bool interrupt_on_end = true);

/// Convenience single-contiguous-buffer SDHCI v3 96-bit 64-bit ADMA2 builder.
SdhciStatus BuildAdma2Table64V3(u64 phys_addr, u64 total_bytes, Adma2Desc64V3* out_descs, u32 max_descs, u32* out_count,
                                bool interrupt_on_end = true);

/// Compute total transfer bytes encoded in a validated SDHCI v3 64-bit ADMA2 chain.
u64 Adma2TotalBytes64V3(const Adma2Desc64V3* descs, u32 count);

/// Validate structural invariants (Valid bits, End termination, non-zero total)
/// of a 64-bit ADMA2 V3 (12-byte) or V4 (16-byte) descriptor chain.
bool ValidateAdma2Chain64V3(const Adma2Desc64V3* descs, u32 count, u64* out_total_bytes = nullptr);
bool ValidateAdma2Chain64V4(const Adma2Desc64* descs, u32 count, u64* out_total_bytes = nullptr);

/// Classify a PCI device as a standard PCI SDHCI controller (`0x08/0x05`) or a
/// Realtek `rtsx_pci` card reader (`0x10EC:0x5227/5229/522A/525A/5260/5287/5289`).
bool ClassifyPciSdReader(u16 vendor_id, u16 device_id, u8 pci_class, u8 pci_subclass, u8 pci_prog_if,
                         PciSdReaderMatch* out);

/// Pack a Realtek `rtsx_pci` Host Command Ring SDMMC command frame for `cmd_index`.
SdhciStatus RtsxBuildSdCommandFrame(u8 cmd_index, u32 arg, u16 sdhci_cmd_flags, RtsxSdCommandFrame* out);

/// Fail-closed safe probe for a Realtek `rtsx_pci` BAR (checks `BIPR != 0xFFFFFFFF`
/// and extracts SD card insertion status without touching raw SDHCI registers).
SdhciStatus RtsxProbeSafe(const PciSdReaderMatch& match, const SdhciRegOps* ops, bool* out_card_present);

/// Pure evaluation of UHS-I SDR104 / DDR50 / SDR50 capability against host
/// `Capabilities`, card OCR (`S18A`), and PCI/silicon quirks.
UhsCapabilities EvaluateUhsCapabilities(const Capabilities& caps, u32 card_ocr, u32 quirks = 0u);

/// Execute the SD Physical Layer §4.2.4.2 1.8V Signal Voltage Switch sequence
/// (CMD11 -> stop SDCLK -> DAT[3:0] low -> HostControl2 1.8V -> start SDCLK -> DAT[3:0] high).
UhsVoltageSwitchResult ExecuteUhsVoltageSwitch(SdhciController* ctrl, u32 quirks = 0u);

/// Quirk-aware safe controller probe that routes `StandardSdhci` through
/// `ProbeController` (applying `quirk::kBroken64BitDma` / `kNo1v8Signaling`) and
/// prevents raw SDHCI MMIO probing on `RealtekRtsxPci` BARs.
SdhciStatus SafeProbeWithQuirks(SdhciController* ctrl, const SdhciRegOps* ops, const PciSdReaderMatch& pci_match);

} // namespace duetos::drivers::storage::sdhci

namespace duetos::drivers
{

/// Wave 20 Track 11 boot self-test exercising SDHCI v3/v4 + USB4 Connection Manager.
void SdhciUsb4SelfTest();

} // namespace duetos::drivers
