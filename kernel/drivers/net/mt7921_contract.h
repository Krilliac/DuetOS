#pragma once

#include "util/types.h"

/*
 * Clean-room MT7921 PCI preflight contract.
 *
 * Public Linux mt76 and linux-firmware sources were studied only for hardware
 * facts: PCI identity, BAR aperture, register window geometry, firmware field
 * endianness, MCU envelope sizes, and WFDMA descriptor counts.  This interface
 * is independently shaped around DuetOS's fail-closed bring-up boundary.  It
 * owns no device resources and contains no register, PCI, DMA, or IRQ effects.
 *
 * Stateless validators: [any context, reentrant].
 * ContractState mutation: [single owning init/teardown context], not thread-safe.
 * The future hardware backend owns MMIO, IRQs, and DMA allocations; inputs here
 * are borrowed for the duration of each call.  This kernel contract is not
 * hot-reloadable unless the owner has completed teardown first.
 */

namespace duetos::drivers::net::mt7921
{

inline constexpr u16 kPciVendorId = 0x14C3;
inline constexpr u16 kPciVendorIdIttim = 0x0B48;
inline constexpr u16 kPciDeviceId = 0x7961;
inline constexpr u16 kPciDeviceIdMt7921Alt = 0x0608;
inline constexpr u16 kPciDeviceIdMt7922 = 0x7922;
inline constexpr u16 kPciDeviceIdMt7922Alt = 0x0616;
inline constexpr u16 kPciDeviceIdMt7925 = 0x7925;
inline constexpr u16 kPciDeviceIdMt7925Alt = 0x0717;
inline constexpr u16 kSubsystemVendorId = 0x105B;
inline constexpr u16 kSubsystemDeviceId = 0xE0B7;
inline constexpr u8 kRevisionId = 0x00;
inline constexpr u8 kPciBaseClass = 0x02;
inline constexpr u8 kPciSubclass = 0x80;
inline constexpr u8 kPciProgrammingInterface = 0x00;

inline constexpr u8 kRequiredBarIndex = 0;
inline constexpr u64 kMinimumBarBytes = 0x100000;
inline constexpr u64 kMinimumBarBytesMt7925 = 0x200000;
inline constexpr u64 kWfdmaV3AddressSpaceBytes = 1ull << 36;
inline constexpr u32 kL1RemapRegisterOffset = 0x000FE24C;
inline constexpr u32 kL1WindowOffset = 0x00040000;
inline constexpr u32 kL1WindowBytes = 0x00010000;
inline constexpr u32 kFixedRegisterWindowCount = 44;
inline constexpr u64 kMaximumFirmwareBytes = 4ull * 1024ull * 1024ull;

inline constexpr char kWifiRamFirmwarePath[] = "mediatek/WIFI_RAM_CODE_MT7961_1.bin";
inline constexpr char kRomPatchFirmwarePath[] = "mediatek/WIFI_MT7961_patch_mcu_1_2_hdr.bin";
inline constexpr char kMt7922WifiRamFirmwarePath[] = "mediatek/WIFI_RAM_CODE_MT7922_1.bin";
inline constexpr char kMt7922RomPatchFirmwarePath[] = "mediatek/WIFI_MT7922_patch_mcu_1_1_hdr.bin";
inline constexpr char kMt7925WifiRamFirmwarePath[] = "mediatek/mt7925/WIFI_RAM_CODE_MT7925_1_1.bin";
inline constexpr char kMt7925RomPatchFirmwarePath[] = "mediatek/mt7925/WIFI_MT7925_PATCH_MCU_1_1_hdr.bin";

enum class Status : u8
{
    Ok = 0,
    InvalidArgument,
    WrongPciIdentity,
    WrongPciClass,
    WrongPciRevision,
    WrongBar,
    BarTooSmall,
    AddressOverflow,
    RegisterMisaligned,
    UnsupportedRegister,
    RegisterCrossesWindow,
    FirmwareTooSmall,
    FirmwareTooLarge,
    UnsupportedFirmwareFormat,
    FirmwareRegionCountInvalid,
    FirmwareTableOutOfBounds,
    FirmwareRegionOutOfBounds,
    FirmwareRegionInvalid,
    FirmwareRegionOverlap,
    McuEnvelopeTooSmall,
    McuLengthMismatch,
    McuFieldInvalid,
    RingKindInvalid,
    RingCountInvalid,
    RingDescriptorInvalid,
    RingByteCountOverflow,
    RingDmaAddressInvalid,
    RingSetIncomplete,
    InvalidStateTransition,
};

const char* StatusName(Status status);

struct PciIdentity
{
    u16 vendor_id;
    u16 device_id;
    u16 subsystem_vendor_id;
    u16 subsystem_device_id;
    u8 base_class;
    u8 subclass;
    u8 programming_interface;
    u8 revision_id;
    bool subsystem_known;
};

struct BarResource
{
    u64 physical_base;
    u64 extent_bytes;
    u64 mapped_bytes;
    u8 index;
    bool present;
    bool memory_space;
    bool is_64_bit;
    bool mapped_uncached;
};

enum class RegisterPath : u8
{
    Direct = 0,
    FixedMap,
    L1Remap,
};

// One hardware-decoded BAR0 window: [chip_base, chip_base + window_bytes)
// appears at [bar_offset, bar_offset + window_bytes) with no remap write.
struct FixedRegisterWindow
{
    u32 chip_base;
    u32 bar_offset;
    u32 window_bytes;
};

struct RegisterAccessPlan
{
    RegisterPath path;
    u32 bar_offset;
    u32 remap_register_offset;
    u16 remap_selector;
    u16 width_bytes;
    u64 generation; // 0 from the stateless planner; contract-stamped otherwise.
};

enum class FirmwareKind : u8
{
    RomPatch = 0,
    WifiRam,
};

struct FirmwareSummary
{
    FirmwareKind kind;
    u32 region_count;
    u32 download_region_count;
    u32 metadata_region_count;
    u32 payload_bytes;
    u32 table_offset;
    u32 metadata_bytes;
    u32 start_override_address;
    bool requires_encrypted_download;
};

enum class McuEnvelopeKind : u8
{
    Legacy = 0,
    Unified,
};

struct McuSummary
{
    McuEnvelopeKind kind;
    u16 descriptor_bytes;
    u16 payload_bytes;
    u16 command_id;
    u8 sequence;
    u8 destination;
};

enum class RingKind : u8
{
    DataTx = 0,
    McuCommandTx,
    FirmwareDownloadTx,
    DataRx,
    McuEventRx,
    McuWaRx,
    Count,
};

struct RingLayout
{
    RingKind kind;
    u64 descriptor_dma_base;
    u64 descriptor_count;
    u64 descriptor_bytes;
};

enum class ContractPhase : u8
{
    Cold = 0,
    IdentityAccepted,
    BarAccepted,
    FirmwareAccepted,
    ReadyForHardwareBringUp,
    TeardownPending,
    Failed,
};

struct ContractState
{
    ContractPhase phase;
    Status last_status;
    u64 generation; // 0 until first identity acceptance; active lifecycles are nonzero.
};

// [any context, reentrant] Exact host profile only.
Status ValidateIdentity(const PciIdentity& identity);

// [any context, reentrant] Validates BAR0 and the full mapped aperture.
Status ValidateBar(const BarResource& bar);

// [any context, reentrant] Plans a 32-bit register access without executing it.
// Resolution order matches the hardware decode: direct BAR offsets below
// kMinimumBarBytes, then the exact fixed window table, then L1 remap. A
// non-null output is cleared before every validation result.
Status PlanRegisterAccess(u32 physical_register, u32 width_bytes, RegisterAccessPlan* plan);

// [any context, reentrant] Enumerates the exact fixed window table so callers
// and tests can independently re-derive its disjointness and aperture bounds.
// A non-null output is cleared before every validation result.
Status FixedRegisterWindowAt(u32 index, FixedRegisterWindow* window);

// [any context, reentrant] Parses bounds and metadata; never uploads bytes.
// Non-null summaries are cleared before every validation result.
Status ValidateFirmwareContainer(FirmwareKind kind, const u8* bytes, u64 byte_count, FirmwareSummary* summary);

// [any context, reentrant] Validates an already-constructed command envelope.
// Non-null summaries are cleared before every validation result.
Status ValidateMcuEnvelope(McuEnvelopeKind kind, const u8* bytes, u64 byte_count, McuSummary* summary);

// [any context, reentrant] Validates one descriptor ring and returns its bytes.
Status ValidateRingLayout(const RingLayout& layout, u64* ring_bytes);

// [single owner] These calls latch Failed on validation or ordering errors.
Status ContractAcceptIdentity(ContractState* state, const PciIdentity& identity);
Status ContractAcceptBar(ContractState* state, const BarResource& bar);
Status ContractAcceptFirmwareSet(ContractState* state, const u8* patch_bytes, u64 patch_byte_count, const u8* ram_bytes,
                                 u64 ram_byte_count);
Status ContractAcceptRingSet(ContractState* state, const RingLayout* rings, u64 ring_count);

// [single owner] Register planning is only legal once the BAR is accepted and
// before teardown begins. Any planning error latches Failed: a request the
// exact map cannot express is a driver bug, not a probe to retry. Successful
// plans are stamped with the state's generation so a plan from a previous
// bring-up cannot be replayed after teardown.
Status ContractPlanRegisterAccess(ContractState* state, u32 physical_register, u32 width_bytes,
                                  RegisterAccessPlan* plan);

// [single owner] Teardown is explicit; FinishTeardown is the sole reuse path.
Status ContractBeginTeardown(ContractState* state);
Status ContractFinishTeardown(ContractState* state);

// ---------------------------------------------------------------------------
// Multi-chip preflight profiles (MT7921 / MT7922 Wi-Fi 6E / MT7925 Wi-Fi 7)
// and read-only firmware region extraction for DMA scatter-download staging.
// All live-silicon MMIO remains strictly fail-closed ([HW-GATED]).
// ---------------------------------------------------------------------------

enum class ChipProfile : u8
{
    Mt7921 = 0,
    Mt7922 = 1,
    Mt7925 = 2,
};

struct ChipProfileSpec
{
    ChipProfile profile;
    const char* name;
    u16 vendor_id;
    u16 primary_device_id;
    u16 alternate_device_id;
    u8 wfdma_version;
    u8 dma_address_bits;
    u64 minimum_bar_bytes;
    const char* rom_patch_path;
    const char* wifi_ram_path;
    bool live_mmio_authorized; // Always false ([HW-GATED]) until verified live bring-up.
};

struct FirmwareRegionDescriptor
{
    u32 file_offset;
    u32 stored_bytes;
    u32 payload_bytes;
    u32 target_address;
    u32 data_mode;
    u8 feature_flags;
    bool downloadable;
    bool override_start_address;
    bool encrypted;
};

const char* ChipProfileName(ChipProfile profile);
Status GetChipProfileSpec(ChipProfile profile, ChipProfileSpec* out_spec);

// [any context, reentrant] Validates PCI identity against a chip profile
// (MT7921 0x7961/0x0608, MT7922 0x7922/0x0616 + ITTIM 0x0B48:0x7922,
// MT7925 0x7925/0x0717). Leaves ValidateIdentity() pinned to the exact
// single-host MT7921 profile.
Status ValidateIdentityForProfile(ChipProfile profile, const PciIdentity& identity);

// [any context, reentrant] Validates BAR0 against the profile's aperture
// (1 MiB for MT7921/MT7922, 2 MiB for MT7925).
Status ValidateBarForProfile(ChipProfile profile, const BarResource& bar);

// [any context, reentrant] Validates one WFDMA ring layout against the
// profile's DMA address space (32-bit for WFDMA v2, 36-bit for MT7925 v3).
Status ValidateRingLayoutForProfile(ChipProfile profile, const RingLayout& layout, u64* ring_bytes);

// [any context, reentrant] Validates a firmware container and extracts each
// region descriptor without modifying or uploading any bytes.
Status ExtractFirmwareRegions(FirmwareKind kind, const u8* bytes, u64 byte_count, FirmwareRegionDescriptor* out_regions,
                              u32 max_regions, u32* out_count);

// [single owner] Profile-aware state machine entry points.
Status ContractAcceptIdentityForProfile(ContractState* state, ChipProfile profile, const PciIdentity& identity);
Status ContractAcceptBarForProfile(ContractState* state, ChipProfile profile, const BarResource& bar);
Status ContractAcceptRingSetForProfile(ContractState* state, ChipProfile profile, const RingLayout* rings,
                                       u64 ring_count);

// [any context, reentrant] Fail-closed hardware MMIO authorization gate.
// Returns false for every profile ([HW-GATED]) so no BAR0 writes can occur
// on unverified silicon.
bool ProfileLiveMmioAuthorized(ChipProfile profile);

} // namespace duetos::drivers::net::mt7921
