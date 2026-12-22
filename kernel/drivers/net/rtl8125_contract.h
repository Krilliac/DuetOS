#pragma once

#include "util/types.h"

namespace duetos::drivers::net::rtl8125::contract
{

inline constexpr u16 kVendorRealtek = 0x10EC;
inline constexpr u16 kDevice = 0x8125;
inline constexpr u16 kDeviceRtl8125 = 0x8125;
inline constexpr u16 kDeviceKillerE3000 = 0x3000;
inline constexpr u16 kDeviceRtl8126 = 0x8126;
inline constexpr u16 kSubsystemVendor = 0x10EC;
inline constexpr u16 kSubsystemDevice = 0x0123;
inline constexpr u8 kRevision = 0x05;
inline constexpr u64 kMinimumMmioBytes = 0x1A00;
inline constexpr u8 kInvalidBar = 0xFF;
inline constexpr u32 kRingSlots = 256;
// Descriptors one worker pass may take before it lets go of the operation gate.
inline constexpr u32 kPollBudget = 64;
inline constexpr u32 kBufferBytes = 16 * 1024 - 1;
inline constexpr u32 kBufferStrideBytes = 16 * 1024;
static_assert((kBufferStrideBytes & 0xFu) == 0 && kBufferStrideBytes >= kBufferBytes);
inline constexpr u32 kMinimumFrameBytes = 60;
inline constexpr u32 kMaximumFrameBytes = 1518;
inline constexpr u32 kEthernetFcsBytes = 4;
inline constexpr u16 kPciCommandMemorySpace = 0x0002;
inline constexpr u16 kPciCommandBusMaster = 0x0004;
inline constexpr u32 kMmioGone = 0xFFFFFFFFu;

constexpr bool MmioWordGone(u32 word)
{
    return word == kMmioGone;
}

constexpr bool PhyStatusLinkUp(u8 phy_status)
{
    return phy_status != 0xFFu && (phy_status & 0x02u) != 0;
}

constexpr bool MacIsUsable(const u8 mac[6])
{
    if (mac == nullptr || (mac[0] & 0x01u) != 0)
        return false;
    return (mac[0] | mac[1] | mac[2] | mac[3] | mac[4] | mac[5]) != 0;
}

// Values are from Linux drivers/net/ethernet/realtek/r8169_main.c. The
// v0 path uses only the generic descriptor bits shared by RTL8125.
inline constexpr u32 kDescOwn = 1u << 31;
inline constexpr u32 kDescRingEnd = 1u << 30;
inline constexpr u32 kDescFirst = 1u << 29;
inline constexpr u32 kDescLast = 1u << 28;
inline constexpr u32 kRxCrcError = 1u << 19;
inline constexpr u32 kRxRunt = 1u << 20;
inline constexpr u32 kRxFrameError = 1u << 21;

// Register map (Linux r8169_main.c / Realtek r8125/r8126 ABI).
inline constexpr u32 kRegMac0 = 0x00;
inline constexpr u32 kRegMac4 = 0x04;
inline constexpr u32 kRegMar0 = 0x08; // multicast hash, low half
inline constexpr u32 kRegMar4 = 0x0C; // multicast hash, high half
inline constexpr u32 kRegTxDescLow = 0x20;
inline constexpr u32 kRegTxDescHigh = 0x24;
inline constexpr u32 kRegChipCmd = 0x37;
inline constexpr u32 kRegImr0_8125 = 0x38;
inline constexpr u32 kRegIsr0_8125 = 0x3C;
inline constexpr u32 kRegTxConfig = 0x40;
inline constexpr u32 kRegRxConfig = 0x44;
inline constexpr u32 kRegCfg9346 = 0x50;
inline constexpr u32 kRegPhyStatus = 0x6C;
inline constexpr u32 kRegTxPoll8125 = 0x90;
inline constexpr u32 kRegRxMaxSize = 0xDA;
inline constexpr u32 kRegCpCmd = 0xE0;
inline constexpr u32 kRegRxDescLow = 0xE4;
inline constexpr u32 kRegRxDescHigh = 0xE8;

// Offset 0x90 is a 16-bit register on this family, one bit per transmit queue.
// The 0x40 of the older chips' 8-bit TxPoll register starts nothing here.
inline constexpr u16 kTxDoorbellQueue0 = 1u << 0;

// RxConfig: which frames to accept.
inline constexpr u32 kRxAcceptPhysical = 1u << 1;
inline constexpr u32 kRxAcceptMulticast = 1u << 2;
inline constexpr u32 kRxAcceptBroadcast = 1u << 3;
// RxConfig: how the chip moves them (Linux v6.12 rtl_init_rxcfg).
inline constexpr u32 kRxDmaBurstUnlimited = 7u << 8;
inline constexpr u32 kRxPauseSlot = 1u << 11;
inline constexpr u32 kRxFetchDefault = 8u << 27;
// TxConfig: unlimited DMA burst, standard interframe gap (Linux v6.12
// rtl_set_tx_config_registers).
inline constexpr u32 kTxConfigValue = (7u << 8) | (3u << 24);

// GAP: every multicast group is accepted, because the stack has no group
// membership filter to program the hash from -- revisit with e1000's MPE.
inline constexpr u32 kMulticastHashAcceptAll = 0xFFFFFFFFu;

// IMR0_8125 / ISR0_8125 interrupt bits.
inline constexpr u32 kIntrRxOk = 1u << 0;
inline constexpr u32 kIntrRxErr = 1u << 1;
inline constexpr u32 kIntrTxOk = 1u << 2;
inline constexpr u32 kIntrTxErr = 1u << 3;
inline constexpr u32 kIntrRxDescUnavail = 1u << 4;
inline constexpr u32 kIntrLinkChg = 1u << 5;
inline constexpr u32 kIntrRxFifoOver = 1u << 6;
inline constexpr u32 kIntrTxDescUnavail = 1u << 7;
inline constexpr u32 kIntrSysErr = 1u << 15;
inline constexpr u32 kIntrMaskDefault = kIntrRxOk | kIntrRxErr | kIntrTxOk | kIntrTxErr | kIntrLinkChg;

// C+ Command (0xE0) offload bits cleared so the kernel owns checksum and VLAN checks.
inline constexpr u16 kCpCmdRxChkSum = 1u << 5;
inline constexpr u16 kCpCmdRxVlan = 1u << 6;

constexpr u16 CpCmdChecksumOffloadDisabled(u16 current_cp_cmd)
{
    return static_cast<u16>(static_cast<u32>(current_cp_cmd) & ~static_cast<u32>(kCpCmdRxChkSum | kCpCmdRxVlan));
}

// 16-bit PHYstatus (0x6C) bits for RTL8125/8125BG/8125D/8126.
inline constexpr u16 kPhyFullDuplex = 0x0001u;
inline constexpr u16 kPhyLinkStatus = 0x0002u;
inline constexpr u16 kPhySpeed10 = 0x0004u;
inline constexpr u16 kPhySpeed100 = 0x0008u;
inline constexpr u16 kPhySpeed1000F = 0x0010u;
inline constexpr u16 kPhySpeed2500F = 0x0400u;
inline constexpr u16 kPhySpeed5000F = 0x1000u;

struct LinkState
{
    bool link_up = false;
    bool full_duplex = false;
    u32 speed_mbps = 0;
};

constexpr bool PhyStatus16Gone(u16 phy_status)
{
    return phy_status == 0xFFFFu;
}

constexpr LinkState DecodePhyStatus(u16 phy_status)
{
    if (PhyStatus16Gone(phy_status) || (phy_status & kPhyLinkStatus) == 0)
        return {};
    LinkState st{};
    st.link_up = true;
    st.full_duplex = (phy_status & kPhyFullDuplex) != 0;
    if ((phy_status & kPhySpeed5000F) != 0)
    {
        st.speed_mbps = 5000;
        st.full_duplex = true;
    }
    else if ((phy_status & kPhySpeed2500F) != 0)
    {
        st.speed_mbps = 2500;
        st.full_duplex = true;
    }
    else if ((phy_status & kPhySpeed1000F) != 0)
    {
        st.speed_mbps = 1000;
        st.full_duplex = true;
    }
    else if ((phy_status & kPhySpeed100) != 0)
    {
        st.speed_mbps = 100;
    }
    else if ((phy_status & kPhySpeed10) != 0)
    {
        st.speed_mbps = 10;
    }
    return st;
}

enum class ChipRevision : u8
{
    Unknown = 0,
    Rtl8125A,  // XID 0x608, 0x609
    Rtl8125B,  // XID 0x640, 0x641 (RTL8125B / RTL8125BG)
    Rtl8125BP, // XID 0x680, 0x681 (RTL8125BP)
    Rtl8125D,  // XID 0x688, 0x689 (RTL8125D)
    Rtl8126A,  // XID 0x649, 0x64A (RTL8126A 5GbE)
};

constexpr u16 ExtractTxConfigXid(u32 tx_config)
{
    if (MmioWordGone(tx_config))
        return 0xFFFFu;
    return static_cast<u16>((tx_config >> 20) & 0x0FCFu);
}

constexpr ChipRevision DecodeChipRevisionFromTxConfig(u32 tx_config)
{
    switch (ExtractTxConfigXid(tx_config))
    {
    case 0x608:
    case 0x609:
        return ChipRevision::Rtl8125A;
    case 0x640:
    case 0x641:
        return ChipRevision::Rtl8125B;
    case 0x680:
    case 0x681:
        return ChipRevision::Rtl8125BP;
    case 0x688:
    case 0x689:
        return ChipRevision::Rtl8125D;
    case 0x649:
    case 0x64A:
        return ChipRevision::Rtl8126A;
    default:
        return ChipRevision::Unknown;
    }
}

constexpr const char* ChipRevisionName(ChipRevision rev)
{
    switch (rev)
    {
    case ChipRevision::Rtl8125A:
        return "RTL8125A";
    case ChipRevision::Rtl8125B:
        return "RTL8125B/BG";
    case ChipRevision::Rtl8125BP:
        return "RTL8125BP";
    case ChipRevision::Rtl8125D:
        return "RTL8125D";
    case ChipRevision::Rtl8126A:
        return "RTL8126A";
    default:
        return "RTL8125-unknown";
    }
}

/// RxConfig for `revision`, accept bits included.
constexpr u32 RxConfigFor(ChipRevision revision)
{
    constexpr u32 kBase =
        kRxFetchDefault | kRxDmaBurstUnlimited | kRxAcceptBroadcast | kRxAcceptMulticast | kRxAcceptPhysical;
    switch (revision)
    {
    case ChipRevision::Rtl8125B:
    case ChipRevision::Rtl8126A:
        return kBase | kRxPauseSlot;
    default:
        // Linux v6.12 leaves the pause slot off on the 8125A and does not know
        // the 8125BP and 8125D, so nothing here vouches for the bit on those.
        return kBase;
    }
}

enum class InterruptMode : u8
{
    PollFallback = 0,
    Msix,
    LegacyIntx,
};

struct BarCandidate
{
    u8 index = kInvalidBar;
    u64 address = 0;
    u64 size = 0;
    bool is_io = false;
    bool is_64bit = false;
};

/// Select the RTL8125/8126 MMIO aperture. Real motherboards expose MMIO on
/// BAR2 (most RTL8125/8125B/8125BG boards) or BAR4 (some RTL8125D/8126 boards),
/// while BAR0 is normally a 256-byte I/O port window (MMIO only on synthetic/
/// emulated targets). Returns kInvalidBar if no candidate satisfies kMinimumMmioBytes.
constexpr u8 SelectMmioBar(const BarCandidate* candidates, u32 count)
{
    if (candidates == nullptr || count == 0)
        return kInvalidBar;
    constexpr u8 kOrder[3] = {2, 4, 0};
    for (u8 preferred : kOrder)
    {
        for (u32 i = 0; i < count; ++i)
        {
            const BarCandidate& c = candidates[i];
            if (c.index == preferred && !c.is_io && c.address != 0 && c.size >= kMinimumMmioBytes)
                return c.index;
        }
    }
    return kInvalidBar;
}

constexpr bool IsSupportedDeviceId(u16 device)
{
    return device == kDeviceRtl8125 || device == kDeviceKillerE3000 || device == kDeviceRtl8126;
}

constexpr bool IsSupportedHardware(u16 vendor, u16 device, u16 subsystem_vendor, u16 subsystem_device, u8 revision)
{
    return vendor == kVendorRealtek && IsSupportedDeviceId(device) && subsystem_vendor != 0xFFFFu &&
           subsystem_device != 0xFFFFu && revision != 0xFFu;
}

/// Compare live PCI config dwords against the initially probed NIC tuple.
/// Accepts any valid OEM motherboard subsystem ID (ASRock/ASUS/Gigabyte/MSI)
/// while rejecting surprise-removed devices (0xFFFFFFFF) or hot-swapped
/// subsystem identities.
constexpr bool LiveIdentityMatchesProbed(u32 live_vendor_device, u32 live_class_revision, u32 live_subsystem,
                                         u16 probed_vendor, u16 probed_device, u8 probed_revision,
                                         u16 probed_subsys_vendor, u16 probed_subsys_device, bool probed_subsys_known)
{
    const u16 live_vendor = static_cast<u16>(live_vendor_device & 0xFFFFu);
    const u16 live_device = static_cast<u16>((live_vendor_device >> 16) & 0xFFFFu);
    const u8 live_rev = static_cast<u8>(live_class_revision & 0xFFu);
    const u16 live_sub_vendor = static_cast<u16>(live_subsystem & 0xFFFFu);
    const u16 live_sub_device = static_cast<u16>((live_subsystem >> 16) & 0xFFFFu);
    if (live_vendor != probed_vendor || live_device != probed_device || live_rev != probed_revision)
        return false;
    if (!IsSupportedHardware(live_vendor, live_device, live_sub_vendor, live_sub_device, live_rev))
        return false;
    const bool live_sub_known = live_sub_vendor != 0 && live_sub_vendor != 0xFFFFu;
    if (live_sub_known != probed_subsys_known)
        return false;
    if (probed_subsys_known && (live_sub_vendor != probed_subsys_vendor || live_sub_device != probed_subsys_device))
        return false;
    return true;
}

constexpr bool IsExactHardware(u16 vendor, u16 device, u16 subsystem_vendor, u16 subsystem_device, u8 revision)
{
    return vendor == kVendorRealtek && device == kDevice && subsystem_vendor == kSubsystemVendor &&
           subsystem_device == kSubsystemDevice && revision == kRevision;
}

constexpr u16 PciPreflightCommand(u16 original)
{
    return static_cast<u16>((original | kPciCommandMemorySpace) & ~kPciCommandBusMaster);
}

constexpr bool PciPreflightReadbackValid(u16 observed)
{
    return (observed & (kPciCommandMemorySpace | kPciCommandBusMaster)) == kPciCommandMemorySpace;
}

constexpr u16 PciSafeRestoreCommand(u16 original)
{
    return static_cast<u16>(original & ~kPciCommandBusMaster);
}

constexpr bool PciSafeRestoreReadbackValid(u16 original, u16 observed)
{
    const u16 relevant = kPciCommandMemorySpace | kPciCommandBusMaster;
    return (observed & relevant) == (PciSafeRestoreCommand(original) & relevant);
}

enum class PciPreflightResult : u8
{
    ReadyForMmio,
    RestoredSafe,
    QuarantinePciOnly,
};

template <typename WriteCommand, typename ReadCommand>
constexpr bool RunPciSafeRestore(u16 original, WriteCommand write_command, ReadCommand read_command)
{
    write_command(PciSafeRestoreCommand(original));
    return PciSafeRestoreReadbackValid(original, read_command());
}

template <typename WriteCommand, typename ReadCommand>
constexpr PciPreflightResult RunPciPreflight(u16 original, WriteCommand write_command, ReadCommand read_command)
{
    write_command(PciPreflightCommand(original));
    if (PciPreflightReadbackValid(read_command()))
        return PciPreflightResult::ReadyForMmio;
    return RunPciSafeRestore(original, write_command, read_command) ? PciPreflightResult::RestoredSafe
                                                                    : PciPreflightResult::QuarantinePciOnly;
}

constexpr bool DescriptorAddressValid(u64 address, u64 aperture_bytes)
{
    return address != 0 && (address & 0xFu) == 0 && address <= 0xFFFFFFFFu && aperture_bytes != 0 &&
           address <= 0xFFFFFFFFu - aperture_bytes;
}

constexpr bool RingBaseValid(u64 address, u64 ring_bytes)
{
    return DescriptorAddressValid(address, ring_bytes) && (address & 0xFFu) == 0;
}

constexpr u16 PrepareTxLength(u64 length)
{
    if (length == 0 || length > kMaximumFrameBytes)
        return 0;
    return static_cast<u16>(length < kMinimumFrameBytes ? kMinimumFrameBytes : length);
}

constexpr u32 EncodeTx(u64 address, u16 length, bool first, bool last, bool ring_end)
{
    if (!DescriptorAddressValid(address, length) || length == 0 || length > kMaximumFrameBytes)
        return 0;
    return static_cast<u32>(length) | (first ? kDescFirst : 0u) | (last ? kDescLast : 0u) |
           (ring_end ? kDescRingEnd : 0u);
}

constexpr u32 EncodeRx(u64 address, u16 buffer_bytes, bool ring_end)
{
    if (!DescriptorAddressValid(address, buffer_bytes) || buffer_bytes == 0 || buffer_bytes > kBufferBytes)
        return 0;
    return kDescOwn | (ring_end ? kDescRingEnd : 0u) | buffer_bytes;
}

enum class RxDisposition : u8
{
    NotReady,
    Drop,
    Deliver,
};

constexpr u16 RxPayloadLength(u16 wire_length)
{
    return wire_length >= kMinimumFrameBytes + kEthernetFcsBytes ? static_cast<u16>(wire_length - kEthernetFcsBytes)
                                                                 : 0;
}

constexpr RxDisposition ValidateRx(u32 options, u16 length, u32 buffer_bytes)
{
    if ((options & kDescOwn) != 0)
        return RxDisposition::NotReady;
    if ((options & (kRxCrcError | kRxRunt | kRxFrameError)) != 0 || (options & kDescFirst) == 0 ||
        (options & kDescLast) == 0 || length < kMinimumFrameBytes || length > buffer_bytes || length > kBufferBytes)
        return RxDisposition::Drop;
    return RxDisposition::Deliver;
}

struct TxCursor
{
    u32 producer = 0;
    u32 clean = 0;
    u32 in_flight = 0;
};

constexpr bool TxPublish(TxCursor& cursor)
{
    if (cursor.in_flight >= kRingSlots - 1)
        return false;
    cursor.producer = (cursor.producer + 1) % kRingSlots;
    ++cursor.in_flight;
    return true;
}

constexpr bool TxReclaim(TxCursor& cursor, bool descriptor_done)
{
    if (!descriptor_done || cursor.in_flight == 0)
        return false;
    cursor.clean = (cursor.clean + 1) % kRingSlots;
    --cursor.in_flight;
    return true;
}

constexpr bool TxReclaimAfterCpuSync(TxCursor& cursor, bool cpu_synced, bool descriptor_done)
{
    return cpu_synced && TxReclaim(cursor, descriptor_done);
}

enum class TeardownAction : u8
{
    CloseOperations,
    JoinWorker,
    DisableDatapath,
    DisableBusMaster,
    FreeDma,
};

struct TeardownState
{
    u8 completed = 0;
};

constexpr bool TeardownProof(bool gate_closed, bool worker_joined, bool unbound, bool stopped, bool bus_master_off)
{
    return gate_closed && worker_joined && unbound && stopped && bus_master_off;
}

constexpr bool TeardownStep(TeardownState& state, TeardownAction action)
{
    const u8 expected = state.completed;
    if (static_cast<u8>(action) != expected)
        return false;
    ++state.completed;
    return true;
}

} // namespace duetos::drivers::net::rtl8125::contract
