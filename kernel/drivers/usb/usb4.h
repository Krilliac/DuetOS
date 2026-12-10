#pragma once

#include "util/types.h"

/*
 * DuetOS — USB4 / Thunderbolt Connection Manager.
 *
 * Freestanding C++23 implementation of:
 *   1. USB4 Route String encoding, validation, and topology traversal (8 bits
 *      per depth level up to depth 6, hop port bounds checking).
 *   2. Router Configuration Space and DROM (Device ROM) header/entry parser
 *      with strict CRC-8 / CRC-32 and length-bounds validation.
 *   3. Path & HopID allocation planner (`Usb4ConnMgr`) supporting bidirectional
 *      PCIe, DisplayPort, and USB3 tunnels with 20 Gbps / 40 Gbps lane
 *      bandwidth accounting and leak-free hot-unplug subtree teardown.
 */

namespace duetos::drivers::usb::usb4
{

// ---------------------------------------------------------------------------
// USB4 Topology & Connection Manager Constants
// ---------------------------------------------------------------------------
inline constexpr u32 kMaxTopologyDepth = 6u;
inline constexpr u32 kInvalidDepth = 0xFFFFFFFFu;
inline constexpr u8 kMinHopPort = 1u;
inline constexpr u8 kMaxHopPort = 63u;

inline constexpr u32 kMaxRouters = 16u;
inline constexpr u32 kMaxAdaptersPerRouter = 16u;
inline constexpr u32 kMaxPaths = 32u;

// USB4 §5.2: HopIDs 0..7 are reserved for Control/Metadata; dynamic paths use 8..63.
inline constexpr u16 kMinDynamicHopId = 8u;
inline constexpr u16 kMaxDynamicHopId = 63u;

// Standard USB4 / Thunderbolt lane bandwidth budgets (Mbps).
inline constexpr u32 kLinkBw10GbpsMbps = 10000u; // Gen2 x1
inline constexpr u32 kLinkBw20GbpsMbps = 20000u; // Gen2 x2 / Gen3 x1
inline constexpr u32 kLinkBw40GbpsMbps = 40000u; // Gen3 x2 (bonded dual-lane)

// Router Configuration Space dword layout (USB4 §8.2).
inline constexpr u32 kRouterCs0VendorDevice = 0u; // [15:0]=VendorID, [31:16]=DeviceID
inline constexpr u32 kRouterCs1AdapterInfo = 1u;  // [5:0]=UpstreamAdapter, [13:8]=MaxAdapter, [23:16]=Revision
inline constexpr u32 kRouterCs2TopologyLow = 2u;  // Route String [31:0]
inline constexpr u32 kRouterCs3TopologyHigh = 3u; // [23:0]=Route String [55:32], [27:24]=Depth
inline constexpr u32 kRouterCs4Version = 4u;      // [7:0]=USB4 Version (0x20=v1.0, 0x40=v2.0)
inline constexpr u32 kRouterCs5Flags = 5u;        // bit0=TMU enabled, bit1=Internal Host Controller
inline constexpr u32 kRouterCs6Uuid0 = 6u;        // UUID bytes [0..3]
inline constexpr u32 kRouterCs7Uuid1 = 7u;        // UUID bytes [4..7]
inline constexpr u32 kRouterCs8Uuid2 = 8u;        // UUID bytes [8..11]
inline constexpr u32 kRouterCs9Uuid3 = 9u;        // UUID bytes [12..15]
inline constexpr u32 kRouterCsMinDwords = 10u;

// DROM Binary Header & Entry Constants.
inline constexpr u32 kDromHeaderBytes = 32u;
inline constexpr u32 kDromMaxBytes = 1024u;
inline constexpr u8 kDromVersion1 = 1u;
inline constexpr u8 kDromVersion2 = 2u;
inline constexpr u32 kDromNameMaxChars = 32u;

// DROM Header capability bitmask (header bytes [28..31]).
inline constexpr u32 kDromCapGen2 = (1u << 0u);
inline constexpr u32 kDromCapGen3 = (1u << 1u);
inline constexpr u32 kDromCapDualLane = (1u << 2u);
inline constexpr u32 kDromCapPcieTunnel = (1u << 3u);
inline constexpr u32 kDromCapDpTunnel = (1u << 4u);
inline constexpr u32 kDromCapUsb3Tunnel = (1u << 5u);

// DROM Generic Entry types (when entry_header bit 7 == 1).
inline constexpr u8 kDromGenericVendorName = 0x01u;
inline constexpr u8 kDromGenericProductName = 0x02u;
inline constexpr u8 kDromGenericDpHint = 0x03u;

// ---------------------------------------------------------------------------
// Enums & Data Structures
// ---------------------------------------------------------------------------
enum class Usb4Status : u8
{
    Ok = 0,
    InvalidArg,
    InvalidRouteString,
    RouterNotFound,
    RouterAlreadyExists,
    RouterTableFull,
    ParentRouterMissing,
    InvalidAdapter,
    AdapterMismatch,
    AdapterBusy,
    LinkNotReady,
    BandwidthExceeded,
    NoFreeHopId,
    PathTableFull,
    PathNotFound,
    MalformedConfigSpace,
    DromTooSmall,
    DromTooLarge,
    DromBadVersion,
    DromBadLength,
    DromBadCrc8,
    DromBadCrc32,
    DromBadEntry,
    DromDuplicateAdapter,
};

enum class AdapterType : u8
{
    Unused = 0,
    Lane = 1,
    PcieDown = 2,
    PcieUp = 3,
    DpIn = 4,
    DpOut = 5,
    Usb3Down = 6,
    Usb3Up = 7,
};

enum class TunnelType : u8
{
    Pcie = 1,
    DisplayPort = 2,
    Usb3 = 3,
};

struct RouterConfigSpace
{
    u16 vendor_id;
    u16 device_id;
    u8 upstream_adapter;
    u8 max_adapter;
    u8 revision;
    u8 depth;
    u8 usb4_version;
    bool tmu_enabled;
    bool internal_host_controller;
    u64 route_string;
    u8 uuid[16];
};

struct DromAdapterEntry
{
    u8 adapter_num;
    AdapterType type;
    bool disabled;
    bool dual_lane_bonded;
    u8 paired_lane;
    u32 max_link_bw_mbps;
};

struct DromInfo
{
    u8 uuid[16];
    u8 drom_version;
    u16 declared_length;
    u16 vendor_id;
    u16 device_id;
    u32 capability_flags;
    u8 crc8;
    u32 crc32;
    u8 adapter_entry_count;
    DromAdapterEntry adapters[kMaxAdaptersPerRouter];
    char vendor_name[kDromNameMaxChars];
    char product_name[kDromNameMaxChars];
    u8 dp_preferred_adapter;
};

struct Usb4Adapter
{
    u8 adapter_num;
    AdapterType type;
    bool enabled;
    bool bonded_dual_lane;
    u32 link_bw_mbps;
    u32 used_down_bw_mbps;
    u32 used_up_bw_mbps;
    u64 tx_hop_bitmap;
    u64 rx_hop_bitmap;
};

struct Usb4Router
{
    bool present;
    u64 route_string;
    u32 depth;
    u16 vendor_id;
    u16 device_id;
    u8 upstream_adapter;
    u8 adapter_count;
    Usb4Adapter adapters[kMaxAdaptersPerRouter];
};

struct Usb4PathHop
{
    u64 router_route;
    u8 in_adapter;
    u8 out_adapter;
    u16 in_hop_id;
    u16 out_hop_id;
};

struct Usb4TunnelPath
{
    bool active;
    u32 path_id;
    TunnelType type;
    u64 device_route;
    u8 host_adapter;
    u8 device_adapter;
    u32 down_bw_mbps;
    u32 up_bw_mbps;
    u8 hop_count;
    Usb4PathHop down_hops[kMaxTopologyDepth + 1u];
    Usb4PathHop up_hops[kMaxTopologyDepth + 1u];
};

// ---------------------------------------------------------------------------
// Route String Helpers (8 bits/depth, up to depth 6)
// ---------------------------------------------------------------------------

/// Validate USB4 route string: bits [63:48] must be 0, non-zero hop ports
/// must lie in [1..63], and no non-zero port may follow a zero terminator.
bool RouteStringIsValid(u64 route_string);

/// Return topology depth (0..6) of a valid route string, or `kInvalidDepth`.
u32 RouteStringDepth(u64 route_string);

/// Return the hop port at `depth` (0..5), or 0 if invalid / past depth.
u8 RouteStringPortAtDepth(u64 route_string, u32 depth);

/// Append `downstream_port` (1..63) to `parent_route` (depth < 6).
bool RouteStringAppend(u64 parent_route, u8 downstream_port, u64* out_child);

/// Strip the deepest hop port to obtain the immediate parent router's route.
/// Returns false for Host Router (`0ULL`) or invalid route strings.
bool RouteStringParent(u64 route_string, u64* out_parent);

/// Return the parent downstream port leading to `route_string` (0 for host/invalid).
u8 RouteStringLeafPort(u64 route_string);

/// True iff `ancestor` is a valid topology prefix of `descendant` (inclusive).
bool RouteStringIsAncestor(u64 ancestor, u64 descendant);

/// Enumerate every router route string from Host Router (`0ULL`) down to
/// `target_route` (inclusive). `*out_hop_count` receives `depth + 1` (1..7).
bool RouteStringTraverse(u64 target_route, u64 out_hops[kMaxTopologyDepth + 1u], u32* out_hop_count);

// ---------------------------------------------------------------------------
// Router Configuration Space & DROM Parsers
// ---------------------------------------------------------------------------

/// Compute CRC-8 (polynomial 0x07, init 0x00) used by the DROM UUID header.
u8 ComputeDromCrc8(const u8* data, u32 len);

/// Compute IEEE 802.3 CRC-32 over DROM header [0..23] + payload [28..total_len-1].
u32 ComputeDromCrc32(const u8* drom_buf, u32 total_len);

/// Stamp `declared_length`, `crc8`, and `crc32` into a mutable DROM buffer.
bool FinalizeDromHeader(u8* drom_buf, u32 total_len);

/// Parse a USB4 Router Configuration Space register block (CS_0..CS_9).
Usb4Status ParseRouterConfigSpace(const u32* dwords, u32 dword_count, RouterConfigSpace* out);

/// Parse and validate a DROM binary image (CRC-8, CRC-32, length bounds,
/// adapter entries, and generic string/hint entries).
Usb4Status ParseDrom(const u8* buf, u32 len, DromInfo* out);

// ---------------------------------------------------------------------------
// USB4 Connection Manager (Router Topology + Tunnel Path / HopID Planner)
// ---------------------------------------------------------------------------
class Usb4ConnMgr
{
  public:
    void Reset();

    Usb4Status AddHostRouter(u16 vendor_id, u16 device_id);

    Usb4Status AddDeviceRouter(u64 route_string, u16 vendor_id, u16 device_id, u8 upstream_adapter,
                               u32 upstream_link_bw_mbps, bool bonded_dual_lane = false);

    Usb4Status ConfigureAdapter(u64 route_string, u8 adapter_num, AdapterType type, u32 link_bw_mbps = 0u,
                                bool bonded_dual_lane = false);

    Usb4Status CreateTunnel(TunnelType type, u64 device_route, u8 host_adapter, u8 device_adapter, u32 down_bw_mbps,
                            u32 up_bw_mbps, u32* out_path_id);

    Usb4Status TeardownTunnel(u32 path_id);

    /// Tear down all tunnels traversing `route_string` (or its descendants),
    /// release all HopIDs & bandwidth on surviving upstream routers, and remove
    /// the unplugged router subtree. Returns number of routers removed.
    u32 HotUnplugRouter(u64 route_string, u32* out_paths_torn_down = nullptr);

    const Usb4Router* FindRouter(u64 route_string) const;
    const Usb4TunnelPath* FindPath(u32 path_id) const;
    u32 ActiveRouterCount() const;
    u32 ActivePathCount() const;
    u32 TotalAllocatedHopIds() const;

  private:
    Usb4Router* FindRouterMut(u64 route_string);
    Usb4Adapter* GetAdapterMut(Usb4Router* router, u8 adapter_num);
    const Usb4Adapter* GetAdapterConst(const Usb4Router* router, u8 adapter_num) const;

    Usb4Router routers_[kMaxRouters]{};
    Usb4TunnelPath paths_[kMaxPaths]{};
    u32 next_path_id_ = 0u;
};

} // namespace duetos::drivers::usb::usb4

namespace duetos::drivers
{

/// Wave 20 Track 11 boot self-test exercising SDHCI v3/v4 + USB4 Connection Manager.
void SdhciUsb4SelfTest();

} // namespace duetos::drivers
