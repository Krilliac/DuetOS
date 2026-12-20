#include "drivers/usb/usb4.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "drivers/storage/sdhci.h"

namespace duetos::drivers::usb::usb4
{

namespace
{

inline u16 ReadLe16(const u8* p)
{
    return static_cast<u16>(static_cast<u16>(p[0]) | (static_cast<u16>(p[1]) << 8u));
}

inline u32 ReadLe32(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8u) | (static_cast<u32>(p[2]) << 16u) |
           (static_cast<u32>(p[3]) << 24u);
}

inline void WriteLe16(u8* p, u16 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
}

inline void WriteLe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16u) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24u) & 0xFFu);
}

inline u32 MinU32(u32 a, u32 b)
{
    return (a < b) ? a : b;
}

inline u32 PopCount64(u64 v)
{
    u32 count = 0u;
    while (v != 0ULL)
    {
        v &= (v - 1ULL);
        ++count;
    }
    return count;
}

inline u32 Crc32Update(u32 crc, const u8* data, u32 len)
{
    for (u32 i = 0u; i < len; ++i)
    {
        crc ^= static_cast<u32>(data[i]);
        for (u32 bit = 0u; bit < 8u; ++bit)
        {
            const u32 mask = 0u - (crc & 1u);
            crc = (crc >> 1u) ^ (0xEDB88320u & mask);
        }
    }
    return crc;
}

bool FindFreeHopId(u64 used_mask, u16* out_hop)
{
    for (u16 hop = kMinDynamicHopId; hop <= kMaxDynamicHopId; ++hop)
    {
        const u64 bit = (1ULL << static_cast<u32>(hop));
        if ((used_mask & bit) == 0ULL)
        {
            *out_hop = hop;
            return true;
        }
    }
    return false;
}

bool HostAdapterMatchesTunnel(TunnelType tunnel, AdapterType adapter)
{
    switch (tunnel)
    {
    case TunnelType::Pcie:
        return adapter == AdapterType::PcieDown;
    case TunnelType::DisplayPort:
        return adapter == AdapterType::DpIn;
    case TunnelType::Usb3:
        return adapter == AdapterType::Usb3Down;
    }
    return false;
}

bool DeviceAdapterMatchesTunnel(TunnelType tunnel, AdapterType adapter)
{
    switch (tunnel)
    {
    case TunnelType::Pcie:
        return adapter == AdapterType::PcieUp;
    case TunnelType::DisplayPort:
        return adapter == AdapterType::DpOut;
    case TunnelType::Usb3:
        return adapter == AdapterType::Usb3Up;
    }
    return false;
}

void CopyBoundedString(char* dst, u32 dst_cap, const u8* src, u32 src_len)
{
    if (dst == nullptr || dst_cap == 0u)
    {
        return;
    }
    const u32 limit = (src_len < (dst_cap - 1u)) ? src_len : (dst_cap - 1u);
    u32 out_i = 0u;
    for (u32 i = 0u; i < limit; ++i)
    {
        if (src[i] == 0u)
        {
            break;
        }
        dst[out_i] = static_cast<char>(src[i]);
        ++out_i;
    }
    dst[out_i] = '\0';
}

} // namespace

// ---------------------------------------------------------------------------
// Route String Representation & Traversal
// ---------------------------------------------------------------------------

bool RouteStringIsValid(u64 route_string)
{
    // Depth is at most 6 (48 bits); upper 16 bits must always be 0.
    if ((route_string >> 48u) != 0ULL)
    {
        return false;
    }

    bool seen_zero = false;
    for (u32 d = 0u; d < kMaxTopologyDepth; ++d)
    {
        const u8 port = static_cast<u8>((route_string >> (d * 8u)) & 0xFFu);
        if (port == 0u)
        {
            seen_zero = true;
        }
        else
        {
            if (seen_zero || port > kMaxHopPort)
            {
                return false;
            }
        }
    }
    return true;
}

u32 RouteStringDepth(u64 route_string)
{
    if (!RouteStringIsValid(route_string))
    {
        return kInvalidDepth;
    }
    u32 depth = 0u;
    for (u32 d = 0u; d < kMaxTopologyDepth; ++d)
    {
        if (((route_string >> (d * 8u)) & 0xFFu) == 0u)
        {
            break;
        }
        ++depth;
    }
    return depth;
}

u8 RouteStringPortAtDepth(u64 route_string, u32 depth)
{
    if (!RouteStringIsValid(route_string) || depth >= kMaxTopologyDepth)
    {
        return 0u;
    }
    return static_cast<u8>((route_string >> (depth * 8u)) & 0xFFu);
}

bool RouteStringAppend(u64 parent_route, u8 downstream_port, u64* out_child)
{
    if (out_child == nullptr || downstream_port < kMinHopPort || downstream_port > kMaxHopPort)
    {
        return false;
    }
    const u32 depth = RouteStringDepth(parent_route);
    if (depth == kInvalidDepth || depth >= kMaxTopologyDepth)
    {
        return false;
    }
    *out_child = parent_route | (static_cast<u64>(downstream_port) << (depth * 8u));
    return true;
}

bool RouteStringParent(u64 route_string, u64* out_parent)
{
    if (out_parent == nullptr)
    {
        return false;
    }
    const u32 depth = RouteStringDepth(route_string);
    if (depth == kInvalidDepth || depth == 0u)
    {
        return false;
    }
    const u64 clear_mask = ~(0xFFULL << ((depth - 1u) * 8u));
    *out_parent = route_string & clear_mask;
    return true;
}

u8 RouteStringLeafPort(u64 route_string)
{
    const u32 depth = RouteStringDepth(route_string);
    if (depth == kInvalidDepth || depth == 0u)
    {
        return 0u;
    }
    return static_cast<u8>((route_string >> ((depth - 1u) * 8u)) & 0xFFu);
}

bool RouteStringIsAncestor(u64 ancestor, u64 descendant)
{
    const u32 anc_depth = RouteStringDepth(ancestor);
    const u32 desc_depth = RouteStringDepth(descendant);
    if (anc_depth == kInvalidDepth || desc_depth == kInvalidDepth || anc_depth > desc_depth)
    {
        return false;
    }
    if (anc_depth == 0u)
    {
        return true;
    }
    const u64 mask = (1ULL << (anc_depth * 8u)) - 1ULL;
    return (descendant & mask) == ancestor;
}

bool RouteStringTraverse(u64 target_route, u64 out_hops[kMaxTopologyDepth + 1u], u32* out_hop_count)
{
    if (out_hops == nullptr || out_hop_count == nullptr)
    {
        return false;
    }
    const u32 depth = RouteStringDepth(target_route);
    if (depth == kInvalidDepth)
    {
        *out_hop_count = 0u;
        return false;
    }

    u64 cur = 0ULL;
    out_hops[0] = 0ULL;
    for (u32 d = 0u; d < depth; ++d)
    {
        const u8 port = static_cast<u8>((target_route >> (d * 8u)) & 0xFFu);
        cur |= (static_cast<u64>(port) << (d * 8u));
        out_hops[d + 1u] = cur;
    }
    *out_hop_count = depth + 1u;
    return true;
}

// ---------------------------------------------------------------------------
// Router Configuration Space & DROM Parsers
// ---------------------------------------------------------------------------

u8 ComputeDromCrc8(const u8* data, u32 len)
{
    if (data == nullptr || len == 0u)
    {
        return 0u;
    }
    u8 crc = 0x00u;
    for (u32 i = 0u; i < len; ++i)
    {
        crc ^= data[i];
        for (u32 bit = 0u; bit < 8u; ++bit)
        {
            if ((crc & 0x80u) != 0u)
            {
                crc = static_cast<u8>((static_cast<u32>(crc) << 1u) ^ 0x07u);
            }
            else
            {
                crc = static_cast<u8>(static_cast<u32>(crc) << 1u);
            }
        }
    }
    return crc;
}

u32 ComputeDromCrc32(const u8* drom_buf, u32 total_len)
{
    if (drom_buf == nullptr || total_len < kDromHeaderBytes || total_len > kDromMaxBytes)
    {
        return 0u;
    }
    u32 crc = 0xFFFFFFFFu;
    crc = Crc32Update(crc, drom_buf, 24u);
    crc = Crc32Update(crc, drom_buf + 28u, total_len - 28u);
    return crc ^ 0xFFFFFFFFu;
}

bool FinalizeDromHeader(u8* drom_buf, u32 total_len)
{
    if (drom_buf == nullptr || total_len < kDromHeaderBytes || total_len > kDromMaxBytes)
    {
        return false;
    }
    drom_buf[16] = ComputeDromCrc8(drom_buf, 16u);
    WriteLe16(drom_buf + 18u, static_cast<u16>(total_len));
    const u32 crc32 = ComputeDromCrc32(drom_buf, total_len);
    WriteLe32(drom_buf + 24u, crc32);
    return true;
}

Usb4Status ParseRouterConfigSpace(const u32* dwords, u32 dword_count, RouterConfigSpace* out)
{
    if (dwords == nullptr || out == nullptr)
    {
        return Usb4Status::InvalidArg;
    }
    *out = {};
    if (dword_count < kRouterCsMinDwords)
    {
        return Usb4Status::MalformedConfigSpace;
    }
    if (dwords[kRouterCs0VendorDevice] == 0xFFFFFFFFu || dwords[kRouterCs0VendorDevice] == 0u)
    {
        return Usb4Status::MalformedConfigSpace;
    }

    const u16 vendor_id = static_cast<u16>(dwords[kRouterCs0VendorDevice] & 0xFFFFu);
    const u16 device_id = static_cast<u16>((dwords[kRouterCs0VendorDevice] >> 16u) & 0xFFFFu);
    const u8 upstream_adapter = static_cast<u8>(dwords[kRouterCs1AdapterInfo] & 0x3Fu);
    const u8 max_adapter = static_cast<u8>((dwords[kRouterCs1AdapterInfo] >> 8u) & 0x3Fu);
    const u8 revision = static_cast<u8>((dwords[kRouterCs1AdapterInfo] >> 16u) & 0xFFu);

    const u64 route_lo = static_cast<u64>(dwords[kRouterCs2TopologyLow]);
    const u64 route_hi = static_cast<u64>(dwords[kRouterCs3TopologyHigh] & 0x00FFFFFFu);
    const u64 route_string = route_lo | (route_hi << 32u);
    const u8 declared_depth = static_cast<u8>((dwords[kRouterCs3TopologyHigh] >> 24u) & 0x0Fu);

    if (!RouteStringIsValid(route_string))
    {
        return Usb4Status::InvalidRouteString;
    }
    if (static_cast<u32>(declared_depth) != RouteStringDepth(route_string))
    {
        return Usb4Status::MalformedConfigSpace;
    }
    if (max_adapter == 0u || max_adapter > kMaxHopPort)
    {
        return Usb4Status::MalformedConfigSpace;
    }
    if (declared_depth > 0u && (upstream_adapter == 0u || upstream_adapter > max_adapter))
    {
        return Usb4Status::MalformedConfigSpace;
    }

    out->vendor_id = vendor_id;
    out->device_id = device_id;
    out->upstream_adapter = upstream_adapter;
    out->max_adapter = max_adapter;
    out->revision = revision;
    out->depth = declared_depth;
    out->usb4_version = static_cast<u8>(dwords[kRouterCs4Version] & 0xFFu);
    out->tmu_enabled = (dwords[kRouterCs5Flags] & 0x1u) != 0u;
    out->internal_host_controller = (dwords[kRouterCs5Flags] & 0x2u) != 0u;
    out->route_string = route_string;

    for (u32 w = 0u; w < 4u; ++w)
    {
        WriteLe32(out->uuid + (w * 4u), dwords[kRouterCs6Uuid0 + w]);
    }
    return Usb4Status::Ok;
}

Usb4Status ParseDrom(const u8* buf, u32 len, DromInfo* out)
{
    if (buf == nullptr || out == nullptr)
    {
        return Usb4Status::InvalidArg;
    }
    *out = {};

    if (len < kDromHeaderBytes)
    {
        return Usb4Status::DromTooSmall;
    }
    if (len > kDromMaxBytes)
    {
        return Usb4Status::DromTooLarge;
    }

    const u8 version = buf[17];
    if (version != kDromVersion1 && version != kDromVersion2)
    {
        return Usb4Status::DromBadVersion;
    }

    const u16 declared_len = ReadLe16(buf + 18u);
    if (declared_len < kDromHeaderBytes || static_cast<u32>(declared_len) > len ||
        static_cast<u32>(declared_len) > kDromMaxBytes)
    {
        return Usb4Status::DromBadLength;
    }

    const u8 stored_crc8 = buf[16];
    if (stored_crc8 != ComputeDromCrc8(buf, 16u))
    {
        return Usb4Status::DromBadCrc8;
    }

    const u32 stored_crc32 = ReadLe32(buf + 24u);
    if (stored_crc32 != ComputeDromCrc32(buf, static_cast<u32>(declared_len)))
    {
        return Usb4Status::DromBadCrc32;
    }

    for (u32 i = 0u; i < 16u; ++i)
    {
        out->uuid[i] = buf[i];
    }
    out->drom_version = version;
    out->declared_length = declared_len;
    out->vendor_id = ReadLe16(buf + 20u);
    out->device_id = ReadLe16(buf + 22u);
    out->capability_flags = ReadLe32(buf + 28u);
    out->crc8 = stored_crc8;
    out->crc32 = stored_crc32;

    u32 seen_adapter_mask = 0u;
    u32 pos = kDromHeaderBytes;
    const u32 end = static_cast<u32>(declared_len);

    while (pos < end)
    {
        if (pos + 2u > end)
        {
            *out = {};
            return Usb4Status::DromBadEntry;
        }
        const u8 entry_len = buf[pos];
        const u8 entry_hdr = buf[pos + 1u];
        if (entry_len < 2u || pos + static_cast<u32>(entry_len) > end)
        {
            *out = {};
            return Usb4Status::DromBadEntry;
        }

        const bool is_generic = (entry_hdr & 0x80u) != 0u;
        if (!is_generic)
        {
            const u8 adp_num = static_cast<u8>(entry_hdr & 0x3Fu);
            const bool disabled = (entry_hdr & 0x40u) != 0u;
            if (adp_num == 0u || adp_num > kMaxAdaptersPerRouter)
            {
                *out = {};
                return Usb4Status::DromBadEntry;
            }
            const u32 adp_bit = (1u << adp_num);
            if ((seen_adapter_mask & adp_bit) != 0u)
            {
                *out = {};
                return Usb4Status::DromDuplicateAdapter;
            }
            seen_adapter_mask |= adp_bit;

            DromAdapterEntry entry{};
            entry.adapter_num = adp_num;
            entry.disabled = disabled;

            if (!disabled)
            {
                if (entry_len < 4u)
                {
                    *out = {};
                    return Usb4Status::DromBadEntry;
                }
                const u8 raw_type = buf[pos + 2u];
                if (raw_type == 0u || raw_type > static_cast<u8>(AdapterType::Usb3Up))
                {
                    *out = {};
                    return Usb4Status::DromBadEntry;
                }
                entry.type = static_cast<AdapterType>(raw_type);

                const u8 lane_caps = buf[pos + 3u];
                entry.dual_lane_bonded = (lane_caps & 0x01u) != 0u;
                const u8 speed_code = static_cast<u8>((lane_caps >> 1u) & 0x07u);
                entry.paired_lane = static_cast<u8>((lane_caps >> 4u) & 0x0Fu);
                if (speed_code == 1u)
                {
                    entry.max_link_bw_mbps = kLinkBw10GbpsMbps;
                }
                else if (speed_code == 2u)
                {
                    entry.max_link_bw_mbps = kLinkBw20GbpsMbps;
                }
                else if (speed_code == 3u)
                {
                    entry.max_link_bw_mbps = kLinkBw40GbpsMbps;
                }
                else if (speed_code == 0u)
                {
                    entry.max_link_bw_mbps = 0u;
                }
                else
                {
                    *out = {};
                    return Usb4Status::DromBadEntry;
                }
            }

            if (out->adapter_entry_count >= kMaxAdaptersPerRouter)
            {
                *out = {};
                return Usb4Status::DromBadEntry;
            }
            out->adapters[out->adapter_entry_count] = entry;
            ++out->adapter_entry_count;
        }
        else
        {
            const u8 gen_type = static_cast<u8>(entry_hdr & 0x7Fu);
            if (gen_type == kDromGenericVendorName)
            {
                if (entry_len < 3u)
                {
                    *out = {};
                    return Usb4Status::DromBadEntry;
                }
                CopyBoundedString(out->vendor_name, kDromNameMaxChars, buf + pos + 2u,
                                  static_cast<u32>(entry_len - 2u));
            }
            else if (gen_type == kDromGenericProductName)
            {
                if (entry_len < 3u)
                {
                    *out = {};
                    return Usb4Status::DromBadEntry;
                }
                CopyBoundedString(out->product_name, kDromNameMaxChars, buf + pos + 2u,
                                  static_cast<u32>(entry_len - 2u));
            }
            else if (gen_type == kDromGenericDpHint)
            {
                if (entry_len < 3u || buf[pos + 2u] == 0u || buf[pos + 2u] > kMaxAdaptersPerRouter)
                {
                    *out = {};
                    return Usb4Status::DromBadEntry;
                }
                out->dp_preferred_adapter = buf[pos + 2u];
            }
        }

        pos += static_cast<u32>(entry_len);
    }

    return Usb4Status::Ok;
}

// ---------------------------------------------------------------------------
// Usb4ConnMgr Implementation
// ---------------------------------------------------------------------------

void Usb4ConnMgr::Reset()
{
    for (u32 i = 0u; i < kMaxRouters; ++i)
    {
        routers_[i] = {};
    }
    for (u32 i = 0u; i < kMaxPaths; ++i)
    {
        paths_[i] = {};
    }
    next_path_id_ = 0u;
}

Usb4Router* Usb4ConnMgr::FindRouterMut(u64 route_string)
{
    if (!RouteStringIsValid(route_string))
    {
        return nullptr;
    }
    for (u32 i = 0u; i < kMaxRouters; ++i)
    {
        if (routers_[i].present && routers_[i].route_string == route_string)
        {
            return &routers_[i];
        }
    }
    return nullptr;
}

const Usb4Router* Usb4ConnMgr::FindRouter(u64 route_string) const
{
    if (!RouteStringIsValid(route_string))
    {
        return nullptr;
    }
    for (u32 i = 0u; i < kMaxRouters; ++i)
    {
        if (routers_[i].present && routers_[i].route_string == route_string)
        {
            return &routers_[i];
        }
    }
    return nullptr;
}

Usb4Adapter* Usb4ConnMgr::GetAdapterMut(Usb4Router* router, u8 adapter_num)
{
    if (router == nullptr || !router->present || adapter_num == 0u || adapter_num > kMaxAdaptersPerRouter)
    {
        return nullptr;
    }
    return &router->adapters[adapter_num - 1u];
}

const Usb4Adapter* Usb4ConnMgr::GetAdapterConst(const Usb4Router* router, u8 adapter_num) const
{
    if (router == nullptr || !router->present || adapter_num == 0u || adapter_num > kMaxAdaptersPerRouter)
    {
        return nullptr;
    }
    return &router->adapters[adapter_num - 1u];
}

Usb4Status Usb4ConnMgr::AddHostRouter(u16 vendor_id, u16 device_id)
{
    if (FindRouterMut(0ULL) != nullptr)
    {
        return Usb4Status::RouterAlreadyExists;
    }
    for (u32 i = 0u; i < kMaxRouters; ++i)
    {
        if (!routers_[i].present)
        {
            routers_[i] = {};
            routers_[i].present = true;
            routers_[i].route_string = 0ULL;
            routers_[i].depth = 0u;
            routers_[i].vendor_id = vendor_id;
            routers_[i].device_id = device_id;
            routers_[i].upstream_adapter = 0u;
            return Usb4Status::Ok;
        }
    }
    return Usb4Status::RouterTableFull;
}

Usb4Status Usb4ConnMgr::AddDeviceRouter(u64 route_string, u16 vendor_id, u16 device_id, u8 upstream_adapter,
                                        u32 upstream_link_bw_mbps, bool bonded_dual_lane)
{
    const u32 depth = RouteStringDepth(route_string);
    if (depth == kInvalidDepth || depth == 0u)
    {
        return Usb4Status::InvalidRouteString;
    }
    if (upstream_adapter == 0u || upstream_adapter > kMaxAdaptersPerRouter)
    {
        return Usb4Status::InvalidAdapter;
    }
    if (upstream_link_bw_mbps == 0u)
    {
        return Usb4Status::LinkNotReady;
    }
    if (FindRouterMut(route_string) != nullptr)
    {
        return Usb4Status::RouterAlreadyExists;
    }

    u64 parent_route = 0ULL;
    if (!RouteStringParent(route_string, &parent_route))
    {
        return Usb4Status::InvalidRouteString;
    }
    Usb4Router* parent = FindRouterMut(parent_route);
    if (parent == nullptr)
    {
        return Usb4Status::ParentRouterMissing;
    }

    const u8 parent_port = RouteStringLeafPort(route_string);
    if (parent->upstream_adapter != 0u && parent_port == parent->upstream_adapter)
    {
        return Usb4Status::InvalidAdapter;
    }
    const Usb4Adapter* parent_lane = GetAdapterConst(parent, parent_port);
    if (parent_lane == nullptr || !parent_lane->enabled || parent_lane->type != AdapterType::Lane ||
        parent_lane->link_bw_mbps == 0u)
    {
        return Usb4Status::LinkNotReady;
    }

    for (u32 i = 0u; i < kMaxRouters; ++i)
    {
        if (!routers_[i].present)
        {
            routers_[i] = {};
            routers_[i].present = true;
            routers_[i].route_string = route_string;
            routers_[i].depth = depth;
            routers_[i].vendor_id = vendor_id;
            routers_[i].device_id = device_id;
            routers_[i].upstream_adapter = upstream_adapter;

            Usb4Adapter* up = GetAdapterMut(&routers_[i], upstream_adapter);
            up->adapter_num = upstream_adapter;
            up->type = AdapterType::Lane;
            up->enabled = true;
            up->bonded_dual_lane = bonded_dual_lane;
            up->link_bw_mbps = upstream_link_bw_mbps;
            routers_[i].adapter_count = 1u;
            return Usb4Status::Ok;
        }
    }
    return Usb4Status::RouterTableFull;
}

Usb4Status Usb4ConnMgr::ConfigureAdapter(u64 route_string, u8 adapter_num, AdapterType type, u32 link_bw_mbps,
                                         bool bonded_dual_lane)
{
    Usb4Router* router = FindRouterMut(route_string);
    if (router == nullptr)
    {
        return Usb4Status::RouterNotFound;
    }
    if (adapter_num == 0u || adapter_num > kMaxAdaptersPerRouter || type == AdapterType::Unused)
    {
        return Usb4Status::InvalidAdapter;
    }
    if (type == AdapterType::Lane && link_bw_mbps == 0u)
    {
        return Usb4Status::LinkNotReady;
    }

    Usb4Adapter* adp = GetAdapterMut(router, adapter_num);
    if (adp->tx_hop_bitmap != 0ULL || adp->rx_hop_bitmap != 0ULL)
    {
        return Usb4Status::AdapterBusy;
    }
    if (!adp->enabled)
    {
        ++router->adapter_count;
    }
    adp->adapter_num = adapter_num;
    adp->type = type;
    adp->enabled = true;
    adp->bonded_dual_lane = bonded_dual_lane;
    adp->link_bw_mbps = (type == AdapterType::Lane) ? link_bw_mbps : 0u;
    adp->used_down_bw_mbps = 0u;
    adp->used_up_bw_mbps = 0u;
    return Usb4Status::Ok;
}

Usb4Status Usb4ConnMgr::CreateTunnel(TunnelType type, u64 device_route, u8 host_adapter, u8 device_adapter,
                                     u32 down_bw_mbps, u32 up_bw_mbps, u32* out_path_id)
{
    if (out_path_id == nullptr)
    {
        return Usb4Status::InvalidArg;
    }
    *out_path_id = 0u;

    if (device_route == 0ULL || !RouteStringIsValid(device_route))
    {
        return Usb4Status::InvalidRouteString;
    }
    if (down_bw_mbps == 0u && up_bw_mbps == 0u)
    {
        return Usb4Status::InvalidArg;
    }

    u64 hop_routes[kMaxTopologyDepth + 1u] = {};
    u32 hop_count = 0u;
    if (!RouteStringTraverse(device_route, hop_routes, &hop_count) || hop_count < 2u)
    {
        return Usb4Status::InvalidRouteString;
    }

    Usb4Router* hop_routers[kMaxTopologyDepth + 1u] = {};
    for (u32 i = 0u; i < hop_count; ++i)
    {
        hop_routers[i] = FindRouterMut(hop_routes[i]);
        if (hop_routers[i] == nullptr)
        {
            return Usb4Status::RouterNotFound;
        }
    }

    Usb4Router* host_rtr = hop_routers[0];
    Usb4Router* dev_rtr = hop_routers[hop_count - 1u];

    Usb4Adapter* host_adp = GetAdapterMut(host_rtr, host_adapter);
    Usb4Adapter* dev_adp = GetAdapterMut(dev_rtr, device_adapter);
    if (host_adp == nullptr || !host_adp->enabled || dev_adp == nullptr || !dev_adp->enabled)
    {
        return Usb4Status::InvalidAdapter;
    }
    if (!HostAdapterMatchesTunnel(type, host_adp->type) || !DeviceAdapterMatchesTunnel(type, dev_adp->type))
    {
        return Usb4Status::AdapterMismatch;
    }
    if (host_adp->rx_hop_bitmap != 0ULL || host_adp->tx_hop_bitmap != 0ULL || dev_adp->rx_hop_bitmap != 0ULL ||
        dev_adp->tx_hop_bitmap != 0ULL)
    {
        return Usb4Status::AdapterBusy;
    }

    u32 path_slot = kMaxPaths;
    for (u32 i = 0u; i < kMaxPaths; ++i)
    {
        if (!paths_[i].active)
        {
            path_slot = i;
            break;
        }
    }
    if (path_slot == kMaxPaths)
    {
        return Usb4Status::PathTableFull;
    }

    // Phase 1: Transactional pre-check for bandwidth and HopIDs along all hops.
    u16 host_in_hop = 0u;
    u16 host_out_hop = 0u;
    u16 dev_out_hop = 0u;
    u16 dev_in_hop = 0u;
    if (!FindFreeHopId(host_adp->rx_hop_bitmap, &host_in_hop) ||
        !FindFreeHopId(host_adp->tx_hop_bitmap, &host_out_hop) ||
        !FindFreeHopId(dev_adp->tx_hop_bitmap, &dev_out_hop) || !FindFreeHopId(dev_adp->rx_hop_bitmap, &dev_in_hop))
    {
        return Usb4Status::NoFreeHopId;
    }

    u16 link_down_hops[kMaxTopologyDepth] = {};
    u16 link_up_hops[kMaxTopologyDepth] = {};
    Usb4Adapter* parent_lanes[kMaxTopologyDepth] = {};
    Usb4Adapter* child_lanes[kMaxTopologyDepth] = {};
    u8 parent_ports[kMaxTopologyDepth] = {};

    const u32 link_count = hop_count - 1u;
    for (u32 i = 0u; i < link_count; ++i)
    {
        const u8 p_port = RouteStringPortAtDepth(device_route, i);
        Usb4Adapter* p_lane = GetAdapterMut(hop_routers[i], p_port);
        Usb4Adapter* c_lane = GetAdapterMut(hop_routers[i + 1u], hop_routers[i + 1u]->upstream_adapter);
        if (p_lane == nullptr || c_lane == nullptr || !p_lane->enabled || !c_lane->enabled ||
            p_lane->type != AdapterType::Lane || c_lane->type != AdapterType::Lane || p_lane->link_bw_mbps == 0u ||
            c_lane->link_bw_mbps == 0u)
        {
            return Usb4Status::LinkNotReady;
        }

        const u32 eff_bw = MinU32(p_lane->link_bw_mbps, c_lane->link_bw_mbps);
        if (down_bw_mbps > eff_bw || p_lane->used_down_bw_mbps > (eff_bw - down_bw_mbps) ||
            c_lane->used_down_bw_mbps > (eff_bw - down_bw_mbps))
        {
            return Usb4Status::BandwidthExceeded;
        }
        if (up_bw_mbps > eff_bw || p_lane->used_up_bw_mbps > (eff_bw - up_bw_mbps) ||
            c_lane->used_up_bw_mbps > (eff_bw - up_bw_mbps))
        {
            return Usb4Status::BandwidthExceeded;
        }

        if (!FindFreeHopId(p_lane->tx_hop_bitmap | c_lane->rx_hop_bitmap, &link_down_hops[i]) ||
            !FindFreeHopId(c_lane->tx_hop_bitmap | p_lane->rx_hop_bitmap, &link_up_hops[i]))
        {
            return Usb4Status::NoFreeHopId;
        }

        parent_lanes[i] = p_lane;
        child_lanes[i] = c_lane;
        parent_ports[i] = p_port;
    }

    // Phase 2: Commit path table entry, HopIDs, and link bandwidth reservations.
    Usb4TunnelPath& path = paths_[path_slot];
    path = {};
    ++next_path_id_;
    if (next_path_id_ == 0u)
    {
        next_path_id_ = 1u;
    }
    path.active = true;
    path.path_id = next_path_id_;
    path.type = type;
    path.device_route = device_route;
    path.host_adapter = host_adapter;
    path.device_adapter = device_adapter;
    path.down_bw_mbps = down_bw_mbps;
    path.up_bw_mbps = up_bw_mbps;
    path.hop_count = static_cast<u8>(hop_count);

    // Downstream path: Host (0) -> ... -> Device (hop_count - 1).
    for (u32 i = 0u; i < hop_count; ++i)
    {
        Usb4PathHop& h = path.down_hops[i];
        h.router_route = hop_routes[i];
        if (i == 0u)
        {
            h.in_adapter = host_adapter;
            h.in_hop_id = host_in_hop;
        }
        else
        {
            h.in_adapter = hop_routers[i]->upstream_adapter;
            h.in_hop_id = link_down_hops[i - 1u];
        }
        if (i + 1u == hop_count)
        {
            h.out_adapter = device_adapter;
            h.out_hop_id = dev_out_hop;
        }
        else
        {
            h.out_adapter = parent_ports[i];
            h.out_hop_id = link_down_hops[i];
        }
        GetAdapterMut(hop_routers[i], h.in_adapter)->rx_hop_bitmap |= (1ULL << static_cast<u32>(h.in_hop_id));
        GetAdapterMut(hop_routers[i], h.out_adapter)->tx_hop_bitmap |= (1ULL << static_cast<u32>(h.out_hop_id));
    }

    // Upstream path: Device (hop_count - 1) -> ... -> Host (0).
    for (u32 j = 0u; j < hop_count; ++j)
    {
        const u32 r_idx = (hop_count - 1u) - j;
        Usb4PathHop& h = path.up_hops[j];
        h.router_route = hop_routes[r_idx];
        if (j == 0u)
        {
            h.in_adapter = device_adapter;
            h.in_hop_id = dev_in_hop;
        }
        else
        {
            h.in_adapter = parent_ports[r_idx];
            h.in_hop_id = link_up_hops[r_idx];
        }
        if (j + 1u == hop_count)
        {
            h.out_adapter = host_adapter;
            h.out_hop_id = host_out_hop;
        }
        else
        {
            h.out_adapter = hop_routers[r_idx]->upstream_adapter;
            h.out_hop_id = link_up_hops[r_idx - 1u];
        }
        GetAdapterMut(hop_routers[r_idx], h.in_adapter)->rx_hop_bitmap |= (1ULL << static_cast<u32>(h.in_hop_id));
        GetAdapterMut(hop_routers[r_idx], h.out_adapter)->tx_hop_bitmap |= (1ULL << static_cast<u32>(h.out_hop_id));
    }

    for (u32 i = 0u; i < link_count; ++i)
    {
        parent_lanes[i]->used_down_bw_mbps += down_bw_mbps;
        parent_lanes[i]->used_up_bw_mbps += up_bw_mbps;
        child_lanes[i]->used_down_bw_mbps += down_bw_mbps;
        child_lanes[i]->used_up_bw_mbps += up_bw_mbps;
    }

    *out_path_id = path.path_id;
    return Usb4Status::Ok;
}

Usb4Status Usb4ConnMgr::TeardownTunnel(u32 path_id)
{
    if (path_id == 0u)
    {
        return Usb4Status::PathNotFound;
    }
    Usb4TunnelPath* target = nullptr;
    for (u32 i = 0u; i < kMaxPaths; ++i)
    {
        if (paths_[i].active && paths_[i].path_id == path_id)
        {
            target = &paths_[i];
            break;
        }
    }
    if (target == nullptr)
    {
        return Usb4Status::PathNotFound;
    }

    // Release every allocated HopID bit on both directions.
    for (u32 i = 0u; i < static_cast<u32>(target->hop_count); ++i)
    {
        const Usb4PathHop& dh = target->down_hops[i];
        Usb4Router* dr = FindRouterMut(dh.router_route);
        if (dr != nullptr)
        {
            Usb4Adapter* in_a = GetAdapterMut(dr, dh.in_adapter);
            Usb4Adapter* out_a = GetAdapterMut(dr, dh.out_adapter);
            if (in_a != nullptr && dh.in_hop_id < 64u)
            {
                in_a->rx_hop_bitmap &= ~(1ULL << static_cast<u32>(dh.in_hop_id));
            }
            if (out_a != nullptr && dh.out_hop_id < 64u)
            {
                out_a->tx_hop_bitmap &= ~(1ULL << static_cast<u32>(dh.out_hop_id));
            }
        }

        const Usb4PathHop& uh = target->up_hops[i];
        Usb4Router* ur = FindRouterMut(uh.router_route);
        if (ur != nullptr)
        {
            Usb4Adapter* in_a = GetAdapterMut(ur, uh.in_adapter);
            Usb4Adapter* out_a = GetAdapterMut(ur, uh.out_adapter);
            if (in_a != nullptr && uh.in_hop_id < 64u)
            {
                in_a->rx_hop_bitmap &= ~(1ULL << static_cast<u32>(uh.in_hop_id));
            }
            if (out_a != nullptr && uh.out_hop_id < 64u)
            {
                out_a->tx_hop_bitmap &= ~(1ULL << static_cast<u32>(uh.out_hop_id));
            }
        }
    }

    // Release bandwidth on every inter-router link along `down_hops`.
    const u32 link_count = (target->hop_count > 0u) ? static_cast<u32>(target->hop_count - 1u) : 0u;
    for (u32 i = 0u; i < link_count; ++i)
    {
        Usb4Router* p_rtr = FindRouterMut(target->down_hops[i].router_route);
        Usb4Router* c_rtr = FindRouterMut(target->down_hops[i + 1u].router_route);
        if (p_rtr != nullptr)
        {
            Usb4Adapter* p_lane = GetAdapterMut(p_rtr, target->down_hops[i].out_adapter);
            if (p_lane != nullptr)
            {
                p_lane->used_down_bw_mbps = (p_lane->used_down_bw_mbps >= target->down_bw_mbps)
                                                ? (p_lane->used_down_bw_mbps - target->down_bw_mbps)
                                                : 0u;
                p_lane->used_up_bw_mbps = (p_lane->used_up_bw_mbps >= target->up_bw_mbps)
                                              ? (p_lane->used_up_bw_mbps - target->up_bw_mbps)
                                              : 0u;
            }
        }
        if (c_rtr != nullptr)
        {
            Usb4Adapter* c_lane = GetAdapterMut(c_rtr, target->down_hops[i + 1u].in_adapter);
            if (c_lane != nullptr)
            {
                c_lane->used_down_bw_mbps = (c_lane->used_down_bw_mbps >= target->down_bw_mbps)
                                                ? (c_lane->used_down_bw_mbps - target->down_bw_mbps)
                                                : 0u;
                c_lane->used_up_bw_mbps = (c_lane->used_up_bw_mbps >= target->up_bw_mbps)
                                              ? (c_lane->used_up_bw_mbps - target->up_bw_mbps)
                                              : 0u;
            }
        }
    }

    *target = {};
    return Usb4Status::Ok;
}

u32 Usb4ConnMgr::HotUnplugRouter(u64 route_string, u32* out_paths_torn_down)
{
    if (out_paths_torn_down != nullptr)
    {
        *out_paths_torn_down = 0u;
    }
    if (route_string == 0ULL || !RouteStringIsValid(route_string) || FindRouterMut(route_string) == nullptr)
    {
        return 0u;
    }

    // 1. Tear down every active tunnel traversing this router or any descendant.
    u32 paths_torn = 0u;
    for (u32 i = 0u; i < kMaxPaths; ++i)
    {
        if (paths_[i].active && RouteStringIsAncestor(route_string, paths_[i].device_route))
        {
            if (TeardownTunnel(paths_[i].path_id) == Usb4Status::Ok)
            {
                ++paths_torn;
            }
        }
    }
    if (out_paths_torn_down != nullptr)
    {
        *out_paths_torn_down = paths_torn;
    }

    // 2. Remove the router and all descendants from the topology table.
    u32 routers_removed = 0u;
    for (u32 i = 0u; i < kMaxRouters; ++i)
    {
        if (routers_[i].present && RouteStringIsAncestor(route_string, routers_[i].route_string))
        {
            routers_[i] = {};
            ++routers_removed;
        }
    }
    return routers_removed;
}

const Usb4TunnelPath* Usb4ConnMgr::FindPath(u32 path_id) const
{
    if (path_id == 0u)
    {
        return nullptr;
    }
    for (u32 i = 0u; i < kMaxPaths; ++i)
    {
        if (paths_[i].active && paths_[i].path_id == path_id)
        {
            return &paths_[i];
        }
    }
    return nullptr;
}

u32 Usb4ConnMgr::ActiveRouterCount() const
{
    u32 n = 0u;
    for (u32 i = 0u; i < kMaxRouters; ++i)
    {
        if (routers_[i].present)
        {
            ++n;
        }
    }
    return n;
}

u32 Usb4ConnMgr::ActivePathCount() const
{
    u32 n = 0u;
    for (u32 i = 0u; i < kMaxPaths; ++i)
    {
        if (paths_[i].active)
        {
            ++n;
        }
    }
    return n;
}

u32 Usb4ConnMgr::TotalAllocatedHopIds() const
{
    u32 total = 0u;
    for (u32 r = 0u; r < kMaxRouters; ++r)
    {
        if (!routers_[r].present)
        {
            continue;
        }
        for (u32 a = 0u; a < kMaxAdaptersPerRouter; ++a)
        {
            const Usb4Adapter& adp = routers_[r].adapters[a];
            total += PopCount64(adp.tx_hop_bitmap);
            total += PopCount64(adp.rx_hop_bitmap);
        }
    }
    return total;
}

} // namespace duetos::drivers::usb::usb4

// ---------------------------------------------------------------------------
// Wave 20 Track 11 Boot Self-Test: SDHCI v3/v4 + USB4 Connection Manager
// ---------------------------------------------------------------------------
namespace duetos::drivers
{

namespace
{

#if defined(_MSC_VER) && !defined(__clang__)
#define DUETOS_SDHCI_USB4_NOINLINE __declspec(noinline)
#else
#define DUETOS_SDHCI_USB4_NOINLINE __attribute__((noinline))
#endif

void EmitPass(const char* label)
{
    arch::SerialWrite("[sdhci-usb4-selftest] PASS (");
    arch::SerialWrite(label);
    arch::SerialWrite(")\n");
}

void EmitFail(const char* label)
{
    arch::SerialWrite("[sdhci-usb4-selftest] FAIL (");
    arch::SerialWrite(label);
    arch::SerialWrite(")\n");
    KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x200Bu);
}

// Keep heavy Usb4ConnMgr out of stack frames (< 2 KiB budget).
constinit usb::usb4::Usb4ConnMgr g_selftest_usb4_mgr{};

struct SelfTestSdhciMock
{
    u32 cap0;
    u32 cap1;
    u16 host_ver;
    u32 present_state;
    u32 argument;
    u32 resp[4];
    u16 clock_ctrl;
    u16 normal_int;
    u16 error_int;
    u16 host_ctrl2;
    u8 host_ctrl1;
    u8 power_ctrl;
    bool app_cmd_pending;
    bool absent;
    // CMD6 switch status served by PIO (Buffer Data Port), echoing the
    // requested function as function group 1's result.
    u32 cmd6_arg;
    u32 data_port_reads;
    bool sending_data;
};

u8 MockRead8(void* ctx, u32 off)
{
    const auto* m = static_cast<const SelfTestSdhciMock*>(ctx);
    if (m->absent)
    {
        return 0xFFu;
    }
    if (off == storage::sdhci::reg::kHostControl1)
    {
        return m->host_ctrl1;
    }
    if (off == storage::sdhci::reg::kPowerControl)
    {
        return m->power_ctrl;
    }
    return 0u;
}

u16 MockRead16(void* ctx, u32 off)
{
    const auto* m = static_cast<const SelfTestSdhciMock*>(ctx);
    if (m->absent)
    {
        return 0xFFFFu;
    }
    switch (off)
    {
    case storage::sdhci::reg::kClockControl:
        return m->clock_ctrl;
    case storage::sdhci::reg::kNormalIntStatus:
        return m->normal_int;
    case storage::sdhci::reg::kErrorIntStatus:
        return m->error_int;
    case storage::sdhci::reg::kHostControl2:
        return m->host_ctrl2;
    case storage::sdhci::reg::kHostControllerVer:
        return m->host_ver;
    default:
        return 0u;
    }
}

u32 MockRead32(void* ctx, u32 off)
{
    auto* m = static_cast<SelfTestSdhciMock*>(ctx);
    if (m->absent)
    {
        return 0xFFFFFFFFu;
    }
    if (off == storage::sdhci::reg::kBufferDataPort)
    {
        using namespace storage::sdhci;
        if (!m->sending_data || m->data_port_reads >= kSdSwitchStatusBytes / 4u)
        {
            return 0u;
        }
        const u32 word = m->data_port_reads++;
        const u32 v = (word == kSdSwitchStatusFg1Byte / 4u)
                          ? ((m->cmd6_arg & 0x0Fu) << (8u * (kSdSwitchStatusFg1Byte % 4u)))
                          : 0u;
        if (m->data_port_reads == kSdSwitchStatusBytes / 4u)
        {
            m->sending_data = false;
            m->normal_int = static_cast<u16>(m->normal_int | normal_int::kTransferComplete);
        }
        return v;
    }
    switch (off)
    {
    case storage::sdhci::reg::kCapabilities0:
        return m->cap0;
    case storage::sdhci::reg::kCapabilities1:
        return m->cap1;
    case storage::sdhci::reg::kPresentState:
        return m->present_state;
    case storage::sdhci::reg::kResponse0:
        return m->resp[0];
    case storage::sdhci::reg::kResponse1:
        return m->resp[1];
    case storage::sdhci::reg::kResponse2:
        return m->resp[2];
    case storage::sdhci::reg::kResponse3:
        return m->resp[3];
    default:
        return 0u;
    }
}

void MockWrite8(void* ctx, u32 off, u8 val)
{
    auto* m = static_cast<SelfTestSdhciMock*>(ctx);
    if (off == storage::sdhci::reg::kHostControl1)
    {
        m->host_ctrl1 = val;
    }
    else if (off == storage::sdhci::reg::kPowerControl)
    {
        m->power_ctrl = val;
    }
}

void MockWrite16(void* ctx, u32 off, u16 val)
{
    auto* m = static_cast<SelfTestSdhciMock*>(ctx);
    using namespace storage::sdhci;
    if (off == reg::kClockControl)
    {
        m->clock_ctrl = val;
        if ((val & clock_ctrl::kIntClkEn) != 0u)
        {
            m->clock_ctrl = static_cast<u16>(m->clock_ctrl | clock_ctrl::kIntClkStable);
        }
    }
    else if (off == reg::kHostControl2)
    {
        m->host_ctrl2 = val;
    }
    else if (off == reg::kNormalIntStatus)
    {
        m->normal_int = static_cast<u16>(m->normal_int & static_cast<u16>(~val));
    }
    else if (off == reg::kErrorIntStatus)
    {
        m->error_int = static_cast<u16>(m->error_int & static_cast<u16>(~val));
    }
    else if (off == reg::kCommand)
    {
        const u8 idx = static_cast<u8>((val >> 8u) & 0x3Fu);
        m->resp[0] = 0u;
        m->resp[1] = 0u;
        m->resp[2] = 0u;
        m->resp[3] = 0u;
        if (m->app_cmd_pending)
        {
            m->app_cmd_pending = false;
            if (idx == kAcmdSdSendOpCond)
            {
                m->resp[0] = kOcrPowerUpDone | kOcrHcsCcs | kOcrS18r | kOcrVoltage3v2To3v4;
            }
            else if (idx == kAcmdSetBusWidth)
            {
                m->resp[0] = 0x00000900u;
            }
        }
        else if (idx == kCmdSendIfCond)
        {
            m->resp[0] = m->argument & 0x00000FFFu;
        }
        else if (idx == kCmdAppCmd)
        {
            m->app_cmd_pending = true;
            m->resp[0] = 0x00000020u;
        }
        else if (idx == kCmdAllSendCid)
        {
            m->resp[0] = 0x11223344u;
            m->resp[1] = 0x55667788u;
            m->resp[2] = 0x99AABBCCu;
            m->resp[3] = 0x00DDEEFFu;
        }
        else if (idx == kCmdSendRelativeAddr)
        {
            m->resp[0] = (0xBEEFu << 16u) | 0x0500u;
        }
        else if (idx == kCmdSendCsd)
        {
            // CSD v2.0 with C_SIZE = 131071 -> 134,217,728 blocks (64 GiB SDXC).
            m->resp[3] = (1u << 22u);
            m->resp[1] = (131071u << 8u);
        }
        else if (idx == kCmdSelectCard || idx == kCmdSwitchFunc)
        {
            m->resp[0] = 0x00000900u;
        }
        m->normal_int = normal_int::kCmdComplete;
        if (idx == kCmdSwitchFunc && (val & cmd_reg::kDataPresent) != 0u)
        {
            m->cmd6_arg = m->argument;
            m->data_port_reads = 0u;
            m->sending_data = true;
            m->normal_int = static_cast<u16>(m->normal_int | normal_int::kBufferReadReady);
        }
    }
}

void MockWrite32(void* ctx, u32 off, u32 val)
{
    auto* m = static_cast<SelfTestSdhciMock*>(ctx);
    if (off == storage::sdhci::reg::kArgument)
    {
        m->argument = val;
    }
}

DUETOS_SDHCI_USB4_NOINLINE bool SelfTestSdhciAbsentProbe()
{
    using namespace storage::sdhci;
    SelfTestSdhciMock mock{};
    mock.absent = true;
    const SdhciRegOps ops{&mock, &MockRead8, &MockRead16, &MockRead32, &MockWrite8, &MockWrite16, &MockWrite32};
    SdhciController ctrl{};
    return ProbeController(&ctrl, &ops) == SdhciStatus::DeviceAbsent && !ctrl.probed && !ctrl.online;
}

DUETOS_SDHCI_USB4_NOINLINE bool SelfTestSdhciInitAndAdma2()
{
    using namespace storage::sdhci;
    SelfTestSdhciMock mock{};
    mock.cap0 = (200u << cap0::kBaseClkShift) | cap0::kAdma2Support | cap0::kHighSpeedSupport | cap0::kVoltage3v3 |
                cap0::kVoltage1v8 | cap0::kSysBus64BitV4;
    mock.cap1 = cap1::kSdr50Support | cap1::kSdr104Support;
    mock.host_ver = spec_ver::kV420;
    mock.present_state = present_state::kCardInserted | present_state::kCardStateStable;

    const SdhciRegOps ops{&mock, &MockRead8, &MockRead16, &MockRead32, &MockWrite8, &MockWrite16, &MockWrite32};
    SdhciController ctrl{};
    if (ProbeController(&ctrl, &ops) != SdhciStatus::Ok)
    {
        return false;
    }
    if (!ctrl.host_caps.v4_capable || !ctrl.host_caps.supports_64bit_adma)
    {
        return false;
    }
    if (InitCard(&ctrl) != SdhciStatus::Ok)
    {
        return false;
    }
    if (ctrl.state != SdhciCardState::Ready || ctrl.card.kind != SdhciCardKind::Sdxc || ctrl.card.rca != 0xBEEFu ||
        ctrl.card.bus_width != 4u || ctrl.card.speed_mode != SdhciSpeedMode::UhsSdr104 ||
        ctrl.card.capacity_blocks_512 != 134217728ULL)
    {
        return false;
    }

    Adma2Desc64 descs[4] = {};
    u32 count = 0u;
    if (BuildAdma2Table64(0x100000000ULL, 131072ULL + 4096ULL, descs, 4u, &count) != SdhciStatus::Ok)
    {
        return false;
    }
    if (count != 3u || descs[0].length != 0u || descs[1].length != 0u || descs[2].length != 4096u ||
        (descs[2].attr & kAdma2End) == 0u || Adma2TotalBytes64(descs, count) != 135168ULL)
    {
        return false;
    }
    return true;
}

DUETOS_SDHCI_USB4_NOINLINE bool SelfTestUsb4RouteAndDrom()
{
    using namespace usb::usb4;
    u64 r1 = 0ULL;
    u64 r2 = 0ULL;
    if (!RouteStringAppend(0ULL, 1u, &r1) || !RouteStringAppend(r1, 3u, &r2) || r2 != 0x0301ULL ||
        RouteStringDepth(r2) != 2u || !RouteStringIsAncestor(r1, r2))
    {
        return false;
    }

    u8 drom[64] = {};
    for (u32 i = 0u; i < 16u; ++i)
    {
        drom[i] = static_cast<u8>(0x40u + i);
    }
    drom[17] = kDromVersion2;
    drom[20] = 0x86u;
    drom[21] = 0x80u; // Vendor 0x8086
    drom[22] = 0x34u;
    drom[23] = 0x12u; // Device 0x1234
    drom[28] = static_cast<u8>(kDromCapGen3 | kDromCapDualLane | kDromCapPcieTunnel);
    // Adapter 1: Lane 40G bonded
    drom[32] = 4u;
    drom[33] = 1u;
    drom[34] = static_cast<u8>(AdapterType::Lane);
    drom[35] = static_cast<u8>(0x01u | (3u << 1u));
    if (!FinalizeDromHeader(drom, 36u))
    {
        return false;
    }

    DromInfo parsed{};
    if (ParseDrom(drom, 36u, &parsed) != Usb4Status::Ok || parsed.vendor_id != 0x8086u ||
        parsed.adapter_entry_count != 1u || parsed.adapters[0].max_link_bw_mbps != kLinkBw40GbpsMbps)
    {
        return false;
    }
    drom[35] ^= 0xFFu;
    return ParseDrom(drom, 36u, &parsed) == Usb4Status::DromBadCrc32;
}

DUETOS_SDHCI_USB4_NOINLINE bool SelfTestUsb4ConnMgrTunnels()
{
    using namespace usb::usb4;
    Usb4ConnMgr& mgr = g_selftest_usb4_mgr;
    mgr.Reset();

    if (mgr.AddHostRouter(0x8086u, 0x9A1Bu) != Usb4Status::Ok)
    {
        return false;
    }
    if (mgr.ConfigureAdapter(0ULL, 1u, AdapterType::Lane, kLinkBw40GbpsMbps, true) != Usb4Status::Ok ||
        mgr.ConfigureAdapter(0ULL, 5u, AdapterType::PcieDown) != Usb4Status::Ok ||
        mgr.ConfigureAdapter(0ULL, 6u, AdapterType::DpIn) != Usb4Status::Ok ||
        mgr.ConfigureAdapter(0ULL, 7u, AdapterType::Usb3Down) != Usb4Status::Ok)
    {
        return false;
    }

    const u64 dev_route = 0x01ULL;
    if (mgr.AddDeviceRouter(dev_route, 0x1B21u, 0x2421u, 1u, kLinkBw40GbpsMbps, true) != Usb4Status::Ok ||
        mgr.ConfigureAdapter(dev_route, 5u, AdapterType::PcieUp) != Usb4Status::Ok ||
        mgr.ConfigureAdapter(dev_route, 6u, AdapterType::DpOut) != Usb4Status::Ok ||
        mgr.ConfigureAdapter(dev_route, 7u, AdapterType::Usb3Up) != Usb4Status::Ok)
    {
        return false;
    }

    u32 pcie_id = 0u;
    u32 dp_id = 0u;
    u32 usb3_id = 0u;
    if (mgr.CreateTunnel(TunnelType::Pcie, dev_route, 5u, 5u, 22000u, 22000u, &pcie_id) != Usb4Status::Ok ||
        mgr.CreateTunnel(TunnelType::DisplayPort, dev_route, 6u, 6u, 14000u, 500u, &dp_id) != Usb4Status::Ok)
    {
        return false;
    }
    // Overcommit: 22000 + 14000 + 8000 = 44000 > 40000 must fail cleanly.
    if (mgr.CreateTunnel(TunnelType::Usb3, dev_route, 7u, 7u, 8000u, 8000u, &usb3_id) != Usb4Status::BandwidthExceeded)
    {
        return false;
    }
    // Fit within remaining 4000 Mbps budget.
    if (mgr.CreateTunnel(TunnelType::Usb3, dev_route, 7u, 7u, 3000u, 3000u, &usb3_id) != Usb4Status::Ok)
    {
        return false;
    }

    u32 torn = 0u;
    const u32 removed = mgr.HotUnplugRouter(dev_route, &torn);
    const Usb4Router* host = mgr.FindRouter(0ULL);
    if (removed != 1u || torn != 3u || mgr.ActivePathCount() != 0u || mgr.TotalAllocatedHopIds() != 0u ||
        host == nullptr || host->adapters[0].used_down_bw_mbps != 0u || host->adapters[0].used_up_bw_mbps != 0u)
    {
        return false;
    }
    return true;
}

} // namespace

void SdhciUsb4SelfTest()
{
    bool all_ok = true;

    if (SelfTestSdhciAbsentProbe())
    {
        EmitPass("sdhci-absent-probe");
    }
    else
    {
        EmitFail("sdhci-absent-probe");
        all_ok = false;
    }

    if (SelfTestSdhciInitAndAdma2())
    {
        EmitPass("sdhci-init-csd-adma2");
    }
    else
    {
        EmitFail("sdhci-init-csd-adma2");
        all_ok = false;
    }

    if (SelfTestUsb4RouteAndDrom())
    {
        EmitPass("usb4-route-drom");
    }
    else
    {
        EmitFail("usb4-route-drom");
        all_ok = false;
    }

    if (SelfTestUsb4ConnMgrTunnels())
    {
        EmitPass("usb4-tunnels-hotunplug");
    }
    else
    {
        EmitFail("usb4-tunnels-hotunplug");
        all_ok = false;
    }

    if (all_ok)
    {
        EmitPass("all");
    }
    else
    {
        EmitFail("summary");
    }
}

} // namespace duetos::drivers
