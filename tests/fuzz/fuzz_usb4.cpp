// DuetOS — LibFuzzer harness for the USB4 / Thunderbolt Connection Manager,
// DROM & Router Config Space Parsers, Tunnel Path / HopID Planner, and PCIe
// Native Host Interface (NHI) Enumeration / Ring / Telemetry Bridge:
//   - kernel/drivers/usb/usb4.cpp     (RouteString*, ParseRouterConfigSpace,
//                                      ParseDrom, FinalizeDromHeader, Usb4ConnMgr)
//   - kernel/drivers/usb/usb4_pci.cpp (IsUsb4NhiPciDevice, ScanPciForUsb4Nhi,
//                                      ProbeUsb4NhiFromPciDevice, InitUsb4NhiRings,
//                                      SubmitTxDescriptor, PostRxDescriptor,
//                                      PollNhiDoorbellHealth, Collect/FormatUsb4BusTelemetry)
//
// Compiled without `-I host_shim` so `sdhci_blk.h` sees `kernel/drivers/storage/block.h`;
// provides no-op `SerialWrite` and `ProbeFire` stubs for the uncalled self-test paths.

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "drivers/pci/pci.h"
#include "drivers/usb/usb4.h"
#include "drivers/usb/usb4_pci.h"

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace duetos::arch
{
void SerialWrite(const char*) {}
} // namespace duetos::arch

namespace duetos::debug
{
void ProbeFire(ProbeId, duetos::u64, duetos::u64) {}
} // namespace duetos::debug

namespace
{

using namespace duetos;
using namespace duetos::drivers::usb::usb4;
namespace pci = duetos::drivers::pci;

constexpr usize kFuzzMaxInputBytes = 8192u;

// Keep large connection-manager and controller structs off the stack.
Usb4ConnMgr g_mgr{};
Usb4NhiController g_nhis[kMaxUsb4NhiControllers]{};
Usb4NhiSyntheticHw g_nhi_hw{};
DromInfo g_drom_info{};
u8 g_drom_buf[kDromMaxBytes]{};
char g_tel_buf[128]{};

u32 ReadLe32(const u8* p) noexcept
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8u) | (static_cast<u32>(p[2]) << 16u) |
           (static_cast<u32>(p[3]) << 24u);
}

u64 ReadLe64(const u8* p) noexcept
{
    return static_cast<u64>(ReadLe32(p)) | (static_cast<u64>(ReadLe32(p + 4u)) << 32u);
}

// Byte-stream-backed NHI MMIO register ops; returns 0xFFFFFFFF once exhausted
// to exercise the driver's fail-closed device-absence guards.
struct FuzzNhiRegStream
{
    const u8* data = nullptr;
    usize len = 0u;
    usize pos = 0u;

    static u32 Read32(void* ctx, u32) noexcept
    {
        auto* s = static_cast<FuzzNhiRegStream*>(ctx);
        if (s == nullptr || (s->len - s->pos) < 4u)
        {
            return 0xFFFFFFFFu;
        }
        const u32 v = ReadLe32(s->data + s->pos);
        s->pos += 4u;
        return v;
    }

    static void Write32(void*, u32, u32) noexcept {}

    Usb4NhiRegOps MakeOps() noexcept { return Usb4NhiRegOps{this, &Read32, &Write32}; }
};

void FuzzModeDrom(const u8* buf, usize len) noexcept
{
    // Pass 1: raw bytes (exercises size checks, version checks, CRC-8 / CRC-32 reject).
    const u32 len32 = static_cast<u32>((len > 0xFFFFFFFFu) ? 0xFFFFFFFFu : len);
    (void)ParseDrom(buf, len32, &g_drom_info);

    // Pass 2: stamp valid CRC-8/CRC-32 (and valid version) so libFuzzer deeply
    // exercises adapter entries, duplicate checks, speed codes, and string copies.
    if (len >= kDromHeaderBytes && len <= kDromMaxBytes)
    {
        std::memcpy(g_drom_buf, buf, len);
        if (g_drom_buf[17] != kDromVersion1 && g_drom_buf[17] != kDromVersion2)
        {
            g_drom_buf[17] = kDromVersion2;
        }
        if (FinalizeDromHeader(g_drom_buf, len32))
        {
            (void)ParseDrom(g_drom_buf, len32, &g_drom_info);
        }
    }
}

void FuzzModeRouterCsAndRoutes(const u8* buf, usize len) noexcept
{
    u32 dwords[16] = {};
    u32 dword_count = 0u;
    usize off = 0u;
    while (dword_count < 16u && (off + 4u) <= len)
    {
        dwords[dword_count] = ReadLe32(buf + off);
        ++dword_count;
        off += 4u;
    }

    RouterConfigSpace cs{};
    (void)ParseRouterConfigSpace(dwords, dword_count, &cs);

    // Exercise every route-string helper on fuzzed 64-bit route values.
    usize roff = 0u;
    for (u32 i = 0u; i < 8u && (roff + 8u) <= len; ++i)
    {
        const u64 route = ReadLe64(buf + roff);
        const u8 port = (roff + 8u < len) ? buf[roff + 8u] : 1u;
        roff += 8u;

        (void)RouteStringIsValid(route);
        const u32 depth = RouteStringDepth(route);
        (void)RouteStringPortAtDepth(route, depth);
        (void)RouteStringLeafPort(route);

        u64 child = 0ULL;
        if (RouteStringAppend(route, port, &child))
        {
            u64 parent = 0ULL;
            (void)RouteStringParent(child, &parent);
            (void)RouteStringIsAncestor(route, child);
        }

        u64 hops[kMaxTopologyDepth + 1u] = {};
        u32 hop_count = 0u;
        (void)RouteStringTraverse(route, hops, &hop_count);
    }
}

void FuzzModeConnMgrPlanner(const u8* buf, usize len) noexcept
{
    g_mgr.Reset();
    u32 path_ids[16] = {};
    u32 path_id_count = 0u;

    usize off = 0u;
    for (u32 step = 0u; step < 32u && (off + 12u) <= len; ++step)
    {
        const u8 op = static_cast<u8>(buf[off + 0u] & 0x07u);
        const u8 a = buf[off + 1u];
        const u8 b = buf[off + 2u];
        const u8 c = buf[off + 3u];
        const u32 w1 = ReadLe32(buf + off + 4u);
        const u32 w2 = ReadLe32(buf + off + 8u);
        off += 12u;

        // Derive compact valid-shaped route strings (depth 0..3) when high bit clear,
        // or raw arbitrary 64-bit route strings when high bit set.
        const u64 route = ((c & 0x80u) != 0u) ? (static_cast<u64>(w1) | (static_cast<u64>(w2) << 32u))
                                              : (static_cast<u64>(w1) & 0x00000000003F3F3FULL);

        switch (op)
        {
        case 0u:
            (void)g_mgr.AddHostRouter(static_cast<u16>(w1 & 0xFFFFu), static_cast<u16>(w1 >> 16u));
            break;
        case 1u:
        {
            const u32 bw = (b % 4u == 0u)
                               ? kLinkBw10GbpsMbps
                               : ((b % 4u == 1u) ? kLinkBw20GbpsMbps : ((b % 4u == 2u) ? kLinkBw40GbpsMbps : w2));
            (void)g_mgr.AddDeviceRouter(route, static_cast<u16>(w2 & 0xFFFFu), static_cast<u16>(w2 >> 16u),
                                        static_cast<u8>(a & 0x1Fu), bw, (c & 1u) != 0u);
            break;
        }
        case 2u:
        {
            const auto adp_type = static_cast<AdapterType>(b % 9u);
            const u32 bw = (c & 2u) != 0u ? kLinkBw40GbpsMbps : kLinkBw20GbpsMbps;
            (void)g_mgr.ConfigureAdapter(route, static_cast<u8>(a & 0x1Fu), adp_type, bw, (c & 1u) != 0u);
            break;
        }
        case 3u:
        {
            const auto ttype = static_cast<TunnelType>((c & 0x03u) + 1u);
            const u32 down_bw = (w2 & 0xFFFFu) * 2u;
            const u32 up_bw = ((w2 >> 16u) & 0xFFFFu) * 2u;
            u32 pid = 0u;
            if (g_mgr.CreateTunnel(ttype, route, static_cast<u8>(a & 0x1Fu), static_cast<u8>(b & 0x1Fu), down_bw, up_bw,
                                   &pid) == Usb4Status::Ok &&
                path_id_count < 16u)
            {
                path_ids[path_id_count++] = pid;
            }
            break;
        }
        case 4u:
        {
            const u32 target_id = (path_id_count > 0u) ? path_ids[a % path_id_count] : w1;
            (void)g_mgr.TeardownTunnel(target_id);
            break;
        }
        case 5u:
        {
            u32 torn = 0u;
            (void)g_mgr.HotUnplugRouter(route, &torn);
            break;
        }
        case 6u:
        {
            (void)g_mgr.FindRouter(route);
            if (path_id_count > 0u)
            {
                (void)g_mgr.FindPath(path_ids[a % path_id_count]);
            }
            break;
        }
        default:
            (void)g_mgr.ActiveRouterCount();
            (void)g_mgr.ActivePathCount();
            (void)g_mgr.TotalAllocatedHopIds();
            break;
        }
    }
}

void FuzzModePciScanAndProbe(const u8* buf, usize len) noexcept
{
    pci::Device devs[8] = {};
    u32 count = 0u;
    usize off = 0u;

    while (count < 8u && (off + 28u) <= len)
    {
        const pci::DeviceAddress addr{buf[off + 0u], static_cast<u8>(buf[off + 1u] & 0x1Fu),
                                      static_cast<u8>(buf[off + 2u] & 0x07u), 0u};
        const u32 vd = ReadLe32(buf + off + 4u);
        const u32 cr = ReadLe32(buf + off + 8u);
        const u32 hdr = ReadLe32(buf + off + 12u);
        const u32 bar_lo = ReadLe32(buf + off + 16u);
        const u32 bar_hi = ReadLe32(buf + off + 20u);
        const u32 probe_lo = ReadLe32(buf + off + 24u);
        const u32 probe_hi = ((off + 32u) <= len) ? ReadLe32(buf + off + 28u) : 0xFFFFFFFFu;
        off += 28u;

        devs[count] = pci::detail::DecodeDeviceIdentity(addr, vd, cr, hdr, 0u, false);
        (void)IsUsb4NhiPciDevice(devs[count]);

        FuzzNhiRegStream stream{buf + off, len - off, 0u};
        const Usb4NhiRegOps ops = stream.MakeOps();
        const u32 slot = count % kMaxUsb4NhiControllers;
        (void)ProbeUsb4NhiFromPciDevice(devs[count], bar_lo, bar_hi, probe_lo, probe_hi, &ops, &g_nhis[slot]);
        (void)ProbeUsb4NhiFromPciDevice(devs[count], bar_lo, bar_hi, probe_lo, probe_hi, nullptr, &g_nhis[slot]);
        ++count;
    }

    Usb4NhiScanResult scan{};
    (void)ScanPciForUsb4Nhi(devs, count, &scan);
}

void FuzzModeNhiFuzzMmioRings(const u8* buf, usize len) noexcept
{
    if (len < 16u)
    {
        return;
    }

    const pci::DeviceAddress addr{0u, 13u, 2u, 0u};
    const u32 vd = (0x9A1Bu << 16u) | 0x8086u;
    const u32 cr = (static_cast<u32>(kPciClassSerialBus) << 24u) | (static_cast<u32>(kPciSubclassUsb) << 16u) |
                   (static_cast<u32>(kPciProgIfUsb4Nhi) << 8u) | 0x01u;
    const pci::Device nhi_dev = pci::detail::DecodeDeviceIdentity(addr, vd, cr, 0u, 0u, false);

    FuzzNhiRegStream stream{buf, len, 0u};
    const Usb4NhiRegOps ops = stream.MakeOps();

    ResetUsb4NhiController(&g_nhis[0]);
    if (ProbeUsb4NhiFromPciDevice(nhi_dev, 0x80000004u, 0x00000001u, 0xFFFC0004u, 0xFFFFFFFFu, &ops, &g_nhis[0]) !=
        Usb4NhiStatus::Ok)
    {
        return;
    }
    if (InitUsb4NhiRings(&g_nhis[0], 0x00100000ULL, 0x00101000ULL) != Usb4NhiStatus::Ok)
    {
        return;
    }

    for (u32 i = 0u; i < kNhiRingDepth + 2u; ++i)
    {
        const u16 tx_len = static_cast<u16>((i < len) ? (static_cast<u16>(buf[i]) * 16u) : 64u);
        (void)SubmitTxDescriptor(&g_nhis[0], 0x00102000ULL + (static_cast<u64>(i) * 4ULL), tx_len,
                                 static_cast<u8>(i & 0x0Fu), static_cast<u8>((i + 1u) & 0x0Fu));
        (void)PostRxDescriptor(&g_nhis[0], 0x00104000ULL + (static_cast<u64>(i) * 4ULL), tx_len);
        (void)PollNhiDoorbellHealth(&g_nhis[0]);
    }
}

void FuzzModeSyntheticNhiAndTelemetry(const u8* buf, usize len) noexcept
{
    if (len < 6u)
    {
        return;
    }

    const u16 max_hops = static_cast<u16>(buf[0] & 0x3Fu);
    const bool auto_comp = (buf[1] & 1u) != 0u;
    Usb4NhiSyntheticHwInit(&g_nhi_hw, max_hops, auto_comp);
    g_nhi_hw.corrupt_tx_cons = (buf[1] & 2u) != 0u;
    g_nhi_hw.drop_ring_valid = (buf[1] & 4u) != 0u;
    g_nhi_hw.device_absent = (buf[1] & 8u) != 0u;

    const pci::DeviceAddress addr{0u, 13u, 2u, 0u};
    const u32 vd = (0x9A1Bu << 16u) | 0x8086u;
    const u32 cr = (static_cast<u32>(kPciClassSerialBus) << 24u) | (static_cast<u32>(kPciSubclassUsb) << 16u) |
                   (static_cast<u32>(kPciProgIfUsb4Nhi) << 8u) | 0x01u;
    const pci::Device nhi_dev = pci::detail::DecodeDeviceIdentity(addr, vd, cr, 0u, 0u, false);
    const Usb4NhiRegOps ops = Usb4NhiMakeSyntheticRegOps(&g_nhi_hw);

    ResetUsb4NhiController(&g_nhis[0]);
    if (ProbeUsb4NhiFromPciDevice(nhi_dev, 0x80000004u, 0x00000001u, 0xFFFC0004u, 0xFFFFFFFFu, &ops, &g_nhis[0]) ==
        Usb4NhiStatus::Ok)
    {
        if (InitUsb4NhiRings(&g_nhis[0], 0x00100000ULL, 0x00101000ULL) == Usb4NhiStatus::Ok)
        {
            const u32 n_ops = static_cast<u32>((buf[2] & 0x0Fu) + 1u);
            for (u32 i = 0u; i < n_ops; ++i)
            {
                (void)SubmitTxDescriptor(&g_nhis[0], 0x00102000ULL,
                                         static_cast<u16>((static_cast<u32>(buf[3]) << 4u) | 1u), 1u, 1u);
                (void)PostRxDescriptor(&g_nhis[0], 0x00103000ULL,
                                       static_cast<u16>((static_cast<u32>(buf[4]) << 4u) | 1u));
                (void)PollNhiDoorbellHealth(&g_nhis[0]);
            }
        }
    }

    FuzzModeConnMgrPlanner(buf + 6u, len - 6u);

    Usb4BusTelemetry tel{};
    CollectUsb4BusTelemetry(g_nhis, 1u, &g_mgr, &tel);

    // Exercise Formatter across tight, boundary, and full capacities.
    const u32 caps[5] = {0u, 1u, 8u, 32u, static_cast<u32>(sizeof(g_tel_buf))};
    for (u32 ci = 0u; ci < 5u; ++ci)
    {
        (void)FormatUsb4BusTelemetry(tel, g_tel_buf, caps[ci]);
    }
}

void FuzzModeDromToConnMgr(const u8* buf, usize len) noexcept
{
    if (len < kDromHeaderBytes || len > kDromMaxBytes)
    {
        return;
    }
    std::memcpy(g_drom_buf, buf, len);
    if (g_drom_buf[17] != kDromVersion1 && g_drom_buf[17] != kDromVersion2)
    {
        g_drom_buf[17] = kDromVersion2;
    }
    const u32 len32 = static_cast<u32>(len);
    if (!FinalizeDromHeader(g_drom_buf, len32) || ParseDrom(g_drom_buf, len32, &g_drom_info) != Usb4Status::Ok)
    {
        return;
    }

    g_mgr.Reset();
    (void)g_mgr.AddHostRouter(0x8086u, 0x9A1Bu);
    (void)g_mgr.ConfigureAdapter(0ULL, 1u, AdapterType::Lane, kLinkBw40GbpsMbps, true);
    (void)g_mgr.ConfigureAdapter(0ULL, 5u, AdapterType::PcieDown);
    (void)g_mgr.ConfigureAdapter(0ULL, 6u, AdapterType::DpIn);
    (void)g_mgr.ConfigureAdapter(0ULL, 7u, AdapterType::Usb3Down);

    const u64 dev_route = 0x01ULL;
    (void)g_mgr.AddDeviceRouter(dev_route, g_drom_info.vendor_id, g_drom_info.device_id, 1u, kLinkBw40GbpsMbps, true);
    for (u8 i = 0u; i < g_drom_info.adapter_entry_count && i < kMaxAdaptersPerRouter; ++i)
    {
        const DromAdapterEntry& e = g_drom_info.adapters[i];
        if (!e.disabled)
        {
            (void)g_mgr.ConfigureAdapter(dev_route, e.adapter_num, e.type, e.max_link_bw_mbps, e.dual_lane_bonded);
        }
    }

    u32 pid = 0u;
    (void)g_mgr.CreateTunnel(TunnelType::Pcie, dev_route, 5u, 5u, 16000u, 16000u, &pid);
    (void)g_mgr.CreateTunnel(TunnelType::DisplayPort, dev_route, 6u, 6u, 12000u, 500u, &pid);
    (void)g_mgr.CreateTunnel(TunnelType::Usb3, dev_route, 7u, 7u, 5000u, 5000u, &pid);
    (void)g_mgr.HotUnplugRouter(dev_route, nullptr);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (data == nullptr || size == 0u || size > kFuzzMaxInputBytes)
    {
        return 0;
    }

    const u8 mode = static_cast<u8>(data[0] & 0x07u);
    const u8* const buf = reinterpret_cast<const u8*>(data + 1u);
    const usize len = static_cast<usize>(size - 1u);

    switch (mode)
    {
    case 0u:
        FuzzModeDrom(buf, len);
        break;
    case 1u:
        FuzzModeRouterCsAndRoutes(buf, len);
        break;
    case 2u:
        FuzzModeConnMgrPlanner(buf, len);
        break;
    case 3u:
        FuzzModePciScanAndProbe(buf, len);
        break;
    case 4u:
        FuzzModeNhiFuzzMmioRings(buf, len);
        break;
    case 5u:
        FuzzModeSyntheticNhiAndTelemetry(buf, len);
        break;
    case 6u:
        FuzzModeDromToConnMgr(buf, len);
        break;
    default:
        FuzzModeDrom(buf, len);
        FuzzModeRouterCsAndRoutes(buf, len);
        break;
    }

    return 0;
}
