/*
 * DuetOS — Multi-monitor display connector & hotplug (HPD) topology manager.
 */

#include "drivers/gpu/display_connector.h"

#ifndef DUETOS_HOST_TEST
#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#endif

namespace duetos::drivers::gpu
{

namespace
{

constexpr u8 kEdidMagic[8] = {0x00u, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0x00u};

DisplayTopologyManager g_global_topology{};
bool g_global_topology_init = false;

void CopyNameBounded(char dst[16], const char* src)
{
    u32 i = 0u;
    if (src != nullptr)
    {
        for (; i < 15u && src[i] != '\0'; ++i)
            dst[i] = src[i];
    }
    dst[i] = '\0';
}

u8 ConnectorPriority(DisplayConnectorKind kind)
{
    switch (kind)
    {
    case DisplayConnectorKind::Edp:
        return 4u;
    case DisplayConnectorKind::DisplayPort:
        return 3u;
    case DisplayConnectorKind::Hdmi:
        return 2u;
    case DisplayConnectorKind::Virtual:
        return 1u;
    case DisplayConnectorKind::None:
        break;
    }
    return 0u;
}

bool EdidHeaderAndChecksumValid(const u8* data, u32 len)
{
    if (data == nullptr || len < kEdidBaseBlockBytes)
        return false;
    for (u32 i = 0u; i < 8u; ++i)
    {
        if (data[i] != kEdidMagic[i])
            return false;
    }
    u32 sum = 0u;
    for (u32 i = 0u; i < kEdidBaseBlockBytes; ++i)
        sum += data[i];
    return (sum & 0xFFu) == 0u;
}

bool DecodeRawDtd(const u8* d, EdidDtd* out)
{
    if (d == nullptr || out == nullptr)
        return false;
    const u16 pclk_10khz = static_cast<u16>(static_cast<u32>(d[0]) | (static_cast<u32>(d[1]) << 8u));
    if (pclk_10khz == 0u)
        return false;

    const u16 h_active = static_cast<u16>(static_cast<u32>(d[2]) | ((static_cast<u32>(d[4]) & 0xF0u) << 4u));
    const u16 h_blank = static_cast<u16>(static_cast<u32>(d[3]) | ((static_cast<u32>(d[4]) & 0x0Fu) << 8u));
    const u16 v_active = static_cast<u16>(static_cast<u32>(d[5]) | ((static_cast<u32>(d[7]) & 0xF0u) << 4u));
    const u16 v_blank = static_cast<u16>(static_cast<u32>(d[6]) | ((static_cast<u32>(d[7]) & 0x0Fu) << 8u));
    const u16 h_so = static_cast<u16>(static_cast<u32>(d[8]) | ((static_cast<u32>(d[11]) & 0xC0u) << 2u));
    const u16 h_sp = static_cast<u16>(static_cast<u32>(d[9]) | ((static_cast<u32>(d[11]) & 0x30u) << 4u));
    const u16 v_so =
        static_cast<u16>(((static_cast<u32>(d[10]) >> 4u) & 0x0Fu) | ((static_cast<u32>(d[11]) & 0x0Cu) << 2u));
    const u16 v_sp = static_cast<u16>((static_cast<u32>(d[10]) & 0x0Fu) | ((static_cast<u32>(d[11]) & 0x03u) << 4u));

    if (h_active == 0u || h_blank == 0u || v_active == 0u || v_blank == 0u || h_sp == 0u || v_sp == 0u)
        return false;

    const u32 pclk_khz = static_cast<u32>(pclk_10khz) * 10u;
    const u64 h_total = static_cast<u64>(h_active) + static_cast<u64>(h_blank);
    const u64 v_total = static_cast<u64>(v_active) + static_cast<u64>(v_blank);
    const u64 denom = h_total * v_total;
    if (denom == 0ull)
        return false;

    EdidDtd t{};
    t.pixel_clock_khz = pclk_khz;
    t.h_active = h_active;
    t.h_blanking = h_blank;
    t.v_active = v_active;
    t.v_blanking = v_blank;
    t.h_sync_offset = h_so;
    t.h_sync_pulse = h_sp;
    t.v_sync_offset = v_so;
    t.v_sync_pulse = v_sp;
    const u32 flags17 = static_cast<u32>(d[17]);
    t.interlaced = (flags17 & 0x80u) != 0u;
    t.sync_type = static_cast<u8>((flags17 >> 3u) & 0x03u);
    if (t.sync_type == 3u)
    {
        t.v_sync_positive = (flags17 & 0x04u) != 0u;
        t.h_sync_positive = (flags17 & 0x02u) != 0u;
    }
    const u64 refresh_mhz = (static_cast<u64>(pclk_khz) * 1000000ull) / denom;
    t.refresh_mhz = static_cast<u32>(refresh_mhz);
    *out = t;
    return true;
}

u16 StandardTimingHeightForAspect(u16 width, u8 aspect_bits)
{
    switch (static_cast<u32>(aspect_bits) & 0x3u)
    {
    case 0u:
        return static_cast<u16>((static_cast<u32>(width) * 10u) / 16u);
    case 1u:
        return static_cast<u16>((static_cast<u32>(width) * 3u) / 4u);
    case 2u:
        return static_cast<u16>((static_cast<u32>(width) * 4u) / 5u);
    case 3u:
        return static_cast<u16>((static_cast<u32>(width) * 9u) / 16u);
    default:
        return 0u;
    }
}

bool ConnectorIsConnected(const DisplayTopologyManager& mgr, u32 idx)
{
    return idx < kDisplayMaxConnectors && mgr.connectors[idx].registered &&
           mgr.connectors[idx].state == DisplayConnectionState::Connected;
}

u32 SelectBestPrimary(const DisplayTopologyManager& mgr)
{
    u32 best_idx = kDisplayInvalidConnector;
    u8 best_prio = 0u;
    for (u32 i = 0u; i < kDisplayMaxConnectors; ++i)
    {
        if (!ConnectorIsConnected(mgr, i))
            continue;
        const u8 prio = ConnectorPriority(mgr.connectors[i].kind);
        if (best_idx == kDisplayInvalidConnector || prio > best_prio)
        {
            best_idx = i;
            best_prio = prio;
        }
    }
    return best_idx;
}

void RecomputeLayout(DisplayTopologyManager* mgr)
{
    if (mgr == nullptr)
        return;

    for (u32 i = 0u; i < kDisplayMaxConnectors; ++i)
        mgr->connectors[i].layout = DisplayConnectorRect{};

    if (!ConnectorIsConnected(*mgr, mgr->primary_index))
    {
        const u32 old_primary = mgr->primary_index;
        const u32 next_primary = SelectBestPrimary(*mgr);
        mgr->primary_index = next_primary;
        if (old_primary != kDisplayInvalidConnector && next_primary != kDisplayInvalidConnector &&
            next_primary != old_primary)
        {
            ++mgr->failover_count;
        }
    }

    mgr->virtual_width = 0u;
    mgr->virtual_height = 0u;
    if (mgr->primary_index == kDisplayInvalidConnector)
        return;

    // Build ordered list with primary first, then remaining connected heads.
    u32 order[kDisplayMaxConnectors]{};
    u32 count = 0u;
    order[count++] = mgr->primary_index;
    for (u32 i = 0u; i < kDisplayMaxConnectors; ++i)
    {
        if (i != mgr->primary_index && ConnectorIsConnected(*mgr, i))
            order[count++] = i;
    }

    if (mgr->layout_mode == DisplayLayoutMode::SinglePrimary)
    {
        DisplayConnector& p = mgr->connectors[mgr->primary_index];
        const u32 w = p.active_mode.valid ? p.active_mode.width : kDisplayFallbackWidth;
        const u32 h = p.active_mode.valid ? p.active_mode.height : kDisplayFallbackHeight;
        p.layout = {0, 0, w, h, true};
        mgr->virtual_width = w;
        mgr->virtual_height = h;
        return;
    }

    if (mgr->layout_mode == DisplayLayoutMode::Mirror)
    {
        u32 common_w = 0xFFFFFFFFu;
        u32 common_h = 0xFFFFFFFFu;
        for (u32 n = 0u; n < count; ++n)
        {
            const DisplayConnector& c = mgr->connectors[order[n]];
            const u32 w = c.active_mode.valid ? c.active_mode.width : kDisplayFallbackWidth;
            const u32 h = c.active_mode.valid ? c.active_mode.height : kDisplayFallbackHeight;
            if (w < common_w)
                common_w = w;
            if (h < common_h)
                common_h = h;
        }
        for (u32 n = 0u; n < count; ++n)
            mgr->connectors[order[n]].layout = {0, 0, common_w, common_h, true};
        mgr->virtual_width = common_w;
        mgr->virtual_height = common_h;
        return;
    }

    i32 cursor_x = 0;
    i32 cursor_y = 0;
    u32 max_x = 0u;
    u32 max_y = 0u;
    for (u32 n = 0u; n < count; ++n)
    {
        DisplayConnector& c = mgr->connectors[order[n]];
        const u32 w = c.active_mode.valid ? c.active_mode.width : kDisplayFallbackWidth;
        const u32 h = c.active_mode.valid ? c.active_mode.height : kDisplayFallbackHeight;
        c.layout = {cursor_x, cursor_y, w, h, true};

        const u32 right = static_cast<u32>(cursor_x) + w;
        const u32 bottom = static_cast<u32>(cursor_y) + h;
        if (right > max_x)
            max_x = right;
        if (bottom > max_y)
            max_y = bottom;

        if (mgr->layout_mode == DisplayLayoutMode::ExtendHorizontal)
            cursor_x += static_cast<i32>(w);
        else
            cursor_y += static_cast<i32>(h);
    }
    mgr->virtual_width = max_x;
    mgr->virtual_height = max_y;
}

} // namespace

const char* DisplayConnectorKindName(DisplayConnectorKind kind)
{
    switch (kind)
    {
    case DisplayConnectorKind::Edp:
        return "eDP";
    case DisplayConnectorKind::DisplayPort:
        return "DP";
    case DisplayConnectorKind::Hdmi:
        return "HDMI";
    case DisplayConnectorKind::Virtual:
        return "Virtual";
    case DisplayConnectorKind::None:
        break;
    }
    return "None";
}

EdidDtd DisplaySynthesizeCvtRbTiming(u16 width, u16 height, u32 refresh_mhz)
{
    EdidDtd t{};
    if (width == 0u || height == 0u || refresh_mhz == 0u)
        return t;

    // VESA CVT 1.2 Reduced Blanking v1 integer approximation:
    //   HBlank = 160 px (HFP = 48, HSync = 32, HBP = 80)
    //   VBlank >= ceil(460 us / h_period), minimum 14 lines (VFP = 3, VSync = 5, VBP >= 6).
    constexpr u16 kRbHBlank = 160u;
    constexpr u16 kRbHFrontPorch = 48u;
    constexpr u16 kRbHSync = 32u;
    constexpr u16 kRbVFrontPorch = 3u;
    constexpr u16 kRbVSync = 5u;

    const u64 frame_us = 1000000000ull / static_cast<u64>(refresh_mhz);
    const u64 active_us = (frame_us > 460ull) ? (frame_us - 460ull) : 1ull;
    u64 v_blank = (460ull * static_cast<u64>(height) + active_us - 1ull) / active_us;
    if (v_blank < 14ull)
        v_blank = 14ull;
    if (v_blank > 0x0FFFull)
        v_blank = 0x0FFFull;

    const u64 h_total = static_cast<u64>(width) + static_cast<u64>(kRbHBlank);
    const u64 v_total = static_cast<u64>(height) + v_blank;
    // Pixel clock in kHz, rounded to 250 kHz CVT step.
    const u64 raw_khz = (h_total * v_total * static_cast<u64>(refresh_mhz)) / 1000000ull;
    const u64 step_khz = ((raw_khz + 125ull) / 250ull) * 250ull;
    const u32 pclk_khz = (step_khz > 0ull) ? static_cast<u32>(step_khz) : 25000u;

    t.pixel_clock_khz = pclk_khz;
    t.h_active = width;
    t.h_blanking = kRbHBlank;
    t.v_active = height;
    t.v_blanking = static_cast<u16>(v_blank);
    t.h_sync_offset = kRbHFrontPorch;
    t.h_sync_pulse = kRbHSync;
    t.v_sync_offset = kRbVFrontPorch;
    t.v_sync_pulse = kRbVSync;
    t.interlaced = false;
    t.sync_type = 3u;
    t.h_sync_positive = true;
    t.v_sync_positive = false;
    t.refresh_mhz = static_cast<u32>((static_cast<u64>(pclk_khz) * 1000000ull) / (h_total * v_total));
    return t;
}

DisplayConnectorTiming DisplaySelectModeFromEdidBytes(const u8* edid_bytes, u32 edid_len, u16 fallback_w,
                                                      u16 fallback_h, u32 fallback_refresh_mhz)
{
    DisplayConnectorTiming out{};
    if (EdidHeaderAndChecksumValid(edid_bytes, edid_len))
    {
        // 1. Prefer the first valid Detailed Timing Descriptor (bytes 54..125).
        for (u32 slot = 0u; slot < kEdidDtdCount; ++slot)
        {
            EdidDtd dtd{};
            if (DecodeRawDtd(edid_bytes + 54u + slot * kEdidDtdBytes, &dtd) && !dtd.interlaced)
            {
                out.valid = true;
                out.width = dtd.h_active;
                out.height = dtd.v_active;
                out.refresh_mhz = dtd.refresh_mhz;
                out.source = DisplayModeSource::EdidPreferredDtd;
                out.dtd = dtd;
                return out;
            }
        }

        // 2. Fall back to highest-area Standard Timing slot (bytes 38..53).
        u16 best_w = 0u;
        u16 best_h = 0u;
        u32 best_refresh_mhz = 60000u;
        u64 best_area = 0ull;
        for (u32 slot = 0u; slot < kEdidStandardTimingSlots; ++slot)
        {
            const u8 b0 = edid_bytes[38u + slot * 2u];
            const u8 b1 = edid_bytes[38u + slot * 2u + 1u];
            if ((b0 == 0x01u && b1 == 0x01u) || (b0 == 0x00u && b1 == 0x00u))
                continue;
            const u16 w = static_cast<u16>((static_cast<u32>(b0) + 31u) * 8u);
            const u8 aspect = static_cast<u8>((static_cast<u32>(b1) >> 6u) & 0x03u);
            const u16 h = StandardTimingHeightForAspect(w, aspect);
            const u32 hz = (static_cast<u32>(b1) & 0x3Fu) + 60u;
            const u64 area = static_cast<u64>(w) * static_cast<u64>(h);
            if (area > best_area)
            {
                best_area = area;
                best_w = w;
                best_h = h;
                best_refresh_mhz = hz * 1000u;
            }
        }
        if (best_w > 0u && best_h > 0u)
        {
            out.valid = true;
            out.width = best_w;
            out.height = best_h;
            out.refresh_mhz = best_refresh_mhz;
            out.source = DisplayModeSource::EdidStandardTiming;
            out.dtd = DisplaySynthesizeCvtRbTiming(best_w, best_h, best_refresh_mhz);
            return out;
        }

        // 3. Fall back to Established Timings (bytes 35..36).
        struct EstMode
        {
            u8 byte_idx;
            u8 bit;
            u16 w;
            u16 h;
            u32 refresh_mhz;
        };
        static constexpr EstMode kEstModes[] = {
            {36u, 0u, 1280u, 1024u, 75000u},
            {36u, 3u, 1024u, 768u, 60000u},
            {35u, 0u, 800u, 600u, 60000u},
            {35u, 5u, 640u, 480u, 60000u},
        };
        for (const EstMode& m : kEstModes)
        {
            if ((static_cast<u32>(edid_bytes[m.byte_idx]) & (1u << static_cast<u32>(m.bit))) != 0u)
            {
                out.valid = true;
                out.width = m.w;
                out.height = m.h;
                out.refresh_mhz = m.refresh_mhz;
                out.source = DisplayModeSource::EdidEstablishedTiming;
                out.dtd = DisplaySynthesizeCvtRbTiming(m.w, m.h, m.refresh_mhz);
                return out;
            }
        }
    }

    // 4. Missing/corrupt EDID -> deterministic CVT-RBv1 fallback.
    out.valid = true;
    out.width = (fallback_w > 0u) ? fallback_w : kDisplayFallbackWidth;
    out.height = (fallback_h > 0u) ? fallback_h : kDisplayFallbackHeight;
    out.refresh_mhz = (fallback_refresh_mhz > 0u) ? fallback_refresh_mhz : kDisplayFallbackRefreshMhz;
    out.source = DisplayModeSource::FallbackCvt;
    out.dtd = DisplaySynthesizeCvtRbTiming(out.width, out.height, out.refresh_mhz);
    return out;
}

DisplayConnectorTiming DisplaySelectModeFromEdidBlock(const EdidBaseBlock& blk, u16 fallback_w, u16 fallback_h,
                                                      u32 fallback_refresh_mhz)
{
    DisplayConnectorTiming out{};
    if (blk.header_valid && blk.checksum_valid)
    {
        for (u32 i = 0u; i < kEdidDtdCount; ++i)
        {
            if (blk.descriptors[i].kind == EdidDescriptorKind::Dtd && !blk.descriptors[i].dtd.interlaced &&
                blk.descriptors[i].dtd.h_active > 0u && blk.descriptors[i].dtd.v_active > 0u &&
                blk.descriptors[i].dtd.pixel_clock_khz > 0u)
            {
                out.valid = true;
                out.width = blk.descriptors[i].dtd.h_active;
                out.height = blk.descriptors[i].dtd.v_active;
                out.refresh_mhz = blk.descriptors[i].dtd.refresh_mhz;
                out.source = DisplayModeSource::EdidPreferredDtd;
                out.dtd = blk.descriptors[i].dtd;
                return out;
            }
        }
        u64 best_area = 0ull;
        u16 best_w = 0u;
        u16 best_h = 0u;
        u32 best_hz = 60u;
        for (u32 i = 0u; i < kEdidStandardTimingSlots; ++i)
        {
            const EdidStandardTiming& st = blk.standard_timings[i];
            const u64 area = static_cast<u64>(st.width) * static_cast<u64>(st.height);
            if (area > best_area)
            {
                best_area = area;
                best_w = st.width;
                best_h = st.height;
                best_hz = st.refresh_hz;
            }
        }
        if (best_w > 0u && best_h > 0u)
        {
            out.valid = true;
            out.width = best_w;
            out.height = best_h;
            out.refresh_mhz = best_hz * 1000u;
            out.source = DisplayModeSource::EdidStandardTiming;
            out.dtd = DisplaySynthesizeCvtRbTiming(best_w, best_h, out.refresh_mhz);
            return out;
        }
    }

    out.valid = true;
    out.width = (fallback_w > 0u) ? fallback_w : kDisplayFallbackWidth;
    out.height = (fallback_h > 0u) ? fallback_h : kDisplayFallbackHeight;
    out.refresh_mhz = (fallback_refresh_mhz > 0u) ? fallback_refresh_mhz : kDisplayFallbackRefreshMhz;
    out.source = DisplayModeSource::FallbackCvt;
    out.dtd = DisplaySynthesizeCvtRbTiming(out.width, out.height, out.refresh_mhz);
    return out;
}

void DisplayTopologyInit(DisplayTopologyManager* mgr, u32 debounce_ms)
{
    if (mgr == nullptr)
        return;
    *mgr = DisplayTopologyManager{};
    mgr->debounce_ms = debounce_ms;
}

u32 DisplayTopologyRegisterConnector(DisplayTopologyManager* mgr, DisplayConnectorKind kind, u8 ddi_port,
                                     const char* name)
{
    if (mgr == nullptr || kind == DisplayConnectorKind::None)
        return kDisplayInvalidConnector;

    for (u32 i = 0u; i < kDisplayMaxConnectors; ++i)
    {
        if (!mgr->connectors[i].registered)
        {
            DisplayConnector& c = mgr->connectors[i];
            c = DisplayConnector{};
            c.registered = true;
            c.id = i;
            c.kind = kind;
            c.ddi_port = ddi_port;
            c.state = DisplayConnectionState::Disconnected;
            CopyNameBounded(c.name, (name != nullptr && name[0] != '\0') ? name : DisplayConnectorKindName(kind));
            c.preferred_mode = DisplaySelectModeFromEdidBytes(nullptr, 0u);
            c.active_mode = c.preferred_mode;
            ++mgr->generation;
            return i;
        }
    }
    return kDisplayInvalidConnector;
}

bool DisplayTopologyNotifyHpd(DisplayTopologyManager* mgr, u32 connector_idx, bool asserted, u64 now_ms)
{
    if (mgr == nullptr || connector_idx >= kDisplayMaxConnectors || !mgr->connectors[connector_idx].registered)
        return false;

    DisplayConnector& c = mgr->connectors[connector_idx];
    const DisplayConnectionState target =
        asserted ? DisplayConnectionState::Connected : DisplayConnectionState::Disconnected;

    if (target == c.state)
    {
        // Glitch bounced back to current steady state: cancel any pending edge.
        c.hpd_pending = false;
        return false;
    }

    if (mgr->debounce_ms == 0u)
    {
        c.hpd_pending = false;
        c.state = target;
        if (target == DisplayConnectionState::Disconnected)
        {
            c.edid_valid = false;
            c.preferred_mode = DisplaySelectModeFromEdidBytes(nullptr, 0u);
            c.active_mode = c.preferred_mode;
        }
        RecomputeLayout(mgr);
        ++mgr->generation;
        return true;
    }

    if (!c.hpd_pending || c.hpd_pending_state != target)
    {
        c.hpd_pending = true;
        c.hpd_pending_state = target;
        c.hpd_pending_since_ms = now_ms;
    }
    return false;
}

bool DisplayTopologyPollHpd(DisplayTopologyManager* mgr, u64 now_ms)
{
    if (mgr == nullptr)
        return false;

    bool changed = false;
    for (u32 i = 0u; i < kDisplayMaxConnectors; ++i)
    {
        DisplayConnector& c = mgr->connectors[i];
        if (!c.registered || !c.hpd_pending)
            continue;
        if (now_ms < c.hpd_pending_since_ms)
            continue;
        if ((now_ms - c.hpd_pending_since_ms) < static_cast<u64>(mgr->debounce_ms))
            continue;

        c.hpd_pending = false;
        if (c.state != c.hpd_pending_state)
        {
            c.state = c.hpd_pending_state;
            if (c.state == DisplayConnectionState::Disconnected)
            {
                c.edid_valid = false;
                c.preferred_mode = DisplaySelectModeFromEdidBytes(nullptr, 0u);
                c.active_mode = c.preferred_mode;
            }
            changed = true;
        }
    }

    if (changed)
    {
        RecomputeLayout(mgr);
        ++mgr->generation;
    }
    return changed;
}

bool DisplayTopologyApplyEdid(DisplayTopologyManager* mgr, u32 connector_idx, const u8* edid_bytes, u32 edid_len)
{
    if (mgr == nullptr || connector_idx >= kDisplayMaxConnectors || !mgr->connectors[connector_idx].registered)
        return false;

    DisplayConnector& c = mgr->connectors[connector_idx];
    const bool valid_edid = EdidHeaderAndChecksumValid(edid_bytes, edid_len);
    c.edid_valid = valid_edid;
    c.preferred_mode = DisplaySelectModeFromEdidBytes(edid_bytes, edid_len);
    c.active_mode = c.preferred_mode;
    RecomputeLayout(mgr);
    ++mgr->generation;
    return valid_edid;
}

bool DisplayTopologySetConnectorMode(DisplayTopologyManager* mgr, u32 connector_idx, u16 width, u16 height,
                                     u32 refresh_mhz)
{
    if (mgr == nullptr || !ConnectorIsConnected(*mgr, connector_idx) || width == 0u || height == 0u)
        return false;

    const u32 hz_mhz = (refresh_mhz > 0u) ? refresh_mhz : kDisplayFallbackRefreshMhz;
    DisplayConnector& c = mgr->connectors[connector_idx];
    c.active_mode.valid = true;
    c.active_mode.width = width;
    c.active_mode.height = height;
    c.active_mode.refresh_mhz = hz_mhz;
    c.active_mode.source = DisplayModeSource::ExplicitOverride;
    c.active_mode.dtd = DisplaySynthesizeCvtRbTiming(width, height, hz_mhz);
    RecomputeLayout(mgr);
    ++mgr->generation;
    return true;
}

bool DisplayTopologySetLayoutMode(DisplayTopologyManager* mgr, DisplayLayoutMode mode)
{
    if (mgr == nullptr)
        return false;
    mgr->layout_mode = mode;
    RecomputeLayout(mgr);
    ++mgr->generation;
    return true;
}

bool DisplayTopologySetPrimary(DisplayTopologyManager* mgr, u32 connector_idx)
{
    if (mgr == nullptr || !ConnectorIsConnected(*mgr, connector_idx))
        return false;
    mgr->primary_index = connector_idx;
    RecomputeLayout(mgr);
    ++mgr->generation;
    return true;
}

DisplayTopologySnapshot DisplayTopologyGetSnapshot(const DisplayTopologyManager& mgr)
{
    DisplayTopologySnapshot snap{};
    for (u32 i = 0u; i < kDisplayMaxConnectors; ++i)
    {
        if (mgr.connectors[i].registered)
        {
            ++snap.registered_count;
            if (mgr.connectors[i].state == DisplayConnectionState::Connected)
                ++snap.connected_count;
        }
    }
    snap.primary_index = mgr.primary_index;
    snap.has_primary = (mgr.primary_index != kDisplayInvalidConnector);
    snap.layout_mode = mgr.layout_mode;
    snap.virtual_width = mgr.virtual_width;
    snap.virtual_height = mgr.virtual_height;
    snap.generation = mgr.generation;
    snap.failover_count = mgr.failover_count;
    return snap;
}

const DisplayConnector* DisplayTopologyGetConnector(const DisplayTopologyManager& mgr, u32 connector_idx)
{
    if (connector_idx >= kDisplayMaxConnectors || !mgr.connectors[connector_idx].registered)
        return nullptr;
    return &mgr.connectors[connector_idx];
}

DisplayTopologyManager& DisplayTopologyGlobal()
{
    if (!g_global_topology_init)
    {
        DisplayTopologyInit(&g_global_topology, kDisplayDefaultHpdDebounceMs);
        g_global_topology_init = true;
    }
    return g_global_topology;
}

void DisplayConnectorSelfTest()
{
    DisplayTopologyManager mgr{};
    DisplayTopologyInit(&mgr, 50u);
    const u32 c0 = DisplayTopologyRegisterConnector(&mgr, DisplayConnectorKind::Edp, 0u, "eDP-1");
    const u32 c1 = DisplayTopologyRegisterConnector(&mgr, DisplayConnectorKind::Hdmi, 1u, "HDMI-1");

    bool ok = (c0 == 0u && c1 == 1u);
    ok &= !DisplayTopologyNotifyHpd(&mgr, c0, true, 100ull);
    ok &= !DisplayTopologyPollHpd(&mgr, 130ull); // still within 50 ms debounce
    ok &= DisplayTopologyPollHpd(&mgr, 160ull);  // committed
    ok &= !DisplayTopologyNotifyHpd(&mgr, c1, true, 200ull);
    ok &= DisplayTopologyPollHpd(&mgr, 260ull);

    ok &= DisplayTopologySetConnectorMode(&mgr, c0, 1920u, 1080u, 60000u);
    ok &= DisplayTopologySetConnectorMode(&mgr, c1, 2560u, 1440u, 60000u);

    const DisplayTopologySnapshot s1 = DisplayTopologyGetSnapshot(mgr);
    ok &=
        (s1.connected_count == 2u && s1.primary_index == c0 && s1.virtual_width == 4480u && s1.virtual_height == 1440u);

    // Unplug primary -> automatic failover to c1.
    (void)DisplayTopologyNotifyHpd(&mgr, c0, false, 300ull);
    ok &= DisplayTopologyPollHpd(&mgr, 360ull);
    const DisplayTopologySnapshot s2 = DisplayTopologyGetSnapshot(mgr);
    ok &= (s2.connected_count == 1u && s2.primary_index == c1 && s2.failover_count == 1u && s2.virtual_width == 2560u &&
           s2.virtual_height == 1440u);

#ifndef DUETOS_HOST_TEST
    if (ok)
    {
        arch::SerialWrite("[gpu/display/conn] selftest PASS (HPD debounce + EDID/CVT + multi-head + failover)\n");
        return;
    }
    KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, 0x4443u /* 'DC' */);
    arch::SerialWrite("[gpu/display/conn] selftest FAIL\n");
#else
    (void)ok;
#endif
}

} // namespace duetos::drivers::gpu
