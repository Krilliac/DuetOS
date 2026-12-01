#include "apps/devicemgr.h"

#include "apps/files_filter.h"
#include "arch/x86_64/serial.h"
#include "diag/log_names.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/input/ps2mouse.h"
#include "drivers/pci/pci.h"
#include "drivers/usb/usb.h"
#include "drivers/usb/xhci.h"
#include "drivers/video/app_widgets/app_button.h"
#include "drivers/video/app_widgets/app_label.h"
#include "drivers/video/app_widgets/app_palette.h"
#include "drivers/video/app_widgets/app_toolbar.h"
#include "drivers/video/app_widgets/widget_group.h"
#include "drivers/video/blend_math.h"
#include "drivers/video/chrome_text.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/notify.h"
#include "drivers/video/theme.h"

namespace duetos::apps::devicemgr
{

namespace
{

using duetos::drivers::video::FramebufferDrawString;
using duetos::drivers::video::FramebufferFillRect;
using duetos::drivers::video::kWindowInvalid;
using duetos::drivers::video::ThemeCurrent;
using duetos::drivers::video::WindowHandle;
using duetos::drivers::video::WindowSetContentDraw;

constexpr u32 kRowH = 12;
constexpr u32 kMargin = 12;
constexpr u32 kPad = 4;
constexpr u32 kFg = 0x00C8D0DA;
constexpr u32 kFgDim = 0x00808890;
constexpr u32 kSection = 0x00FFD040;
constexpr u32 kBg = 0x00101820;

constinit WindowHandle g_handle = kWindowInvalid;

// ---------------------------------------------------------------
// Hierarchical tree state (F-027)
//
// PCI devices are grouped by base class code. Each group is a
// collapsible node in a two-level tree:
//   [-] CLASS_NAME (N)        ← group header, section-colour
//     BUS:DV.F  VEND:DEV  NAME  STATUS  DRIVER   ← leaf, indented
//
// g_groups[i] holds the class code and device indices for group i.
// g_group_collapsed[i] is the collapse flag (true = hidden leaves).
// g_cursor is the currently-highlighted *visible* row (0-based);
// -1 means no selection. Enter / Space toggles a group header.
// Arrow Up/Down move the cursor; wrap at top/bottom is suppressed.

constexpr u32 kMaxGroups = 16U; // more PCI base-classes than a real box has

struct TreeGroup
{
    u8 class_code;          // PCI base class code
    u32 device_indices[32]; // indices into PciDevice(i)
    u32 count;              // number of devices in this group
};

constinit TreeGroup g_groups[kMaxGroups] = {};
constinit u32 g_group_count = 0;
constinit bool g_group_collapsed[kMaxGroups] = {};
constinit i32 g_cursor = -1;     // visible-row cursor; -1 = no selection
constinit u32 g_pci_scroll = 0;  // first visible tree row when scrolling
constinit u32 g_hover_row_1 = 0; // 1-based hovered tree row (0 = none)

duetos::drivers::video::app_widgets::AppPalette Pal()
{
    using duetos::drivers::video::ThemeRole;
    const u32 body = ThemeCurrent().role_client[static_cast<u32>(ThemeRole::TaskManager)];
    return duetos::drivers::video::app_widgets::AppPaletteFor(body);
}

struct DmColors
{
    u32 bg;
    u32 fg;
    u32 dim;
    u32 section;
    u32 hl_bg;
    u32 hover_bg;
    u32 ok_fg;
};

DmColors CurrentColors()
{
    const auto p = Pal();
    if (p.aurora)
    {
        const bool light = duetos::drivers::video::app_widgets::AppLuma(p.body) > 128U;
        return DmColors{
            p.body,
            p.ink,
            p.ink_3,
            p.accent,
            p.sel,
            duetos::drivers::video::BlendOver(p.body, p.accent, 20U),
            light ? 0x001E7E34U : 0x004CD964U,
        };
    }
    return DmColors{
        kBg, kFg, kFgDim, kSection, 0x001C2838U, duetos::drivers::video::BlendOver(kBg, kFg, 18U), 0x0040C040U,
    };
}

// Rebuild the groups array from the live PciDevice table.
// Called at draw time and after RSCN.
void RebuildTreeGroups()
{
    g_group_count = 0;
    for (u32 i = 0; i < kMaxGroups; ++i)
    {
        g_groups[i] = TreeGroup{};
    }

    const u64 n = duetos::drivers::pci::PciDeviceCount();
    for (u64 i = 0; i < n; ++i)
    {
        const auto& d = duetos::drivers::pci::PciDevice(i);
        const u8 cls = d.class_code;

        // Find existing group or create new one.
        u32 gi = kMaxGroups;
        for (u32 g = 0; g < g_group_count; ++g)
        {
            if (g_groups[g].class_code == cls)
            {
                gi = g;
                break;
            }
        }
        if (gi == kMaxGroups)
        {
            if (g_group_count >= kMaxGroups)
                continue; // overflow guard
            gi = g_group_count++;
            g_groups[gi].class_code = cls;
            g_groups[gi].count = 0;
        }
        auto& grp = g_groups[gi];
        if (grp.count < 32U)
            grp.device_indices[grp.count++] = static_cast<u32>(i);
    }
}

// Total number of visible rows in the tree (header + expanded leaves).
u32 TreeVisibleRowCount()
{
    u32 rows = 0;
    for (u32 g = 0; g < g_group_count; ++g)
    {
        rows += 1; // header row always visible
        if (!g_group_collapsed[g])
            rows += g_groups[g].count;
    }
    return rows;
}

// Decode visible row index into (group, leaf_index_or_-1).
// Returns false if row is out of range.
bool TreeDecodeRow(u32 row, u32* out_group, i32* out_leaf)
{
    u32 cur = 0;
    for (u32 g = 0; g < g_group_count; ++g)
    {
        if (cur == row)
        {
            *out_group = g;
            *out_leaf = -1; // header
            return true;
        }
        cur += 1;
        if (!g_group_collapsed[g])
        {
            for (u32 l = 0; l < g_groups[g].count; ++l, ++cur)
            {
                if (cur == row)
                {
                    *out_group = g;
                    *out_leaf = static_cast<i32>(l);
                    return true;
                }
            }
        }
    }
    return false;
}

void HexN(char* out, u32 v, u32 nibbles)
{
    static const char kHex[] = "0123456789ABCDEF";
    for (u32 i = 0; i < nibbles; ++i)
    {
        out[nibbles - 1 - i] = kHex[v & 0xF];
        v >>= 4;
    }
}

// Brief class-code labels for the most common PCI base classes.
// Anything else falls through to "OTHER".
const char* ClassLabel(u8 base, u8 sub)
{
    switch (base)
    {
    case 0x00:
        return "UNCLASS";
    case 0x01:
        switch (sub)
        {
        case 0x06:
            return "AHCI";
        case 0x08:
            return "NVME";
        default:
            return "STORAGE";
        }
    case 0x02:
        return "NET";
    case 0x03:
        return "DISPLAY";
    case 0x04:
        return "MULTIMEDIA";
    case 0x05:
        return "MEMORY";
    case 0x06:
        return "BRIDGE";
    case 0x07:
        return "COMM";
    case 0x08:
        return "SYS";
    case 0x09:
        return "INPUT";
    case 0x0C:
        return (sub == 0x03) ? "USB" : "SERBUS";
    default:
        return "OTHER";
    }
}

// Which DuetOS in-tree driver handles this (class, subclass, prog_if, vendor)?
// Returns a short driver name or "no driver" if none is registered.
// This is a static lookup against the known driver set — not a live
// driver-binding registry (the Device struct carries no bound-driver
// field). Devices shown as "no driver" are enumerated but unclaimed.
const char* PciDriverName(u8 cls, u8 sub, u8 prog_if, u16 vendor)
{
    switch (cls)
    {
    case 0x01: // mass storage
        switch (sub)
        {
        case 0x06: // SATA; prog_if 0x01 = AHCI
            return (prog_if == 0x01) ? "ahci" : "no driver";
        case 0x08: // NVM; prog_if 0x02 = NVMe
            return (prog_if == 0x02) ? "nvme" : "no driver";
        }
        break;
    case 0x02: // network
        if (sub == 0x00 && vendor == 0x8086)
            return "e1000";
        if (sub == 0x00 && (vendor == 0x1AF4 || vendor == 0x6900))
            return "virtio-net";
        break;
    case 0x03: // display — GPU driver present for Intel/AMD/NVIDIA
        if (vendor == 0x8086)
            return "intel-gpu";
        if (vendor == 0x1002)
            return "amdgpu";
        if (vendor == 0x10DE)
            return "nvidia";
        break;
    case 0x0C: // serial bus
        if (sub == 0x03 && prog_if == 0x30)
            return "xhci";
        break;
    }
    return "no driver";
}

// Translate a USB device class byte to a short label. Codes
// per USB.org Class Code Reference. 0x00 indicates the device
// defers class declaration to the interface descriptor, which
// the v0 enumerator records on the configuration descriptor
// path (PortRecord.hid_keyboard / hid_mouse). Anything we
// don't recognise prints the raw hex via the caller's fallback.
const char* UsbClassLabel(u8 cls)
{
    switch (cls)
    {
    case 0x00:
        return "PER-IFACE";
    case 0x01:
        return "AUDIO";
    case 0x02:
        return "CDC";
    case 0x03:
        return "HID";
    case 0x05:
        return "PHYS";
    case 0x06:
        return "IMAGE";
    case 0x07:
        return "PRINT";
    case 0x08:
        return "MSC";
    case 0x09:
        return "HUB";
    case 0x0A:
        return "CDC-DATA";
    case 0x0B:
        return "SMARTCARD";
    case 0x0E:
        return "VIDEO";
    case 0x0F:
        return "PHDC";
    case 0xDC:
        return "DIAG";
    case 0xE0:
        return "WIRELESS";
    case 0xEF:
        return "MISC";
    case 0xFE:
        return "APPLIC";
    case 0xFF:
        return "VENDOR";
    default:
        return "OTHER";
    }
}

// Decode the 4-bit PORTSC speed indicator into a short label
// matching xHCI 1.1 §5.4.8. "?" for the unknown / power-off
// states the v0 enumerator never sets.
const char* UsbSpeedLabel(u8 speed)
{
    switch (speed)
    {
    case 1:
        return "FS";
    case 2:
        return "LS";
    case 3:
        return "HS";
    case 4:
        return "SS";
    case 5:
        return "SS+";
    default:
        return "?";
    }
}

// Fixed x-offsets (pixels past cx+kMargin) for each column.
// Window content is ~436 px wide (460 - 2*12). At 8px/char:
//   col 0 addr  : +0   (8 chars  = 64 px)
//   col 1 id    : +72  (9 chars  = 72 px)
//   col 2 name  : +152 (14 chars = 112 px)
//   col 3 status: +272 (9 chars  = 72 px)
//   col 4 driver: +352 (rest)
constexpr u32 kColAddr = 0U;
constexpr u32 kColId = 72U;
constexpr u32 kColName = 152U;
constexpr u32 kColStatus = 272U;
constexpr u32 kColDriver = 352U;

// Append src chars to buf starting at offset o, advancing o. Stops at
// buf_max-1 to leave room for a null. Does NOT null-terminate — caller
// must do so.
u32 AppendStr(char* buf, u32 o, u32 buf_max, const char* src)
{
    for (u32 i = 0; src[i] != '\0' && o + 1 < buf_max; ++i)
        buf[o++] = src[i];
    return o;
}

// Build a human-readable device name in buf (max buf_max chars including NUL)
// from vendor + PciSubclassDetail. Format: "<vendor> <detail>" trimmed to fit.
// Falls back to just the vendor if detail is empty.
void BuildDeviceName(char* buf, u32 buf_max, u16 vendor_id, u8 cls, u8 sub, u8 prog_if)
{
    const char* vendor = duetos::core::PciVendorName(vendor_id);
    const char* detail = duetos::drivers::pci::PciSubclassDetail(cls, sub, prog_if);
    u32 o = 0;
    // Vendor prefix — skip the bare "?" unknown sentinel
    if (!(vendor[0] == '?' && vendor[1] == '\0'))
        o = AppendStr(buf, o, buf_max, vendor);
    if (detail != nullptr && detail[0] != '\0')
    {
        if (o > 0 && o + 1 < buf_max)
            buf[o++] = ' ';
        o = AppendStr(buf, o, buf_max, detail);
    }
    if (o == 0)
        o = AppendStr(buf, o, buf_max, duetos::drivers::pci::PciClassName(cls));
    buf[o] = '\0';
}

// Draw a single PCI leaf row (a device under its group header).
// indent_x: extra left offset to show the tree indentation.
// row_index: the visible-row index used for cursor highlight.
// visible_row: the running visible-row counter (updated by caller).
void DrawPciLeafRow(u32 cx, u32 cw, u32 y, u32 dev_idx, bool highlighted, bool hovered, const DmColors& c)
{
    const auto& d = duetos::drivers::pci::PciDevice(dev_idx);
    const u32 row_bg = highlighted ? c.hl_bg : (hovered ? c.hover_bg : c.bg);
    const u32 row_w = (cw > 2U * kMargin) ? (cw - 2U * kMargin) : cw;
    if (highlighted || hovered)
        FramebufferFillRect(cx + kMargin, y, row_w, kRowH, row_bg);
    // Indent: 16 px for the tree gutter, then the normal margin.
    constexpr u32 kIndent = 16U;
    const u32 rx = cx + kMargin + kIndent;

    // Col 0: BUS:DV.F
    char addr[9];
    HexN(addr, d.addr.bus, 2);
    addr[2] = ':';
    HexN(addr + 3, d.addr.device, 2);
    addr[5] = '.';
    addr[6] = static_cast<char>('0' + (d.addr.function & 0x7));
    addr[7] = '\0';
    FramebufferDrawString(rx + kColAddr, y, addr, c.fg, row_bg);

    // Col 1: VEND:DEV
    char id[10];
    HexN(id, d.vendor_id, 4);
    id[4] = ':';
    HexN(id + 5, d.device_id, 4);
    id[9] = '\0';
    FramebufferDrawString(rx + kColId, y, id, c.fg, row_bg);

    // Col 2: human-readable name (vendor + subclass detail), truncated to 14 chars
    char name[15];
    BuildDeviceName(name, sizeof(name), d.vendor_id, d.class_code, d.subclass, d.prog_if);
    FramebufferDrawString(rx + kColName, y, name, c.fg, row_bg);

    // Col 3: status — "OK" if a known driver covers this device, else "no driver"
    const char* drv = PciDriverName(d.class_code, d.subclass, d.prog_if, d.vendor_id);
    // "no driver" is the only value with a space at [2].
    const bool has_driver = (drv[2] != ' ');
    const char* status = has_driver ? "OK" : "no driver";
    const u32 status_fg = has_driver ? c.ok_fg : c.dim;
    FramebufferDrawString(rx + kColStatus, y, status, status_fg, row_bg);

    // Col 4: bound driver name
    if (has_driver)
        FramebufferDrawString(rx + kColDriver, y, drv, c.dim, row_bg);
}

// Draw the hierarchical PCI device tree. Groups devices by class code.
// Each group has a header row showing [-]/[+] + class label + count,
// plus indented leaf rows for each device when expanded.
// g_cursor (visible-row index) drives the cursor highlight; -1 = none.
void DrawPciSection(u32 cx, u32 cw, u32& y, u32 cy, u32 ch, const DmColors& c)
{
    // Rebuild group map before drawing so RSCN reflects live state.
    RebuildTreeGroups();

    FramebufferDrawString(cx + kMargin, y, "PCI DEVICES", c.section, c.bg);
    y += kRowH + 4;

    // Column header (offset by tree indent to align with leaf cols)
    constexpr u32 kIndent = 16U;
    const u32 hx = cx + kMargin + kIndent;
    FramebufferDrawString(hx + kColAddr, y, "BUS:DV.F", c.dim, c.bg);
    FramebufferDrawString(hx + kColId, y, "VEND:DEV", c.dim, c.bg);
    FramebufferDrawString(hx + kColName, y, "NAME", c.dim, c.bg);
    FramebufferDrawString(hx + kColStatus, y, "STATUS", c.dim, c.bg);
    FramebufferDrawString(hx + kColDriver, y, "DRIVER", c.dim, c.bg);
    y += kRowH;

    if (g_group_count == 0)
    {
        FramebufferDrawString(cx + kMargin, y, "  (NO DEVICES — PCI ENUMERATION DID NOT RUN)", c.dim, c.bg);
        y += kRowH;
        return;
    }

    const u32 total_visible = TreeVisibleRowCount();
    const u32 avail_h = (cy + ch > y) ? (cy + ch - y) : 0U;
    const u32 max_rows = avail_h / kRowH;
    if (total_visible == 0 || max_rows == 0)
        return;
    if (g_cursor >= static_cast<i32>(total_visible))
        g_cursor = static_cast<i32>(total_visible) - 1;
    if (g_cursor >= 0)
    {
        const u32 cur_u = static_cast<u32>(g_cursor);
        if (cur_u < g_pci_scroll)
            g_pci_scroll = cur_u;
        else if (cur_u >= g_pci_scroll + max_rows)
            g_pci_scroll = cur_u - max_rows + 1U;
    }
    if (total_visible <= max_rows)
        g_pci_scroll = 0;
    else if (g_pci_scroll > total_visible - max_rows)
        g_pci_scroll = total_visible - max_rows;

    const u32 row_w = (cw > 2U * kMargin) ? (cw - 2U * kMargin) : cw;
    u32 visible_row = 0; // tracks which visible row we're on
    for (u32 g = 0; g < g_group_count && y + kRowH <= cy + ch; ++g)
    {
        const auto& grp = g_groups[g];
        const bool collapsed = g_group_collapsed[g];
        if (visible_row >= g_pci_scroll)
        {
            const bool header_highlighted = (g_cursor >= 0 && static_cast<u32>(g_cursor) == visible_row);
            const bool header_hovered = !header_highlighted && (visible_row + 1U == g_hover_row_1);
            const u32 hdr_bg = header_highlighted ? c.hl_bg : (header_hovered ? c.hover_bg : c.bg);
            if (header_highlighted || header_hovered)
                FramebufferFillRect(cx + kMargin, y, row_w, kRowH, hdr_bg);

            // Build group header: "[+] CLASS_NAME (N)" or "[-] CLASS_NAME (N)"
            // ClassLabel takes (base, sub) but we group by base class only;
            // use sub=0xFF as a sentinel so it falls through to the base label.
            const char* cls_name = ClassLabel(grp.class_code, 0xFF);
            char hdr[32];
            u32 o = 0;
            hdr[o++] = '[';
            hdr[o++] = collapsed ? '+' : '-';
            hdr[o++] = ']';
            hdr[o++] = ' ';
            for (u32 i = 0; cls_name[i] != '\0' && o + 4 < sizeof(hdr); ++i)
                hdr[o++] = cls_name[i];
            hdr[o++] = ' ';
            hdr[o++] = '(';
            const u32 cnt = grp.count;
            if (cnt >= 10)
                hdr[o++] = static_cast<char>('0' + (cnt / 10) % 10);
            hdr[o++] = static_cast<char>('0' + cnt % 10);
            hdr[o++] = ')';
            hdr[o] = '\0';
            FramebufferDrawString(cx + kMargin, y, hdr, c.section, hdr_bg);
            y += kRowH;
        }
        ++visible_row;

        // Draw leaf rows if expanded.
        if (!collapsed)
        {
            for (u32 l = 0; l < grp.count && y + kRowH <= cy + ch; ++l)
            {
                if (visible_row >= g_pci_scroll)
                {
                    const bool leaf_highlighted = (g_cursor >= 0 && static_cast<u32>(g_cursor) == visible_row);
                    const bool leaf_hovered = !leaf_highlighted && (visible_row + 1U == g_hover_row_1);
                    DrawPciLeafRow(cx, cw, y, grp.device_indices[l], leaf_highlighted, leaf_hovered, c);
                    y += kRowH;
                }
                ++visible_row;
            }
        }
    }
}

void DrawUsbSection(u32 cx, u32& y, u32 cy, u32 ch, const DmColors& dc)
{
    if (y + kRowH >= cy + ch)
    {
        return;
    }
    y += kRowH / 2;
    FramebufferDrawString(cx + kMargin, y, "USB DEVICES", dc.section, dc.bg);
    y += kRowH + 4;
    FramebufferDrawString(cx + kMargin, y, "CTL PORT  VID:PID    SPEED CLASS    HID", dc.dim, dc.bg);
    y += kRowH;

    const u32 hc = duetos::drivers::usb::xhci::XhciCount();
    if (hc == 0)
    {
        FramebufferDrawString(cx + kMargin, y, "  (NO USB HOST CONTROLLERS)", dc.dim, dc.bg);
        y += kRowH;
        return;
    }

    bool any_attached = false;
    for (u32 c = 0; c < hc && y + kRowH < cy + ch; ++c)
    {
        const auto* ci = duetos::drivers::usb::xhci::XhciControllerAt(c);
        if (ci == nullptr)
        {
            continue;
        }
        for (u32 p = 0; p < duetos::drivers::usb::xhci::kMaxXhciPortsPerController && y + kRowH < cy + ch; ++p)
        {
            const auto& port = ci->ports[p];
            if (!port.connected)
            {
                continue;
            }
            any_attached = true;

            char line[80];
            u32 o = 0;
            line[o++] = static_cast<char>('0' + (c & 0x7));
            line[o++] = ' ';
            line[o++] = ' ';
            line[o++] = static_cast<char>('0' + ((port.port_num / 10) % 10));
            line[o++] = static_cast<char>('0' + (port.port_num % 10));
            line[o++] = ' ';
            line[o++] = ' ';

            if (port.descriptor_ok)
            {
                HexN(line + o, port.vendor_id, 4);
                o += 4;
                line[o++] = ':';
                HexN(line + o, port.product_id, 4);
                o += 4;
            }
            else
            {
                const char* na = "----:----";
                for (u32 i = 0; na[i] != '\0'; ++i)
                {
                    line[o++] = na[i];
                }
            }
            line[o++] = ' ';
            line[o++] = ' ';

            const char* spd = UsbSpeedLabel(port.speed);
            for (u32 i = 0; spd[i] != '\0'; ++i)
            {
                line[o++] = spd[i];
            }
            while (o < 28 && o < sizeof(line) - 1)
            {
                line[o++] = ' ';
            }

            const char* cls = UsbClassLabel(port.device_class);
            for (u32 i = 0; cls[i] != '\0' && o < sizeof(line) - 1; ++i)
            {
                line[o++] = cls[i];
            }
            while (o < 37 && o < sizeof(line) - 1)
            {
                line[o++] = ' ';
            }

            const char* hid_label = "";
            if (port.hid_keyboard)
            {
                hid_label = "KBD";
            }
            else if (port.hid_mouse)
            {
                hid_label = "MOUSE";
            }
            for (u32 i = 0; hid_label[i] != '\0' && o < sizeof(line) - 1; ++i)
            {
                line[o++] = hid_label[i];
            }
            line[o] = '\0';

            FramebufferDrawString(cx + kMargin, y, line, dc.fg, dc.bg);
            y += kRowH;
        }
    }
    if (!any_attached && y + kRowH < cy + ch)
    {
        FramebufferDrawString(cx + kMargin, y, "  (NO USB DEVICES ATTACHED)", dc.dim, dc.bg);
        y += kRowH;
    }
}

// ---------------------------------------------------------------
// Pass D chrome: AppToolbar (back) + 1 AppButton (RSCN) + 2
// AppLabels (header "DEVICE MANAGER", footer controls hint). The
// toolbar duplicates the only available action (re-walk the PCI
// bus + XHCI ports) so a fresh user has a discoverable trigger
// without memorising any keyboard shortcut.
//
// Carve-out that stays raw paint:
//   - PCI device list: variable-length tabular block led by a
//     "PCI DEVICES" section heading and a column-header subline
//     ("BUS:DV.F VEND:DEV CLASS"), then one row per cached
//     PciDevice. Empty-state path is its own dim-text line.
//   - USB device list: parallel block ("USB DEVICES" heading +
//     "CTL PORT VID:PID SPEED CLASS HID" subline), then one row
//     per connected XHCI port. Two empty-state lines (no
//     controllers, no devices attached).
//   AppListRow has no multi-column / section-header / dim-column-
//   subline model and would lose the fixed-width tabular
//   alignment + section grouping. AppPanel / AppLabel have no
//   per-row model at all. The lists paint inside the band DrawFn
//   carves out between the (toolbar + header) at the top and the
//   AppLabel footer at the bottom.

constexpr u32 kDmToolbarH = 22U;
constexpr u32 kDmToolbarBtnW = 52U;
constexpr u32 kDmToolbarBtnH = 18U;
constexpr u32 kDmToolbarBtnGap = 4U;
constexpr u32 kDmToolbarPadX = 4U;
constexpr u32 kDmToolbarPadY = 2U;
constexpr u32 kDmHeaderH = kRowH + 6U; // matches legacy header drop
constexpr u32 kDmFooterH = kRowH;

using duetos::drivers::video::ChromeTextRole;
using duetos::drivers::video::ChromeTextWeight;
using duetos::drivers::video::app_widgets::AppButton;
using duetos::drivers::video::app_widgets::AppLabel;
using duetos::drivers::video::app_widgets::AppToolbar;
using duetos::drivers::video::app_widgets::Compose;
using duetos::drivers::video::app_widgets::Event;
using duetos::drivers::video::app_widgets::EventKind;
using duetos::drivers::video::app_widgets::EventResult;
using duetos::drivers::video::app_widgets::MakeWidgetGroup;
using duetos::drivers::video::app_widgets::Rect;

// AppLabel stores text by pointer so the buffers must outlive
// every Paint. DrawFn re-renders them each frame.
constinit char g_header_text[40] = {};
constinit char g_footer_text[64] = {};

// Forward decl for the toolbar click trampoline (defined below;
// it has to live above the constinit g_devicemgr that captures it
// by function-pointer value).
void ClickRescan();

// Toolbar (back), then 1 action AppButton, then 2 AppLabels
// (header, footer). Reverse declaration order is dispatch order
// — buttons get first refusal on clicks.
constinit auto g_devicemgr = MakeWidgetGroup(AppToolbar{}, AppButton{}, AppLabel{}, AppLabel{});

constinit bool g_devicemgr_bound = false;
constinit bool g_devicemgr_prev_left_down = false;
constinit bool g_devicemgr_self_test_passed = false;

// Walk the recursive WidgetChain by hand to grab a stable
// pointer to the action button. Chain order mirrors the
// MakeWidgetGroup argument list (toolbar -> 1 button -> 2
// labels).
AppButton* DmActionButton()
{
    return &g_devicemgr.chain.tail.head; // toolbar -> btn[0]
}

// AppLabel accessors — header / footer sit at chain positions
// 2, 3 (zero-indexed) after the 1 toolbar + 1 button.
AppLabel& DmHeaderLabel()
{
    return g_devicemgr.chain.tail.tail.head;
}
AppLabel& DmFooterLabel()
{
    return g_devicemgr.chain.tail.tail.tail.head;
}

void ApplyDevicemgrPalette()
{
    const auto p = Pal();
    const auto& th = ThemeCurrent();
    const u32 bg = p.aurora ? p.body : kBg;
    const u32 fg = p.aurora ? p.ink : th.console_fg;
    const u32 dim = p.aurora ? p.ink_3 : th.banner_fg;

    auto& toolbar = g_devicemgr.chain.head;
    toolbar.bg_rgb = p.aurora ? p.wash : 0U;

    AppButton* btn = DmActionButton();
    btn->bg_rgb = p.aurora ? p.recess : 0U;
    btn->fg_rgb = p.aurora ? p.ink_2 : 0x00101828U;

    auto& header = DmHeaderLabel();
    header.fg_rgb = fg;
    header.bg_rgb = bg;

    auto& footer = DmFooterLabel();
    footer.fg_rgb = dim;
    footer.bg_rgb = bg;
}

void BindDevicemgrOnce()
{
    if (g_devicemgr_bound)
        return;
    g_devicemgr_bound = true;

    AppButton* btn = DmActionButton();
    btn->label = "RSCN";
    btn->on_click = ClickRescan;
    btn->weight = ChromeTextWeight::Regular;

    auto& header = DmHeaderLabel();
    header.text = g_header_text;
    header.role = ChromeTextRole::Body;
    header.weight = ChromeTextWeight::Bold;
    header.align_left = true;

    auto& footer = DmFooterLabel();
    footer.text = g_footer_text;
    footer.role = ChromeTextRole::Caption;
    footer.weight = ChromeTextWeight::Regular;
    footer.align_left = true;

    ApplyDevicemgrPalette();
}

// Re-anchor the toolbar + button + labels to the live client
// rect. Called from DrawFn before PaintAll and from
// DeviceMgrMouseInput before DispatchEvent so hit-tests + visuals
// stay consistent across window moves / resizes.
void RebindDevicemgrBounds(u32 cx, u32 cy, u32 cw, u32 ch)
{
    auto& toolbar = g_devicemgr.chain.head;
    toolbar.bounds = Rect{cx, cy, cw, kDmToolbarH};

    {
        constexpr u32 i = 0U;
        const u32 bx = cx + kDmToolbarPadX + i * (kDmToolbarBtnW + kDmToolbarBtnGap);
        DmActionButton()->bounds = Rect{bx, cy + kDmToolbarPadY, kDmToolbarBtnW, kDmToolbarBtnH};
    }

    // Header sits directly below the toolbar. Spans the client
    // width with kMargin x-pad to match the legacy raw-paint
    // x-offset ("cx + kMargin").
    const u32 header_y = cy + kDmToolbarH;
    const u32 header_x_pad = kMargin;
    DmHeaderLabel().bounds =
        Rect{cx + header_x_pad, header_y, (cw > header_x_pad) ? cw - header_x_pad : cw, kDmHeaderH};

    // Footer hint band along the bottom of the client area.
    const u32 fy = (ch > kDmFooterH) ? cy + ch - kDmFooterH : cy;
    const u32 fw = (cw > kPad) ? cw - kPad : cw;
    DmFooterLabel().bounds = Rect{cx + kPad, fy, fw, kDmFooterH};
}

void RefreshDevicemgrHeader()
{
    static const char kHeader[] = "DEVICE MANAGER";
    u32 i = 0;
    for (; kHeader[i] != '\0' && i + 1 < sizeof(g_header_text); ++i)
        g_header_text[i] = kHeader[i];
    g_header_text[i] = '\0';
}

void RefreshDevicemgrFooter()
{
    static const char kHint[] = "UP/DOWN=NAVIGATE  ENTER/SPC=TOGGLE  RSCN=RESCAN";
    u32 i = 0;
    for (; kHint[i] != '\0' && i + 1 < sizeof(g_footer_text); ++i)
        g_footer_text[i] = kHint[i];
    g_footer_text[i] = '\0';
}

// ----- Pass D click trampoline ---------------------------------
// AppButton::on_click is a plain `void (*)()` so the constinit
// g_devicemgr above captures it by function-pointer value. RSCN
// tears down the cached PCI device list + ECAM aperture, then
// re-walks the bus so the in-window list reflects any hot-plug
// state since boot. XHCI port records are refreshed on the next
// XhciControllerAt() read so no explicit re-probe is needed.

void ClickRescan()
{
    duetos::drivers::pci::PciTeardown();
    duetos::drivers::pci::PciEnumerate();
    // Rebuild tree groups from fresh device list; reset collapse state
    // and cursor so the view starts clean after a rescan.
    RebuildTreeGroups();
    for (u32 i = 0; i < kMaxGroups; ++i)
        g_group_collapsed[i] = false;
    g_cursor = -1;
    g_pci_scroll = 0;
    g_hover_row_1 = 0;
    duetos::drivers::video::NotifyShow("devicemgr: rescanned");
}

// Paint the raw PCI + USB section list inside the band DrawFn
// carves out between the (toolbar + header) at the top and the
// AppLabel footer at the bottom. The two sections share a single
// running `y` cursor so the USB block flows directly under the
// PCI block.
void PaintDeviceLists(u32 cx, u32 cy, u32 cw, u32 ch)
{
    const DmColors c = CurrentColors();
    FramebufferFillRect(cx, cy, cw, ch, c.bg);
    u32 y = cy;
    DrawPciSection(cx, cw, y, cy, ch, c);
    DrawUsbSection(cx, y, cy, ch, c);
}

void DrawFn(u32 cx, u32 cy, u32 cw, u32 ch, void* /*cookie*/)
{
    const DmColors c = CurrentColors();
    FramebufferFillRect(cx, cy, cw, ch, c.bg);

    // Pass D chrome: refresh the header / footer text from live
    // state (constant for devicemgr — no per-state variation),
    // re-anchor the toolbar / labels to the current client rect,
    // and paint the WidgetGroup. The raw PCI + USB list (carve-
    // out) sits in the band between the header row and the
    // AppLabel footer.
    BindDevicemgrOnce();
    ApplyDevicemgrPalette();
    RefreshDevicemgrHeader();
    RefreshDevicemgrFooter();
    RebindDevicemgrBounds(cx, cy, cw, ch);

    Compose compose_ctx{};
    g_devicemgr.PaintAll(compose_ctx);

    // List band — between (toolbar + header) at the top and the
    // AppLabel footer at the bottom.
    const u32 top_band = kDmToolbarH + kDmHeaderH;
    const u32 bot_band = kDmFooterH + kPad;
    const u32 list_x = cx;
    const u32 list_y = cy + top_band;
    const u32 list_w = cw;
    const u32 list_h = (ch > top_band + bot_band) ? (ch - top_band - bot_band) : 0;
    if (list_h > 0)
    {
        PaintDeviceLists(list_x, list_y, list_w, list_h);
    }
}

} // namespace

void DeviceMgrInit(WindowHandle handle)
{
    g_handle = handle;
    WindowSetContentDraw(handle, DrawFn, nullptr);
    duetos::drivers::video::WindowSetWheelHandler(handle, DeviceMgrOnWheel);
}

WindowHandle DeviceMgrWindow()
{
    return g_handle;
}

void DeviceMgrSelfTest()
{
    using arch::SerialWrite;
    bool ok = true;

    // Legacy compute check: HexN round-trip on the formatter the
    // PCI rows depend on (bus:dev.fn + vend:dev hex).
    char hex[5] = {};
    HexN(hex, 0xABCD, 4);
    ok = ok && hex[0] == 'A' && hex[1] == 'B' && hex[2] == 'C' && hex[3] == 'D';
    HexN(hex, 0x07, 2);
    ok = ok && hex[0] == '0' && hex[1] == '7';

    // Class-label lookup table sanity — verify the most common
    // PCI base classes resolve to non-empty stable labels.
    ok = ok && ClassLabel(0x01, 0x06)[0] == 'A'; // AHCI
    ok = ok && ClassLabel(0x01, 0x08)[0] == 'N'; // NVME
    ok = ok && ClassLabel(0x02, 0x00)[0] == 'N'; // NET
    ok = ok && ClassLabel(0x0C, 0x03)[0] == 'U'; // USB
    ok = ok && UsbSpeedLabel(3)[0] == 'H';       // HS
    ok = ok && UsbClassLabel(0x03)[0] == 'H';    // HID

    // PCI device-count walk: every cached PciDevice(idx) is
    // dereferenceable up to PciDeviceCount(). This mirrors the
    // legacy v0 self-test contract. The count may legitimately
    // be 0 — BootBringupDesktop runs BEFORE BootBringupDevices in
    // main.cpp's bring-up sequence, so PciEnumerate has not run
    // yet when this self-test fires. The synthetic RSCN click
    // below is the v0 path's first enumeration trigger.
    const u64 n = duetos::drivers::pci::PciDeviceCount();
    for (u64 i = 0; i < n; ++i)
    {
        const auto& d = duetos::drivers::pci::PciDevice(i);
        // vendor_id == 0xFFFF would indicate an empty slot the
        // enumerator should have skipped — treat it as a probe
        // failure.
        if (d.vendor_id == 0xFFFF)
            ok = false;
    }

    // Pass D: drive a synthetic click on the RSCN toolbar button
    // via the WidgetGroup dispatch chain. ClickRescan calls
    // PciTeardown + PciEnumerate; the test verifies the dispatch
    // path is wired end-to-end. PCI re-enumeration is idempotent
    // (same bus walk runs at boot), so the device count is stable
    // across the synthetic click.
    BindDevicemgrOnce();
    // Anchor the toolbar at (0, 22, 460, 298) — same shape
    // boot_bringup.cpp registers the live Device Manager window
    // with (460x320 minus 22 px title bar). RSCN is action index 0.
    RebindDevicemgrBounds(0U, 22U, 460U, 298U);
    constexpr u32 kRscnIdx = 0U;
    const u32 nx = kDmToolbarPadX + kRscnIdx * (kDmToolbarBtnW + kDmToolbarBtnGap) + kDmToolbarBtnW / 2U;
    const u32 ny = 22U + kDmToolbarPadY + kDmToolbarBtnH / 2U;
    const Event n_move{EventKind::MouseMove, nx, ny, 0U, 0U};
    const Event n_down{EventKind::MouseDown, nx, ny, 0U, 0U};
    const Event n_up{EventKind::MouseUp, nx, ny, 0U, 0U};
    if (g_devicemgr.DispatchEvent(n_move) != EventResult::Consumed)
        ok = false;
    if (g_devicemgr.DispatchEvent(n_down) != EventResult::Consumed)
        ok = false;
    if (g_devicemgr.DispatchEvent(n_up) != EventResult::Consumed)
        ok = false;
    // ClickRescan ran PciTeardown + PciEnumerate; n_after may be
    // 0 (no PCI hardware) or some positive number (QEMU's 12,
    // a real box's actual count). We do NOT assert n_after == n
    // because BootBringupDesktop runs BEFORE BootBringupDevices'
    // PciEnumerate — the click is the path's FIRST enumeration
    // trigger, so n is typically 0 here while n_after is >= 0.
    // Empty-slot probe failure is still flagged below.
    const u64 n_after = duetos::drivers::pci::PciDeviceCount();
    for (u64 i = 0; i < n_after; ++i)
    {
        const auto& d = duetos::drivers::pci::PciDevice(i);
        if (d.vendor_id == 0xFFFF)
            ok = false;
    }

    // Tree model correctness (F-027): RebuildTreeGroups must produce
    // a consistent group map — every device index stored in a group
    // must be in-range, and the sum of all group counts must equal
    // the total device count reported by PciDeviceCount(). Also
    // verify collapse/expand toggle: collapsing a group removes its
    // leaves from the visible-row count; re-expanding restores them.
    {
        RebuildTreeGroups();
        const u64 total = duetos::drivers::pci::PciDeviceCount();
        u64 group_sum = 0;
        for (u32 g = 0; g < g_group_count; ++g)
            group_sum += g_groups[g].count;
        if (group_sum != total)
            ok = false;

        // All-expanded visible count = group_count + total
        const u32 all_open = TreeVisibleRowCount();
        if (all_open != g_group_count + static_cast<u32>(total))
            ok = false;

        // Collapse all groups and verify visible count equals group_count only
        if (g_group_count > 0)
        {
            for (u32 g = 0; g < g_group_count; ++g)
                g_group_collapsed[g] = true;
            const u32 all_closed = TreeVisibleRowCount();
            if (all_closed != g_group_count)
                ok = false;

            // Re-expand group 0 and verify its leaves reappear
            g_group_collapsed[0] = false;
            const u32 one_open = TreeVisibleRowCount();
            if (one_open != g_group_count + g_groups[0].count)
                ok = false;

            // Restore: expand all
            for (u32 g = 0; g < g_group_count; ++g)
                g_group_collapsed[g] = false;
        }

        // TreeDecodeRow must round-trip: row 0 is a group header (leaf == -1)
        if (g_group_count > 0)
        {
            u32 dg = 0;
            i32 dl = 0;
            if (!TreeDecodeRow(0, &dg, &dl) || dl != -1)
                ok = false;
        }

        g_cursor = -1; // leave cursor neutral
    }

    // Header / footer composers must produce non-empty text
    // after a refresh.
    RefreshDevicemgrHeader();
    if (g_header_text[0] == '\0')
        ok = false;
    RefreshDevicemgrFooter();
    if (g_footer_text[0] == '\0')
        ok = false;

    g_devicemgr_self_test_passed = ok;

    // Report the post-click count — n was likely 0 (see comment
    // above), but n_after reflects the rescan result and matches
    // the live-window PCI list.
    SerialWrite("[apps/devicemgr] selftest: pci_count=");
    char buf[8];
    u32 v = static_cast<u32>(n_after);
    u32 o = 0;
    if (v == 0)
        buf[o++] = '0';
    else
    {
        char tmp[8];
        u32 t = 0;
        while (v != 0)
        {
            tmp[t++] = static_cast<char>('0' + (v % 10));
            v /= 10;
        }
        while (t != 0)
            buf[o++] = tmp[--t];
    }
    buf[o] = '\0';
    SerialWrite(buf);
    SerialWrite(ok ? " OK\n" : " FAIL\n");
    SerialWrite(ok ? "[devicemgr-selftest] PASS\n" : "[devicemgr-selftest] FAIL\n");
}

bool DeviceMgrSelfTestPassed()
{
    return g_devicemgr_self_test_passed;
}

void DeviceMgrMouseInput(duetos::u32 cx, duetos::u32 cy, duetos::u8 button_mask)
{
    using duetos::drivers::input::kMouseButtonLeft;
    if (g_handle == kWindowInvalid)
        return;
    duetos::u32 client_x = 0, client_y = 0, client_w = 0, client_h = 0;
    if (!duetos::drivers::video::WindowGetClientRect(g_handle, &client_x, &client_y, &client_w, &client_h))
        return;
    if (client_w == 0 || client_h == 0)
        return;
    BindDevicemgrOnce();
    RebindDevicemgrBounds(client_x, client_y, client_w, client_h);

    const bool left_down = (button_mask & kMouseButtonLeft) != 0;
    const bool press_edge = left_down && !g_devicemgr_prev_left_down;
    const bool release_edge = !left_down && g_devicemgr_prev_left_down;
    g_devicemgr_prev_left_down = left_down;

    const bool inside_window =
        (cx >= client_x && cx < client_x + client_w && cy >= client_y && cy < client_y + client_h);
    const u32 top_band = kDmToolbarH + kDmHeaderH;
    const u32 bot_band = kDmFooterH + kPad;
    const u32 list_y = client_y + top_band;
    const u32 list_h = (client_h > top_band + bot_band) ? (client_h - top_band - bot_band) : 0;
    const u32 pci_rows_y = list_y + (kRowH + 4U) + kRowH;
    u32 hit_row_1 = 0;
    if (inside_window && list_h > (kRowH + 4U + kRowH) && cy >= pci_rows_y && cy < list_y + list_h)
    {
        if (g_group_count == 0)
            RebuildTreeGroups();
        const u32 total_visible = TreeVisibleRowCount();
        const u32 rel = (cy - pci_rows_y) / kRowH;
        const u32 vrow = g_pci_scroll + rel;
        if (vrow < total_visible)
            hit_row_1 = vrow + 1U;
    }
    g_hover_row_1 = hit_row_1;

    if (inside_window)
    {
        const Event m{EventKind::MouseMove, cx, cy, 0U, 0U};
        g_devicemgr.DispatchEvent(m);
    }
    if (press_edge && inside_window)
    {
        const Event d{EventKind::MouseDown, cx, cy, 0U, 0U};
        if (g_devicemgr.DispatchEvent(d) != EventResult::Consumed && hit_row_1 != 0)
        {
            const u32 vrow = hit_row_1 - 1U;
            g_cursor = static_cast<i32>(vrow);
            u32 grp = 0;
            i32 leaf = 0;
            if (TreeDecodeRow(vrow, &grp, &leaf) && leaf == -1)
                g_group_collapsed[grp] = !g_group_collapsed[grp];
        }
    }
    if (release_edge)
    {
        // Always dispatch MouseUp so a button pressed inside the
        // toolbar and dragged off clears its Pressed flag.
        const Event u{EventKind::MouseUp, cx, cy, 0U, 0U};
        g_devicemgr.DispatchEvent(u);
    }
}

void DeviceMgrOnWheel(duetos::i32 dz, duetos::u8 modifiers)
{
    if (dz == 0)
        return;
    if (g_group_count == 0)
        RebuildTreeGroups();
    const u32 total_visible = TreeVisibleRowCount();
    if (total_visible == 0)
        return;
    const u32 step_rows =
        (modifiers & duetos::drivers::input::kKeyModShift) ? 1U : duetos::apps::ux::kSmoothWheelRowsPerNotch;
    const u32 cur = (g_cursor < 0) ? 0U : static_cast<u32>(g_cursor);
    g_cursor = static_cast<i32>(duetos::apps::ux::WheelStepSelection(cur, total_visible, dz, step_rows));
}

// Keyboard entry point for the tree navigate/toggle feature (F-027).
// Called from the boot-tasks KbdReaderTask when devicemgr is the
// active window. Accepts Up/Down/PageUp/PageDown/Home/End and Enter/Space
// (group toggle). Returns true if the key was consumed so the caller
// can skip the shell fall-through and schedule a redraw.
bool DeviceMgrKeyInput(duetos::u16 key_code)
{
    using namespace duetos::drivers::input;
    if (g_handle == kWindowInvalid)
        return false;

    // Rebuild groups if not yet populated (first key before first draw).
    if (g_group_count == 0)
        RebuildTreeGroups();

    const u32 total_visible = TreeVisibleRowCount();
    if (total_visible == 0)
        return false;

    if (key_code == kKeyArrowUp)
    {
        if (g_cursor <= 0)
            g_cursor = 0;
        else
            --g_cursor;
        return true;
    }
    if (key_code == kKeyArrowDown)
    {
        const i32 max_row = static_cast<i32>(total_visible) - 1;
        if (g_cursor < max_row)
            ++g_cursor;
        else
            g_cursor = max_row;
        return true;
    }
    if (key_code == kKeyHome)
    {
        g_cursor = 0;
        return true;
    }
    if (key_code == kKeyEnd)
    {
        g_cursor = static_cast<i32>(total_visible) - 1;
        return true;
    }
    if (key_code == kKeyPageUp)
    {
        const u32 cur = (g_cursor < 0) ? 0U : static_cast<u32>(g_cursor);
        g_cursor = static_cast<i32>((cur > 8U) ? (cur - 8U) : 0U);
        return true;
    }
    if (key_code == kKeyPageDown)
    {
        const u32 cur = (g_cursor < 0) ? 0U : static_cast<u32>(g_cursor);
        const u32 next = cur + 8U;
        g_cursor = static_cast<i32>((next < total_visible) ? next : (total_visible - 1U));
        return true;
    }
    // Enter or Space: toggle the group if cursor is on a header row.
    if (key_code == kKeyEnter || key_code == static_cast<duetos::u16>(' '))
    {
        if (g_cursor >= 0)
        {
            u32 grp = 0;
            i32 leaf = 0;
            if (TreeDecodeRow(static_cast<u32>(g_cursor), &grp, &leaf) && leaf == -1)
            {
                g_group_collapsed[grp] = !g_group_collapsed[grp];
                // If we just collapsed and the cursor would be beyond the
                // new end, clamp it to the header row of the same group.
                const u32 new_total = TreeVisibleRowCount();
                if (g_cursor >= static_cast<i32>(new_total))
                    g_cursor = static_cast<i32>(new_total) - 1;
                return true;
            }
        }
        return false;
    }
    return false;
}

} // namespace duetos::apps::devicemgr
