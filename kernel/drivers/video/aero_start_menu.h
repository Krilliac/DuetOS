#pragma once

#include "util/types.h"

/*
 * Duet Aero Studio — Two-Column Aero-Fluent Start Menu.
 *
 * Dedicated state, constexpr layout, hit-testing, keyboard navigation, and
 * frosted-glass renderer separate from `menu.{h,cpp}` so right-click context
 * menus and legacy Start menus never regress.
 *
 * Pure core (`AeroStartMenuState`, `ComputeAeroStartMenuLayout`) depends only
 * on `util/types.h` so host unit tests exercise the exact production logic.
 *
 * Layout:
 *   - Top header: command / app search input bar.
 *   - Left rail : Pinned Apps 2x4 grid (Terminal, Files, Browser, Editor,
 *                 Calculator, Settings, SysMon, Help) + Recent/Open docs list.
 *   - Right rail: ABI filter chips (All / DUET / PE64 / ELF) + All Installed
 *                 Apps scrollable list with color-coded ABI badges.
 *   - Footer    : User badge (the signed-in name) + Lock / Restart / S3 Sleep /
 *                 Shutdown power actions.
 *
 * Context: kernel renderer runs under CompositorLock; pure state is lock-free.
 */

namespace duetos::drivers::video
{

inline constexpr u32 kAeroStartPinnedCount = 8u;
inline constexpr u32 kAeroStartRecentMax = 4u;
inline constexpr u32 kAeroStartAllAppsMax = 48u;
inline constexpr u32 kAeroStartVisibleAppRows = 8u;
inline constexpr u32 kAeroStartAbiChipCount = 4u;
inline constexpr u32 kAeroStartQueryCap = 40u;
inline constexpr u32 kAeroStartLabelCap = 40u;
inline constexpr u32 kAeroStartKeywordsCap = 48u;
inline constexpr u32 kAeroStartPathCap = 64u;

// Key codes matching `drivers/input/ps2kbd.h` (verified via static_assert in .cpp).
inline constexpr u16 kAeroStartKeyEsc = 0x1Bu;
inline constexpr u16 kAeroStartKeyBackspace = 0x08u;
inline constexpr u16 kAeroStartKeyTab = 0x09u;
inline constexpr u16 kAeroStartKeyEnter = 0x0Au;
inline constexpr u16 kAeroStartKeyArrowUp = 0x100u;
inline constexpr u16 kAeroStartKeyArrowDown = 0x101u;
inline constexpr u16 kAeroStartKeyArrowLeft = 0x102u;
inline constexpr u16 kAeroStartKeyArrowRight = 0x103u;
inline constexpr u16 kAeroStartKeyDelete = 0x109u;

// ABI kind values matching `ShellAbiKind` (`theme.h`).
inline constexpr u8 kAeroStartAbiDuet = 0u;
inline constexpr u8 kAeroStartAbiPe64 = 1u;
inline constexpr u8 kAeroStartAbiElf = 2u;

enum class AeroStartAbiFilter : u8
{
    All = 0,
    Duet = 1,
    Pe64 = 2,
    Elf = 3,
};

enum class AeroStartActionKind : u8
{
    None = 0,
    LaunchRoleApp = 1,      // target = ThemeRole index
    DispatchMenuAction = 2, // target = menu_dispatch action_id (60.., 200..)
    OpenPath = 3,           // path = /duetfs/... or APPS/...
    OpenCommandPalette = 4, // label = initial query string
    LockScreen = 5,
    Restart = 6,
    SleepS3 = 7,
    Shutdown = 8,
};

enum class AeroStartHitZone : u8
{
    None = 0,
    Outside = 1,
    SearchBar = 2,
    PinnedTile = 3,
    RecentItem = 4,
    AbiChip = 5,
    AllAppRow = 6,
    PowerLock = 7,
    PowerRestart = 8,
    PowerSleep = 9,
    PowerShutdown = 10,
};

struct AeroStartRect
{
    u32 x;
    u32 y;
    u32 w;
    u32 h;

    [[nodiscard]] constexpr bool Contains(u32 px, u32 py) const noexcept
    {
        if (w == 0u || h == 0u)
        {
            return false;
        }
        const u64 x1 = static_cast<u64>(x) + static_cast<u64>(w);
        const u64 y1 = static_cast<u64>(y) + static_cast<u64>(h);
        return static_cast<u64>(px) >= static_cast<u64>(x) && static_cast<u64>(px) < x1 &&
               static_cast<u64>(py) >= static_cast<u64>(y) && static_cast<u64>(py) < y1;
    }
};

struct AeroStartAction
{
    AeroStartActionKind kind = AeroStartActionKind::None;
    u32 target = 0u;
    u8 abi_kind = kAeroStartAbiDuet;
    char label[kAeroStartLabelCap] = {};
    char path[kAeroStartPathCap] = {};

    [[nodiscard]] constexpr bool IsValid() const noexcept { return kind != AeroStartActionKind::None; }

    [[nodiscard]] constexpr explicit operator bool() const noexcept { return IsValid(); }
};

struct AeroStartPinnedSpec
{
    const char* label;
    u32 role_id;
    u8 abi_kind;
};

// Default 8 pinned apps in the left rail (2x4 tile grid).
inline constexpr AeroStartPinnedSpec kAeroStartPinnedApps[kAeroStartPinnedCount] = {
    {"Terminal", 17u, kAeroStartAbiDuet}, {"Files", 4u, kAeroStartAbiDuet},      {"Browser", 11u, kAeroStartAbiDuet},
    {"Editor", 1u, kAeroStartAbiDuet},    {"Calculator", 0u, kAeroStartAbiDuet}, {"Settings", 7u, kAeroStartAbiDuet},
    {"SysMon", 14u, kAeroStartAbiDuet},   {"Help", 10u, kAeroStartAbiDuet},
};

struct AeroStartRecentItem
{
    char title[kAeroStartLabelCap] = {};
    char path[kAeroStartPathCap] = {};
    u8 abi_kind = kAeroStartAbiDuet;
    bool used = false;
};

struct AeroStartAppEntry
{
    char label[kAeroStartLabelCap] = {};
    char keywords[kAeroStartKeywordsCap] = {};
    u32 action_id = 0u;
    u32 role_id = 0u;
    u8 abi_kind = kAeroStartAbiDuet;
    bool is_menu_action = false;
    bool is_pinned = false;
};

struct AeroStartHitResult
{
    AeroStartHitZone zone = AeroStartHitZone::None;
    u32 index = 0u;
};

struct AeroStartMenuLayout
{
    AeroStartRect panel;
    AeroStartRect search_bar;
    AeroStartRect left_rail;
    AeroStartRect right_rail;
    AeroStartRect pinned_tiles[kAeroStartPinnedCount];
    AeroStartRect recent_rows[kAeroStartRecentMax];
    AeroStartRect abi_chips[kAeroStartAbiChipCount];
    AeroStartRect app_rows[kAeroStartVisibleAppRows];
    AeroStartRect footer;
    AeroStartRect btn_lock;
    AeroStartRect btn_restart;
    AeroStartRect btn_sleep;
    AeroStartRect btn_shutdown;
    u32 visible_app_rows;
};

[[nodiscard]] constexpr const char* AeroStartAbiChipLabel(AeroStartAbiFilter filter) noexcept
{
    switch (filter)
    {
    case AeroStartAbiFilter::Duet:
        return "DUET";
    case AeroStartAbiFilter::Pe64:
        return "PE64";
    case AeroStartAbiFilter::Elf:
        return "ELF";
    case AeroStartAbiFilter::All:
    default:
        return "All";
    }
}

[[nodiscard]] constexpr const char* AeroStartAbiShortBadge(u8 abi_kind) noexcept
{
    switch (abi_kind)
    {
    case kAeroStartAbiPe64:
        return "PE64";
    case kAeroStartAbiElf:
        return "ELF";
    case kAeroStartAbiDuet:
    default:
        return "DUET";
    }
}

/// Compute two-column Aero-Fluent Start Menu geometry anchored above the
/// taskbar Start Orb (or centered when `centered == true`), clamped to screen.
[[nodiscard]] constexpr AeroStartMenuLayout ComputeAeroStartMenuLayout(u32 fb_w, u32 fb_h, u32 anchor_x, u32 taskbar_h,
                                                                       u32 top_strip_h, bool centered) noexcept
{
    AeroStartMenuLayout out{};
    if (fb_w < 320u || fb_h < 240u)
    {
        return out;
    }

    constexpr u32 kIdealW = 540u;
    constexpr u32 kIdealH = 408u;
    constexpr u32 kPad = 12u;
    constexpr u32 kSearchH = 30u;
    constexpr u32 kFooterH = 38u;
    constexpr u32 kGap = 8u;

    const u32 max_w = (fb_w > 20u) ? (fb_w - 20u) : fb_w;
    const u32 panel_w = (max_w > kIdealW) ? kIdealW : max_w;

    const u32 avail_h = (fb_h > taskbar_h + top_strip_h + 16u) ? (fb_h - taskbar_h - top_strip_h - 16u)
                                                               : ((fb_h > 40u) ? (fb_h - 40u) : fb_h);
    const u32 panel_h = (avail_h > kIdealH) ? kIdealH : avail_h;

    u32 panel_x = centered ? ((fb_w - panel_w) / 2u) : anchor_x;
    if (panel_x < 10u)
    {
        panel_x = 10u;
    }
    if (panel_x + panel_w + 10u > fb_w)
    {
        panel_x = (fb_w > panel_w + 10u) ? (fb_w - panel_w - 10u) : 0u;
    }

    const u32 min_y = top_strip_h + 6u;
    const u32 bottom_anchor = (fb_h > taskbar_h + 8u) ? (fb_h - taskbar_h - 8u) : fb_h;
    u32 panel_y = (bottom_anchor > panel_h) ? (bottom_anchor - panel_h) : min_y;
    if (panel_y < min_y)
    {
        panel_y = min_y;
    }

    out.panel = {panel_x, panel_y, panel_w, panel_h};
    out.search_bar = {panel_x + kPad, panel_y + kPad, panel_w - 2u * kPad, kSearchH};

    const u32 body_y = out.search_bar.y + out.search_bar.h + kGap;
    const u32 footer_y = (panel_y + panel_h > kFooterH) ? (panel_y + panel_h - kFooterH) : body_y;
    const u32 body_h = (footer_y > body_y + kGap) ? (footer_y - body_y - kGap) : 0u;

    const u32 inner_w = panel_w - 2u * kPad;
    const u32 left_w = (inner_w * 48u) / 100u;
    const u32 right_w = (inner_w > left_w + kGap) ? (inner_w - left_w - kGap) : 0u;

    out.left_rail = {panel_x + kPad, body_y, left_w, body_h};
    out.right_rail = {out.left_rail.x + left_w + kGap, body_y, right_w, body_h};

    // Left rail: "Pinned" header (16px) + 2x4 tile grid + "Recent" header (16px) + up to 4 rows.
    const u32 tile_top = out.left_rail.y + 18u;
    constexpr u32 kTileGap = 6u;
    const u32 tile_w = (left_w > kTileGap) ? (left_w - kTileGap) / 2u : left_w;
    const u32 tile_h = 34u;
    for (u32 i = 0u; i < kAeroStartPinnedCount; ++i)
    {
        const u32 col = i % 2u;
        const u32 row = i / 2u;
        const u32 tx = out.left_rail.x + col * (tile_w + kTileGap);
        const u32 ty = tile_top + row * (tile_h + kTileGap);
        if (ty + tile_h <= out.left_rail.y + out.left_rail.h)
        {
            out.pinned_tiles[i] = {tx, ty, tile_w, tile_h};
        }
    }

    const u32 recent_top = tile_top + 4u * (tile_h + kTileGap) + 18u;
    constexpr u32 kRecentRowH = 22u;
    for (u32 i = 0u; i < kAeroStartRecentMax; ++i)
    {
        const u32 ry = recent_top + i * (kRecentRowH + 2u);
        if (ry + kRecentRowH <= out.left_rail.y + out.left_rail.h)
        {
            out.recent_rows[i] = {out.left_rail.x, ry, left_w, kRecentRowH};
        }
    }

    // Right rail: ABI filter chips row + scrollable All Installed Apps rows.
    constexpr u32 kChipH = 22u;
    constexpr u32 kChipGap = 4u;
    const u32 chip_w = (right_w > (kAeroStartAbiChipCount - 1u) * kChipGap)
                           ? (right_w - (kAeroStartAbiChipCount - 1u) * kChipGap) / kAeroStartAbiChipCount
                           : 0u;
    for (u32 i = 0u; i < kAeroStartAbiChipCount; ++i)
    {
        out.abi_chips[i] = {out.right_rail.x + i * (chip_w + kChipGap), out.right_rail.y, chip_w, kChipH};
    }

    const u32 apps_top = out.right_rail.y + kChipH + 8u;
    constexpr u32 kAppRowH = 28u;
    constexpr u32 kAppRowGap = 3u;
    u32 vis_rows = 0u;
    for (u32 i = 0u; i < kAeroStartVisibleAppRows; ++i)
    {
        const u32 ry = apps_top + i * (kAppRowH + kAppRowGap);
        if (ry + kAppRowH <= out.right_rail.y + out.right_rail.h)
        {
            out.app_rows[i] = {out.right_rail.x, ry, right_w, kAppRowH};
            ++vis_rows;
        }
    }
    out.visible_app_rows = vis_rows;

    // Footer strip: user identity on left, 4 compact power buttons on right.
    out.footer = {panel_x, footer_y, panel_w, kFooterH};
    const u32 btn_h = 24u;
    const u32 btn_y = footer_y + (kFooterH - btn_h) / 2u;
    constexpr u32 kBtnGap = 5u;
    constexpr u32 kShutW = 74u;
    constexpr u32 kSleepW = 64u;
    constexpr u32 kRestartW = 62u;
    constexpr u32 kLockW = 48u;

    u32 rx = panel_x + panel_w - kPad;
    if (rx >= kShutW)
    {
        rx -= kShutW;
        out.btn_shutdown = {rx, btn_y, kShutW, btn_h};
    }
    if (rx >= kSleepW + kBtnGap)
    {
        rx -= (kSleepW + kBtnGap);
        out.btn_sleep = {rx, btn_y, kSleepW, btn_h};
    }
    if (rx >= kRestartW + kBtnGap)
    {
        rx -= (kRestartW + kBtnGap);
        out.btn_restart = {rx, btn_y, kRestartW, btn_h};
    }
    if (rx >= kLockW + kBtnGap)
    {
        rx -= (kLockW + kBtnGap);
        out.btn_lock = {rx, btn_y, kLockW, btn_h};
    }

    return out;
}

namespace detail
{

[[nodiscard]] constexpr char AeroStartToLower(char c) noexcept
{
    if (c >= 'A' && c <= 'Z')
    {
        return static_cast<char>(c + ('a' - 'A'));
    }
    return c;
}

constexpr void AeroStartCopyStr(char* dst, u32 cap, const char* src) noexcept
{
    if (dst == nullptr || cap == 0u)
    {
        return;
    }
    if (src == nullptr)
    {
        dst[0] = '\0';
        return;
    }
    u32 i = 0u;
    while (src[i] != '\0' && i + 1u < cap)
    {
        dst[i] = src[i];
        ++i;
    }
    dst[i] = '\0';
}

[[nodiscard]] constexpr bool AeroStartContainsCI(const char* hay, const char* needle) noexcept
{
    if (needle == nullptr || needle[0] == '\0')
    {
        return true;
    }
    if (hay == nullptr || hay[0] == '\0')
    {
        return false;
    }
    for (u32 i = 0u; hay[i] != '\0'; ++i)
    {
        u32 j = 0u;
        while (needle[j] != '\0' && hay[i + j] != '\0' && AeroStartToLower(hay[i + j]) == AeroStartToLower(needle[j]))
        {
            ++j;
        }
        if (needle[j] == '\0')
        {
            return true;
        }
    }
    return false;
}

} // namespace detail

inline constexpr u32 kAeroStartActionPe64Prompt = 9001u;
inline constexpr u32 kAeroStartActionElfShell = 9002u;

/// Pure host-testable state machine for the Two-Column Aero-Fluent Start Menu.
class AeroStartMenuState
{
  public:
    constexpr void ResetDefaults() noexcept
    {
        app_count_ = 0u;
        recent_count_ = 0u;
        abi_filter_ = AeroStartAbiFilter::All;
        focus_col_ = 0u; // 0 = Pinned left rail, 1 = All Apps right rail
        selected_pinned_ = 0u;
        selected_app_ = 0u;
        app_scroll_ = 0u;
        hover_zone_ = AeroStartHitZone::None;
        hover_index_ = 0u;
        query_len_ = 0u;
        query_[0] = '\0';
        pending_action_ = {};
        if (user_label_[0] == '\0')
        {
            detail::AeroStartCopyStr(user_label_, kAeroStartLabelCap, "user");
        }

        // Built-in DUET native apps (all ThemeRole entries + system utilities).
        AddInstalledRoleApp("Terminal", "shell console cli prompt cmd term bash", 17u, kAeroStartAbiDuet, true);
        AddInstalledRoleApp("Files", "explorer duetfs disk ramfs file manager folder", 4u, kAeroStartAbiDuet, true);
        AddInstalledRoleApp("Browser", "web http html internet surf", 11u, kAeroStartAbiDuet, true);
        AddInstalledRoleApp("Editor", "notes notepad text write memo", 1u, kAeroStartAbiDuet, true);
        AddInstalledRoleApp("Calculator", "calc math arithmetic numbers", 0u, kAeroStartAbiDuet, true);
        AddInstalledRoleApp("Settings", "appearance theme aero style prefs config", 7u, kAeroStartAbiDuet, true);
        AddInstalledRoleApp("SysMon", "system monitor cpu ram perf stats", 14u, kAeroStartAbiDuet, true);
        AddInstalledRoleApp("Help", "manual shortcuts guide docs keys", 10u, kAeroStartAbiDuet, true);
        AddInstalledRoleApp("Task Manager", "processes kill cpu tasks taskman", 2u, kAeroStartAbiDuet, false);
        AddInstalledRoleApp("Kernel Log", "klog dmesg diagnostics log", 3u, kAeroStartAbiDuet, false);
        AddInstalledRoleApp("Clock", "time stopwatch alarm timer watch", 5u, kAeroStartAbiDuet, false);
        AddInstalledRoleApp("GFX Demo", "vulkan graphics 3d benchmark", 6u, kAeroStartAbiDuet, false);
        AddInstalledRoleApp("Image Viewer", "photo png bmp viewer picture", 8u, kAeroStartAbiDuet, false);
        AddInstalledRoleApp("Calendar", "date month schedule events", 12u, kAeroStartAbiDuet, false);
        AddInstalledRoleApp("Hex Viewer", "binary hex inspector dump", 15u, kAeroStartAbiDuet, false);
        AddInstalledRoleApp("Character Map", "unicode glyphs font charmap", 16u, kAeroStartAbiDuet, false);
        AddInstalledMenuApp("Network Status", "net dhcp ethernet wg0 ip wifi", 60u, kAeroStartAbiDuet);
        AddInstalledMenuApp("Device Manager", "pci usb virtio acpi hardware", 61u, kAeroStartAbiDuet);
        AddInstalledMenuApp("Firewall", "wireguard security rules ports", 62u, kAeroStartAbiDuet);
        AddInstalledMenuApp("Kernel Debugger", "dbg inspect registers memory", 63u, kAeroStartAbiDuet);
        // 51 = core::kMenuActionToggleOsk (menu_dispatch.h); this header is
        // freestanding, so the id is repeated here.
        AddInstalledMenuApp("On-Screen Keyboard", "osk touch a11y keyboard virtual keys", 51u, kAeroStartAbiDuet);

        // Built-in PE64 & ELF entries in a non-colliding action band (above /APPS 200+slot).
        AddInstalledMenuApp("Win32 PE64 Launcher", "pe64 windows exe d3d11", kAeroStartActionPe64Prompt,
                            kAeroStartAbiPe64);
        AddInstalledMenuApp("Linux ELF Shell", "elf linux bash io_uring", kAeroStartActionElfShell, kAeroStartAbiElf);

        // Default recent documents / paths.
        AddRecentDoc("/duetfs/home", "/duetfs/home", kAeroStartAbiDuet);
        AddRecentDoc("theme.h", "/duetfs/projects/duetos/theme.h", kAeroStartAbiDuet);
        AddRecentDoc("Studio3D.exe", "APPS/STUDIO3D.EXE", kAeroStartAbiPe64);
        AddRecentDoc("wg0.conf", "/duetfs/etc/wg0.conf", kAeroStartAbiElf);

        RebuildFiltered();
    }

    constexpr bool AddInstalledRoleApp(const char* label, const char* keywords, u32 role_id, u8 abi_kind,
                                       bool pinned = false) noexcept
    {
        if (label == nullptr || label[0] == '\0' || app_count_ >= kAeroStartAllAppsMax)
        {
            return false;
        }
        AeroStartAppEntry& e = apps_[app_count_++];
        e = {};
        detail::AeroStartCopyStr(e.label, kAeroStartLabelCap, label);
        detail::AeroStartCopyStr(e.keywords, kAeroStartKeywordsCap, keywords);
        e.role_id = role_id;
        e.abi_kind = abi_kind;
        e.is_menu_action = false;
        e.is_pinned = pinned;
        return true;
    }

    constexpr bool AddInstalledMenuApp(const char* label, const char* keywords, u32 action_id, u8 abi_kind,
                                       bool pinned = false) noexcept
    {
        if (label == nullptr || label[0] == '\0' || app_count_ >= kAeroStartAllAppsMax)
        {
            return false;
        }
        AeroStartAppEntry& e = apps_[app_count_++];
        e = {};
        detail::AeroStartCopyStr(e.label, kAeroStartLabelCap, label);
        detail::AeroStartCopyStr(e.keywords, kAeroStartKeywordsCap, keywords);
        e.action_id = action_id;
        e.abi_kind = abi_kind;
        e.is_menu_action = true;
        e.is_pinned = pinned;
        return true;
    }

    constexpr bool AddRecentDoc(const char* title, const char* path, u8 abi_kind) noexcept
    {
        if (title == nullptr || title[0] == '\0' || recent_count_ >= kAeroStartRecentMax)
        {
            return false;
        }
        AeroStartRecentItem& r = recents_[recent_count_++];
        r = {};
        detail::AeroStartCopyStr(r.title, kAeroStartLabelCap, title);
        detail::AeroStartCopyStr(r.path, kAeroStartPathCap, path);
        r.abi_kind = abi_kind;
        r.used = true;
        return true;
    }

    constexpr void ClearRecentDocs() noexcept
    {
        recent_count_ = 0u;
        for (u32 i = 0u; i < kAeroStartRecentMax; ++i)
        {
            recents_[i] = {};
        }
    }

    constexpr void SetUserLabel(const char* label) noexcept
    {
        if (label != nullptr && label[0] != '\0')
        {
            detail::AeroStartCopyStr(user_label_, kAeroStartLabelCap, label);
        }
    }

    constexpr void Open() noexcept
    {
        if (app_count_ == 0u)
        {
            ResetDefaults();
        }
        open_ = true;
        query_len_ = 0u;
        query_[0] = '\0';
        abi_filter_ = AeroStartAbiFilter::All;
        focus_col_ = 0u;
        selected_pinned_ = 0u;
        selected_app_ = 0u;
        app_scroll_ = 0u;
        hover_zone_ = AeroStartHitZone::None;
        hover_index_ = 0u;
        pending_action_ = {};
        RebuildFiltered();
    }

    constexpr void Close(bool clear_pending = true) noexcept
    {
        open_ = false;
        query_len_ = 0u;
        query_[0] = '\0';
        hover_zone_ = AeroStartHitZone::None;
        hover_index_ = 0u;
        if (clear_pending)
        {
            pending_action_ = {};
        }
    }

    /// Forget what one session left here, for the desktop handover: closed,
    /// no query, no pending action, the signed-in name back to the neutral
    /// default, and the app / recent lists rebuilt from the built-in set
    /// (they carried the previous session's window titles).
    constexpr void ResetForLogout() noexcept
    {
        Close(true);
        for (u32 i = 0u; i < kAeroStartLabelCap; ++i)
        {
            user_label_[i] = '\0';
        }
        ClearRecentDocs();
        ResetDefaults();
    }

    constexpr void Toggle() noexcept
    {
        if (open_)
        {
            Close(true);
        }
        else
        {
            Open();
        }
    }

    [[nodiscard]] constexpr bool IsOpen() const noexcept { return open_; }
    [[nodiscard]] constexpr AeroStartAbiFilter AbiFilter() const noexcept { return abi_filter_; }
    [[nodiscard]] constexpr const char* Query() const noexcept { return query_; }
    [[nodiscard]] constexpr u32 QueryLength() const noexcept { return query_len_; }
    [[nodiscard]] constexpr const char* UserLabel() const noexcept { return user_label_; }
    [[nodiscard]] constexpr u32 TotalAppCount() const noexcept { return app_count_; }
    [[nodiscard]] constexpr u32 FilteredCount() const noexcept { return filtered_count_; }
    [[nodiscard]] constexpr u32 RecentCount() const noexcept { return recent_count_; }
    [[nodiscard]] constexpr u32 FocusColumn() const noexcept { return focus_col_; }
    [[nodiscard]] constexpr u32 SelectedPinnedIndex() const noexcept { return selected_pinned_; }
    [[nodiscard]] constexpr u32 SelectedAppIndex() const noexcept { return selected_app_; }
    [[nodiscard]] constexpr u32 AppScrollOffset() const noexcept { return app_scroll_; }
    [[nodiscard]] constexpr AeroStartHitZone HoverZone() const noexcept { return hover_zone_; }
    [[nodiscard]] constexpr u32 HoverIndex() const noexcept { return hover_index_; }

    [[nodiscard]] constexpr const AeroStartAppEntry* FilteredEntryAt(u32 idx) const noexcept
    {
        if (idx >= filtered_count_)
        {
            return nullptr;
        }
        return &apps_[filtered_[idx]];
    }

    [[nodiscard]] constexpr const AeroStartRecentItem* RecentAt(u32 idx) const noexcept
    {
        if (idx >= recent_count_)
        {
            return nullptr;
        }
        return &recents_[idx];
    }

    constexpr void SetAbiFilter(AeroStartAbiFilter filter) noexcept
    {
        abi_filter_ = filter;
        focus_col_ = 1u;
        RebuildFiltered();
    }

    constexpr void CycleAbiFilter() noexcept
    {
        const u8 next = static_cast<u8>((static_cast<u8>(abi_filter_) + 1u) % kAeroStartAbiChipCount);
        SetAbiFilter(static_cast<AeroStartAbiFilter>(next));
    }

    constexpr void SetQuery(const char* q) noexcept
    {
        query_len_ = 0u;
        query_[0] = '\0';
        if (q != nullptr)
        {
            while (q[query_len_] != '\0' && query_len_ + 1u < kAeroStartQueryCap)
            {
                query_[query_len_] = q[query_len_];
                ++query_len_;
            }
            query_[query_len_] = '\0';
        }
        if (query_len_ > 0u)
        {
            focus_col_ = 1u;
        }
        RebuildFiltered();
    }

    constexpr void RebuildFiltered() noexcept
    {
        filtered_count_ = 0u;
        for (u32 i = 0u; i < app_count_; ++i)
        {
            const AeroStartAppEntry& e = apps_[i];
            if (!MatchesAbiFilter(e.abi_kind))
            {
                continue;
            }
            if (query_len_ > 0u && !detail::AeroStartContainsCI(e.label, query_) &&
                !detail::AeroStartContainsCI(e.keywords, query_))
            {
                continue;
            }
            filtered_[filtered_count_++] = i;
        }
        selected_app_ = 0u;
        app_scroll_ = 0u;
    }

    [[nodiscard]] constexpr AeroStartHitResult HitTest(u32 x, u32 y, const AeroStartMenuLayout& layout) const noexcept
    {
        if (!open_ || !layout.panel.Contains(x, y))
        {
            return {open_ ? AeroStartHitZone::Outside : AeroStartHitZone::None, 0u};
        }
        if (layout.search_bar.Contains(x, y))
        {
            return {AeroStartHitZone::SearchBar, 0u};
        }
        for (u32 i = 0u; i < kAeroStartAbiChipCount; ++i)
        {
            if (layout.abi_chips[i].Contains(x, y))
            {
                return {AeroStartHitZone::AbiChip, i};
            }
        }
        for (u32 i = 0u; i < kAeroStartPinnedCount; ++i)
        {
            if (layout.pinned_tiles[i].Contains(x, y))
            {
                return {AeroStartHitZone::PinnedTile, i};
            }
        }
        for (u32 i = 0u; i < recent_count_ && i < kAeroStartRecentMax; ++i)
        {
            if (layout.recent_rows[i].Contains(x, y))
            {
                return {AeroStartHitZone::RecentItem, i};
            }
        }
        for (u32 i = 0u; i < layout.visible_app_rows && i < kAeroStartVisibleAppRows; ++i)
        {
            if (layout.app_rows[i].Contains(x, y))
            {
                const u32 abs_idx = app_scroll_ + i;
                if (abs_idx < filtered_count_)
                {
                    return {AeroStartHitZone::AllAppRow, abs_idx};
                }
            }
        }
        if (layout.btn_lock.Contains(x, y))
        {
            return {AeroStartHitZone::PowerLock, 0u};
        }
        if (layout.btn_restart.Contains(x, y))
        {
            return {AeroStartHitZone::PowerRestart, 0u};
        }
        if (layout.btn_sleep.Contains(x, y))
        {
            return {AeroStartHitZone::PowerSleep, 0u};
        }
        if (layout.btn_shutdown.Contains(x, y))
        {
            return {AeroStartHitZone::PowerShutdown, 0u};
        }
        return {AeroStartHitZone::None, 0u};
    }

    constexpr bool TrackHover(u32 x, u32 y, const AeroStartMenuLayout& layout) noexcept
    {
        if (!open_)
        {
            return false;
        }
        const AeroStartHitResult hit = HitTest(x, y, layout);
        if (hit.zone == hover_zone_ && hit.index == hover_index_)
        {
            return false;
        }
        hover_zone_ = hit.zone;
        hover_index_ = hit.index;
        if (hit.zone == AeroStartHitZone::PinnedTile)
        {
            focus_col_ = 0u;
            selected_pinned_ = hit.index;
        }
        else if (hit.zone == AeroStartHitZone::AllAppRow && hit.index < filtered_count_)
        {
            focus_col_ = 1u;
            selected_app_ = hit.index;
        }
        return true;
    }

    constexpr bool HandleClick(u32 x, u32 y, const AeroStartMenuLayout& layout) noexcept
    {
        if (!open_)
        {
            return false;
        }
        const AeroStartHitResult hit = HitTest(x, y, layout);
        switch (hit.zone)
        {
        case AeroStartHitZone::Outside:
            Close(true);
            return true;
        case AeroStartHitZone::SearchBar:
            focus_col_ = 1u;
            return true;
        case AeroStartHitZone::AbiChip:
            if (hit.index < kAeroStartAbiChipCount)
            {
                SetAbiFilter(static_cast<AeroStartAbiFilter>(hit.index));
            }
            return true;
        case AeroStartHitZone::PinnedTile:
            if (hit.index < kAeroStartPinnedCount)
            {
                ActivatePinned(hit.index);
            }
            return true;
        case AeroStartHitZone::RecentItem:
            if (hit.index < recent_count_)
            {
                ActivateRecent(hit.index);
            }
            return true;
        case AeroStartHitZone::AllAppRow:
            if (hit.index < filtered_count_)
            {
                ActivateFilteredApp(hit.index);
            }
            return true;
        case AeroStartHitZone::PowerLock:
            TriggerPower(AeroStartActionKind::LockScreen, "Lock Screen");
            return true;
        case AeroStartHitZone::PowerRestart:
            TriggerPower(AeroStartActionKind::Restart, "Restart");
            return true;
        case AeroStartHitZone::PowerSleep:
            TriggerPower(AeroStartActionKind::SleepS3, "Sleep (S3)");
            return true;
        case AeroStartHitZone::PowerShutdown:
            TriggerPower(AeroStartActionKind::Shutdown, "Shutdown");
            return true;
        case AeroStartHitZone::None:
        default:
            return true;
        }
    }

    constexpr bool FeedKey(u16 key_code) noexcept
    {
        if (!open_)
        {
            return false;
        }
        switch (key_code)
        {
        case kAeroStartKeyEsc:
            Close(true);
            return true;
        case kAeroStartKeyTab:
            focus_col_ = (focus_col_ == 0u) ? 1u : 0u;
            return true;
        case kAeroStartKeyArrowLeft:
            if (focus_col_ == 1u)
            {
                focus_col_ = 0u;
            }
            else if ((selected_pinned_ % 2u) == 1u)
            {
                --selected_pinned_;
            }
            return true;
        case kAeroStartKeyArrowRight:
            if (focus_col_ == 0u)
            {
                if ((selected_pinned_ % 2u) == 0u && selected_pinned_ + 1u < kAeroStartPinnedCount)
                {
                    ++selected_pinned_;
                }
                else
                {
                    focus_col_ = 1u;
                }
            }
            else
            {
                CycleAbiFilter();
            }
            return true;
        case kAeroStartKeyArrowUp:
            if (focus_col_ == 0u)
            {
                if (selected_pinned_ >= 2u)
                {
                    selected_pinned_ -= 2u;
                }
                else
                {
                    selected_pinned_ = (selected_pinned_ + kAeroStartPinnedCount - 2u) % kAeroStartPinnedCount;
                }
            }
            else if (filtered_count_ > 0u)
            {
                selected_app_ = (selected_app_ == 0u) ? (filtered_count_ - 1u) : (selected_app_ - 1u);
                EnsureAppVisible();
            }
            return true;
        case kAeroStartKeyArrowDown:
            if (focus_col_ == 0u)
            {
                selected_pinned_ = (selected_pinned_ + 2u) % kAeroStartPinnedCount;
            }
            else if (filtered_count_ > 0u)
            {
                selected_app_ = (selected_app_ + 1u) % filtered_count_;
                EnsureAppVisible();
            }
            return true;
        case kAeroStartKeyBackspace:
            if (query_len_ > 0u)
            {
                --query_len_;
                query_[query_len_] = '\0';
                RebuildFiltered();
            }
            return true;
        case kAeroStartKeyDelete:
            if (query_len_ > 0u)
            {
                query_len_ = 0u;
                query_[0] = '\0';
                RebuildFiltered();
            }
            return true;
        case kAeroStartKeyEnter:
            if (focus_col_ == 0u && query_len_ == 0u)
            {
                ActivatePinned(selected_pinned_);
            }
            else if (filtered_count_ > 0u)
            {
                ActivateFilteredApp(selected_app_);
            }
            else if (query_len_ > 0u)
            {
                pending_action_ = {};
                pending_action_.kind = AeroStartActionKind::OpenCommandPalette;
                detail::AeroStartCopyStr(pending_action_.label, kAeroStartLabelCap, query_);
                Close(false);
            }
            return true;
        default:
            return false;
        }
    }

    constexpr bool FeedChar(char c) noexcept
    {
        if (!open_)
        {
            return false;
        }
        if (c == '\b' || c == 0x7F)
        {
            return FeedKey(kAeroStartKeyBackspace);
        }
        if (c == '\n' || c == '\r')
        {
            return FeedKey(kAeroStartKeyEnter);
        }
        if (c == 0x1B)
        {
            return FeedKey(kAeroStartKeyEsc);
        }
        const unsigned char uc = static_cast<unsigned char>(c);
        if (uc < 0x20u || uc >= 0x7Fu)
        {
            return false;
        }
        if (query_len_ + 1u < kAeroStartQueryCap)
        {
            query_[query_len_++] = c;
            query_[query_len_] = '\0';
            focus_col_ = 1u;
            RebuildFiltered();
        }
        return true;
    }

    [[nodiscard]] constexpr AeroStartAction TakePendingAction() noexcept
    {
        const AeroStartAction act = pending_action_;
        pending_action_ = {};
        return act;
    }

  private:
    [[nodiscard]] constexpr bool MatchesAbiFilter(u8 abi_kind) const noexcept
    {
        switch (abi_filter_)
        {
        case AeroStartAbiFilter::Duet:
            return abi_kind == kAeroStartAbiDuet;
        case AeroStartAbiFilter::Pe64:
            return abi_kind == kAeroStartAbiPe64;
        case AeroStartAbiFilter::Elf:
            return abi_kind == kAeroStartAbiElf;
        case AeroStartAbiFilter::All:
        default:
            return true;
        }
    }

    constexpr void EnsureAppVisible() noexcept
    {
        if (selected_app_ < app_scroll_)
        {
            app_scroll_ = selected_app_;
        }
        else if (selected_app_ >= app_scroll_ + kAeroStartVisibleAppRows)
        {
            app_scroll_ = selected_app_ - kAeroStartVisibleAppRows + 1u;
        }
    }

    constexpr void ActivatePinned(u32 idx) noexcept
    {
        const AeroStartPinnedSpec& p = kAeroStartPinnedApps[idx];
        pending_action_ = {};
        pending_action_.kind = AeroStartActionKind::LaunchRoleApp;
        pending_action_.target = p.role_id;
        pending_action_.abi_kind = p.abi_kind;
        detail::AeroStartCopyStr(pending_action_.label, kAeroStartLabelCap, p.label);
        Close(false);
    }

    constexpr void ActivateRecent(u32 idx) noexcept
    {
        const AeroStartRecentItem& r = recents_[idx];
        pending_action_ = {};
        pending_action_.kind = AeroStartActionKind::OpenPath;
        pending_action_.abi_kind = r.abi_kind;
        detail::AeroStartCopyStr(pending_action_.label, kAeroStartLabelCap, r.title);
        detail::AeroStartCopyStr(pending_action_.path, kAeroStartPathCap, r.path);
        Close(false);
    }

    constexpr void ActivateFilteredApp(u32 filtered_idx) noexcept
    {
        const AeroStartAppEntry& e = apps_[filtered_[filtered_idx]];
        pending_action_ = {};
        pending_action_.kind =
            e.is_menu_action ? AeroStartActionKind::DispatchMenuAction : AeroStartActionKind::LaunchRoleApp;
        pending_action_.target = e.is_menu_action ? e.action_id : e.role_id;
        pending_action_.abi_kind = e.abi_kind;
        detail::AeroStartCopyStr(pending_action_.label, kAeroStartLabelCap, e.label);
        Close(false);
    }

    constexpr void TriggerPower(AeroStartActionKind kind, const char* label) noexcept
    {
        pending_action_ = {};
        pending_action_.kind = kind;
        detail::AeroStartCopyStr(pending_action_.label, kAeroStartLabelCap, label);
        Close(false);
    }

    bool open_ = false;
    AeroStartAbiFilter abi_filter_ = AeroStartAbiFilter::All;
    u32 focus_col_ = 0u;
    u32 selected_pinned_ = 0u;
    u32 selected_app_ = 0u;
    u32 app_scroll_ = 0u;
    AeroStartHitZone hover_zone_ = AeroStartHitZone::None;
    u32 hover_index_ = 0u;
    u32 query_len_ = 0u;
    char query_[kAeroStartQueryCap] = {};
    char user_label_[kAeroStartLabelCap] = {};
    AeroStartAppEntry apps_[kAeroStartAllAppsMax] = {};
    u32 app_count_ = 0u;
    u32 filtered_[kAeroStartAllAppsMax] = {};
    u32 filtered_count_ = 0u;
    AeroStartRecentItem recents_[kAeroStartRecentMax] = {};
    u32 recent_count_ = 0u;
    AeroStartAction pending_action_ = {};
};

// ---------------------------------------------------------------------------
// Kernel-side Two-Column Aero-Fluent Start Menu hooks (implemented in .cpp).
// ---------------------------------------------------------------------------

void AeroStartMenuOpen(u32 anchor_x = 10u);
void AeroStartMenuClose();
/// Desktop handover (login.cpp kDesktopScrubHooks): the menu passes to
/// another session closed and empty (AeroStartMenuState::ResetForLogout),
/// with no input-line mark. Caller holds the compositor lock.
void AeroStartMenuResetForLogout();
void AeroStartMenuToggle(u32 anchor_x = 10u);
bool AeroStartMenuIsOpen();
void AeroStartMenuRedraw();
AeroStartHitResult AeroStartMenuHitTest(u32 x, u32 y);
bool AeroStartMenuContains(u32 x, u32 y);
bool AeroStartMenuHandleMouse(u32 x, u32 y, bool click);
bool AeroStartMenuFeedKey(u16 key_code);
bool AeroStartMenuFeedChar(char ch);
AeroStartAction AeroStartMenuTakePendingAction();
/// True when a non-Local line (drivers/input/input_source.h) opened or fed the
/// menu since it last opened: the taken action then has to run on the Remote
/// line, never as the console. Still valid after the menu closed. Read it
/// with the take, under the compositor lock.
bool AeroStartMenuNeedsRemoteLine();
void AeroStartMenuRefreshUserApps();

} // namespace duetos::drivers::video
