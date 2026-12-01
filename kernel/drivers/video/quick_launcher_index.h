#pragma once

#include "util/types.h"

/*
 * DuetOS Aurora Quick-Search / Command Palette — pure index, fuzzy
 * matcher, layout calculator, and state machine.
 *
 * Intentionally kernel-dependency-free (depends only on util/types.h)
 * so host-side ASan/UBSan tests (`tests/host/test_quick_launcher.cpp`)
 * can exercise the exact production catalog, scoring, navigation,
 * geometry, and action-dispatch logic directly in milliseconds.
 */

namespace duetos::drivers::video
{

inline constexpr u32 kQuickLauncherQueryCap = 48;
inline constexpr u32 kQuickLauncherMaxEntries = 96;
inline constexpr u32 kQuickLauncherVisibleRows = 8;
inline constexpr u32 kQuickLauncherTitleCap = 48;
inline constexpr u32 kQuickLauncherSubtitleCap = 40;
inline constexpr u32 kQuickLauncherKeywordsCap = 64;

// Key constants matching drivers/input/ps2kbd.h (static_asserted in
// quick_launcher.cpp to stay invariant without pulling in driver headers).
inline constexpr u16 kQuickKeyEsc = 0x1B;
inline constexpr u16 kQuickKeyBackspace = 0x08;
inline constexpr u16 kQuickKeyTab = 0x09;
inline constexpr u16 kQuickKeyEnter = 0x0A;
inline constexpr u16 kQuickKeyArrowUp = 0x100;
inline constexpr u16 kQuickKeyArrowDown = 0x101;
inline constexpr u16 kQuickKeyHome = 0x104;
inline constexpr u16 kQuickKeyEnd = 0x105;
inline constexpr u16 kQuickKeyPageUp = 0x106;
inline constexpr u16 kQuickKeyPageDown = 0x107;
inline constexpr u16 kQuickKeyDelete = 0x109;

inline constexpr u8 kQuickModShift = 1U << 0;

enum class QuickLaunchKind : u8
{
    None = 0,
    App = 1,
    Window = 2,
    Action = 3,
};

enum class QuickLaunchCommand : u16
{
    None = 0,
    // Launch/focus built-in ThemeRole application (`target` = ThemeRole index).
    OpenRoleApp = 1,
    // Raise Settings window and switch active tab (`target` = settings::Panel index).
    OpenSettingsPanel = 2,
    // Dispatch a menu_dispatch.cpp action id (`target` = menu action id:
    // 60=Network Status, 61=Device Manager, 62=Firewall, 63=Debugger, 200+=user app).
    DispatchMenuActionId = 3,
    // Focus / un-minimize an existing window (`target` = generation-tagged public HWND).
    FocusWindow = 4,
    // Toggle desktop overlays/flyouts directly.
    ToggleMagnifier = 5,
    ToggleVolumeFlyout = 6,
    ToggleNetPanel = 7,
    ToggleCalendarPopup = 8,
    // Quick system actions requested by command palette spec.
    ThemeAuroraDark = 10,
    ThemeAuroraLight = 11,
    ThemeClassic = 12,
    ShowDesktop = 13,
    Screenshot = 14,
    LockScreen = 15,
    TileLeft = 16,
    TileRight = 17,
};

struct QuickLaunchAction
{
    QuickLaunchKind kind = QuickLaunchKind::None;
    QuickLaunchCommand cmd = QuickLaunchCommand::None;
    u32 target = 0;
    u32 menu_action_id = 0;
    char label[kQuickLauncherTitleCap] = {};

    [[nodiscard]] constexpr bool IsValid() const
    {
        return kind != QuickLaunchKind::None && cmd != QuickLaunchCommand::None;
    }

    [[nodiscard]] constexpr explicit operator bool() const { return IsValid(); }
};

struct QuickLaunchItem
{
    QuickLaunchKind kind = QuickLaunchKind::None;
    QuickLaunchCommand cmd = QuickLaunchCommand::None;
    u32 target = 0;
    u32 menu_action_id = 0;
    bool window_visible = false;
    bool window_active = false;
    bool window_minimized = false;
    char title[kQuickLauncherTitleCap] = {};
    char subtitle[kQuickLauncherSubtitleCap] = {};
    char keywords[kQuickLauncherKeywordsCap] = {};
};

struct QuickLaunchMatch
{
    u32 catalog_index = 0;
    i32 score = 0;
    QuickLaunchKind kind = QuickLaunchKind::None;
};

struct QuickLauncherCatalogSpec
{
    const char* title;
    const char* subtitle;
    const char* keywords;
    QuickLaunchCommand cmd;
    u32 target;
    u32 menu_action_id;
};

// Built-in applications, Settings sub-panels, viewers, and desktop utilities
// (32 entries, covering all 18 ThemeRole apps, 4 bespoke viewers, 6 Settings
// sub-panels, and 4 interactive desktop applets).
inline constexpr QuickLauncherCatalogSpec kQuickLaunchBuiltInApps[] = {
    {"Calculator", "Built-in App", "calc math arithmetic numbers", QuickLaunchCommand::OpenRoleApp, 0U, 100U},
    {"Notepad", "Built-in App", "notes text editor write memo", QuickLaunchCommand::OpenRoleApp, 1U, 101U},
    {"Task Manager", "System Tool", "taskman processes cpu kill memory", QuickLaunchCommand::OpenRoleApp, 2U, 102U},
    {"Kernel Log", "System Tool", "klog logview dmesg diagnostics", QuickLaunchCommand::OpenRoleApp, 3U, 103U},
    {"Files", "Built-in App", "file manager explorer disk ramfs trash", QuickLaunchCommand::OpenRoleApp, 4U, 104U},
    {"Clock", "Built-in App", "time stopwatch timer alarm watch", QuickLaunchCommand::OpenRoleApp, 5U, 105U},
    {"GFX Demo", "Built-in App", "graphics benchmark vulkan 3d render", QuickLaunchCommand::OpenRoleApp, 6U, 106U},
    {"Settings", "Preferences", "preferences config control panel theme", QuickLaunchCommand::OpenRoleApp, 7U, 107U},
    {"Image Viewer", "Built-in App", "picture photo bmp png tga viewer", QuickLaunchCommand::OpenRoleApp, 8U, 108U},
    {"About DuetOS", "System Info", "about version os build credits", QuickLaunchCommand::OpenRoleApp, 9U, 109U},
    {"Help", "Documentation", "shortcuts manual docs guide f1", QuickLaunchCommand::OpenRoleApp, 10U, 110U},
    {"Browser", "Built-in App", "web internet http html url surf", QuickLaunchCommand::OpenRoleApp, 11U, 111U},
    {"Calendar", "Built-in App", "date month schedule events planner", QuickLaunchCommand::OpenRoleApp, 12U, 112U},
    {"Notifications", "Built-in App", "notify alerts toast message center", QuickLaunchCommand::OpenRoleApp, 13U, 113U},
    {"System Monitor", "System Tool", "sysmon performance cpu ram stats", QuickLaunchCommand::OpenRoleApp, 14U, 114U},
    {"Hex Viewer", "Utility", "hex binary inspector dump bytes", QuickLaunchCommand::OpenRoleApp, 15U, 115U},
    {"Character Map", "Utility", "charmap glyph unicode ascii font", QuickLaunchCommand::OpenRoleApp, 16U, 116U},
    {"Terminal", "System Tool", "shell console cli prompt command", QuickLaunchCommand::OpenRoleApp, 17U, 117U},
    {"Network Status", "System Tool", "netstatus ip dhcp ethernet wifi nic", QuickLaunchCommand::DispatchMenuActionId,
     60U, 60U},
    {"Device Manager", "System Tool", "devicemgr hardware pci usb acpi", QuickLaunchCommand::DispatchMenuActionId, 61U,
     61U},
    {"Firewall", "Security", "firewall rules packets ports filter", QuickLaunchCommand::DispatchMenuActionId, 62U, 62U},
    {"DuetOS Debugger", "Developer", "dbg inspect kernel memory registers", QuickLaunchCommand::DispatchMenuActionId,
     63U, 63U},
    {"General Settings", "Settings Panel", "settings appearance theme opacity", QuickLaunchCommand::OpenSettingsPanel,
     0U, 107U},
    {"Display Settings", "Settings Panel", "settings resolution screen monitor dpms",
     QuickLaunchCommand::OpenSettingsPanel, 1U, 107U},
    {"Sound Settings", "Settings Panel", "settings audio speaker mute beep", QuickLaunchCommand::OpenSettingsPanel, 2U,
     107U},
    {"Keyboard Settings", "Settings Panel", "settings typematic layout keymap repeat",
     QuickLaunchCommand::OpenSettingsPanel, 3U, 107U},
    {"Mouse Settings", "Settings Panel", "settings cursor sensitivity double click",
     QuickLaunchCommand::OpenSettingsPanel, 4U, 107U},
    {"Date & Time Settings", "Settings Panel", "settings rtc clock ntp timezone", QuickLaunchCommand::OpenSettingsPanel,
     5U, 107U},
    {"Magnifier", "Accessibility", "zoom loupe lens 2x accessibility", QuickLaunchCommand::ToggleMagnifier, 0U, 0U},
    {"Volume Control", "Desktop Applet", "audio mixer slider mute speaker", QuickLaunchCommand::ToggleVolumeFlyout, 0U,
     0U},
    {"Network Flyout", "Desktop Applet", "wifi ethernet dhcp renew connection", QuickLaunchCommand::ToggleNetPanel, 0U,
     0U},
    {"Calendar Popup", "Desktop Applet", "today month date quick glance", QuickLaunchCommand::ToggleCalendarPopup, 0U,
     0U},
};

// Quick system actions exposed in the command palette.
inline constexpr QuickLauncherCatalogSpec kQuickLaunchSystemActions[] = {
    {"Theme: Aurora Dark", "Quick Action", "appearance dark mode duet theme", QuickLaunchCommand::ThemeAuroraDark, 3U,
     0U},
    {"Theme: Aurora Light", "Quick Action", "appearance light mode duetlight theme",
     QuickLaunchCommand::ThemeAuroraLight, 4U, 0U},
    {"Theme: Classic", "Quick Action", "appearance classic win9x retro theme", QuickLaunchCommand::ThemeClassic, 0U,
     0U},
    {"Show Desktop", "Quick Action", "minimize all windows toggle desktop", QuickLaunchCommand::ShowDesktop, 0U, 9U},
    {"Screenshot", "Quick Action", "capture bmp image screen shot", QuickLaunchCommand::Screenshot, 0U, 50U},
    {"Lock Screen", "Quick Action", "security lock session password", QuickLaunchCommand::LockScreen, 0U, 42U},
    {"Tile Left", "Window Action", "snap left half window arrange", QuickLaunchCommand::TileLeft, 0U, 0U},
    {"Tile Right", "Window Action", "snap right half window arrange", QuickLaunchCommand::TileRight, 0U, 0U},
};

inline constexpr u32 kQuickLaunchBuiltInAppCount =
    static_cast<u32>(sizeof(kQuickLaunchBuiltInApps) / sizeof(kQuickLaunchBuiltInApps[0]));
inline constexpr u32 kQuickLaunchSystemActionCount =
    static_cast<u32>(sizeof(kQuickLaunchSystemActions) / sizeof(kQuickLaunchSystemActions[0]));

namespace detail
{

[[nodiscard]] constexpr char ToLowerAscii(char c)
{
    if (c >= 'A' && c <= 'Z')
    {
        return static_cast<char>(c + ('a' - 'A'));
    }
    return c;
}

[[nodiscard]] constexpr bool IsWordSep(char c)
{
    return c == ' ' || c == ':' || c == '-' || c == '/' || c == '_' || c == '&' || c == '.';
}

[[nodiscard]] constexpr u32 StrLen(const char* s)
{
    if (s == nullptr)
    {
        return 0;
    }
    u32 n = 0;
    while (s[n] != '\0')
    {
        ++n;
    }
    return n;
}

constexpr void StrCopy(char* dst, u32 cap, const char* src)
{
    if (dst == nullptr || cap == 0)
    {
        return;
    }
    if (src == nullptr)
    {
        dst[0] = '\0';
        return;
    }
    u32 i = 0;
    while (src[i] != '\0' && i + 1 < cap)
    {
        dst[i] = src[i];
        ++i;
    }
    dst[i] = '\0';
}

[[nodiscard]] constexpr i32 MinI32(i32 a, i32 b)
{
    return (a < b) ? a : b;
}

[[nodiscard]] constexpr u32 ClampLenDiff(u32 a, u32 b, u32 cap)
{
    const u32 d = (a > b) ? (a - b) : 0U;
    return (d < cap) ? d : cap;
}

// Score `query[q_off .. q_off + q_len)` as a substring inside `haystack`.
// Returns -1 when absent.
[[nodiscard]] constexpr i32 FindSubstr(const char* query, u32 q_off, u32 q_len, const char* haystack, u32 h_len,
                                       bool word_boundary_only)
{
    if (q_len == 0 || q_len > h_len)
    {
        return -1;
    }
    for (u32 pos = 0; pos + q_len <= h_len; ++pos)
    {
        if (word_boundary_only && pos > 0 && !IsWordSep(haystack[pos - 1]))
        {
            continue;
        }
        bool ok = true;
        for (u32 j = 0; j < q_len; ++j)
        {
            if (ToLowerAscii(haystack[pos + j]) != ToLowerAscii(query[q_off + j]))
            {
                ok = false;
                break;
            }
        }
        if (ok)
        {
            return static_cast<i32>(pos);
        }
    }
    return -1;
}

// Score `query[q_off .. q_off + q_len)` as an ordered subsequence inside
// `haystack`. Returns 0 if not a subsequence, otherwise a positive score in
// [200, 420] rewarding consecutive runs, word starts, and compact spans.
[[nodiscard]] constexpr i32 ScoreTitleSubsequence(const char* query, u32 q_off, u32 q_len, const char* haystack,
                                                  u32 h_len)
{
    if (q_len == 0 || q_len > h_len)
    {
        return 0;
    }
    u32 qi = 0;
    u32 first_pos = 0;
    u32 last_pos = 0;
    u32 prev_match = 0;
    bool have_prev = false;
    i32 bonus = 0;
    for (u32 hi = 0; hi < h_len && qi < q_len; ++hi)
    {
        if (ToLowerAscii(haystack[hi]) == ToLowerAscii(query[q_off + qi]))
        {
            if (qi == 0)
            {
                first_pos = hi;
            }
            if (hi == 0 || IsWordSep(haystack[hi - 1]))
            {
                bonus += 14;
            }
            if (have_prev && hi == prev_match + 1)
            {
                bonus += 10;
            }
            prev_match = hi;
            last_pos = hi;
            have_prev = true;
            ++qi;
        }
    }
    if (qi < q_len)
    {
        return 0;
    }
    const u32 span = (last_pos >= first_pos) ? (last_pos - first_pos + 1U) : q_len;
    const u32 gaps = (span > q_len) ? (span - q_len) : 0U;
    i32 score =
        310 + MinI32(bonus, 90) - MinI32(static_cast<i32>(first_pos) * 2, 40) - MinI32(static_cast<i32>(gaps) * 3, 60);
    if (score < 200)
    {
        score = 200;
    }
    if (score > 420)
    {
        score = 420;
    }
    return score;
}

} // namespace detail

// Case-insensitive fuzzy scorer with strict tier separation:
//   Exact title match             : 1000
//   Title prefix match            : 800 .. 900
//   Title word-boundary substring : 600 .. 699
//   Title interior substring      : 450 .. 549
//   Title ordered subsequence     : 200 .. 420
//   Keyword / tag match fallback  : 105 .. 170
//   No match / nullptr            : 0
// Empty/whitespace-only query returns 1.
[[nodiscard]] constexpr i32 QuickLaunchFuzzyScore(const char* query, const char* title, const char* keywords = nullptr)
{
    if (query == nullptr || title == nullptr)
    {
        return 0;
    }
    const u32 raw_qlen = detail::StrLen(query);
    u32 q_start = 0;
    while (q_start < raw_qlen && (query[q_start] == ' ' || query[q_start] == '\t'))
    {
        ++q_start;
    }
    u32 q_end = raw_qlen;
    while (q_end > q_start && (query[q_end - 1] == ' ' || query[q_end - 1] == '\t'))
    {
        --q_end;
    }
    const u32 q_len = q_end - q_start;
    if (q_len == 0)
    {
        return 1;
    }

    const u32 t_len = detail::StrLen(title);
    if (q_len <= t_len)
    {
        // Tier 4 & 3: exact and prefix match.
        bool is_prefix = true;
        for (u32 i = 0; i < q_len; ++i)
        {
            if (detail::ToLowerAscii(title[i]) != detail::ToLowerAscii(query[q_start + i]))
            {
                is_prefix = false;
                break;
            }
        }
        if (is_prefix)
        {
            if (q_len == t_len)
            {
                return 1000;
            }
            const u32 tail_pen = detail::ClampLenDiff(t_len, q_len, 100U);
            return 900 - static_cast<i32>(tail_pen);
        }

        // Tier 2a: word-boundary substring inside title.
        const i32 wb = detail::FindSubstr(query, q_start, q_len, title, t_len, true);
        if (wb >= 0)
        {
            const i32 pos_pen = detail::MinI32(wb, 40);
            const i32 len_pen = static_cast<i32>(detail::ClampLenDiff(t_len, q_len, 59U));
            return 699 - pos_pen - len_pen;
        }

        // Tier 2b: general contiguous substring inside title.
        const i32 sub = detail::FindSubstr(query, q_start, q_len, title, t_len, false);
        if (sub >= 0)
        {
            const i32 pos_pen = detail::MinI32(sub, 40);
            const i32 len_pen = static_cast<i32>(detail::ClampLenDiff(t_len, q_len, 59U));
            return 549 - pos_pen - len_pen;
        }

        // Tier 1: ordered subsequence inside title.
        const i32 seq = detail::ScoreTitleSubsequence(query, q_start, q_len, title, t_len);
        if (seq > 0)
        {
            return seq;
        }
    }

    // Tier 0: keyword/tag substring fallback (strictly below any title match).
    // Uses contiguous / word-boundary matching only so multi-word tag bags do
    // not create false positives from cross-tag subsequences.
    const u32 k_len = detail::StrLen(keywords);
    if (k_len > 0 && q_len <= k_len)
    {
        const i32 kwb = detail::FindSubstr(query, q_start, q_len, keywords, k_len, true);
        if (kwb >= 0)
        {
            return 170 - detail::MinI32(kwb, 30);
        }
        const i32 ksub = detail::FindSubstr(query, q_start, q_len, keywords, k_len, false);
        if (ksub >= 0)
        {
            return 135 - detail::MinI32(ksub, 30);
        }
    }
    return 0;
}

struct QuickLauncherLayout
{
    u32 panel_x = 0;
    u32 panel_y = 0;
    u32 panel_w = 0;
    u32 panel_h = 0;
    u32 input_x = 0;
    u32 input_y = 0;
    u32 input_w = 0;
    u32 input_h = 0;
    u32 list_x = 0;
    u32 list_y = 0;
    u32 list_w = 0;
    u32 row_h = 0;
    u32 visible_count = 0;
    u32 footer_y = 0;
    u32 footer_h = 0;

    [[nodiscard]] constexpr bool ContainsPanel(u32 x, u32 y) const
    {
        return panel_w > 0 && panel_h > 0 && x >= panel_x && x < panel_x + panel_w && y >= panel_y &&
               y < panel_y + panel_h;
    }

    [[nodiscard]] constexpr i32 HitTestRow(u32 x, u32 y) const
    {
        if (visible_count == 0 || row_h == 0 || list_w == 0)
        {
            return -1;
        }
        if (x < list_x || x >= list_x + list_w || y < list_y)
        {
            return -1;
        }
        const u32 rel_y = y - list_y;
        const u32 row = rel_y / row_h;
        if (row >= visible_count)
        {
            return -1;
        }
        return static_cast<i32>(row);
    }
};

[[nodiscard]] constexpr QuickLauncherLayout ComputeQuickLauncherLayout(u32 screen_w, u32 screen_h, u32 visible_rows)
{
    QuickLauncherLayout l{};
    if (screen_w < 160U || screen_h < 140U)
    {
        return l;
    }
    constexpr u32 kPad = 14;
    constexpr u32 kInputH = 34;
    constexpr u32 kInputToListGap = 10;
    constexpr u32 kRowH = 34;
    constexpr u32 kEmptyBodyH = 54;
    constexpr u32 kFooterH = 22;

    const u32 max_w = (screen_w > 48U) ? (screen_w - 48U) : screen_w;
    l.panel_w = (max_w > 540U) ? 540U : max_w;
    l.panel_x = (screen_w - l.panel_w) / 2U;

    const u32 avail_h = (screen_h > 104U) ? (screen_h - 104U) : (screen_h - 24U);
    u32 rows = visible_rows;
    if (rows > kQuickLauncherVisibleRows)
    {
        rows = kQuickLauncherVisibleRows;
    }
    const u32 chrome_h = kPad + kInputH + kInputToListGap + kFooterH + kPad;
    while (rows > 1U && chrome_h + rows * kRowH > avail_h)
    {
        --rows;
    }

    const u32 body_h = (rows > 0U) ? (rows * kRowH) : kEmptyBodyH;
    l.panel_h = chrome_h + body_h;
    const u32 ideal_y = screen_h / 6U;
    const u32 max_y = (screen_h > l.panel_h + 64U) ? (screen_h - l.panel_h - 64U)
                                                   : ((screen_h > l.panel_h) ? (screen_h - l.panel_h) : 0U);
    l.panel_y = (ideal_y <= max_y) ? ideal_y : max_y;

    l.input_x = l.panel_x + kPad;
    l.input_y = l.panel_y + kPad;
    l.input_w = (l.panel_w > 2U * kPad) ? (l.panel_w - 2U * kPad) : l.panel_w;
    l.input_h = kInputH;

    l.list_x = l.panel_x + kPad;
    l.list_y = l.input_y + kInputH + kInputToListGap;
    l.list_w = l.input_w;
    l.row_h = kRowH;
    l.visible_count = rows;

    l.footer_y = l.list_y + body_h + 4U;
    l.footer_h = kFooterH;
    return l;
}

class QuickLauncherCoreState
{
  public:
    constexpr void ResetCatalog()
    {
        item_count_ = 0;
        for (u32 i = 0; i < kQuickLaunchBuiltInAppCount && item_count_ < kQuickLauncherMaxEntries; ++i)
        {
            const auto& spec = kQuickLaunchBuiltInApps[i];
            QuickLaunchItem& it = items_[item_count_++];
            it = {};
            it.kind = QuickLaunchKind::App;
            it.cmd = spec.cmd;
            it.target = spec.target;
            it.menu_action_id = spec.menu_action_id;
            detail::StrCopy(it.title, kQuickLauncherTitleCap, spec.title);
            detail::StrCopy(it.subtitle, kQuickLauncherSubtitleCap, spec.subtitle);
            detail::StrCopy(it.keywords, kQuickLauncherKeywordsCap, spec.keywords);
        }
        for (u32 i = 0; i < kQuickLaunchSystemActionCount && item_count_ < kQuickLauncherMaxEntries; ++i)
        {
            const auto& spec = kQuickLaunchSystemActions[i];
            QuickLaunchItem& it = items_[item_count_++];
            it = {};
            it.kind = QuickLaunchKind::Action;
            it.cmd = spec.cmd;
            it.target = spec.target;
            it.menu_action_id = spec.menu_action_id;
            detail::StrCopy(it.title, kQuickLauncherTitleCap, spec.title);
            detail::StrCopy(it.subtitle, kQuickLauncherSubtitleCap, spec.subtitle);
            detail::StrCopy(it.keywords, kQuickLauncherKeywordsCap, spec.keywords);
        }
    }

    constexpr bool AddWindowEntry(const char* title, u32 public_hwnd, bool visible, bool active)
    {
        if (title == nullptr || title[0] == '\0' || public_hwnd == 0 || item_count_ >= kQuickLauncherMaxEntries)
        {
            return false;
        }
        // Avoid duplicate handles if refreshed incrementally.
        for (u32 i = 0; i < item_count_; ++i)
        {
            if (items_[i].kind == QuickLaunchKind::Window && items_[i].target == public_hwnd)
            {
                return false;
            }
        }
        QuickLaunchItem& it = items_[item_count_++];
        it = {};
        it.kind = QuickLaunchKind::Window;
        it.cmd = QuickLaunchCommand::FocusWindow;
        it.target = public_hwnd;
        it.window_visible = visible;
        it.window_active = active;
        it.window_minimized = !visible;
        detail::StrCopy(it.title, kQuickLauncherTitleCap, title);
        if (active && visible)
        {
            detail::StrCopy(it.subtitle, kQuickLauncherSubtitleCap, "Active Window");
            detail::StrCopy(it.keywords, kQuickLauncherKeywordsCap, "window active current focus");
        }
        else if (!visible)
        {
            detail::StrCopy(it.subtitle, kQuickLauncherSubtitleCap, "Minimized · Restore");
            detail::StrCopy(it.keywords, kQuickLauncherKeywordsCap, "window minimized hidden restore jump");
        }
        else
        {
            detail::StrCopy(it.subtitle, kQuickLauncherSubtitleCap, "Open Window · Jump");
            detail::StrCopy(it.keywords, kQuickLauncherKeywordsCap, "window open switch focus jump");
        }
        return true;
    }

    constexpr bool AddUserShortcut(const char* label, u32 menu_action_id)
    {
        if (label == nullptr || label[0] == '\0' || item_count_ >= kQuickLauncherMaxEntries)
        {
            return false;
        }
        QuickLaunchItem& it = items_[item_count_++];
        it = {};
        it.kind = QuickLaunchKind::App;
        it.cmd = QuickLaunchCommand::DispatchMenuActionId;
        it.target = menu_action_id;
        it.menu_action_id = menu_action_id;
        detail::StrCopy(it.title, kQuickLauncherTitleCap, label);
        detail::StrCopy(it.subtitle, kQuickLauncherSubtitleCap, "User Shortcut");
        detail::StrCopy(it.keywords, kQuickLauncherKeywordsCap, "user app shortcut manifest");
        return true;
    }

    constexpr void OpenWithBuiltInCatalog()
    {
        ResetCatalog();
        FinalizeOpen();
    }

    constexpr void FinalizeOpen()
    {
        open_ = true;
        query_len_ = 0;
        query_[0] = '\0';
        selected_idx_ = 0;
        scroll_offset_ = 0;
        hover_row_ = -1;
        pending_action_ = {};
        RebuildMatches();
    }

    constexpr void Close(bool clear_pending = true)
    {
        open_ = false;
        query_len_ = 0;
        query_[0] = '\0';
        selected_idx_ = 0;
        scroll_offset_ = 0;
        hover_row_ = -1;
        if (clear_pending)
        {
            pending_action_ = {};
        }
    }

    constexpr void RebuildMatches()
    {
        match_count_ = 0;
        const bool empty_query = IsTrimmedQueryEmpty();
        for (u32 i = 0; i < item_count_; ++i)
        {
            const QuickLaunchItem& it = items_[i];
            i32 score = 0;
            if (empty_query)
            {
                if (it.kind == QuickLaunchKind::Window)
                {
                    score = it.window_active ? 95 : (it.window_visible ? 85 : 80);
                }
                else if (it.kind == QuickLaunchKind::App)
                {
                    score = 50;
                }
                else
                {
                    score = 30;
                }
            }
            else
            {
                score = QuickLaunchFuzzyScore(query_, it.title, it.keywords);
            }
            if (score > 0)
            {
                matches_[match_count_++] = QuickLaunchMatch{i, score, it.kind};
            }
        }

        // Stable insertion sort: highest score -> Window > App > Action -> catalog order.
        for (u32 i = 1; i < match_count_; ++i)
        {
            const QuickLaunchMatch key = matches_[i];
            u32 j = i;
            while (j > 0 && ComesBefore(key, matches_[j - 1]))
            {
                matches_[j] = matches_[j - 1];
                --j;
            }
            matches_[j] = key;
        }

        selected_idx_ = 0;
        scroll_offset_ = 0;
        hover_row_ = -1;
    }

    constexpr bool FeedKey(u16 key_code, u8 modifiers = 0)
    {
        if (!open_)
        {
            return false;
        }
        switch (key_code)
        {
        case kQuickKeyEsc:
            Close(true);
            return true;
        case kQuickKeyEnter:
            if (match_count_ > 0)
            {
                ActivateMatch(selected_idx_);
            }
            return true;
        case kQuickKeyBackspace:
            if (query_len_ > 0)
            {
                --query_len_;
                query_[query_len_] = '\0';
                RebuildMatches();
            }
            return true;
        case kQuickKeyDelete:
            if (query_len_ > 0)
            {
                query_len_ = 0;
                query_[0] = '\0';
                RebuildMatches();
            }
            return true;
        case kQuickKeyArrowUp:
            MoveSelection(-1);
            return true;
        case kQuickKeyArrowDown:
            MoveSelection(1);
            return true;
        case kQuickKeyTab:
            MoveSelection((modifiers & kQuickModShift) != 0 ? -1 : 1);
            return true;
        case kQuickKeyHome:
            if (match_count_ > 0)
            {
                selected_idx_ = 0;
                EnsureSelectionVisible();
            }
            return true;
        case kQuickKeyEnd:
            if (match_count_ > 0)
            {
                selected_idx_ = match_count_ - 1U;
                EnsureSelectionVisible();
            }
            return true;
        case kQuickKeyPageUp:
            StepSelection(-static_cast<i32>(kQuickLauncherVisibleRows));
            return true;
        case kQuickKeyPageDown:
            StepSelection(static_cast<i32>(kQuickLauncherVisibleRows));
            return true;
        default:
            return false;
        }
    }

    constexpr bool FeedChar(char c)
    {
        if (!open_)
        {
            return false;
        }
        if (c == '\b' || c == 0x7F)
        {
            return FeedKey(kQuickKeyBackspace);
        }
        if (c == '\n' || c == '\r')
        {
            return FeedKey(kQuickKeyEnter);
        }
        if (c == 0x1B)
        {
            return FeedKey(kQuickKeyEsc);
        }
        if (c == '\t')
        {
            return FeedKey(kQuickKeyTab);
        }
        if (c >= 0x20 && c <= 0x7E)
        {
            if (query_len_ + 1U < kQuickLauncherQueryCap)
            {
                query_[query_len_++] = c;
                query_[query_len_] = '\0';
                RebuildMatches();
            }
            return true;
        }
        return false;
    }

    constexpr bool FeedMouse(u32 x, u32 y, bool press_edge, u32 screen_w, u32 screen_h)
    {
        if (!open_)
        {
            return false;
        }
        const u32 vis = VisibleRowCount();
        const QuickLauncherLayout layout = ComputeQuickLauncherLayout(screen_w, screen_h, vis);
        const i32 row = layout.HitTestRow(x, y);

        if (!press_edge)
        {
            const bool changed = (row != hover_row_);
            hover_row_ = row;
            if (row >= 0)
            {
                const u32 idx = scroll_offset_ + static_cast<u32>(row);
                if (idx < match_count_)
                {
                    selected_idx_ = idx;
                }
            }
            return changed;
        }

        if (row >= 0)
        {
            const u32 idx = scroll_offset_ + static_cast<u32>(row);
            if (idx < match_count_)
            {
                ActivateMatch(idx);
                return true;
            }
        }
        if (layout.ContainsPanel(x, y))
        {
            return true;
        }
        Close(true);
        return true;
    }

    constexpr QuickLaunchAction TakePendingAction()
    {
        const QuickLaunchAction out = pending_action_;
        pending_action_ = {};
        return out;
    }

    [[nodiscard]] constexpr bool IsOpen() const { return open_; }

    [[nodiscard]] constexpr const char* Query() const { return query_; }

    [[nodiscard]] constexpr u32 QueryLength() const { return query_len_; }

    [[nodiscard]] constexpr u32 ItemCount() const { return item_count_; }

    [[nodiscard]] constexpr const QuickLaunchItem& ItemAt(u32 idx) const { return items_[idx]; }

    [[nodiscard]] constexpr u32 MatchCount() const { return match_count_; }

    [[nodiscard]] constexpr u32 SelectedIndex() const { return selected_idx_; }

    [[nodiscard]] constexpr u32 ScrollOffset() const { return scroll_offset_; }

    [[nodiscard]] constexpr i32 HoverVisibleRow() const { return hover_row_; }

    [[nodiscard]] constexpr u32 VisibleRowCount() const
    {
        if (match_count_ <= scroll_offset_)
        {
            return 0;
        }
        const u32 rem = match_count_ - scroll_offset_;
        return (rem < kQuickLauncherVisibleRows) ? rem : kQuickLauncherVisibleRows;
    }

    [[nodiscard]] constexpr const QuickLaunchItem* MatchedItem(u32 match_idx) const
    {
        if (match_idx >= match_count_)
        {
            return nullptr;
        }
        return &items_[matches_[match_idx].catalog_index];
    }

    [[nodiscard]] constexpr i32 MatchedScore(u32 match_idx) const
    {
        if (match_idx >= match_count_)
        {
            return 0;
        }
        return matches_[match_idx].score;
    }

  private:
    [[nodiscard]] static constexpr u32 KindRank(QuickLaunchKind k)
    {
        switch (k)
        {
        case QuickLaunchKind::Window:
            return 3U;
        case QuickLaunchKind::App:
            return 2U;
        case QuickLaunchKind::Action:
            return 1U;
        default:
            return 0U;
        }
    }

    [[nodiscard]] static constexpr bool ComesBefore(const QuickLaunchMatch& a, const QuickLaunchMatch& b)
    {
        if (a.score != b.score)
        {
            return a.score > b.score;
        }
        const u32 ra = KindRank(a.kind);
        const u32 rb = KindRank(b.kind);
        if (ra != rb)
        {
            return ra > rb;
        }
        return a.catalog_index < b.catalog_index;
    }

    [[nodiscard]] constexpr bool IsTrimmedQueryEmpty() const
    {
        for (u32 i = 0; i < query_len_; ++i)
        {
            if (query_[i] != ' ' && query_[i] != '\t')
            {
                return false;
            }
        }
        return true;
    }

    constexpr void MoveSelection(i32 delta)
    {
        if (match_count_ == 0)
        {
            selected_idx_ = 0;
            scroll_offset_ = 0;
            return;
        }
        const i32 n = static_cast<i32>(match_count_);
        i32 next = (static_cast<i32>(selected_idx_) + delta) % n;
        if (next < 0)
        {
            next += n;
        }
        selected_idx_ = static_cast<u32>(next);
        hover_row_ = -1;
        EnsureSelectionVisible();
    }

    constexpr void StepSelection(i32 delta)
    {
        if (match_count_ == 0)
        {
            return;
        }
        i32 next = static_cast<i32>(selected_idx_) + delta;
        if (next < 0)
        {
            next = 0;
        }
        else if (static_cast<u32>(next) >= match_count_)
        {
            next = static_cast<i32>(match_count_ - 1U);
        }
        selected_idx_ = static_cast<u32>(next);
        hover_row_ = -1;
        EnsureSelectionVisible();
    }

    constexpr void EnsureSelectionVisible()
    {
        if (selected_idx_ < scroll_offset_)
        {
            scroll_offset_ = selected_idx_;
        }
        else if (selected_idx_ >= scroll_offset_ + kQuickLauncherVisibleRows)
        {
            scroll_offset_ = selected_idx_ - kQuickLauncherVisibleRows + 1U;
        }
    }

    constexpr void ActivateMatch(u32 match_idx)
    {
        if (match_idx >= match_count_)
        {
            return;
        }
        const QuickLaunchItem& it = items_[matches_[match_idx].catalog_index];
        QuickLaunchAction act{};
        act.kind = it.kind;
        act.cmd = it.cmd;
        act.target = it.target;
        act.menu_action_id = it.menu_action_id;
        detail::StrCopy(act.label, kQuickLauncherTitleCap, it.title);
        pending_action_ = act;
        Close(false);
    }

    bool open_ = false;
    u32 query_len_ = 0;
    char query_[kQuickLauncherQueryCap] = {};
    u32 item_count_ = 0;
    QuickLaunchItem items_[kQuickLauncherMaxEntries] = {};
    u32 match_count_ = 0;
    QuickLaunchMatch matches_[kQuickLauncherMaxEntries] = {};
    u32 selected_idx_ = 0;
    u32 scroll_offset_ = 0;
    i32 hover_row_ = -1;
    QuickLaunchAction pending_action_ = {};
};

} // namespace duetos::drivers::video
