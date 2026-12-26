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
inline constexpr u32 kQuickLauncherMaxEntries = 128;
inline constexpr u32 kQuickLauncherVisibleRows = 8;
inline constexpr u32 kQuickLauncherTitleCap = 48;
inline constexpr u32 kQuickLauncherSubtitleCap = 40;
inline constexpr u32 kQuickLauncherKeywordsCap = 64;

inline constexpr u32 kQuickLauncherMathSentinel = 0xFFFFFFFFU;
inline constexpr u32 kQuickLauncherShellSentinel = 0xFFFFFFFEU;
inline constexpr u32 kQuickLauncherPathSentinel = 0xFFFFFFFDU;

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
    Path = 4,
    ShellCmd = 5,
    MathResult = 6,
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
    // Wave 17 Universal Command Palette commands.
    OpenPath = 20,
    RunShellCommand = 21,
    CopyMathResult = 22,
    ThemeDuetAero = 23,
    ThemeDuetAeroLight = 24,
    ToggleBspTiling = 25,
    SwitchWorkspace = 26, // target = 0..3 for Workspace 1..4
    ToggleQuakeShell = 27,
    ToggleControlCenter = 28,
    SleepS3 = 29,
};

struct QuickLaunchAction
{
    QuickLaunchKind kind = QuickLaunchKind::None;
    QuickLaunchCommand cmd = QuickLaunchCommand::None;
    u32 target = 0;
    u32 menu_action_id = 0;
    i64 math_value = 0;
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
    bool path_is_file = false; // Path rows: known to be a file, not a folder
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
// (33 entries, covering all 18 ThemeRole apps, 4 bespoke viewers, 6 Settings
// sub-panels, 4 interactive desktop applets, and the on-screen keyboard).
inline constexpr QuickLauncherCatalogSpec kQuickLaunchBuiltInApps[] = {
    {"Calculator", "App", "calc math arithmetic numbers", QuickLaunchCommand::OpenRoleApp, 0U, 100U},
    {"Notes", "App", "notepad text editor write memo", QuickLaunchCommand::OpenRoleApp, 1U, 101U},
    {"Task Manager", "System tool", "taskman processes cpu kill memory", QuickLaunchCommand::OpenRoleApp, 2U, 102U},
    {"Kernel Log", "System tool", "klog logview dmesg diagnostics", QuickLaunchCommand::OpenRoleApp, 3U, 103U},
    {"Files", "App", "file manager explorer disk ramfs trash folder", QuickLaunchCommand::OpenRoleApp, 4U, 104U},
    {"Clock", "App", "time stopwatch timer alarm watch", QuickLaunchCommand::OpenRoleApp, 5U, 105U},
    {"GFX Demo", "App", "graphics benchmark vulkan 3d render", QuickLaunchCommand::OpenRoleApp, 6U, 106U},
    {"Settings", "Preferences", "preferences prefs config control panel theme", QuickLaunchCommand::OpenRoleApp, 7U,
     107U},
    {"Image Viewer", "App", "picture photo bmp png tga viewer", QuickLaunchCommand::OpenRoleApp, 8U, 108U},
    {"About DuetOS", "System info", "about version os build credits", QuickLaunchCommand::OpenRoleApp, 9U, 109U},
    {"Help", "Documentation", "shortcuts manual docs guide f1", QuickLaunchCommand::OpenRoleApp, 10U, 110U},
    {"Browser", "App", "web internet http html url surf", QuickLaunchCommand::OpenRoleApp, 11U, 111U},
    {"Calendar", "App", "date month schedule events planner", QuickLaunchCommand::OpenRoleApp, 12U, 112U},
    {"Notifications", "App", "notify alerts toast message center", QuickLaunchCommand::OpenRoleApp, 13U, 113U},
    {"System Monitor", "System tool", "sysmon performance perf cpu ram stats", QuickLaunchCommand::OpenRoleApp, 14U,
     114U},
    {"Hex Viewer", "Utility", "hex binary inspector dump bytes", QuickLaunchCommand::OpenRoleApp, 15U, 115U},
    {"Character Map", "Utility", "charmap glyph unicode ascii font", QuickLaunchCommand::OpenRoleApp, 16U, 116U},
    {"Terminal", "System tool", "shell console cli prompt command cmd term bash", QuickLaunchCommand::OpenRoleApp, 17U,
     117U},
    {"Network Status", "System tool", "netstatus ip dhcp ethernet wifi nic", QuickLaunchCommand::DispatchMenuActionId,
     60U, 60U},
    {"Device Manager", "System tool", "devicemgr hardware pci usb acpi", QuickLaunchCommand::DispatchMenuActionId, 61U,
     61U},
    {"Firewall", "Security", "firewall rules packets ports filter", QuickLaunchCommand::DispatchMenuActionId, 62U, 62U},
    {"DuetOS Debugger", "Developer", "dbg inspect kernel memory registers", QuickLaunchCommand::DispatchMenuActionId,
     63U, 63U},
    {"General Settings", "Settings panel", "settings appearance theme opacity", QuickLaunchCommand::OpenSettingsPanel,
     0U, 107U},
    {"Display Settings", "Settings panel", "settings resolution screen monitor dpms",
     QuickLaunchCommand::OpenSettingsPanel, 1U, 107U},
    {"Sound Settings", "Settings panel", "settings audio speaker mute beep", QuickLaunchCommand::OpenSettingsPanel, 2U,
     107U},
    {"Keyboard Settings", "Settings panel", "settings typematic layout keymap repeat",
     QuickLaunchCommand::OpenSettingsPanel, 3U, 107U},
    {"Mouse Settings", "Settings panel", "settings cursor sensitivity double click",
     QuickLaunchCommand::OpenSettingsPanel, 4U, 107U},
    {"Date & Time Settings", "Settings panel", "settings rtc clock ntp timezone", QuickLaunchCommand::OpenSettingsPanel,
     5U, 107U},
    {"Magnifier", "Accessibility", "zoom loupe lens 2x accessibility", QuickLaunchCommand::ToggleMagnifier, 0U, 0U},
    {"Volume Control", "Desktop applet", "audio mixer slider mute speaker", QuickLaunchCommand::ToggleVolumeFlyout, 0U,
     0U},
    {"Network Flyout", "Desktop applet", "wifi ethernet dhcp renew connection", QuickLaunchCommand::ToggleNetPanel, 0U,
     0U},
    {"Calendar Popup", "Desktop applet", "today month date quick glance", QuickLaunchCommand::ToggleCalendarPopup, 0U,
     0U},
    // 51 = core::kMenuActionToggleOsk (menu_dispatch.h); this header is
    // freestanding, so the id is repeated here. Listed as an app so the
    // start menu's app list reaches it with a pointer alone: someone who
    // needs an on-screen keyboard cannot type its name to find it.
    {"On-Screen Keyboard", "Accessibility", "osk touch virtual keys type a11y",
     QuickLaunchCommand::DispatchMenuActionId, 51U, 51U},
};

// Quick system actions exposed in the command palette.
inline constexpr QuickLauncherCatalogSpec kQuickLaunchSystemActions[] = {
    {"Theme: Aurora Dark", "Quick action", "appearance dark mode duet theme", QuickLaunchCommand::ThemeAuroraDark, 3U,
     0U},
    {"Theme: Aurora Light", "Quick action", "appearance light mode duetlight theme",
     QuickLaunchCommand::ThemeAuroraLight, 4U, 0U},
    {"Theme: Classic", "Quick action", "appearance classic win9x retro theme", QuickLaunchCommand::ThemeClassic, 0U,
     0U},
    {"Show Desktop", "Quick action", "minimize all windows toggle desktop", QuickLaunchCommand::ShowDesktop, 0U, 9U},
    {"Screenshot", "Quick action", "capture bmp image screen shot", QuickLaunchCommand::Screenshot, 0U, 50U},
    {"Lock Screen", "Quick action", "security lock session password", QuickLaunchCommand::LockScreen, 0U, 42U},
    {"Tile Left", "Window action", "snap left half window arrange", QuickLaunchCommand::TileLeft, 0U, 0U},
    {"Tile Right", "Window action", "snap right half window arrange", QuickLaunchCommand::TileRight, 0U, 0U},
};

inline constexpr u32 kQuickLaunchBuiltInAppCount =
    static_cast<u32>(sizeof(kQuickLaunchBuiltInApps) / sizeof(kQuickLaunchBuiltInApps[0]));
inline constexpr u32 kQuickLaunchSystemActionCount =
    static_cast<u32>(sizeof(kQuickLaunchSystemActions) / sizeof(kQuickLaunchSystemActions[0]));

// Wave 17 Universal Command Palette catalogs (loaded by OpenCommandPalette /
// AddCommandPaletteExtras so OpenWithBuiltInCatalog stays exact for legacy tests).
// No folder is named here: paths come from the main drive's own listing
// (AddDrivePath, fed from drive_index.h), so the search never offers one
// the volume does not have.
inline constexpr QuickLauncherCatalogSpec kCommandPaletteShellCmds[] = {
    {">uname", "Shell command", "shell kernel version arch uname", QuickLaunchCommand::RunShellCommand, 0U, 0U},
    {">ps", "Shell command", "shell processes tasks pid abi ps", QuickLaunchCommand::RunShellCommand, 1U, 0U},
    {">guard status", "Shell command", "shell security guard enforcing status", QuickLaunchCommand::RunShellCommand, 2U,
     0U},
    {">wg status", "Shell command", "shell wireguard vpn tunnel wg0 status", QuickLaunchCommand::RunShellCommand, 3U,
     0U},
    {">tile bsp", "Shell command", "shell layout bsp tiling window", QuickLaunchCommand::RunShellCommand, 4U, 0U},
    {">theme duetaero", "Shell command", "shell theme aero glass dark", QuickLaunchCommand::RunShellCommand, 5U, 0U},
    {">mem", "Shell command", "shell memory ram frames heap", QuickLaunchCommand::RunShellCommand, 6U, 0U},
    {">uptime", "Shell command", "shell uptime ticks boot clock", QuickLaunchCommand::RunShellCommand, 7U, 0U},
};

inline constexpr QuickLauncherCatalogSpec kCommandPaletteExtraActions[] = {
    {"Theme: Duet Aero", "Aero Studio", "appearance aero studio dark glass theme", QuickLaunchCommand::ThemeDuetAero,
     10U, 0U},
    {"Theme: Duet Aero Light", "Aero Studio", "appearance aero light daylight mica theme",
     QuickLaunchCommand::ThemeDuetAeroLight, 11U, 0U},
    {"Toggle BSP Auto-Tiling", "Window action", "bsp tile layout auto win+t floating",
     QuickLaunchCommand::ToggleBspTiling, 0U, 0U},
    {"Workspace 1", "Workspace", "workspace virtual desktop 1 win+1", QuickLaunchCommand::SwitchWorkspace, 0U, 0U},
    {"Workspace 2", "Workspace", "workspace virtual desktop 2 win+2", QuickLaunchCommand::SwitchWorkspace, 1U, 0U},
    {"Workspace 3", "Workspace", "workspace virtual desktop 3 win+3", QuickLaunchCommand::SwitchWorkspace, 2U, 0U},
    {"Workspace 4", "Workspace", "workspace virtual desktop 4 win+4", QuickLaunchCommand::SwitchWorkspace, 3U, 0U},
    {"Quake Shell Dropdown", "Aero Studio", "quake shell terminal dropdown win+grave",
     QuickLaunchCommand::ToggleQuakeShell, 0U, 0U},
    {"Control Center", "Aero Studio", "control center mixer audio brightness guard",
     QuickLaunchCommand::ToggleControlCenter, 0U, 0U},
    {"Sleep (ACPI S3)", "Power action", "sleep suspend s3 power acpi", QuickLaunchCommand::SleepS3, 0U, 0U},
};

inline constexpr u32 kCommandPaletteShellCmdCount =
    static_cast<u32>(sizeof(kCommandPaletteShellCmds) / sizeof(kCommandPaletteShellCmds[0]));
inline constexpr u32 kCommandPaletteExtraActionCount =
    static_cast<u32>(sizeof(kCommandPaletteExtraActions) / sizeof(kCommandPaletteExtraActions[0]));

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

namespace detail
{

inline constexpr i64 kEvalI64Max = 9223372036854775807LL;
inline constexpr i64 kEvalI64Min = -kEvalI64Max - 1LL;
inline constexpr u32 kEvalMaxDepth = 32U;

[[nodiscard]] constexpr bool CheckedAddI64(i64 a, i64 b, i64& out) noexcept
{
    if (b > 0 && a > kEvalI64Max - b)
    {
        return false;
    }
    if (b < 0 && a < kEvalI64Min - b)
    {
        return false;
    }
    out = a + b;
    return true;
}

[[nodiscard]] constexpr bool CheckedSubI64(i64 a, i64 b, i64& out) noexcept
{
    if (b < 0 && a > kEvalI64Max + b)
    {
        return false;
    }
    if (b > 0 && a < kEvalI64Min + b)
    {
        return false;
    }
    out = a - b;
    return true;
}

[[nodiscard]] constexpr bool CheckedNegI64(i64 a, i64& out) noexcept
{
    if (a == kEvalI64Min)
    {
        return false;
    }
    out = -a;
    return true;
}

[[nodiscard]] constexpr bool CheckedMulI64(i64 a, i64 b, i64& out) noexcept
{
    if (a == 0 || b == 0)
    {
        out = 0;
        return true;
    }
    if ((a == kEvalI64Min && b == -1) || (b == kEvalI64Min && a == -1))
    {
        return false;
    }
    const bool neg = (a < 0) != (b < 0);
    const u64 ua = (a < 0) ? (0ULL - static_cast<u64>(a)) : static_cast<u64>(a);
    const u64 ub = (b < 0) ? (0ULL - static_cast<u64>(b)) : static_cast<u64>(b);
    const u64 limit = neg ? (static_cast<u64>(kEvalI64Max) + 1ULL) : static_cast<u64>(kEvalI64Max);
    if (ua > limit / ub)
    {
        return false;
    }
    const u64 prod = ua * ub;
    if (neg)
    {
        out = (prod == static_cast<u64>(kEvalI64Max) + 1ULL) ? kEvalI64Min : -static_cast<i64>(prod);
    }
    else
    {
        out = static_cast<i64>(prod);
    }
    return true;
}

[[nodiscard]] constexpr bool CheckedDivI64(i64 a, i64 b, i64& out) noexcept
{
    if (b == 0 || (a == kEvalI64Min && b == -1))
    {
        return false;
    }
    out = a / b;
    return true;
}

[[nodiscard]] constexpr bool CheckedModI64(i64 a, i64 b, i64& out) noexcept
{
    if (b == 0 || (a == kEvalI64Min && b == -1))
    {
        return false;
    }
    out = a % b;
    return true;
}

struct InlineMathParser
{
    const char* s = nullptr;
    u32 pos = 0;
    u32 depth = 0;
    bool saw_op = false;
    bool saw_hex = false;
    bool saw_paren = false;

    constexpr void SkipWs() noexcept
    {
        while (s[pos] == ' ' || s[pos] == '\t')
        {
            ++pos;
        }
    }

    [[nodiscard]] constexpr bool ParseExpr(i64& out) noexcept
    {
        i64 lhs = 0;
        if (!ParseTerm(lhs))
        {
            return false;
        }
        for (;;)
        {
            SkipWs();
            const char op = s[pos];
            if (op != '+' && op != '-')
            {
                break;
            }
            ++pos;
            saw_op = true;
            i64 rhs = 0;
            if (!ParseTerm(rhs))
            {
                return false;
            }
            const bool ok = (op == '+') ? CheckedAddI64(lhs, rhs, lhs) : CheckedSubI64(lhs, rhs, lhs);
            if (!ok)
            {
                return false;
            }
        }
        out = lhs;
        return true;
    }

    [[nodiscard]] constexpr bool ParseTerm(i64& out) noexcept
    {
        i64 lhs = 0;
        if (!ParseUnary(lhs))
        {
            return false;
        }
        for (;;)
        {
            SkipWs();
            const char op = s[pos];
            if (op != '*' && op != '/' && op != '%')
            {
                break;
            }
            ++pos;
            saw_op = true;
            i64 rhs = 0;
            if (!ParseUnary(rhs))
            {
                return false;
            }
            bool ok = false;
            if (op == '*')
            {
                ok = CheckedMulI64(lhs, rhs, lhs);
            }
            else if (op == '/')
            {
                ok = CheckedDivI64(lhs, rhs, lhs);
            }
            else
            {
                ok = CheckedModI64(lhs, rhs, lhs);
            }
            if (!ok)
            {
                return false;
            }
        }
        out = lhs;
        return true;
    }

    [[nodiscard]] constexpr bool ParseUnary(i64& out) noexcept
    {
        SkipWs();
        if (s[pos] == '+' || s[pos] == '-')
        {
            if (depth >= kEvalMaxDepth)
            {
                return false;
            }
            const char op = s[pos++];
            saw_op = true;
            ++depth;
            i64 val = 0;
            const bool ok = ParseUnary(val);
            --depth;
            if (!ok)
            {
                return false;
            }
            if (op == '-')
            {
                return CheckedNegI64(val, out);
            }
            out = val;
            return true;
        }
        return ParsePrimary(out);
    }

    [[nodiscard]] constexpr bool ParsePrimary(i64& out) noexcept
    {
        SkipWs();
        if (s[pos] == '(')
        {
            if (depth >= kEvalMaxDepth)
            {
                return false;
            }
            ++pos;
            saw_paren = true;
            ++depth;
            i64 val = 0;
            const bool ok = ParseExpr(val);
            --depth;
            if (!ok)
            {
                return false;
            }
            SkipWs();
            if (s[pos] != ')')
            {
                return false;
            }
            ++pos;
            out = val;
            return true;
        }
        return ParseNumber(out);
    }

    [[nodiscard]] constexpr bool ParseNumber(i64& out) noexcept
    {
        SkipWs();
        const u64 max_u = static_cast<u64>(kEvalI64Max);
        if (s[pos] == '0' && (s[pos + 1U] == 'x' || s[pos + 1U] == 'X'))
        {
            pos += 2U;
            saw_hex = true;
            u64 acc = 0;
            u32 digits = 0;
            for (;;)
            {
                const char c = s[pos];
                u64 d = 0;
                if (c >= '0' && c <= '9')
                {
                    d = static_cast<u64>(c - '0');
                }
                else if (c >= 'a' && c <= 'f')
                {
                    d = static_cast<u64>(c - 'a' + 10);
                }
                else if (c >= 'A' && c <= 'F')
                {
                    d = static_cast<u64>(c - 'A' + 10);
                }
                else
                {
                    break;
                }
                if (acc > (max_u - d) / 16ULL)
                {
                    return false;
                }
                acc = acc * 16ULL + d;
                ++pos;
                ++digits;
            }
            if (digits == 0U)
            {
                return false;
            }
            out = static_cast<i64>(acc);
            return true;
        }
        if (s[pos] < '0' || s[pos] > '9')
        {
            return false;
        }
        u64 acc = 0;
        while (s[pos] >= '0' && s[pos] <= '9')
        {
            const u64 d = static_cast<u64>(s[pos] - '0');
            if (acc > (max_u - d) / 10ULL)
            {
                return false;
            }
            acc = acc * 10ULL + d;
            ++pos;
        }
        out = static_cast<i64>(acc);
        return true;
    }
};

constexpr void FormatI64Dec(i64 val, char* dst, u32 cap) noexcept
{
    if (dst == nullptr || cap == 0U)
    {
        return;
    }
    u32 out = 0U;
    u64 mag = 0ULL;
    if (val < 0)
    {
        if (out + 1U < cap)
        {
            dst[out++] = '-';
        }
        mag = 0ULL - static_cast<u64>(val);
    }
    else
    {
        mag = static_cast<u64>(val);
    }
    char tmp[24] = {};
    u32 n = 0U;
    if (mag == 0ULL)
    {
        tmp[n++] = '0';
    }
    else
    {
        while (mag > 0ULL && n < sizeof(tmp))
        {
            tmp[n++] = static_cast<char>('0' + (mag % 10ULL));
            mag /= 10ULL;
        }
    }
    while (n > 0U && out + 1U < cap)
    {
        dst[out++] = tmp[--n];
    }
    dst[out] = '\0';
}

} // namespace detail

/// Zero-UB signed 64-bit integer arithmetic evaluator for the Universal
/// Command Palette. Supports `+`, `-`, `*`, `/`, `%`, parentheses, unary
/// `+/-`, optional leading `=`, decimal and `0x` hex literals. Rejects
/// div/mod by zero, 64-bit signed overflow, unbalanced parentheses,
/// non-math tokens, or bare decimal numbers without an operator/`=`/`0x`.
[[nodiscard]] constexpr bool EvaluateInlineArithmetic(const char* expr, i64& out_val) noexcept
{
    if (expr == nullptr)
    {
        return false;
    }
    detail::InlineMathParser p{};
    p.s = expr;
    p.SkipWs();
    bool leading_eq = false;
    if (p.s[p.pos] == '=')
    {
        leading_eq = true;
        ++p.pos;
        p.SkipWs();
    }
    if (p.s[p.pos] == '\0')
    {
        return false;
    }
    i64 result = 0;
    if (!p.ParseExpr(result))
    {
        return false;
    }
    p.SkipWs();
    if (p.s[p.pos] != '\0')
    {
        return false;
    }
    if (!leading_eq && !p.saw_op && !p.saw_hex && !p.saw_paren)
    {
        return false;
    }
    out_val = result;
    return true;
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
    // Without a result Enter does nothing, so there is no footer either.
    const u32 footer_h = (visible_rows > 0U) ? kFooterH : 0U;
    const u32 chrome_h = kPad + kInputH + kInputToListGap + footer_h + kPad;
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
    l.footer_h = footer_h;
    return l;
}

/// Aero Studio wide Command Palette layout (`600px` centered HUD when
/// `aero_wide` is true; delegates to `ComputeQuickLauncherLayout` otherwise).
[[nodiscard]] constexpr QuickLauncherLayout ComputeCommandPaletteLayout(u32 screen_w, u32 screen_h, u32 visible_rows,
                                                                        bool aero_wide)
{
    if (!aero_wide)
    {
        return ComputeQuickLauncherLayout(screen_w, screen_h, visible_rows);
    }
    QuickLauncherLayout l = ComputeQuickLauncherLayout(screen_w, screen_h, visible_rows);
    if (l.panel_w == 0U)
    {
        return l;
    }
    constexpr u32 kPad = 14U;
    const u32 max_w = (screen_w > 48U) ? (screen_w - 48U) : screen_w;
    l.panel_w = (max_w > 600U) ? 600U : max_w;
    l.panel_x = (screen_w - l.panel_w) / 2U;
    l.input_x = l.panel_x + kPad;
    l.input_w = (l.panel_w > 2U * kPad) ? (l.panel_w - 2U * kPad) : l.panel_w;
    l.list_x = l.input_x;
    l.list_w = l.input_w;
    return l;
}

/// Whether a search catalog offers a window. A visible one always. A hidden
/// one when the user minimized it (the Alt+Tab minimized set), a ring-3
/// program owns it or the launcher found it in the Show Desktop snapshot.
/// The kernel registers its app windows hidden at boot and hides them
/// again on close. Offering these as "Minimized" would list apps twice.
[[nodiscard]] constexpr bool QuickLaunchListsWindow(bool visible, bool user_minimized, bool ring3_owned,
                                                    bool hidden_by_desktop = false) noexcept
{
    return visible || user_minimized || ring3_owned || hidden_by_desktop;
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
            detail::StrCopy(it.subtitle, kQuickLauncherSubtitleCap, "Active window");
            detail::StrCopy(it.keywords, kQuickLauncherKeywordsCap, "window active current focus");
        }
        else if (!visible)
        {
            detail::StrCopy(it.subtitle, kQuickLauncherSubtitleCap, "Minimized");
            detail::StrCopy(it.keywords, kQuickLauncherKeywordsCap, "window minimized hidden restore jump");
        }
        else
        {
            detail::StrCopy(it.subtitle, kQuickLauncherSubtitleCap, "Open window");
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
        detail::StrCopy(it.subtitle, kQuickLauncherSubtitleCap, "User shortcut");
        detail::StrCopy(it.keywords, kQuickLauncherKeywordsCap, "user app shortcut manifest");
        return true;
    }

    /// One folder or file of the main drive, by its full "/duetfs/..."
    /// path (the title is the path: the executor hands it to Files as it
    /// is). A path that does not fit the title is refused, never cut: a
    /// cut path would name a different file. Add these last, after
    /// AddCommandPaletteExtras, so a full catalog drops paths first.
    constexpr bool AddDrivePath(const char* path, bool is_dir)
    {
        if (path == nullptr || path[0] != '/' || detail::StrLen(path) >= kQuickLauncherTitleCap ||
            item_count_ >= kQuickLauncherMaxEntries)
        {
            return false;
        }
        QuickLaunchItem& it = items_[item_count_++];
        it = {};
        it.kind = QuickLaunchKind::Path;
        it.cmd = QuickLaunchCommand::OpenPath;
        it.path_is_file = !is_dir;
        detail::StrCopy(it.title, kQuickLauncherTitleCap, path);
        detail::StrCopy(it.subtitle, kQuickLauncherSubtitleCap,
                        is_dir ? "Folder on the main drive" : "File on the main drive");
        detail::StrCopy(it.keywords, kQuickLauncherKeywordsCap,
                        is_dir ? "path folder directory drive" : "path file document drive");
        return true;
    }

    constexpr void OpenWithBuiltInCatalog()
    {
        palette_mode_ = false;
        ResetCatalog();
        FinalizeOpen();
    }

    constexpr void AddCommandPaletteExtras()
    {
        palette_mode_ = true;
        for (u32 i = 0; i < kCommandPaletteShellCmdCount && item_count_ < kQuickLauncherMaxEntries; ++i)
        {
            const auto& spec = kCommandPaletteShellCmds[i];
            QuickLaunchItem& it = items_[item_count_++];
            it = {};
            it.kind = QuickLaunchKind::ShellCmd;
            it.cmd = spec.cmd;
            it.target = spec.target;
            it.menu_action_id = spec.menu_action_id;
            detail::StrCopy(it.title, kQuickLauncherTitleCap, spec.title);
            detail::StrCopy(it.subtitle, kQuickLauncherSubtitleCap, spec.subtitle);
            detail::StrCopy(it.keywords, kQuickLauncherKeywordsCap, spec.keywords);
        }
        for (u32 i = 0; i < kCommandPaletteExtraActionCount && item_count_ < kQuickLauncherMaxEntries; ++i)
        {
            const auto& spec = kCommandPaletteExtraActions[i];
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

    constexpr void SetQuery(const char* initial_query)
    {
        query_len_ = 0;
        query_[0] = '\0';
        if (initial_query != nullptr && initial_query[0] != '\0')
        {
            while (initial_query[query_len_] != '\0' && query_len_ + 1u < kQuickLauncherQueryCap)
            {
                query_[query_len_] = initial_query[query_len_];
                ++query_len_;
            }
            query_[query_len_] = '\0';
        }
        selected_idx_ = 0;
        scroll_offset_ = 0;
        hover_row_ = -1;
        RebuildMatches();
    }

    constexpr void OpenCommandPalette(const char* initial_query = nullptr)
    {
        ResetCatalog();
        AddCommandPaletteExtras();
        FinalizeOpen();
        if (initial_query != nullptr && initial_query[0] != '\0')
        {
            SetQuery(initial_query);
        }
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

    /// Forget what one session left here, for the desktop handover: the
    /// query, the pending action, and every catalog row that carried that
    /// session's text (window titles, a typed command or path). Clears in
    /// place; the state is too large for a stack temporary.
    constexpr void ResetForLogout()
    {
        Close(true);
        ResetCatalog();
        for (u32 i = item_count_; i < kQuickLauncherMaxEntries; ++i)
        {
            items_[i] = {};
        }
        math_item_ = {};
        dynamic_shell_item_ = {};
        dynamic_path_item_ = {};
        palette_mode_ = false;
        has_math_result_ = false;
        math_value_ = 0;
        match_count_ = 0;
    }

    constexpr void RebuildMatches()
    {
        match_count_ = 0;
        has_math_result_ = false;
        math_value_ = 0;
        const bool empty_query = IsTrimmedQueryEmpty();
        bool has_exact_shell = false;
        bool has_exact_path = false;

        if (!empty_query && EvaluateInlineArithmetic(query_, math_value_))
        {
            has_math_result_ = true;
            math_item_ = {};
            math_item_.kind = QuickLaunchKind::MathResult;
            math_item_.cmd = QuickLaunchCommand::CopyMathResult;
            char num_buf[28] = {};
            detail::FormatI64Dec(math_value_, num_buf, sizeof(num_buf));
            char title_buf[kQuickLauncherTitleCap] = {};
            title_buf[0] = '=';
            title_buf[1] = ' ';
            u32 tpos = 2U;
            for (u32 k = 0; num_buf[k] != '\0' && tpos + 1U < kQuickLauncherTitleCap; ++k)
            {
                title_buf[tpos++] = num_buf[k];
            }
            title_buf[tpos] = '\0';
            detail::StrCopy(math_item_.title, kQuickLauncherTitleCap, title_buf);
            detail::StrCopy(math_item_.subtitle, kQuickLauncherSubtitleCap, "Result");
            matches_[match_count_++] = QuickLaunchMatch{kQuickLauncherMathSentinel, 1200, QuickLaunchKind::MathResult};
        }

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
                else if (it.kind == QuickLaunchKind::Action)
                {
                    score = 30;
                }
                else if (it.kind == QuickLaunchKind::Path)
                {
                    score = 20;
                }
                else
                {
                    score = 15;
                }
            }
            else
            {
                score = QuickLaunchFuzzyScore(query_, it.title, it.keywords);
                if (score == 1000)
                {
                    if (it.kind == QuickLaunchKind::ShellCmd)
                    {
                        has_exact_shell = true;
                    }
                    else if (it.kind == QuickLaunchKind::Path)
                    {
                        has_exact_path = true;
                    }
                }
            }
            if (score > 0 && match_count_ < kQuickLauncherMaxMatches)
            {
                matches_[match_count_++] = QuickLaunchMatch{i, score, it.kind};
            }
        }

        if (palette_mode_ && !empty_query && match_count_ < kQuickLauncherMaxMatches)
        {
            u32 qs = 0;
            while (qs < query_len_ && (query_[qs] == ' ' || query_[qs] == '\t'))
            {
                ++qs;
            }
            if (query_[qs] == '>' && !has_exact_shell)
            {
                u32 cmd_s = qs + 1U;
                while (cmd_s < query_len_ && (query_[cmd_s] == ' ' || query_[cmd_s] == '\t'))
                {
                    ++cmd_s;
                }
                if (cmd_s < query_len_)
                {
                    dynamic_shell_item_ = {};
                    dynamic_shell_item_.kind = QuickLaunchKind::ShellCmd;
                    dynamic_shell_item_.cmd = QuickLaunchCommand::RunShellCommand;
                    detail::StrCopy(dynamic_shell_item_.title, kQuickLauncherTitleCap, &query_[qs]);
                    detail::StrCopy(dynamic_shell_item_.subtitle, kQuickLauncherSubtitleCap, "Run command");
                    matches_[match_count_++] =
                        QuickLaunchMatch{kQuickLauncherShellSentinel, 960, QuickLaunchKind::ShellCmd};
                }
            }
            else if (query_[qs] == '/' && query_len_ > qs + 1U && !has_exact_path)
            {
                dynamic_path_item_ = {};
                dynamic_path_item_.kind = QuickLaunchKind::Path;
                dynamic_path_item_.cmd = QuickLaunchCommand::OpenPath;
                detail::StrCopy(dynamic_path_item_.title, kQuickLauncherTitleCap, &query_[qs]);
                detail::StrCopy(dynamic_path_item_.subtitle, kQuickLauncherSubtitleCap, "Open in Files");
                matches_[match_count_++] = QuickLaunchMatch{kQuickLauncherPathSentinel, 950, QuickLaunchKind::Path};
            }
        }

        // Stable insertion sort: highest score -> Math > Window > App > Action > Path > ShellCmd -> catalog order.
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

    constexpr bool FeedMouse(u32 x, u32 y, bool press_edge, u32 screen_w, u32 screen_h, bool aero_wide = false)
    {
        if (!open_)
        {
            return false;
        }
        const u32 vis = VisibleRowCount();
        const QuickLauncherLayout layout = ComputeCommandPaletteLayout(screen_w, screen_h, vis, aero_wide);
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
        const u32 cat_idx = matches_[match_idx].catalog_index;
        if (cat_idx == kQuickLauncherMathSentinel)
        {
            return &math_item_;
        }
        if (cat_idx == kQuickLauncherShellSentinel)
        {
            return &dynamic_shell_item_;
        }
        if (cat_idx == kQuickLauncherPathSentinel)
        {
            return &dynamic_path_item_;
        }
        return &items_[cat_idx];
    }

    [[nodiscard]] constexpr bool HasMathResult() const { return has_math_result_; }

    [[nodiscard]] constexpr i64 MathResultValue() const { return math_value_; }

    [[nodiscard]] constexpr i32 MatchedScore(u32 match_idx) const
    {
        if (match_idx >= match_count_)
        {
            return 0;
        }
        return matches_[match_idx].score;
    }

  private:
    static constexpr u32 kQuickLauncherMaxMatches = kQuickLauncherMaxEntries + 4U;

    [[nodiscard]] static constexpr u32 KindRank(QuickLaunchKind k)
    {
        switch (k)
        {
        case QuickLaunchKind::MathResult:
            return 6U;
        case QuickLaunchKind::Window:
            return 5U;
        case QuickLaunchKind::App:
            return 4U;
        case QuickLaunchKind::Action:
            return 3U;
        case QuickLaunchKind::Path:
            return 2U;
        case QuickLaunchKind::ShellCmd:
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
        const QuickLaunchItem* it = MatchedItem(match_idx);
        if (it == nullptr)
        {
            return;
        }
        QuickLaunchAction act{};
        act.kind = it->kind;
        act.cmd = it->cmd;
        act.target = it->target;
        act.menu_action_id = it->menu_action_id;
        if (it->kind == QuickLaunchKind::MathResult)
        {
            act.math_value = math_value_;
        }
        detail::StrCopy(act.label, kQuickLauncherTitleCap, it->title);
        pending_action_ = act;
        Close(false);
    }

    bool open_ = false;
    bool palette_mode_ = false;
    bool has_math_result_ = false;
    i64 math_value_ = 0;
    u32 query_len_ = 0;
    char query_[kQuickLauncherQueryCap] = {};
    u32 item_count_ = 0;
    QuickLaunchItem items_[kQuickLauncherMaxEntries] = {};
    QuickLaunchItem math_item_ = {};
    QuickLaunchItem dynamic_shell_item_ = {};
    QuickLaunchItem dynamic_path_item_ = {};
    u32 match_count_ = 0;
    QuickLaunchMatch matches_[kQuickLauncherMaxMatches] = {};
    u32 selected_idx_ = 0;
    u32 scroll_offset_ = 0;
    i32 hover_row_ = -1;
    QuickLaunchAction pending_action_ = {};
};

} // namespace duetos::drivers::video
