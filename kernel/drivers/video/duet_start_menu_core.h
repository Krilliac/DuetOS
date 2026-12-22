#pragma once

#include "drivers/video/aero_start_menu.h"
#include "drivers/video/quick_launcher_index.h"
#include "drivers/video/shell_icons.h"
#include "util/types.h"

/*
 * Duet start menu: pure state machine and layout.
 *
 * The start menu of every theme that is not Duet Aero (those keep the
 * two-column menu in aero_start_menu.h). One panel above the Start button:
 *
 *   +--------------------------------------------+
 *   |[o] Search apps, windows, files and settings |   search field, focused on open
 *   |                                            |
 *   | Pinned                                     |   home view (empty query):
 *   | [Term] [Files] [Brow] [Edit]               |     4 x 2 pinned tiles,
 *   | [Calc] [Sett] [SysM] [Help]                |
 *   | All apps                                   |     recently used first, then
 *   |  o Terminal                      Recent    |     every app, scrollable
 *   |  o Calculator                       App    |
 *   |--------------------------------------------|
 *   | (u) user   Lock Log out Sleep Restart Shut |   power section
 *   +--------------------------------------------+
 *
 * Typing replaces the home view with ranked results from the Quick
 * Launcher's search core (QuickLauncherCoreState): apps, open windows,
 * settings panels, the main drive's folders and files (drive_index.h) and
 * actions, the same catalog and scoring the Ctrl+Space launcher uses. Every activation, from either view, comes out
 * as a QuickLaunchAction, so one executor (and its input-line rule, see
 * drivers/input/input_source.h) serves both overlays.
 *
 * Pure: depends on util/types.h and the two pure cores above. The kernel
 * wrapper (duet_start_menu.cpp) owns the window registry walk, the paint
 * and the OverlayLineTaint.
 *
 * Context: plain data; the wrapper keeps it under CompositorLock.
 */

namespace duetos::drivers::video
{

inline constexpr u32 kDuetStartPinnedCount = kAeroStartPinnedCount; // the shared pinned set
inline constexpr u32 kDuetStartPinnedCols = 4u;
inline constexpr u32 kDuetStartRecentMax = 4u;
inline constexpr u32 kDuetStartPowerCount = 5u;
inline constexpr u32 kDuetStartHomeRows = 5u;                          // list rows under the pinned grid
inline constexpr u32 kDuetStartSearchRows = kQuickLauncherVisibleRows; // the search core scrolls in windows of 8
inline constexpr u32 kDuetStartMaxRows = kQuickLauncherVisibleRows;    // row rects the layout carries
inline constexpr u32 kDuetStartUserCap = 32u;

static_assert(kDuetStartPinnedCount % kDuetStartPinnedCols == 0u, "the pinned grid is whole rows");

enum class DuetStartZone : u8
{
    None = 0,    // inside the panel, on nothing
    Outside = 1, // outside the panel (a click there closes the menu)
    Search = 2,
    Pinned = 3, // index = tile
    Row = 4,    // index = absolute list row (home) or match index (search)
    Power = 5,  // index = DuetStartPower
    // Page buttons beside the "All apps" label: the way to reach the rest
    // of the list with a pointer that has no wheel (a touch screen).
    ScrollUp = 6,
    ScrollDown = 7,
};

enum class DuetStartPower : u8
{
    Lock = 0,
    LogOut = 1,
    Sleep = 2,
    Restart = 3,
    Shutdown = 4,
};

/// Keyboard focus while the query is empty. With a query the search core
/// owns the selection.
enum class DuetStartFocus : u8
{
    Pinned = 0,
    List = 1,
    Power = 2,
};

struct DuetStartHit
{
    DuetStartZone zone = DuetStartZone::None;
    u32 index = 0u;
};

struct DuetStartRect
{
    u32 x = 0u;
    u32 y = 0u;
    u32 w = 0u;
    u32 h = 0u;

    [[nodiscard]] constexpr bool Contains(u32 px, u32 py) const noexcept
    {
        return w != 0u && h != 0u && px >= x && px - x < w && py >= y && py - y < h;
    }
};

struct DuetStartLayout
{
    DuetStartRect panel;
    DuetStartRect search;
    DuetStartRect pinned_label; // "Pinned"; zero-sized while searching
    DuetStartRect pinned[kDuetStartPinnedCount];
    DuetStartRect list_label; // "All apps" / "Results"
    DuetStartRect scroll_up;  // page buttons in the label row; zero-sized while searching
    DuetStartRect scroll_down;
    DuetStartRect rows[kDuetStartMaxRows];
    DuetStartRect footer;
    DuetStartRect user;
    DuetStartRect power[kDuetStartPowerCount];
    u32 visible_rows = 0u;
    bool searching = false;
};

/// Menu action ids the power section dispatches (the 40..49 power /
/// session band of menu_dispatch.cpp: 40 = reboot, 41 = shut down,
/// 43 = log out). Lock and Sleep have Quick Launcher commands of their own.
inline constexpr u32 kDuetStartMenuActionReboot = 40u;
inline constexpr u32 kDuetStartMenuActionShutdown = 41u;
inline constexpr u32 kDuetStartMenuActionLogOut = 43u;

[[nodiscard]] constexpr const char* DuetStartPowerLabel(DuetStartPower p) noexcept
{
    switch (p)
    {
    case DuetStartPower::Lock:
        return "Lock";
    case DuetStartPower::LogOut:
        return "Log out";
    case DuetStartPower::Sleep:
        return "Sleep";
    case DuetStartPower::Restart:
        return "Restart";
    case DuetStartPower::Shutdown:
    default:
        return "Shut down";
    }
}

/// Icon for one catalog entry of the search core.
[[nodiscard]] constexpr ShellIconId DuetStartIconFor(const QuickLaunchItem& it) noexcept
{
    switch (it.kind)
    {
    case QuickLaunchKind::Window:
        return ShellIconId::Window;
    case QuickLaunchKind::Path:
        // The page glyph of Notes is the set's document icon.
        return it.path_is_file ? ShellIconId::Notes : ShellIconId::Files;
    case QuickLaunchKind::ShellCmd:
        return ShellIconId::Terminal;
    case QuickLaunchKind::MathResult:
        return ShellIconId::Equals;
    case QuickLaunchKind::Action:
        switch (it.cmd)
        {
        case QuickLaunchCommand::LockScreen:
            return ShellIconId::Lock;
        case QuickLaunchCommand::SleepS3:
            return ShellIconId::Sleep;
        case QuickLaunchCommand::Screenshot:
            return ShellIconId::ImageView;
        case QuickLaunchCommand::ToggleQuakeShell:
            return ShellIconId::Terminal;
        case QuickLaunchCommand::ThemeAuroraDark:
        case QuickLaunchCommand::ThemeAuroraLight:
        case QuickLaunchCommand::ThemeClassic:
        case QuickLaunchCommand::ThemeDuetAero:
        case QuickLaunchCommand::ThemeDuetAeroLight:
        case QuickLaunchCommand::ToggleControlCenter:
            return ShellIconId::Settings;
        case QuickLaunchCommand::ShowDesktop:
        case QuickLaunchCommand::TileLeft:
        case QuickLaunchCommand::TileRight:
        case QuickLaunchCommand::ToggleBspTiling:
        case QuickLaunchCommand::SwitchWorkspace:
            return ShellIconId::Window;
        default:
            return ShellIconId::Action;
        }
    case QuickLaunchKind::App:
        switch (it.cmd)
        {
        case QuickLaunchCommand::OpenRoleApp:
            return ShellIconForRole(it.target);
        case QuickLaunchCommand::OpenSettingsPanel:
            return ShellIconId::Settings;
        case QuickLaunchCommand::ToggleMagnifier:
            return ShellIconId::Search;
        case QuickLaunchCommand::ToggleVolumeFlyout:
            return ShellIconId::Speaker;
        case QuickLaunchCommand::ToggleNetPanel:
            return ShellIconId::Network;
        case QuickLaunchCommand::ToggleCalendarPopup:
            return ShellIconId::Calendar;
        case QuickLaunchCommand::DispatchMenuActionId:
            switch (it.menu_action_id)
            {
            case 60u:
                return ShellIconId::Network;
            case 61u:
                return ShellIconId::Device;
            case 62u:
                return ShellIconId::Shield;
            case 63u:
                return ShellIconId::Inspect;
            case 51u: // core::kMenuActionToggleOsk
                return ShellIconId::Keyboard;
            default:
                return ShellIconId::App;
            }
        default:
            return ShellIconId::App;
        }
    case QuickLaunchKind::None:
    default:
        return ShellIconId::App;
    }
}

/// Lay the panel out above (or, for a top-docked bar, below) the Start
/// button whose rect is (anchor_x, anchor_y, anchor_w, anchor_h), inside a
/// fb_w x fb_h framebuffer whose top `top_strip_h` rows belong to the shell
/// strip. `searching` swaps the pinned grid for a taller result list; the
/// panel itself keeps one size so typing does not make it jump. A
/// framebuffer too small for even the search field gives a zero panel.
[[nodiscard]] constexpr DuetStartLayout ComputeDuetStartLayout(u32 fb_w, u32 fb_h, u32 anchor_x, u32 anchor_y,
                                                               u32 anchor_h, u32 top_strip_h, bool searching) noexcept
{
    DuetStartLayout out{};
    out.searching = searching;

    constexpr u32 kIdealW = 500u;
    constexpr u32 kEdge = 8u;       // least gap to a framebuffer edge
    constexpr u32 kAnchorGap = 12u; // panel to the bar
    constexpr u32 kPad = 14u;
    constexpr u32 kSearchH = 36u;
    constexpr u32 kSearchGap = 10u;
    constexpr u32 kLabelH = 20u;
    constexpr u32 kTileH = 62u;
    constexpr u32 kTileGap = 8u;
    constexpr u32 kSectionGap = 8u;
    constexpr u32 kRowH = 32u;
    constexpr u32 kFooterH = 50u;
    constexpr u32 kFooterGap = 8u;
    constexpr u32 kPinnedRows = kDuetStartPinnedCount / kDuetStartPinnedCols;

    if (fb_w < 2u * kEdge + 280u || fb_h < 200u)
    {
        return out;
    }
    const u32 panel_w = (fb_w - 2u * kEdge < kIdealW) ? fb_w - 2u * kEdge : kIdealW;

    // Vertical room: between the strip and the bar when the bar is in the
    // lower half, below the bar otherwise.
    const bool bar_low = (anchor_y + anchor_h / 2u) >= fb_h / 2u;
    const u32 min_y = top_strip_h + kEdge;
    u32 room_top = min_y;
    u32 room_bottom = fb_h - kEdge;
    if (bar_low)
    {
        room_bottom = (anchor_y > kAnchorGap + min_y) ? anchor_y - kAnchorGap : min_y;
    }
    else
    {
        room_top = anchor_y + anchor_h + kAnchorGap;
    }
    const u32 room = (room_bottom > room_top) ? room_bottom - room_top : 0u;

    const u32 pinned_h = kLabelH + kPinnedRows * kTileH + (kPinnedRows - 1u) * kTileGap + kSectionGap;
    const u32 chrome_h = kPad + kSearchH + kSearchGap + kFooterGap + kFooterH;
    const u32 ideal_body_h = pinned_h + kLabelH + kDuetStartHomeRows * kRowH;
    if (room < chrome_h + kLabelH + kRowH)
    {
        return out;
    }
    const u32 body_h = (room - chrome_h < ideal_body_h) ? room - chrome_h : ideal_body_h;
    const u32 panel_h = chrome_h + body_h;

    u32 panel_x = (anchor_x > kEdge) ? anchor_x - kEdge : 0u;
    if (panel_x < kEdge)
    {
        panel_x = kEdge;
    }
    if (panel_x + panel_w + kEdge > fb_w)
    {
        panel_x = fb_w - kEdge - panel_w;
    }
    const u32 panel_y = bar_low ? room_bottom - panel_h : room_top;

    out.panel = {panel_x, panel_y, panel_w, panel_h};
    const u32 inner_x = panel_x + kPad;
    const u32 inner_w = panel_w - 2u * kPad;
    out.search = {inner_x, panel_y + kPad, inner_w, kSearchH};

    const u32 body_y = out.search.y + kSearchH + kSearchGap;
    u32 list_y = body_y;
    // The pinned grid shows only on the home view, and only when the body
    // still has room for at least one list row under it.
    const bool show_pinned = !searching && body_h >= pinned_h + kLabelH + kRowH;
    if (show_pinned)
    {
        out.pinned_label = {inner_x, body_y, inner_w, kLabelH};
        const u32 tile_w = (inner_w - (kDuetStartPinnedCols - 1u) * kTileGap) / kDuetStartPinnedCols;
        for (u32 i = 0u; i < kDuetStartPinnedCount; ++i)
        {
            const u32 col = i % kDuetStartPinnedCols;
            const u32 row = i / kDuetStartPinnedCols;
            out.pinned[i] = {inner_x + col * (tile_w + kTileGap), body_y + kLabelH + row * (kTileH + kTileGap), tile_w,
                             kTileH};
        }
        list_y = body_y + pinned_h;
    }

    out.list_label = {inner_x, list_y, inner_w, kLabelH};
    if (!searching)
    {
        constexpr u32 kPageBtnW = 24u;
        out.scroll_down = {inner_x + inner_w - kPageBtnW, list_y, kPageBtnW, kLabelH};
        out.scroll_up = {inner_x + inner_w - 2u * kPageBtnW - 2u, list_y, kPageBtnW, kLabelH};
    }
    const u32 rows_y = list_y + kLabelH;
    const u32 rows_room = (body_y + body_h > rows_y) ? body_y + body_h - rows_y : 0u;
    u32 rows = rows_room / kRowH;
    const u32 row_cap = searching ? kDuetStartSearchRows : (show_pinned ? kDuetStartHomeRows : kDuetStartMaxRows);
    if (rows > row_cap)
    {
        rows = row_cap;
    }
    out.visible_rows = rows;
    for (u32 i = 0u; i < rows; ++i)
    {
        out.rows[i] = {inner_x, rows_y + i * kRowH, inner_w, kRowH};
    }

    const u32 footer_y = panel_y + panel_h - kFooterH;
    out.footer = {panel_x, footer_y, panel_w, kFooterH};

    // Power buttons, right to left; the user chip takes what is left.
    constexpr u32 kBtnH = 30u;
    constexpr u32 kBtnGap = 6u;
    constexpr u32 kBtnW[kDuetStartPowerCount] = {50u, 64u, 54u, 66u, 80u};
    const u32 btn_y = footer_y + (kFooterH - kBtnH) / 2u;
    u32 right = panel_x + panel_w - kPad;
    u32 left_limit = inner_x + 40u; // keep at least the avatar
    for (u32 n = kDuetStartPowerCount; n > 0u; --n)
    {
        const u32 i = n - 1u;
        if (right < left_limit + kBtnW[i])
        {
            break; // narrow panel: the leftmost buttons give way first
        }
        out.power[i] = {right - kBtnW[i], btn_y, kBtnW[i], kBtnH};
        right -= kBtnW[i] + kBtnGap;
    }
    out.user = {inner_x, btn_y, (right > inner_x) ? right - inner_x : 0u, kBtnH};
    return out;
}

/// Pure host-testable state of the Duet start menu.
class DuetStartMenuState
{
  public:
    // --- Catalog, filled by the wrapper before Open ----------------------

    constexpr void BeginCatalog()
    {
        search_.ResetCatalog();
        catalog_fresh_ = true;
        extras_added_ = false;
    }

    constexpr bool AddWindow(const char* title, u32 public_hwnd, bool visible, bool active)
    {
        return search_.AddWindowEntry(title, public_hwnd, visible, active);
    }

    constexpr bool AddUserShortcut(const char* label, u32 menu_action_id)
    {
        return search_.AddUserShortcut(label, menu_action_id);
    }

    /// One folder or file of the main drive (drive_index.h). Call after the
    /// windows and shortcuts: paths go in behind the fixed commands, so a
    /// full catalog drops a path, never a command.
    constexpr bool AddDrivePath(const char* path, bool is_dir)
    {
        AddExtrasOnce();
        return search_.AddDrivePath(path, is_dir);
    }

    constexpr void SetUserLabel(const char* label)
    {
        detail::StrCopy(user_label_, kDuetStartUserCap, (label != nullptr && label[0] != '\0') ? label : "user");
    }

    // --- Lifecycle --------------------------------------------------------

    /// Open on the home view with the search field empty. Call BeginCatalog
    /// (and the Add* calls) first; opening without one uses the built-in
    /// catalog.
    constexpr void Open()
    {
        if (!catalog_fresh_)
        {
            search_.ResetCatalog();
            extras_added_ = false;
        }
        catalog_fresh_ = false;
        AddExtrasOnce();
        search_.FinalizeOpen();
        open_ = true;
        focus_ = DuetStartFocus::Pinned;
        selected_pinned_ = 0u;
        selected_row_ = 0u;
        home_scroll_ = 0u;
        selected_power_ = 0u;
        hover_ = {};
        pending_ = {};
        if (user_label_[0] == '\0')
        {
            SetUserLabel(nullptr);
        }
        RebuildHomeRows();
    }

    constexpr void Close(bool clear_pending = true)
    {
        open_ = false;
        search_.Close(true);
        hover_ = {};
        if (clear_pending)
        {
            pending_ = {};
        }
    }

    /// Forget what one session left here, for the desktop handover: closed,
    /// no query, no pending action, no recently used apps, no window titles
    /// in the catalog, no name in the footer. Clears in place; the state is
    /// too large for a stack temporary.
    constexpr void ResetForLogout()
    {
        Close(true);
        search_.ResetForLogout();
        catalog_fresh_ = false;
        extras_added_ = false;
        focus_ = DuetStartFocus::Pinned;
        selected_pinned_ = 0u;
        selected_row_ = 0u;
        selected_power_ = 0u;
        home_scroll_ = 0u;
        home_count_ = 0u;
        home_recent_rows_ = 0u;
        for (u32 i = 0u; i < kDuetStartRecentMax; ++i)
        {
            recents_[i] = {};
        }
        recent_count_ = 0u;
        for (u32 i = 0u; i < kDuetStartUserCap; ++i)
        {
            user_label_[i] = '\0';
        }
    }

    // --- Read side --------------------------------------------------------

    [[nodiscard]] constexpr bool IsOpen() const { return open_; }
    [[nodiscard]] constexpr bool Searching() const { return search_.QueryLength() != 0u; }
    [[nodiscard]] constexpr const char* Query() const { return search_.Query(); }
    [[nodiscard]] constexpr const QuickLauncherCoreState& Search() const { return search_; }
    [[nodiscard]] constexpr DuetStartFocus Focus() const { return focus_; }
    [[nodiscard]] constexpr u32 SelectedPinned() const { return selected_pinned_; }
    [[nodiscard]] constexpr u32 SelectedRow() const { return selected_row_; }
    [[nodiscard]] constexpr u32 SelectedPower() const { return selected_power_; }
    [[nodiscard]] constexpr u32 HomeScroll() const { return home_scroll_; }
    [[nodiscard]] constexpr u32 HomeRowCount() const { return home_count_; }
    [[nodiscard]] constexpr DuetStartHit Hover() const { return hover_; }
    [[nodiscard]] constexpr const char* UserLabel() const { return user_label_; }
    [[nodiscard]] constexpr u32 RecentCount() const { return recent_count_; }

    /// Home list row `idx` (0 = top of the scrolled-out list), or nullptr.
    [[nodiscard]] constexpr const QuickLaunchItem* HomeRowItem(u32 idx) const
    {
        return (idx < home_count_) ? &search_.ItemAt(home_rows_[idx]) : nullptr;
    }

    /// True for the leading rows that come from the recently-used list.
    [[nodiscard]] constexpr bool HomeRowIsRecent(u32 idx) const { return idx < home_recent_rows_; }

    /// First visible match while searching, for a list `visible` rows tall.
    /// The search core scrolls in windows of kDuetStartSearchRows; a shorter
    /// list (a small framebuffer) scrolls further so the selection shows.
    [[nodiscard]] constexpr u32 SearchScroll(u32 visible) const
    {
        u32 scroll = search_.ScrollOffset();
        if (visible != 0u && search_.SelectedIndex() >= scroll + visible)
        {
            scroll = search_.SelectedIndex() + 1u - visible;
        }
        return scroll;
    }

    // --- Recently used ----------------------------------------------------

    /// Remember an app launch (most recent first, no duplicates). Actions
    /// that are not app launches (a window focus, a theme switch, a power
    /// action) are not "recently used apps" and are ignored. The state does
    /// not call this itself: the wrapper does, and only for a launch no
    /// Remote line touched, so a drsh client cannot plant a row at the top
    /// of the list the person at the machine sees next.
    constexpr void NoteLaunched(const QuickLaunchAction& act)
    {
        if (act.kind != QuickLaunchKind::App ||
            (act.cmd != QuickLaunchCommand::OpenRoleApp && act.cmd != QuickLaunchCommand::DispatchMenuActionId))
        {
            return;
        }
        u32 at = recent_count_;
        for (u32 i = 0u; i < recent_count_; ++i)
        {
            if (recents_[i].cmd == act.cmd && recents_[i].target == act.target &&
                recents_[i].menu_action_id == act.menu_action_id)
            {
                at = i;
                break;
            }
        }
        if (at == recent_count_)
        {
            if (recent_count_ < kDuetStartRecentMax)
            {
                ++recent_count_;
            }
            else
            {
                at = kDuetStartRecentMax - 1u; // the oldest falls off
            }
        }
        for (u32 i = at; i > 0u; --i)
        {
            recents_[i] = recents_[i - 1u];
        }
        recents_[0] = {act.cmd, act.target, act.menu_action_id};
    }

    // --- Input ------------------------------------------------------------

    /// Make the keyboard focus name something `lay` actually shows: a
    /// short framebuffer drops the pinned grid, and the focus must not rest
    /// on a tile nobody can see. The wrapper calls this whenever it has a
    /// fresh layout; FeedKey does too.
    constexpr void SyncLayout(const DuetStartLayout& lay)
    {
        if (open_ && !Searching() && focus_ == DuetStartFocus::Pinned && !PinnedShown(lay))
        {
            focus_ = (home_count_ != 0u && lay.visible_rows != 0u) ? DuetStartFocus::List : DuetStartFocus::Power;
        }
    }

    /// One navigation key, against the layout on screen (for which zones
    /// exist and how far the list scrolls). Returns true when the key was
    /// the menu's; printable characters are not keys, they go to FeedChar.
    constexpr bool FeedKey(u16 key, u8 modifiers, const DuetStartLayout& lay)
    {
        if (!open_)
        {
            return false;
        }
        if (key == kQuickKeyEsc)
        {
            Close(true);
            return true;
        }
        if (Searching())
        {
            return FeedSearchKey(key, modifiers);
        }
        SyncLayout(lay);
        const u32 home_rows = lay.visible_rows;
        switch (key)
        {
        case kQuickKeyEnter:
            ActivateFocused();
            return true;
        case kQuickKeyTab:
            CycleFocus((modifiers & kQuickModShift) != 0u, lay);
            return true;
        case kQuickKeyArrowUp:
            MoveVertical(-1, lay);
            return true;
        case kQuickKeyArrowDown:
            MoveVertical(1, lay);
            return true;
        case kAeroStartKeyArrowLeft:
            MoveHorizontal(-1);
            return true;
        case kAeroStartKeyArrowRight:
            MoveHorizontal(1);
            return true;
        case kQuickKeyHome:
        case kQuickKeyPageUp:
            if (focus_ == DuetStartFocus::List)
            {
                SelectRow((key == kQuickKeyHome || selected_row_ < home_rows) ? 0u : selected_row_ - home_rows,
                          home_rows);
            }
            return true;
        case kQuickKeyEnd:
        case kQuickKeyPageDown:
            if (focus_ == DuetStartFocus::List && home_count_ != 0u)
            {
                const u32 last = home_count_ - 1u;
                SelectRow((key == kQuickKeyEnd || selected_row_ + home_rows > last) ? last : selected_row_ + home_rows,
                          home_rows);
            }
            return true;
        case kQuickKeyBackspace:
        case kQuickKeyDelete:
            return true; // nothing to erase; still the menu's key
        default:
            return false;
        }
    }

    /// One typed byte. Printable ASCII goes to the search field; the ASCII
    /// control equivalents map to their keys.
    constexpr bool FeedChar(char c, const DuetStartLayout& lay)
    {
        if (!open_)
        {
            return false;
        }
        if (c == '\b' || c == 0x7F)
        {
            return FeedKey(kQuickKeyBackspace, 0u, lay);
        }
        if (c == '\n' || c == '\r')
        {
            return FeedKey(kQuickKeyEnter, 0u, lay);
        }
        if (c == 0x1B)
        {
            return FeedKey(kQuickKeyEsc, 0u, lay);
        }
        if (c == '\t')
        {
            return FeedKey(kQuickKeyTab, 0u, lay);
        }
        if (c < 0x20 || c > 0x7E)
        {
            return false;
        }
        // A leading space would open an all-blank query: the core treats it
        // as empty while this menu would already have left the home view.
        if (c == ' ' && !Searching())
        {
            return true;
        }
        hover_ = {};
        return search_.FeedChar(c);
    }

    [[nodiscard]] constexpr DuetStartHit HitTest(u32 x, u32 y, const DuetStartLayout& lay) const
    {
        if (!open_)
        {
            return {DuetStartZone::None, 0u};
        }
        if (!lay.panel.Contains(x, y))
        {
            return {DuetStartZone::Outside, 0u};
        }
        if (lay.search.Contains(x, y))
        {
            return {DuetStartZone::Search, 0u};
        }
        if (!lay.searching)
        {
            for (u32 i = 0u; i < kDuetStartPinnedCount; ++i)
            {
                if (lay.pinned[i].Contains(x, y))
                {
                    return {DuetStartZone::Pinned, i};
                }
            }
        }
        const u32 scroll = lay.searching ? SearchScroll(lay.visible_rows) : home_scroll_;
        const u32 total = lay.searching ? search_.MatchCount() : home_count_;
        for (u32 i = 0u; i < lay.visible_rows && i < kDuetStartMaxRows; ++i)
        {
            if (lay.rows[i].Contains(x, y) && scroll + i < total)
            {
                return {DuetStartZone::Row, scroll + i};
            }
        }
        for (u32 i = 0u; i < kDuetStartPowerCount; ++i)
        {
            if (lay.power[i].Contains(x, y))
            {
                return {DuetStartZone::Power, i};
            }
        }
        if (HomeListScrolls(lay))
        {
            if (lay.scroll_up.Contains(x, y))
            {
                return {DuetStartZone::ScrollUp, 0u};
            }
            if (lay.scroll_down.Contains(x, y))
            {
                return {DuetStartZone::ScrollDown, 0u};
            }
        }
        return {DuetStartZone::None, 0u};
    }

    /// True when the home list is longer than the rows `lay` shows, i.e.
    /// the page buttons are live.
    [[nodiscard]] constexpr bool HomeListScrolls(const DuetStartLayout& lay) const
    {
        return !lay.searching && lay.visible_rows != 0u && home_count_ > lay.visible_rows;
    }

    /// Pointer moved. Returns true when the hover target changed (the menu
    /// would paint differently). On the home view the keyboard focus follows
    /// the pointer; while searching the search core keeps its own selection
    /// and the hovered row is highlighted on top of it.
    constexpr bool TrackHover(u32 x, u32 y, const DuetStartLayout& lay)
    {
        if (!open_)
        {
            return false;
        }
        const DuetStartHit hit = HitTest(x, y, lay);
        if (hit.zone == hover_.zone && hit.index == hover_.index)
        {
            return false;
        }
        hover_ = hit;
        if (hit.zone == DuetStartZone::Pinned)
        {
            focus_ = DuetStartFocus::Pinned;
            selected_pinned_ = hit.index;
        }
        else if (hit.zone == DuetStartZone::Power)
        {
            focus_ = DuetStartFocus::Power;
            selected_power_ = hit.index;
        }
        else if (hit.zone == DuetStartZone::Row && !lay.searching)
        {
            focus_ = DuetStartFocus::List;
            selected_row_ = hit.index;
        }
        return true;
    }

    /// Left click. Returns true when the click belonged to the menu (always
    /// while open: a click outside closes it).
    constexpr bool HandleClick(u32 x, u32 y, const DuetStartLayout& lay)
    {
        if (!open_)
        {
            return false;
        }
        const DuetStartHit hit = HitTest(x, y, lay);
        switch (hit.zone)
        {
        case DuetStartZone::Outside:
            Close(true);
            break;
        case DuetStartZone::Pinned:
            ActivatePinned(hit.index);
            break;
        case DuetStartZone::Row:
            if (lay.searching)
            {
                ActivateItem(search_.MatchedItem(hit.index));
            }
            else
            {
                ActivateItem(HomeRowItem(hit.index));
            }
            break;
        case DuetStartZone::Power:
            ActivatePower(static_cast<DuetStartPower>(hit.index));
            break;
        case DuetStartZone::ScrollUp:
            (void)ScrollHome(-static_cast<i32>(lay.visible_rows), lay.visible_rows);
            break;
        case DuetStartZone::ScrollDown:
            (void)ScrollHome(static_cast<i32>(lay.visible_rows), lay.visible_rows);
            break;
        case DuetStartZone::Search:
        case DuetStartZone::None:
        default:
            break;
        }
        return true;
    }

    /// Scroll the home list by `rows` (positive = towards the end). The
    /// search list scrolls with its selection instead. Returns true when
    /// the view moved.
    constexpr bool ScrollHome(i32 rows, u32 home_rows)
    {
        if (!open_ || Searching() || home_count_ <= home_rows)
        {
            return false;
        }
        const u32 max_scroll = home_count_ - home_rows;
        i64 next = static_cast<i64>(home_scroll_) + rows;
        if (next < 0)
        {
            next = 0;
        }
        if (next > static_cast<i64>(max_scroll))
        {
            next = max_scroll;
        }
        if (static_cast<u32>(next) == home_scroll_)
        {
            return false;
        }
        home_scroll_ = static_cast<u32>(next);
        // Keep the keyboard selection inside the window it now shows.
        if (selected_row_ < home_scroll_)
        {
            selected_row_ = home_scroll_;
        }
        else if (selected_row_ >= home_scroll_ + home_rows)
        {
            selected_row_ = home_scroll_ + home_rows - 1u;
        }
        hover_ = {};
        return true;
    }

    /// One-shot take of the action the last key or click activated.
    [[nodiscard]] constexpr QuickLaunchAction TakePendingAction()
    {
        const QuickLaunchAction out = pending_;
        pending_ = {};
        return out;
    }

  private:
    struct RecentRef
    {
        QuickLaunchCommand cmd = QuickLaunchCommand::None;
        u32 target = 0u;
        u32 menu_action_id = 0u;
    };

    /// True for catalog entries the "All apps" list shows: things that open
    /// a window. Settings sub-panels and the flyout toggles are found by
    /// typing; listing them here would bury the apps.
    [[nodiscard]] static constexpr bool IsListedApp(const QuickLaunchItem& it)
    {
        return it.kind == QuickLaunchKind::App &&
               (it.cmd == QuickLaunchCommand::OpenRoleApp || it.cmd == QuickLaunchCommand::DispatchMenuActionId);
    }

    /// Shell commands and the extra actions: what makes a typed ">cmd" or
    /// "/duetfs/..." resolve, as in the command palette. Once per catalog.
    constexpr void AddExtrasOnce()
    {
        if (!extras_added_)
        {
            search_.AddCommandPaletteExtras();
            extras_added_ = true;
        }
    }

    constexpr void RebuildHomeRows()
    {
        home_count_ = 0u;
        home_recent_rows_ = 0u;
        const u32 n = search_.ItemCount();
        // Recently used first, in order, when the entry still exists (a
        // /APPS shortcut can be gone after a rescan).
        for (u32 r = 0u; r < recent_count_; ++r)
        {
            for (u32 i = 0u; i < n; ++i)
            {
                const QuickLaunchItem& it = search_.ItemAt(i);
                if (IsListedApp(it) && it.cmd == recents_[r].cmd && it.target == recents_[r].target &&
                    it.menu_action_id == recents_[r].menu_action_id)
                {
                    home_rows_[home_count_++] = static_cast<u8>(i);
                    break;
                }
            }
        }
        home_recent_rows_ = home_count_;
        for (u32 i = 0u; i < n && home_count_ < kQuickLauncherMaxEntries; ++i)
        {
            if (!IsListedApp(search_.ItemAt(i)))
            {
                continue;
            }
            bool is_recent = false;
            for (u32 r = 0u; r < home_recent_rows_; ++r)
            {
                if (home_rows_[r] == i)
                {
                    is_recent = true;
                    break;
                }
            }
            if (!is_recent)
            {
                home_rows_[home_count_++] = static_cast<u8>(i);
            }
        }
    }

    constexpr bool FeedSearchKey(u16 key, u8 modifiers)
    {
        switch (key)
        {
        case kQuickKeyEnter:
            if (search_.MatchCount() != 0u)
            {
                ActivateItem(search_.MatchedItem(search_.SelectedIndex()));
            }
            return true;
        case kAeroStartKeyArrowLeft:
        case kAeroStartKeyArrowRight:
            return true; // no caret movement in the field; do not leak to the app below
        default:
            hover_ = {};
            (void)search_.FeedKey(key, modifiers);
            if (!Searching())
            {
                // Backspace or Delete emptied the field: back to the home view.
                focus_ = DuetStartFocus::Pinned;
            }
            return key == kQuickKeyBackspace || key == kQuickKeyDelete || key == kQuickKeyArrowUp ||
                   key == kQuickKeyArrowDown || key == kQuickKeyTab || key == kQuickKeyHome || key == kQuickKeyEnd ||
                   key == kQuickKeyPageUp || key == kQuickKeyPageDown;
        }
    }

    [[nodiscard]] static constexpr bool PinnedShown(const DuetStartLayout& lay)
    {
        return !lay.searching && lay.pinned[0].w != 0u;
    }

    [[nodiscard]] constexpr bool ListShown(const DuetStartLayout& lay) const
    {
        return home_count_ != 0u && lay.visible_rows != 0u;
    }

    constexpr void CycleFocus(bool backwards, const DuetStartLayout& lay)
    {
        u32 next = static_cast<u32>(focus_);
        for (u32 step = 0u; step < 3u; ++step)
        {
            next = backwards ? (next + 2u) % 3u : (next + 1u) % 3u;
            const auto zone = static_cast<DuetStartFocus>(next);
            if ((zone == DuetStartFocus::Pinned && !PinnedShown(lay)) ||
                (zone == DuetStartFocus::List && !ListShown(lay)))
            {
                continue;
            }
            break;
        }
        focus_ = static_cast<DuetStartFocus>(next);
        hover_ = {};
    }

    constexpr void SelectRow(u32 row, u32 home_rows)
    {
        if (home_count_ == 0u)
        {
            return;
        }
        selected_row_ = (row < home_count_) ? row : home_count_ - 1u;
        if (selected_row_ < home_scroll_)
        {
            home_scroll_ = selected_row_;
        }
        else if (home_rows != 0u && selected_row_ >= home_scroll_ + home_rows)
        {
            home_scroll_ = selected_row_ + 1u - home_rows;
        }
        hover_ = {};
    }

    constexpr void MoveVertical(i32 dir, const DuetStartLayout& lay)
    {
        const u32 home_rows = lay.visible_rows;
        hover_ = {};
        switch (focus_)
        {
        case DuetStartFocus::Pinned:
            if (dir < 0)
            {
                if (selected_pinned_ >= kDuetStartPinnedCols)
                {
                    selected_pinned_ -= kDuetStartPinnedCols;
                }
            }
            else if (selected_pinned_ + kDuetStartPinnedCols < kDuetStartPinnedCount)
            {
                selected_pinned_ += kDuetStartPinnedCols;
            }
            else if (ListShown(lay))
            {
                focus_ = DuetStartFocus::List;
                SelectRow(home_scroll_, home_rows);
            }
            else
            {
                focus_ = DuetStartFocus::Power;
            }
            break;
        case DuetStartFocus::List:
            if (dir < 0)
            {
                if (selected_row_ == 0u)
                {
                    if (PinnedShown(lay))
                    {
                        focus_ = DuetStartFocus::Pinned;
                        selected_pinned_ = kDuetStartPinnedCount - kDuetStartPinnedCols;
                    }
                }
                else
                {
                    SelectRow(selected_row_ - 1u, home_rows);
                }
            }
            else if (selected_row_ + 1u < home_count_)
            {
                SelectRow(selected_row_ + 1u, home_rows);
            }
            else
            {
                focus_ = DuetStartFocus::Power;
            }
            break;
        case DuetStartFocus::Power:
        default:
            if (dir < 0)
            {
                if (ListShown(lay))
                {
                    focus_ = DuetStartFocus::List;
                    SelectRow((selected_row_ < home_count_) ? selected_row_ : home_count_ - 1u, home_rows);
                }
                else if (PinnedShown(lay))
                {
                    focus_ = DuetStartFocus::Pinned;
                }
            }
            break;
        }
    }

    constexpr void MoveHorizontal(i32 dir)
    {
        hover_ = {};
        if (focus_ == DuetStartFocus::Pinned)
        {
            if (dir < 0 && selected_pinned_ > 0u)
            {
                --selected_pinned_;
            }
            else if (dir > 0 && selected_pinned_ + 1u < kDuetStartPinnedCount)
            {
                ++selected_pinned_;
            }
        }
        else if (focus_ == DuetStartFocus::Power)
        {
            if (dir < 0 && selected_power_ > 0u)
            {
                --selected_power_;
            }
            else if (dir > 0 && selected_power_ + 1u < kDuetStartPowerCount)
            {
                ++selected_power_;
            }
        }
    }

    constexpr void ActivateFocused()
    {
        switch (focus_)
        {
        case DuetStartFocus::Pinned:
            ActivatePinned(selected_pinned_);
            break;
        case DuetStartFocus::List:
            ActivateItem(HomeRowItem(selected_row_));
            break;
        case DuetStartFocus::Power:
        default:
            ActivatePower(static_cast<DuetStartPower>(selected_power_));
            break;
        }
    }

    constexpr void Finish(const QuickLaunchAction& act)
    {
        // Close first: it clears the core's own pending slot and the query.
        Close(true);
        pending_ = act;
    }

    constexpr void ActivateItem(const QuickLaunchItem* it)
    {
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
            act.math_value = search_.MathResultValue();
        }
        detail::StrCopy(act.label, kQuickLauncherTitleCap, it->title);
        Finish(act);
    }

    constexpr void ActivatePinned(u32 idx)
    {
        if (idx >= kDuetStartPinnedCount)
        {
            return;
        }
        const AeroStartPinnedSpec& spec = kAeroStartPinnedApps[idx];
        QuickLaunchAction act{};
        act.kind = QuickLaunchKind::App;
        act.cmd = QuickLaunchCommand::OpenRoleApp;
        act.target = spec.role_id;
        act.menu_action_id = 100u + spec.role_id; // the 100 + ThemeRole band, as the catalog spells it
        detail::StrCopy(act.label, kQuickLauncherTitleCap, spec.label);
        Finish(act);
    }

    constexpr void ActivatePower(DuetStartPower which)
    {
        QuickLaunchAction act{};
        act.kind = QuickLaunchKind::Action;
        switch (which)
        {
        case DuetStartPower::Lock:
            act.cmd = QuickLaunchCommand::LockScreen;
            break;
        case DuetStartPower::Sleep:
            act.cmd = QuickLaunchCommand::SleepS3;
            break;
        case DuetStartPower::LogOut:
            act.cmd = QuickLaunchCommand::DispatchMenuActionId;
            act.target = kDuetStartMenuActionLogOut;
            act.menu_action_id = kDuetStartMenuActionLogOut;
            break;
        case DuetStartPower::Restart:
            act.cmd = QuickLaunchCommand::DispatchMenuActionId;
            act.target = kDuetStartMenuActionReboot;
            act.menu_action_id = kDuetStartMenuActionReboot;
            break;
        case DuetStartPower::Shutdown:
        default:
            act.cmd = QuickLaunchCommand::DispatchMenuActionId;
            act.target = kDuetStartMenuActionShutdown;
            act.menu_action_id = kDuetStartMenuActionShutdown;
            break;
        }
        detail::StrCopy(act.label, kQuickLauncherTitleCap, DuetStartPowerLabel(which));
        Finish(act);
    }

    bool open_ = false;
    bool catalog_fresh_ = false; // BeginCatalog ran and Open has not consumed it yet
    bool extras_added_ = false;  // the fixed commands are in this catalog already
    DuetStartFocus focus_ = DuetStartFocus::Pinned;
    u32 selected_pinned_ = 0u;
    u32 selected_row_ = 0u;
    u32 selected_power_ = 0u;
    u32 home_scroll_ = 0u;
    DuetStartHit hover_ = {};
    QuickLauncherCoreState search_ = {};
    u8 home_rows_[kQuickLauncherMaxEntries] = {};
    u32 home_count_ = 0u;
    u32 home_recent_rows_ = 0u;
    RecentRef recents_[kDuetStartRecentMax] = {};
    u32 recent_count_ = 0u;
    char user_label_[kDuetStartUserCap] = {};
    QuickLaunchAction pending_ = {};
};

static_assert(kQuickLauncherMaxEntries <= 256u, "home_rows_ stores catalog indices in a byte");

} // namespace duetos::drivers::video
