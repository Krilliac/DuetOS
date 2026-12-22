#include "drivers/video/duet_start_menu.h"

#include "drivers/input/input_source.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/video/alt_tab_hud.h"
#include "drivers/video/blend_math.h"
#include "drivers/video/chrome_text.h"
#include "drivers/video/chrome_text_layout.h"
#include "drivers/video/drive_index.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/notify.h"
#include "drivers/video/shadow.h"
#include "drivers/video/shell_icons.h"
#include "drivers/video/start_menu_apps.h"
#include "drivers/video/taskbar.h"
#include "drivers/video/theme.h"
#include "drivers/video/widget.h"
#include "security/auth.h"

namespace duetos::drivers::video
{

// The core spells its keys as the Quick Launcher and the Aero menu do;
// keep them equal to the keyboard driver's codes.
static_assert(kQuickKeyEsc == static_cast<u16>(input::kKeyEsc));
static_assert(kQuickKeyEnter == static_cast<u16>(input::kKeyEnter));
static_assert(kQuickKeyTab == static_cast<u16>(input::kKeyTab));
static_assert(kQuickKeyBackspace == static_cast<u16>(input::kKeyBackspace));
static_assert(kQuickKeyArrowUp == static_cast<u16>(input::kKeyArrowUp));
static_assert(kQuickKeyArrowDown == static_cast<u16>(input::kKeyArrowDown));
static_assert(kAeroStartKeyArrowLeft == static_cast<u16>(input::kKeyArrowLeft));
static_assert(kAeroStartKeyArrowRight == static_cast<u16>(input::kKeyArrowRight));
static_assert(kQuickModShift == static_cast<u8>(input::kKeyModShift));
static_assert(kDriveIndexPathCap == kQuickLauncherTitleCap, "an indexed path is a search row's title, uncut");

namespace
{

constinit DuetStartMenuState g_duet{};
// Lock-free mirror of g_duet.IsOpen() for the input tasks' early-outs.
constinit u8 g_duet_open_atomic = 0u;
// Lines that opened or fed the menu since it last opened (input_source.h).
// Compositor-lock state, like g_duet.
constinit input::OverlayLineTaint g_duet_line{};

void DuetSyncOpen()
{
    __atomic_store_n(&g_duet_open_atomic, g_duet.IsOpen() ? 1u : 0u, __ATOMIC_RELEASE);
}

// Call after anything that may have closed the menu: publish the open bit
// and, on a close, drop the compose snapshot so the panel's soft shadow
// (alpha laid outside the damage rect) does not linger.
void DuetAfterInput(bool was_open)
{
    DuetSyncOpen();
    if (was_open && !g_duet.IsOpen())
    {
        FramebufferDropSnapshot();
    }
}

DuetStartLayout DuetLayoutNow()
{
    if (!FramebufferAvailable())
    {
        return {};
    }
    const FramebufferInfo fb = FramebufferGet();
    u32 sx = 0;
    u32 sy = 0;
    u32 sw = 0;
    u32 sh = 0;
    TaskbarStartBounds(&sx, &sy, &sw, &sh);
    if (sw == 0u || sh == 0u)
    {
        // No Start button painted yet: assume a bottom bar.
        const u32 tb_h = (TaskbarHeight() != 0u) ? TaskbarHeight() : 36u;
        sx = 8u;
        sy = (fb.height > tb_h) ? fb.height - tb_h : 0u;
        sh = tb_h;
    }
    // The Start cell sits a few pixels inside the bar; clear the bar's own
    // edge, not just the button's.
    constexpr u32 kBarInset = 6u;
    const bool bar_low = (sy + sh / 2u) >= fb.height / 2u;
    const u32 ay = bar_low ? ((sy > kBarInset) ? sy - kBarInset : 0u) : sy;
    const u32 ah = sh + kBarInset;
    return ComputeDuetStartLayout(fb.width, fb.height, sx, ay, ah, ShellTopStripHeight(), g_duet.Searching());
}

// Everything the painter needs to know about the theme, resolved once.
struct Skin
{
    bool glass;
    bool light;
    u32 radius;     // panel
    u32 ctl_radius; // fields, tiles, rows, buttons
    u32 surface;
    u32 glass_argb;
    u32 border;
    u32 sheen_argb;
    u32 ink;
    u32 muted;
    u32 accent;
    u32 accent_ink;
    u32 field_bg;
    u32 ctl_fill;
    u32 ctl_hover;
    u32 divider;
    u32 danger;
};

Skin ResolveSkin()
{
    const Theme& t = ThemeCurrent();
    const OverlayFrostedPalette pal = ComputeOverlayFrostedPalette(OverlayFrostedThemeInput{
        .tactility_enabled = ThemeTactilityEffective(),
        .surface_radius = t.surface_radius,
        .glass_alpha = t.glass_alpha,
        .sheen_alpha = t.sheen_alpha,
        .hover_lift_alpha = t.hover_lift_alpha,
        .shadow_intensity_active = t.shadow_intensity_active,
        .surface_bg = t.taskbar_bg,
        .surface_border = t.taskbar_border,
        .surface_fg = t.taskbar_fg,
        .accent = t.taskbar_accent,
        .accent_peer = t.accent_peer,
    });
    Skin s{};
    s.glass = pal.aurora_glass;
    s.light = pal.is_light;
    s.radius = (t.surface_radius > 14u) ? 14u : t.surface_radius;
    s.ctl_radius = (s.radius > 8u) ? 8u : s.radius;
    s.surface = pal.surface_rgb;
    s.glass_argb = pal.glass_argb;
    s.border = pal.border_rgb;
    s.sheen_argb = pal.sheen_argb;
    // Flat palettes (Classic, Amber, High Contrast) keep their own ink: an
    // amber-on-black theme must not grow white text in one panel.
    s.ink = s.glass ? pal.ink_rgb : (t.taskbar_fg & 0x00FFFFFFu);
    s.muted = s.glass ? pal.muted_ink_rgb : BlendOver(s.surface, s.ink, 160u);
    s.accent = pal.accent_rgb;
    s.accent_ink = pal.accent_ink_rgb;
    s.field_bg = s.glass ? pal.input_bg_rgb : BlendOver(s.surface, 0x00000000u, 48u);
    s.ctl_fill = pal.control_fill_rgb;
    s.ctl_hover = BlendOver(s.surface, s.accent, 64u);
    s.divider = pal.divider_rgb;
    s.danger = pal.danger_rgb;
    return s;
}

void FillShape(const DuetStartRect& r, u32 radius, u32 rgb)
{
    FramebufferFillRoundRect(r.x, r.y, r.w, r.h, radius, rgb);
}

void OutlineShape(const DuetStartRect& r, u32 radius, u32 rgb)
{
    FramebufferDrawRoundRect(r.x, r.y, r.w, r.h, radius, rgb);
}

// Section heading on the left, an optional note right-aligned `right_pad`
// pixels in from the row's right edge (room for the page buttons).
void SectionLabel(const DuetStartRect& r, const char* left, const char* right, u32 right_pad, const Skin& s)
{
    if (r.h == 0u)
    {
        return;
    }
    const u32 ty = ChromeTextCenterY(ChromeTextRole::Caption, r.y, r.h);
    ChromeTextDraw(ChromeTextRole::Caption, r.x + 2u, ty, left, s.muted, s.surface, ChromeTextWeight::Bold);
    if (right != nullptr && right[0] != '\0')
    {
        const u32 rw = ChromeTextMeasure(ChromeTextRole::Caption, right);
        if (rw + right_pad + 130u < r.w)
        {
            ChromeTextDraw(ChromeTextRole::Caption, r.x + r.w - right_pad - rw - 2u, ty, right, s.muted, s.surface);
        }
    }
}

// One page button: a chevron, dim when there is nothing further that way.
void DrawPageButton(const DuetStartRect& r, bool up, bool enabled, bool hovered, const Skin& s)
{
    if (r.w == 0u || r.h == 0u)
    {
        return;
    }
    if (hovered && enabled)
    {
        FillShape(r, (s.ctl_radius > 5u) ? 5u : s.ctl_radius, s.ctl_hover);
    }
    const u32 ink = enabled ? (hovered ? s.ink : s.muted) : BlendOver(s.surface, s.ink, 56u);
    const i32 cx = static_cast<i32>(r.x + r.w / 2u);
    const i32 cy = static_cast<i32>(r.y + r.h / 2u);
    const i32 tip = up ? cy - 2 : cy + 2;
    const i32 base = up ? cy + 2 : cy - 2;
    for (i32 t = 0; t < 2; ++t)
    {
        FramebufferDrawLine(cx - 4, base + t, cx, tip + t, ink);
        FramebufferDrawLine(cx, tip + t, cx + 4, base + t, ink);
    }
}

// "12 apps" / "3 results" style counter, or "4-8 of 23" when scrolled.
void FormatCount(char* dst, u32 cap, u32 first, u32 shown, u32 total, const char* noun)
{
    u32 at = 0;
    auto put_u = [&](u32 v)
    {
        char tmp[10];
        u32 n = 0;
        do
        {
            tmp[n++] = static_cast<char>('0' + (v % 10u));
            v /= 10u;
        } while (v != 0u && n < sizeof(tmp));
        while (n > 0u && at + 1u < cap)
        {
            dst[at++] = tmp[--n];
        }
    };
    auto put_s = [&](const char* str)
    {
        for (u32 i = 0; str[i] != '\0' && at + 1u < cap; ++i)
        {
            dst[at++] = str[i];
        }
    };
    if (total > shown && shown != 0u)
    {
        put_u(first + 1u);
        put_s("-");
        put_u(first + shown);
        put_s(" of ");
        put_u(total);
    }
    else
    {
        put_u(total);
        put_s(" ");
        put_s(noun);
        if (total != 1u)
        {
            put_s("s");
        }
    }
    dst[at] = '\0';
}

// One list row: optional highlight, icon, title, right-aligned note.
void DrawRow(const DuetStartRect& r, const QuickLaunchItem& it, const char* note, bool selected, bool hovered,
             bool accent_icon, const Skin& s)
{
    u32 bg = s.surface;
    if (selected)
    {
        bg = s.ctl_hover;
        FillShape({r.x, r.y + 1u, r.w, r.h - 2u}, s.ctl_radius, bg);
        OutlineShape({r.x, r.y + 1u, r.w, r.h - 2u}, s.ctl_radius, BlendOver(s.surface, s.accent, 168u));
    }
    else if (hovered)
    {
        bg = BlendOver(s.surface, s.ink, 26u);
        FillShape({r.x, r.y + 1u, r.w, r.h - 2u}, s.ctl_radius, bg);
    }
    constexpr u32 kIcon = 16u;
    ShellIconDraw(DuetStartIconFor(it), r.x + 10u, r.y + (r.h - kIcon) / 2u, kIcon,
                  (accent_icon || selected) ? s.accent : s.muted);

    const u32 title_x = r.x + 38u;
    u32 right = r.x + r.w - 12u;
    if (note != nullptr && note[0] != '\0')
    {
        const u32 nw = ChromeTextMeasure(ChromeTextRole::Caption, note);
        if (nw + 140u < r.w)
        {
            ChromeTextDraw(ChromeTextRole::Caption, right - nw, ChromeTextCenterY(ChromeTextRole::Caption, r.y, r.h),
                           note, s.muted, bg);
            right -= nw + 12u;
        }
    }
    ChromeTextDrawClipped(ChromeTextRole::Body, title_x, ChromeTextCenterY(ChromeTextRole::Body, r.y, r.h),
                          (right > title_x) ? right - title_x : 0u, it.title, s.ink, bg,
                          selected ? ChromeTextWeight::Bold : ChromeTextWeight::Regular);
}

void DrawSearchField(const DuetStartRect& r, const Skin& s)
{
    FillShape(r, s.ctl_radius, s.field_bg);
    // The field has the keyboard for as long as the menu is open, so it
    // always wears the focus colour.
    OutlineShape(r, s.ctl_radius, s.accent);
    ShellIconDraw(ShellIconId::Search, r.x + 11u, r.y + (r.h - 16u) / 2u, 16u, s.accent);

    const u32 text_x = r.x + 36u;
    const u32 body_y = ChromeTextCenterY(ChromeTextRole::Body, r.y, r.h);
    u32 right = r.x + r.w - 12u;

    // Key hint on the right, while there is room and nothing typed.
    const char* hint = "Ctrl+Esc";
    const u32 hint_w = ChromeTextMeasure(ChromeTextRole::Caption, hint);
    if (!g_duet.Searching() && hint_w + 220u < r.w)
    {
        ChromeTextDraw(ChromeTextRole::Caption, right - hint_w, ChromeTextCenterY(ChromeTextRole::Caption, r.y, r.h),
                       hint, s.muted, s.field_bg);
        right -= hint_w + 12u;
    }

    const u32 max_w = (right > text_x + 6u) ? right - text_x - 6u : 0u;
    u32 caret_x = text_x;
    if (g_duet.Searching())
    {
        const char* q = g_duet.Query();
        ChromeTextDrawClipped(ChromeTextRole::Body, text_x, body_y, max_w, q, s.ink, s.field_bg);
        const u32 qw = ChromeTextMeasure(ChromeTextRole::Body, q);
        caret_x = text_x + ((qw < max_w) ? qw : max_w) + 1u;
    }
    else
    {
        // The longest prompt that fits: the 8x8 font of the flat themes is
        // far wider than the TTF face.
        const u32 room = (max_w > 5u) ? max_w - 5u : 0u;
        const char* prompt = "Search apps, windows, files and settings";
        if (ChromeTextMeasure(ChromeTextRole::Body, prompt) > room)
        {
            prompt = "Search apps and files";
        }
        if (ChromeTextMeasure(ChromeTextRole::Body, prompt) > room)
        {
            prompt = "Search";
        }
        ChromeTextDrawClipped(ChromeTextRole::Body, text_x + 5u, body_y, room, prompt, s.muted, s.field_bg);
    }
    if (r.h > 16u)
    {
        FramebufferFillRect(caret_x, r.y + 9u, 2u, r.h - 18u, s.accent);
    }
}

void DrawPinnedTile(const DuetStartRect& r, u32 index, bool active, const Skin& s)
{
    if (r.w == 0u || r.h == 0u)
    {
        return;
    }
    const AeroStartPinnedSpec& spec = kAeroStartPinnedApps[index];
    const u32 bg = active ? s.ctl_hover : s.ctl_fill;
    FillShape(r, s.ctl_radius, bg);
    if (active)
    {
        OutlineShape(r, s.ctl_radius, BlendOver(s.surface, s.accent, 190u));
    }
    // Icon chip: an accent-tinted rounded square carrying the app glyph.
    constexpr u32 kChip = 30u;
    constexpr u32 kIcon = 18u;
    const u32 chip_x = r.x + (r.w - kChip) / 2u;
    const u32 chip_y = r.y + 7u;
    FramebufferFillRoundRect(chip_x, chip_y, kChip, kChip, (s.ctl_radius > 0u) ? 8u : 0u,
                             BlendOver(bg, s.accent, active ? 84u : 56u));
    ShellIconDraw(ShellIconForRole(spec.role_id), chip_x + (kChip - kIcon) / 2u, chip_y + (kChip - kIcon) / 2u, kIcon,
                  s.light ? BlendOver(s.accent, 0x00000000u, 70u) : BlendOver(s.accent, 0x00FFFFFFu, 60u));

    const u32 label_w = ChromeTextMeasure(ChromeTextRole::Caption, spec.label);
    const u32 max_w = (r.w > 8u) ? r.w - 8u : r.w;
    const u32 lw = (label_w < max_w) ? label_w : max_w;
    const u32 label_top = chip_y + kChip + 2u;
    const u32 label_box_h = (r.y + r.h > label_top + 2u) ? r.y + r.h - label_top - 2u : 0u;
    ChromeTextDrawClipped(ChromeTextRole::Caption, r.x + (r.w - lw) / 2u,
                          ChromeTextCenterY(ChromeTextRole::Caption, label_top, label_box_h), max_w, spec.label, s.ink,
                          bg);
}

void DrawFooter(const DuetStartLayout& lay, const Skin& s)
{
    const DuetStartRect& ft = lay.footer;
    FramebufferFillRect(ft.x + 14u, ft.y, (ft.w > 28u) ? ft.w - 28u : ft.w, 1u, s.divider);

    // User chip: an accent disc with the initial, then the name.
    if (lay.user.w >= 30u)
    {
        const char* user = g_duet.UserLabel();
        constexpr u32 kAvatar = 26u;
        const u32 ax = lay.user.x;
        const u32 ay = lay.user.y + (lay.user.h - kAvatar) / 2u;
        FramebufferFillCircle(static_cast<i32>(ax + kAvatar / 2u), static_cast<i32>(ay + kAvatar / 2u), kAvatar / 2u,
                              s.accent);
        char initial[2] = {user[0], '\0'};
        if (initial[0] >= 'a' && initial[0] <= 'z')
        {
            initial[0] = static_cast<char>(initial[0] - 'a' + 'A');
        }
        const u32 iw = ChromeTextMeasure(ChromeTextRole::Body, initial, ChromeTextWeight::Bold);
        ChromeTextDraw(ChromeTextRole::Body, ax + (kAvatar > iw ? (kAvatar - iw) / 2u : 0u),
                       ChromeTextCenterY(ChromeTextRole::Body, ay, kAvatar), initial, s.accent_ink, s.accent,
                       ChromeTextWeight::Bold);
        const u32 name_x = ax + kAvatar + 9u;
        const u32 name_right = lay.user.x + lay.user.w;
        ChromeTextDrawClipped(ChromeTextRole::Body, name_x,
                              ChromeTextCenterY(ChromeTextRole::Body, lay.user.y, lay.user.h),
                              (name_right > name_x + 8u) ? name_right - name_x - 8u : 0u, user, s.ink, s.surface);
    }

    const DuetStartHit hover = g_duet.Hover();
    for (u32 i = 0; i < kDuetStartPowerCount; ++i)
    {
        const DuetStartRect& b = lay.power[i];
        if (b.w == 0u)
        {
            continue;
        }
        const bool focused =
            !g_duet.Searching() && g_duet.Focus() == DuetStartFocus::Power && g_duet.SelectedPower() == i;
        const bool hovered = hover.zone == DuetStartZone::Power && hover.index == i;
        const bool active = focused || hovered;
        const bool danger = (static_cast<DuetStartPower>(i) == DuetStartPower::Shutdown);
        const u32 tint = danger ? s.danger : s.accent;
        const u32 bg = active ? BlendOver(s.surface, tint, danger ? 150u : 72u) : s.ctl_fill;
        FillShape(b, s.ctl_radius, bg);
        OutlineShape(b, s.ctl_radius, active ? tint : BlendOver(s.surface, s.ink, 40u));
        const char* label = DuetStartPowerLabel(static_cast<DuetStartPower>(i));
        const u32 lw = ChromeTextMeasure(ChromeTextRole::Caption, label);
        const u32 ink = (active && danger) ? OverlayContrastInk(bg) : s.ink;
        ChromeTextDraw(ChromeTextRole::Caption, b.x + (b.w > lw ? (b.w - lw) / 2u : 0u),
                       ChromeTextCenterY(ChromeTextRole::Caption, b.y, b.h), label, ink, bg);
    }
}

} // namespace

void DuetStartMenuOpen()
{
    g_duet_line.Open(input::CurrentDesktopInputSource());
    g_duet.BeginCatalog();

    // Open windows, so typing a title jumps to it (ring-3 windows too).
    // The kernel's own app windows exist from boot, hidden until the app
    // is opened, with or without a ThemeRole (Network Status, Device
    // Manager and Firewall have none); listing those would put every app
    // in the results twice ("Calculator" the app and "Calculator -
    // Minimized"). QuickLaunchListsWindow keeps a hidden window only when
    // it really is minimized.
    const u32 win_count = WindowRegistryCount();
    const WindowHandle active = WindowActive();
    for (u32 h = 0; h < win_count; ++h)
    {
        if (!WindowIsAlive(h))
        {
            continue;
        }
        const bool vis = WindowIsVisible(h);
        const char* title = WindowTitle(h);
        const u32 pub = WindowPublicHandle(h);
        if (title == nullptr || title[0] == '\0' || pub == 0u ||
            !QuickLaunchListsWindow(vis, AltTabHudIsMinimized(pub), WindowOwnerPid(h) != 0u))
        {
            continue;
        }
        (void)g_duet.AddWindow(title, pub, vis, vis && (h == active));
    }

    // /APPS shortcut manifests.
    MenuItem shortcuts[kStartMenuAppsMax] = {};
    u32 shortcut_count = 0;
    StartMenuAppsAppendTo(shortcuts, &shortcut_count, kStartMenuAppsMax);
    for (u32 i = 0; i < shortcut_count; ++i)
    {
        if (shortcuts[i].label != nullptr && shortcuts[i].action_id != 0u)
        {
            (void)g_duet.AddUserShortcut(shortcuts[i].label, shortcuts[i].action_id);
        }
    }

    // Folders and files of the main drive, by name. The table is the UI
    // ticker's last walk (drive_index.cpp); nothing is read from the volume
    // here, under the compositor lock.
    const DriveIndex& drive = DriveIndexPublished();
    for (u32 i = 0; i < drive.count; ++i)
    {
        (void)g_duet.AddDrivePath(drive.entries[i].path, drive.entries[i].is_dir);
    }

    // Display only: the name is copied now and never used for a decision.
    g_duet.SetUserLabel(core::AuthCurrentUserName());
    g_duet.Open();
    g_duet.SyncLayout(DuetLayoutNow());
    DuetSyncOpen();
}

void DuetStartMenuClose()
{
    const bool was_open = g_duet.IsOpen();
    g_duet.Close(true);
    DuetAfterInput(was_open);
}

void DuetStartMenuResetForLogout()
{
    const bool was_open = g_duet.IsOpen();
    g_duet.ResetForLogout();
    g_duet_line = {};
    DuetAfterInput(was_open);
}

bool DuetStartMenuIsOpen()
{
    return __atomic_load_n(&g_duet_open_atomic, __ATOMIC_ACQUIRE) != 0u;
}

bool DuetStartMenuContains(u32 x, u32 y)
{
    return g_duet.IsOpen() && DuetLayoutNow().panel.Contains(x, y);
}

bool DuetStartMenuHandleMouse(u32 x, u32 y, bool click)
{
    if (!g_duet.IsOpen())
    {
        return false;
    }
    const DuetStartLayout lay = DuetLayoutNow();
    if (!click)
    {
        // Only a move that changed the highlight feeds the line mark: every
        // mouse packet lands here, and a Remote pointer that left the
        // highlight where the console put it staged nothing.
        const bool changed = g_duet.TrackHover(x, y, lay);
        if (changed)
        {
            g_duet_line.Feed(input::CurrentDesktopInputSource());
        }
        return changed;
    }
    g_duet_line.Feed(input::CurrentDesktopInputSource());
    const bool handled = g_duet.HandleClick(x, y, lay);
    DuetAfterInput(true);
    return handled;
}

bool DuetStartMenuWheel(i32 dz)
{
    if (!g_duet.IsOpen() || dz == 0)
    {
        return false;
    }
    const DuetStartLayout lay = DuetLayoutNow();
    g_duet_line.Feed(input::CurrentDesktopInputSource());
    if (g_duet.Searching())
    {
        // The result list scrolls with its selection.
        return g_duet.FeedKey(dz > 0 ? kQuickKeyArrowUp : kQuickKeyArrowDown, 0u, lay);
    }
    return g_duet.ScrollHome(dz > 0 ? -1 : 1, lay.visible_rows);
}

bool DuetStartMenuFeedKey(u16 key_code, u8 modifiers)
{
    if (!g_duet.IsOpen())
    {
        return false;
    }
    g_duet_line.Feed(input::CurrentDesktopInputSource());
    const bool handled = g_duet.FeedKey(key_code, modifiers, DuetLayoutNow());
    DuetAfterInput(true);
    return handled;
}

bool DuetStartMenuFeedChar(char ch)
{
    if (!g_duet.IsOpen())
    {
        return false;
    }
    g_duet_line.Feed(input::CurrentDesktopInputSource());
    const bool handled = g_duet.FeedChar(ch, DuetLayoutNow());
    DuetAfterInput(true);
    return handled;
}

QuickLaunchAction DuetStartMenuTakePendingAction()
{
    const QuickLaunchAction act = g_duet.TakePendingAction();
    // "Recently used" is what the console did. A launch a Remote line
    // opened, typed or steered is not remembered, so it cannot reorder the
    // list a later Local-only open shows.
    if (act.IsValid() && !g_duet_line.NeedsRemoteLine())
    {
        g_duet.NoteLaunched(act);
    }
    return act;
}

bool DuetStartMenuNeedsRemoteLine()
{
    return g_duet_line.NeedsRemoteLine();
}

void DuetStartMenuRedraw()
{
    if (!g_duet.IsOpen() || !FramebufferAvailable())
    {
        return;
    }
    const DuetStartLayout lay = DuetLayoutNow();
    if (lay.panel.w == 0u || lay.panel.h == 0u)
    {
        return;
    }
    g_duet.SyncLayout(lay);
    const Skin s = ResolveSkin();
    const DuetStartRect& p = lay.panel;

    // Surface: soft shadow that follows the rounding, then frosted glass on
    // the Aurora palettes or an opaque panel on the flat ones.
    const u8 shadow =
        ThemeTactilityEffective() ? ThemeIntensityEffective(ThemeCurrent().shadow_intensity_active) : u8{0};
    if (shadow > 0)
    {
        RenderSoftShadowRounded(static_cast<i32>(p.x), static_cast<i32>(p.y), p.w, p.h, 22u, shadow, 0x00000000u,
                                s.radius);
    }
    else
    {
        FramebufferDropShadow(p.x, p.y, p.w, p.h, 5u, 0x70u);
    }
    if (s.glass)
    {
        FramebufferApplyBackdropBlur(p.x, p.y, p.w, p.h, 6u, 2u, s.glass_argb, s.radius);
    }
    else
    {
        FillShape(p, s.radius, s.surface);
    }
    OutlineShape(p, s.radius, s.border);
    if (s.glass && p.w > 2u * s.radius)
    {
        FramebufferBlendFill(p.x + s.radius, p.y + 1u, p.w - 2u * s.radius, 1u, s.sheen_argb);
    }

    DrawSearchField(lay.search, s);

    const DuetStartHit hover = g_duet.Hover();
    char count[24];
    if (lay.searching)
    {
        const QuickLauncherCoreState& core = g_duet.Search();
        const u32 total = core.MatchCount();
        const u32 scroll = g_duet.SearchScroll(lay.visible_rows);
        const u32 shown =
            (total > scroll) ? ((total - scroll < lay.visible_rows) ? total - scroll : lay.visible_rows) : 0u;
        FormatCount(count, sizeof(count), scroll, shown, total, "result");
        SectionLabel(lay.list_label, "Results", count, 0u, s);
        for (u32 i = 0; i < shown; ++i)
        {
            const QuickLaunchItem* it = core.MatchedItem(scroll + i);
            if (it == nullptr)
            {
                continue;
            }
            DrawRow(lay.rows[i], *it, it->subtitle, scroll + i == core.SelectedIndex(),
                    hover.zone == DuetStartZone::Row && hover.index == scroll + i, it->kind == QuickLaunchKind::Window,
                    s);
        }
        if (total == 0u && lay.visible_rows != 0u)
        {
            const DuetStartRect& r0 = lay.rows[0];
            ChromeTextDrawClipped(ChromeTextRole::Body, r0.x + 10u, ChromeTextCenterY(ChromeTextRole::Body, r0.y, r0.h),
                                  (r0.w > 20u) ? r0.w - 20u : 0u, "Nothing matches. Backspace to edit, Esc to close.",
                                  s.muted, s.surface);
        }
    }
    else
    {
        SectionLabel(lay.pinned_label, "Pinned", nullptr, 0u, s);
        for (u32 i = 0; i < kDuetStartPinnedCount; ++i)
        {
            const bool active = (g_duet.Focus() == DuetStartFocus::Pinned && g_duet.SelectedPinned() == i) ||
                                (hover.zone == DuetStartZone::Pinned && hover.index == i);
            DrawPinnedTile(lay.pinned[i], i, active, s);
        }
        const u32 total = g_duet.HomeRowCount();
        const u32 scroll = g_duet.HomeScroll();
        const u32 shown =
            (total > scroll) ? ((total - scroll < lay.visible_rows) ? total - scroll : lay.visible_rows) : 0u;
        FormatCount(count, sizeof(count), scroll, shown, total, "app");
        const bool pages = g_duet.HomeListScrolls(lay);
        SectionLabel(lay.list_label, (g_duet.RecentCount() != 0u) ? "Recent and all apps" : "All apps", count,
                     pages ? (lay.list_label.x + lay.list_label.w - lay.scroll_up.x + 6u) : 0u, s);
        if (pages)
        {
            DrawPageButton(lay.scroll_up, true, scroll != 0u, hover.zone == DuetStartZone::ScrollUp, s);
            DrawPageButton(lay.scroll_down, false, scroll + shown < total, hover.zone == DuetStartZone::ScrollDown, s);
        }
        for (u32 i = 0; i < shown; ++i)
        {
            const u32 idx = scroll + i;
            const QuickLaunchItem* it = g_duet.HomeRowItem(idx);
            if (it == nullptr)
            {
                continue;
            }
            const bool recent = g_duet.HomeRowIsRecent(idx);
            DrawRow(lay.rows[i], *it, recent ? "Recent" : it->subtitle,
                    g_duet.Focus() == DuetStartFocus::List && g_duet.SelectedRow() == idx,
                    hover.zone == DuetStartZone::Row && hover.index == idx, recent, s);
        }
    }

    DrawFooter(lay, s);
}

} // namespace duetos::drivers::video
