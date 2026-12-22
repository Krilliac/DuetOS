#include "drivers/video/menu.h"

#include "drivers/input/input_source.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/video/alt_tab_hud.h"
#include "drivers/video/blend_math.h"
#include "drivers/video/chrome_text.h"
#include "drivers/video/chrome_text_layout.h"
#include "drivers/video/duet_start_menu.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/menu_layout.h"
#include "drivers/video/quick_launcher.h"
#include "drivers/video/shadow.h"
#include "drivers/video/taskbar.h"
#include "drivers/video/theme.h"

namespace duetos::drivers::video
{

namespace
{

// Alias of the public cap (kept local for the brevity of the
// hot-path indices below). Changing the cap goes in menu.h.
constexpr u32 kMaxItems = kMenuMaxItemsPerPanel;
// Row, padding and separator sizes live in menu_layout.h so the hit-test
// here, the painter below and the host test share one geometry.
constexpr u32 kMenuWidth = kMenuPanelWidth;

struct Panel
{
    MenuItem items[kMaxItems];
    u32 count;
    u32 anchor_x;
    u32 anchor_y;
    i32 hovered_row; // -1 = none
    i32 open_row;    // row whose submenu is the next panel on the stack, -1 = none
};

constinit Panel g_panels[kMenuMaxStack] = {};
constinit u32 g_panel_depth = 0; // 0 = closed; otherwise number of open panels
constinit u32 g_context = 0;
// Who is told when the open menu goes away without a pick (menu.h).
constinit MenuCancelFn g_cancel_notify = nullptr;
// Optional generation-tagged public HWND for window action menus. Kept
// separate from g_context because Files menus encode a row index there and
// TrackPopupMenu uses a sentinel.
constinit u32 g_window_identity = 0;
// Which line the fired action has to run on. The open panels, the context
// and the highlighted row are shared state: a row a drsh desktop client
// (Remote line) staged must not fire with the console's authority because a
// Local Enter or click activates it. Set by MenuOpen, raised by every call
// that changes the stack or the highlight from a non-Local line, read by the
// readers through MenuNeedsRemoteLine. Compositor-lock state like the rest.
constinit input::OverlayLineTaint g_popup_line{};

// Theme-driven chrome palette. Defaults match the original
// hardcoded slate/blue look so a kernel that never calls
// MenuSetColours sees the menu unchanged.
constinit u32 g_body_rgb = 0x00303848;
constinit u32 g_border_rgb = 0x00101828;
constinit u32 g_ink_rgb = 0x00FFFFFF;
constinit u32 g_accent_rgb = 0x00406090;

u32 PanelHeightFor(const Panel& p)
{
    return MenuPanelHeightFor(p.items, p.count);
}

bool ItemIsActivatable(const MenuItem& m)
{
    if ((m.flags & kMenuItemFlagDisabled) != 0)
        return false;
    if ((m.flags & kMenuItemFlagSeparator) != 0)
        return false;
    if (m.label == nullptr)
        return false;
    return true;
}

i32 PanelAt(u32 x, u32 y)
{
    // Walk from topmost down so deeper panels win on overlap.
    for (i32 i = static_cast<i32>(g_panel_depth) - 1; i >= 0; --i)
    {
        const Panel& p = g_panels[i];
        const u32 h = PanelHeightFor(p);
        if (x >= p.anchor_x && x < p.anchor_x + kMenuWidth && y >= p.anchor_y && y < p.anchor_y + h)
            return i;
    }
    return -1;
}

i32 RowInPanel(const Panel& p, u32 y)
{
    if (y < p.anchor_y)
        return -1;
    return MenuRowAtOffset(p.items, p.count, y - p.anchor_y);
}

} // namespace

void MenuSetColours(u32 body_rgb, u32 border_rgb, u32 ink_rgb, u32 accent_rgb)
{
    g_body_rgb = body_rgb;
    g_border_rgb = border_rgb;
    g_ink_rgb = ink_rgb;
    g_accent_rgb = accent_rgb;
}

void MenuOpen(const MenuItem* items, u32 count, u32 ax, u32 ay, u32 context)
{
    // A menu with a waiter that is still up is replaced without a pick.
    if (g_cancel_notify != nullptr)
    {
        MenuClose();
    }
    g_popup_line.Open(input::CurrentDesktopInputSource());
    g_window_identity = 0;
    if (items == nullptr || count == 0)
    {
        g_panel_depth = 0;
        g_context = 0;
        return;
    }
    if (count > kMaxItems)
        count = kMaxItems;
    Panel& root = g_panels[0];
    for (u32 i = 0; i < count; ++i)
        root.items[i] = items[i];
    root.count = count;
    const FramebufferInfo fb = FramebufferGet();
    if (fb.width >= kMenuWidth && ax > fb.width - kMenuWidth)
        ax = fb.width - kMenuWidth;
    const u32 tb_h = TaskbarHeight();
    const u32 top_lim = ShellTopStripHeight();
    const u32 bot_lim = (fb.height > tb_h + 4u) ? (fb.height - tb_h - 4u) : fb.height;
    const u32 menu_h = PanelHeightFor(root);
    if (bot_lim >= menu_h && ay > bot_lim - menu_h)
        ay = (ay <= bot_lim && ay >= menu_h) ? (ay - menu_h) : (bot_lim - menu_h);
    if (ay < top_lim && bot_lim > top_lim + menu_h)
        ay = top_lim;
    root.anchor_x = ax;
    root.anchor_y = ay;
    // Hover the first activatable row so a keyboard-opened menu
    // (Ctrl+Esc, context-menu key, etc.) responds to Enter / Right
    // immediately instead of demanding a Down press first. Mouse-
    // opened menus get an immediate cursor-hover update from the
    // next compose, so the initial selection is invisible to mouse
    // users either way.
    root.hovered_row = -1;
    root.open_row = -1;
    for (u32 i = 0; i < count; ++i)
    {
        if (ItemIsActivatable(root.items[i]))
        {
            root.hovered_row = static_cast<i32>(i);
            break;
        }
    }
    g_panel_depth = 1;
    g_context = context;
}

void MenuOpenWindow(const MenuItem* items, u32 count, u32 ax, u32 ay, u32 context, u32 public_hwnd)
{
    MenuOpen(items, count, ax, ay, context);
    if (g_panel_depth != 0)
    {
        g_window_identity = public_hwnd;
    }
}

void MenuOpenSubmenu(u32 row)
{
    if (g_panel_depth == 0 || g_panel_depth >= kMenuMaxStack)
        return;
    g_popup_line.Feed(input::CurrentDesktopInputSource());
    Panel& parent = g_panels[g_panel_depth - 1];
    if (row >= parent.count)
        return;
    const MenuItem& item = parent.items[row];
    if ((item.flags & kMenuItemFlagSubmenu) == 0 || item.submenu == nullptr || item.submenu_count == 0)
        return;

    u32 count = item.submenu_count;
    if (count > kMaxItems)
        count = kMaxItems;

    Panel& child = g_panels[g_panel_depth];
    for (u32 i = 0; i < count; ++i)
        child.items[i] = item.submenu[i];
    child.count = count;
    // Anchor the child beside the parent row, tucked a few pixels under
    // the parent's edge so the pointer never crosses a gap. No room on the
    // right: open to the left of the parent instead; neither side fits:
    // clamp to the framebuffer.
    const FramebufferInfo fb = FramebufferGet();
    u32 cx = parent.anchor_x + kMenuWidth - kMenuSubmenuOverlap;
    if (cx + kMenuWidth > fb.width)
    {
        if (parent.anchor_x + kMenuSubmenuOverlap >= kMenuWidth)
            cx = parent.anchor_x + kMenuSubmenuOverlap - kMenuWidth;
        else if (fb.width >= kMenuWidth)
            cx = fb.width - kMenuWidth;
    }
    const u32 tb_h = TaskbarHeight();
    const u32 top_lim = ShellTopStripHeight();
    const u32 bot_lim = (fb.height > tb_h + 4u) ? (fb.height - tb_h - 4u) : fb.height;
    // The child's first row lines up with the parent row that opened it.
    const u32 parent_row_y = parent.anchor_y + MenuRowTop(parent.items, parent.count, row);
    u32 cy = (parent_row_y >= kMenuPanelPadY) ? parent_row_y - kMenuPanelPadY : 0u;
    const u32 child_h = PanelHeightFor(child);
    if (bot_lim >= child_h && cy + child_h > bot_lim)
        cy = bot_lim - child_h;
    if (cy < top_lim && bot_lim > top_lim + child_h)
        cy = top_lim;
    child.anchor_x = cx;
    child.anchor_y = cy;
    // Match MenuOpen: default-select the first activatable row so
    // a keyboard-only flow (Right to enter submenu, Enter to fire)
    // doesn't require a Down between them.
    child.hovered_row = -1;
    child.open_row = -1;
    parent.open_row = static_cast<i32>(row);
    for (u32 i = 0; i < count; ++i)
    {
        if (ItemIsActivatable(child.items[i]))
        {
            child.hovered_row = static_cast<i32>(i);
            break;
        }
    }
    ++g_panel_depth;
}

bool MenuPopSubmenu()
{
    if (g_panel_depth <= 1)
        return false;
    g_popup_line.Feed(input::CurrentDesktopInputSource());
    --g_panel_depth;
    g_panels[g_panel_depth - 1].open_row = -1;
    return true;
}

u32 MenuStackDepth()
{
    return g_panel_depth;
}

u32 MenuContext()
{
    return g_context;
}

u32 MenuWindowIdentity()
{
    return g_window_identity;
}

void MenuSetCancelNotify(MenuCancelFn fn)
{
    g_cancel_notify = (g_panel_depth != 0) ? fn : nullptr;
}

void MenuCloseAfterPick()
{
    g_cancel_notify = nullptr;
    MenuClose();
}

void MenuClose()
{
    const MenuCancelFn cancelled = g_cancel_notify;
    const u32 cancelled_context = g_context;
    g_cancel_notify = nullptr;
    g_panel_depth = 0;
    g_context = 0;
    g_window_identity = 0;
    // Drop the snapshot so the next EndCompose takes the
    // conservative full-blit path. The menu's tactility
    // drop-shadow (RenderSoftShadow with a non-zero atlas
    // opacity on Duet/Slate10/Classic themes) lays alpha-
    // blended pixels into live FB that the per-frame damage
    // rect doesn't tightly cover; without dropping the
    // snapshot, the diff-elision keeps the menu's silhouette
    // visible after every key-driven close (Ctrl+Esc toggle,
    // menu-nav Esc, click-outside). Equivalent to a window
    // move over the affected area, but free of the user
    // having to discover that workaround.
    FramebufferDropSnapshot();
    // Last, with the menu closed: whoever waits for it learns that nothing
    // was picked.
    if (cancelled != nullptr)
    {
        cancelled(cancelled_context);
    }
}

bool MenuNeedsRemoteLine()
{
    return g_popup_line.NeedsRemoteLine();
}

bool MenuIsOpen()
{
    return g_panel_depth > 0;
}

namespace
{

// Resolved colours for one paint pass, derived from the four theme colours
// MenuSetColours stores.
struct MenuPaint
{
    u32 radius;     // panel corner radius (0 on the flat palettes)
    u32 row_radius; // hover pill corner radius
    u32 hover_fill; // hovered row
    u32 hover_edge; // 1 px outline of the hovered row (== hover_fill when flat)
    u32 hover_ink;  // text on the hovered row
    u32 open_fill;  // row whose submenu is open while the pointer is elsewhere
    u32 muted_ink;  // shortcut text
    u32 disabled_ink;
    u32 separator;
};

// Dark ink on a light fill, light ink on a dark one (Rec. 601 luma).
u32 ContrastInk(u32 fill_rgb)
{
    const u32 luma =
        (299u * ((fill_rgb >> 16) & 0xFFu) + 587u * ((fill_rgb >> 8) & 0xFFu) + 114u * (fill_rgb & 0xFFu)) / 1000u;
    return (luma > 140u) ? 0x00101418u : 0x00FFFFFFu;
}

MenuPaint ResolvePaint()
{
    MenuPaint mp{};
    mp.radius = MenuCornerRadius(ThemeCurrent().surface_radius);
    mp.row_radius = (mp.radius > 6u) ? 6u : mp.radius;
    const bool flat = (mp.radius == 0u);
    // Rounded palettes wash the row with the accent and keep the body ink
    // legible on it; flat palettes keep their solid accent bar.
    mp.hover_fill = flat ? g_accent_rgb : BlendOver(g_body_rgb, g_accent_rgb, 112u);
    mp.hover_edge = flat ? mp.hover_fill : BlendOver(g_body_rgb, g_accent_rgb, 208u);
    mp.hover_ink = ContrastInk(mp.hover_fill);
    mp.open_fill = BlendOver(g_body_rgb, g_ink_rgb, 30u);
    mp.muted_ink = BlendOver(g_body_rgb, g_ink_rgb, 150u);
    mp.disabled_ink = BlendOver(g_body_rgb, g_ink_rgb, 92u);
    mp.separator = BlendOver(g_body_rgb, g_ink_rgb, 38u);
    return mp;
}

// 2 px anti-aliased strokes: a slanted line drawn twice, one pixel apart.
void DrawStroke2(i32 x0, i32 y0, i32 x1, i32 y1, u32 ink)
{
    FramebufferDrawLine(x0, y0, x1, y1, ink);
    FramebufferDrawLine(x0 + 1, y0, x1 + 1, y1, ink);
}

void PaintPanel(const Panel& p, const MenuPaint& mp)
{
    const u32 h = PanelHeightFor(p);
    const u32 px = p.anchor_x;
    const u32 py = p.anchor_y;

    // Shadow first, following the rounding. The strip shadow stays as the
    // fallback for tactility-off themes (Amber, HighContrast) and the
    // runtime override.
    const u8 atlas_opacity =
        ThemeTactilityEffective() ? ThemeIntensityEffective(ThemeCurrent().shadow_intensity_active) : u8{0};
    if (atlas_opacity > 0)
    {
        RenderSoftShadowRounded(static_cast<i32>(px), static_cast<i32>(py), kMenuWidth, h, 14U, atlas_opacity,
                                0x00000000U, mp.radius);
    }
    else
    {
        FramebufferDropShadow(px, py, kMenuWidth, h, 4, 0x60);
    }
    FramebufferFillRoundRect(px, py, kMenuWidth, h, mp.radius, g_body_rgb);
    FramebufferDrawRoundRect(px, py, kMenuWidth, h, mp.radius, g_border_rgb);

    const bool gutter = MenuAnyChecked(p.items, p.count);
    const u32 label_x = px + kMenuTextPadX + (gutter ? kMenuCheckGutter : 0u);
    const u32 row_x = px + kMenuRowInsetX;
    const u32 row_w = kMenuWidth - 2u * kMenuRowInsetX;

    u32 row_y = py + kMenuPanelPadY;
    for (u32 i = 0; i < p.count; ++i)
    {
        const MenuItem& it = p.items[i];
        const u32 row_h = MenuItemHeight(it);
        const u32 this_y = row_y;
        row_y += row_h;

        if (MenuItemIsSeparator(it))
        {
            FramebufferFillRect(px + kMenuTextPadX, this_y + row_h / 2u, kMenuWidth - 2u * kMenuTextPadX, 1,
                                mp.separator);
            continue;
        }

        const bool is_disabled = (it.flags & kMenuItemFlagDisabled) != 0;
        const bool is_checked = (it.flags & kMenuItemFlagChecked) != 0;
        const bool has_submenu = (it.flags & kMenuItemFlagSubmenu) != 0;
        const bool is_hovered = !is_disabled && p.hovered_row >= 0 && static_cast<u32>(p.hovered_row) == i;
        const bool is_open = !is_hovered && p.open_row >= 0 && static_cast<u32>(p.open_row) == i;

        u32 row_bg = g_body_rgb;
        if (is_hovered)
        {
            row_bg = mp.hover_fill;
            FramebufferFillRoundRect(row_x, this_y + 1u, row_w, row_h - 2u, mp.row_radius, mp.hover_fill);
            if (mp.hover_edge != mp.hover_fill)
            {
                FramebufferDrawRoundRect(row_x, this_y + 1u, row_w, row_h - 2u, mp.row_radius, mp.hover_edge);
            }
        }
        else if (is_open)
        {
            row_bg = mp.open_fill;
            FramebufferFillRoundRect(row_x, this_y + 1u, row_w, row_h - 2u, mp.row_radius, mp.open_fill);
        }

        const u32 ink = is_disabled ? mp.disabled_ink : (is_hovered ? mp.hover_ink : g_ink_rgb);
        const u32 text_y = ChromeTextCenterY(ChromeTextRole::Body, this_y, row_h);
        const i32 mid_y = static_cast<i32>(this_y + row_h / 2u);

        if (is_checked)
        {
            const i32 cx = static_cast<i32>(px + kMenuTextPadX);
            DrawStroke2(cx, mid_y, cx + 3, mid_y + 3, ink);
            DrawStroke2(cx + 3, mid_y + 3, cx + 9, mid_y - 4, ink);
        }

        // Right-hand side: a submenu chevron, or the shortcut text.
        u32 right_edge = px + kMenuWidth - kMenuTextPadX;
        if (has_submenu)
        {
            const i32 chev_x = static_cast<i32>(px + kMenuWidth - kMenuTextPadX) - 5;
            DrawStroke2(chev_x, mid_y - 4, chev_x + 4, mid_y, ink);
            DrawStroke2(chev_x + 4, mid_y, chev_x, mid_y + 4, ink);
            right_edge = px + kMenuWidth - kMenuChevronBox;
        }

        const MenuLabelSplit split = MenuSplitLabel(it.label);
        char label[64];
        (void)MenuCopyLabel(it.label, split.label_len, label, sizeof(label));
        if (split.shortcut != nullptr && !has_submenu)
        {
            // The shortcut is a hint; the label is the row. When both do
            // not fit (the 8x8 font of the flat themes) the shortcut goes.
            const u32 sw = ChromeTextMeasure(ChromeTextRole::Body, split.shortcut);
            const u32 lw = ChromeTextMeasure(ChromeTextRole::Body, label);
            if (lw + kMenuShortcutGap + sw <= right_edge - label_x)
            {
                const u32 shortcut_ink = (is_hovered || is_disabled) ? ink : mp.muted_ink;
                ChromeTextDraw(ChromeTextRole::Body, right_edge - sw, text_y, split.shortcut, shortcut_ink, row_bg);
                right_edge -= sw + kMenuShortcutGap;
            }
        }

        ChromeTextDrawClipped(ChromeTextRole::Body, label_x, text_y, (right_edge > label_x) ? right_edge - label_x : 0u,
                              label, ink, row_bg);
    }
}

} // namespace

void MenuRedraw()
{
    // The Duet start menu paints on the same layer as the popup panels
    // (they are never open together); the Alt+Tab HUD and the Quick
    // Launcher go on top of both.
    DuetStartMenuRedraw();
    if (g_panel_depth != 0)
    {
        const MenuPaint mp = ResolvePaint();
        // Low-to-high so child panels overlay their parents.
        for (u32 pi = 0; pi < g_panel_depth; ++pi)
        {
            PaintPanel(g_panels[pi], mp);
        }
    }
    AltTabHudRedraw();
    QuickLauncherRender();
}

u32 MenuItemAt(u32 x, u32 y)
{
    if (g_panel_depth == 0)
        return 0;
    g_popup_line.Feed(input::CurrentDesktopInputSource());
    const i32 pi = PanelAt(x, y);
    if (pi < 0)
        return 0;
    const Panel& p = g_panels[pi];
    const i32 row = RowInPanel(p, y);
    if (row < 0)
        return 0;
    if (!ItemIsActivatable(p.items[row]))
        return 0;
    // A submenu row clicks open the submenu; it doesn't fire an
    // action_id directly. Caller (mouse reader) checks panel via
    // MenuTrackHoverAt + click-vs-submenu separately if it cares;
    // for now activating a submenu row from MenuItemAt opens the
    // child panel and returns 0 so the dispatcher does nothing.
    if ((p.items[row].flags & kMenuItemFlagSubmenu) != 0)
    {
        // Only auto-open if this is the topmost panel (clicking on
        // a deeper row should retreat first; but v0 is tolerant).
        if (static_cast<u32>(pi) == g_panel_depth - 1)
            MenuOpenSubmenu(static_cast<u32>(row));
        return 0;
    }
    return p.items[row].action_id;
}

bool MenuContains(u32 x, u32 y)
{
    if (g_panel_depth == 0)
        return false;
    return PanelAt(x, y) >= 0;
}

// Fold the whole open stack's highlight state into one value.
// Any change here means the menu paints a different row somewhere,
// so the caller must recompose; an unchanged value means the
// motion was visually inert for the menu. depth is included so an
// open/close of a submenu also counts as a change.
// File-local: internal linkage (the TU's other helpers live in the
// anonymous namespace above, which closed before the public API
// block; `static` keeps this symbol from leaking the same way).
static u64 HoverSignature()
{
    u64 sig = g_panel_depth;
    for (u32 i = 0; i < kMenuMaxStack; ++i)
    {
        // +1 so the -1 "no hover" sentinel stays distinct from row 0.
        sig = (sig << 8) | static_cast<u8>(g_panels[i].hovered_row + 1);
    }
    return sig;
}

bool MenuTrackHoverAt(u32 x, u32 y)
{
    if (g_panel_depth == 0)
        return false;
    const u64 before = HoverSignature();
    const i32 pi = PanelAt(x, y);
    if (pi < 0)
    {
        // Cursor outside every panel: clear hover on topmost.
        g_panels[g_panel_depth - 1].hovered_row = -1;
    }
    else
    {
        Panel& p = g_panels[pi];
        const i32 row = RowInPanel(p, y);
        // Clear hover for a miss or a non-activatable (separator /
        // disabled) row; otherwise land the hover on `row`.
        p.hovered_row = (row < 0 || !ItemIsActivatable(p.items[row])) ? -1 : row;
    }
    // Only a move that changed the highlight feeds the line mark: every
    // mouse packet lands here, and a Remote pointer that left the highlight
    // where the console put it staged nothing.
    const bool changed = HoverSignature() != before;
    if (changed)
    {
        g_popup_line.Feed(input::CurrentDesktopInputSource());
    }
    return changed;
}

void MenuSetHover(i32 panel, i32 row)
{
    if (g_panel_depth == 0)
        return;
    g_popup_line.Feed(input::CurrentDesktopInputSource());
    if (panel < 0)
    {
        g_panels[g_panel_depth - 1].hovered_row = -1;
        return;
    }
    if (static_cast<u32>(panel) >= g_panel_depth)
        return;
    g_panels[panel].hovered_row = row;
}

void MenuMoveHover(int dy)
{
    if (g_panel_depth == 0)
        return;
    g_popup_line.Feed(input::CurrentDesktopInputSource());
    Panel& p = g_panels[g_panel_depth - 1];
    if (p.count == 0)
        return;
    const int n = static_cast<int>(p.count);
    int row = p.hovered_row;
    if (row < 0)
        row = (dy >= 0) ? -1 : n; // first step lands on first/last item
    // Try up to n steps to find a non-separator, non-disabled row.
    for (int step = 0; step < n; ++step)
    {
        row = (row + dy) % n;
        if (row < 0)
            row += n;
        if (ItemIsActivatable(p.items[row]))
        {
            p.hovered_row = row;
            return;
        }
    }
    // No activatable rows; leave hover as-is.
}

u32 MenuActivateHover()
{
    if (g_panel_depth == 0)
        return 0;
    Panel& p = g_panels[g_panel_depth - 1];
    if (p.hovered_row < 0)
        return 0;
    const u32 row = static_cast<u32>(p.hovered_row);
    if (row >= p.count)
        return 0;
    const MenuItem& it = p.items[row];
    if (!ItemIsActivatable(it))
        return 0;
    if ((it.flags & kMenuItemFlagSubmenu) != 0)
    {
        MenuOpenSubmenu(row);
        return 0;
    }
    return it.action_id;
}

u32 MenuFeedKey(u16 key_code)
{
    if (g_panel_depth == 0)
        return 0;
    g_popup_line.Feed(input::CurrentDesktopInputSource());
    using duetos::drivers::input::kKeyArrowDown;
    using duetos::drivers::input::kKeyArrowLeft;
    using duetos::drivers::input::kKeyArrowRight;
    using duetos::drivers::input::kKeyArrowUp;
    using duetos::drivers::input::kKeyEnter;
    using duetos::drivers::input::kKeyEsc;
    switch (key_code)
    {
    case kKeyArrowDown:
        MenuMoveHover(1);
        return 0;
    case kKeyArrowUp:
        MenuMoveHover(-1);
        return 0;
    case kKeyArrowRight:
    {
        Panel& p = g_panels[g_panel_depth - 1];
        if (p.hovered_row >= 0 && static_cast<u32>(p.hovered_row) < p.count &&
            (p.items[p.hovered_row].flags & kMenuItemFlagSubmenu) != 0)
        {
            MenuOpenSubmenu(static_cast<u32>(p.hovered_row));
        }
        return 0;
    }
    case kKeyArrowLeft:
        if (!MenuPopSubmenu())
            MenuClose();
        return 0;
    case kKeyEsc:
        MenuClose();
        return 0;
    case kKeyEnter:
        return MenuActivateHover();
    default:
        return 0;
    }
}

} // namespace duetos::drivers::video
