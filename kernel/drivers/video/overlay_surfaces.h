#pragma once

/*
 * DuetOS - every surface painted over the desktop, in paint order.
 *
 * This list is the one place that names them. overlay_order.h makes the enum
 * from it and overlay_order.cpp the answer to "which surface is topmost at
 * this point" and "which one has the keyboard"; the pointer and keyboard
 * readers (kernel/core/boot_tasks.cpp) and everything that paints a hover
 * state ask those two and hold no list of their own.
 *
 * X(name, painter, covers, has_keys), lowest first:
 *   painter   the function DesktopCompose reaches that draws it.
 *   covers    whether a pointer at (x, y) is this surface's, provided nothing
 *             further down this list covers it. A flyout covers its panel. A
 *             menu covers the whole screen while it is open: a press beside
 *             it dismisses it and is not a press on what lies there.
 *   has_keys  whether it takes the keyboard while it is up.
 *
 * Held to it by:
 *   tests/host/test_overlay_input_order.cpp   every row, every input kind,
 *       through the readers' own code; a row without expectations does not
 *       compile.
 *   tools/test/test-overlay-paint-order-contract.py   DesktopCompose paints
 *       nothing after the windows that this file does not name, and paints in
 *       this order.
 */
// clang-format off
#define DUETOS_OVERLAY_SURFACES(X)                                                                                     \
    /* windows, their widgets, desktop icons: what lies under every overlay */                                         \
    X(Desktop,         WindowDrawAllOrdered,       true, true)                                                         \
    X(SnapGrid,        SnapGridRenderPopover,      DesktopSnapGridContains(x, y), false)                               \
    X(TopStrip,        TopStripRedraw,             TopStripContains(x, y), false)                                      \
    X(Taskbar,         TaskbarRedraw,              TaskbarContains(x, y), false)                                       \
    /* the window card above a hovered taskbar pill */                                                                 \
    X(TaskbarPreview,  DrawAeroHoverPreviewCard,   TaskbarHoverPreviewContains(x, y), false)                           \
    X(TopStripMenu,    TopStripMenuRedraw,         TopStripIsMenuOpen(), TopStripIsMenuOpen())                         \
    X(AeroStart,       AeroStartMenuRedraw,        AeroStartMenuIsOpen(), AeroStartMenuIsOpen())                       \
    X(DuetStart,       DuetStartMenuRedraw,        DuetStartMenuIsOpen(), DuetStartMenuIsOpen())                       \
    X(PopupMenu,       PaintPanel,                 MenuIsOpen(), MenuIsOpen())                                         \
    X(AltTabHud,       AltTabHudRedraw,            AltTabHudIsOpen(), AltTabHudIsOpen())                               \
    X(QuickLauncher,   QuickLauncherRender,        QuickLauncherIsOpen(), QuickLauncherIsOpen())                       \
    X(Calendar,        CalendarRedraw,             CalendarContains(x, y), CalendarIsOpen())                           \
    /* its hover preview is not a panel the user opened: no keys */                                                    \
    X(NetPanel,        NetPanelRedraw,             NetPanelContains(x, y), NetPanelCurrentMode() == NetPanelMode::Full)\
    X(VolumeFlyout,    VolumeFlyoutRedraw,         VolumeFlyoutContains(x, y), VolumeFlyoutIsOpen())                   \
    /* the tray icons, or the Control Center: one at a time */                                                         \
    X(TrayFlyout,      TrayFlyoutRedraw,           TrayFlyoutContains(x, y), TrayFlyoutIsOpen() || ControlCenterIsOpen()) \
    /* press_edge = false asks only whether the panel holds the point */                                               \
    X(QuakeShell,      QuakeShellRedraw,           QuakeShellFeedMouse(x, y, false), QuakeShellIsTargetOpen())         \
    X(Toast,           NotifyRedraw,               NotifyContains(x, y), false)                                        \
    /* never has the keys: it types into whatever does */                                                              \
    X(Osk,             OskPaint,                   OskIsVisible() && OskContains(x, y), false)                         \
    /* a drag-and-drop or a keyboard Move / Size: the next left press ends it, wherever it is */                            \
    X(DragSession,     DndCompose,                 DndIsActive() || ModalInputIsActive(),                              \
                                                   DndIsActive() || ModalInputIsActive())                              \
    /* modal over everything, with one exception: the on-screen keyboard is how a desk without a hardware */           \
    /* keyboard answers it, so a key the box does not cover stays the keyboard's (and is painted undimmed) */          \
    X(Dialog,          DialogComposeBox,           DialogIsActive() && (DialogContains(x, y) ||                        \
                                                       !(OskIsVisible() && OskContains(x, y))), DialogIsActive())      \
    X(ImeOverlay,      UiRenderCachedImeOverlay,   duetos::i18n::UiImeOverlayContains(x, y), false)                    \
    X(Caption,         UiRenderNarrationCaption,   duetos::i18n::UiNarrationCaptionContains(x, y), false)              \
    /* From here on the surface is the whole screen: DesktopCompose paints it instead of the desktop. */               \
    X(Tty,             ConsoleRedraw,              GetDisplayMode() == DisplayMode::Tty,                               \
                                                   GetDisplayMode() == DisplayMode::Tty)                               \
    X(ElevationPrompt, PaintGuiPrompt,             duetos::security::BrokerPromptActive(),                             \
                                                   duetos::security::BrokerPromptActive())                             \
    X(SecureAttention, SecureAttentionRepaint,     duetos::security::SecureAttentionScreenActive(),                    \
                                                   duetos::security::SecureAttentionScreenActive())                    \
    X(GuardPrompt,     GuardPromptComposeGate,     duetos::security::GuardPromptActive(),                              \
                                                   duetos::security::GuardPromptActive())                              \
    X(SignInGate,      LoginRepaint,               duetos::core::LoginIsActive() &&                                    \
                                                       duetos::core::LoginCurrentMode() == duetos::core::LoginMode::Gui, \
                                                   duetos::core::LoginIsActive() &&                                    \
                                                       duetos::core::LoginCurrentMode() == duetos::core::LoginMode::Gui)

// Painted over the windows and never in the way: marks that follow the
// pointer or a gesture and have nothing to press. A press goes to the topmost
// surface of the list above. X(painter, what it is)
#define DUETOS_OVERLAY_GLASS(X)                                                                                        \
    X(PaintButton,              "widgets without a window: part of the desktop layer")                                 \
    X(ChromeTextDraw,           "the banner's text, on the wallpaper")                                                 \
    X(SnapPreviewCompose,       "where a dragged window would snap; the title bar holds the button")                   \
    X(MagnifierRedraw,          "a lens on the pointer: it shows what is under it")                                    \
    X(WidgetTooltipRender,      "a label beside the pointer")                                                          \
    X(DialogComposeScrim,       "the dim layer: the Dialog row covers the whole screen")                               \
    X(CaretComposePaint,        "the text caret: the active window's, under every overlay")                            \
    X(CursorOverlayInCompose,   "the pointer itself")
// clang-format on
