#pragma once

#include "apps/browser/tokens.h"
#include "drivers/video/app_widgets/widget.h" // Rect
#include "util/types.h"

/*
 * DuetOS browser — DockSurface + Library panel geometry & download log:
 * a movable, dismissible chrome surface with a floating default, four
 * Aero-snap dock targets, header controls (dock/float toggle + close),
 * and the interactive Library panel layout (Bookmarks / History / Downloads).
 *
 * Pure geometry/state — NO rendering here, so it is fully boot-self-
 * tested and host-tested under ASan+UBSan. The browser chrome owns the
 * pixels; this owns the model.
 */

namespace duetos::apps::browser
{
using duetos::drivers::video::app_widgets::Rect;

enum class DockMode : duetos::u8
{
    Hidden = 0,
    Floating = 1,
    Docked = 2,
};

enum class DockEdge : duetos::u8
{
    None = 0,
    Left = 1,
    Right = 2,
    Top = 3,
    Bottom = 4,
};

enum class DockHeaderHit : duetos::u8
{
    None = 0,
    Close = 1,
    ToggleDock = 2,
    DragBar = 3,
    Body = 4,
};

// Pixels from a window edge within which a drag enters/exits a snap zone
// (hysteresis prevents snap-preview flicker at the gutter boundary).
constexpr duetos::u32 kDockGutter = 24;
constexpr duetos::u32 kDockSnapEnterGutter = kDockGutter;
constexpr duetos::u32 kDockSnapExitGutter = 40;
// Default & bounded docked sizes as a percent of the content rect.
constexpr duetos::u32 kDockSidePct = 34;   // left/right width %
constexpr duetos::u32 kDockBottomPct = 30; // bottom height %
constexpr duetos::u32 kDockTopPct = 18;    // top bar height %
constexpr duetos::u32 kDockMinSidePct = 20;
constexpr duetos::u32 kDockMaxSidePct = 60;
constexpr duetos::u32 kDockMinBottomPct = 18;
constexpr duetos::u32 kDockMaxBottomPct = 60;
constexpr duetos::u32 kDockMinTopPct = 12;
constexpr duetos::u32 kDockMaxTopPct = 40;
// Header strip & button geometry for dockable surfaces.
constexpr duetos::u32 kDockHeaderH = 22;
constexpr duetos::u32 kDockHeaderBtnW = 18;
constexpr duetos::u32 kDockHeaderBtnH = 18;

struct DockSurface
{
    DockMode mode = DockMode::Hidden;
    DockEdge edge = DockEdge::None;      // valid when mode == Docked
    // The floating panel, x / y counted from the client's top-left corner, so
    // it moves with its window. Not clamped here: SurfaceRect fits it into the
    // client it is asked about, so a window that shrinks and grows again gives
    // the panel its size back. w == 0 or h == 0: never floated yet.
    Rect floatRect{};
    bool dragging = false;               // header drag in progress
    DockEdge hoverEdge = DockEdge::None; // ghost-preview edge while dragging (None = no snap)
    duetos::u32 sidePct = kDockSidePct;
    duetos::u32 bottomPct = kDockBottomPct;
    duetos::u32 topPct = kDockTopPct;

    // Summon to a visible state (Floating, default bottom-right, if never shown).
    void Summon(const Rect& client);
    // Summon with explicit preferred floating percentage (clamped inside client)
    // when no prior floatRect exists (used by Library for multi-row height).
    void SummonWithSize(const Rect& client, duetos::u32 widthPct, duetos::u32 heightPct, duetos::u32 minW,
                        duetos::u32 minH);
    // Hide (preserves floatRect / edge for the next Summon).
    void Dismiss();
    // Toggle between Floating and Docked (using preferredEdge if never docked).
    // If currently Hidden, summons Floating first.
    void ToggleDockFloat(const Rect& client, DockEdge preferredEdge = DockEdge::Right);

    // Header drag lifecycle. `cx,cy` are the cursor, in the same (screen)
    // coordinates as `client`.
    void DragBegin();
    void DragUpdate(const Rect& client, duetos::u32 cx, duetos::u32 cy);
    void DragEnd(const Rect& client);

    // Which edge gutter (cx,cy) falls in, if any (None otherwise / when outside client).
    static DockEdge GutterHit(const Rect& client, duetos::u32 cx, duetos::u32 cy);
    // Hysteresis-aware gutter hit: enters within kDockSnapEnterGutter (24 px) and
    // retains `currentHover` until the cursor moves past kDockSnapExitGutter (40 px).
    static DockEdge GutterHitWithHysteresis(const Rect& client, duetos::u32 cx, duetos::u32 cy, DockEdge currentHover);
    // Target docked rect for a specific edge using this surface's current split %.
    Rect DockedRectForEdge(const Rect& client, DockEdge targetEdge) const;
    // Live drag-snap zone preview rect (empty when not dragging or hoverEdge == None).
    Rect SnapPreviewRect(const Rect& client) const;
    // Adjust the docked panel split percentage (clamped to safe min/max bounds).
    void SetDockedSizePct(duetos::u32 pct);
    void ResizeDockedByDelta(const Rect& client, duetos::i32 deltaPx);
    // The surface's own rect for the current mode.
    Rect SurfaceRect(const Rect& client) const;
    // The content rect left for the web page after this surface docks
    // (== client when Hidden/Floating — overlay, no reflow; reduced when Docked).
    Rect ContentRect(const Rect& client) const;
    // Combined viewport reflow after both primary (Assistant) and secondary (Library)
    // dock surfaces claim any docked strips.
    static Rect ReflowContentRect(const Rect& client, const DockSurface& primary, const DockSurface& secondary);

    // Header bar & interactive header controls (empty rects when hidden / too narrow).
    Rect HeaderRect(const Rect& client) const;
    Rect CloseBtnRect(const Rect& client) const;
    Rect DockToggleBtnRect(const Rect& client) const;
    DockHeaderHit HitTestSurface(const Rect& client, duetos::u32 cx, duetos::u32 cy) const;
};

// ---------------------------------------------------------------------------
// Interactive Library dock panel layout, hit-testing & Downloads log.
// ---------------------------------------------------------------------------

enum class LibrarySection : duetos::u8
{
    Bookmarks = 0,
    History = 1,
    Downloads = 2,
};

enum class LibraryHitKind : duetos::u8
{
    None = 0,
    Close = 1,
    ToggleDock = 2,
    DragBar = 3,
    Tab = 4,
    Row = 5,
    Body = 6,
};

struct LibraryHit
{
    LibraryHitKind kind = LibraryHitKind::None;
    LibrarySection section = LibrarySection::Bookmarks;
    duetos::u32 rowIndex = 0; // item index (scrollOffset + visibleRow) when kind == Row
};

constexpr duetos::u32 kLibraryTabBarH = 24;
constexpr duetos::u32 kLibraryRowH = 20;
constexpr duetos::u32 kLibraryPadX = 8;
constexpr duetos::u32 kLibraryPadY = 4;

Rect LibraryTabRect(const Rect& surface, LibrarySection section);
Rect LibraryListRect(const Rect& surface);
duetos::u32 LibraryVisibleRows(const Rect& surface);
duetos::u32 LibraryClampScroll(duetos::u32 scrollOffset, duetos::u32 itemCount, duetos::u32 visibleRows);
Rect LibraryRowRect(const Rect& surface, duetos::u32 visibleRow);
LibraryHit LibraryHitTest(const DockSurface& dock, const Rect& client, duetos::u32 cx, duetos::u32 cy,
                          duetos::u32 itemCount, duetos::u32 scrollOffset);

// Map a 0-based newest-first display row to its underlying index in the
// oldest-first `g_state.history[]` array. Returns `historyCount` if out of range.
duetos::u32 LibraryHistoryItemIndex(duetos::u32 displayRow, duetos::u32 historyCount);

constexpr duetos::u32 kDownloadHistoryCap = 16;
constexpr duetos::u32 kDownloadNameCap = 32;
constexpr duetos::u32 kDownloadUrlCap = 256;

struct DownloadEntry
{
    char filename[kDownloadNameCap] = {};
    char url[kDownloadUrlCap] = {};
    duetos::u32 bytes = 0;
    bool ok = false;
};

// Newest-first ring/list of saved browser downloads shown in Library -> Downloads.
struct DownloadLog
{
    DownloadEntry entries[kDownloadHistoryCap] = {};
    duetos::u32 count = 0;

    void Clear();
    void Record(const char* filename, const char* url, duetos::u32 bytes, bool ok);
};

// Format a byte count into a short human-readable ASCII string ("0 B", "512 B",
// "1.5 KB", "2.0 MB") using pure integer math (zero floating-point).
void FormatDownloadBytes(duetos::u32 bytes, char* out, duetos::u32 cap);

// ---------------------------------------------------------------------------
// Interactive Assistant (`✦ Ask`) dock panel layout, hit-testing & paint.
// ---------------------------------------------------------------------------

struct AssistantPageContext;
struct AssistantSession;

constexpr duetos::u32 kAssistantFloatWidthPct = 48;
constexpr duetos::u32 kAssistantFloatHeightPct = 76;
constexpr duetos::u32 kAssistantFloatMinW = 300;
constexpr duetos::u32 kAssistantFloatMinH = 236;
constexpr duetos::u32 kAssistantChipCount = 4;
constexpr duetos::u32 kAssistantChipBarH = 24;
constexpr duetos::u32 kAssistantInputBarH = 30;
constexpr duetos::u32 kAssistantLineH = 13;

enum class AssistantHitKind : duetos::u8
{
    None = 0,
    Close = 1,
    ToggleDock = 2,
    DragBar = 3,
    Chip = 4,
    Transcript = 5,
    Scrollbar = 6,
    InputBox = 7,
    SendBtn = 8,
    Body = 9,
};

struct AssistantHit
{
    AssistantHitKind kind = AssistantHitKind::None;
    duetos::u32 chipIndex = 0; // valid when kind == Chip
};

Rect AssistantChipBarRect(const Rect& surface);
Rect AssistantChipRect(const Rect& surface, duetos::u32 chipIndex);
Rect AssistantInputPillRect(const Rect& surface);
Rect AssistantSendBtnRect(const Rect& surface);
Rect AssistantTranscriptRect(const Rect& surface);
Rect AssistantScrollbarRect(const Rect& surface, bool hasOverflow);
duetos::u32 AssistantVisibleLines(const Rect& surface);
duetos::u32 AssistantMaxCharsPerLine(const Rect& surface, bool hasOverflow);
AssistantHit AssistantHitTest(const DockSurface& dock, const Rect& client, duetos::u32 cx, duetos::u32 cy,
                              bool hasScrollOverflow = false);

// Kernel framebuffer painter for the Assistant dock surface (defined in assistant_paint.cpp).
void PaintAssistantDockSurface(const DockSurface& dock, AssistantSession& session, const AssistantPageContext& ctx,
                               const Rect& body, const tokens::BrowserPalette& pal, bool inputFocused,
                               const AssistantHit& hoverHit);

// Boot self-test (registered in boot_bringup.cpp).
void DockSurfaceSelfTest();

} // namespace duetos::apps::browser
