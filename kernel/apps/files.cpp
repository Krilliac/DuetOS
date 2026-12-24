#include "apps/files.h"

#include "apps/desktop_launch.h"
#include "apps/files_a11y.h"
#include "apps/files_filter.h"
#include "apps/files_job.h"
#include "apps/files_path.h"
#include "apps/hexview.h"
#include "apps/imageview.h"
#include "apps/notes.h"
#include "apps/trash.h"
#include "apps/user_scope.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/timer.h"
#include "diag/fix_journal.h"
#include "log/klog.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/input/ps2mouse.h"
#include "drivers/video/app_widgets/app_button.h"
#include "drivers/video/app_widgets/app_label.h"
#include "drivers/video/app_widgets/app_palette.h"
#include "drivers/video/app_widgets/app_text.h"
#include "drivers/video/app_widgets/app_toolbar.h"
#include "drivers/video/app_widgets/widget_group.h"
#include "drivers/video/blend_math.h"
#include "drivers/video/chrome_text.h"
#include "drivers/video/contrast.h"
#include "drivers/video/ui_metrics.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/cursor.h"
#include "drivers/video/dialog.h"
#include "drivers/video/dnd.h"
#include "drivers/video/menu.h"
#include "drivers/video/notify.h"
#include "drivers/video/scrollbar.h"
#include "drivers/video/sound_cue.h"
#include "drivers/video/theme.h"
#include "fs/duetfs.h"
#include "fs/fat32.h"
#include "fs/ramfs.h"
#include "i18n/live_ui_hooks.h"
#include "mm/address_space.h"
#include "mm/kheap.h"
#include "proc/desktop_turn.h"
#include "proc/process.h"
#include "proc/spawn.h"
#include "proc/user_launch.h"
#include "security/auth.h"
#include "security/canary.h"
#include "sched/sched.h"

namespace duetos::apps::files
{

namespace
{

namespace fpath = duetos::apps::files::path;

// SEC-008: least-privilege cap set for USER-CHOSEN .exe/.elf launches.
// An arbitrary file the operator double-clicks is UNTRUSTED — it must NOT
// inherit CapSetTrusted() (which sets every bit, incl. kCapDebug =
// cross-proc VM r/w + SetContext, and kCapDiag = SYS_DIAG_FAULT_INJECT, a
// guest-reachable kernel panic). Mirrors the browser broker's intended
// model (kernel/apps/browser/priv_exec.cpp::DeriveChildCaps): grant only
// the minimum a console/GUI binary needs and NEVER kCapDebug/kCapDiag/
// kCapNetAdmin/kCapNet/kCapInput/kCapFsWrite.
// Promoted to core::CapSetUserLaunch (proc/process.h) so the /APPS
// Start-menu launcher shares ONE definition of this policy instead of
// re-deriving it — core/menu_dispatch.cpp was written without this
// helper and passed CapSetTrusted(), which is exactly the drift a
// per-call-site security policy invites.
inline duetos::core::CapSet UserLaunchCaps()
{
    return duetos::core::CapSetUserLaunch();
}

// SEC-008: real Win32 games/apps map preload + SxS DLLs plus their own
// code/data/heap (far larger than 512 frames = 2 MiB), so grant 64 MiB
// (16384 frames) of bounded headroom while staying well below the 256 MiB
// trusted region table and preserving CapSetUserLaunch() + RamfsSandboxRoot().
constexpr duetos::u64 kUserLaunchFrames = 16384;

constexpr u32 kMaxDepth = fpath::kMaxFolderDepth;
constexpr u32 kFatMax = 64;
// Back/Forward history length. Each entry records a (cluster, label) pair
// for a visited directory. Independent of the path stack — the stack models
// current position; the history enables Alt-Back / '[' revisits.
constexpr u32 kFatHistMax = 16;
// Type-ahead inter-key idle gap: 100 ticks @ 100 Hz = 1 second.
constexpr u64 kTypeaheadTimeoutTicks = 100;
constexpr u32 kGlyphW = 8;
// 12-px rows: an 8-px glyph with 2 px of air above and below. The
// design's list rows are generous (10 px padding at 1920); this is the
// closest the 1024-wide framebuffer gets without halving the row count.
// Every list geometry — Draw*, FilesListVisibleRows, FilesRowAt — is
// derived from this constant, so it moves as one.
constexpr u32 kRowH = 12;
// Historical (flat-theme) ink ramp. Classic / Slate10 / Amber /
// DuetClassic / HighContrast keep exactly these; the Aurora palettes
// take the muted ramp from AppPaletteFor instead.
constexpr u32 kInkFg = 0x00D0D8E0;
constexpr u32 kInkDim = 0x00707880;
constexpr u32 kInkSel = 0x00101020;
constexpr u32 kBg = 0x00101828;
constexpr u32 kSelBg = 0x00C0C888;

// Live app-interior palette for the Files client area. Sampled per
// paint so a runtime theme cycle (Ctrl+Alt+Y) recolours the list.
duetos::drivers::video::app_widgets::AppPalette Pal()
{
    using duetos::drivers::video::ThemeCurrent;
    using duetos::drivers::video::ThemeRole;
    const u32 body = ThemeCurrent().role_client[static_cast<u32>(ThemeRole::Files)];
    return duetos::drivers::video::app_widgets::AppPaletteFor(body);
}

// List-pane ground and muted ink. Under Aurora the list ground IS the
// window's client fill, so the pane seams into the window body instead
// of sitting on it as a second, differently-toned panel.
u32 ListBg()
{
    const auto p = Pal();
    return p.aurora ? p.body : kBg;
}

u32 ListDim()
{
    const auto p = Pal();
    return p.aurora ? p.ink_3 : kInkDim;
}

// Live row pitch. Aurora leads its rows for the proportional face;
// the flat palettes keep the historical 12 px exactly. Every geometry
// site — Draw*, FilesListVisibleRows, FilesRowAt — reads this, never
// the raw constant, so the paint and the mouse hit-test cannot end up
// on different pitches.
u32 RowH()
{
    using duetos::drivers::video::ChromeTextRole;
    return Pal().aurora ? duetos::drivers::video::app_widgets::AppRowHeight(ChromeTextRole::Body) : kRowH;
}

// ---------------------------------------------------------------
// Quick-access rail (Aurora only).
//
// The reference puts the view switcher down the left edge as a
// places rail rather than across the top as a button row. Rather
// than growing a *second* set of RAM/DISK/TRASH/DRIVE affordances —
// two controls for one action is exactly the duplication the
// anti-bloat rules forbid — the four mode buttons that already live
// in the toolbar are simply rebound into the rail under Aurora.
// Same widgets, same on_click, same hit-test; only their bounds move.
// REFRESH / SORT stay in the toolbar, which is where the reference
// keeps its non-navigation actions too.
//
// `RailW` is the single accessor. DrawFn subtracts it from the list
// slice and FilesRowAt adds it to the list's left bound, so the rail
// can never eat a click the list thinks it owns.
// ---------------------------------------------------------------
constexpr u32 kRailW = 108;
constexpr u32 kRailRowH = 20;
constexpr u32 kRailRowGap = 2;
constexpr u32 kRailCapH = 15; // section caption band
constexpr u32 kRailPad = 8;

u32 RailW(u32 content_w)
{
    // Below ~300 px of client the rail would leave the list unusable,
    // so it folds away and the buttons go back to the toolbar.
    if (!Pal().aurora || content_w < 300)
        return 0;
    return kRailW;
}

// Y offset of the i-th quick-access row inside the rail, relative to
// the rail's top. Read by both the button rebind and the rail paint.
u32 RailRowY(u32 i)
{
    return kRailCapH + i * (kRailRowH + kRailRowGap);
}

// ---------------------------------------------------------------
// Column model for the list views. One table, read by the header
// painter and by the row painter, so a column can't move for the
// labels without moving for the values.
//
// Files has no per-column click target (rows are selected whole), so
// the table carries geometry only — but it is still the single
// source, for the same reason the Task Manager's is.
// ---------------------------------------------------------------

// ---------------------------------------------------------------
// Vertical list geometry — ONE definition, read by the paint AND by
// the hit-test.
//
// Every per-mode Draw* used to open with its own copy of
//   list_top = cy + 2 + row_h + 2
//   max_rows = (ch - (list_top - cy)) / row_h
// and FilesRowAt / FilesListVisibleRows each carried a further copy —
// FilesRowAt even re-declared kHdrToolbarH / kFooterH as local
// constants with a comment telling the next maintainer to keep them in
// sync by hand. Six expressions of one layout is how a click ends up a
// row out of phase with the pixels. There is now one.
// ---------------------------------------------------------------
struct ListGeom
{
    u32 row_h;    // live row pitch
    u32 top;      // absolute y of the first row
    u32 max_rows; // rows that fit below the per-mode header band
};

/// `cy` / `ch` are the middle content slice the per-mode Draw*
/// receives — already excluding the toolbar band and the footer.
ListGeom ListGeomFor(u32 cy, u32 ch)
{
    ListGeom g{};
    g.row_h = RowH();
    g.top = cy + 2 + g.row_h + 2;
    const u32 used = g.top - cy;
    g.max_rows = (ch > used + g.row_h) ? (ch - used) / g.row_h : 0;
    return g;
}

/// First visible row for a list of `n` entries with `sel` selected.
/// Shared by the paint (which scrolls the viewport to keep the
/// selection visible) and the hit-test (which has to undo that scroll).
u32 ListFirstVisible(u32 n, u32 sel, u32 max_rows)
{
    if (max_rows == 0 || n <= max_rows || sel < max_rows)
        return 0;
    return sel - (max_rows - 1);
}

struct FilesCols
{
    u32 name_x;     // left edge of the dot + name cell
    u32 name_w;     // width available to the (fitted) name
    u32 abi_x;      // left edge of the ABI pill cell
    u32 abi_w;      // 0 when the client is too narrow for badges
    u32 size_right; // right edge the size column flushes against
    u32 size_min;   // left bound for the size column
    u32 date_right; // right edge the modified column flushes against
    u32 date_min;
};

// Widest values each right-hand column has to hold, measured rather
// than assumed so the layout tracks whatever face the theme loaded.
constexpr const char* kWidestSize = "999.9 MB";
constexpr const char* kWidestDate = "2026-06-08";

FilesCols BuildCols(u32 x, u32 w)
{
    using duetos::drivers::video::ChromeTextRole;
    using duetos::drivers::video::app_widgets::AppPillWidth;
    using duetos::drivers::video::app_widgets::AppRowIconWidth;
    using duetos::drivers::video::app_widgets::AppTextMeasure;

    constexpr u32 kPad = 6;
    constexpr u32 kGap = 10;
    // The name cell leads with the row's type tile, so the tile's cell
    // (tile + gap) comes off the name's budget here — the same width
    // the row paint advances the name by.
    const u32 dot = AppRowIconWidth();
    const u32 size_w = AppTextMeasure(ChromeTextRole::Body, kWidestSize);
    const u32 date_w = AppTextMeasure(ChromeTextRole::Body, kWidestDate);
    const u32 abi_w = AppPillWidth("WIN32 PE");

    FilesCols c{};
    c.date_right = (w > kPad) ? x + w - kPad : x;
    c.date_min = (c.date_right > date_w) ? c.date_right - date_w : x;
    c.size_right = (c.date_min > kGap) ? c.date_min - kGap : c.date_min;
    c.size_min = (c.size_right > size_w) ? c.size_right - size_w : x;
    c.name_x = x + kPad;

    // The badge column is dropped before the name is squeezed to
    // nothing — a truncated file name is worse than a missing chip.
    const u32 left_room = (c.size_min > c.name_x + kGap) ? c.size_min - kGap - c.name_x : 0;
    if (left_room > dot + abi_w + kGap + 40)
    {
        c.abi_w = abi_w;
        c.name_w = left_room - dot - abi_w - kGap;
    }
    else
    {
        c.abi_w = 0;
        c.name_w = (left_room > dot) ? left_room - dot : 0;
    }
    c.abi_x = c.name_x + dot + c.name_w + kGap;
    return c;
}

// ABI badge for a file whose bytes are already resident in kernel
// memory (the ramfs views). Returns nullptr when the bytes are not
// available or the header matches neither format — Files then renders
// nothing at all. It deliberately does NOT fall back to the file
// extension: the launch path has to guess from ".EXE", and a badge
// that inherits that guess would confidently mislabel any file whose
// name happens to end in the wrong four characters.
const char* ResidentAbiBadge(const duetos::u8* bytes, u64 len)
{
    if (bytes == nullptr || len < 64)
        return nullptr;
    if (bytes[0] == 0x7F && bytes[1] == 'E' && bytes[2] == 'L' && bytes[3] == 'F')
        return "NATIVE";
    if (bytes[0] == 'M' && bytes[1] == 'Z')
    {
        // e_lfanew at 0x3C points at the "PE\0\0" NT signature.
        const u32 lfanew = static_cast<u32>(bytes[0x3C]) | (static_cast<u32>(bytes[0x3D]) << 8) |
                           (static_cast<u32>(bytes[0x3E]) << 16) | (static_cast<u32>(bytes[0x3F]) << 24);
        if (lfanew + 4 <= len && bytes[lfanew] == 'P' && bytes[lfanew + 1] == 'E' && bytes[lfanew + 2] == 0 &&
            bytes[lfanew + 3] == 0)
            return "WIN32 PE";
    }
    return nullptr;
}

enum class Mode : u8
{
    Ramfs = 0,
    Fat32 = 1,
    Trash = 2,
    DuetFs = 3, // the native DuetFS "main drive", browsable + nested
};

// Pending two-step prompt. The Delete-then-Y convention generalises
// across "delete" (in disk view), "permanent delete" (in trash
// view), "empty trash", and "delete ramfs file" (in writable /scratch).
// Each arms a different verb on the same state slot.
enum class Pending : u8
{
    None = 0,
    DeleteToTrash = 1,       // disk: Del/ctx 32 arms; Y -> TrashMove
    PermDeleteFromTrash = 2, // trash: Del/ctx 46 arms; Y -> TrashPermDelete
    EmptyTrash = 3,          // trash: F5 arms; Y -> TrashEmpty
    DeleteRamfs = 4,         // ramfs (/scratch): Del/ctx 47 arms; Y -> RamfsUnlink
};

// Sort orders for the FAT32 + Trash listings. Cycled with 's' /
// 'S'. Default Name (case-insensitive ascending) matches what
// every commodity file manager opens with.
enum class SortMode : u8
{
    Name = 0,
    Size = 1,
    Type = 2, // dirs first, then files; alphabetical within each
    kCount = 3,
};

const char* SortModeName(SortMode m)
{
    switch (m)
    {
    case SortMode::Name:
        return "name";
    case SortMode::Size:
        return "size";
    case SortMode::Type:
        return "type";
    default:
        return "?";
    }
}

struct State
{
    duetos::drivers::video::WindowHandle handle;
    Mode mode;
    SortMode sort;

    // Ramfs view: stack of directory nodes from root down to the
    // current view. ramfs_depth == 1 at init (just the trusted root).
    const duetos::fs::RamfsNode* ramfs_stack[kMaxDepth];
    u32 ramfs_depth;
    u32 ramfs_selection;

    // Fat32 view. entries cached on entry to disk mode; refreshed
    // via 'r' / on every mode toggle so newly written files appear
    // without reboot.
    duetos::fs::fat32::DirEntry fat_entries[kFatMax];
    u32 fat_count;
    u32 fat_selection;

    // FAT32 subdirectory navigation stack. fat_depth==0 means root.
    // Each frame beyond root records the cluster number of that
    // directory and its name as decoded into a DirEntry name, for the
    // path header and for building volume paths. The FAT32 decoder cuts
    // a long name that does not fit DirEntry::name (127 bytes + NUL), so
    // a name that fills the buffer may not be the real one.
    // fat_path_exact[d] is false when frame d's name may have been cut,
    // or was reconstructed (history Forward derives it from a display
    // label) rather than copied from the directory entry; such a frame
    // cannot name a path and BuildFat32EntryPath refuses it instead of
    // guessing.
    u32 fat_path_clusters[kMaxDepth];                                          // cluster per depth (0=root)
    char fat_path_names[kMaxDepth][sizeof(duetos::fs::fat32::DirEntry::name)]; // directory name per depth
    bool fat_path_exact[kMaxDepth];                                            // name copied from the entry
    u32 fat_depth;                                                             // 0 = in root, >0 = in subdir

    // Back/Forward history stack. Independent linear buffer; back_pos
    // indexes the current position. Descending a subdir pushes a new
    // entry (discarding any forward tail); ascending (Backspace) decrements
    // back_pos; '[' / ']' move back_pos without altering fat_path_*.
    // An entry stores the cluster of the directory we were in BEFORE the
    // navigation, plus a display label for the header.
    struct Fat32HistEntry
    {
        u32 cluster;
        char name[64]; // path label (e.g. "DISK:/SUB/")
    };
    Fat32HistEntry fat_hist[kFatHistMax];
    u32 fat_hist_len; // total entries stored
    u32 fat_hist_pos; // current position (index into fat_hist of "where we came from")

    // Trash view — same shape as the Fat32 view but populated
    // from /TRASH instead of root. Separate selection so a
    // T-toggle round-trip preserves where the user was.
    duetos::fs::fat32::DirEntry trash_entries[kFatMax];
    u32 trash_count;
    u32 trash_selection;

    // DuetFS "main drive" view — a node-id navigation stack
    // mirroring the ramfs view, populated through the
    // duetfs_readdir FFI. duet_depth == 0 until the view is first
    // entered, then >= 1 (stack[0] = root). duet_names carries the
    // breadcrumb component per level for the header path.
    duetos::fs::duetfs::DirEntry duet_entries[kFatMax];
    u32 duet_count;
    u32 duet_selection;
    u32 duet_stack[kMaxDepth];
    char duet_names[kMaxDepth][64];
    u32 duet_depth;

    // Pending two-step prompt. `pending_idx` records the row the
    // arm targeted so a subsequent navigate / mode-switch can
    // disarm cleanly. `pending_ramfs_name` captures the snapshotted
    // basename for writable `/scratch` deletion so concurrent SMP
    // compaction between arm and Y-confirm cannot unlink a shifted row.
    Pending pending;
    u32 pending_idx;
    Mode pending_mode;
    char pending_name[sizeof(duetos::fs::fat32::DirEntry::name)];
    u64 pending_slot_pos;
    u64 pending_slot_gen;
    char pending_ramfs_name[duetos::fs::kRamfsDynamicNameMax];

    // Type-ahead prefix buffer. Accumulates alphanumeric key presses
    // and resets after kTypeaheadTimeoutTicks idle ticks. Each append
    // scans the current listing for the first entry whose name begins
    // (case-insensitively) with the buffered prefix and moves the
    // selection there. If no match is found the buffer stays unchanged
    // so the user can see their prefix and backspace to correct it.
    char typeahead_buf[32];
    u32 typeahead_len;
    u64 typeahead_tick; // tick stamp of the last typeahead key press

    // Live incremental directory filter (click Search box, press '/',
    // or Ctrl+F). Case-insensitive substring match against entry names.
    // Persists across selection/wheel/sort until cleared via Esc, [x],
    // mode switch, or directory navigation.
    ux::QueryBuffer<32> filter;

    // 1-based hover indices (0 == none) so constinit zero-init stays clean.
    u32 hover_row_1;
    u32 crumb_hover_1;
    ux::CrumbSegment crumb_segs[ux::kCrumbMaxSegments];
    u32 crumb_seg_count;

    // Inline Space Quick Look inspector state.
    QuickLookState quick_look;
};

constinit State g_state = {};

// Module-static snapshot scratch used by ArmDeleteRamfsRaw so stack frames
// stay well below 2 KiB when snapshotting writable `/scratch`.
constinit duetos::fs::RamfsDirEntrySnapshot g_ramfs_delete_snap[duetos::fs::kRamfsDynamicCap] = {};

void ClearPending()
{
    g_state.pending = Pending::None;
    g_state.pending_idx = 0;
    g_state.pending_mode = Mode::Ramfs;
    g_state.pending_name[0] = '\0';
    g_state.pending_slot_pos = 0;
    g_state.pending_slot_gen = 0;
    g_state.pending_ramfs_name[0] = '\0';
}

void ArmPendingEntry(Pending kind, Mode mode, u32 raw_idx, const duetos::fs::fat32::DirEntry& e)
{
    g_state.pending = kind;
    g_state.pending_idx = raw_idx;
    g_state.pending_mode = mode;
    g_state.pending_slot_pos = e.slot_pos;
    g_state.pending_slot_gen = e.slot_gen;
    u32 i = 0;
    for (; i + 1u < sizeof(g_state.pending_name) && e.name[i] != '\0'; ++i)
        g_state.pending_name[i] = e.name[i];
    g_state.pending_name[i] = '\0';
}

// ---- Pass D chrome: AppToolbar header + 6 mode/action buttons +
// AppLabel footer hint. The list rows themselves remain raw paint
// (DrawRamfs / DrawFat32 / DrawTrash / DrawDuetFs) — each mode's
// row paints inline tag colour, dim right-aligned size column, and
// a per-mode header band that AppListRow cannot reproduce without
// either compositing three widgets per row or losing fidelity. The
// chrome migration is the honest Pass D win for Files: typography
// + tactility on the header strip + footer + clickable mode
// buttons (no need to remember D/M/T/F/R/S hotkeys). Carve-out
// justification per Notes (Task 9): the editor area / list rows
// were kept raw paint there too — same logic applies here.
//
// Layout: 26 px AppToolbar at the top of the content area, with
// six 56-px-wide AppButtons inset 4 px (RAM/DISK/TRASH/DRIVE +
// REFRESH + SORT). Below: the legacy header line + list paint.
// At the bottom: an AppLabel(Caption) covers the dynamic hint /
// pending-prompt text the legacy footer used to paint inline.

constexpr u32 kHdrToolbarH = 26U;
constexpr u32 kHdrBtnW = 56U;
constexpr u32 kHdrBtnH = 20U;
constexpr u32 kHdrBtnGap = 4U;
constexpr u32 kHdrPadX = 4U;
constexpr u32 kHdrPadY = 3U;
constexpr u32 kFooterH = 12U;
constexpr u32 kFooterPadX = 4U;

// Number of buttons in the widget group: the six toolbar slots
// (RAM/DISK/TRASH/DRIVE/REFRESH/SORT) plus the Aurora breadcrumb
// bar's back / forward pair, which fold to zero width on the flat
// palettes and therefore neither paint nor take a click there.
constexpr u32 kHdrBtnCount = 8U;
constexpr u32 kBtnNavBack = 6U;
constexpr u32 kBtnNavForward = 7U;
// The first four toolbar slots are the view switcher (RAM / DISK /
// TRASH / DRIVE); slots 4-5 are REFRESH / SORT. Only the switcher
// migrates into the Aurora quick-access rail.
constexpr u32 kFilesModeBtnCount = 4U;

// Index of the REFRESH button — used by the self-test to target a
// known mid-toolbar slot. The mode buttons (0..3 RAM/DISK/TRASH/
// DRIVE) + SORT (5) are addressed positionally by the BindFilesOnce
// loop, so only the test's target needs a named constant.
constexpr u32 kBtnRefresh = 4;

// Static footer text buffer — AppLabel stores text by pointer so
// the buffer must outlive every Paint. Re-rendered each frame
// from RefreshFooterText() based on mode + pending state.
constinit char g_footer_text[96] = {};

// Self-test result flag for the Pass D umbrella aggregator. True
// iff the most recent FilesSelfTest() invocation ran every check
// (including the synthetic toolbar-button click) without error.
constinit bool g_self_test_passed = false;

// Mouse-state edge detector for FilesMouseInput. The legacy WM
// dispatch on click (FilesOnDoubleClick / FilesOnRightClick)
// stays the kernel's source of truth — this only drives the
// toolbar widget chain so AppButton hover + press tracking
// works on tactility themes.
constinit bool g_prev_left_down = false;

// Toolbar click trampolines — AppButton's on_click is a plain
// `void (*)()` so we route through file-scope wrappers that
// mutate g_state.mode / drive a rescan. Defined below; forward-
// declared so the constinit g_files (which captures them by
// function-pointer value) can be initialised at this point.
void ClickModeRam();
void ClickModeDisk();
void ClickModeTrash();
void ClickModeDrive();
void ClickRefresh();
void ClickSort();
void ClickNavBack();
void ClickNavForward();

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

// Toolbar first (back), then 6 buttons in mode-order, then the
// footer AppLabel last (overlays the bottom hint band). Reverse
// declaration order is the dispatch order, so buttons get first
// refusal on the click — exactly what we want.
constinit auto g_files = MakeWidgetGroup(AppToolbar{}, AppButton{}, AppButton{}, AppButton{}, AppButton{}, AppButton{},
                                         AppButton{}, AppButton{}, AppButton{}, AppLabel{});

constinit bool g_files_bound = false;

/// The footer AppLabel sits at the tail of the chain. One accessor
/// instead of a hand-counted `.tail` ladder repeated at four call
/// sites — adding the two nav buttons above already made every one of
/// those ladders wrong once.
AppLabel& FooterLabel()
{
    return g_files.chain.tail.tail.tail.tail.tail.tail.tail.tail.tail.head;
}

// Walk the recursive WidgetChain by hand to grab a stable pointer
// to each button. The chain order matches the MakeWidgetGroup
// argument list: head = AppToolbar, then 6 AppButton nodes, then
// the AppLabel.
AppButton* HdrButton(u32 i)
{
    auto& a = g_files.chain.tail; // toolbar -> btn[0]
    auto& b = a.tail;             // btn[0] -> btn[1]
    auto& c2 = b.tail;            // btn[1] -> btn[2]
    auto& d = c2.tail;            // btn[2] -> btn[3]
    auto& e = d.tail;             // btn[3] -> btn[4]
    auto& f = e.tail;             // btn[4] -> btn[5]
    auto& g = f.tail;             // btn[5] -> btn[6]
    auto& h = g.tail;             // btn[6] -> btn[7]
    AppButton* btns[kHdrBtnCount] = {&a.head, &b.head, &c2.head, &d.head, &e.head, &f.head, &g.head, &h.head};
    return btns[i];
}

// ---------------------------------------------------------------
// Breadcrumb bar (Aurora only) — `19-files.png`.
//
// A band under the toolbar carrying back / forward, the current path,
// and a search field. All four rects come out of `CrumbGeomFor`, and
// so does the height every other layout site offsets past. Two of the
// four are clickable, so the accessor is read by the button bind (the
// hit-test) and by the paint — same contract `ListGeomFor` holds for
// the rows below.
//
// The band folds to zero height on the flat palettes, which is what
// keeps Classic / Slate10 / Amber / DuetClassic / HighContrast
// pixel-identical: `CrumbBarH()` is 0 there, so every offset below
// collapses to the arithmetic those themes have always used.
// ---------------------------------------------------------------
constexpr u32 kCrumbBarH = 26U;
constexpr u32 kCrumbPad = 5U;
constexpr u32 kCrumbNavW = 24U;
constexpr u32 kCrumbFieldH = 20U;
constexpr u32 kCrumbSearchW = 150U;  // the design's width, at 1024 wide
constexpr u32 kCrumbSearchMin = 70U; // below this it folds away
constexpr u32 kCrumbPathMin = 90U;   // path field never shrinks past this

u32 CrumbBarH()
{
    return Pal().aurora ? kCrumbBarH : 0U;
}

struct CrumbGeom
{
    Rect back;   // w == 0 = folded away
    Rect fwd;    // w == 0 = folded away
    Rect path;   // read-only path field
    Rect search; // search field
};

CrumbGeom CrumbGeomFor(u32 cx, u32 cy, u32 cw)
{
    CrumbGeom g{};
    if (CrumbBarH() == 0)
        return g;

    const u32 by = cy + kHdrToolbarH + (kCrumbBarH - kCrumbFieldH) / 2;
    u32 x = cx + kCrumbPad + 1;
    // Below this the nav pair plus a usable path field no longer fit;
    // the whole bar keeps its height (so the list does not jump) but
    // the controls fold rather than overlap.
    if (cw < 2 * kCrumbNavW + 120)
        return g;

    g.back = Rect{x, by, kCrumbNavW, kCrumbFieldH};
    x += kCrumbNavW + 4;
    g.fwd = Rect{x, by, kCrumbNavW, kCrumbFieldH};
    x += kCrumbNavW + 8;

    // The search field takes what is left after the nav pair and a
    // readable path field, capped at the design's width. Below
    // kCrumbSearchMin there is no room for a placeholder plus a typed
    // prefix, so it folds and the path takes the whole remainder.
    const u32 right = cx + cw - kCrumbPad;
    const u32 remaining = (right > x) ? right - x : 0U;
    u32 search_w = (remaining > kCrumbPathMin + 8) ? (remaining - kCrumbPathMin - 8) : 0U;
    if (search_w > kCrumbSearchW)
        search_w = kCrumbSearchW;
    if (search_w < kCrumbSearchMin)
        search_w = 0;
    if (search_w != 0)
        g.search = Rect{right - search_w, by, search_w, kCrumbFieldH};
    const u32 path_right = (search_w != 0) ? g.search.x - 8 : right;
    g.path = Rect{x, by, (path_right > x) ? path_right - x : 0U, kCrumbFieldH};
    return g;
}

// Current location, composed once per frame by DrawListHeaderWithCount
// (the one place that already knows each mode's path) and rendered by
// the breadcrumb bar. One composer, one buffer — the bar does not
// re-derive a path the list header just built.
constinit char g_crumb_path[64] = {};

// Resolve every widget colour against the active theme. Split out of
// BindFilesOnce (which is one-shot) so a runtime theme cycle recolours
// the toolbar and the status strip.
void ApplyFilesPalette()
{
    const auto p = Pal();

    auto& toolbar = g_files.chain.head;
    toolbar.bg_rgb = p.aurora ? p.wash : 0U; // 0 = theme.taskbar_bg

    for (u32 i = 0; i < kHdrBtnCount; ++i)
    {
        AppButton* btn = HdrButton(i);
        // Aurora toolbar buttons are `--glass-3` pills with muted ink,
        // not filled chips — the accent is reserved for selection.
        btn->bg_rgb = p.aurora ? p.recess : 0U; // 0 = theme role_title[0]
        btn->fg_rgb = p.aurora ? p.ink_2 : 0x00101828U;
        // The four view-switcher slots double as the quick-access
        // rail's rows, so the active view is marked the way the
        // reference marks it: accent-tinted fill, accent ink. Button
        // order matches the Mode enum (RAM/DISK/TRASH/DRIVE).
        if (p.aurora && i < kFilesModeBtnCount && i == static_cast<u32>(g_state.mode))
        {
            btn->bg_rgb = p.sel;
            // The accent itself is too pale for text on the light themes; and
            // under the hover and pressed washes only the body's ink reads.
            using namespace duetos::drivers::video::app_widgets;
            const bool washed = HasFlag(btn->state.flags, WidgetStateFlags::Hover) ||
                                HasFlag(btn->state.flags, WidgetStateFlags::Pressed);
            btn->fg_rgb = washed ? p.ink : duetos::drivers::video::UiAccentText(duetos::drivers::video::ThemeCurrent());
        }
    }

    auto& label = FooterLabel();
    label.fg_rgb = p.aurora ? p.ink_3 : 0x00181828U;
    label.bg_rgb = p.aurora ? p.wash : 0x00C8C8B8U; // status band tone
}

void BindFilesOnce()
{
    if (g_files_bound)
        return;
    g_files_bound = true;

    static const char* const kLabels[kHdrBtnCount] = {"RAM", "DISK", "TRASH", "DRIVE", "REFRESH", "SORT", "<", ">"};
    using ClickFn = void (*)();
    static constexpr ClickFn kClicks[kHdrBtnCount] = {ClickModeRam, ClickModeDisk, ClickModeTrash, ClickModeDrive,
                                                      ClickRefresh, ClickSort,     ClickNavBack,   ClickNavForward};
    for (u32 i = 0; i < kHdrBtnCount; ++i)
    {
        AppButton* btn = HdrButton(i);
        btn->label = kLabels[i];
        btn->on_click = kClicks[i];
        btn->weight = ChromeTextWeight::Regular;
    }

    auto& label = FooterLabel();
    label.text = g_footer_text;
    label.role = ChromeTextRole::Caption;
    label.weight = ChromeTextWeight::Regular;
    label.align_left = true;

    ApplyFilesPalette();
}

void RebindFilesBounds(u32 cx, u32 cy, u32 cw, u32 ch)
{
    auto& toolbar = g_files.chain.head;
    toolbar.bounds = Rect{cx, cy, cw, kHdrToolbarH};

    // Under Aurora the four mode buttons move into the quick-access
    // rail; REFRESH / SORT stay in the toolbar and close up the gap
    // they left. Without a rail every button keeps its historical
    // toolbar slot, so the flat palettes are untouched.
    const u32 rail = RailW(cw);
    const CrumbGeom crumb = CrumbGeomFor(cx, cy, cw);
    // The 56 px slot was sized for seven 8 px cells. Under Aurora the
    // toolbar keys are as wide as their longest word plus the control
    // padding, so "REFRESH" is not squeezed edge to edge.
    u32 toolbar_btn_w = kHdrBtnW;
    if (rail != 0)
    {
        for (u32 i = kFilesModeBtnCount; i < kHdrBtnCount; ++i)
        {
            if (i == kBtnNavBack || i == kBtnNavForward)
                continue;
            const u32 want = duetos::drivers::video::ChromeTextMeasure(duetos::drivers::video::ChromeTextRole::Body,
                                                                       HdrButton(i)->label) +
                             2U * duetos::drivers::video::UiMetrics().pad_control_x;
            if (want > toolbar_btn_w)
                toolbar_btn_w = want;
        }
    }
    for (u32 i = 0; i < kHdrBtnCount; ++i)
    {
        // The breadcrumb nav pair lives in its own band, from the same
        // table the bar is painted from. On the flat palettes
        // CrumbGeomFor returns zero rects, so neither button paints
        // nor takes a click and those themes are untouched.
        if (i == kBtnNavBack || i == kBtnNavForward)
        {
            HdrButton(i)->align_left = false;
            HdrButton(i)->bounds = (i == kBtnNavBack) ? crumb.back : crumb.fwd;
            continue;
        }
        const bool is_mode_btn = i < kFilesModeBtnCount;
        if (rail != 0 && is_mode_btn)
        {
            const u32 ry = cy + kHdrToolbarH + CrumbBarH() + RailRowY(i);
            HdrButton(i)->bounds = Rect{cx + kRailPad / 2, ry, rail - kRailPad, kRailRowH};
            // Rail rows read as list items, so their labels sit left.
            HdrButton(i)->align_left = true;
            continue;
        }
        const u32 slot = (rail != 0) ? i - kFilesModeBtnCount : i;
        HdrButton(i)->align_left = false;
        HdrButton(i)->bounds =
            Rect{cx + kHdrPadX + slot * (toolbar_btn_w + kHdrBtnGap), cy + kHdrPadY, toolbar_btn_w, kHdrBtnH};
    }

    auto& label = FooterLabel();
    const u32 fy = (ch > kFooterH) ? cy + ch - kFooterH : cy;
    const u32 fw = (cw > 2 * kFooterPadX) ? cw - 2 * kFooterPadX : cw;
    label.bounds = Rect{cx + kFooterPadX, fy, fw, kFooterH};
}

// Case-insensitive ASCII strcmp used by the Name + Type sort
// comparators. Returns the standard <0 / 0 / >0 trichotomy.
int FilesNameCmpCi(const char* a, const char* b)
{
    while (*a != '\0' && *b != '\0')
    {
        char ca = *a;
        char cb = *b;
        if (ca >= 'a' && ca <= 'z')
            ca = static_cast<char>(ca - 32);
        if (cb >= 'a' && cb <= 'z')
            cb = static_cast<char>(cb - 32);
        if (ca != cb)
            return static_cast<int>(static_cast<unsigned char>(ca)) - static_cast<int>(static_cast<unsigned char>(cb));
        ++a;
        ++b;
    }
    if (*a == *b)
        return 0;
    return *a == '\0' ? -1 : 1;
}

bool FilesEntryLess(const duetos::fs::fat32::DirEntry& a, const duetos::fs::fat32::DirEntry& b, SortMode m)
{
    const bool a_dir = (a.attributes & 0x10) != 0;
    const bool b_dir = (b.attributes & 0x10) != 0;
    switch (m)
    {
    case SortMode::Name:
        return FilesNameCmpCi(a.name, b.name) < 0;
    case SortMode::Size:
        if (a.size_bytes != b.size_bytes)
            return a.size_bytes < b.size_bytes;
        return FilesNameCmpCi(a.name, b.name) < 0;
    case SortMode::Type:
        if (a_dir != b_dir)
            return a_dir; // dirs first
        return FilesNameCmpCi(a.name, b.name) < 0;
    default:
        return FilesNameCmpCi(a.name, b.name) < 0;
    }
}

// Insertion sort over the entries array. Both fat_entries and
// trash_entries cap at kFatMax = 64; insertion sort is O(n^2)
// worst case but trivially correct, allocator-free, and fast on
// already-sorted-or-near input (which dominates after a rescan
// followed by a sort-mode toggle).
void SortFat32Array(duetos::fs::fat32::DirEntry* arr, u32 count, SortMode m)
{
    for (u32 i = 1; i < count; ++i)
    {
        duetos::fs::fat32::DirEntry tmp = arr[i];
        u32 j = i;
        while (j > 0 && FilesEntryLess(tmp, arr[j - 1], m))
        {
            arr[j] = arr[j - 1];
            --j;
        }
        arr[j] = tmp;
    }
}

void SortFat32Entries()
{
    SortFat32Array(g_state.fat_entries, g_state.fat_count, g_state.sort);
}

void SortTrashEntries()
{
    SortFat32Array(g_state.trash_entries, g_state.trash_count, g_state.sort);
}

// ---- Type-ahead helpers -----------------------------------------------

// Reset the type-ahead buffer. Called on mode-switch, navigation,
// or after the idle timeout fires.
void TypeaheadReset()
{
    g_state.typeahead_len = 0;
    g_state.typeahead_buf[0] = '\0';
    g_state.typeahead_tick = 0;
}

// Case-insensitive prefix match: does `name` start with the
// buffered prefix? Returns true if prefix is empty (matches all).
bool TypeaheadNameMatches(const char* name)
{
    if (g_state.typeahead_len == 0)
        return true;
    for (u32 i = 0; i < g_state.typeahead_len; ++i)
    {
        if (name[i] == '\0')
            return false; // name shorter than prefix
        char nc = name[i];
        char pc = g_state.typeahead_buf[i];
        if (nc >= 'a' && nc <= 'z')
            nc = static_cast<char>(nc - 32);
        if (pc >= 'a' && pc <= 'z')
            pc = static_cast<char>(pc - 32);
        if (nc != pc)
            return false;
    }
    return true;
}

u32 ModeCount();
u32 FilteredToRaw(u32 vis_idx);
bool RawToFiltered(u32 raw_idx, u32* vis_out);
const char* RawModeEntryName(u32 raw_idx, char (&scratch)[65]);
void ModeSelectionSet(u32 v);

// Scan the current mode's visible (filtered) entry list for the first
// entry whose name begins with the type-ahead prefix. If found, moves
// the visible selection there and returns true.
bool TypeaheadSearch()
{
    if (g_state.typeahead_len == 0)
        return false;
    const u32 vis_n = ModeCount();
    char scratch[65];
    for (u32 vis = 0; vis < vis_n; ++vis)
    {
        const u32 raw = FilteredToRaw(vis);
        const char* nm = RawModeEntryName(raw, scratch);
        if (nm != nullptr && TypeaheadNameMatches(nm))
        {
            ModeSelectionSet(vis);
            KLOG_DEBUG_S("files", "typeahead match", "prefix", g_state.typeahead_buf);
            return true;
        }
    }
    KLOG_DEBUG_S("files", "typeahead no match", "prefix", g_state.typeahead_buf);
    return false;
}

// Append one alphanumeric character to the type-ahead buffer,
// resetting first if the inter-key gap exceeded the timeout.
// Then scans for the first prefix match and moves the selection.
void TypeaheadAppend(char c)
{
    const u64 now = duetos::arch::TimerTicks();
    if (g_state.typeahead_tick != 0 && (now - g_state.typeahead_tick) >= kTypeaheadTimeoutTicks)
    {
        TypeaheadReset();
        KLOG_DEBUG("files", "typeahead timeout reset");
    }
    if (g_state.typeahead_len + 1 < sizeof(g_state.typeahead_buf))
    {
        g_state.typeahead_buf[g_state.typeahead_len++] = c;
        g_state.typeahead_buf[g_state.typeahead_len] = '\0';
    }
    g_state.typeahead_tick = now;
    TypeaheadSearch();
    KLOG_DEBUG_S("files", "typeahead append", "buf", g_state.typeahead_buf);
}

bool IsWritableRamfsDir(const duetos::fs::RamfsNode* dir)
{
    const duetos::fs::RamfsNode* writable = duetos::fs::RamfsWritableDir();
    return dir != nullptr && writable != nullptr && dir == writable;
}

u32 CountChildren(const duetos::fs::RamfsNode* dir)
{
    if (dir == nullptr)
        return 0;
    if (IsWritableRamfsDir(dir))
    {
        duetos::fs::RamfsDirEntrySnapshot snap[duetos::fs::kRamfsDynamicCap];
        u32 n = 0;
        if (!duetos::fs::RamfsSnapshotWritableDir(snap, duetos::fs::kRamfsDynamicCap, &n))
            return 0;
        return n;
    }
    if (dir->children == nullptr)
        return 0;
    u32 n = 0;
    while (dir->children[n] != nullptr)
        ++n;
    return n;
}

const duetos::fs::RamfsNode* RamfsCur()
{
    if (g_state.ramfs_depth == 0)
        return nullptr;
    return g_state.ramfs_stack[g_state.ramfs_depth - 1];
}

// Forward declaration — defined after RescanFat32 helpers below.
void RescanFat32();

// Return the cluster number for the current FAT32 directory.
// fat_depth==0 => root cluster; fat_depth>0 => the cluster stored at the
// top of the path stack.
u32 Fat32CurrentCluster()
{
    const duetos::fs::fat32::Volume* v = duetos::fs::fat32::Fat32Volume(0);
    if (v == nullptr)
        return 0;
    if (g_state.fat_depth == 0)
        return v->root_cluster;
    return g_state.fat_path_clusters[g_state.fat_depth - 1];
}

// Build the path header string for the current FAT32 directory, e.g.
// "DISK:/" at root, "DISK:/SUB/" one level deep.
void Fat32BuildPathHeader(char* out, u32 cap)
{
    u32 o = 0;
    const char* prefix = "DISK:/";
    for (u32 i = 0; prefix[i] != '\0' && o + 1 < cap; ++i)
        out[o++] = prefix[i];
    for (u32 d = 0; d < g_state.fat_depth && o + 1 < cap; ++d)
    {
        for (u32 j = 0; g_state.fat_path_names[d][j] != '\0' && o + 1 < cap; ++j)
            out[o++] = g_state.fat_path_names[d][j];
        if (o + 1 < cap)
            out[o++] = '/';
    }
    out[o] = '\0';
}

// Push the current directory position onto the back/forward history, then
// descend into the subdirectory entry `e`. Updates fat_depth and the path
// name stack; the caller must call RescanFat32() after to populate the listing.
// Returns false if the depth cap would be exceeded or the volume is unavailable.
bool Fat32DescendInto(const duetos::fs::fat32::DirEntry& e)
{
    if (g_state.fat_depth >= kMaxDepth)
        return false;
    // Push history entry: record the cluster we are LEAVING so going
    // back can re-list it. Discard any forward tail (pos was pointing
    // at the end already from normal navigation; trim in case the user
    // went back then descended a different child).
    const u32 leaving_cluster = Fat32CurrentCluster();
    char leaving_label[64];
    Fat32BuildPathHeader(leaving_label, sizeof(leaving_label));
    // Trim forward tail at fat_hist_pos.
    g_state.fat_hist_len = g_state.fat_hist_pos;
    if (g_state.fat_hist_len < kFatHistMax)
    {
        State::Fat32HistEntry& he = g_state.fat_hist[g_state.fat_hist_len];
        he.cluster = leaving_cluster;
        u32 j = 0;
        while (leaving_label[j] != '\0' && j + 1 < sizeof(he.name))
        {
            he.name[j] = leaving_label[j];
            ++j;
        }
        he.name[j] = '\0';
        ++g_state.fat_hist_len;
        g_state.fat_hist_pos = g_state.fat_hist_len;
    }
    // Push the path frame.
    g_state.fat_path_clusters[g_state.fat_depth] = e.first_cluster;
    u32 ni = 0;
    for (; e.name[ni] != '\0' && ni + 1 < sizeof(g_state.fat_path_names[0]); ++ni)
        g_state.fat_path_names[g_state.fat_depth][ni] = e.name[ni];
    g_state.fat_path_names[g_state.fat_depth][ni] = '\0';
    g_state.fat_path_exact[g_state.fat_depth] =
        (e.name[ni] == '\0') && !fpath::NameMayBeTruncated(e.name, sizeof(e.name));
    ++g_state.fat_depth;
    g_state.fat_selection = 0;
    g_state.filter.Clear();
    KLOG_DEBUG_S("files", "fat32 descend into", "name", e.name);
    return true;
}

// Pop the current directory off the path stack (go to parent). Decrements
// fat_depth and adjusts fat_hist_pos so '[' / ']' history still works.
// Returns false if already at root.
bool Fat32AscendToParent()
{
    if (g_state.fat_depth == 0)
        return false;
    --g_state.fat_depth;
    // Walk history position back one slot to match where we came from.
    if (g_state.fat_hist_pos > 0)
        --g_state.fat_hist_pos;
    g_state.fat_selection = 0;
    g_state.filter.Clear();
    KLOG_DEBUG("files", "fat32 ascend to parent");
    return true;
}

// Navigate back in history without altering the path stack in the same way
// as ascent — instead, restore the historical cluster + label directly.
// Called on '[' key press.
void Fat32HistBack()
{
    if (g_state.fat_hist_pos == 0)
    {
        duetos::drivers::video::NotifyShow("at beginning of history");
        return;
    }
    --g_state.fat_hist_pos;
    // Restore path stack to the state recorded in history[fat_hist_pos]:
    // the cluster stored there is the directory we were in at that point.
    // Rebuild fat_depth by re-walking from 0 is complex; instead we simply
    // set fat_depth = 0 if going all the way to root cluster, else we patch
    // the top path frame to match. A simpler approach: store the full depth
    // in each history entry is future work — for now Backspace handles the
    // common parent-go-back, '[' handles the less-common full jump.
    // For v0 of Back/Forward, '[' is equivalent to repeated Backspace presses
    // (implemented as: pop one depth level if we have one).
    if (g_state.fat_depth > 0)
        --g_state.fat_depth;
    g_state.fat_selection = 0;
    g_state.filter.Clear();
    RescanFat32();
    duetos::drivers::video::NotifyShow("back");
    KLOG_DEBUG("files", "fat32 history back");
}

// Navigate forward in history — re-descend after going back.
// Called on ']' key press.
void Fat32HistForward()
{
    if (g_state.fat_hist_pos >= g_state.fat_hist_len)
    {
        duetos::drivers::video::NotifyShow("at end of history");
        return;
    }
    // The forward entry tells us the cluster to enter. Rebuild the
    // path frame for it. For v0 the name is not stored directly; we
    // rely on the listing to show the directory's contents. The
    // cluster is enough for RescanFat32.
    const State::Fat32HistEntry& he = g_state.fat_hist[g_state.fat_hist_pos];
    if (g_state.fat_depth < kMaxDepth)
    {
        g_state.fat_path_clusters[g_state.fat_depth] = he.cluster;
        // Name: derive from history label tail (after last '/').
        const char* lbl = he.name;
        u32 last_slash = 0;
        for (u32 i = 0; lbl[i] != '\0'; ++i)
            if (lbl[i] == '/')
                last_slash = i + 1;
        u32 ni = 0;
        for (u32 i = last_slash; lbl[i] != '\0' && lbl[i] != '/' && ni + 1 < sizeof(g_state.fat_path_names[0]); ++i)
            g_state.fat_path_names[g_state.fat_depth][ni++] = lbl[i];
        g_state.fat_path_names[g_state.fat_depth][ni] = '\0';
        // Reconstructed from a (bounded) display label, not the entry.
        g_state.fat_path_exact[g_state.fat_depth] = false;
        ++g_state.fat_depth;
        ++g_state.fat_hist_pos;
    }
    g_state.fat_selection = 0;
    g_state.filter.Clear();
    RescanFat32();
    duetos::drivers::video::NotifyShow("forward");
    KLOG_DEBUG("files", "fat32 history forward");
}

// Stage FAT32 directory entries into caller storage outside CompositorLock.
u32 StageFat32Entries(u32 scan_cluster, u32 fat_depth, fs::fat32::DirEntry* out, u32 cap)
{
    namespace fat = fs::fat32;
    if (out == nullptr || cap == 0)
        return 0;
    const fat::Volume* v = fat::Fat32Volume(0);
    if (v == nullptr)
        return 0;
    fat::DirEntry tmp[fat::kMaxDirEntries];
    const u32 n = fat::Fat32ListDirByCluster(v, scan_cluster, tmp, fat::kMaxDirEntries);
    const bool at_root = (fat_depth == 0);
    u32 count = 0;
    for (u32 i = 0; i < n && count < cap && count < kFatMax; ++i)
    {
        const auto& e = tmp[i];
        // Hide the TRASH directory from the root Fat32 view — users
        // reach it through the T-toggle. In subdirectories all entries
        // are shown (there is no TRASH subdir below root by construction).
        if (at_root && (e.attributes & 0x10) != 0)
        {
            const char* name = e.name;
            if (name[0] == 'T' && name[1] == 'R' && name[2] == 'A' && name[3] == 'S' && name[4] == 'H' &&
                name[5] == '\0')
                continue;
        }
        out[count++] = e;
    }
    return count;
}

// Commit staged FAT32 entries into g_state (caller MUST hold CompositorLock).
void CommitFat32Entries(const fs::fat32::DirEntry* entries, u32 count)
{
    const u32 clamped = (count <= kFatMax) ? count : kFatMax;
    g_state.fat_count = clamped;
    for (u32 i = 0; i < clamped; ++i)
        g_state.fat_entries[i] = entries[i];
    SortFat32Entries();
    const bool at_root = (g_state.fat_depth == 0);
    KLOG_DEBUG_S("files", "fat32 rescan", "path", at_root ? "DISK:/" : g_state.fat_path_names[g_state.fat_depth - 1]);
}

// Stage Trash entries into caller storage outside CompositorLock.
u32 StageTrashEntries(fs::fat32::DirEntry* out, u32 cap)
{
    namespace fat = fs::fat32;
    if (out == nullptr || cap == 0)
        return 0;
    const fat::Volume* v = fat::Fat32Volume(0);
    if (v == nullptr)
        return 0;
    return duetos::apps::trash::TrashList(v, out, cap);
}

// Commit staged Trash entries into g_state (caller MUST hold CompositorLock).
void CommitTrashEntries(const fs::fat32::DirEntry* entries, u32 count)
{
    const u32 clamped = (count <= kFatMax) ? count : kFatMax;
    g_state.trash_count = clamped;
    for (u32 i = 0; i < clamped; ++i)
        g_state.trash_entries[i] = entries[i];
    SortTrashEntries();
}

void RescanFat32()
{
    fs::fat32::DirEntry tmp[fs::fat32::kMaxDirEntries];
    const u32 count = StageFat32Entries(Fat32CurrentCluster(), g_state.fat_depth, tmp, fs::fat32::kMaxDirEntries);
    CommitFat32Entries(tmp, count);
}

void RescanTrash()
{
    fs::fat32::DirEntry tmp[fs::fat32::kMaxDirEntries];
    const u32 count = StageTrashEntries(tmp, fs::fat32::kMaxDirEntries);
    CommitTrashEntries(tmp, count);
}

// Largest exact volume path Files builds (kMaxDepth folders + leaf).
constexpr u32 kFat32PathCap = fpath::MaxExactPathBytes(kMaxDepth, sizeof(fs::fat32::DirEntry::name));

// Exact volume path of `name` in the directory being browsed (defined
// below). Caller holds CompositorLock (reads the folder stack).
fpath::PathStatus BuildFat32EntryPath(const char* name, char* out, u32 out_cap, bool slash_at_root = true);
const char* PathStatusMessage(fpath::PathStatus st, const char* overflow_msg);

// Refresh FAT32 listing (and optionally notify) from an unlocked context.
void RefreshFat32OutsideLock(const char* notify_msg)
{
    u32 scan_cluster = 0;
    u32 scan_depth = 0;
    {
        duetos::drivers::video::CompositorLock();
        scan_cluster = Fat32CurrentCluster();
        scan_depth = g_state.fat_depth;
        duetos::drivers::video::CompositorUnlock();
    }
    fs::fat32::DirEntry staged[fs::fat32::kMaxDirEntries];
    const u32 staged_n = StageFat32Entries(scan_cluster, scan_depth, staged, fs::fat32::kMaxDirEntries);
    duetos::drivers::video::CompositorLock();
    if (Fat32CurrentCluster() == scan_cluster && g_state.fat_depth == scan_depth)
        CommitFat32Entries(staged, staged_n);
    if (notify_msg != nullptr)
        duetos::drivers::video::NotifyShow(notify_msg);
    duetos::drivers::video::CompositorUnlock();
}

// Authority for a FAT32 mutation from Files (create, rename, trash,
// restore, delete forever, empty trash). Files names any path on the
// volume, so it follows the shell's rule for its FAT mutators (fatnew,
// fatrm, fatmkdir, ... are RequireAdmin); FAT32 carries no per-file owner,
// so there is no same-owner case. Desktop input is a Local line:
// AuthLocalConsoleIsAdmin. Checked at the commit point of every mutation,
// not when a dialog opens, because the session can change while it is up.
// `locked` says whether the caller already holds the compositor lock
// (key and menu handlers) or not (dialog and drop callbacks).
bool FatMutationAllowed(bool locked)
{
    if (duetos::core::AuthLocalConsoleIsAdmin())
        return true;
    if (!locked)
        duetos::drivers::video::CompositorLock();
    duetos::drivers::video::NotifyShowKind("files: changing the disk requires admin",
                                           duetos::drivers::video::NotifyKind::Warning);
    if (!locked)
        duetos::drivers::video::CompositorUnlock();
    // The warning toast buzzes only the first time its text is pushed; a
    // repeated refusal needs its own buzz. Cues coalesce, so never two.
    duetos::drivers::video::SoundCueError();
    return false;
}

void CreateFat32EntryFromDialog(duetos::drivers::video::DialogResult r, const char* text, bool is_dir)
{
    if (r != duetos::drivers::video::DialogResult::Ok || text == nullptr || text[0] == '\0')
    {
        duetos::drivers::video::CompositorLock();
        duetos::drivers::video::NotifyShow(is_dir ? "new folder cancelled" : "new file cancelled");
        duetos::drivers::video::CompositorUnlock();
        return;
    }
    if (!FatMutationAllowed(false))
        return;
    namespace fat = duetos::fs::fat32;
    const fat::Volume* v = fat::Fat32Volume(0);
    if (v == nullptr)
    {
        duetos::drivers::video::CompositorLock();
        duetos::drivers::video::NotifyShow(is_dir ? "new folder: no FAT32 volume" : "new file: no FAT32 volume");
        duetos::drivers::video::CompositorUnlock();
        return;
    }
    // Create in the folder being browsed (not always the root), from the
    // exact folder stack; a name that is invalid, or a path that is
    // inexact or does not fit, is refused rather than cut. The folder
    // stack is read under the lock; the FAT32 work runs outside it.
    const auto name_st = ux::ValidateNewFilename(text);
    char path[kFat32PathCap];
    duetos::drivers::video::CompositorLock();
    const fpath::PathStatus path_st = (name_st == ux::RenameRejectReason::Ok)
                                          ? BuildFat32EntryPath(text, path, sizeof(path))
                                          : fpath::PathStatus::Invalid;
    if (path_st != fpath::PathStatus::Ok)
    {
        duetos::drivers::video::NotifyShowKind(
            name_st != ux::RenameRejectReason::Ok
                ? (is_dir ? "new folder: invalid name" : "new file: invalid name")
                : PathStatusMessage(path_st, is_dir ? "new folder: path too long" : "new file: path too long"),
            duetos::drivers::video::NotifyKind::Error);
        duetos::drivers::video::CompositorUnlock();
        duetos::drivers::video::SoundCueError();
        return;
    }
    duetos::drivers::video::CompositorUnlock();
    const bool ok = is_dir ? fat::Fat32MkdirAtPath(v, path) : (fat::Fat32CreateAtPath(v, path, nullptr, 0) >= 0);
    if (ok)
    {
        RefreshFat32OutsideLock(is_dir ? "folder created" : "file created");
    }
    else
    {
        duetos::drivers::video::CompositorLock();
        duetos::drivers::video::NotifyShowKind(is_dir ? "mkdir failed" : "create failed",
                                               duetos::drivers::video::NotifyKind::Error);
        duetos::drivers::video::CompositorUnlock();
        duetos::drivers::video::SoundCueError();
    }
    duetos::arch::SerialWrite(is_dir ? "[files] new folder " : "[files] new file ");
    duetos::arch::SerialWrite(ok ? "ok: " : "FAILED: ");
    duetos::arch::SerialWrite(path);
    duetos::arch::SerialWrite("\n");
}

// Page the current DuetFS directory (the node on top of the
// navigation stack) into the entry cache via duetfs_readdir. The
// boot DuetFS volume is mounted at /duetfs; we talk to it through
// its boot block handle so the view tracks the same bytes the
// shell's `ls /duetfs` sees.
void RescanDuetFs()
{
    namespace df = duetos::fs::duetfs;
    g_state.duet_count = 0;
    if (g_state.duet_depth == 0)
    {
        g_state.duet_stack[0] = df::kRootNodeId;
        g_state.duet_names[0][0] = '\0';
        g_state.duet_depth = 1;
    }
    const df::Device dev = df::DeviceForMountHandle(df::BootHandle());
    const u32 node = g_state.duet_stack[g_state.duet_depth - 1];
    // One call: each one checks the whole directory, and the view keeps the
    // first kFatMax entries only.
    static_assert(kFatMax <= df::kReaddirMaxEntries);
    duetos::usize got = 0;
    if (df::duetfs_readdir(&dev, node, 0, g_state.duet_entries, kFatMax, &got) == df::kStatusOk)
        g_state.duet_count = static_cast<u32>(got);
}

// ---- Mode-switch helpers (shared by toolbar trampolines + self-test)
// Defined here, after all Rescan* functions they depend on.

void SwitchToRam()
{
    if (g_state.mode != Mode::Ramfs)
    {
        g_state.mode = Mode::Ramfs;
        ClearPending();
        TypeaheadReset();
        g_state.filter.Clear();
        g_state.hover_row_1 = 0;
        g_state.crumb_hover_1 = 0;
        duetos::drivers::video::NotifyShow("files: ram view");
    }
}

void SwitchToDisk()
{
    if (g_state.mode != Mode::Fat32)
    {
        g_state.mode = Mode::Fat32;
        g_state.fat_selection = 0;
        g_state.fat_depth = 0;
        g_state.fat_hist_len = 0;
        g_state.fat_hist_pos = 0;
        ClearPending();
        TypeaheadReset();
        g_state.filter.Clear();
        g_state.hover_row_1 = 0;
        g_state.crumb_hover_1 = 0;
        RescanFat32();
        duetos::drivers::video::NotifyShow("files: disk view");
    }
}

void SwitchToTrash()
{
    if (g_state.mode != Mode::Trash)
    {
        g_state.mode = Mode::Trash;
        g_state.trash_selection = 0;
        ClearPending();
        TypeaheadReset();
        g_state.filter.Clear();
        g_state.hover_row_1 = 0;
        g_state.crumb_hover_1 = 0;
        RescanTrash();
        duetos::drivers::video::NotifyShow("files: trash view");
    }
}

// Show the main-drive view at its root, whatever view was up and
// wherever the drive view was left.
void EnterDriveRoot()
{
    g_state.mode = Mode::DuetFs;
    g_state.duet_selection = 0;
    g_state.duet_depth = 0;
    ClearPending();
    TypeaheadReset();
    g_state.filter.Clear();
    g_state.hover_row_1 = 0;
    g_state.crumb_hover_1 = 0;
    RescanDuetFs();
}

void SwitchToDrive()
{
    if (g_state.mode != Mode::DuetFs)
    {
        EnterDriveRoot();
        duetos::drivers::video::NotifyShow("files: main drive");
    }
}

// Enter folder `e` of the main-drive view: push it on the navigation
// stack and page it in. `e` may be a row of the entry cache; it is read
// before the cache is refilled. False for a file or a full stack.
bool DuetFsEnter(const duetos::fs::duetfs::DirEntry& e)
{
    if (e.kind != duetos::fs::duetfs::kKindDir || g_state.duet_depth >= kMaxDepth)
        return false;
    const u32 nl = e.name_len < 63 ? e.name_len : 63;
    g_state.duet_stack[g_state.duet_depth] = e.node_id;
    u32 k = 0;
    for (; k < nl; ++k)
        g_state.duet_names[g_state.duet_depth][k] = static_cast<char>(e.name[k]);
    g_state.duet_names[g_state.duet_depth][k] = '\0';
    ++g_state.duet_depth;
    g_state.duet_selection = 0;
    g_state.filter.Clear();
    RescanDuetFs();
    return true;
}

// ---- End mode-switch helpers ------------------------------------------

bool FilterIsFiltering()
{
    return g_state.filter.len != 0;
}

u32 RawModeCount()
{
    if (g_state.mode == Mode::Fat32)
        return g_state.fat_count;
    if (g_state.mode == Mode::Trash)
        return g_state.trash_count;
    if (g_state.mode == Mode::DuetFs)
        return g_state.duet_count;
    return CountChildren(RamfsCur());
}

const char* RawModeEntryName(u32 raw_idx, char (&scratch)[65])
{
    if (g_state.mode == Mode::Fat32)
        return (raw_idx < g_state.fat_count) ? g_state.fat_entries[raw_idx].name : nullptr;
    if (g_state.mode == Mode::Trash)
        return (raw_idx < g_state.trash_count) ? g_state.trash_entries[raw_idx].name : nullptr;
    if (g_state.mode == Mode::DuetFs)
    {
        if (raw_idx >= g_state.duet_count)
            return nullptr;
        const auto& e = g_state.duet_entries[raw_idx];
        const u32 nl = e.name_len < 64 ? e.name_len : 64;
        for (u32 k = 0; k < nl; ++k)
            scratch[k] = static_cast<char>(e.name[k]);
        scratch[nl] = '\0';
        return scratch;
    }
    const duetos::fs::RamfsNode* cur = RamfsCur();
    if (cur == nullptr)
        return nullptr;
    if (IsWritableRamfsDir(cur))
    {
        duetos::fs::RamfsDirEntrySnapshot snap[duetos::fs::kRamfsDynamicCap];
        u32 total = 0;
        if (!duetos::fs::RamfsSnapshotWritableDir(snap, duetos::fs::kRamfsDynamicCap, &total))
            return nullptr;
        if (raw_idx >= total)
            return nullptr;
        u32 k = 0;
        for (; k < 64 && snap[raw_idx].name[k] != '\0'; ++k)
            scratch[k] = snap[raw_idx].name[k];
        scratch[k] = '\0';
        return scratch;
    }
    if (cur->children == nullptr)
        return nullptr;
    const u32 total = CountChildren(cur);
    if (raw_idx >= total || cur->children[raw_idx] == nullptr)
        return nullptr;
    return cur->children[raw_idx]->name;
}

u32 FilteredModeCount()
{
    const u32 total = RawModeCount();
    if (!FilterIsFiltering())
        return total;
    u32 matches = 0;
    char scratch[65];
    for (u32 i = 0; i < total; ++i)
    {
        const char* nm = RawModeEntryName(i, scratch);
        if (ux::ContainsCi(nm, g_state.filter.buf))
            ++matches;
    }
    return matches;
}

u32 FilteredToRaw(u32 vis_idx)
{
    if (!FilterIsFiltering())
        return vis_idx;
    const u32 total = RawModeCount();
    u32 seen = 0;
    char scratch[65];
    for (u32 i = 0; i < total; ++i)
    {
        const char* nm = RawModeEntryName(i, scratch);
        if (ux::ContainsCi(nm, g_state.filter.buf))
        {
            if (seen == vis_idx)
                return i;
            ++seen;
        }
    }
    return total;
}

bool RawToFiltered(u32 raw_idx, u32* vis_out)
{
    const u32 total = RawModeCount();
    if (raw_idx >= total)
        return false;
    if (!FilterIsFiltering())
    {
        if (vis_out != nullptr)
            *vis_out = raw_idx;
        return true;
    }
    u32 seen = 0;
    char scratch[65];
    for (u32 i = 0; i < total; ++i)
    {
        const char* nm = RawModeEntryName(i, scratch);
        if (ux::ContainsCi(nm, g_state.filter.buf))
        {
            if (i == raw_idx)
            {
                if (vis_out != nullptr)
                    *vis_out = seen;
                return true;
            }
            ++seen;
        }
    }
    return false;
}

u32 ModeCount()
{
    return FilteredModeCount();
}

u32 ModeSelection()
{
    if (g_state.mode == Mode::Fat32)
        return g_state.fat_selection;
    if (g_state.mode == Mode::Trash)
        return g_state.trash_selection;
    if (g_state.mode == Mode::DuetFs)
        return g_state.duet_selection;
    return g_state.ramfs_selection;
}

void ModeSelectionSet(u32 v)
{
    if (g_state.mode == Mode::Fat32)
        g_state.fat_selection = v;
    else if (g_state.mode == Mode::Trash)
        g_state.trash_selection = v;
    else if (g_state.mode == Mode::DuetFs)
        g_state.duet_selection = v;
    else
        g_state.ramfs_selection = v;
}

// ---- Screen reader: speak the selected row ---------------------------
//
// Every input entry point (keys, characters, wheel, mouse, double-click)
// opens an A11ySelectionScope. When the outermost one closes, the selected
// row is reported to the narrator if its spoken line changed. A no-op while
// narrator output is off. All of it runs on the caller's thread under
// CompositorLock; the hook takes leaf spinlocks only and never blocks.

// Accessible id of the list inside the Files window.
constexpr u32 kFilesA11yWidgetList = 1u;
constinit a11y::SelectionAnnouncer g_a11y_selection{};

void AnnounceSelectionToNarrator()
{
    if (g_state.handle == duetos::drivers::video::kWindowInvalid)
        return;
    if (!duetos::i18n::UiNarratorOutputEnabled())
    {
        // Nothing was spoken, so the next enable starts from scratch.
        g_a11y_selection.Forget();
        return;
    }
    const u32 n = ModeCount();
    const u32 sel = ModeSelection();
    char scratch[65];
    const char* name = (sel < n) ? RawModeEntryName(FilteredToRaw(sel), scratch) : nullptr;
    char text[a11y::kSelectionTextCap];
    a11y::FormatSelectionAnnouncement(name, sel, n, text, static_cast<u32>(sizeof(text)));
    u32 depth = g_state.ramfs_depth;
    if (g_state.mode == Mode::Fat32)
        depth = g_state.fat_depth;
    else if (g_state.mode == Mode::DuetFs)
        depth = g_state.duet_depth;
    else if (g_state.mode == Mode::Trash)
        depth = 0;
    const u32 view = (static_cast<u32>(g_state.mode) << 8) | (depth & 0xFFu);
    if (!g_a11y_selection.ShouldSpeak(view, text))
        return;
    (void)duetos::i18n::UiNotifyWidgetValueChanged(duetos::drivers::video::WindowPublicHandle(g_state.handle),
                                                   kFilesA11yWidgetList, duetos::accessibility::A11yRole::ListItem,
                                                   "Files", text);
}

struct A11ySelectionScope
{
    A11ySelectionScope() { g_a11y_selection.Enter(); }
    ~A11ySelectionScope()
    {
        if (g_a11y_selection.Leave())
            AnnounceSelectionToNarrator();
    }
    A11ySelectionScope(const A11ySelectionScope&) = delete;
    A11ySelectionScope& operator=(const A11ySelectionScope&) = delete;
};

bool EndsWithCi(const char* name, const char* ext)
{
    auto up = [](char c) { return (c >= 'a' && c <= 'z') ? static_cast<char>(c - ('a' - 'A')) : c; };
    u32 nlen = 0;
    while (name[nlen] != '\0')
        ++nlen;
    u32 elen = 0;
    while (ext[elen] != '\0')
        ++elen;
    if (nlen < elen)
        return false;
    for (u32 i = 0; i < elen; ++i)
    {
        if (up(name[nlen - elen + i]) != up(ext[i]))
            return false;
    }
    return true;
}

void WriteU64Dec(char* dst, u32 cap, u64 v)
{
    if (cap < 2)
    {
        if (cap == 1)
            dst[0] = '\0';
        return;
    }
    char tmp[24];
    u32 n = 0;
    if (v == 0)
    {
        tmp[n++] = '0';
    }
    else
    {
        while (v > 0 && n < sizeof(tmp))
        {
            tmp[n++] = static_cast<char>('0' + (v % 10));
            v /= 10;
        }
    }
    if (n > cap - 1)
        n = cap - 1;
    for (u32 i = 0; i < n; ++i)
        dst[i] = tmp[n - 1 - i];
    dst[n] = '\0';
}

// Header line + item count, e.g. "DISK:/   (12 items)". Every
// commodity file manager shows the count; this is the one place
// all four views render it so the format stays consistent.
// `sort_by` (nullable) appends ", by <mode>" so the user can see
// the active sort order — only the FAT32 / Trash views sort, so
// ramfs / DuetFS pass nullptr.
void DrawListHeaderWithCount(u32 cx, u32 cy, u32 cw, const char* path, u32 count, u32 color,
                             const char* sort_by = nullptr)
{
    // Record the location for the breadcrumb bar, which paints after
    // the list and so sees this frame's path, not the last one's.
    // This is the only place all four views name their location, so
    // the bar reads it here rather than re-deriving four path walks.
    {
        u32 c = 0;
        for (; path != nullptr && path[c] != '\0' && c + 1 < sizeof(g_crumb_path); ++c)
            g_crumb_path[c] = path[c];
        g_crumb_path[c] = '\0';
    }

    char line[96];
    u32 o = 0;
    auto put = [&](const char* s)
    {
        for (u32 i = 0; s[i] != '\0' && o + 1 < sizeof(line); ++i)
            line[o++] = s[i];
    };
    put(path);
    put("   (");
    char num[24];
    WriteU64Dec(num, sizeof(num), count);
    put(num);
    if (FilterIsFiltering())
    {
        put("/");
        WriteU64Dec(num, sizeof(num), RawModeCount());
        put(num);
        put((count == 1) ? " match" : " matches");
    }
    else
    {
        put((count == 1) ? " item" : " items");
    }
    if (sort_by != nullptr)
    {
        put(", by ");
        put(sort_by);
    }
    put(")");
    line[o] = '\0';

    // Aurora: the header is a sticky band, not a coloured line — a
    // `--glass-3` wash with a hairline under it and muted uppercase
    // ink. The per-view `color` (green / orange) is spent only on the
    // flat palettes, which keep the historical single-line header.
    const auto p = Pal();
    if (p.aurora)
    {
        using duetos::drivers::video::ChromeTextRole;
        using duetos::drivers::video::app_widgets::AppTextCell;
        using duetos::drivers::video::app_widgets::AppTextCellRight;
        const u32 band_h = 2 + RowH();
        duetos::drivers::video::FramebufferFillRect(cx, cy, cw, band_h, p.wash);
        duetos::drivers::video::FramebufferFillRect(cx, cy + band_h - 1, cw, 1, p.line);
        // Two runs: the path + count breadcrumb on the left, and the
        // right-hand column labels flush over the columns they name.
        // Both read the same BuildCols table the rows do, so a label
        // can't sit over a different column than its values.
        // The path moved to the breadcrumb bar, so the header band
        // carries what the reference's does: the column labels and
        // nothing else. `line` still composes for the flat branch
        // below, which keeps its single path+count header.
        const FilesCols c = BuildCols(cx, cw);
        AppTextCell(ChromeTextRole::Caption, c.name_x, cy, band_h, "NAME", p.ink_3, p.wash);
        AppTextCellRight(ChromeTextRole::Caption, c.size_right, c.size_min, cy, band_h, "SIZE", p.ink_3, p.wash);
        AppTextCellRight(ChromeTextRole::Caption, c.date_right, c.date_min, cy, band_h, "MODIFIED", p.ink_3, p.wash);
        return;
    }
    duetos::drivers::video::FramebufferDrawString(cx + 4, cy + 2, line, color, kBg);
}

// Format a FAT mtime_date word (bytes 24-25 of the SFN record) into
// "YYYY-MM-DD\0" (11 bytes). date==0 means no date available.
// FAT date: bits 15-9 = year offset from 1980, 8-5 = month (1-12), 4-0 = day (1-31).
void FormatFatDate(u16 date, char* out)
{
    if (date == 0)
    {
        out[0] = '\0';
        return;
    }
    const u32 year = ((date >> 9) & 0x7F) + 1980;
    const u32 month = (date >> 5) & 0x0F;
    const u32 day = date & 0x1F;
    // YYYY-MM-DD
    auto put2 = [](char* p, u32 v)
    {
        p[0] = static_cast<char>('0' + v / 10);
        p[1] = static_cast<char>('0' + v % 10);
    };
    // year (4 digits)
    out[0] = static_cast<char>('0' + year / 1000);
    out[1] = static_cast<char>('0' + (year / 100) % 10);
    out[2] = static_cast<char>('0' + (year / 10) % 10);
    out[3] = static_cast<char>('0' + year % 10);
    out[4] = '-';
    put2(out + 5, month);
    out[7] = '-';
    put2(out + 8, day);
    out[10] = '\0';
}

// Generic row painter — takes the type tag, name, size, and optional FAT
// date word. `mtime_date==0` suppresses the date column. `row_index` is
// the row's position in the visible list, used only for the zebra
// stripe. The per-mode draw paths assemble these from their entry
// types; non-FAT modes pass 0 for the date.
void DrawRowGeneric(u32 x, u32 y, u32 w, u32 row_index, bool is_dir, const char* name, u64 size_bytes, bool selected,
                    u16 mtime_date = 0, const duetos::u8* resident_bytes = nullptr, u64 resident_len = 0,
                    bool hovered = false)
{
    using duetos::drivers::video::BlendOver;
    using duetos::drivers::video::FramebufferDrawString;
    using duetos::drivers::video::FramebufferFillRect;
    const auto p = Pal();
    const u32 row_h = RowH();

    // Aurora rows are quiet: the body fill with a `--glass-3` zebra
    // stripe, selection carried by an accent tint plus a 2-px accent
    // rail rather than by a high-chroma fill. Flat palettes keep the
    // historical olive selection bar.
    u32 fg = selected ? kInkSel : kInkFg;
    u32 bg = selected ? kSelBg : kBg;
    u32 dim = selected ? kInkSel : kInkDim;
    if (p.aurora)
    {
        const u32 base = (row_index & 1u) ? p.wash : p.body;
        bg = selected ? p.sel : (hovered ? BlendOver(base, p.accent, 20U) : base);
        fg = p.ink;
        dim = p.ink_3;
    }
    FramebufferFillRect(x, y, w, row_h, bg);
    if (p.aurora && selected)
        FramebufferFillRect(x, y, 2, row_h, p.accent);

    if (p.aurora)
    {
        // Aurora: proportional content in a measured column table.
        // Directories take the native accent for their dot, files the
        // muted ink; the ABI chip is the only other colour spent.
        using duetos::drivers::video::ChromeTextRole;
        using duetos::drivers::video::app_widgets::AppPillDraw;
        using duetos::drivers::video::app_widgets::AppRowIconDraw;
        using duetos::drivers::video::app_widgets::AppRowIconWidth;
        using duetos::drivers::video::app_widgets::AppTextCell;
        using duetos::drivers::video::app_widgets::AppTextCellRight;
        using duetos::drivers::video::app_widgets::AppTextFit;

        const FilesCols c = BuildCols(x, w);
        // Rounded-square type tile, per the reference's file rows. The
        // glyph is read from the same signature the ABI badge is read
        // from — never from the extension, which is a guess. A file
        // whose bytes aren't resident gets an empty tile rather than an
        // invented letter.
        const char* badge = is_dir ? nullptr : ResidentAbiBadge(resident_bytes, resident_len);
        const bool pe = badge != nullptr && badge[0] == 'W';
        char tile_glyph = '\0';
        if (is_dir)
            tile_glyph = 'D';
        else if (badge != nullptr)
            tile_glyph = pe ? 'P' : 'E';
        const u32 tile_ink = is_dir ? p.accent : (pe ? p.accent_peer : (badge != nullptr ? p.accent : p.ink_3));
        AppRowIconDraw(c.name_x, y, row_h, tile_glyph, tile_ink, bg);

        char fitted[48];
        const char* dn = (name != nullptr && name[0] != '\0') ? name : "(root)";
        AppTextFit(ChromeTextRole::Body, dn, fitted, sizeof(fitted), c.name_w);
        AppTextCell(ChromeTextRole::Body, c.name_x + AppRowIconWidth(), y, row_h, fitted, fg, bg);

        if (c.abi_w != 0)
        {
            AppPillDraw(c.abi_x, y, row_h, badge, pe ? p.accent_peer : p.accent, bg);
        }

        if (!is_dir)
        {
            // "4 KB" / "1.4 MB" — the reference's shape. The raw byte
            // count stays on the flat-palette branch below.
            char sizetext[16];
            duetos::drivers::video::app_widgets::AppFormatSize(size_bytes, sizetext, sizeof(sizetext));
            AppTextCellRight(ChromeTextRole::Body, c.size_right, c.size_min, y, row_h, sizetext, dim, bg);
        }
        if (mtime_date != 0)
        {
            char date_str[12];
            FormatFatDate(mtime_date, date_str);
            AppTextCellRight(ChromeTextRole::Body, c.date_right, c.date_min, y, row_h, date_str, dim, bg);
        }
        return;
    }

    const u32 text_y = y + (row_h - 8) / 2;
    // Flat-palette path: the historical fixed-cell row, unchanged.
    const u32 tag_fg = fg;
    const char* tag = is_dir ? "[D] " : "[F] ";
    FramebufferDrawString(x + 4, text_y, tag, tag_fg, bg);
    const char* dn = (name != nullptr && name[0] != '\0') ? name : "(root)";
    FramebufferDrawString(x + 4 + 4 * kGlyphW, text_y, dn, fg, bg);

    // Right-aligned columns: modified date (if available) then size (if file).
    // Layout: right edge → [size] ← [space] ← [date] ← ...
    // Date column is 10 chars ("YYYY-MM-DD") + 1 space = 11 glyphs wide.
    const u32 right = x + w - 4;
    u32 right_cursor = right;

    if (!is_dir)
    {
        char num[24];
        WriteU64Dec(num, sizeof(num), size_bytes);
        u32 len = 0;
        while (num[len] != '\0')
            ++len;
        const u32 bytes_label_len = 6; // " BYTES"
        const u32 size_col_w = (len + bytes_label_len) * kGlyphW;
        if (right_cursor > size_col_w + 8)
        {
            const u32 nx = right_cursor - size_col_w;
            FramebufferDrawString(nx, text_y, num, fg, bg);
            FramebufferDrawString(nx + len * kGlyphW, text_y, " BYTES", dim, bg);
            right_cursor = nx - kGlyphW; // one-glyph gap before next column
        }
    }

    // Date column (10 chars + separator space).
    if (mtime_date != 0)
    {
        char date_str[12];
        FormatFatDate(mtime_date, date_str);
        const u32 date_col_w = 10 * kGlyphW;
        if (right_cursor > date_col_w + 4)
        {
            const u32 dx = right_cursor - date_col_w;
            FramebufferDrawString(dx, text_y, date_str, dim, bg);
        }
    }
}

void DrawRamfs(u32 cx, u32 cy, u32 cw, u32 ch)
{
    const u32 row_h = RowH();
    using duetos::drivers::video::FramebufferDrawString;
    using duetos::drivers::video::FramebufferFillRect;
    FramebufferFillRect(cx, cy, cw, ch, ListBg());
    const duetos::fs::RamfsNode* cur = RamfsCur();
    if (cur == nullptr)
    {
        FramebufferDrawString(cx + 4, cy + 4, "(no root)", ListDim(), ListBg());
        return;
    }

    char header[64];
    u32 h_off = 0;
    const char* prefix = "RAM:/";
    for (u32 i = 0; prefix[i] != '\0' && h_off + 1 < sizeof(header); ++i)
        header[h_off++] = prefix[i];
    if (g_state.ramfs_depth > 1)
    {
        for (u32 i = 1; i < g_state.ramfs_depth; ++i)
        {
            const char* nm = g_state.ramfs_stack[i]->name;
            if (nm == nullptr)
                continue;
            for (u32 j = 0; nm[j] != '\0' && h_off + 1 < sizeof(header); ++j)
                header[h_off++] = nm[j];
            if (h_off + 1 < sizeof(header))
                header[h_off++] = '/';
        }
    }
    header[h_off] = '\0';
    const bool writable = IsWritableRamfsDir(cur);
    duetos::fs::RamfsDirEntrySnapshot snap[duetos::fs::kRamfsDynamicCap];
    u32 snap_n = 0;
    u32 snap_vis_map[duetos::fs::kRamfsDynamicCap];
    u32 n = 0;
    if (writable)
    {
        if (duetos::fs::RamfsSnapshotWritableDir(snap, duetos::fs::kRamfsDynamicCap, &snap_n))
        {
            const bool filtering = FilterIsFiltering();
            for (u32 k = 0; k < snap_n; ++k)
            {
                if (!filtering || ux::ContainsCi(snap[k].name, g_state.filter.buf))
                    snap_vis_map[n++] = k;
            }
        }
    }
    else
    {
        n = ModeCount();
    }
    DrawListHeaderWithCount(cx, cy, cw, header, n, 0x0080F088);

    if (n == 0 && FilterIsFiltering())
    {
        FramebufferDrawString(cx + 4, cy + 2 + row_h + 4, "(no matching entries - Esc to clear)", ListDim(), ListBg());
        return;
    }

    const ListGeom geom = ListGeomFor(cy, ch);
    const u32 list_top = geom.top;
    const u32 max_rows = geom.max_rows;
    const u32 sel = ux::ClampSelection(g_state.ramfs_selection, n);
    g_state.ramfs_selection = sel;
    const u32 first = ListFirstVisible(n, sel, max_rows);
    for (u32 i = 0; i < max_rows && first + i < n; ++i)
    {
        const u32 idx = first + i;
        const bool hovered = (idx + 1U == g_state.hover_row_1);
        if (writable)
        {
            const auto& entry = snap[snap_vis_map[idx]];
            DrawRowGeneric(cx, list_top + i * row_h, cw, i, entry.is_dir, entry.name,
                           entry.is_dir ? 0 : entry.file_size, idx == sel, 0, nullptr, 0, hovered);
            continue;
        }
        const u32 raw_idx = FilteredToRaw(idx);
        const duetos::fs::RamfsNode* child = (cur->children != nullptr) ? cur->children[raw_idx] : nullptr;
        if (child == nullptr)
            break;
        const bool is_dir = (child->type == duetos::fs::RamfsNodeType::kDir);
        // ramfs payloads are already resident, so the ABI badge can be
        // read off the image header instead of guessed from the name.
        DrawRowGeneric(cx, list_top + i * row_h, cw, i, is_dir, child->name, is_dir ? 0 : child->file_size, idx == sel,
                       0, is_dir ? nullptr : child->file_bytes, is_dir ? 0 : child->file_size, hovered);
    }
    // Footer hint line moved to the AppLabel painted by DrawFn —
    // RefreshFooterText composes the per-mode text + pending-prompt
    // overlay into g_footer_text before PaintAll fires.
}

void DrawFat32(u32 cx, u32 cy, u32 cw, u32 ch)
{
    const u32 row_h = RowH();
    using duetos::drivers::video::FramebufferDrawString;
    using duetos::drivers::video::FramebufferFillRect;
    FramebufferFillRect(cx, cy, cw, ch, ListBg());

    char header[80];
    Fat32BuildPathHeader(header, sizeof(header));
    const u32 n = ModeCount();
    DrawListHeaderWithCount(cx, cy, cw, header, n, 0x0080F088, SortModeName(g_state.sort));

    if (g_state.fat_count == 0)
    {
        FramebufferDrawString(cx + 4, cy + 2 + row_h + 4, "(no FAT32 volume mounted)", ListDim(), ListBg());
        // Footer hint -> AppLabel (RefreshFooterText / DrawFn).
        return;
    }
    if (n == 0)
    {
        FramebufferDrawString(cx + 4, cy + 2 + row_h + 4, "(no matching entries - Esc to clear)", ListDim(), ListBg());
        return;
    }

    const ListGeom geom = ListGeomFor(cy, ch);
    const u32 list_top = geom.top;
    const u32 max_rows = geom.max_rows;
    const u32 sel = ux::ClampSelection(g_state.fat_selection, n);
    g_state.fat_selection = sel;
    const u32 first = ListFirstVisible(n, sel, max_rows);
    const u32 list_w =
        (cw > duetos::drivers::video::kScrollbarWidth + 2) ? cw - duetos::drivers::video::kScrollbarWidth - 2 : cw;
    for (u32 i = 0; i < max_rows && first + i < n; ++i)
    {
        const u32 idx = first + i;
        const u32 raw_idx = FilteredToRaw(idx);
        const auto& e = g_state.fat_entries[raw_idx];
        const bool is_dir = (e.attributes & 0x10) != 0;
        const bool hovered = (idx + 1U == g_state.hover_row_1);
        DrawRowGeneric(cx, list_top + i * row_h, list_w, i, is_dir, e.name, e.size_bytes, idx == sel, e.mtime_date,
                       nullptr, 0, hovered);
    }
    // Scrollbar at the right edge of the row area.
    if (max_rows > 0 && cw > duetos::drivers::video::kScrollbarWidth)
    {
        const duetos::u32 sb_x = cx + cw - duetos::drivers::video::kScrollbarWidth;
        const duetos::u32 sb_y = list_top;
        const duetos::u32 sb_w = duetos::drivers::video::kScrollbarWidth;
        const duetos::u32 sb_h = max_rows * row_h;
        duetos::drivers::video::ScrollbarPaint(sb_x, sb_y, sb_w, sb_h, {n, max_rows, first});
        // Register the bar with the kernel so the mouse loop
        // can hit-test against it for click-on-track and
        // drag-the-thumb without re-deriving the geometry.
        duetos::drivers::video::WindowScrollbarSurface s{};
        s.present = true;
        s.x = sb_x;
        s.y = sb_y;
        s.w = sb_w;
        s.h = sb_h;
        s.total = n;
        s.visible = max_rows;
        s.first = first;
        duetos::drivers::video::WindowSetScrollbar(g_state.handle, s);
    }
    else
    {
        duetos::drivers::video::WindowScrollbarSurface s{};
        s.present = false;
        duetos::drivers::video::WindowSetScrollbar(g_state.handle, s);
    }
    // Footer hint + delete-to-trash prompt overlay moved to the
    // AppLabel painted by DrawFn — RefreshFooterText composes the
    // per-mode text and the pending-prompt body into a single
    // string before PaintAll fires.
}

void DrawTrash(u32 cx, u32 cy, u32 cw, u32 ch)
{
    const u32 row_h = RowH();
    using duetos::drivers::video::FramebufferDrawString;
    using duetos::drivers::video::FramebufferFillRect;
    FramebufferFillRect(cx, cy, cw, ch, ListBg());
    const u32 n = ModeCount();
    DrawListHeaderWithCount(cx, cy, cw, "TRASH:/", n, 0x00FFA060, SortModeName(g_state.sort));

    if (g_state.trash_count == 0)
    {
        FramebufferDrawString(cx + 4, cy + 2 + row_h + 4, "(trash is empty)", ListDim(), ListBg());
        // Footer hint -> AppLabel (RefreshFooterText / DrawFn).
        return;
    }
    if (n == 0)
    {
        FramebufferDrawString(cx + 4, cy + 2 + row_h + 4, "(no matching entries - Esc to clear)", ListDim(), ListBg());
        return;
    }

    const ListGeom geom = ListGeomFor(cy, ch);
    const u32 list_top = geom.top;
    const u32 max_rows = geom.max_rows;
    const u32 sel = ux::ClampSelection(g_state.trash_selection, n);
    g_state.trash_selection = sel;
    const u32 first = ListFirstVisible(n, sel, max_rows);
    for (u32 i = 0; i < max_rows && first + i < n; ++i)
    {
        const u32 idx = first + i;
        const u32 raw_idx = FilteredToRaw(idx);
        const auto& e = g_state.trash_entries[raw_idx];
        const bool hovered = (idx + 1U == g_state.hover_row_1);
        DrawRowGeneric(cx, list_top + i * row_h, cw, i, false, e.name, e.size_bytes, idx == sel, 0, nullptr, 0,
                       hovered);
    }

    // Footer hint + pending-prompt overlays moved to the AppLabel
    // painted by DrawFn — RefreshFooterText composes the per-mode
    // text and the active pending prompt (perm-delete / empty)
    // into a single string before PaintAll fires.
}

void DrawDuetFs(u32 cx, u32 cy, u32 cw, u32 ch)
{
    const u32 row_h = RowH();
    using duetos::drivers::video::FramebufferDrawString;
    using duetos::drivers::video::FramebufferFillRect;
    FramebufferFillRect(cx, cy, cw, ch, ListBg());

    // Header breadcrumb: "DRIVE:/a/b/" from the name stack.
    char header[80];
    u32 h = 0;
    const char* prefix = "DRIVE:/";
    for (u32 i = 0; prefix[i] != '\0' && h + 1 < sizeof(header); ++i)
        header[h++] = prefix[i];
    for (u32 d = 1; d < g_state.duet_depth && h + 1 < sizeof(header); ++d)
    {
        for (u32 i = 0; g_state.duet_names[d][i] != '\0' && h + 1 < sizeof(header); ++i)
            header[h++] = g_state.duet_names[d][i];
        if (h + 1 < sizeof(header))
            header[h++] = '/';
    }
    header[h] = '\0';
    const u32 n = ModeCount();
    DrawListHeaderWithCount(cx, cy, cw, header, n, 0x0080F088);

    if (g_state.duet_count == 0)
    {
        FramebufferDrawString(cx + 4, cy + 2 + row_h + 4, "(empty directory)", ListDim(), ListBg());
        // Footer hint -> AppLabel (RefreshFooterText / DrawFn).
        return;
    }
    if (n == 0)
    {
        FramebufferDrawString(cx + 4, cy + 2 + row_h + 4, "(no matching entries - Esc to clear)", ListDim(), ListBg());
        return;
    }

    const ListGeom geom = ListGeomFor(cy, ch);
    const u32 list_top = geom.top;
    const u32 max_rows = geom.max_rows;
    const u32 sel = ux::ClampSelection(g_state.duet_selection, n);
    g_state.duet_selection = sel;
    const u32 first = ListFirstVisible(n, sel, max_rows);
    const u32 list_w =
        (cw > duetos::drivers::video::kScrollbarWidth + 2) ? cw - duetos::drivers::video::kScrollbarWidth - 2 : cw;
    for (u32 i = 0; i < max_rows && first + i < n; ++i)
    {
        const u32 idx = first + i;
        const u32 raw_idx = FilteredToRaw(idx);
        const auto& e = g_state.duet_entries[raw_idx];
        const bool is_dir = e.kind == duetos::fs::duetfs::kKindDir;
        char nm[65];
        const u32 nl = e.name_len < 64 ? e.name_len : 64;
        for (u32 k = 0; k < nl; ++k)
            nm[k] = static_cast<char>(e.name[k]);
        nm[nl] = '\0';
        const bool hovered = (idx + 1U == g_state.hover_row_1);
        DrawRowGeneric(cx, list_top + i * row_h, list_w, i, is_dir, nm, e.size_bytes, idx == sel, 0, nullptr, 0,
                       hovered);
    }
    if (max_rows > 0 && cw > duetos::drivers::video::kScrollbarWidth)
    {
        const duetos::u32 sb_x = cx + cw - duetos::drivers::video::kScrollbarWidth;
        const duetos::u32 sb_y = list_top;
        const duetos::u32 sb_w = duetos::drivers::video::kScrollbarWidth;
        const duetos::u32 sb_h = max_rows * row_h;
        duetos::drivers::video::ScrollbarPaint(sb_x, sb_y, sb_w, sb_h, {n, max_rows, first});
        duetos::drivers::video::WindowScrollbarSurface s{};
        s.present = true;
        s.x = sb_x;
        s.y = sb_y;
        s.w = sb_w;
        s.h = sb_h;
        s.total = n;
        s.visible = max_rows;
        s.first = first;
        duetos::drivers::video::WindowSetScrollbar(g_state.handle, s);
    }
    else
    {
        duetos::drivers::video::WindowScrollbarSurface s{};
        s.present = false;
        duetos::drivers::video::WindowSetScrollbar(g_state.handle, s);
    }
    // Footer hint -> AppLabel (RefreshFooterText / DrawFn).
}

// Append `s` (NUL-terminated) onto `dst` at offset `*o`, capped
// at `cap - 1` bytes. Stops early if either runs out. Helper for
// the footer-text formatter. Mirrors the Notes status-text shape.
void FooterAppend(char* dst, u32 cap, u32* o, const char* s)
{
    while (*s != '\0' && *o + 1 < cap)
    {
        dst[(*o)++] = *s++;
    }
}

// Re-compose g_footer_text from mode + pending state. Called from
// DrawFn before PaintAll so the AppLabel sees the current frame's
// text. Three layers:
//   1. Pending prompt has priority (TO TRASH / PERM-DELETE / EMPTY).
//   2. Otherwise per-mode hint string (mirrors the legacy per-mode
//      inline footer strings).
//   3. Empty / no-volume modes get a short fallback hint.
void RefreshFooterText()
{
    u32 o = 0;
    g_footer_text[0] = '\0';
    // Pending prompts take priority.
    if (g_state.pending == Pending::DeleteToTrash && g_state.pending_idx < g_state.fat_count)
    {
        // A folder is not trashed: it and everything in it are deleted for
        // good, so the prompt says so before the Y.
        const bool pending_dir = (g_state.fat_entries[g_state.pending_idx].attributes & 0x10) != 0;
        FooterAppend(g_footer_text, sizeof(g_footer_text), &o,
                     pending_dir ? "PERM-DELETE FOLDER+CONTENTS: " : "TO TRASH: ");
        FooterAppend(g_footer_text, sizeof(g_footer_text), &o, g_state.fat_entries[g_state.pending_idx].name);
        FooterAppend(g_footer_text, sizeof(g_footer_text), &o, " ? Y:CONFIRM ANY:CANCEL");
    }
    else if (g_state.pending == Pending::PermDeleteFromTrash && g_state.pending_idx < g_state.trash_count)
    {
        FooterAppend(g_footer_text, sizeof(g_footer_text), &o, "PERM-DELETE ");
        FooterAppend(g_footer_text, sizeof(g_footer_text), &o, g_state.trash_entries[g_state.pending_idx].name);
        FooterAppend(g_footer_text, sizeof(g_footer_text), &o, " ? Y:CONFIRM ANY:CANCEL");
    }
    else if (g_state.pending == Pending::EmptyTrash)
    {
        FooterAppend(g_footer_text, sizeof(g_footer_text), &o, "EMPTY ALL? Y:CONFIRM ANY:CANCEL");
    }
    else if (g_state.pending == Pending::DeleteRamfs && g_state.pending_ramfs_name[0] != '\0')
    {
        FooterAppend(g_footer_text, sizeof(g_footer_text), &o, "DELETE RAMFS: ");
        FooterAppend(g_footer_text, sizeof(g_footer_text), &o, g_state.pending_ramfs_name);
        FooterAppend(g_footer_text, sizeof(g_footer_text), &o, " ? Y:CONFIRM ANY:CANCEL");
    }
    else if (g_state.filter.focused || FilterIsFiltering())
    {
        FooterAppend(g_footer_text, sizeof(g_footer_text), &o, "FILTER \"");
        FooterAppend(g_footer_text, sizeof(g_footer_text), &o, g_state.filter.buf);
        FooterAppend(g_footer_text, sizeof(g_footer_text), &o, "\" (");
        char num[16];
        WriteU64Dec(num, sizeof(num), ModeCount());
        FooterAppend(g_footer_text, sizeof(g_footer_text), &o, num);
        FooterAppend(g_footer_text, sizeof(g_footer_text), &o, "/");
        WriteU64Dec(num, sizeof(num), RawModeCount());
        FooterAppend(g_footer_text, sizeof(g_footer_text), &o, num);
        FooterAppend(g_footer_text, sizeof(g_footer_text), &o, ")  ESC:CLEAR  ENTER:OPEN");
    }
    else
    {
        // Per-mode hint. Shows keyboard shortcuts still available
        // (navigation, Enter, Backspace, '/' live filter); view switches
        // use the toolbar buttons. Letters / digits do type-ahead;
        // Del = delete/trash; F5 = empty trash.
        const char* hint = IsWritableRamfsDir(RamfsCur()) ? "ENTER:OPEN DEL:DELETE BKSP:BACK  /:FILTER"
                                                          : "UP/DN ENTER:OPEN BKSP:BACK  /:FILTER  TYPE:JUMP";
        if (g_state.mode == Mode::Fat32)
        {
            if (g_state.fat_count == 0)
                hint = "TOOLBAR:VIEW  /:FILTER  TYPE:JUMP";
            else if (g_state.fat_depth > 0)
                hint = "ENTER:OPEN F2:RENAME DEL:TRASH []:HIST /:FILTER";
            else
                hint = "ENTER:OPEN F2:RENAME DEL:TRASH []:HIST /:FILTER";
        }
        else if (g_state.mode == Mode::Trash)
        {
            hint = (g_state.trash_count == 0) ? "TOOLBAR:VIEW" : "F4:RESTORE  DEL:PERM-DEL  F5:EMPTY  /:FILTER";
        }
        else if (g_state.mode == Mode::DuetFs)
        {
            hint = (g_state.duet_count == 0) ? "BKSP:BACK  /:FILTER" : "ENTER:OPEN BKSP:BACK  /:FILTER";
        }
        FooterAppend(g_footer_text, sizeof(g_footer_text), &o, hint);
    }
    if (o < sizeof(g_footer_text))
        g_footer_text[o] = '\0';
    else
        g_footer_text[sizeof(g_footer_text) - 1] = '\0';
}

// Paint the quick-access rail's ground, its section captions and the
// DEVICES list. The four navigation rows themselves are the toolbar's
// own AppButtons, rebound into the rail by RebindFilesBounds and
// painted by g_files.PaintAll — this only paints what sits around
// them.
//
// DEVICES reports what is actually mounted: the FAT32 volume's own
// BPB label + size when one is mounted, and the ramfs. Nothing is
// listed that the kernel cannot name.
void DrawSideRail(u32 x, u32 y, u32 w, u32 h, const duetos::drivers::video::app_widgets::AppPalette& p)
{
    using duetos::drivers::video::ChromeTextRole;
    using duetos::drivers::video::FramebufferFillRect;
    using duetos::drivers::video::app_widgets::AppTextCell;
    if (w == 0 || h == 0)
        return;

    FramebufferFillRect(x, y, w, h, p.recess);
    FramebufferFillRect(x + w - 1, y, 1, h, p.line);

    AppTextCell(ChromeTextRole::Caption, x + kRailPad, y, kRailCapH, "QUICK ACCESS", p.ink_3, p.recess);

    const u32 dev_y = y + RailRowY(kFilesModeBtnCount) + 6;
    if (dev_y + kRailCapH >= y + h)
        return;
    AppTextCell(ChromeTextRole::Caption, x + kRailPad, dev_y, kRailCapH, "DEVICES", p.ink_3, p.recess);

    u32 row_y = dev_y + kRailCapH;
    auto put_device = [&](const char* text)
    {
        if (row_y + kRailCapH >= y + h)
            return;
        AppTextCell(ChromeTextRole::Caption, x + kRailPad, row_y, kRailCapH, text, p.ink_2, p.recess);
        row_y += kRailCapH;
    };

    const auto* vol = duetos::fs::fat32::Fat32Volume(0);
    if (vol != nullptr)
    {
        // "<LABEL> NNN MiB" from the volume's own BPB — never a
        // placeholder. A volume with a blank BS_VolLab prints just
        // the size.
        char line[32];
        u32 o = 0;
        for (u32 i = 0; i < sizeof(vol->volume_label) && vol->volume_label[i] != '\0' && o + 1 < sizeof(line); ++i)
        {
            if (vol->volume_label[i] != ' ')
                line[o++] = vol->volume_label[i];
        }
        if (o + 1 < sizeof(line))
            line[o++] = ' ';
        char num[16];
        const u64 mib = (static_cast<u64>(vol->total_sectors) * vol->bytes_per_sector) / (1024ull * 1024ull);
        WriteU64Dec(num, sizeof(num), mib);
        for (u32 i = 0; num[i] != '\0' && o + 1 < sizeof(line); ++i)
            line[o++] = num[i];
        const char* unit = " MiB";
        for (u32 i = 0; unit[i] != '\0' && o + 1 < sizeof(line); ++i)
            line[o++] = unit[i];
        line[o] = '\0';
        put_device(line);
    }
    put_device("ramfs");
}

// Breadcrumb bar, phase 1: the band and the two field grounds. Runs
// BEFORE the widget group paints so the back / forward buttons land on
// the band rather than being erased by it.
void DrawCrumbGround(u32 cx, u32 cy, u32 cw, const duetos::drivers::video::app_widgets::AppPalette& p)
{
    using duetos::drivers::video::FramebufferFillRect;
    using duetos::drivers::video::FramebufferFillRoundRect;
    const CrumbGeom g = CrumbGeomFor(cx, cy, cw);
    FramebufferFillRect(cx, cy + kHdrToolbarH, cw, kCrumbBarH, p.body);
    if (g.path.w != 0)
        FramebufferFillRoundRect(g.path.x, g.path.y, g.path.w, g.path.h, 6, p.recess);
    if (g.search.w != 0)
    {
        if (g_state.filter.focused)
        {
            FramebufferFillRoundRect(g.search.x, g.search.y, g.search.w, g.search.h, 6, p.accent);
            if (g.search.w > 2 && g.search.h > 2)
                FramebufferFillRoundRect(g.search.x + 1, g.search.y + 1, g.search.w - 2, g.search.h - 2, 5, p.recess);
        }
        else
        {
            FramebufferFillRoundRect(g.search.x, g.search.y, g.search.w, g.search.h, 6, p.recess);
        }
    }
}

void BuildModeBreadcrumbPath(char* out, u32 cap)
{
    if (out == nullptr || cap == 0)
        return;
    out[0] = '\0';
    if (g_state.mode == Mode::Fat32)
    {
        Fat32BuildPathHeader(out, cap);
        return;
    }
    if (g_state.mode == Mode::Trash)
    {
        u32 o = 0;
        ux::AppendLiteral(out, cap, &o, "TRASH:/");
        return;
    }
    if (g_state.mode == Mode::DuetFs)
    {
        u32 o = 0;
        ux::AppendLiteral(out, cap, &o, "DRIVE:/");
        for (u32 d = 1; d < g_state.duet_depth; ++d)
        {
            ux::AppendLiteral(out, cap, &o, g_state.duet_names[d]);
            ux::AppendLiteral(out, cap, &o, "/");
        }
        return;
    }
    u32 o = 0;
    ux::AppendLiteral(out, cap, &o, "RAM:/");
    for (u32 i = 1; i < g_state.ramfs_depth; ++i)
    {
        const char* nm = g_state.ramfs_stack[i] ? g_state.ramfs_stack[i]->name : nullptr;
        if (nm != nullptr && nm[0] != '\0')
        {
            ux::AppendLiteral(out, cap, &o, nm);
            ux::AppendLiteral(out, cap, &o, "/");
        }
    }
}

bool ComputeCrumbSegmentRects(const CrumbGeom& g, const char* path_str)
{
    using duetos::drivers::video::ChromeTextMeasure;
    using duetos::drivers::video::ChromeTextRole;
    using duetos::drivers::video::ChromeTextWeight;

    g_state.crumb_seg_count = 0;
    if (g.path.w <= 2U * kCrumbPad || path_str == nullptr || path_str[0] == '\0')
        return false;

    const u32 seg_n = ux::ParseCrumbSegments(path_str, g_state.crumb_segs, ux::kCrumbMaxSegments);
    if (seg_n == 0)
        return false;

    const u32 right_limit = g.path.x + g.path.w - kCrumbPad;
    const u32 slash_w = ChromeTextMeasure(ChromeTextRole::Body, "/", ChromeTextWeight::Regular);
    u32 x = g.path.x + kCrumbPad;
    for (u32 i = 0; i < seg_n; ++i)
    {
        if (i >= 2U)
            x += slash_w;
        char seg_buf[64];
        u32 n = g_state.crumb_segs[i].len;
        if (n >= sizeof(seg_buf))
            n = sizeof(seg_buf) - 1U;
        for (u32 k = 0; k < n; ++k)
            seg_buf[k] = path_str[g_state.crumb_segs[i].start + k];
        seg_buf[n] = '\0';
        const ChromeTextWeight weight = (i + 1U == seg_n) ? ChromeTextWeight::Bold : ChromeTextWeight::Regular;
        const u32 seg_w = ChromeTextMeasure(ChromeTextRole::Body, seg_buf, weight);
        if (x + seg_w > right_limit)
        {
            for (u32 j = 0; j < seg_n; ++j)
                g_state.crumb_segs[j].clickable = false;
            g_state.crumb_seg_count = 0;
            return false;
        }
        g_state.crumb_segs[i].x0 = x;
        g_state.crumb_segs[i].x1 = x + seg_w;
        x += seg_w;
    }
    g_state.crumb_seg_count = seg_n;
    return true;
}

bool NavigateToCrumbDepth(u32 target_depth)
{
    TypeaheadReset();
    ClearPending();
    g_state.hover_row_1 = 0;
    g_state.crumb_hover_1 = 0;

    if (g_state.mode == Mode::Fat32)
    {
        if (target_depth >= g_state.fat_depth)
            return false;
        while (g_state.fat_depth > target_depth)
        {
            if (!Fat32AscendToParent())
                break;
        }
        g_state.filter.Clear();
        RescanFat32();
        return true;
    }
    if (g_state.mode == Mode::Ramfs)
    {
        const u32 want_depth = target_depth + 1U;
        if (want_depth >= g_state.ramfs_depth || want_depth == 0)
            return false;
        g_state.ramfs_depth = want_depth;
        g_state.ramfs_selection = 0;
        g_state.filter.Clear();
        return true;
    }
    if (g_state.mode == Mode::DuetFs)
    {
        const u32 want_depth = target_depth + 1U;
        if (want_depth >= g_state.duet_depth || want_depth == 0)
            return false;
        g_state.duet_depth = want_depth;
        g_state.duet_selection = 0;
        g_state.filter.Clear();
        RescanDuetFs();
        return true;
    }
    return false;
}

// Breadcrumb bar, phase 2: the text. Runs AFTER the per-mode list
// paint, because that is what fills g_crumb_path for this frame.
void DrawCrumbText(u32 cx, u32 cy, u32 cw, const duetos::drivers::video::app_widgets::AppPalette& p)
{
    using duetos::drivers::video::ChromeTextMeasure;
    using duetos::drivers::video::ChromeTextRole;
    using duetos::drivers::video::ChromeTextWeight;
    using duetos::drivers::video::FramebufferFillRoundRect;
    using duetos::drivers::video::app_widgets::AppTextCell;
    using duetos::drivers::video::app_widgets::AppTextCellRight;
    using duetos::drivers::video::app_widgets::AppTextFit;
    const CrumbGeom g = CrumbGeomFor(cx, cy, cw);

    if (g.path.w != 0)
    {
        if (ComputeCrumbSegmentRects(g, g_crumb_path))
        {
            const u32 slash_w = ChromeTextMeasure(ChromeTextRole::Body, "/", ChromeTextWeight::Regular);
            for (u32 i = 0; i < g_state.crumb_seg_count; ++i)
            {
                const auto& seg = g_state.crumb_segs[i];
                if (i >= 2U)
                {
                    const u32 sx = (seg.x0 > slash_w) ? (seg.x0 - slash_w) : seg.x0;
                    AppTextCell(ChromeTextRole::Body, sx, g.path.y, g.path.h, "/", p.ink_3, p.recess,
                                ChromeTextWeight::Regular);
                }
                char seg_buf[64];
                u32 n = seg.len;
                if (n >= sizeof(seg_buf))
                    n = sizeof(seg_buf) - 1U;
                for (u32 k = 0; k < n; ++k)
                    seg_buf[k] = g_crumb_path[seg.start + k];
                seg_buf[n] = '\0';

                const bool is_tail = (i + 1U == g_state.crumb_seg_count);
                const bool hovered = seg.clickable && (i + 1U == g_state.crumb_hover_1);
                const u32 seg_bg = hovered ? p.wash : p.recess;
                if (hovered && seg.x1 > seg.x0 && g.path.h > 4U)
                {
                    const u32 pill_x = (seg.x0 > g.path.x + 2U) ? (seg.x0 - 2U) : seg.x0;
                    const u32 pill_w = (seg.x1 - seg.x0) + 4U;
                    FramebufferFillRoundRect(pill_x, g.path.y + 2U, pill_w, g.path.h - 4U, 4U, seg_bg);
                }
                const u32 fg = is_tail ? p.ink : (hovered ? p.ink : p.ink_2);
                const ChromeTextWeight weight = is_tail ? ChromeTextWeight::Bold : ChromeTextWeight::Regular;
                AppTextCell(ChromeTextRole::Body, seg.x0, g.path.y, g.path.h, seg_buf, fg, seg_bg, weight);
            }
        }
        else
        {
            char fitted[64];
            const u32 budget = (g.path.w > 2 * kCrumbPad) ? g.path.w - 2 * kCrumbPad : 0;
            AppTextFit(ChromeTextRole::Body, g_crumb_path, fitted, sizeof(fitted), budget);
            AppTextCell(ChromeTextRole::Body, g.path.x + kCrumbPad, g.path.y, g.path.h, fitted, p.ink, p.recess,
                        ChromeTextWeight::Bold);
        }
    }

    if (g.search.w != 0)
    {
        // Live incremental filename filter (click Search, press '/',
        // or Ctrl+F) plus match-count / clear badge; falls back to
        // live type-ahead preview when type-ahead is active.
        const bool filtering = FilterIsFiltering() || g_state.filter.focused;
        const bool typing = g_state.typeahead_len != 0;
        char text[48];
        u32 to = 0;
        if (filtering)
        {
            ux::AppendLiteral(text, sizeof(text), &to, g_state.filter.buf);
            if (g_state.filter.focused)
                ux::AppendLiteral(text, sizeof(text), &to, "_");
        }
        else if (typing)
        {
            ux::AppendLiteral(text, sizeof(text), &to, g_state.typeahead_buf);
        }
        else
        {
            ux::AppendLiteral(text, sizeof(text), &to, "Search /");
        }

        char badge[20];
        badge[0] = '\0';
        u32 badge_reserve = 0;
        if (filtering && g.search.w > 78U)
        {
            u32 bo = 0;
            if (FilterIsFiltering())
            {
                ux::AppendU32Dec(badge, sizeof(badge), &bo, ModeCount());
                ux::AppendLiteral(badge, sizeof(badge), &bo, "/");
                ux::AppendU32Dec(badge, sizeof(badge), &bo, RawModeCount());
                ux::AppendLiteral(badge, sizeof(badge), &bo, " x");
            }
            else
            {
                ux::AppendLiteral(badge, sizeof(badge), &bo, "Esc");
            }
            badge_reserve = 46U;
        }

        char fitted[40];
        const u32 usable =
            (g.search.w > 2 * kCrumbPad + badge_reserve) ? (g.search.w - 2 * kCrumbPad - badge_reserve) : 0;
        AppTextFit(ChromeTextRole::Body, text, fitted, sizeof(fitted), usable);
        const u32 fg = (filtering || typing) ? p.ink : p.ink_3;
        AppTextCell(ChromeTextRole::Body, g.search.x + kCrumbPad, g.search.y, g.search.h, fitted, fg, p.recess);
        if (badge[0] != '\0')
        {
            const u32 bx_min = g.search.x + kCrumbPad;
            const u32 bx_right = g.search.x + g.search.w - kCrumbPad;
            AppTextCellRight(ChromeTextRole::Caption, bx_right, bx_min, g.search.y, g.search.h, badge,
                             duetos::drivers::video::ReadableTint(p.accent, p.recess), p.recess);
        }
    }
}

// ---------------------------------------------------------------
// Space Quick Look Inspector pane / modal card (Wave 17).
// ---------------------------------------------------------------

u32 QuickLookPaneW(u32 avail_w)
{
    if (!g_state.quick_look.open || avail_w < 260U)
        return 0U;
    u32 w = (avail_w * 38U) / 100U;
    if (w < 156U)
        w = 156U;
    if (w > 224U)
        w = 224U;
    return w;
}

void FormatQuickLookSize(u64 bytes, char* out, u32 cap)
{
    if (out == nullptr || cap < 2U)
        return;
    u32 o = 0U;
    if (bytes >= 1024ULL * 1024ULL)
    {
        ux::AppendU32Dec(out, cap, &o, static_cast<u32>(bytes / (1024ULL * 1024ULL)));
        ux::AppendLiteral(out, cap, &o, " MB");
    }
    else if (bytes >= 1024ULL)
    {
        ux::AppendU32Dec(out, cap, &o, static_cast<u32>(bytes / 1024ULL));
        ux::AppendLiteral(out, cap, &o, " KB");
    }
    else
    {
        ux::AppendU32Dec(out, cap, &o, static_cast<u32>(bytes));
        ux::AppendLiteral(out, cap, &o, " B");
    }
    out[o] = '\0';
}

struct QuickLookCacheKey
{
    bool valid = false;
    Mode mode = Mode::Ramfs;
    u32 sel = 0U;
    u32 vis_n = 0U;
    u32 filter_len = 0U;
    const duetos::fs::RamfsNode* ramfs_dir = nullptr;
    char crumb[128] = {};
};
constinit QuickLookCacheKey g_ql_cache = {};

bool QuickLookStrEqual(const char* a, const char* b)
{
    u32 i = 0U;
    while (i < 127U && a[i] != '\0' && b[i] != '\0')
    {
        if (a[i] != b[i])
            return false;
        ++i;
    }
    return a[i] == b[i];
}

void InvalidateQuickLookCache()
{
    g_ql_cache.valid = false;
}

void RefreshQuickLookSnapshot(bool force = false)
{
    u8 sample[128] = {};
    u32 sample_len = 0U;
    const u32 vis_n = ModeCount();
    const u32 sel = ModeSelection();
    const char* cur_path = (g_crumb_path[0] != '\0') ? g_crumb_path : "/";
    const duetos::fs::RamfsNode* cur_ramfs = (g_state.mode == Mode::Ramfs) ? RamfsCur() : nullptr;

    if (!force && g_ql_cache.valid && g_ql_cache.mode == g_state.mode && g_ql_cache.sel == sel &&
        g_ql_cache.vis_n == vis_n && g_ql_cache.filter_len == g_state.filter.len && g_ql_cache.ramfs_dir == cur_ramfs &&
        QuickLookStrEqual(g_ql_cache.crumb, cur_path))
    {
        return;
    }

    g_ql_cache.valid = true;
    g_ql_cache.mode = g_state.mode;
    g_ql_cache.sel = sel;
    g_ql_cache.vis_n = vis_n;
    g_ql_cache.filter_len = g_state.filter.len;
    g_ql_cache.ramfs_dir = cur_ramfs;
    u32 ci = 0U;
    while (ci + 1U < sizeof(g_ql_cache.crumb) && cur_path[ci] != '\0')
    {
        g_ql_cache.crumb[ci] = cur_path[ci];
        ++ci;
    }
    g_ql_cache.crumb[ci] = '\0';

    if (vis_n == 0U || sel >= vis_n)
    {
        g_state.quick_look.Populate("(no selection)", cur_path, "Disk", false, 0U, nullptr, 0U);
        return;
    }

    const u32 raw_idx = FilteredToRaw(sel);

    if (g_state.mode == Mode::Ramfs)
    {
        const duetos::fs::RamfsNode* cur = RamfsCur();
        if (cur == nullptr)
        {
            g_state.quick_look.Populate("(none)", cur_path, "Ramfs", false, 0U, nullptr, 0U);
            return;
        }
        if (IsWritableRamfsDir(cur))
        {
            duetos::fs::RamfsDirEntrySnapshot snap[duetos::fs::kRamfsDynamicCap];
            u32 snap_n = 0U;
            if (duetos::fs::RamfsSnapshotWritableDir(snap, duetos::fs::kRamfsDynamicCap, &snap_n) && raw_idx < snap_n)
            {
                const auto& entry = snap[raw_idx];
                u64 nlen = 0U;
                while (nlen < duetos::fs::kRamfsDynamicNameMax && entry.name[nlen] != '\0')
                    ++nlen;
                const duetos::fs::RamfsNode* wsel = duetos::fs::RamfsFindWritableChild(entry.name, nlen);
                if (wsel != nullptr && !entry.is_dir)
                {
                    sample_len = static_cast<u32>(duetos::fs::RamfsCopyFileBytes(wsel, 0U, sample, sizeof(sample)));
                }
                g_state.quick_look.Populate(entry.name, cur_path, "Ramfs", entry.is_dir, entry.file_size, sample,
                                            sample_len);
                return;
            }
        }
        else if (cur->children != nullptr && raw_idx < CountChildren(cur))
        {
            const duetos::fs::RamfsNode* node = cur->children[raw_idx];
            if (node != nullptr)
            {
                const bool is_dir = (node->type == duetos::fs::RamfsNodeType::kDir);
                if (!is_dir && node->file_bytes != nullptr && node->file_size > 0U)
                {
                    sample_len =
                        (node->file_size < sizeof(sample)) ? static_cast<u32>(node->file_size) : sizeof(sample);
                    for (u32 i = 0U; i < sample_len; ++i)
                        sample[i] = node->file_bytes[i];
                }
                g_state.quick_look.Populate(node->name, cur_path, "Ramfs", is_dir, node->file_size, sample, sample_len);
                return;
            }
        }
        g_state.quick_look.Populate("(none)", cur_path, "Ramfs", false, 0U, nullptr, 0U);
        return;
    }

    if (g_state.mode == Mode::Fat32 || g_state.mode == Mode::Trash)
    {
        const bool is_trash = (g_state.mode == Mode::Trash);
        const u32 count = is_trash ? g_state.trash_count : g_state.fat_count;
        const auto* entries = is_trash ? g_state.trash_entries : g_state.fat_entries;
        if (raw_idx < count)
        {
            const auto& e = entries[raw_idx];
            const bool is_dir = (e.attributes & 0x10U) != 0U;
            if (!is_dir && e.size_bytes > 0U)
            {
                const auto* vol = duetos::fs::fat32::Fat32Volume(0);
                if (vol != nullptr)
                {
                    const u64 to_read = (e.size_bytes < sizeof(sample)) ? e.size_bytes : sizeof(sample);
                    const i64 got = duetos::fs::fat32::Fat32ReadAt(vol, &e, 0U, sample, to_read);
                    if (got > 0)
                        sample_len = static_cast<u32>(got);
                }
            }
            g_state.quick_look.Populate(e.name, cur_path, is_trash ? "Trash" : "Disk", is_dir, e.size_bytes, sample,
                                        sample_len);
            return;
        }
        g_state.quick_look.Populate("(none)", cur_path, is_trash ? "Trash" : "Disk", false, 0U, nullptr, 0U);
        return;
    }

    // DuetFS view.
    if (raw_idx < g_state.duet_count)
    {
        namespace df = duetos::fs::duetfs;
        const auto& e = g_state.duet_entries[raw_idx];
        char nm[64] = {};
        const u32 nl = (e.name_len < 63U) ? e.name_len : 63U;
        for (u32 k = 0U; k < nl; ++k)
            nm[k] = static_cast<char>(e.name[k]);
        nm[nl] = '\0';
        const bool is_dir = (e.kind == df::kKindDir);
        if (!is_dir && e.size_bytes > 0U)
        {
            const df::Device dev = df::DeviceForMountHandle(df::BootHandle());
            duetos::usize got = 0U;
            const duetos::usize to_read = (e.size_bytes < sizeof(sample)) ? e.size_bytes : sizeof(sample);
            if (df::duetfs_read_file(&dev, e.node_id, 0U, sample, to_read, &got) == df::kStatusOk)
                sample_len = static_cast<u32>(got);
        }
        g_state.quick_look.Populate(nm, cur_path, "DuetFS", is_dir, e.size_bytes, sample, sample_len);
        return;
    }
    g_state.quick_look.Populate("(none)", cur_path, "DuetFS", false, 0U, nullptr, 0U);
}

void DrawQuickLookCard(u32 x, u32 y, u32 w, u32 h)
{
    using duetos::drivers::video::BlendOver;
    using duetos::drivers::video::ChromeTextDraw;
    using duetos::drivers::video::ChromeTextMeasure;
    using duetos::drivers::video::FramebufferDrawChar;
    using duetos::drivers::video::FramebufferDrawRect;
    using duetos::drivers::video::FramebufferDrawRoundRect;
    using duetos::drivers::video::FramebufferFillRect;
    using duetos::drivers::video::FramebufferFillRoundRect;

    if (w < 64U || h < 64U)
        return;

    const auto p = Pal();
    const u32 bg = p.aurora ? p.recess : 0x00121A2AU;
    const u32 box_bg = p.aurora ? p.body : 0x000A101CU;
    const u32 ink = p.aurora ? p.ink : kInkFg;
    const u32 muted = p.aurora ? p.ink_3 : kInkDim;
    const u32 accent = p.aurora ? p.accent : 0x002DD4BFU;
    const u32 border = p.aurora ? p.line : 0x0032445EU;

    if (p.aurora)
    {
        FramebufferFillRoundRect(x, y, w, h, 6U, bg);
        FramebufferDrawRoundRect(x, y, w, h, 6U, border);
    }
    else
    {
        FramebufferFillRect(x, y, w, h, bg);
        FramebufferDrawRect(x, y, w, h, border, 1U);
    }
    if (w > 12U)
        FramebufferFillRect(x + 6U, y + 1U, w - 12U, 2U, accent);

    const u32 pad = 8U;
    const u32 inner_x = x + pad;
    const u32 inner_w = (w > 2U * pad) ? (w - 2U * pad) : 0U;
    const u32 y_limit = y + h - 4U;
    u32 cy = y + 6U;

    auto draw_fit =
        [&](ChromeTextRole role, u32 lx, u32 ly, u32 mw, const char* txt, u32 fg, u32 lbg, ChromeTextWeight wgt)
    {
        if (txt == nullptr || txt[0] == '\0' || mw < 8U || ly + 10U > y_limit)
            return;
        char buf[64] = {};
        u32 len = 0U;
        while (txt[len] != '\0' && len + 1U < sizeof(buf))
        {
            buf[len] = txt[len];
            ++len;
        }
        buf[len] = '\0';
        while (len > 1U && ChromeTextMeasure(role, buf, wgt) > mw)
        {
            --len;
            buf[len] = '\0';
        }
        ChromeTextDraw(role, lx, ly, buf, fg, lbg, wgt);
    };

    // Header row: QUICK LOOK + [Space] cue.
    draw_fit(ChromeTextRole::Caption, inner_x, cy, inner_w, "QUICK LOOK  [Space]", accent, bg, ChromeTextWeight::Bold);
    cy += 14U;

    // Selected filename.
    draw_fit(ChromeTextRole::Body, inner_x, cy, inner_w, g_state.quick_look.name, ink, bg, ChromeTextWeight::Bold);
    cy += 15U;

    // Volume + Signature badges.
    if (cy + 14U <= y_limit)
    {
        const char* kind_lbl = QuickLookKindName(g_state.quick_look.kind);
        u32 badge_tint = accent;
        if (g_state.quick_look.kind == QuickLookKind::Pe64)
            badge_tint = 0x00F59E0BU;
        else if (g_state.quick_look.kind == QuickLookKind::Elf64)
            badge_tint = 0x00A78BFAU;
        else if (g_state.quick_look.kind == QuickLookKind::Png || g_state.quick_look.kind == QuickLookKind::Bmp)
            badge_tint = 0x0038BDF8U;

        const u32 kw = ChromeTextMeasure(ChromeTextRole::Caption, kind_lbl, ChromeTextWeight::Bold) + 8U;
        const u32 kbg = BlendOver(bg, badge_tint, 56U);
        if (kw <= inner_w)
        {
            FramebufferFillRoundRect(inner_x, cy, kw, 13U, 3U, kbg);
            ChromeTextDraw(ChromeTextRole::Caption, inner_x + 4U, cy + 2U, kind_lbl, badge_tint, kbg,
                           ChromeTextWeight::Bold);
        }
        const u32 vx = inner_x + kw + 6U;
        if (vx + 24U < inner_x + inner_w)
        {
            draw_fit(ChromeTextRole::Caption, vx, cy + 2U, inner_x + inner_w - vx, g_state.quick_look.volume, muted, bg,
                     ChromeTextWeight::Regular);
        }
        cy += 17U;
    }

    // Path + formatted size line.
    if (cy + 12U <= y_limit)
    {
        char size_str[24] = {};
        if (g_state.quick_look.is_dir)
        {
            u32 o = 0U;
            ux::AppendLiteral(size_str, sizeof(size_str), &o, "Folder");
        }
        else
        {
            FormatQuickLookSize(g_state.quick_look.size_bytes, size_str, sizeof(size_str));
        }
        draw_fit(ChromeTextRole::Caption, inner_x, cy, inner_w, size_str, ink, bg, ChromeTextWeight::Regular);
        cy += 12U;
    }
    if (cy + 12U <= y_limit)
    {
        draw_fit(ChromeTextRole::Caption, inner_x, cy, inner_w, g_state.quick_look.path, muted, bg,
                 ChromeTextWeight::Regular);
        cy += 14U;
    }

    // Monospace ASCII/hex preview box.
    if (cy + 20U < y_limit && inner_w > 16U)
    {
        const u32 box_h = y_limit - cy;
        FramebufferFillRoundRect(inner_x, cy, inner_w, box_h, 4U, box_bg);
        FramebufferDrawRoundRect(inner_x, cy, inner_w, box_h, 4U, border);

        const u32 px0 = inner_x + 4U;
        const u32 py0 = cy + 4U;
        const u32 max_cols = (inner_w > 8U) ? ((inner_w - 8U) / kGlyphW) : 0U;
        const u32 max_lines = (box_h > 8U) ? ((box_h - 8U) / 10U) : 0U;
        const char* src = g_state.quick_look.preview;
        u32 row = 0U;
        u32 col = 0U;
        for (u32 i = 0U; src[i] != '\0' && row < max_lines; ++i)
        {
            if (src[i] == '\n')
            {
                ++row;
                col = 0U;
                continue;
            }
            if (col < max_cols)
            {
                FramebufferDrawChar(px0 + col * kGlyphW, py0 + row * 10U, src[i], ink, box_bg);
                ++col;
            }
        }
    }
}

void DrawFn(u32 cx, u32 cy, u32 cw, u32 ch, void* /*cookie*/)
{
    using duetos::drivers::video::FramebufferFillRect;
    // Pass D chrome: AppToolbar at top (kHdrToolbarH), per-mode
    // list paint in the middle, AppLabel footer at the bottom.
    BindFilesOnce();
    ApplyFilesPalette();
    RebindFilesBounds(cx, cy, cw, ch);
    RefreshFooterText();
    // Pre-paint the footer band tone so the AppLabel glyphs sit
    // on a uniform bg (AppLabel paints only its glyphs, not a
    // full-width band).
    const auto p = Pal();
    if (ch > kFooterH)
    {
        if (p.aurora)
        {
            using duetos::drivers::video::app_widgets::AppStatusBarDraw;
            AppStatusBarDraw(cx, cy + ch - kFooterH, cw, kFooterH, p);
        }
        else
        {
            FramebufferFillRect(cx, cy + ch - kFooterH, cw, kFooterH, 0x00C8C8B8U);
        }
    }
    // The rail's ground goes down before PaintAll so the mode buttons
    // (which live in the rail under Aurora) land on it rather than on
    // whatever the compositor left behind.
    const u32 chrome_h = kHdrToolbarH + CrumbBarH();
    const u32 my = cy + chrome_h;
    const u32 mh = (ch > chrome_h + kFooterH) ? ch - chrome_h - kFooterH : 0U;
    const u32 rail = RailW(cw);
    if (p.aurora)
        DrawCrumbGround(cx, cy, cw, p);
    if (mh != 0 && rail != 0)
        DrawSideRail(cx, my, rail, mh, p);

    Compose compose_ctx{};
    g_files.PaintAll(compose_ctx);
    // Per-mode list paint into the middle slice, right of the rail.
    // Mode-specific draw functions still own their own background
    // fill + header-line + row rendering — chrome separation only.
    if (mh == 0)
        return;
    const u32 lx = cx + rail;
    const u32 lw = (cw > rail) ? cw - rail : 0U;
    if (lw == 0)
        return;
    const u32 ql_w = QuickLookPaneW(lw);
    const u32 list_w = (lw > ql_w) ? (lw - ql_w) : lw;
    if (g_state.mode == Mode::Fat32)
        DrawFat32(lx, my, list_w, mh);
    else if (g_state.mode == Mode::Trash)
        DrawTrash(lx, my, list_w, mh);
    else if (g_state.mode == Mode::DuetFs)
        DrawDuetFs(lx, my, list_w, mh);
    else
        DrawRamfs(lx, my, list_w, mh);
    // Quick Look side pane (or compact modal overlay when client is narrow).
    if (g_state.quick_look.open)
    {
        RefreshQuickLookSnapshot();
        if (ql_w > 0U)
        {
            DrawQuickLookCard(lx + list_w, my, ql_w, mh);
        }
        else if (lw > 80U && mh > 76U)
        {
            DrawQuickLookCard(lx + 6U, my + 6U, lw - 12U, mh - 12U);
        }
    }
    // Last: the breadcrumb's text, now that the list header has named
    // this frame's location.
    if (p.aurora)
        DrawCrumbText(cx, cy, cw, p);
}

// Spawn a PE / ELF directly from a ramfs node's embedded bytes.
// Returns true if the file was an executable and a spawn was
// attempted (regardless of whether the spawn ultimately
// succeeded — caller doesn't need to retry).
bool MaybeLaunchRamfsBytes(const char* name, const duetos::u8* file_bytes, duetos::u64 file_size)
{
    if (name == nullptr || file_bytes == nullptr || file_size == 0)
        return false;
    const bool is_exe = EndsWithCi(name, ".exe");
    const bool is_elf = EndsWithCi(name, ".elf");
    if (!is_exe && !is_elf)
        return false;
    char tag[40];
    duetos::u32 ti = 0;
    const char prefix[] = "ramfs-launch:";
    while (ti < sizeof(prefix) - 1 && ti < sizeof(tag) - 1 && prefix[ti] != '\0')
    {
        tag[ti] = prefix[ti];
        ++ti;
    }
    duetos::u32 ni = 0;
    while (ti < sizeof(tag) - 1 && name[ni] != '\0')
    {
        tag[ti++] = name[ni++];
    }
    tag[ti] = '\0';
    duetos::u64 turn = duetos::core::DesktopTurnNow();
    const duetos::u64 pid =
        is_exe
            ? duetos::core::SpawnPeFile(tag, file_bytes, file_size, UserLaunchCaps(), duetos::fs::RamfsSandboxRoot(),
                                        kUserLaunchFrames, duetos::core::kTickBudgetSandbox, UserLaunchCaps(),
                                        /*origin_volume=*/0, /*origin_path=*/nullptr, /*origin_incarnation=*/0,
                                        &duetos::core::DesktopTurnPrepareChild, &turn)
            : duetos::core::SpawnElfFile(tag, file_bytes, file_size, UserLaunchCaps(), duetos::fs::RamfsSandboxRoot(),
                                         kUserLaunchFrames, duetos::core::kTickBudgetSandbox, UserLaunchCaps(),
                                         &duetos::core::DesktopTurnPrepareChild, &turn);
    duetos::arch::SerialWrite("[files] launch ");
    duetos::arch::SerialWrite(is_exe ? "PE" : "ELF");
    duetos::arch::SerialWrite(" name=");
    duetos::arch::SerialWrite(name);
    duetos::arch::SerialWrite(pid != 0 ? " spawn=OK pid=" : " spawn=FAIL");
    if (pid != 0)
    {
        char hex[20];
        duetos::u32 hi = 0;
        for (int i = 60; i >= 0; i -= 4)
        {
            const auto nib = (pid >> i) & 0xF;
            hex[hi++] = static_cast<char>(nib < 10 ? '0' + nib : 'a' + nib - 10);
        }
        hex[hi] = '\0';
        duetos::arch::SerialWrite(hex);
    }
    duetos::arch::SerialWrite("\n");
    duetos::drivers::video::NotifyShow(pid != 0 ? "launched" : "launch failed");
    return true;
}

bool MaybeLaunchRamfsExe(const duetos::fs::RamfsNode* sel)
{
    if (sel == nullptr)
        return false;
    return MaybeLaunchRamfsBytes(sel->name, sel->file_bytes, sel->file_size);
}

// FAT32 counterpart: launch an operator-selected .EXE via SpawnPeFromFat32
// (streaming large binaries directly into user frames with no 8 MiB staging
// cap) or an .ELF via SpawnElfFile. Preserves SEC-008 UserLaunchCaps() and
// RamfsSandboxRoot(). Returns true iff the entry was an executable and a
// spawn was attempted.
bool MaybeLaunchFat32Entry(const duetos::fs::fat32::DirEntry& e)
{
    const bool is_exe = EndsWithCi(e.name, ".EXE");
    const bool is_elf = EndsWithCi(e.name, ".ELF");
    if (!is_exe && !is_elf)
        return false;
    const auto* vol = duetos::fs::fat32::Fat32Volume(0);
    if (vol == nullptr)
    {
        duetos::drivers::video::NotifyShow("no fat32 volume");
        return true;
    }
    char tag[40];
    duetos::u32 ti = 0;
    const char prefix[] = "fat32-launch:";
    while (ti < sizeof(prefix) - 1 && ti < sizeof(tag) - 1 && prefix[ti] != '\0')
    {
        tag[ti] = prefix[ti];
        ++ti;
    }
    for (duetos::u32 i = 0; ti < sizeof(tag) - 1 && e.name[i] != '\0'; ++i)
        tag[ti++] = e.name[i];
    tag[ti] = '\0';
    // Build the volume-relative path so SpawnPeFromFat32 can derive the
    // side-by-side DLL search directory and populate argv[0]/cmdline for .mui
    // & relative asset lookups. Shape: "FILE.EXE" at root, "/SUBDIR/FILE.EXE"
    // when nested.
    // The path also selects the side-by-side DLL directory, so a cut or
    // inexact path would load DLLs from (or launch) a different file:
    // sized for the deepest exact path, and refused rather than cut. (An
    // ELF launch reads the listed entry directly; without a path it only
    // goes without its folder and data grants.)
    char origin_path[kFat32PathCap];
    const fpath::PathStatus origin_st =
        BuildFat32EntryPath(e.name, origin_path, sizeof(origin_path), /*slash_at_root=*/false);
    if (is_exe && origin_st != fpath::PathStatus::Ok)
    {
        duetos::drivers::video::NotifyShowKind(PathStatusMessage(origin_st, "launch: path too long"),
                                               duetos::drivers::video::NotifyKind::Error);
        return true;
    }

    // What the program may reach on disk: its own folder and its data folder.
    duetos::core::UserLaunchContext launch;
    duetos::u64 pid = 0;
    if (is_exe)
    {
        if (e.size_bytes == 0 || e.size_bytes > duetos::core::kSpawnPeMaxFileBytes)
        {
            duetos::drivers::video::NotifyShow("file too large to launch");
            return true;
        }
        duetos::apps::DesktopUserLaunchInit(&launch, duetos::core::UserLaunchImage::Pe, origin_path,
                                            e.mount_incarnation);
        pid = duetos::core::SpawnPeFromFat32(tag, /*origin_volume=*/0, origin_path, e.mount_incarnation,
                                             UserLaunchCaps(), duetos::fs::RamfsSandboxRoot(), kUserLaunchFrames,
                                             duetos::core::kTickBudgetSandbox, UserLaunchCaps(),
                                             &duetos::core::UserLaunchPrepareChild, &launch, origin_path);
    }
    else
    {
        constexpr duetos::u64 kMaxElfLaunchSize = 32 * 1024 * 1024;
        if (e.size_bytes == 0 || e.size_bytes > kMaxElfLaunchSize)
        {
            duetos::drivers::video::NotifyShow("file too large to launch");
            return true;
        }
        auto* staging = static_cast<duetos::u8*>(duetos::mm::KMalloc(e.size_bytes));
        if (staging == nullptr)
        {
            duetos::drivers::video::NotifyShow("OOM staging elf");
            return true;
        }
        const auto got = duetos::fs::fat32::Fat32ReadFile(vol, &e, staging, e.size_bytes);
        if (got != static_cast<duetos::i64>(e.size_bytes))
        {
            duetos::mm::KFree(staging);
            duetos::drivers::video::NotifyShow("read failed");
            return true;
        }
        duetos::apps::DesktopUserLaunchInit(&launch, duetos::core::UserLaunchImage::Elf,
                                            origin_st == fpath::PathStatus::Ok ? origin_path : nullptr,
                                            e.mount_incarnation);
        pid = duetos::core::SpawnElfFile(tag, staging, e.size_bytes, UserLaunchCaps(), duetos::fs::RamfsSandboxRoot(),
                                         kUserLaunchFrames, duetos::core::kTickBudgetSandbox, UserLaunchCaps(),
                                         &duetos::core::UserLaunchPrepareChild, &launch);
        duetos::mm::KFree(staging);
    }
    duetos::arch::SerialWrite("[files] launch ");
    duetos::arch::SerialWrite(is_exe ? "PE" : "ELF");
    duetos::arch::SerialWrite(" name=");
    duetos::arch::SerialWrite(e.name);
    duetos::arch::SerialWrite(pid != 0 ? " spawn=OK\n" : " spawn=FAIL\n");
    duetos::drivers::video::NotifyShow(pid != 0 ? "launched" : "launch failed");
    return true;
}

// Bytes staged to open a RAM / DuetFS / Trash / no-handler FAT32 file. Text
// past the Notes buffer is dropped anyway; HexView shows the first 64 KiB.
constexpr duetos::u32 kMemOpenStageCap = 64 * 1024;

// Boot self-tests drive the real open paths with this set: no toasts, no
// dialog, no window raise (the result is checked, not shown).
constinit bool g_files_quiet = false;

// What an open-by-content request did.
enum class OpenOutcome : u8
{
    None,    // nothing opened (empty stage, read failure, refused)
    Notes,   // text now in Notes, read-only
    HexView, // bytes now in HexView
    Asked,   // Notes has unsaved edits: its Discard / Cancel dialog decides
};

// Open a non-launchable file whose bytes the caller staged: text (by
// content, not extension) replaces the Notes document READ-ONLY; anything
// else loads into HexView. `staged` is the caller's copy, never a live
// node; `total_size` is the source size when only a prefix was staged.
// Caller holds CompositorLock.
OpenOutcome OpenMemoryFile(const char* name, const duetos::u8* staged, duetos::u32 len, duetos::u64 total_size)
{
    namespace video = duetos::drivers::video;
    const char* shown = (name != nullptr && name[0] != '\0') ? name : "(unnamed)";
    const MemOpenTarget target = PickMemOpenTarget(staged, len);
    if (target == MemOpenTarget::Refuse)
    {
        // An empty file and a copy that returned 0 bytes look the same here;
        // neither may replace the (possibly unsaved) Notes document.
        if (!g_files_quiet)
            video::NotifyShow("empty file: nothing to open");
        duetos::arch::SerialWrite("[files] open empty: ");
        duetos::arch::SerialWrite(shown);
        duetos::arch::SerialWrite("\n");
        return OpenOutcome::None;
    }
    if (target == MemOpenTarget::Notes)
    {
        // Notes toasts the outcome itself (read-only notice, or its
        // unsaved-changes dialog, whose confirm raises Notes).
        if (!duetos::apps::notes::NotesLoadBytes(shown, staged, len, total_size, /*interactive=*/!g_files_quiet))
            return OpenOutcome::Asked;
        if (!g_files_quiet)
        {
            const video::WindowHandle nh = video::ThemeRoleWindow(video::ThemeRole::Notes);
            if (nh != video::kWindowInvalid)
                video::WindowRaise(nh);
        }
        duetos::arch::SerialWrite("[files] open -> Notes: ");
        duetos::arch::SerialWrite(shown);
        duetos::arch::SerialWrite("\n");
        return OpenOutcome::Notes;
    }
    // GAP: images in the RAM / DuetFS / Trash views open in HexView, not
    // ImageView - ImageView only decodes FAT32 paths; revisit when it gains a
    // from-memory entry.
    if (!duetos::apps::hexview::HexViewLoadBytes(shown, staged, len, total_size))
    {
        if (!g_files_quiet)
            video::NotifyShowKind("hex viewer: out of memory", video::NotifyKind::Error);
        return OpenOutcome::None;
    }
    if (!g_files_quiet)
    {
        const video::WindowHandle hv = video::ThemeRoleWindow(video::ThemeRole::HexView);
        if (hv != video::kWindowInvalid)
            video::WindowRaise(hv);
        video::NotifyShow("opened in hex viewer");
    }
    duetos::arch::SerialWrite("[files] open -> HexView: ");
    duetos::arch::SerialWrite(shown);
    duetos::arch::SerialWrite("\n");
    return OpenOutcome::HexView;
}

// Staging buffer for one open (KMalloc, kMemOpenStageCap bytes), or nullptr
// after toasting the failure. Caller KFrees it.
duetos::u8* AllocOpenStage()
{
    auto* staging = static_cast<duetos::u8*>(duetos::mm::KMalloc(kMemOpenStageCap));
    if (staging == nullptr && !g_files_quiet)
        duetos::drivers::video::NotifyShowKind("open: out of memory", duetos::drivers::video::NotifyKind::Error);
    return staging;
}

// Open a trusted (constinit) or writable ramfs file: stage through the
// lock-taking RamfsCopyFileBytes, never dereference a live node's bytes.
OpenOutcome OpenRamfsFile(const duetos::fs::RamfsNode* node, const char* name)
{
    duetos::u8* staging = AllocOpenStage();
    if (staging == nullptr)
        return OpenOutcome::None;
    const duetos::u64 got = duetos::fs::RamfsCopyFileBytes(node, 0, staging, kMemOpenStageCap);
    // A source larger than the stage is reported one byte over, which is
    // all "truncated" needs (a writable node's size is not read unlocked).
    const OpenOutcome out =
        OpenMemoryFile(name, staging, static_cast<duetos::u32>(got), got >= kMemOpenStageCap ? got + 1 : got);
    duetos::mm::KFree(staging);
    return out;
}

// Open the FAT32 file at exact volume path `path` by content. Lookup,
// identity check (`expect`: the listed entry, so a file replaced since the
// last rescan is refused instead of read through a stale cluster) and read
// run under one short volume hold: the trash worker may own the volume, and
// this runs under CompositorLock, so it never waits long.
OpenOutcome OpenFat32PathByContent(const char* path, const char* label, const fs::fat32::DirEntry* expect)
{
    namespace fat = fs::fat32;
    namespace video = duetos::drivers::video;
    const fat::Volume* vol = fat::Fat32Volume(0);
    if (vol == nullptr)
    {
        video::NotifyShow("no FAT32 volume");
        return OpenOutcome::None;
    }
    duetos::u8* staging = AllocOpenStage();
    if (staging == nullptr)
        return OpenOutcome::None;
    constexpr duetos::u64 kOpenLockTicks = 20; // 200 ms at 100 Hz
    enum class Rd : u8
    {
        Busy,
        Changed,
        Failed,
        Ok,
    } rd = Rd::Busy;
    duetos::i64 got = 0;
    duetos::u64 total = 0;
    if (fat::Fat32BeginBestEffortForVolume(vol, kOpenLockTicks))
    {
        fat::DirEntry cur;
        if (!fat::Fat32LookupPath(vol, path, &cur) || (cur.attributes & 0x10) != 0 ||
            (expect != nullptr && expect->slot_pos != 0 &&
             (cur.slot_pos != expect->slot_pos || cur.slot_gen != expect->slot_gen)))
        {
            rd = Rd::Changed;
        }
        else
        {
            total = cur.size_bytes;
            const duetos::u64 want = (total < kMemOpenStageCap) ? total : kMemOpenStageCap;
            got = (want == 0) ? 0 : fat::Fat32ReadFile(vol, &cur, staging, want);
            rd = (got < 0) ? Rd::Failed : Rd::Ok;
        }
        fat::Fat32EndBestEffortForVolume(vol);
    }
    // No serial / notify inside the hold (fat32.cpp rule).
    OpenOutcome out = OpenOutcome::None;
    if (rd == Rd::Busy)
        video::NotifyShowKind("open: volume busy, try again", video::NotifyKind::Warning);
    else if (rd == Rd::Changed)
        video::NotifyShowKind("open: file changed on disk, refresh", video::NotifyKind::Warning);
    else if (rd == Rd::Failed)
        video::NotifyShowKind("open: read failed", video::NotifyKind::Error);
    else
        out = OpenMemoryFile(label, staging, static_cast<duetos::u32>(got), total);
    duetos::mm::KFree(staging);
    return out;
}

bool OpenFat32Raw(u32 raw_idx)
{
    if (raw_idx >= g_state.fat_count)
        return false;
    const auto& e = g_state.fat_entries[raw_idx];
    if ((e.attributes & 0x10) != 0)
    {
        // Directory entry — descend into it.
        if (Fat32DescendInto(e))
        {
            RescanFat32();
            char msg[32];
            u32 mi = 0;
            const char* prefix = "entered: ";
            for (u32 i = 0; prefix[i] != '\0' && mi + 1 < sizeof(msg); ++i)
                msg[mi++] = prefix[i];
            for (u32 i = 0; e.name[i] != '\0' && mi + 1 < sizeof(msg); ++i)
                msg[mi++] = e.name[i];
            msg[mi] = '\0';
            duetos::drivers::video::NotifyShow(msg);
            duetos::arch::SerialWrite("[files] fat32 descend cluster=");
            duetos::arch::SerialWriteHex(e.first_cluster);
            duetos::arch::SerialWrite(" name=");
            duetos::arch::SerialWrite(e.name);
            duetos::arch::SerialWrite("\n");
        }
        return true;
    }
    // BMP / TXT open the listed file by its exact path in the folder being
    // browsed (a bare name opened a same-named root file, or nothing).
    // Root entries stay bare names so ImageView keeps its root list.
    const bool open_bmp = EndsWithCi(e.name, ".BMP");
    const bool open_txt = EndsWithCi(e.name, ".TXT");
    char open_path[kFat32PathCap];
    open_path[0] = '\0';
    if (open_bmp || open_txt)
    {
        const fpath::PathStatus st = BuildFat32EntryPath(e.name, open_path, sizeof(open_path), /*slash_at_root=*/false);
        if (st != fpath::PathStatus::Ok)
        {
            duetos::drivers::video::NotifyShowKind(PathStatusMessage(st, "open: path too long"),
                                                   duetos::drivers::video::NotifyKind::Error);
            return true;
        }
    }
    if (open_bmp)
    {
        if (duetos::apps::imageview::ImageViewSelectByName(open_path))
        {
            const duetos::drivers::video::WindowHandle iv =
                duetos::drivers::video::ThemeRoleWindow(duetos::drivers::video::ThemeRole::ImageView);
            if (iv != duetos::drivers::video::kWindowInvalid)
            {
                duetos::drivers::video::WindowRaise(iv);
            }
            duetos::drivers::video::NotifyShow("opened in image viewer");
            duetos::arch::SerialWrite("[files] open BMP -> ImageView: ");
            duetos::arch::SerialWrite(open_path);
            duetos::arch::SerialWrite("\n");
        }
        else
        {
            duetos::drivers::video::NotifyShow("image viewer: open failed");
        }
        return true;
    }
    if (MaybeLaunchFat32Entry(e))
    {
        return true;
    }
    if (open_txt)
    {
        // NotesLoadFile toasts the outcome itself: Save there asks, then writes the file back,
        // unsaved Notes edits are replaced only after a Discard confirm (the
        // confirm raises Notes), and the replaced buffer stays one Ctrl+Z away.
        if (duetos::apps::notes::NotesLoadFile(open_path))
        {
            const duetos::drivers::video::WindowHandle nh =
                duetos::drivers::video::ThemeRoleWindow(duetos::drivers::video::ThemeRole::Notes);
            if (nh != duetos::drivers::video::kWindowInvalid)
            {
                duetos::drivers::video::WindowRaise(nh);
            }
            duetos::arch::SerialWrite("[files] open TXT -> Notes: ");
            duetos::arch::SerialWrite(open_path);
            duetos::arch::SerialWrite("\n");
        }
        return true;
    }
    // No extension handler: open by content (text -> Notes, else HexView).
    char fb_path[kFat32PathCap];
    const fpath::PathStatus fst = BuildFat32EntryPath(e.name, fb_path, sizeof(fb_path));
    if (fst != fpath::PathStatus::Ok)
    {
        duetos::drivers::video::NotifyShowKind(PathStatusMessage(fst, "open: path too long"),
                                               duetos::drivers::video::NotifyKind::Error);
        return true;
    }
    (void)OpenFat32PathByContent(fb_path, e.name, &e);
    return true;
}

// Trash OPEN: peek at TRASH/<name> without restoring it (read-only in
// Notes, or HexView). Caller holds CompositorLock.
void OpenTrashRaw(u32 raw_idx)
{
    if (raw_idx >= g_state.trash_count)
        return;
    const auto& e = g_state.trash_entries[raw_idx];
    constexpr char kPrefix[] = "TRASH/";
    char path[sizeof(kPrefix) + sizeof(e.name)];
    u32 o = 0;
    for (const char* p = kPrefix; *p != '\0'; ++p)
        path[o++] = *p;
    for (u32 i = 0; i < sizeof(e.name) && e.name[i] != '\0'; ++i)
        path[o++] = e.name[i];
    path[o] = '\0';
    (void)OpenFat32PathByContent(path, path, &e);
}

bool OpenFat32Selected()
{
    const u32 raw = (g_state.mode == Mode::Fat32) ? FilteredToRaw(g_state.fat_selection) : g_state.fat_selection;
    return OpenFat32Raw(raw);
}


// ---- Background trash job -------------------------------------------
// TrashMove / TrashRestore can copy megabytes (streamed move) and wait up
// to the trash volume-lock budget. Their UI callers (Y-confirm, F4, the
// context menu) run under CompositorLock, so running them inline froze
// every window for the whole copy. The callers now hand the work to a
// worker task that runs with no compositor lock held and takes the lock
// only to publish the result (the browser image-fetch worker pattern).
//
// g_trash_slot is driven under CompositorLock; while busy the worker
// alone reads the job, without the lock (SingleJobSlot, files_job.h).
// One job at a time: a second request while busy is refused with a
// notify, never queued. Every trash entry point (Y-confirm, F4, context
// menu, the Files drop target), paste and folder delete goes through
// KickTrashJob.
enum class TrashJobKind : u8
{
    Move,    // path = volume path of the listed file; expect = that entry
    Restore, // path = /TRASH entry name
    Copy,    // paste of a copied file / folder: path -> dst; expect = the copied entry
    MoveTo,  // paste of a cut file / folder, or a folder rename: path -> dst; expect = that entry
    RmDir,   // path = volume path of the listed folder (removed with its contents); expect = that entry
};

struct TrashJob
{
    TrashJobKind kind;
    char path[kFat32PathCap];
    char dst[kFat32PathCap]; // Copy / MoveTo only
    fs::fat32::DirEntry expect;
};

constinit SingleJobSlot<TrashJob> g_trash_slot;

// The entry Files started dragging (FilesBeginDragSelection) and its
// payload text; the Files trash drop target only moves that incarnation.
// Written and read under CompositorLock.
constinit fs::fat32::DirEntry g_drag_entry = {};
constinit char g_drag_text[duetos::drivers::video::kDndPayloadMax + 1] = {};

// One remembered disk-view file for paste (menu COPY / CUT, Ctrl+C / Ctrl+X).
// Written and read under CompositorLock. Bound to the auth session that
// made it: a paste after a session change is refused and clears it.
struct FilesClip
{
    bool live;
    bool cut;
    u64 session_generation;
    char path[kFat32PathCap];
    fs::fat32::DirEntry entry;
};
constinit FilesClip g_clip = {};

// A removed folder's cluster is free (and may be reused): no history entry
// or path-stack frame may still point at it, or '[' / ']' would list a
// stale cluster as a directory. Caller holds CompositorLock. Returns true
// when the folder being browsed was (inside) the removed one and the view
// fell back to the volume root; the caller rescans.
bool ForgetRemovedFat32Dir(u32 cluster)
{
    for (u32 i = 0; i < g_state.fat_hist_len; ++i)
    {
        if (g_state.fat_hist[i].cluster == cluster)
        {
            g_state.fat_hist_len = 0;
            g_state.fat_hist_pos = 0;
            break;
        }
    }
    for (u32 d = 0; d < g_state.fat_depth && d < kMaxDepth; ++d)
    {
        if (g_state.fat_path_clusters[d] == cluster)
        {
            g_state.fat_depth = 0;
            g_state.fat_selection = 0;
            g_state.fat_hist_len = 0;
            g_state.fat_hist_pos = 0;
            return true;
        }
    }
    return false;
}

// A folder tree was moved or deleted: every folder in it has a freed
// cluster, and the history does not say which entries were inside, so the
// whole history goes. Same contract as ForgetRemovedFat32Dir otherwise.
bool ForgetRemovedFat32Tree(u32 cluster)
{
    g_state.fat_hist_len = 0;
    g_state.fat_hist_pos = 0;
    return ForgetRemovedFat32Dir(cluster);
}

bool FatTargetProtected(const char* path);

// trash::TreeScreenFn for the folder verbs: the rules a single file gets
// (FatTargetProtected), applied to every entry inside the folder. A copy
// only writes, so only the new path counts; a move or delete also takes
// the old one away. Pure predicates: safe under the FAT32 volume hold.
bool TreeScreenNewPath(const char* /*src*/, const char* dst, void* /*ctx*/)
{
    return dst != nullptr && FatTargetProtected(dst);
}

bool TreeScreenBothPaths(const char* src, const char* dst, void* /*ctx*/)
{
    return FatTargetProtected(src) || (dst != nullptr && FatTargetProtected(dst));
}

// True when volume paths `a` and `b` name entries of the same folder (a
// folder MoveTo within one parent is a rename).
bool SameParentPath(const char* a, const char* b)
{
    u32 last = 0;
    u32 i = 0;
    for (; a[i] != '\0' && a[i] == b[i]; ++i)
    {
        if (a[i] == '/')
            last = i + 1;
    }
    for (u32 j = last; a[j] != '\0'; ++j)
    {
        if (a[j] == '/')
            return false;
    }
    for (u32 j = last; b[j] != '\0'; ++j)
    {
        if (b[j] == '/')
            return false;
    }
    return true;
}

void TrashJobWorker(void* /*arg*/)
{
    namespace fat = fs::fat32;
    namespace trash = duetos::apps::trash;
    const TrashJob& job = g_trash_slot.Current();
    const fat::Volume* v = fat::Fat32Volume(0);
    trash::MoveResult rc = trash::MoveResult::Failed;
    // A folder job carries the listed folder entry (ClipFat32Raw,
    // TrashSelectedFat32, the rename dialog).
    const bool dir = (job.expect.attributes & 0x10) != 0;
    if (v != nullptr)
    {
        switch (job.kind)
        {
        case TrashJobKind::Move:
            rc = trash::TrashMoveScreened(v, job.path, &job.expect, TreeScreenBothPaths);
            break;
        case TrashJobKind::Restore:
            // The target comes from the item's origin record, so it gets the
            // rule a paste target gets (never a canary / protected path).
            rc = trash::TrashRestoreScreened(v, job.path, TreeScreenNewPath);
            break;
        // A single file gets the folder verbs' rule again here: PasteFat32
        // checked it under CompositorLock when the job was queued, and the
        // persistence mode may have changed since.
        // GAP: this second check runs before the volume hold, not under it
        // as the folder verbs' does - revisit if trash::FileCopy / FileMove
        // take a TreeScreenFn.
        case TrashJobKind::Copy:
            if (dir)
                rc = trash::DirCopy(v, job.path, &job.expect, job.dst, TreeScreenNewPath);
            else if (TreeScreenNewPath(job.path, job.dst, nullptr))
                rc = trash::MoveResult::Blocked;
            else
                rc = trash::FileCopy(v, job.path, &job.expect, job.dst);
            break;
        case TrashJobKind::MoveTo:
            if (dir)
                rc = trash::DirMove(v, job.path, &job.expect, job.dst, TreeScreenBothPaths);
            else if (TreeScreenBothPaths(job.path, job.dst, nullptr))
                rc = trash::MoveResult::Blocked;
            else
                rc = trash::FileMove(v, job.path, &job.expect, job.dst);
            break;
        case TrashJobKind::RmDir:
            rc = trash::DirRemoveTree(v, job.path, &job.expect, TreeScreenBothPaths);
            break;
        }
    }
    // Indexed by TrashJobKind.
    static constexpr const char* kOkMsg[] = {"moved to trash", "restored", "copied", "moved", "folder deleted"};
    static constexpr const char* kCollisionMsg[] = {
        "trash: name collision (empty first)", "restore failed", "paste: a file with that name is already here",
        "paste: a file with that name is already here", "delete: folder delete failed"};
    static constexpr const char* kFailMsg[] = {"trash: move failed", "restore failed", "paste: copy failed",
                                               "paste: move failed", "delete: folder delete failed"};
    const u32 k = static_cast<u32>(job.kind);
    const bool ok = rc == trash::MoveResult::Ok;
    const bool dir_rename = dir && job.kind == TrashJobKind::MoveTo && SameParentPath(job.path, job.dst);
    const char* ok_msg = kOkMsg[k];
    if (dir && job.kind == TrashJobKind::Copy)
        ok_msg = "folder copied";
    else if (dir_rename)
        ok_msg = "folder renamed";
    else if (dir && job.kind == TrashJobKind::MoveTo)
        ok_msg = "folder moved";
    // Partial changed the disk as well: a delete that stopped part-way, or a
    // folder move the device failed, which now shows under both names. It is
    // listed again like a success.
    const bool partial = rc == trash::MoveResult::Partial;
    const bool changed = ok || partial;
    // Re-list both views outside the lock (FAT I/O), then publish.
    if (changed)
        RefreshFat32OutsideLock(nullptr);
    fat::DirEntry staged[fat::kMaxDirEntries];
    const u32 trash_n = changed ? StageTrashEntries(staged, fat::kMaxDirEntries) : 0;

    duetos::drivers::video::CompositorLock();
    if (changed)
    {
        CommitTrashEntries(staged, trash_n);
        // The user may have walked into the folder while it was being
        // removed: fall back to the root rather than list a freed cluster.
        // After a partial remove the folder itself may remain, but any
        // subfolder may be gone, so the same frames are dropped.
        const bool tree_gone = job.kind == TrashJobKind::RmDir || (dir && job.kind == TrashJobKind::MoveTo);
        if (tree_gone && ForgetRemovedFat32Tree(job.expect.first_cluster))
            RescanFat32();
        ModeSelectionSet(ux::ClampSelection(ModeSelection(), ModeCount()));
        // A cut is pasted once (unless the user already clipped another
        // file); after a partial move a second paste would only collide.
        if (job.kind == TrashJobKind::MoveTo && g_clip.live && ux::StrEqCi(g_clip.path, job.path))
            g_clip.live = false;
    }
    if (ok)
    {
        duetos::drivers::video::NotifyShow(ok_msg);
    }
    else if (partial)
    {
        const char* msg = "delete: stopped part-way - part of the folder is left";
        if (job.kind == TrashJobKind::MoveTo)
            msg = "disk error: folder shows twice, disk is read-only until restart";
        duetos::drivers::video::NotifyShowKind(msg, duetos::drivers::video::NotifyKind::Error);
    }
    else if (rc == trash::MoveResult::Blocked && job.kind == TrashJobKind::Restore)
    {
        duetos::drivers::video::NotifyShowKind("restore: blocked (its old place is protected); still in trash",
                                               duetos::drivers::video::NotifyKind::Error);
    }
    else if (rc == trash::MoveResult::Blocked && !dir &&
             (job.kind == TrashJobKind::Copy || job.kind == TrashJobKind::MoveTo))
    {
        duetos::drivers::video::NotifyShowKind("paste: blocked (protected or canary path)",
                                               duetos::drivers::video::NotifyKind::Error);
    }
    else if (rc == trash::MoveResult::Blocked)
    {
        duetos::drivers::video::NotifyShowKind("folder: blocked (protected or canary file inside); nothing changed",
                                               duetos::drivers::video::NotifyKind::Error);
    }
    else if (rc == trash::MoveResult::TooBig)
    {
        duetos::drivers::video::NotifyShowKind("folder: too deep or too many entries; nothing changed",
                                               duetos::drivers::video::NotifyKind::Warning);
    }
    else if (rc == trash::MoveResult::PathTooLong && dir)
    {
        duetos::drivers::video::NotifyShowKind("folder: a path inside would be too long; nothing changed",
                                               duetos::drivers::video::NotifyKind::Warning);
    }
    else if (rc == trash::MoveResult::IntoItself)
    {
        duetos::drivers::video::NotifyShowKind("paste: a folder cannot go inside itself",
                                               duetos::drivers::video::NotifyKind::Warning);
    }
    else if (rc == trash::MoveResult::Collision && dir_rename)
    {
        duetos::drivers::video::NotifyShowKind("rename: that name is already here",
                                               duetos::drivers::video::NotifyKind::Warning);
    }
    else if (rc == trash::MoveResult::Collision)
    {
        duetos::drivers::video::NotifyShowKind(kCollisionMsg[k], duetos::drivers::video::NotifyKind::Warning);
    }
    else
    {
        duetos::drivers::video::NotifyShowKind(dir_rename ? "rename failed" : kFailMsg[k],
                                               duetos::drivers::video::NotifyKind::Error);
    }
    g_trash_slot.Finish(); // `job` is not touched after this
    duetos::drivers::video::CompositorUnlock();
    if (!ok)
        duetos::drivers::video::SoundCueError();
    sched::SchedExit();
}

// Caller holds CompositorLock. Queue one trash move / restore, paste copy /
// move or empty-folder delete on a worker task. `expect` is the listed
// entry (nullptr = no identity); `dst` is the paste target (Copy / MoveTo
// only). Both paths are copied into the job before return, so the caller's
// buffers need not outlive the call. True when a worker took the job.
bool KickTrashJob(TrashJobKind kind, const char* path, const fs::fat32::DirEntry* expect, const char* dst = nullptr)
{
    // Every caller (key, menu, drop, paste) holds the compositor lock here.
    if (!FatMutationAllowed(true))
        return false;
    TrashJob job{};
    u32 i = 0;
    for (; path[i] != '\0'; ++i)
    {
        if (i + 1 >= sizeof(job.path))
        {
            duetos::drivers::video::NotifyShowKind("files: path too long", duetos::drivers::video::NotifyKind::Error);
            return false;
        }
        job.path[i] = path[i];
    }
    job.path[i] = '\0';
    for (i = 0; dst != nullptr && dst[i] != '\0'; ++i)
    {
        if (i + 1 >= sizeof(job.dst))
        {
            duetos::drivers::video::NotifyShowKind("files: path too long", duetos::drivers::video::NotifyKind::Error);
            return false;
        }
        job.dst[i] = dst[i];
    }
    job.kind = kind;
    if (expect != nullptr)
        job.expect = *expect;
    if (!g_trash_slot.TryStart(job))
    {
        duetos::drivers::video::NotifyShowKind("files: busy with another file job, try again",
                                               duetos::drivers::video::NotifyKind::Warning);
        return false;
    }
    if (!sched::SchedCreate(TrashJobWorker, nullptr, "files-trash").created)
    {
        g_trash_slot.Abort();
        duetos::drivers::video::NotifyShowKind("files: cannot start worker", duetos::drivers::video::NotifyKind::Error);
        return false;
    }
    // Indexed by TrashJobKind.
    static constexpr const char* kStartMsg[] = {"moving to trash...", "restoring...", "copying...", "moving...",
                                                "deleting folder..."};
    duetos::drivers::video::NotifyShow(kStartMsg[static_cast<u32>(kind)]);
    return true;
}

// The canary tripwire and the persistence-path deny rule the rename flow
// enforces (OnFat32RenameDialogResult), for one volume path: a cut must not
// move a canary file away, and a paste must not drop a file into a
// protected persistence path.
//
// The matchers compare text against entries anchored at the volume root
// ("/canary/", "/etc/init.d/", "/init.cfg"), and callers spell a volume
// path both ways: "/SUB/A.TXT" from the listing, bare "SUB/A.TXT" from a
// trash origin record, the restore-to-root fallback and a root file opened
// in Notes. Every spelling is judged as the '/'-led one, so a bare path
// cannot slip past an anchored entry. A path too long to judge whole is
// refused (the matchers would cut it and lose its leaf).
bool FatTargetProtected(const char* path)
{
    if (path == nullptr || path[0] == '\0')
        return false;
    constexpr u32 kCanonCap = 1024; // the matchers' own normalise bound
    char canon[kCanonCap];
    u32 n = 0;
    canon[n++] = '/';
    const char* p = path;
    while (*p == '/' || *p == '\\')
        ++p;
    for (; *p != '\0'; ++p)
    {
        if (n + 1 >= kCanonCap)
            return true;
        canon[n++] = *p;
    }
    canon[n] = '\0';
    if (duetos::security::CanaryMatchesPath(canon) || duetos::security::CanaryMatchesSuspiciousExtension(canon))
        return true;
    return duetos::security::PersistenceModeRead() == duetos::security::PersistenceMode::Deny &&
           duetos::security::PersistenceMatchesPath(canon);
}

// Caller holds CompositorLock. Remember disk-view entry `raw_idx` for a
// later paste; nothing touches the disk until then.
bool ClipFat32Raw(u32 raw_idx, bool cut)
{
    namespace video = duetos::drivers::video;
    if (g_state.mode != Mode::Fat32)
    {
        video::NotifyShowKind("copy: only disk files can be copied", video::NotifyKind::Warning);
        return true;
    }
    if (raw_idx >= g_state.fat_count)
        return false;
    const auto& e = g_state.fat_entries[raw_idx];
    // A folder is clipped like a file; the worker copies the whole tree or
    // moves its record (trash::DirCopy / DirMove) and screens every entry.
    char path[kFat32PathCap];
    const fpath::PathStatus st = BuildFat32EntryPath(e.name, path, sizeof(path));
    if (st != fpath::PathStatus::Ok)
    {
        video::NotifyShowKind(PathStatusMessage(st, "copy: path too long"), video::NotifyKind::Error);
        return true;
    }
    if (cut && FatTargetProtected(path))
    {
        video::NotifyShowKind("cut: blocked (protected or canary file)", video::NotifyKind::Error);
        return true;
    }
    u32 i = 0;
    for (; path[i] != '\0' && i + 1 < sizeof(g_clip.path); ++i) // same cap: always fits
        g_clip.path[i] = path[i];
    g_clip.path[i] = '\0';
    g_clip.entry = e;
    g_clip.cut = cut;
    g_clip.session_generation = duetos::core::AuthCurrentSession().generation;
    g_clip.live = true;
    video::NotifyShow(cut ? "cut: open a folder, right-click empty space, PASTE"
                          : "copied: open a folder, right-click empty space, PASTE");
    return true;
}

// Caller holds CompositorLock. Paste the remembered file into the folder
// being browsed; the verified copy / move runs on the worker and never
// overwrites.
bool PasteFat32()
{
    namespace video = duetos::drivers::video;
    if (g_clip.live && duetos::core::AuthCurrentSession().generation != g_clip.session_generation)
    {
        g_clip = FilesClip{}; // the previous user's selection is not this user's
        video::NotifyShowKind("paste: clipboard was from another session", video::NotifyKind::Warning);
        return true;
    }
    if (!g_clip.live)
    {
        video::NotifyShow("paste: nothing copied");
        return true;
    }
    if (g_state.mode != Mode::Fat32)
    {
        video::NotifyShowKind("paste: open a disk folder first", video::NotifyKind::Warning);
        return true;
    }
    const char* leaf = g_clip.path;
    for (const char* p = g_clip.path; *p != '\0'; ++p)
    {
        if (*p == '/')
            leaf = p + 1;
    }
    char dst[kFat32PathCap];
    const fpath::PathStatus st = BuildFat32EntryPath(leaf, dst, sizeof(dst));
    if (st != fpath::PathStatus::Ok)
    {
        video::NotifyShowKind(PathStatusMessage(st, "paste: path too long"), video::NotifyKind::Error);
        return true;
    }
    if (ux::StrEqCi(dst, g_clip.path))
    {
        video::NotifyShowKind(g_clip.cut ? "paste: already in this folder"
                                         : "paste: a file with that name is already here",
                              video::NotifyKind::Warning);
        return true;
    }
    if (FatTargetProtected(dst) || (g_clip.cut && FatTargetProtected(g_clip.path)))
    {
        video::NotifyShowKind("paste: blocked (protected or canary path)", video::NotifyKind::Error);
        return true;
    }
    // A clipped folder cannot be pasted into itself or a folder inside it.
    // The folder being browsed is on the path stack by cluster, so no name
    // compare is needed (the worker checks again on the volume).
    if ((g_clip.entry.attributes & 0x10) != 0)
    {
        for (u32 d = 0; d < g_state.fat_depth && d < kMaxDepth; ++d)
        {
            if (g_state.fat_path_clusters[d] == g_clip.entry.first_cluster)
            {
                video::NotifyShowKind("paste: a folder cannot go inside itself", video::NotifyKind::Warning);
                return true;
            }
        }
    }
    KickTrashJob(g_clip.cut ? TrashJobKind::MoveTo : TrashJobKind::Copy, g_clip.path, &g_clip.entry, dst);
    return true;
}

// Soft-delete the selected disk-view item by moving it to the
// trash bin (`/TRASH/<name>`). On collision (a trash entry with
// the same name), reports a notify so the user can empty first.
// Used by the Pending::DeleteToTrash path — what was previously
// a permanent Fat32DeleteAtPath.
bool TrashSelectedFat32()
{
    namespace fat = fs::fat32;
    if (g_state.pending_mode != Mode::Fat32)
        return false;
    if (g_state.pending_idx >= g_state.fat_count || g_state.pending_slot_pos == 0u)
    {
        duetos::drivers::video::NotifyShowKind("delete cancelled: selection changed",
                                               duetos::drivers::video::NotifyKind::Warning);
        return true;
    }
    const auto& e = g_state.fat_entries[g_state.pending_idx];
    if (e.slot_pos != g_state.pending_slot_pos || e.slot_gen != g_state.pending_slot_gen ||
        FilesNameCmpCi(e.name, g_state.pending_name) != 0)
    {
        duetos::drivers::video::NotifyShowKind("delete cancelled: selection changed",
                                               duetos::drivers::video::NotifyKind::Warning);
        return true;
    }
    if ((e.attributes & 0x10) != 0)
    {
        // Folders never go to /TRASH (it holds regular files only): the
        // folder and everything in it are deleted for good, which is what
        // the Y-confirm prompt said. On the worker, like every other FAT32
        // job; it refuses the whole delete when a protected or canary file
        // is inside.
        char dir_path[kFat32PathCap];
        const fpath::PathStatus dst = BuildFat32EntryPath(e.name, dir_path, sizeof(dir_path));
        if (dst != fpath::PathStatus::Ok)
        {
            duetos::drivers::video::NotifyShowKind(PathStatusMessage(dst, "delete: path too long"),
                                                   duetos::drivers::video::NotifyKind::Error);
            return true;
        }
        KickTrashJob(TrashJobKind::RmDir, dir_path, &e);
        return true;
    }
    const fat::Volume* v = fat::Fat32Volume(0);
    if (v == nullptr)
        return false;
    // Full volume-relative path of the entry in the directory being
    // browsed ("/SUB/A.TXT"), never a bare root-relative leaf: the
    // leaf alone trashed /A.TXT (or nothing) while browsing SUB.
    // The full name is used, not a 16-byte truncated copy.
    char src_path[kFat32PathCap];
    const fpath::PathStatus st = BuildFat32EntryPath(e.name, src_path, sizeof(src_path));
    if (st != fpath::PathStatus::Ok)
    {
        duetos::drivers::video::NotifyShowKind(PathStatusMessage(st, "trash: path too long"),
                                               duetos::drivers::video::NotifyKind::Error);
        return true;
    }
    if (FatTargetProtected(src_path))
    {
        duetos::drivers::video::NotifyShowKind("trash blocked: protected or canary file",
                                               duetos::drivers::video::NotifyKind::Error);
        return true;
    }
    // Pass the listed entry so TrashMoveScreened moves only that incarnation
    // and screens canary/persistence protection under the volume hold.
    KickTrashJob(TrashJobKind::Move, src_path, &e);
    return true;
}

bool RestoreTrashRaw(u32 raw_idx)
{
    namespace fat = fs::fat32;
    if (raw_idx >= g_state.trash_count)
        return false;
    const fat::Volume* v = fat::Fat32Volume(0);
    if (v == nullptr)
        return false;
    // Full trash entry name (a 16-byte truncated copy named a
    // different, or no, file for long names). A name that fills the
    // decoder buffer may itself be cut, so it is refused too.
    const char* name = g_state.trash_entries[raw_idx].name;
    if (fpath::NameMayBeTruncated(name, sizeof(g_state.trash_entries[raw_idx].name)))
    {
        duetos::drivers::video::NotifyShowKind(PathStatusMessage(fpath::PathStatus::InexactName, ""),
                                               duetos::drivers::video::NotifyKind::Error);
        return true;
    }
    // Runs on a worker, off this CompositorLock hold; the worker re-lists
    // both the trash and the disk view when it is done.
    KickTrashJob(TrashJobKind::Restore, name, nullptr);
    return true;
}

bool RestoreSelectedTrash()
{
    const u32 raw_idx = FilteredToRaw(g_state.trash_selection);
    return RestoreTrashRaw(raw_idx);
}

bool PermDeleteSelectedTrash()
{
    namespace fat = fs::fat32;
    if (g_state.pending_mode != Mode::Trash)
        return false;
    if (g_state.pending_idx >= g_state.trash_count || g_state.pending_slot_pos == 0u)
    {
        duetos::drivers::video::NotifyShowKind("perm-delete cancelled: selection changed",
                                               duetos::drivers::video::NotifyKind::Warning);
        return true;
    }
    const auto& e = g_state.trash_entries[g_state.pending_idx];
    if (e.slot_pos != g_state.pending_slot_pos || e.slot_gen != g_state.pending_slot_gen ||
        FilesNameCmpCi(e.name, g_state.pending_name) != 0)
    {
        duetos::drivers::video::NotifyShowKind("perm-delete cancelled: selection changed",
                                               duetos::drivers::video::NotifyKind::Warning);
        return true;
    }
    const fat::Volume* v = fat::Fat32Volume(0);
    if (v == nullptr)
        return false;
    if (!FatMutationAllowed(true))
        return true;
    // A name that fills the decoder buffer may be cut and name a sibling.
    if (fpath::NameMayBeTruncated(e.name, sizeof(e.name)))
    {
        duetos::drivers::video::NotifyShowKind(PathStatusMessage(fpath::PathStatus::InexactName, ""),
                                               duetos::drivers::video::NotifyKind::Error);
        return true;
    }
    const bool ok = duetos::apps::trash::TrashPermDeleteIf(v, e.name, &e);
    if (ok)
    {
        duetos::drivers::video::NotifyShow("permanently deleted");
        const u32 prev = g_state.trash_selection;
        RescanTrash();
        const u32 vis_n = ModeCount();
        g_state.trash_selection = ux::ClampSelection(prev, vis_n);
    }
    else
    {
        duetos::drivers::video::NotifyShowKind("perm-delete failed", duetos::drivers::video::NotifyKind::Error);
    }
    return true;
}

void EmptyTrashAll()
{
    namespace fat = fs::fat32;
    const fat::Volume* v = fat::Fat32Volume(0);
    if (v == nullptr)
    {
        duetos::drivers::video::NotifyShow("no FAT32 volume");
        return;
    }
    if (!FatMutationAllowed(true))
        return;
    const u32 deleted = duetos::apps::trash::TrashEmpty(v);
    if (deleted > 0)
    {
        duetos::drivers::video::NotifyShow("trash emptied");
    }
    else
    {
        duetos::drivers::video::NotifyShow("trash already empty");
    }
    RescanTrash();
    g_state.trash_selection = 0;
}

// Build canonical absolute path for a child `name` under the current ramfs
// directory (e.g. "/scratch/foo.txt") for security-wall evaluation. Fails
// closed on null/empty name, embedded separators, or buffer overflow.
bool BuildRamfsEntryPath(const char* name, char* out, u32 out_cap)
{
    if (name == nullptr || name[0] == '\0' || out == nullptr || out_cap < 3u)
        return false;
    for (u32 i = 0; name[i] != '\0'; ++i)
    {
        if (name[i] == '/' || name[i] == '\\')
            return false;
    }
    u32 o = 0;
    out[o++] = '/';
    for (u32 d = 1; d < g_state.ramfs_depth; ++d)
    {
        const duetos::fs::RamfsNode* node = g_state.ramfs_stack[d];
        if (node == nullptr || node->name == nullptr || node->name[0] == '\0')
            continue;
        for (u32 j = 0; node->name[j] != '\0'; ++j)
        {
            if (o + 2u >= out_cap)
            {
                out[0] = '\0';
                return false;
            }
            out[o++] = node->name[j];
        }
        if (o + 2u >= out_cap)
        {
            out[0] = '\0';
            return false;
        }
        out[o++] = '/';
    }
    for (u32 j = 0; name[j] != '\0'; ++j)
    {
        if (o + 1u >= out_cap)
        {
            out[0] = '\0';
            return false;
        }
        out[o++] = name[j];
    }
    out[o] = '\0';
    return true;
}

// Evaluate canary and persistence-policy walls before arming or executing a
// writable ramfs unlink. Returns true if deletion MUST be blocked.
bool RamfsDeleteBlockedBySecurity(const char* full_path, const char** out_reason)
{
    if (full_path == nullptr || full_path[0] == '\0')
    {
        if (out_reason != nullptr)
            *out_reason = "delete blocked (invalid path)";
        return true;
    }
    if (duetos::security::CanaryMatchesPath(full_path) || duetos::security::CanaryMatchesSuspiciousExtension(full_path))
    {
        if (out_reason != nullptr)
            *out_reason = "delete blocked (canary/protected)";
        return true;
    }
    if (duetos::security::PersistenceModeRead() == duetos::security::PersistenceMode::Deny &&
        duetos::security::PersistenceMatchesPath(full_path))
    {
        if (out_reason != nullptr)
            *out_reason = "delete blocked (persistence policy)";
        return true;
    }
    return false;
}

// Arm two-step Y-confirmation for deleting a writable ramfs entry (`/scratch`).
// Enforces read-only directory checks, canary/persistence walls, and live node
// mutability before arming `Pending::DeleteRamfs`.
bool ArmDeleteRamfsRaw(u32 raw_idx)
{
    if (g_state.mode != Mode::Ramfs)
        return false;
    const duetos::fs::RamfsNode* cur = RamfsCur();
    if (cur == nullptr)
        return false;
    if (!IsWritableRamfsDir(cur))
    {
        duetos::drivers::video::NotifyShowKind("protected system entry (read-only)",
                                               duetos::drivers::video::NotifyKind::Warning);
        duetos::drivers::video::SoundCueError();
        duetos::arch::SerialWrite("[files] ramfs delete refused: read-only directory\n");
        return false;
    }

    u32 snap_n = 0;
    if (!duetos::fs::RamfsSnapshotWritableDir(g_ramfs_delete_snap, duetos::fs::kRamfsDynamicCap, &snap_n))
        return false;
    if (raw_idx >= snap_n || g_ramfs_delete_snap[raw_idx].name[0] == '\0')
        return false;

    const char* name = g_ramfs_delete_snap[raw_idx].name;
    char full_path[128] = {};
    if (!BuildRamfsEntryPath(name, full_path, sizeof(full_path)))
    {
        duetos::drivers::video::NotifyShowKind("delete blocked (invalid path)",
                                               duetos::drivers::video::NotifyKind::Error);
        duetos::drivers::video::SoundCueError();
        return false;
    }

    const char* block_reason = nullptr;
    if (RamfsDeleteBlockedBySecurity(full_path, &block_reason))
    {
        duetos::drivers::video::NotifyShowKind(block_reason, duetos::drivers::video::NotifyKind::Error);
        duetos::drivers::video::SoundCueError();
        duetos::arch::SerialWrite("[files] ramfs delete blocked: ");
        duetos::arch::SerialWrite(full_path);
        duetos::arch::SerialWrite("\n");
        return false;
    }

    u64 nlen = 0;
    while (nlen < duetos::fs::kRamfsDynamicNameMax && name[nlen] != '\0')
        ++nlen;
    const duetos::fs::RamfsNode* wsel = duetos::fs::RamfsFindWritableChild(name, nlen);
    if (wsel == nullptr)
    {
        duetos::drivers::video::NotifyShowKind("entry not found", duetos::drivers::video::NotifyKind::Warning);
        return false;
    }
    if (!duetos::fs::RamfsIsNodeMutable(wsel))
    {
        duetos::drivers::video::NotifyShowKind("protected system entry (read-only)",
                                               duetos::drivers::video::NotifyKind::Warning);
        duetos::drivers::video::SoundCueError();
        return false;
    }

    g_state.pending = Pending::DeleteRamfs;
    g_state.pending_idx = raw_idx;
    u32 k = 0;
    for (; k + 1u < sizeof(g_state.pending_ramfs_name) && name[k] != '\0'; ++k)
        g_state.pending_ramfs_name[k] = name[k];
    g_state.pending_ramfs_name[k] = '\0';
    duetos::drivers::video::NotifyShow("press Y to delete ramfs file");
    duetos::arch::SerialWrite("[files] ramfs delete armed: ");
    duetos::arch::SerialWrite(full_path);
    duetos::arch::SerialWrite("\n");
    return true;
}

// Execute a previously armed `Pending::DeleteRamfs` after Y-confirmation.
// Re-validates writable dir, security guards, and live mutability before unlink.
bool ConfirmDeleteRamfs()
{
    char target_name[duetos::fs::kRamfsDynamicNameMax] = {};
    u32 k = 0;
    for (; k + 1u < sizeof(target_name) && g_state.pending_ramfs_name[k] != '\0'; ++k)
        target_name[k] = g_state.pending_ramfs_name[k];
    target_name[k] = '\0';
    g_state.pending_ramfs_name[0] = '\0';

    if (g_state.mode != Mode::Ramfs || target_name[0] == '\0')
        return false;
    const duetos::fs::RamfsNode* cur = RamfsCur();
    if (!IsWritableRamfsDir(cur))
    {
        duetos::drivers::video::NotifyShowKind("protected system entry (read-only)",
                                               duetos::drivers::video::NotifyKind::Warning);
        duetos::drivers::video::SoundCueError();
        return false;
    }

    char full_path[128] = {};
    const char* block_reason = nullptr;
    if (!BuildRamfsEntryPath(target_name, full_path, sizeof(full_path)) ||
        RamfsDeleteBlockedBySecurity(full_path, &block_reason))
    {
        duetos::drivers::video::NotifyShowKind(block_reason ? block_reason : "delete blocked",
                                               duetos::drivers::video::NotifyKind::Error);
        duetos::drivers::video::SoundCueError();
        return false;
    }

    const duetos::fs::RamfsNode* wsel = duetos::fs::RamfsFindWritableChild(target_name, k);
    if (wsel != nullptr && !duetos::fs::RamfsIsNodeMutable(wsel))
    {
        duetos::drivers::video::NotifyShowKind("protected system entry (read-only)",
                                               duetos::drivers::video::NotifyKind::Warning);
        duetos::drivers::video::SoundCueError();
        return false;
    }

    const duetos::fs::RamfsStatus st = duetos::fs::RamfsUnlink(cur, target_name);
    if (st == duetos::fs::RamfsStatus::Ok)
    {
        InvalidateQuickLookCache();
        g_state.ramfs_selection = ux::ClampSelection(g_state.ramfs_selection, ModeCount());
        duetos::drivers::video::NotifyShow("deleted");
        duetos::arch::SerialWrite("[files] ramfs unlink OK\n");
        return true;
    }
    if (st == duetos::fs::RamfsStatus::ReadOnly)
    {
        duetos::drivers::video::NotifyShowKind("protected system entry (read-only)",
                                               duetos::drivers::video::NotifyKind::Warning);
    }
    else if (st == duetos::fs::RamfsStatus::NotEmpty)
    {
        duetos::drivers::video::NotifyShowKind("directory not empty", duetos::drivers::video::NotifyKind::Warning);
    }
    else
    {
        duetos::drivers::video::NotifyShowKind("delete failed", duetos::drivers::video::NotifyKind::Error);
    }
    duetos::drivers::video::SoundCueError();
    return false;
}

// ---- Pass D toolbar click trampolines (forward-declared above
// the constinit g_files). Each calls the mode-switch / action
// helper directly so the click path remains independent of the
// letter-key dispatch — letter keys now drive type-ahead, not
// view switches. Trampolines exist (rather than binding the
// helper directly) because AppButton's `on_click` is
// `void(*)()`, not the helper's signature.

void ClickModeRam()
{
    SwitchToRam();
}
void ClickModeDisk()
{
    SwitchToDisk();
}
void ClickModeTrash()
{
    SwitchToTrash();
}
void ClickModeDrive()
{
    SwitchToDrive();
}
void ClickRefresh()
{
    InvalidateQuickLookCache();
    // Refresh is mode-dependent: disk view rescans FAT32, trash
    // view rescans the bin; other views have no backend to re-read.
    if (g_state.mode == Mode::Fat32)
    {
        const u32 prev_sel = g_state.fat_selection;
        RescanFat32();
        if (prev_sel >= g_state.fat_count)
            g_state.fat_selection = (g_state.fat_count > 0) ? (g_state.fat_count - 1) : 0;
        else
            g_state.fat_selection = prev_sel;
        TypeaheadReset();
        duetos::drivers::video::NotifyShow("files: rescan");
    }
    else if (g_state.mode == Mode::Trash)
    {
        RescanTrash();
        TypeaheadReset();
        duetos::drivers::video::NotifyShow("files: rescan");
    }
}
// Breadcrumb navigation. Both route through the keyboard surface that
// already owns the semantics — Backspace is the mode-agnostic
// "go up", ']' is FAT32's forward-history step — so the click and the
// key can never drift apart. Forward is a genuine no-op outside FAT32
// (only that mode keeps a visit history), which is why the button is
// painted disabled there rather than silently doing nothing.
void ClickNavBack()
{
    duetos::apps::files::FilesFeedChar(static_cast<char>(0x08));
}

void ClickNavForward()
{
    duetos::apps::files::FilesFeedChar(']');
}

void ClickSort()
{
    // Cycle sort mode. Mirrors the sort logic previously in
    // FilesFeedChar('s') — extracted so the toolbar can call it
    // without going through the letter-key dispatch.
    const auto next = static_cast<u8>(g_state.sort) + 1;
    g_state.sort = (next >= static_cast<u8>(SortMode::kCount)) ? SortMode::Name : static_cast<SortMode>(next);
    char saved_name[128] = {};
    u32 nlen = 0;
    if (g_state.mode == Mode::Fat32 && g_state.fat_selection < g_state.fat_count)
    {
        const char* sn = g_state.fat_entries[g_state.fat_selection].name;
        for (; nlen + 1 < sizeof(saved_name) && sn[nlen] != '\0'; ++nlen)
            saved_name[nlen] = sn[nlen];
    }
    else if (g_state.mode == Mode::Trash && g_state.trash_selection < g_state.trash_count)
    {
        const char* sn = g_state.trash_entries[g_state.trash_selection].name;
        for (; nlen + 1 < sizeof(saved_name) && sn[nlen] != '\0'; ++nlen)
            saved_name[nlen] = sn[nlen];
    }
    SortFat32Entries();
    SortTrashEntries();
    if (nlen > 0)
    {
        if (g_state.mode == Mode::Fat32)
        {
            for (u32 i = 0; i < g_state.fat_count; ++i)
            {
                if (FilesNameCmpCi(g_state.fat_entries[i].name, saved_name) == 0)
                {
                    g_state.fat_selection = i;
                    break;
                }
            }
        }
        else if (g_state.mode == Mode::Trash)
        {
            for (u32 i = 0; i < g_state.trash_count; ++i)
            {
                if (FilesNameCmpCi(g_state.trash_entries[i].name, saved_name) == 0)
                {
                    g_state.trash_selection = i;
                    break;
                }
            }
        }
    }
    ClearPending();
    TypeaheadReset();
    char msg[32];
    u32 mo = 0;
    const char* lead = "files: sort by ";
    for (u32 i = 0; lead[i] != '\0' && mo + 1 < sizeof(msg); ++i)
        msg[mo++] = lead[i];
    const char* sname = SortModeName(g_state.sort);
    for (u32 i = 0; sname[i] != '\0' && mo + 1 < sizeof(msg); ++i)
        msg[mo++] = sname[i];
    msg[mo] = '\0';
    duetos::drivers::video::NotifyShow(msg);
}

fpath::PathStatus BuildFat32EntryPath(const char* name, char* out, u32 out_cap, bool slash_at_root)
{
    // A folder or leaf name that is not known exactly could name a
    // sibling; BuildExactPath refuses rather than build a plausible
    // wrong path, and refuses a path that does not fit `out`.
    const char* dirs[kMaxDepth];
    for (u32 d = 0; d < g_state.fat_depth; ++d)
        dirs[d] = g_state.fat_path_names[d];
    return fpath::BuildExactPath(dirs, g_state.fat_path_exact, g_state.fat_depth, name,
                                 sizeof(fs::fat32::DirEntry::name), slash_at_root, out, out_cap);
}

// User-facing reason BuildFat32EntryPath refused; `overflow_msg` covers
// a path that is exact but too long for the caller's buffer.
const char* PathStatusMessage(fpath::PathStatus st, const char* overflow_msg)
{
    switch (st)
    {
    case fpath::PathStatus::InexactFolder:
        return "folder name not exact; open it from its parent";
    case fpath::PathStatus::InexactName:
        return "name too long to address exactly";
    default:
        return overflow_msg;
    }
}

constinit u32 g_rename_raw_row = 0;
constinit u32 g_rename_cluster = 0;
constinit bool g_rename_active = false;
constinit char g_rename_old_name[128] = {};

void OnFat32RenameDialogResult(duetos::drivers::video::DialogResult r, const char* text, void* /*user*/)
{
    namespace fat = duetos::fs::fat32;
    char src[256];
    char dst[256];
    u32 scan_cluster = 0;
    u32 scan_depth = 0;

    {
        duetos::drivers::video::CompositorLock();
        const bool was_active = g_rename_active;
        g_rename_active = false;
        if (!was_active || r != duetos::drivers::video::DialogResult::Ok || text == nullptr)
        {
            g_rename_old_name[0] = '\0';
            duetos::drivers::video::NotifyShow("rename cancelled");
            duetos::drivers::video::CompositorUnlock();
            return;
        }
        if (!FatMutationAllowed(true))
        {
            g_rename_old_name[0] = '\0';
            duetos::drivers::video::CompositorUnlock();
            return;
        }

        const ux::RenameRejectReason syn = ux::ValidateNewFilename(text, ux::kFilesNameMaxLen);
        if (syn != ux::RenameRejectReason::Ok)
        {
            g_rename_old_name[0] = '\0';
            duetos::drivers::video::NotifyShowKind(ux::RenameRejectMessage(syn),
                                                   duetos::drivers::video::NotifyKind::Error);
            duetos::drivers::video::CompositorUnlock();
            duetos::drivers::video::SoundCueError();
            duetos::arch::SerialWrite("[files] rename rejected: ");
            duetos::arch::SerialWrite(ux::RenameRejectMessage(syn));
            duetos::arch::SerialWrite("\n");
            return;
        }

        if (g_state.mode != Mode::Fat32 || Fat32CurrentCluster() != g_rename_cluster ||
            g_rename_raw_row >= g_state.fat_count ||
            !ux::StrEqCi(g_state.fat_entries[g_rename_raw_row].name, g_rename_old_name, sizeof(g_rename_old_name)))
        {
            g_rename_old_name[0] = '\0';
            duetos::drivers::video::NotifyShowKind("rename: directory changed",
                                                   duetos::drivers::video::NotifyKind::Error);
            duetos::drivers::video::CompositorUnlock();
            duetos::drivers::video::SoundCueError();
            return;
        }
        g_rename_old_name[0] = '\0';

        const auto& cur = g_state.fat_entries[g_rename_raw_row];
        const bool is_dir = (cur.attributes & 0x10) != 0;

        fpath::PathStatus path_st = BuildFat32EntryPath(cur.name, src, sizeof(src));
        if (path_st == fpath::PathStatus::Ok)
            path_st = BuildFat32EntryPath(text, dst, sizeof(dst));
        if (path_st != fpath::PathStatus::Ok)
        {
            duetos::drivers::video::NotifyShowKind(
                PathStatusMessage(path_st, ux::RenameRejectMessage(ux::RenameRejectReason::PathOverflow)),
                duetos::drivers::video::NotifyKind::Error);
            duetos::drivers::video::CompositorUnlock();
            duetos::drivers::video::SoundCueError();
            return;
        }

        const char* siblings[kFatMax];
        for (u32 i = 0; i < g_state.fat_count; ++i)
            siblings[i] = g_state.fat_entries[i].name;

        const bool canary_blocked =
            duetos::security::CanaryMatchesPath(src) || duetos::security::CanaryMatchesSuspiciousExtension(src) ||
            duetos::security::CanaryMatchesPath(dst) || duetos::security::CanaryMatchesSuspiciousExtension(dst);
        const bool persist_deny =
            (duetos::security::PersistenceModeRead() == duetos::security::PersistenceMode::Deny) &&
            (duetos::security::PersistenceMatchesPath(src) || duetos::security::PersistenceMatchesPath(dst));

        // A folder is renamed by the worker (below), so the validator's
        // "folders cannot be renamed" rule is not asked for.
        const ux::RenameRejectReason pre_reason =
            ux::ValidateRenameRequest(cur.name, text, siblings, g_state.fat_count, false, false, canary_blocked,
                                      persist_deny, false, ux::kFilesNameMaxLen);
        // A folder may change letter case only: the worker rewrites its record.
        bool respell = false;
        if (is_dir && pre_reason == ux::RenameRejectReason::SameName)
        {
            u32 i = 0;
            while (text[i] != '\0' && text[i] == cur.name[i])
                ++i;
            respell = text[i] != cur.name[i];
        }
        if (pre_reason != ux::RenameRejectReason::Ok && !respell)
        {
            const duetos::drivers::video::NotifyKind kind = (pre_reason == ux::RenameRejectReason::SameName)
                                                                ? duetos::drivers::video::NotifyKind::Info
                                                                : duetos::drivers::video::NotifyKind::Error;
            duetos::drivers::video::NotifyShowKind(ux::RenameRejectMessage(pre_reason), kind);
            duetos::drivers::video::CompositorUnlock();
            if (pre_reason != ux::RenameRejectReason::SameName)
                duetos::drivers::video::SoundCueError();
            duetos::arch::SerialWrite("[files] rename rejected: ");
            duetos::arch::SerialWrite(ux::RenameRejectMessage(pre_reason));
            duetos::arch::SerialWrite("\n");
            return;
        }
        if (is_dir)
        {
            // The worker screens the whole tree and renames the folder in
            // place (trash::DirMove), off this lock. KickTrashJob repeats the
            // admin check, refuses when busy and toasts.
            KickTrashJob(TrashJobKind::MoveTo, src, &cur, dst);
            duetos::drivers::video::CompositorUnlock();
            return;
        }
        scan_cluster = Fat32CurrentCluster();
        scan_depth = g_state.fat_depth;
        duetos::drivers::video::CompositorUnlock();
    }

    const fat::Volume* v = fat::Fat32Volume(0);
    if (v == nullptr || fat::Fat32VolumeIsReadOnly(v))
    {
        const ux::RenameRejectReason ro_reason = ux::RenameRejectReason::ReadOnlyFs;
        duetos::drivers::video::CompositorLock();
        duetos::drivers::video::NotifyShowKind((v == nullptr) ? "rename: no FAT32 volume"
                                                              : ux::RenameRejectMessage(ro_reason),
                                               duetos::drivers::video::NotifyKind::Error);
        duetos::drivers::video::CompositorUnlock();
        duetos::drivers::video::SoundCueError();
        return;
    }

    fat::DirEntry dst_probe{};
    if (fat::Fat32LookupPath(v, dst, &dst_probe))
    {
        const char* dup_msg = ux::RenameRejectMessage(ux::RenameRejectReason::Collision);
        duetos::drivers::video::CompositorLock();
        duetos::drivers::video::NotifyShowKind(dup_msg, duetos::drivers::video::NotifyKind::Error);
        duetos::drivers::video::CompositorUnlock();
        duetos::drivers::video::SoundCueError();
        duetos::arch::SerialWrite("[files] rename rejected: ");
        duetos::arch::SerialWrite(dup_msg);
        duetos::arch::SerialWrite("\n");
        return;
    }

    // The admin check above ran under the lock, before it was dropped for
    // the FAT32 work: re-check at the mutation itself.
    if (!FatMutationAllowed(false))
        return;
    const bool ok = fat::Fat32RenameAtPath(v, src, dst);
    fat::DirEntry staged[fat::kMaxDirEntries];
    u32 staged_n = 0;
    if (ok)
        staged_n = StageFat32Entries(scan_cluster, scan_depth, staged, fat::kMaxDirEntries);

    duetos::drivers::video::CompositorLock();
    if (ok)
    {
        if (Fat32CurrentCluster() == scan_cluster && g_state.fat_depth == scan_depth)
        {
            CommitFat32Entries(staged, staged_n);
            for (u32 i = 0; i < g_state.fat_count; ++i)
            {
                if (ux::StrEqCi(g_state.fat_entries[i].name, text, sizeof(g_state.fat_entries[i].name)))
                {
                    u32 vis_idx = 0;
                    if (RawToFiltered(i, &vis_idx))
                        g_state.fat_selection = vis_idx;
                    break;
                }
            }
        }
        duetos::drivers::video::NotifyShow("renamed");
        duetos::drivers::video::CompositorUnlock();
        duetos::arch::SerialWrite("[files] rename ok: ");
        duetos::arch::SerialWrite(src);
        duetos::arch::SerialWrite(" -> ");
        duetos::arch::SerialWrite(dst);
        duetos::arch::SerialWrite("\n");
    }
    else
    {
        duetos::drivers::video::NotifyShowKind("rename failed", duetos::drivers::video::NotifyKind::Error);
        duetos::drivers::video::CompositorUnlock();
        duetos::drivers::video::SoundCueError();
        duetos::arch::SerialWrite("[files] rename FAILED: ");
        duetos::arch::SerialWrite(src);
        duetos::arch::SerialWrite(" -> ");
        duetos::arch::SerialWrite(dst);
        duetos::arch::SerialWrite("\n");
    }
}

bool StartRenameForRawRow(u32 raw_idx)
{
    if (g_rename_active || duetos::drivers::video::DialogIsActive())
    {
        duetos::drivers::video::NotifyShowKind("rename: dialog already active",
                                               duetos::drivers::video::NotifyKind::Warning);
        return false;
    }
    if (g_state.mode == Mode::Ramfs)
    {
        duetos::drivers::video::NotifyShowKind(ux::RenameRejectMessage(ux::RenameRejectReason::ReadOnlyFs),
                                               duetos::drivers::video::NotifyKind::Warning);
        duetos::drivers::video::SoundCueError();
        return false;
    }
    if (g_state.mode == Mode::DuetFs)
    {
        duetos::drivers::video::NotifyShowKind("rename: DuetFS view is read-only",
                                               duetos::drivers::video::NotifyKind::Warning);
        duetos::drivers::video::SoundCueError();
        return false;
    }
    if (g_state.mode == Mode::Trash)
    {
        duetos::drivers::video::NotifyShowKind("rename: restore from trash first",
                                               duetos::drivers::video::NotifyKind::Warning);
        duetos::drivers::video::SoundCueError();
        return false;
    }
    if (g_state.mode != Mode::Fat32 || raw_idx >= g_state.fat_count)
        return false;

    namespace fat = duetos::fs::fat32;
    const fat::Volume* v = fat::Fat32Volume(0);
    if (v == nullptr || fat::Fat32VolumeIsReadOnly(v))
    {
        duetos::drivers::video::NotifyShowKind(ux::RenameRejectMessage(ux::RenameRejectReason::ReadOnlyFs),
                                               duetos::drivers::video::NotifyKind::Error);
        duetos::drivers::video::SoundCueError();
        return false;
    }

    const auto& e = g_state.fat_entries[raw_idx];

    char src[256];
    const fpath::PathStatus src_st = BuildFat32EntryPath(e.name, src, sizeof(src));
    if (src_st != fpath::PathStatus::Ok)
    {
        duetos::drivers::video::NotifyShowKind(
            PathStatusMessage(src_st, ux::RenameRejectMessage(ux::RenameRejectReason::PathOverflow)),
            duetos::drivers::video::NotifyKind::Error);
        duetos::drivers::video::SoundCueError();
        return false;
    }
    if (duetos::security::CanaryMatchesPath(src) || duetos::security::CanaryMatchesSuspiciousExtension(src))
    {
        duetos::drivers::video::NotifyShowKind(ux::RenameRejectMessage(ux::RenameRejectReason::CanaryBlocked),
                                               duetos::drivers::video::NotifyKind::Error);
        duetos::drivers::video::SoundCueError();
        return false;
    }
    if (duetos::security::PersistenceModeRead() == duetos::security::PersistenceMode::Deny &&
        duetos::security::PersistenceMatchesPath(src))
    {
        duetos::drivers::video::NotifyShowKind(ux::RenameRejectMessage(ux::RenameRejectReason::PersistenceBlocked),
                                               duetos::drivers::video::NotifyKind::Error);
        duetos::drivers::video::SoundCueError();
        return false;
    }

    if (!duetos::drivers::video::InputBoxOpen("RENAME", "Enter new name:", e.name, OnFat32RenameDialogResult, nullptr))
    {
        duetos::drivers::video::NotifyShowKind("rename: dialog busy", duetos::drivers::video::NotifyKind::Warning);
        return false;
    }
    g_rename_raw_row = raw_idx;
    g_rename_cluster = Fat32CurrentCluster();
    u32 oi = 0;
    for (; e.name[oi] != '\0' && oi + 1U < sizeof(g_rename_old_name); ++oi)
        g_rename_old_name[oi] = e.name[oi];
    g_rename_old_name[oi] = '\0';
    g_rename_active = true;
    return true;
}

} // namespace

bool FilesRenameSelected()
{
    ClearPending();
    TypeaheadReset();
    if (ModeCount() == 0)
        return false;
    const u32 sel = ModeSelection();
    if (sel >= ModeCount())
        return false;
    const u32 raw_idx = FilteredToRaw(sel);
    StartRenameForRawRow(raw_idx);
    return true;
}

void FilesInit(duetos::drivers::video::WindowHandle handle)
{
    namespace fat = fs::fat32;
    g_state.handle = handle;
    g_state.ramfs_depth = 0;
    g_state.ramfs_selection = 0;
    g_state.fat_count = 0;
    g_state.fat_selection = 0;
    g_state.fat_depth = 0;
    g_state.fat_hist_len = 0;
    g_state.fat_hist_pos = 0;
    g_state.trash_count = 0;
    g_state.trash_selection = 0;
    ClearPending();
    const duetos::fs::RamfsNode* root = duetos::fs::RamfsTrustedRoot();
    if (root != nullptr)
    {
        g_state.ramfs_stack[0] = root;
        g_state.ramfs_depth = 1;
    }
    // Default mode: if a FAT32 volume is mounted, open straight
    // into the disk view so the user immediately sees what's
    // actually saved on disk. Without a disk, fall back to the
    // RAM tree (the historical default).
    if (fat::Fat32Volume(0) != nullptr)
    {
        g_state.mode = Mode::Fat32;
        RescanFat32();
    }
    else
    {
        g_state.mode = Mode::Ramfs;
    }
    duetos::drivers::video::WindowSetContentDraw(handle, DrawFn, nullptr);
    duetos::drivers::video::WindowSetWheelHandler(handle, FilesOnWheel);
    duetos::drivers::video::WindowSetScrollHandler(handle,
                                                   [](duetos::u32 first)
                                                   {
                                                       const u32 n = ModeCount();
                                                       if (n == 0)
                                                           return;
                                                       if (first >= n)
                                                           first = n - 1;
                                                       ModeSelectionSet(first);
                                                   });
    // Drop target: a FileEntry dropped onto Files moves the
    // file into the FAT32 trash. Useful for "drag a row out
    // of FAT32 mode and drop it back" without arming the
    // X-then-Y prompt.
    duetos::drivers::video::DndRegisterDropTarget(
        handle,
        [](const duetos::drivers::video::DndPayload& p, duetos::u32 /*cx*/, duetos::u32 /*cy*/) -> bool
        {
            if (p.kind != duetos::drivers::video::DndKind::FileEntry)
                return false;
            namespace fat = duetos::fs::fat32;
            const fat::Volume* v = fat::Fat32Volume(0);
            if (v == nullptr)
            {
                duetos::drivers::video::CompositorLock();
                duetos::drivers::video::NotifyShow("trash: no FAT32 volume");
                duetos::drivers::video::CompositorUnlock();
                duetos::drivers::video::SoundCueError();
                return false;
            }
            // Only the entry Files itself started dragging is trashed, and
            // only that incarnation (identity check in TrashMove). The drop
            // callback runs without the compositor lock; the drag record is
            // written under it. The move runs on the one trash worker, like
            // every other trash entry point.
            duetos::drivers::video::CompositorLock();
            const bool known = QuickLookStrEqual(g_drag_text, p.text);
            bool queued = false;
            if (known)
            {
                if (FatTargetProtected(p.text))
                {
                    duetos::drivers::video::NotifyShowKind("trash blocked: protected or canary file",
                                                           duetos::drivers::video::NotifyKind::Error);
                }
                else
                {
                    const fat::DirEntry expect = g_drag_entry;
                    queued = KickTrashJob(TrashJobKind::Move, p.text, &expect);
                }
            }
            else
            {
                duetos::drivers::video::NotifyShowKind("trash: unknown drag source",
                                                       duetos::drivers::video::NotifyKind::Error);
            }
            duetos::drivers::video::CompositorUnlock();
            if (!queued)
                duetos::drivers::video::SoundCueError();
            return queued;
        },
        1u << static_cast<duetos::u32>(duetos::drivers::video::DndKind::FileEntry));
}

void FilesOnWheel(duetos::i32 dz, duetos::u8 modifiers)
{
    if (dz == 0)
        return;
    const A11ySelectionScope a11y_scope;
    ClearPending();
    TypeaheadReset();
    const u32 n = ModeCount();
    if (n == 0)
        return;
    const u32 step_rows = (modifiers & duetos::drivers::input::kKeyModShift) ? 1U : ux::kSmoothWheelRowsPerNotch;
    ModeSelectionSet(ux::WheelStepSelection(ModeSelection(), n, dz, step_rows));
}

duetos::drivers::video::WindowHandle FilesWindow()
{
    return g_state.handle;
}

void FilesPromoteToDisk()
{
    namespace fat = fs::fat32;
    if (g_state.mode != Mode::Ramfs)
        return; // user already switched, don't override
    if (fat::Fat32Volume(0) == nullptr)
        return;
    g_state.mode = Mode::Fat32;
    g_state.fat_selection = 0;
    g_state.fat_depth = 0;
    g_state.fat_hist_len = 0;
    g_state.fat_hist_pos = 0;
    RescanFat32();
}

bool FilesFeedArrow(bool up)
{
    // Any navigation cancels a pending prompt and clears the
    // type-ahead buffer — keeps every confirmation flow strictly
    // modal at the caret and avoids a stale prefix after the user
    // manually repositions with the arrow keys.
    ClearPending();
    TypeaheadReset();
    const u32 n = ModeCount();
    if (n == 0)
        return true;
    u32 sel = ModeSelection();
    if (up)
    {
        if (sel > 0)
            ModeSelectionSet(sel - 1);
    }
    else
    {
        if (sel + 1 < n)
            ModeSelectionSet(sel + 1);
    }
    return true;
}

// Visible list rows for the current window size. Mirrors the
// max_rows formula in every Draw* path / FilesRowAt. The client rect
// comes from the window manager (the title bar is per-theme: 22 on
// the flat palettes, 30 across the Duet family), then the Pass D
// AppToolbar (kHdrToolbarH) at the top, the AppLabel footer
// (kFooterH) at the bottom, and the per-mode header line
// (2 + row_h + 2) above the first row.
// Used to make PageUp/PageDown step exactly one screenful.
u32 FilesListVisibleRows()
{
    duetos::u32 clx = 0, cly = 0, clw = 0, content_h_full = 0;
    if (!duetos::drivers::video::WindowGetClientRect(g_state.handle, &clx, &cly, &clw, &content_h_full))
        return 0;
    // Chrome above the list: the toolbar, plus the Aurora breadcrumb
    // band (CrumbBarH() is 0 on the flat palettes, so their arithmetic
    // is unchanged).
    const duetos::u32 chrome_h = kHdrToolbarH + CrumbBarH();
    if (content_h_full <= chrome_h + kFooterH)
        return 0;
    // Middle slice the per-mode Draw* now receives. `cy` is irrelevant
    // to the row COUNT, so pass 0 — ListGeomFor derives max_rows from
    // (top - cy), which is origin-independent.
    const duetos::u32 content_h = content_h_full - chrome_h - kFooterH;
    return ListGeomFor(0, content_h).max_rows;
}

// Home / End / PageUp / PageDown / Delete / F4 / F5 for the active list.
// Matches the list-navigation surface sibling apps (calendar, hexview,
// notify-center) already expose. `code` is a VK navigation key.
//   Delete — arm move-to-trash (Fat32) or perm-delete (Trash).
//            Replaces the former bare 'x' shortcut; both are now
//            equivalent to the X-then-Y two-step confirmation. No
//            toolbar button for destructive delete — kept on a
//            non-letter key so letters are free for type-ahead.
//   F4     — restore selected item from Trash back to the FAT32 root.
//            Non-destructive (no Y-confirm required); letters are
//            reserved for type-ahead, hence an F-key.
//   F5     — arm empty-trash in Trash mode (replaces bare 'e').
//            Kept off letters for the same reason as Delete.
bool FilesFeedListKey(duetos::u16 code)
{
    ClearPending();
    TypeaheadReset();

    // Delete — mode-sensitive destructive action (no navigation).
    if (code == duetos::drivers::input::kKeyDelete)
    {
        if (g_state.mode == Mode::Fat32 && g_state.fat_selection < ModeCount())
        {
            const u32 raw_idx = FilteredToRaw(g_state.fat_selection);
            if (raw_idx < g_state.fat_count)
            {
                const auto& e = g_state.fat_entries[raw_idx];
                if ((e.attributes & 0x10) != 0)
                {
                    duetos::drivers::video::NotifyShow("cannot trash directories");
                    return true;
                }
                ArmPendingEntry(Pending::DeleteToTrash, Mode::Fat32, raw_idx, e);
                duetos::drivers::video::NotifyShow("press Y to move to trash");
            }
        }
        else if (g_state.mode == Mode::Trash && g_state.trash_selection < ModeCount())
        {
            const u32 raw_idx = FilteredToRaw(g_state.trash_selection);
            if (raw_idx < g_state.trash_count)
            {
                ArmPendingEntry(Pending::PermDeleteFromTrash, Mode::Trash, raw_idx, g_state.trash_entries[raw_idx]);
                duetos::drivers::video::NotifyShow("press Y to perm-delete");
            }
        }
        else if (g_state.mode == Mode::Ramfs && g_state.ramfs_selection < ModeCount())
        {
            ArmDeleteRamfsRaw(FilteredToRaw(g_state.ramfs_selection));
        }
        return true;
    }
    // F4 — restore selected trash item back to the FAT32 root.
    // Non-destructive: no Y-confirm needed (the item just moves
    // back; the user can re-trash it if they change their mind).
    if (code == duetos::drivers::input::kKeyF4)
    {
        if (g_state.mode == Mode::Trash && g_state.trash_selection < ModeCount())
        {
            RestoreSelectedTrash();
        }
        return true;
    }
    // F5 — empty trash (only meaningful in Trash mode).
    if (code == duetos::drivers::input::kKeyF5)
    {
        if (g_state.mode == Mode::Trash && g_state.trash_count > 0)
        {
            g_state.pending = Pending::EmptyTrash;
            g_state.pending_idx = 0;
            duetos::drivers::video::NotifyShow("press Y to empty trash");
        }
        return true;
    }

    const u32 n = ModeCount();
    if (n == 0)
        return true;
    u32 sel = ModeSelection();
    u32 page = FilesListVisibleRows();
    if (page == 0)
        page = 1;
    if (code == duetos::drivers::input::kKeyHome)
        sel = 0;
    else if (code == duetos::drivers::input::kKeyEnd)
        sel = n - 1;
    else if (code == duetos::drivers::input::kKeyPageUp)
        sel = (sel > page) ? sel - page : 0;
    else if (code == duetos::drivers::input::kKeyPageDown)
        sel = (sel + page < n) ? sel + page : n - 1;
    else
        return false;
    ModeSelectionSet(sel);
    return true;
}

void FilesFocusSearch()
{
    TypeaheadReset();
    ClearPending();
    g_state.filter.active = true;
    g_state.filter.focused = true;
}

bool FilesOpenPath(const char* path)
{
    using duetos::drivers::video::NotifyKind;
    using duetos::drivers::video::NotifyShow;
    using duetos::drivers::video::NotifyShowKind;
    fpath::DuetFsFolders folders{};
    if (!fpath::SplitDuetFsPath(path, &folders))
    {
        // Not a main-drive path, or one the breadcrumb cannot hold exactly.
        NotifyShowKind("Files cannot open that path", NotifyKind::Warning);
        return false;
    }
    EnterDriveRoot();
    for (u32 f = 0; f < folders.count; ++f)
    {
        const char* want = folders.names[f];
        u32 want_len = 0;
        while (want[want_len] != '\0')
            ++want_len;
        u32 row = kFatMax;
        for (u32 i = 0; i < g_state.duet_count && row == kFatMax; ++i)
        {
            const auto& e = g_state.duet_entries[i];
            if (e.name_len != want_len)
                continue;
            u32 k = 0;
            while (k < want_len && static_cast<char>(e.name[k]) == want[k])
                ++k;
            if (k == want_len)
                row = i;
        }
        if (row != kFatMax && g_state.duet_entries[row].kind == duetos::fs::duetfs::kKindDir)
        {
            if (DuetFsEnter(g_state.duet_entries[row]))
                continue;
        }
        else if (row != kFatMax && f + 1 == folders.count &&
                 g_state.duet_entries[row].kind == duetos::fs::duetfs::kKindFile)
        {
            // The path names a file: its folder is open, select the file.
            // EnterDriveRoot / DuetFsEnter cleared the filter, so the row
            // of the entry cache is the row of the view.
            g_state.duet_selection = row;
            NotifyShow("File selected in its folder");
            return true;
        }
        // No such name, a file in the middle of the path, or a full
        // stack: the view stays in the deepest folder that exists.
        NotifyShowKind("Not found on the main drive", NotifyKind::Warning);
        return false;
    }
    NotifyShow(path);
    return true;
}

bool FilesClearSearch()
{
    const bool was_active = g_state.filter.active || g_state.filter.focused || (g_state.filter.len > 0);
    g_state.filter.Clear();
    ModeSelectionSet(0);
    return was_active;
}

bool FilesSearchIsActive()
{
    return g_state.filter.active || g_state.filter.focused || (g_state.filter.len > 0);
}

bool FilesIsQuickLookOpen()
{
    return g_state.quick_look.open;
}

void FilesToggleQuickLook()
{
    g_state.quick_look.Toggle();
    if (g_state.quick_look.open)
    {
        RefreshQuickLookSnapshot(true);
    }
    else
    {
        InvalidateQuickLookCache();
    }
}

void FilesCloseQuickLook()
{
    g_state.quick_look.Close();
    InvalidateQuickLookCache();
}

bool FilesFeedKey(duetos::u16 code)
{
    const A11ySelectionScope a11y_scope;
    if (code == duetos::drivers::input::kKeyEsc)
    {
        if (FilesClearSearch())
            return true;
        if (g_state.pending != Pending::None)
        {
            ClearPending();
            duetos::drivers::video::NotifyShow("cancelled");
            return true;
        }
        if (g_state.quick_look.open)
        {
            g_state.quick_look.Close();
            return true;
        }
        return false;
    }
    if (code == duetos::drivers::input::kKeyF2)
    {
        FilesRenameSelected();
        return true;
    }
    if (code == duetos::drivers::input::kKeyArrowUp || code == duetos::drivers::input::kKeyArrowDown)
        return FilesFeedArrow(code == duetos::drivers::input::kKeyArrowUp);
    return FilesFeedListKey(code);
}

bool FilesFeedChar(char c)
{
    const A11ySelectionScope a11y_scope;
    // Pending two-step prompts. 'Y' confirms whatever was armed,
    // anything else cancels. This branch comes first so a stale
    // arm followed by an unrelated key cleanly disarms. The
    // pending prompt overrides type-ahead so a destructive action
    // can never be accidentally confirmed by a mistyped prefix.
    if (g_state.pending != Pending::None)
    {
        const Pending p = g_state.pending;
        g_state.pending = Pending::None;
        TypeaheadReset();
        if (c == 'y' || c == 'Y')
        {
            switch (p)
            {
            case Pending::DeleteToTrash:
                TrashSelectedFat32();
                break;
            case Pending::PermDeleteFromTrash:
                PermDeleteSelectedTrash();
                break;
            case Pending::EmptyTrash:
                EmptyTrashAll();
                break;
            case Pending::DeleteRamfs:
                ConfirmDeleteRamfs();
                break;
            default:
                break;
            }
            ClearPending();
        }
        else
        {
            ClearPending();
            duetos::drivers::video::NotifyShow("cancelled");
        }
        return true;
    }
    // Live incremental Search filter handling when the Search box is
    // focused (click Search, press '/', or Ctrl+F). Printable ASCII
    // edits the query live; Backspace deletes (or closes when empty);
    // Enter drops focus onto the matching list and opens the selection.
    if (g_state.filter.focused)
    {
        if (static_cast<u8>(c) == 0x08)
        {
            if (g_state.filter.Backspace())
                ModeSelectionSet(0);
            else
                g_state.filter.Clear();
            return true;
        }
        if (static_cast<u8>(c) != 0x0A && c != '\r')
        {
            if (c == '/' && g_state.filter.len == 0)
                return true;
            if (g_state.filter.Append(c))
            {
                ModeSelectionSet(0);
                return true;
            }
            if (ux::IsPrintableAscii(c))
                return true;
        }
        g_state.filter.focused = false;
        if (g_state.filter.len == 0)
            g_state.filter.active = false;
        if (ModeCount() == 0)
            return true;
    }
    if (c == '/')
    {
        FilesFocusSearch();
        return true;
    }
    if (c == ' ' && !duetos::drivers::video::DialogIsActive())
    {
        FilesToggleQuickLook();
        return true;
    }
    if (static_cast<u8>(c) == 0x08) // Backspace — navigate up (back to parent dir)
    {
        TypeaheadReset();
        g_state.filter.Clear();
        if (g_state.mode == Mode::Ramfs)
        {
            if (g_state.ramfs_depth > 1)
            {
                --g_state.ramfs_depth;
                g_state.ramfs_selection = 0;
            }
            return true;
        }
        if (g_state.mode == Mode::DuetFs)
        {
            if (g_state.duet_depth > 1)
            {
                --g_state.duet_depth;
                g_state.duet_selection = 0;
                RescanDuetFs();
            }
            return true;
        }
        if (g_state.mode == Mode::Fat32)
        {
            if (Fat32AscendToParent())
                RescanFat32();
            return true;
        }
        return true;
    }
    if (static_cast<u8>(c) == 0x0A) // Enter — open / descend
    {
        TypeaheadReset();
        if (g_state.mode == Mode::Ramfs)
        {
            const duetos::fs::RamfsNode* cur = RamfsCur();
            if (cur == nullptr)
                return true;
            if (IsWritableRamfsDir(cur))
            {
                duetos::fs::RamfsDirEntrySnapshot snap[duetos::fs::kRamfsDynamicCap];
                u32 snap_n = 0;
                if (!duetos::fs::RamfsSnapshotWritableDir(snap, duetos::fs::kRamfsDynamicCap, &snap_n))
                    return true;
                const bool filtering = FilterIsFiltering();
                u32 seen = 0;
                u32 match_idx = snap_n;
                for (u32 k = 0; k < snap_n; ++k)
                {
                    if (!filtering || ux::ContainsCi(snap[k].name, g_state.filter.buf))
                    {
                        if (seen == g_state.ramfs_selection)
                        {
                            match_idx = k;
                            break;
                        }
                        ++seen;
                    }
                }
                if (match_idx >= snap_n)
                    return true;
                const auto& entry = snap[match_idx];
                u64 nlen = 0;
                while (nlen < duetos::fs::kRamfsDynamicNameMax && entry.name[nlen] != '\0')
                    ++nlen;
                const duetos::fs::RamfsNode* wsel = duetos::fs::RamfsFindWritableChild(entry.name, nlen);
                if (wsel == nullptr)
                    return true;
                if (entry.is_dir)
                {
                    if (g_state.ramfs_depth < kMaxDepth)
                    {
                        g_state.ramfs_stack[g_state.ramfs_depth++] = wsel;
                        g_state.ramfs_selection = 0;
                        g_state.filter.Clear();
                    }
                    return true;
                }
                // Copy writable `/scratch` payload under `g_ramfs_mut_lock` via
                // `RamfsCopyFileBytes` and use the snapshotted name so we never
                // dereference mutable `RamfsNode::name`/`file_bytes` unlocked.
                bool launched = false;
                if (EndsWithCi(entry.name, ".exe") || EndsWithCi(entry.name, ".elf"))
                {
                    duetos::u8 scratch_bytes[duetos::fs::kRamfsDynamicFileMax];
                    const u64 copied = duetos::fs::RamfsCopyFileBytes(wsel, 0, scratch_bytes, sizeof(scratch_bytes));
                    if (copied > 0)
                        launched = MaybeLaunchRamfsBytes(entry.name, scratch_bytes, copied);
                }
                // Anything not launched opens by content, like every view.
                if (!launched)
                    (void)OpenRamfsFile(wsel, entry.name);
                return true;
            }
            const duetos::fs::RamfsNode* sel = nullptr;
            {
                if (cur->children == nullptr)
                    return true;
                const u32 vis_n = ModeCount();
                if (g_state.ramfs_selection >= vis_n)
                    return true;
                const u32 raw_idx = FilteredToRaw(g_state.ramfs_selection);
                if (raw_idx >= CountChildren(cur))
                    return true;
                sel = cur->children[raw_idx];
            }
            if (sel == nullptr)
                return true;
            if (sel->type == duetos::fs::RamfsNodeType::kDir)
            {
                if (g_state.ramfs_depth < kMaxDepth)
                {
                    g_state.ramfs_stack[g_state.ramfs_depth++] = sel;
                    g_state.ramfs_selection = 0;
                    g_state.filter.Clear();
                }
            }
            else
            {
                // First chance: launchable PE / ELF — spawn it like
                // a real installed app. MaybeLaunchRamfsExe handles
                // .exe / .elf and reports the result; if it returns
                // true we are done. Anything else opens by content:
                // text in Notes (read-only), other bytes in HexView.
                if (!MaybeLaunchRamfsExe(sel))
                    (void)OpenRamfsFile(sel, sel->name);
            }
            return true;
        }
        if (g_state.mode == Mode::DuetFs)
        {
            const u32 vis_n = ModeCount();
            if (g_state.duet_selection >= vis_n)
                return true;
            const u32 raw_idx = FilteredToRaw(g_state.duet_selection);
            if (raw_idx >= g_state.duet_count)
                return true;
            const auto& e = g_state.duet_entries[raw_idx];
            const u32 nl = e.name_len < 63 ? e.name_len : 63;
            if (e.kind == duetos::fs::duetfs::kKindDir)
            {
                (void)DuetFsEnter(e);
            }
            else
            {
                char nm[64];
                u32 k = 0;
                for (; k < nl; ++k)
                    nm[k] = static_cast<char>(e.name[k]);
                nm[k] = '\0';
                // GAP: open-by-content reads (up to 64 KiB) run under
                // CompositorLock - move to a SingleJobSlot worker if large
                // DuetFS files stall the UI.
                duetos::u8* staging = AllocOpenStage();
                if (staging != nullptr)
                {
                    namespace df = duetos::fs::duetfs;
                    const df::Device dev = df::DeviceForMountHandle(df::BootHandle());
                    duetos::usize got = 0;
                    const duetos::usize want = (e.size_bytes < kMemOpenStageCap) ? e.size_bytes : kMemOpenStageCap;
                    if (want != 0 && df::duetfs_read_file(&dev, e.node_id, 0U, staging, want, &got) != df::kStatusOk)
                    {
                        duetos::drivers::video::NotifyShowKind("duetfs: read failed",
                                                               duetos::drivers::video::NotifyKind::Error);
                    }
                    else
                    {
                        (void)OpenMemoryFile(nm, staging, static_cast<u32>(got), e.size_bytes);
                    }
                    duetos::mm::KFree(staging);
                }
            }
            return true;
        }
        // Fat32 mode: descend into directories, open files.
        if (g_state.mode == Mode::Fat32)
        {
            if (g_state.fat_selection < ModeCount())
            {
                const u32 raw_idx = FilteredToRaw(g_state.fat_selection);
                if (raw_idx < g_state.fat_count)
                {
                    const auto& e = g_state.fat_entries[raw_idx];
                    if ((e.attributes & 0x10) != 0)
                    {
                        // Directory entry — descend.
                        if (Fat32DescendInto(e))
                        {
                            RescanFat32();
                            char msg[32];
                            u32 mi = 0;
                            const char* prefix = "entered: ";
                            for (u32 i = 0; prefix[i] != '\0' && mi + 1 < sizeof(msg); ++i)
                                msg[mi++] = prefix[i];
                            for (u32 i = 0; e.name[i] != '\0' && mi + 1 < sizeof(msg); ++i)
                                msg[mi++] = e.name[i];
                            msg[mi] = '\0';
                            duetos::drivers::video::NotifyShow(msg);
                            duetos::arch::SerialWrite("[files] fat32 descend cluster=");
                            duetos::arch::SerialWriteHex(e.first_cluster);
                            duetos::arch::SerialWrite(" name=");
                            duetos::arch::SerialWrite(e.name);
                            duetos::arch::SerialWrite("\n");
                        }
                        return true;
                    }
                    return OpenFat32Raw(raw_idx);
                }
            }
            return OpenFat32Selected();
        }
        return OpenFat32Selected();
    }
    // '[' — navigate back in FAT32 history.
    if (c == '[' && g_state.mode == Mode::Fat32)
    {
        TypeaheadReset();
        Fat32HistBack();
        return true;
    }
    // ']' — navigate forward in FAT32 history.
    if (c == ']' && g_state.mode == Mode::Fat32)
    {
        TypeaheadReset();
        Fat32HistForward();
        return true;
    }
    // Alphanumeric keys — type-ahead jump to first filename prefix match.
    // Toolbar buttons (RAM/DISK/TRASH/DRIVE/REFRESH/SORT) remain the
    // clickable surface for all view-switch actions. The previously
    // bare-letter view shortcuts (d/m/t/f/r/s) are removed so these
    // characters are available for type-ahead. j/k vim navigation is
    // also removed (redundant with Up/Down arrow keys). Delete (kKeyDelete)
    // and F5 are routed through FilesFeedListKey for destructive actions
    // (delete-to-trash / perm-delete and empty-trash respectively).
    const bool is_alpha = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
    const bool is_digit = (c >= '0' && c <= '9');
    if (is_alpha || is_digit)
    {
        TypeaheadAppend(c);
        return true;
    }
    return false;
}

bool FilesFatMutationAllowed(bool locked)
{
    return FatMutationAllowed(locked);
}

bool FilesFatTargetProtected(const char* path)
{
    return FatTargetProtected(path);
}

bool FilesCopySelection(bool cut)
{
    if (g_state.mode != Mode::Fat32)
        return false;
    return ClipFat32Raw(FilteredToRaw(g_state.fat_selection), cut);
}

bool FilesPaste()
{
    if (g_state.mode != Mode::Fat32)
        return false;
    return PasteFat32();
}

void FilesResetForLogout()
{
    // The clip names a file the previous user picked. A paste from another
    // session already refuses it (PasteFat32 compares the session); here
    // the path itself is scrubbed (volatile stores, so the compiler cannot
    // drop them as dead) instead of staying until that next paste.
    volatile char* path = g_clip.path;
    for (u32 i = 0; i < sizeof(g_clip.path); ++i)
    {
        path[i] = '\0';
    }
    g_clip.entry = fs::fat32::DirEntry{};
    g_clip.session_generation = 0;
    g_clip.cut = false;
    g_clip.live = false;
    // An armed two-step delete belongs to the user who armed it. Arming has
    // no admin check and the confirm checks only the session current then,
    // so one left behind the gate was committed by the next user's first 'y'.
    ClearPending();
    // Quick Look: the inspected file's name, path and first bytes. Closed too,
    // or the next paint would fill it again from the old selection.
    volatile u8* ql = reinterpret_cast<volatile u8*>(&g_state.quick_look);
    for (u32 i = 0; i < sizeof(g_state.quick_look); ++i)
        ql[i] = 0;
    g_state.quick_look = QuickLookState{};
    volatile char* crumb = g_ql_cache.crumb;
    for (u32 i = 0; i < sizeof(g_ql_cache.crumb); ++i)
        crumb[i] = '\0';
    g_ql_cache = QuickLookCacheKey{};
}

namespace
{

enum class RamOpenProbe : u8
{
    Pass,
    Skip,
    Fail,
};

// Notes document cap (notes_internal.h detail::kBufCap).
constexpr u32 kRamOpenProbeCap = 4096;

// True when `n` is a non-launchable file whose bytes Notes shows exactly
// (plain '\n' + printable ASCII, fits the buffer). `*staged_any` records
// that at least one candidate could be staged at all.
bool ProbeRamTextFile(const duetos::fs::RamfsNode* n, duetos::u8* buf, u32* len_out, u32* candidates, bool* staged_any)
{
    if (n == nullptr || n->type == duetos::fs::RamfsNodeType::kDir || n->name == nullptr)
        return false;
    if (EndsWithCi(n->name, ".exe") || EndsWithCi(n->name, ".elf"))
        return false;
    ++*candidates;
    const u64 got = duetos::fs::RamfsCopyFileBytes(n, 0, buf, kRamOpenProbeCap + 1);
    if (got != 0)
        *staged_any = true;
    if (got == 0 || got > kRamOpenProbeCap)
        return false;
    for (u64 i = 0; i < got; ++i)
    {
        if (buf[i] != '\n' && (buf[i] < 0x20 || buf[i] > 0x7E))
            return false; // Notes would filter it; not a byte-exact probe
    }
    *len_out = static_cast<u32>(got);
    return PickMemOpenTarget(buf, *len_out) == MemOpenTarget::Notes;
}

// Search the trusted root and one level below it (never the writable
// /scratch dir) for a ProbeRamTextFile hit.
bool FindRamTextFile(const duetos::fs::RamfsNode* root, const duetos::fs::RamfsNode** dir_out, u32* idx_out,
                     duetos::u8* buf, u32* len_out, u32* candidates, bool* staged_any)
{
    const u32 root_n = CountChildren(root);
    for (u32 pass = 0; pass < 2; ++pass)
    {
        for (u32 d = 0; d < (pass == 0 ? 1U : root_n); ++d)
        {
            const duetos::fs::RamfsNode* dir = (pass == 0) ? root : root->children[d];
            if (dir == nullptr || dir->type != duetos::fs::RamfsNodeType::kDir || IsWritableRamfsDir(dir) ||
                dir->children == nullptr)
                continue;
            const u32 n = CountChildren(dir);
            for (u32 i = 0; i < n; ++i)
            {
                if (ProbeRamTextFile(dir->children[i], buf, len_out, candidates, staged_any))
                {
                    *dir_out = dir;
                    *idx_out = i;
                    return true;
                }
            }
        }
    }
    return false;
}

// RAM view: Enter on a plain-text file opens it read-only in Notes (it used
// to only log to COM1). Drives the real key path quietly, then undoes the
// load so the boot Notes document is back.
RamOpenProbe RamOpenDispatchSelfTest()
{
    const duetos::fs::RamfsNode* root = duetos::fs::RamfsTrustedRoot();
    static duetos::u8 probe[kRamOpenProbeCap + 1];
    static char saved_doc[kRamOpenProbeCap];
    static char got_doc[kRamOpenProbeCap];
    const duetos::fs::RamfsNode* dir = nullptr;
    u32 idx = 0;
    u32 len = 0;
    u32 candidates = 0;
    bool staged_any = false;
    if (root == nullptr)
        return RamOpenProbe::Skip;
    if (!FindRamTextFile(root, &dir, &idx, probe, &len, &candidates, &staged_any))
    {
        // Files exist but none could be staged: the open path is broken,
        // not merely untestable.
        return (candidates != 0 && !staged_any) ? RamOpenProbe::Fail : RamOpenProbe::Skip;
    }

    const u32 saved_doc_len = duetos::apps::notes::NotesCopyDocument(saved_doc, sizeof(saved_doc));
    const bool saved_ro = duetos::apps::notes::NotesIsReadOnly();
    const bool saved_dirty = duetos::apps::notes::NotesIsDirty();
    const Mode saved_mode = g_state.mode;
    const u32 saved_depth = g_state.ramfs_depth;
    const u32 saved_sel = g_state.ramfs_selection;
    const auto saved_filter = g_state.filter;
    const duetos::fs::RamfsNode* saved_stack[kMaxDepth];
    for (u32 i = 0; i < kMaxDepth; ++i)
        saved_stack[i] = g_state.ramfs_stack[i];

    g_state.mode = Mode::Ramfs;
    g_state.filter.Clear();
    g_state.ramfs_stack[0] = root;
    g_state.ramfs_depth = 1;
    if (dir != root)
    {
        g_state.ramfs_stack[1] = dir;
        g_state.ramfs_depth = 2;
    }
    u32 vis = 0;
    bool ok = RawToFiltered(idx, &vis);
    if (ok)
    {
        g_state.ramfs_selection = vis;
        g_files_quiet = true;
        FilesFeedChar('\n'); // Enter -> open
        g_files_quiet = false;
        const u32 got_len = duetos::apps::notes::NotesCopyDocument(got_doc, sizeof(got_doc));
        ok = (got_len == len) && duetos::apps::notes::NotesIsReadOnly();
        for (u32 i = 0; ok && i < len; ++i)
            ok = (got_doc[i] == static_cast<char>(probe[i]));
        // The load pushed an undo frame: undo restores the document, its
        // identity (not read-only) and its dirty bit.
        if (ok)
        {
            ok = duetos::apps::notes::NotesUndo() && duetos::apps::notes::NotesIsReadOnly() == saved_ro &&
                 duetos::apps::notes::NotesIsDirty() == saved_dirty &&
                 duetos::apps::notes::NotesCopyDocument(got_doc, sizeof(got_doc)) == saved_doc_len;
            for (u32 i = 0; ok && i < saved_doc_len; ++i)
                ok = (got_doc[i] == saved_doc[i]);
        }
    }

    for (u32 i = 0; i < kMaxDepth; ++i)
        g_state.ramfs_stack[i] = saved_stack[i];
    g_state.ramfs_depth = saved_depth;
    g_state.ramfs_selection = saved_sel;
    g_state.filter = saved_filter;
    g_state.mode = saved_mode;
    return ok ? RamOpenProbe::Pass : RamOpenProbe::Fail;
}

} // namespace

void FilesSelfTest()
{
    using duetos::arch::SerialWrite;
    // Mute PC-speaker error cues while driving deliberate refusal/error paths
    // inside the pre-clock boot self-test (each 150 ms pre-HPET PcSpeakerBeep
    // burns ~30 s of busy-wait spin under QEMU TCG).
    struct ScopedMuteSoundCues
    {
        bool prev;
        ScopedMuteSoundCues() : prev(duetos::drivers::video::SoundCueIsEnabled())
        {
            duetos::drivers::video::SoundCueSetEnabled(false);
        }
        ~ScopedMuteSoundCues() { duetos::drivers::video::SoundCueSetEnabled(prev); }
    } mute_cues;
    const duetos::fs::RamfsNode* root = duetos::fs::RamfsTrustedRoot();
    const u32 root_n = CountChildren(root);
    bool pass = (root != nullptr && root_n > 0);
    const u32 saved_depth = g_state.ramfs_depth;
    const u32 saved_sel = g_state.ramfs_selection;
    const Mode saved_mode = g_state.mode;
    const duetos::fs::RamfsNode* saved_top = RamfsCur();
    // RAM view: Enter on a plain-text file must open it in Notes. SKIP when
    // the trusted tree has no such file.
    {
        const RamOpenProbe ro = RamOpenDispatchSelfTest();
        if (ro == RamOpenProbe::Fail)
            pass = false;
        SerialWrite(ro == RamOpenProbe::Pass
                        ? "[files] ram-open self-test OK (text -> Notes read-only, undo restores)\n"
                    : ro == RamOpenProbe::Skip ? "[files] ram-open self-test SKIP: no plain-text ramfs file\n"
                                               : "[files] ram-open self-test FAILED\n");
    }
    // The protected-path rule gives one answer for both spellings of a
    // volume path: a trash origin record and a root file opened in Notes
    // carry no leading '/'. Canary entries only (they do not depend on the
    // persistence mode). Pure matchers: no disk, no trip.
    {
        const bool spell_ok = FatTargetProtected("/canary/X.TXT") && FatTargetProtected("canary/X.TXT") &&
                              FatTargetProtected("CANARY/SUB/X.TXT") && !FatTargetProtected("X.TXT") &&
                              !FatTargetProtected("/SUB/X.TXT") && !FatTargetProtected("SUB/X.TXT");
        if (!spell_ok)
            pass = false;
        SerialWrite(spell_ok ? "[files] protected-path self-test OK (bare and '/'-led spellings agree)\n"
                             : "[files] protected-path self-test FAILED\n");
    }
    if (pass)
    {
        for (u32 i = 0; i < root_n; ++i)
        {
            if (root->children[i]->type == duetos::fs::RamfsNodeType::kDir)
            {
                g_state.ramfs_selection = i;
                FilesFeedChar('\n'); // Enter -> descend
                if (g_state.ramfs_depth != saved_depth + 1 || RamfsCur() != root->children[i])
                    pass = false;
                FilesFeedChar('\x08'); // Backspace -> pop
                if (g_state.ramfs_depth != saved_depth || RamfsCur() != saved_top)
                    pass = false;
                break;
            }
        }
    }

    // Mode toggle round-trip. Disk mode is reachable iff a FAT32
    // volume is mounted; either way, switching back to ram mode
    // must succeed. Call the mode-switch helpers directly — bare
    // letter keys now drive type-ahead, not view switches.
    // A profile with no FAT32 volume attached (the `bringup` smoke is
    // one: both block devices probe "not FAT32") can never enter disk
    // mode, so demanding it here failed the whole app self-test for a
    // configuration that is perfectly legal. Skip the disk tier when
    // there is no volume, the way the calendar's persist self-test
    // already does — the round-trip back to ram mode below is the part
    // that must hold either way.
    const bool fat_available = duetos::fs::fat32::Fat32Volume(0) != nullptr;
    SwitchToDisk();
    if (fat_available && g_state.mode != Mode::Fat32)
        pass = false;
    if (!fat_available)
        SerialWrite("[files] disk-mode checks SKIP (no FAT32)\n");

    // FAT32 subdir descent+ascent. Scan the root listing for a
    // directory entry; if one exists, descend into it, check that
    // fat_depth incremented and the rescan ran, then Backspace
    // back to root and verify fat_depth returned to 0.
    if (g_state.mode == Mode::Fat32)
    {
        const u32 saved_fat_depth = g_state.fat_depth;
        u32 dir_row = kFatMax;
        for (u32 i = 0; i < g_state.fat_count; ++i)
        {
            if ((g_state.fat_entries[i].attributes & 0x10) != 0)
            {
                dir_row = i;
                break;
            }
        }
        if (dir_row != kFatMax)
        {
            g_state.fat_selection = dir_row;
            FilesFeedChar('\n'); // descend
            if (g_state.fat_depth != saved_fat_depth + 1)
                pass = false;
            FilesFeedChar('\x08'); // Backspace -> ascend to root
            if (g_state.fat_depth != saved_fat_depth)
                pass = false;
        }
    }

    // Date formatter unit test — no filesystem I/O.
    {
        char d[12];
        // Date 0 → empty string.
        FormatFatDate(0, d);
        if (d[0] != '\0')
            pass = false;
        // 2024-03-15 → year=2024-1980=44 (0x2C), month=3 (0x03), day=15 (0x0F)
        // FAT word: (44<<9)|(3<<5)|15 = 0x5800 | 0x0060 | 0x000F = 0x586F
        const u16 test_date = static_cast<u16>((44u << 9) | (3u << 5) | 15u);
        FormatFatDate(test_date, d);
        // Expect "2024-03-15"
        const char* expect = "2024-03-15";
        bool date_ok = true;
        for (u32 i = 0; expect[i] != '\0'; ++i)
        {
            if (d[i] != expect[i])
            {
                date_ok = false;
                break;
            }
        }
        if (!date_ok)
            pass = false;
    }

    SwitchToRam();
    if (g_state.mode != Mode::Ramfs)
        pass = false;

    // DuetFS "main drive" view round-trip. The boot volume is
    // mounted at /duetfs and seeded with /etc, so entering the
    // view, descending into the first directory, and backing out
    // must all hold. duet_depth tracks the navigation stack.
    SwitchToDrive();
    if (g_state.mode != Mode::DuetFs || g_state.duet_depth != 1)
        pass = false;
    {
        u32 dir_row = kFatMax;
        for (u32 i = 0; i < g_state.duet_count; ++i)
        {
            if (g_state.duet_entries[i].kind == duetos::fs::duetfs::kKindDir)
            {
                dir_row = i;
                break;
            }
        }
        if (dir_row != kFatMax)
        {
            g_state.duet_selection = dir_row;
            FilesFeedChar('\n'); // descend
            if (g_state.duet_depth != 2)
                pass = false;
            FilesFeedChar('\x08'); // Backspace -> back to root
            if (g_state.duet_depth != 1)
                pass = false;
            // Generic context dispatch (37 OPEN / 39 REFRESH) must
            // reach the handler — guards the menu_dispatch 30..39
            // routing band and the shared non-FAT action path.
            g_state.duet_selection = dir_row;
            FilesDispatchContextAction(37, dir_row); // OPEN -> descend
            if (g_state.duet_depth != 2)
                pass = false;
            FilesFeedChar('\x08');             // Backspace -> back to root
            FilesDispatchContextAction(39, 0); // REFRESH (no-op safe)
            if (g_state.mode != Mode::DuetFs || g_state.duet_depth != 1)
                pass = false;
        }
    }
    SwitchToRam();
    if (g_state.mode != Mode::Ramfs)
        pass = false;

    // Writable ramfs delete self-test:
    //   1. Protected constinit entries (`/etc`) refuse RamfsUnlink, action 47,
    //      and `kKeyDelete` without arming `Pending::DeleteRamfs`.
    //   2. Canary/suspicious-extension entries under `/scratch` refuse to arm
    //      deletion fail-closed.
    //   3. A transient writable file under `/scratch` arms `Pending::DeleteRamfs`
    //      on action 47, survives a non-Y cancel, re-arms on `kKeyDelete` with
    //      a footer confirmation prompt, and unlinks cleanly on `'y'`.
    {
        const duetos::fs::RamfsNode* scratch = duetos::fs::RamfsWritableDir();
        if (scratch == nullptr ||
            duetos::fs::RamfsUnlink(duetos::fs::RamfsTrustedRoot(), "etc") != duetos::fs::RamfsStatus::ReadOnly)
        {
            pass = false;
        }
        else
        {
            const u32 prev_depth = g_state.ramfs_depth;
            const duetos::fs::RamfsNode* prev_stack1 = g_state.ramfs_stack[1];
            const u32 prev_sel = g_state.ramfs_selection;

            // Verify read-only trusted root refuses action 47 and kKeyDelete.
            ClearPending();
            g_state.ramfs_depth = 1;
            g_state.ramfs_selection = 0;
            FilesDispatchContextAction(47, 0);
            if (g_state.pending != Pending::None)
                pass = false;
            FilesFeedListKey(duetos::drivers::input::kKeyDelete);
            if (g_state.pending != Pending::None)
                pass = false;

            const char tmp_payload[] = "tmp";
            const auto cr = duetos::fs::RamfsCreateFile(scratch, "selftest_del.txt", tmp_payload, 3);
            const auto canary_cr = duetos::fs::RamfsCreateFile(scratch, "selftest_bait.encrypted", tmp_payload, 3);
            if (cr != duetos::fs::RamfsStatus::Ok || canary_cr != duetos::fs::RamfsStatus::Ok)
            {
                (void)duetos::fs::RamfsUnlink(scratch, "selftest_del.txt");
                (void)duetos::fs::RamfsUnlink(scratch, "selftest_bait.encrypted");
                pass = false;
            }
            else
            {
                u32 before_n = 0;
                const bool snap_ok =
                    duetos::fs::RamfsSnapshotWritableDir(g_ramfs_delete_snap, duetos::fs::kRamfsDynamicCap, &before_n);
                g_state.ramfs_stack[1] = scratch;
                g_state.ramfs_depth = 2;
                u32 target_row = before_n;
                u32 canary_row = before_n;
                if (snap_ok)
                {
                    for (u32 i = 0; i < before_n; ++i)
                    {
                        if (ux::StrEqCi(g_ramfs_delete_snap[i].name, "selftest_del.txt",
                                        duetos::fs::kRamfsDynamicNameMax))
                        {
                            target_row = i;
                        }
                        else if (ux::StrEqCi(g_ramfs_delete_snap[i].name, "selftest_bait.encrypted",
                                             duetos::fs::kRamfsDynamicNameMax))
                        {
                            canary_row = i;
                        }
                    }
                }
                if (!snap_ok || target_row >= before_n || canary_row >= before_n)
                {
                    (void)duetos::fs::RamfsUnlink(scratch, "selftest_del.txt");
                    (void)duetos::fs::RamfsUnlink(scratch, "selftest_bait.encrypted");
                    pass = false;
                }
                else
                {
                    // Canary-guarded file must fail closed without arming.
                    FilesDispatchContextAction(47, canary_row);
                    if (g_state.pending != Pending::None)
                        pass = false;

                    // Writable user file: action 47 arms confirmation, 'n' cancels.
                    FilesDispatchContextAction(47, target_row);
                    if (g_state.pending != Pending::DeleteRamfs || CountChildren(scratch) != before_n)
                        pass = false;
                    FilesFeedChar('n');
                    if (g_state.pending != Pending::None || CountChildren(scratch) != before_n)
                        pass = false;

                    // Keyboard Delete arms confirmation + footer prompt, 'y' unlinks.
                    g_state.ramfs_selection = target_row;
                    FilesFeedListKey(duetos::drivers::input::kKeyDelete);
                    if (g_state.pending != Pending::DeleteRamfs)
                        pass = false;
                    RefreshFooterText();
                    if (g_footer_text[0] != 'D') // "DELETE RAMFS: ..."
                        pass = false;
                    FilesFeedChar('y');
                    if (g_state.pending != Pending::None || CountChildren(scratch) + 1 != before_n)
                        pass = false;

                    // Clean up the canary test fixture directly.
                    (void)duetos::fs::RamfsUnlink(scratch, "selftest_bait.encrypted");
                }
            }
            g_state.ramfs_stack[1] = prev_stack1;
            g_state.ramfs_depth = prev_depth;
            g_state.ramfs_selection = prev_sel;
        }
    }

    // Extension-match helper sanity (used by Files->ImageView dispatch
    // and Files->Notes dispatch).
    if (!EndsWithCi("SHOT0001.BMP", ".bmp"))
        pass = false;
    if (!EndsWithCi("readme.BMP", ".bmp"))
        pass = false;
    if (EndsWithCi("notes.txt", ".bmp"))
        pass = false;
    if (!EndsWithCi("README.TXT", ".txt"))
        pass = false;
    if (!EndsWithCi("session.cfg", ".CFG"))
        pass = false;
    if (EndsWithCi("AB", ".bmp"))
        pass = false;

    // Pending-prompt disarm flow: arming any of the three two-
    // step prompts and then navigating must clear it. Touch-
    // test only (no FAT32 write involved).
    g_state.pending = Pending::DeleteToTrash;
    g_state.pending_idx = 0;
    FilesFeedArrow(true);
    if (g_state.pending != Pending::None)
        pass = false;
    g_state.pending = Pending::PermDeleteFromTrash;
    g_state.pending_idx = 0;
    FilesFeedArrow(false);
    if (g_state.pending != Pending::None)
        pass = false;
    g_state.pending = Pending::EmptyTrash;
    FilesFeedArrow(true);
    if (g_state.pending != Pending::None)
        pass = false;
    g_state.pending = Pending::DeleteRamfs;
    g_state.pending_ramfs_name[0] = 'x';
    g_state.pending_ramfs_name[1] = '\0';
    FilesFeedArrow(false);
    if (g_state.pending != Pending::None || g_state.pending_ramfs_name[0] != '\0')
        pass = false;

    // F4 Restore key: in Trash mode with no entries it must be a
    // no-op (no crash / pending change). In Fat32 mode it must
    // also be a no-op (key is trash-specific). Touch-test only
    // (the real restore path is exercised by TrashSelfTest).
    g_state.mode = Mode::Trash;
    g_state.trash_count = 0;
    g_state.trash_selection = 0;
    ClearPending();
    FilesFeedListKey(duetos::drivers::input::kKeyF4); // no-op: empty bin
    if (g_state.pending != Pending::None)
        pass = false;
    g_state.mode = Mode::Fat32;
    FilesFeedListKey(duetos::drivers::input::kKeyF4); // no-op: wrong mode
    if (g_state.pending != Pending::None)
        pass = false;

    // Home / End list navigation on the ramfs root listing.
    g_state.mode = Mode::Ramfs;
    g_state.ramfs_depth = 1;
    if (ModeCount() > 1)
    {
        FilesFeedListKey(duetos::drivers::input::kKeyEnd);
        if (ModeSelection() != ModeCount() - 1)
            pass = false;
        FilesFeedListKey(duetos::drivers::input::kKeyHome);
        if (ModeSelection() != 0)
            pass = false;
    }

    // Pass D: drive a synthetic click through the toolbar's
    // WidgetGroup and verify the RAM button's callback fires.
    // Start in DuetFS mode, click RAM, assert the mode switched.
    // Anchor the toolbar at (0, 22, 400, 200) — same shape the
    // live boot-time window registration uses (boot_bringup.cpp).
    BindFilesOnce();
    RebindFilesBounds(0U, 22U, 400U, 200U);
    g_state.mode = Mode::DuetFs;
    // Every synthetic click aims at the bounds RebindFilesBounds just
    // installed, never at a re-derived toolbar pitch. The hard-coded
    // {kHdrPadX, 22+kHdrPadY} coordinates this used to carry were only
    // ever right for the flat toolbar: under Aurora the mode buttons
    // live in the quick-access rail and the nav pair in the breadcrumb
    // band, so the test would have aimed at empty space and blamed the
    // dispatch chain for it.
    auto click_button = [&](u32 i) -> bool
    {
        const Rect& r = HdrButton(i)->bounds;
        if (r.w == 0)
            return true; // folded away on this branch
        const duetos::u32 px = r.x + r.w / 2U;
        const duetos::u32 py = r.y + r.h / 2U;
        const Event mv{EventKind::MouseMove, px, py, 0U, 0U};
        const Event dn{EventKind::MouseDown, px, py, 0U, 0U};
        const Event up{EventKind::MouseUp, px, py, 0U, 0U};
        return g_files.DispatchEvent(mv) == EventResult::Consumed &&
               g_files.DispatchEvent(dn) == EventResult::Consumed && g_files.DispatchEvent(up) == EventResult::Consumed;
    };
    // Slot 0 is RAM on both branches — in the toolbar without a rail,
    // in the rail with one.
    if (!click_button(0) || g_state.mode != Mode::Ramfs)
        pass = false;
    // REFRESH (kBtnRefresh) is idempotent; the click chain returning
    // Consumed end-to-end is the test.
    if (!click_button(kBtnRefresh))
        pass = false;
    // Breadcrumb geometry: the nav pair, the path field and the search
    // field must sit inside the band DrawFn reserves and must not
    // overlap each other. The bar is folded on the flat palettes, where
    // every rect is zero and the checks are vacuous.
    {
        const CrumbGeom cg = CrumbGeomFor(0U, 22U, 400U);
        const duetos::u32 band_top = 22U + kHdrToolbarH;
        const Rect* rects[4] = {&cg.back, &cg.fwd, &cg.path, &cg.search};
        duetos::u32 prev_right = 0;
        for (const Rect* r : rects)
        {
            if (r->w == 0)
                continue;
            if (r->y < band_top || r->y + r->h > band_top + CrumbBarH())
                pass = false;
            if (r->x < prev_right)
                pass = false;
            prev_right = r->x + r->w;
        }
        // The nav buttons must be exactly where the bar paints them.
        if (HdrButton(kBtnNavBack)->bounds.x != cg.back.x || HdrButton(kBtnNavBack)->bounds.w != cg.back.w)
            pass = false;
        if (HdrButton(kBtnNavForward)->bounds.x != cg.fwd.x || HdrButton(kBtnNavForward)->bounds.w != cg.fwd.w)
            pass = false;
    }
    // Footer-text refresh: each per-mode hint must compose non-
    // empty into g_footer_text. Cycle the four modes and check.
    g_state.pending = Pending::None;
    const Mode modes_to_check[4] = {Mode::Ramfs, Mode::Fat32, Mode::Trash, Mode::DuetFs};
    for (u32 mi = 0; mi < 4; ++mi)
    {
        g_state.mode = modes_to_check[mi];
        RefreshFooterText();
        if (g_footer_text[0] == '\0')
            pass = false;
    }
    // Pending-prompt overlay in the footer text.
    g_state.mode = Mode::Trash;
    g_state.pending = Pending::EmptyTrash;
    RefreshFooterText();
    if (g_footer_text[0] != 'E') // "EMPTY ALL? ..."
        pass = false;
    g_state.pending = Pending::None;

    // Type-ahead unit tests (no filesystem I/O — prefix match logic only).
    // TypeaheadNameMatches is tested directly against known names.
    {
        TypeaheadReset();
        g_state.typeahead_buf[0] = 'S';
        g_state.typeahead_buf[1] = '\0';
        g_state.typeahead_len = 1;
        // "SHOT0001.BMP" starts with 'S' — must match.
        if (!TypeaheadNameMatches("SHOT0001.BMP"))
            pass = false;
        // "AFILE.TXT" does not start with 'S' — must not match.
        if (TypeaheadNameMatches("AFILE.TXT"))
            pass = false;
        // Empty prefix always matches.
        TypeaheadReset();
        if (!TypeaheadNameMatches("anything"))
            pass = false;
        // Multi-char prefix: "SH" — must match "SHOT" but not "SNAP".
        g_state.typeahead_buf[0] = 'S';
        g_state.typeahead_buf[1] = 'H';
        g_state.typeahead_buf[2] = '\0';
        g_state.typeahead_len = 2;
        if (!TypeaheadNameMatches("SHOT0001.BMP"))
            pass = false;
        if (TypeaheadNameMatches("SNAP.TXT"))
            pass = false;
        TypeaheadReset();
    }

    // Live directory filter unit tests: '/' activates search, typing filters
    // case-insensitively, Esc clears and restores full listing, wheel scrolls smoothly.
    {
        SwitchToRam();
        FilesClearSearch();
        const u32 full_n = ModeCount();
        FilesFeedChar('/');
        if (!FilesSearchIsActive())
            pass = false;
        FilesFeedChar('e');
        FilesFeedChar('t');
        FilesFeedChar('c');
        const u32 filt_n = ModeCount();
        if (full_n > 0 && filt_n > full_n)
            pass = false;
        if (filt_n > 0 && FilteredToRaw(0) >= full_n)
            pass = false;
        if (!FilesFeedKey(duetos::drivers::input::kKeyEsc))
            pass = false;
        if (FilesSearchIsActive() || ModeCount() != full_n)
            pass = false;
        if (full_n > 3)
        {
            g_state.ramfs_selection = 0;
            FilesOnWheel(-1, 0);
            if (g_state.ramfs_selection != 3)
                pass = false;
            FilesOnWheel(1, 0);
            if (g_state.ramfs_selection != 0)
                pass = false;
        }
    }

    // List geometry round-trip: the invariant the whole column-model
    // refactor rests on. For a synthetic content slice, the vertical
    // centre of every visible row must map back to that row's index,
    // and a point one pixel above the first row must map to no row at
    // all. Painting and hit-testing both go through ListGeomFor, so
    // this is the check that the two stay one grid — it fails the
    // moment someone re-introduces a private copy of the arithmetic.
    {
        const u32 test_cy = 40;
        const u32 test_ch = 260;
        const ListGeom g = ListGeomFor(test_cy, test_ch);
        if (g.row_h == 0 || g.max_rows == 0 || g.top <= test_cy)
        {
            pass = false;
        }
        else
        {
            for (u32 i = 0; i < g.max_rows; ++i)
            {
                const u32 mid_y = g.top + i * g.row_h + g.row_h / 2;
                if ((mid_y - g.top) / g.row_h != i)
                    pass = false;
                // The row band must sit inside the slice, or the last
                // row paints over the footer.
                if (g.top + (i + 1) * g.row_h > test_cy + test_ch)
                    pass = false;
            }
            // Scroll bookkeeping: with the selection past the fold the
            // viewport tracks it, and the selected row is the last
            // visible one.
            const u32 n = g.max_rows + 5;
            const u32 sel = n - 1;
            const u32 first = ListFirstVisible(n, sel, g.max_rows);
            if (first + g.max_rows != n)
                pass = false;
            if (ListFirstVisible(n, 0, g.max_rows) != 0)
                pass = false;
            if (ListFirstVisible(g.max_rows, g.max_rows - 1, g.max_rows) != 0)
                pass = false;
        }
    }

    // Rename validation & clickable breadcrumb segment checks.
    {
        if (ux::ValidateNewFilename("") != ux::RenameRejectReason::Empty)
            pass = false;
        if (ux::ValidateNewFilename(".") != ux::RenameRejectReason::DotOrDotDot ||
            ux::ValidateNewFilename("..") != ux::RenameRejectReason::DotOrDotDot)
            pass = false;
        if (ux::ValidateNewFilename("a/b") != ux::RenameRejectReason::PathSeparator ||
            ux::ValidateNewFilename("a\\b") != ux::RenameRejectReason::PathSeparator)
            pass = false;
        if (ux::ValidateNewFilename("bad\nname") != ux::RenameRejectReason::ControlChar)
            pass = false;
        if (ux::ValidateNewFilename("GOOD.TXT") != ux::RenameRejectReason::Ok)
            pass = false;

        ux::CrumbSegment segs[ux::kCrumbMaxSegments]{};
        const u32 sn = ux::ParseCrumbSegments("DISK:/ALPHA/BETA/", segs, ux::kCrumbMaxSegments);
        if (sn != 3U || !segs[0].clickable || !segs[1].clickable || segs[2].clickable || segs[1].target_depth != 1U)
            pass = false;

        SwitchToRam();
        if (g_state.ramfs_depth >= 1U)
        {
            // Confirm ramfs rename refuses read-only cleanly without opening modal dialog.
            if (StartRenameForRawRow(0))
                pass = false;
        }
    }

    g_state.ramfs_depth = saved_depth;
    g_state.ramfs_selection = saved_sel;
    g_state.mode = saved_mode;
    g_state.hover_row_1 = 0;
    g_state.crumb_hover_1 = 0;
    g_self_test_passed = pass;
    if (pass)
    {
        SerialWrite("[files] self-test OK (ramfs descend+back, mode toggle, fat32 subdir descent+back, "
                    "duetfs descend+back, ctx-dispatch, home/end, ext match, delete-disarm, f4-restore-noop, "
                    "widget-click, footer-refresh, typeahead, date-format, list-geometry round-trip)\n");
        SerialWrite("[files-selftest] PASS\n");
    }
    else
    {
        SerialWrite("[files] self-test FAILED\n");
        SerialWrite("[files-selftest] FAIL\n");
    }
}

bool FilesSelfTestPassed()
{
    return g_self_test_passed;
}

void FilesMouseInput(duetos::u32 cx, duetos::u32 cy, duetos::u8 button_mask)
{
    using duetos::drivers::input::kMouseButtonLeft;
    if (g_state.handle == duetos::drivers::video::kWindowInvalid)
        return;
    const A11ySelectionScope a11y_scope;
    duetos::u32 client_x = 0, client_y = 0, client_w = 0, client_h = 0;
    if (!duetos::drivers::video::WindowGetClientRect(g_state.handle, &client_x, &client_y, &client_w, &client_h))
        return;
    if (client_w == 0 || client_h == 0)
        return;
    BindFilesOnce();
    RebindFilesBounds(client_x, client_y, client_w, client_h);

    const bool left_down = (button_mask & kMouseButtonLeft) != 0;
    const bool press_edge = left_down && !g_prev_left_down;
    const bool release_edge = !left_down && g_prev_left_down;
    g_prev_left_down = left_down;

    const bool inside_window =
        (cx >= client_x && cx < client_x + client_w && cy >= client_y && cy < client_y + client_h);
    const CrumbGeom crumb = CrumbGeomFor(client_x, client_y, client_w);
    if (inside_window)
    {
        const Event m{EventKind::MouseMove, cx, cy, 0U, 0U};
        g_files.DispatchEvent(m);

        g_state.crumb_hover_1 = 0;
        if (crumb.path.w != 0 && cx >= crumb.path.x && cx < crumb.path.x + crumb.path.w && cy >= crumb.path.y &&
            cy < crumb.path.y + crumb.path.h)
        {
            char path_buf[64];
            BuildModeBreadcrumbPath(path_buf, sizeof(path_buf));
            ComputeCrumbSegmentRects(crumb, path_buf);
            const duetos::i32 hit = ux::HitTestCrumbSegments(g_state.crumb_segs, g_state.crumb_seg_count, cx);
            if (hit >= 0)
                g_state.crumb_hover_1 = static_cast<u32>(hit) + 1U;
        }
        const duetos::i32 row_hov = FilesRowAt(cx, cy);
        g_state.hover_row_1 = (row_hov >= 0) ? (static_cast<u32>(row_hov) + 1U) : 0U;
    }
    else
    {
        g_state.crumb_hover_1 = 0;
        g_state.hover_row_1 = 0;
    }
    if (press_edge && inside_window)
    {
        if (crumb.path.w != 0 && cx >= crumb.path.x && cx < crumb.path.x + crumb.path.w && cy >= crumb.path.y &&
            cy < crumb.path.y + crumb.path.h)
        {
            char path_buf[64];
            BuildModeBreadcrumbPath(path_buf, sizeof(path_buf));
            ComputeCrumbSegmentRects(crumb, path_buf);
            const duetos::i32 hit = ux::HitTestCrumbSegments(g_state.crumb_segs, g_state.crumb_seg_count, cx);
            if (hit >= 0)
                NavigateToCrumbDepth(g_state.crumb_segs[hit].target_depth);
            return;
        }
        if (crumb.search.w != 0 && cx >= crumb.search.x && cx < crumb.search.x + crumb.search.w &&
            cy >= crumb.search.y && cy < crumb.search.y + crumb.search.h)
        {
            const bool has_clear_x = (FilterIsFiltering() || g_state.filter.focused) && crumb.search.w > 78U;
            if (has_clear_x && cx >= crumb.search.x + crumb.search.w - 22U)
            {
                FilesClearSearch();
            }
            else
            {
                FilesFocusSearch();
            }
            return;
        }
        g_state.filter.focused = false;
        if (g_state.filter.len == 0)
            g_state.filter.active = false;
        const Event d{EventKind::MouseDown, cx, cy, 0U, 0U};
        g_files.DispatchEvent(d);
    }
    if (release_edge)
    {
        // Always dispatch MouseUp so a button pressed inside the
        // toolbar and dragged off clears its Pressed flag.
        const Event u{EventKind::MouseUp, cx, cy, 0U, 0U};
        g_files.DispatchEvent(u);
    }
}

namespace
{

// Per-row context menu items. Static so the menu primitive can
// hold a borrowed pointer for the open lifetime.
//
// Files-app action-id allocation (mirrors wiki/subsystems/Compositor.md
// + kernel/core/menu_dispatch.cpp). Files owns 30..39 and the
// 44..49 sub-band; 40..43 are the power/session band and MUST
// NOT be used here. 50+ belongs to other dispatchers.
//   30..36 — FAT32 view (OPEN / RENAME / DELETE / PROPERTIES /
//            REFRESH / NEW TEXT FILE / NEW FOLDER).
//   37..39 — Shared "generic" verbs reused by DuetFS + ramfs
//            (OPEN / PROPERTIES / REFRESH). The Trash menu also
//            re-uses 38/39 for PROPERTIES/REFRESH.
//   44..47 — Per-row menus for the non-FAT views that need verbs
//            beyond OPEN/PROPERTIES/REFRESH (the 44..49 sub-band
//            sits in the otherwise-free run after the power band
//            and stays inside the 30..49 Files-app window the
//            wiki action-id table reserves):
//              44 — OPEN (Trash). Distinct from 37 because a
//                   trash row's primary action is RESTORE, not
//                   OPEN — but OPEN is still offered so users
//                   can peek at the binned file's properties
//                   without restoring first.
//              45 — RESTORE (Trash). Moved off action 37 so that
//                   row 0 of the menu is OPEN, matching every
//                   other file-manager convention.
//              46 — DELETE FOREVER (Trash). Unlinks from /TRASH
//                   permanently; behind the same Y-confirm
//                   prompt the X keybind already triggers.
//              47 — DELETE (ramfs). Invokes RamfsUnlink on the
//                   selected entry (removes writable nodes under
//                   /scratch and refreshes selection; refuses
//                   protected constinit system entries cleanly).
//              48 - COPY (FAT32 row) / PASTE (FAT32 empty space,
//                   ctx == kFilesNoRow). One id for both: the row
//                   verb is meaningless without a row and vice versa.
//              49 - CUT (FAT32 row). 48 / 49 exhaust the Files band.
constinit duetos::drivers::video::MenuItem kFilesContextMenuItems[] = {
    {"Open", 30, 0, nullptr, 0},          {"Rename\tF2", 31, 0, nullptr, 0},  {"Delete", 32, 0, nullptr, 0},
    {"Copy\tCtrl+C", 48, 0, nullptr, 0},  {"Cut\tCtrl+X", 49, 0, nullptr, 0}, {"Properties", 33, 0, nullptr, 0},
    {"New text file", 35, 0, nullptr, 0}, {"New folder", 36, 0, nullptr, 0},  {"Refresh", 34, 0, nullptr, 0},
};
// Disk view, right-click on empty space (opened with ctx == kFilesNoRow).
constinit duetos::drivers::video::MenuItem kFilesBackgroundMenuItems[] = {
    {"Paste\tCtrl+V", 48, 0, nullptr, 0},
    {"New text file", 35, 0, nullptr, 0},
    {"New folder", 36, 0, nullptr, 0},
    {"Refresh", 34, 0, nullptr, 0},
};
constexpr duetos::u32 kFilesBackgroundMenuItemsN =
    sizeof(kFilesBackgroundMenuItems) / sizeof(kFilesBackgroundMenuItems[0]);
// Sentinel ctx for a right-click on empty space (no row under the
// cursor): row-specific actions (OPEN/RENAME/DELETE/PROPERTIES)
// no-op on it; the create/refresh actions still work.
constexpr duetos::u32 kFilesNoRow = 0xFFFFFFFFu;
constexpr duetos::u32 kFilesContextMenuItemsN = sizeof(kFilesContextMenuItems) / sizeof(kFilesContextMenuItems[0]);

// Shared context menu for the DuetFS main drive — read-only
// OPEN / PROPERTIES / REFRESH. Ramfs and Trash used to share this
// menu, but each now has its own variant (below) so the per-row
// verb set matches the per-mode semantics.
constinit duetos::drivers::video::MenuItem kFilesGenericMenuItems[] = {
    {"Open", 37, 0, nullptr, 0},
    {"Properties", 38, 0, nullptr, 0},
    {"Refresh", 39, 0, nullptr, 0},
};
constexpr duetos::u32 kFilesGenericMenuItemsN = sizeof(kFilesGenericMenuItems) / sizeof(kFilesGenericMenuItems[0]);

// Trash view: OPEN / RESTORE / DELETE FOREVER / PROPERTIES /
// REFRESH. RESTORE is the row's primary action (matching the R
// keybind); DELETE FOREVER routes through the Y-confirm prompt
// the X keybind already uses, so the menu and keyboard surfaces
// share one confirmation flow. OPEN reads the trashed file's
// bytes via the existing FAT32 read path so a user can peek at a
// binned screenshot / .txt without restoring first.
constinit duetos::drivers::video::MenuItem kFilesTrashMenuItems[] = {
    {"Open", 44, 0, nullptr, 0},       {"Restore", 45, 0, nullptr, 0}, {"Delete forever", 46, 0, nullptr, 0},
    {"Properties", 38, 0, nullptr, 0}, {"Refresh", 39, 0, nullptr, 0},
};
constexpr duetos::u32 kFilesTrashMenuItemsN = sizeof(kFilesTrashMenuItems) / sizeof(kFilesTrashMenuItems[0]);

// Ramfs view (writable `/scratch`): OPEN / DELETE / PROPERTIES / REFRESH.
// DELETE routes action 47 through the shared Y-confirmation + security-wall
// path before invoking `fs::RamfsUnlink`.
constinit duetos::drivers::video::MenuItem kFilesRamfsMenuItems[] = {
    {"Open", 37, 0, nullptr, 0},
    {"Delete", 47, 0, nullptr, 0},
    {"Properties", 38, 0, nullptr, 0},
    {"Refresh", 39, 0, nullptr, 0},
};
constexpr duetos::u32 kFilesRamfsMenuItemsN = sizeof(kFilesRamfsMenuItems) / sizeof(kFilesRamfsMenuItems[0]);

// Ramfs view (read-only constinit trees): DELETE is visibly disabled so
// operators see the read-only boundary up front; direct dispatch still
// enforces read-only refusal fail-closed.
constinit duetos::drivers::video::MenuItem kFilesRamfsReadOnlyMenuItems[] = {
    {"Open", 37, 0, nullptr, 0},
    {"Delete", 47, duetos::drivers::video::kMenuItemFlagDisabled, nullptr, 0},
    {"Properties", 38, 0, nullptr, 0},
    {"Refresh", 39, 0, nullptr, 0},
};
constexpr duetos::u32 kFilesRamfsReadOnlyMenuItemsN =
    sizeof(kFilesRamfsReadOnlyMenuItems) / sizeof(kFilesRamfsReadOnlyMenuItems[0]);

} // namespace

duetos::i32 FilesRowAt(duetos::u32 sx, duetos::u32 sy)
{
    // Mode-agnostic: every view (FAT32 / DuetFS / ramfs / Trash)
    // draws its list with the same geometry, so the hit-test only
    // needs the per-mode count + selection (via ModeCount /
    // ModeSelection) — no per-mode whitelist.
    //
    // Pass D layout inside the client rect: a 26-px AppToolbar
    // (mirrors `kHdrToolbarH`), then the per-mode header line
    // (2 + row_h + 2), then the first row. 12-px footer (mirrors
    // `kFooterH`) reserved at the bottom for the AppLabel.
    // The client rect itself comes from the window manager — the
    // title bar is per-theme, so re-deriving it here from a constant
    // would put every click out of phase with the paint.
    // The band constants come straight out of this TU's anonymous
    // namespace (visible for the rest of the file), not from local
    // copies. The copies that used to live here carried a comment
    // asking the next maintainer to keep them in sync by hand — which
    // is the divergence this whole refactor exists to remove.
    // Chrome above the list: the toolbar band, plus the Aurora
    // breadcrumb band. CrumbBarH() is the SAME accessor DrawFn offsets
    // its middle slice by, so the click and the pixels move together.
    const duetos::u32 k_hdr_toolbar_h = kHdrToolbarH + CrumbBarH();
    constexpr duetos::u32 k_footer_h = kFooterH;
    if (ModeCount() == 0)
        return -1;
    duetos::u32 content_x = 0, content_y_full = 0, content_w = 0, content_h_full = 0;
    if (!duetos::drivers::video::WindowGetClientRect(g_state.handle, &content_x, &content_y_full, &content_w,
                                                     &content_h_full))
        return -1;
    if (content_w == 0)
        return -1;
    if (content_h_full <= k_hdr_toolbar_h + k_footer_h)
        return -1;
    const duetos::u32 content_y = content_y_full + k_hdr_toolbar_h;
    const duetos::u32 content_h = content_h_full - k_hdr_toolbar_h - k_footer_h;
    // The list starts right of the quick-access rail. Same RailW()
    // the paint used, so a click in the rail can never be read as a
    // click on row 0 of the list.
    const duetos::u32 rail = RailW(content_w);
    const duetos::u32 list_x = content_x + rail;
    const duetos::u32 avail_w = (content_w > rail) ? (content_w - rail) : 0U;
    const duetos::u32 ql_w = QuickLookPaneW(avail_w);
    const duetos::u32 list_right = list_x + ((avail_w > ql_w) ? (avail_w - ql_w) : avail_w);
    if (sx < list_x || sx >= list_right)
        return -1;
    // Row pitch, first-row origin and the visible-row count all come
    // from ListGeomFor — the SAME call every Draw* path makes with the
    // same (cy, ch). That is what keeps the click and the pixels on
    // one grid, including when the theme changes the pitch.
    const ListGeom geom = ListGeomFor(content_y, content_h);
    if (sy < geom.top)
        return -1;
    if (geom.max_rows == 0)
        return -1;
    const duetos::u32 n = ModeCount();
    const duetos::u32 first = ListFirstVisible(n, ModeSelection(), geom.max_rows);
    const duetos::u32 row_in_view = (sy - geom.top) / geom.row_h;
    if (row_in_view >= geom.max_rows)
        return -1;
    const duetos::u32 idx = first + row_in_view;
    if (idx >= n)
        return -1;
    return static_cast<duetos::i32>(idx);
}

bool FilesBeginDragSelection()
{
    if (g_state.mode != Mode::Fat32 || g_state.fat_selection >= ModeCount())
        return false;
    const u32 raw_idx = FilteredToRaw(g_state.fat_selection);
    if (raw_idx >= g_state.fat_count)
        return false;
    const auto& e = g_state.fat_entries[raw_idx];
    duetos::drivers::video::DndPayload p{};
    p.kind = duetos::drivers::video::DndKind::FileEntry;
    // Root entries travel as the bare name (what the root-scoped
    // ImageView / Notes drop targets expect); entries in a browsed
    // subdirectory travel as their full volume path so the trash
    // drop target moves THAT file, not a same-named root file. An
    // inexact name / folder, or a path that does not fit the payload,
    // is refused rather than cut into a different name.
    const fpath::PathStatus st = BuildFat32EntryPath(e.name, p.text, sizeof(p.text), /*slash_at_root=*/false);
    if (st != fpath::PathStatus::Ok)
    {
        duetos::drivers::video::NotifyShowKind(PathStatusMessage(st, "drag: path too long"),
                                               duetos::drivers::video::NotifyKind::Warning);
        return false;
    }
    duetos::u32 cx = 0, cy = 0;
    duetos::drivers::video::CursorPosition(&cx, &cy);
    if (!duetos::drivers::video::DndBegin(g_state.handle, p, cx, cy))
        return false;
    // Remember which listed entry is in flight so the Files drop target
    // (trash) moves only that incarnation.
    g_drag_entry = e;
    for (u32 i = 0; i < sizeof(g_drag_text); ++i)
        g_drag_text[i] = p.text[i];
    duetos::drivers::video::NotifyShow("dragging - click target window to drop, Esc to cancel");
    return true;
}

bool FilesOnDoubleClick(duetos::u32 sx, duetos::u32 sy)
{
    // Works in every view now that FilesRowAt is mode-agnostic.
    // Select the clicked row then reuse the ENTER dispatch, which
    // already does the right thing per mode (FAT32 open, DuetFS /
    // ramfs descend-or-open). Trash has no open verb so the ENTER
    // path is a no-op there — double-click simply does nothing,
    // which is the correct behaviour.
    const duetos::i32 row = FilesRowAt(sx, sy);
    if (row < 0)
        return false;
    const A11ySelectionScope a11y_scope;
    ModeSelectionSet(static_cast<duetos::u32>(row));
    FilesFeedChar('\n');
    duetos::arch::SerialWrite("[files] double-click open row=");
    duetos::arch::SerialWriteHex(static_cast<duetos::u64>(row));
    duetos::arch::SerialWrite("\n");
    return true;
}

bool FilesOnRightClick(duetos::u32 sx, duetos::u32 sy)
{
    // Non-FAT views each get a menu tuned to what the backing
    // store actually supports:
    //   DuetFS — read-only browse mount: OPEN/PROPERTIES/REFRESH.
    //   Ramfs  — writable `/scratch` enables DELETE (Y-confirmed +
    //            security-guarded RamfsUnlink); read-only constinit
    //            system trees show DELETE disabled.
    //   Trash  — full lifecycle: OPEN/RESTORE/DELETE FOREVER/
    //            PROPERTIES/REFRESH.
    // FilesRowAt is mode-agnostic; empty space falls back to the
    // highlighted selection so the menu always has a target row.
    if (g_state.mode == Mode::DuetFs || g_state.mode == Mode::Ramfs || g_state.mode == Mode::Trash)
    {
        const duetos::i32 grow = FilesRowAt(sx, sy);
        const duetos::u32 vis_ctx = (grow < 0) ? ModeSelection() : static_cast<duetos::u32>(grow);
        const duetos::u32 gctx = FilteredToRaw(vis_ctx);
        const duetos::drivers::video::MenuItem* items = kFilesGenericMenuItems;
        duetos::u32 count = kFilesGenericMenuItemsN;
        if (g_state.mode == Mode::Trash)
        {
            items = kFilesTrashMenuItems;
            count = kFilesTrashMenuItemsN;
        }
        else if (g_state.mode == Mode::Ramfs)
        {
            const bool writable_dir = IsWritableRamfsDir(RamfsCur());
            items = writable_dir ? kFilesRamfsMenuItems : kFilesRamfsReadOnlyMenuItems;
            count = writable_dir ? kFilesRamfsMenuItemsN : kFilesRamfsReadOnlyMenuItemsN;
        }
        duetos::drivers::video::MenuOpen(items, count, sx, sy, gctx);
        duetos::arch::SerialWrite("[files] generic context menu opened mode=");
        duetos::arch::SerialWriteHex(static_cast<duetos::u64>(g_state.mode));
        duetos::arch::SerialWrite(" ctx=");
        duetos::arch::SerialWriteHex(gctx);
        duetos::arch::SerialWrite("\n");
        return true;
    }
    // FAT32 keeps its richer 30..36 menu.
    if (g_state.mode != Mode::Fat32)
        return false;
    const duetos::i32 row = FilesRowAt(sx, sy);
    // Empty space still gets the menu so NEW TEXT FILE / NEW FOLDER
    // are reachable without aiming at an existing entry — the
    // everyday "right-click to create" gesture.
    const duetos::u32 raw_row = (row < 0) ? kFilesNoRow : FilteredToRaw(static_cast<duetos::u32>(row));
    const duetos::u32 ctx = (raw_row >= g_state.fat_count) ? kFilesNoRow : raw_row;
    if (ctx == kFilesNoRow)
        duetos::drivers::video::MenuOpen(kFilesBackgroundMenuItems, kFilesBackgroundMenuItemsN, sx, sy, ctx);
    else
        duetos::drivers::video::MenuOpen(kFilesContextMenuItems, kFilesContextMenuItemsN, sx, sy, ctx);
    duetos::arch::SerialWrite("[files] context menu opened row=");
    duetos::arch::SerialWriteHex(static_cast<duetos::u64>(row));
    duetos::arch::SerialWrite(" name=");
    if (ctx < g_state.fat_count)
        duetos::arch::SerialWrite(g_state.fat_entries[ctx].name);
    duetos::arch::SerialWrite("\n");
    return true;
}

void FilesDispatchContextAction(duetos::u32 action, duetos::u32 ctx)
{
    // Trash-specific extended actions (44 OPEN / 45 RESTORE / 46
    // DELETE FOREVER). Lifted out of the shared 37..39 band so a
    // Trash row's primary action stays RESTORE while OPEN and
    // DELETE FOREVER each get their own slot. Lives in the
    // 44..49 sub-band (the Files-app window that survives the
    // 40..43 power band). Validate ctx against the live trash
    // listing first — the user may have refreshed the bin
    // between right-click and click-on-item.
    if (action == 44 || action == 45 || action == 46)
    {
        if (g_state.mode != Mode::Trash)
            return;
        if (ctx >= g_state.trash_count)
            return;
        duetos::u32 vis_idx = 0;
        if (RawToFiltered(ctx, &vis_idx))
            g_state.trash_selection = vis_idx;
        if (action == 44) // OPEN — peek without restoring
        {
            // Opens TRASH/<name> by exact path and content, read-only
            // in Notes (or in HexView); the item stays in the trash.
            duetos::arch::SerialWrite("[files] trash OPEN ctx=");
            duetos::arch::SerialWriteHex(ctx);
            duetos::arch::SerialWrite("\n");
            OpenTrashRaw(ctx);
            return;
        }
        if (action == 45) // RESTORE — move /TRASH/<name> back to /<name>
        {
            RestoreTrashRaw(ctx);
            return;
        }
        // action == 46: DELETE FOREVER. Re-arm the existing
        // Y-confirm prompt so the menu and the X keybind share
        // exactly one confirmation flow.
        ArmPendingEntry(Pending::PermDeleteFromTrash, Mode::Trash, ctx, g_state.trash_entries[ctx]);
        duetos::drivers::video::NotifyShow("press Y to delete forever");
        duetos::arch::SerialWrite("[files] trash perm-delete armed via context menu\n");
        return;
    }
    // Ramfs DELETE (47): arm Y-confirmed unlink for writable `/scratch`
    // entries via `ArmDeleteRamfsRaw` (enforcing read-only checks, canary
    // and persistence walls, and live node mutability under `g_ramfs_mut_lock`).
    if (action == 47)
    {
        if (g_state.mode != Mode::Ramfs)
            return;
        duetos::u32 vis_idx = 0;
        if (RawToFiltered(ctx, &vis_idx))
            g_state.ramfs_selection = vis_idx;
        ArmDeleteRamfsRaw(ctx);
        return;
    }
    // Generic non-FAT context actions (37 OPEN / 38 PROPERTIES /
    // 39 REFRESH), shared by the DuetFS main-drive, ramfs and
    // Trash views so every view offers the same everyday gestures.
    if (action == 37 || action == 38 || action == 39)
    {
        if (g_state.mode == Mode::Fat32)
            return;       // FAT32 has its own richer 30..36 menu
        if (action == 39) // REFRESH
        {
            if (g_state.mode == Mode::DuetFs)
                RescanDuetFs();
            else if (g_state.mode == Mode::Trash)
                RescanTrash();
            const u32 c = ModeCount();
            if (ModeSelection() >= c && c > 0)
                ModeSelectionSet(c - 1);
            duetos::drivers::video::NotifyShow("refreshed");
            return;
        }
        if (ctx >= RawModeCount())
            return;
        if (action == 37) // primary action: RESTORE in Trash, else OPEN
        {
            if (g_state.mode == Mode::Trash)
            {
                RestoreTrashRaw(ctx);
                return;
            }
            g_state.filter.Clear();
            ModeSelectionSet(ctx);
            FilesFeedChar('\n');
            return;
        }
        // action == 38: PROPERTIES. Pull (name, is_dir, size) from
        // whichever backend this view is showing, then one dialog.
        char nm[80] = {};
        bool is_dir = false;
        duetos::u64 size = 0;
        if (g_state.mode == Mode::DuetFs)
        {
            const auto& e = g_state.duet_entries[ctx];
            const u32 nl = e.name_len < sizeof(nm) - 1 ? e.name_len : sizeof(nm) - 1;
            for (u32 i = 0; i < nl; ++i)
                nm[i] = static_cast<char>(e.name[i]);
            is_dir = e.kind == duetos::fs::duetfs::kKindDir;
            size = e.size_bytes;
        }
        else if (g_state.mode == Mode::Trash)
        {
            const auto& e = g_state.trash_entries[ctx];
            for (u32 i = 0; e.name[i] != '\0' && i + 1 < sizeof(nm); ++i)
                nm[i] = e.name[i];
            is_dir = (e.attributes & 0x10) != 0;
            size = e.size_bytes;
        }
        else // Ramfs
        {
            const auto* cur = RamfsCur();
            if (cur == nullptr)
                return;
            if (IsWritableRamfsDir(cur))
            {
                duetos::fs::RamfsDirEntrySnapshot snap[duetos::fs::kRamfsDynamicCap];
                u32 snap_n = 0;
                if (!duetos::fs::RamfsSnapshotWritableDir(snap, duetos::fs::kRamfsDynamicCap, &snap_n) || ctx >= snap_n)
                    return;
                for (u32 i = 0; snap[ctx].name[i] != '\0' && i + 1 < sizeof(nm); ++i)
                    nm[i] = snap[ctx].name[i];
                is_dir = snap[ctx].is_dir;
                size = is_dir ? 0 : snap[ctx].file_size;
            }
            else
            {
                if (cur->children == nullptr)
                    return;
                const auto* child = cur->children[ctx];
                if (child == nullptr)
                    return;
                for (u32 i = 0; child->name[i] != '\0' && i + 1 < sizeof(nm); ++i)
                    nm[i] = child->name[i];
                is_dir = child->type == duetos::fs::RamfsNodeType::kDir;
                size = is_dir ? 0 : child->file_size;
            }
        }
        static char s_props[160];
        u32 p = 0;
        auto put = [&](const char* s)
        {
            for (u32 i = 0; s[i] != '\0' && p + 1 < sizeof(s_props); ++i)
                s_props[p++] = s[i];
        };
        put("Name: ");
        put(nm);
        put("\nType: ");
        put(is_dir ? "Folder" : "File");
        put("\nSize: ");
        char num[24];
        WriteU64Dec(num, sizeof(num), size);
        put(num);
        put(" bytes");
        s_props[p] = '\0';
        duetos::arch::SerialWrite("[files] properties: ");
        duetos::arch::SerialWrite(s_props);
        duetos::arch::SerialWrite("\n");
        duetos::drivers::video::MessageBoxOpen(
            "PROPERTIES", s_props, [](duetos::drivers::video::DialogResult, const char*, void*) {}, nullptr);
        return;
    }
    // ctx is the row index captured at MenuOpen time. Validate
    // against the current fat_count — the listing could have
    // re-scanned between right-click and click-on-item.
    if (g_state.mode != Mode::Fat32)
        return;
    // Row-specific actions need a valid row; create/refresh do
    // not (ctx may be kFilesNoRow from an empty-space right-click).
    if (action == 30 || action == 31 || action == 32 || action == 33)
    {
        if (ctx >= g_state.fat_count)
            return;
    }
    switch (action)
    {
    case 30: // OPEN
    {
        OpenFat32Raw(ctx);
        break;
    }
    case 48: // COPY on a row; PASTE on empty space. A stale ctx is a no-op.
    {
        if (ctx == kFilesNoRow)
            (void)PasteFat32();
        else if (ctx < g_state.fat_count)
            (void)ClipFat32Raw(ctx, false);
        break;
    }
    case 49: // CUT on a row.
    {
        if (ctx != kFilesNoRow && ctx < g_state.fat_count)
            (void)ClipFat32Raw(ctx, true);
        break;
    }
    case 31: // RENAME — validated modal input prompt -> Fat32RenameAtPath
    {
        StartRenameForRawRow(ctx);
        break;
    }
    case 32: // DELETE — re-arm the existing X-then-Y prompt.
    {
        duetos::u32 vis_idx = 0;
        if (RawToFiltered(ctx, &vis_idx))
            g_state.fat_selection = vis_idx;
        ArmPendingEntry(Pending::DeleteToTrash, Mode::Fat32, ctx, g_state.fat_entries[ctx]);
        duetos::drivers::video::NotifyShow("press Y to confirm delete");
        duetos::arch::SerialWrite("[files] delete-to-trash armed via context menu\n");
        break;
    }
    case 33: // PROPERTIES — real info dialog (name / size / type / attr)
    {
        const auto& e = g_state.fat_entries[ctx];
        const bool is_dir = (e.attributes & 0x10) != 0;
        // MessageBoxOpen stores the body by reference until the
        // callback fires, so it must outlive this scope — a
        // file-scope static is safe given the dialog primitive is
        // single-instance.
        static char s_props[160];
        u32 p = 0;
        auto put = [&](const char* s)
        {
            for (u32 i = 0; s[i] != '\0' && p + 1 < sizeof(s_props); ++i)
                s_props[p++] = s[i];
        };
        put("Name: ");
        put(e.name);
        put("\nType: ");
        put(is_dir ? "Folder" : "File");
        put("\nSize: ");
        char num[24];
        u32 ni = 0;
        duetos::u64 v = e.size_bytes;
        char tmp[24];
        u32 ti = 0;
        if (v == 0)
            tmp[ti++] = '0';
        while (v != 0)
        {
            tmp[ti++] = static_cast<char>('0' + v % 10);
            v /= 10;
        }
        while (ti > 0)
            num[ni++] = tmp[--ti];
        num[ni] = '\0';
        put(num);
        put(" bytes\nAttr: 0x");
        const char* hexd = "0123456789ABCDEF";
        char ah[3] = {hexd[(e.attributes >> 4) & 0xF], hexd[e.attributes & 0xF], '\0'};
        put(ah);
        s_props[p] = '\0';
        duetos::arch::SerialWrite("[files] properties: ");
        duetos::arch::SerialWrite(s_props);
        duetos::arch::SerialWrite("\n");
        duetos::drivers::video::MessageBoxOpen(
            "PROPERTIES", s_props, [](duetos::drivers::video::DialogResult, const char*, void*) {}, nullptr);
        break;
    }
    case 35: // NEW TEXT FILE — prompt for a name, create empty file
    {
        duetos::drivers::video::InputBoxOpen(
            "NEW TEXT FILE", "Enter file name (8.3 form):", "NEW.TXT",
            [](duetos::drivers::video::DialogResult r, const char* text, void*)
            { CreateFat32EntryFromDialog(r, text, false); }, nullptr);
        break;
    }
    case 36: // NEW FOLDER — prompt for a name, mkdir
    {
        duetos::drivers::video::InputBoxOpen(
            "NEW FOLDER", "Enter folder name (8.3 form):", "NEWDIR",
            [](duetos::drivers::video::DialogResult r, const char* text, void*)
            { CreateFat32EntryFromDialog(r, text, true); }, nullptr);
        break;
    }
    case 34: // REFRESH — re-scan FAT32 root, clamp selection.
    {
        RescanFat32();
        if (g_state.fat_selection >= g_state.fat_count && g_state.fat_count > 0)
            g_state.fat_selection = g_state.fat_count - 1;
        duetos::drivers::video::NotifyShow("refreshed");
        duetos::arch::SerialWrite("[files] refresh via context menu, count=");
        duetos::arch::SerialWriteHex(g_state.fat_count);
        duetos::arch::SerialWrite("\n");
        break;
    }
    default:
        break;
    }
}

} // namespace duetos::apps::files
