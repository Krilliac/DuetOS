#pragma once

#include "util/types.h"
#include "drivers/video/widget.h"

/*
 * DuetOS File Browser — v0.
 *
 * Lists the children of the ramfs trusted root in a scrollable
 * column. Each row shows:
 *
 *     [D] subdirname/
 *     [F] filename      1234 bytes
 *
 * A highlighted row tracks the current selection. Arrow keys
 * (Up / Down) move the selection; Enter descends into a
 * directory; Backspace (or 'b') ascends to the parent. The
 * browser keeps a small path stack so Backspace pops reliably.
 *
 * Scope limits (v0):
 *   - Mutation (rename / delete-to-trash / copy / move / new file / new
 *     folder) only on FAT32; delete only on the writable /scratch ramfs
 *     dir. Folders are renamed, copied, moved and deleted as whole trees
 *     (trash.h DirCopy / DirMove / DirRemoveTree); a folder rename or move
 *     copies the tree and then removes the source.
 *   - Enter on a file: .exe / .elf launch sandboxed; FAT32 .TXT opens in
 *     Notes (Save there asks, then writes the file back to its own path),
 *     FAT32 .BMP in ImageView; any other file opens by
 *     content (ClassifyQuickLookBytes) in every view (RAM, /scratch, DuetFS,
 *     FAT32, Trash): text in Notes (read-only), other bytes in HexView.
 *   - Fixed depth cap (kMaxDepth). Deeply nested trees overflow
 *     and refuse further descent.
 *
 * Context: kernel. All mutation happens under the compositor
 * lock, same discipline as Notes and Calculator.
 */

namespace duetos::apps::files
{

/// Install the File Browser on `handle`. Sets the content-draw
/// callback, loads the trusted root's children as the initial
/// listing, prints a boot-time self-test confirming at least
/// one child was discovered.
void FilesInit(duetos::drivers::video::WindowHandle handle);

/// Promote the default mode to FAT32 disk view once a volume
/// becomes available. Called from main.cpp after `Fat32Probe`
/// succeeds (FilesInit runs before the probe so its own check
/// always sees `Fat32Volume(0) == nullptr`). No-op if the user
/// has already switched modes or there is still no volume.
void FilesPromoteToDisk();

/// Handle of the Files window.
duetos::drivers::video::WindowHandle FilesWindow();

/// Keyboard handler. Consumes:
///   - Enter           — descend into the selected directory or open
///                       the selected file.
///   - Backspace       — ascend to parent directory.
///   - 'a'..'z','A'..'Z','0'..'9'
///                     — type-ahead: accumulate a prefix buffer (reset
///                       after ~1s idle) and jump the selection to the
///                       first entry whose name starts with the prefix
///                       (case-insensitive, Haiku / Windows Explorer
///                       behaviour). Old bare-letter view-switch
///                       shortcuts (d/m/t/f/r/s) are removed; use the
///                       toolbar buttons (RAM/DISK/TRASH/DRIVE/REFRESH/
///                       SORT) or Delete / F5 for destructive actions.
///   - '/'             — focus & activate the live incremental filename
///                       filter bar (or click Search / Ctrl+F).
/// Returns true iff consumed.
bool FilesFeedChar(char c);

/// Focus and activate the live incremental filename filter bar.
/// Safe to call with compositor lock held (e.g. Ctrl+F shortcut).
void FilesFocusSearch();

/// Clear any active filename filter and unfocus the search bar.
/// Returns true iff a filter or focus state was cleared.
bool FilesClearSearch();

/// True iff a directory filename filter is active or the search bar
/// currently holds keyboard focus.
bool FilesSearchIsActive();

/// Navigation / Escape / Rename key handler for Files. Handles VK
/// codes that do not pass through FilesFeedChar (kKeyEsc to clear
/// filter/pending prompt, kKeyF2 to rename the selected item, plus
/// arrows / Delete / F4 / F5 / Home / End / PageUp / PageDown).
bool FilesFeedKey(duetos::u16 code);

/// Trigger safe rename for the currently selected item in the active
/// view (opens the modal input box on writable FAT32 regular files,
/// or displays an honest error notification on read-only / Trash /
/// directory selections). Returns true iff a rename prompt or handled
/// refusal was triggered.
bool FilesRenameSelected();

/// Arrow key handler. Called from kbd-reader for codes that
/// aren't plain ASCII (kKeyArrowUp / kKeyArrowDown). Returns
/// true iff consumed.
bool FilesFeedArrow(bool up);

/// Home / End / PageUp / PageDown / Delete / F5 handler for the
/// active list.
///   kKeyDelete — arm move-to-trash (Fat32 mode) or perm-delete
///               (Trash mode) with a Y-confirmation prompt. Replaces
///               the former bare 'x' shortcut.
///   kKeyF5     — arm empty-trash in Trash mode. Replaces bare 'e'.
///   Navigation codes (kKeyHome / kKeyEnd / kKeyPageUp / kKeyPageDown)
///   move the selection and reset the type-ahead buffer.
/// Returns true iff consumed.
bool FilesFeedListKey(duetos::u16 code);

/// One-shot self-test: verifies the root has at least one
/// child and that Enter on a directory updates the listing
/// to that directory's children. Prints PASS/FAIL to COM1.
/// Also drives a synthetic click through the migrated Pass D
/// toolbar (g_files WidgetGroup) and cycles the footer text
/// across all four modes.
void FilesSelfTest();

/// Accessor for the Pass D umbrella aggregator. True iff the
/// most recent `FilesSelfTest()` invocation ran every check
/// (including the app_widgets click-dispatch path on the RAM
/// + REFRESH toolbar buttons) without error.
bool FilesSelfTestPassed();

/// Mouse-event entry point for the migrated (Pass D) files
/// chrome. Called from the boot-time mouse-reader thread on
/// every motion packet. Detects left-button press / release
/// edges internally and dispatches MouseDown / MouseUp /
/// MouseMove into the toolbar's WidgetGroup. Clicks that miss
/// every widget land in the list area and are dispatched
/// elsewhere (the existing FilesOnDoubleClick / FilesOnRightClick
/// + WM-level click path stays the source of truth for row
/// selection / context menus). No-op before `FilesInit` has
/// wired a window.
void FilesMouseInput(duetos::u32 cursor_x, duetos::u32 cursor_y, duetos::u8 button_mask);

/// Map cursor (cx, cy) in screen coordinates to a row index in
/// the current FAT32 listing. Returns -1 if the cursor is not
/// over a row (over the title bar, header, scrollbar, or outside
/// the window). Mirrors the row geometry in DrawFat32 — keep them
/// in sync if the layout changes.
duetos::i32 FilesRowAt(duetos::u32 cx, duetos::u32 cy);

/// Right-click handler. Each Files mode opens a menu tuned to its
/// backing store:
///   FAT32  - per-row menu (Open / Rename / Delete / Copy / Cut /
///            Properties / New File / New Folder / Refresh); on empty
///            space: Paste / New File / New Folder / Refresh. Delete on
///            a folder deletes it and everything in it for good (the
///            Y-confirm prompt says so); folders are never trashed.
///   DuetFS — shared generic browse menu (Open / Properties /
///            Refresh).
///   Trash  — Open / Restore / Delete Forever / Properties /
///            Refresh. Open previews TRASH/<name> read-only (text in
///            Notes, other bytes in HexView); Delete Forever
///            shares the X-keybind Y-confirm prompt.
///   Ramfs  — Open / Delete (disabled) / Properties / Refresh.
///            Delete is shown disabled because the trusted ramfs
///            is constinit / .rodata.
/// Always returns true for the non-FAT views. Caller must not be
/// holding the compositor lock when invoking — the menu itself
/// doesn't touch it, but the caller's surrounding flow does.
bool FilesOnRightClick(duetos::u32 cx, duetos::u32 cy);

/// Mouse-wheel handler. `dz > 0` (wheel up) steps the selection
/// toward row 0; `dz < 0` (wheel down) steps it toward the
/// listing tail. Equivalent to repeated FilesFeedArrow calls.
/// Registered as the Files window's WindowWheelFn at
/// FilesInit time.
void FilesOnWheel(duetos::i32 dz, duetos::u8 modifiers);

/// Mouse double-click handler. If `cx`/`cy` resolves to a row,
/// opens that row: directories descend (when supported),
/// .exe / .elf launch, FAT32 `.TXT` opens in Notes (saved back to its
/// own path after an Overwrite prompt) and `.BMP` in ImageView, any other
/// file by content in every view
/// (text -> Notes read-only, else HexView).
/// Returns true iff the click was consumed.
bool FilesOnDoubleClick(duetos::u32 cx, duetos::u32 cy);

/// Begin a DnD drag of the currently-selected row. Called by
/// the kbd-reader on Ctrl+D when Files is focused. Returns
/// true on success (DnD started); false if no selection / no
/// FAT32 mode / a drag is already live.
bool FilesBeginDragSelection();

/// Files' authority rule for a FAT32 mutation of an arbitrary path (a
/// local-console admin session), for other kernel apps that write a path
/// the user picked (Notes saving an opened file). Toasts the refusal.
/// `locked`: the caller already holds the compositor lock.
bool FilesFatMutationAllowed(bool locked);

/// True when `path` must not be written or moved away: a canary file, a
/// canary-suspicious extension, or a persistence path in Deny mode (the
/// rule Files rename / cut / paste apply). `path` is a volume path with or
/// without its leading '/': both spellings get the same answer. A path of
/// 1023 bytes or more is refused. Pure; any context.
bool FilesFatTargetProtected(const char* path);

/// Remember the selected disk-view file or folder for a later FilesPaste
/// (Ctrl+C / Ctrl+X, menu COPY / CUT). Returns
/// true iff Files handled the request (false outside the disk view, so
/// the key falls through to its other meaning). Caller holds the
/// compositor lock.
bool FilesCopySelection(bool cut);

/// Paste the remembered file or folder (with everything in it) into the
/// folder being browsed: a verified copy, or a move for a cut, on the
/// Files worker; never overwrites, and a folder never goes inside itself.
/// Needs the admin FAT-mutation rule. Returns true iff handled (false
/// outside the disk view). Caller holds the compositor lock.
bool FilesPaste();

/// Drop the copy / cut selection (FilesCopySelection) when the desktop
/// passes to another session: the remembered path is scrubbed. Called by
/// the login handover with the Notes scrub. Caller holds the compositor
/// lock.
void FilesResetForLogout();

/// Show the main-drive view at `path` ("/duetfs" or "/duetfs/a/b"), as
/// the start menus and the Quick Launcher ask when a path is chosen.
/// True when the view shows what the path names: every folder entered,
/// or, when the last name is a file, its folder open with the file
/// selected. False for a path outside /duetfs (or one files_path.h
/// refuses), which leaves Files as it was, and for a name that does not
/// exist, which leaves the view in the deepest folder that does (the
/// drive root at worst). Each of the four outcomes shows its own toast,
/// so no caller reports the path as opened when it was not.
/// Context: compositor lock held, like every Files input handler. Reads
/// the boot DuetFS volume (a RAM image) synchronously; no allocation.
bool FilesOpenPath(const char* path);

/// Dispatch a Files-app context-menu action. Called from the
/// shared menu dispatcher in main.cpp once the menu fires. The
/// action ids span 30..39 (FAT32 + generic non-FAT verbs) and
/// 44..49 (Trash extended, ramfs delete, 48 COPY / PASTE-on-empty-space,
/// 49 CUT); ctx is the row index captured at MenuOpen time
/// (kFilesNoRow on empty space). See files.cpp for the per-id table.
void FilesDispatchContextAction(duetos::u32 action, duetos::u32 ctx);

// ---------------------------------------------------------------------------
// Space Quick Look Inspector (Wave 17 Aero Studio).
//
// Pure freestanding byte-signature classifier, preview formatter, and state
// container shared by Files and host-side ASan+UBSan tests.
// ---------------------------------------------------------------------------

enum class QuickLookKind : duetos::u8
{
    Empty = 0,
    Directory = 1,
    Elf64 = 2,
    Pe64 = 3,
    Png = 4,
    Bmp = 5,
    Text = 6,
    Binary = 7,
};

[[nodiscard]] constexpr const char* QuickLookKindName(QuickLookKind k) noexcept
{
    switch (k)
    {
    case QuickLookKind::Empty:
        return "Empty";
    case QuickLookKind::Directory:
        return "Directory";
    case QuickLookKind::Elf64:
        return "ELF64";
    case QuickLookKind::Pe64:
        return "PE64";
    case QuickLookKind::Png:
        return "PNG";
    case QuickLookKind::Bmp:
        return "BMP";
    case QuickLookKind::Text:
        return "Text";
    case QuickLookKind::Binary:
        return "Binary";
    }
    return "Binary";
}

/// Classify a file header/sample slice without relying on filename extensions.
[[nodiscard]] constexpr QuickLookKind ClassifyQuickLookBytes(const duetos::u8* data, duetos::u32 len,
                                                             bool is_dir) noexcept
{
    if (is_dir)
    {
        return QuickLookKind::Directory;
    }
    if (data == nullptr || len == 0u)
    {
        return QuickLookKind::Empty;
    }
    if (len >= 4u && data[0] == 0x7Fu && data[1] == 'E' && data[2] == 'L' && data[3] == 'F')
    {
        return QuickLookKind::Elf64;
    }
    if (len >= 2u && data[0] == 'M' && data[1] == 'Z')
    {
        if (len >= 64u)
        {
            const duetos::u32 lfanew =
                static_cast<duetos::u32>(data[0x3C]) | (static_cast<duetos::u32>(data[0x3D]) << 8) |
                (static_cast<duetos::u32>(data[0x3E]) << 16) | (static_cast<duetos::u32>(data[0x3F]) << 24);
            if (lfanew <= len - 4u && data[lfanew] == 'P' && data[lfanew + 1u] == 'E' && data[lfanew + 2u] == 0u &&
                data[lfanew + 3u] == 0u)
            {
                return QuickLookKind::Pe64;
            }
        }
        else if (len >= 4u && data[2] == 0x90u && data[3] == 0x00u)
        {
            return QuickLookKind::Pe64;
        }
    }
    if (len >= 8u && data[0] == 0x89u && data[1] == 'P' && data[2] == 'N' && data[3] == 'G' && data[4] == 0x0Du &&
        data[5] == 0x0Au && data[6] == 0x1Au && data[7] == 0x0Au)
    {
        return QuickLookKind::Png;
    }
    if (len >= 14u && data[0] == 'B' && data[1] == 'M')
    {
        return QuickLookKind::Bmp;
    }

    const duetos::u32 scan = (len > 128u) ? 128u : len;
    duetos::u32 printable = 0u;
    for (duetos::u32 i = 0u; i < scan; ++i)
    {
        const duetos::u8 b = data[i];
        if (b == 0u)
        {
            return QuickLookKind::Binary;
        }
        if ((b >= 0x20u && b <= 0x7Eu) || b == '\t' || b == '\r' || b == '\n')
        {
            ++printable;
        }
    }
    if (printable * 10u >= scan * 9u)
    {
        return QuickLookKind::Text;
    }
    return QuickLookKind::Binary;
}

/// Viewer a non-launchable file opens in when Files holds its bytes.
enum class MemOpenTarget : duetos::u8
{
    Notes = 0,   // printable text (read-only)
    HexView = 1, // everything else (binaries, images, NUL-bearing data)
    Refuse = 2,  // nothing staged: an empty file or a failed copy
};

/// Dispatch by content, not extension, so extension-less text (man pages,
/// /etc files) reaches Notes. An empty stage opens nothing: it must never
/// replace the Notes document.
[[nodiscard]] constexpr MemOpenTarget PickMemOpenTarget(const duetos::u8* data, duetos::u32 len) noexcept
{
    if (data == nullptr || len == 0)
    {
        return MemOpenTarget::Refuse;
    }
    return ClassifyQuickLookBytes(data, len, false) == QuickLookKind::Text ? MemOpenTarget::Notes
                                                                           : MemOpenTarget::HexView;
}

/// Format a bounded ASCII (for Text) or compact 8-byte-per-row hex+ASCII (for
/// binary/executable/image files) preview slice into `out`. Returns bytes
/// written (excluding NUL).
constexpr duetos::u32 FormatQuickLookPreview(const duetos::u8* data, duetos::u32 len, QuickLookKind kind, char* out,
                                             duetos::u32 out_cap) noexcept
{
    if (out == nullptr || out_cap == 0u)
    {
        return 0u;
    }
    out[0] = '\0';
    if (out_cap == 1u)
    {
        return 0u;
    }

    auto append_lit = [&](duetos::u32& pos, const char* s) constexpr
    {
        for (duetos::u32 i = 0u; s[i] != '\0' && pos + 1u < out_cap; ++i)
        {
            out[pos++] = s[i];
        }
        out[pos] = '\0';
    };

    duetos::u32 pos = 0u;
    if (kind == QuickLookKind::Directory)
    {
        append_lit(pos, "Directory container\nPress Enter to open");
        return pos;
    }
    if (data == nullptr || len == 0u || kind == QuickLookKind::Empty)
    {
        append_lit(pos, "(empty file)");
        return pos;
    }

    if (kind == QuickLookKind::Text)
    {
        const duetos::u32 max_in = (len > 220u) ? 220u : len;
        for (duetos::u32 i = 0u; i < max_in && pos + 1u < out_cap; ++i)
        {
            const duetos::u8 b = data[i];
            if (b == '\r')
            {
                continue;
            }
            if (b == '\n')
            {
                out[pos++] = '\n';
            }
            else if (b == '\t')
            {
                out[pos++] = ' ';
                if (pos + 1u < out_cap)
                {
                    out[pos++] = ' ';
                }
            }
            else if (b >= 0x20u && b <= 0x7Eu)
            {
                out[pos++] = static_cast<char>(b);
            }
            else
            {
                out[pos++] = '.';
            }
        }
        out[pos] = '\0';
        return pos;
    }

    // Compact 4-byte hex + ASCII rows so they fit comfortably in a 160-220px side pane.
    constexpr char kHex[] = "0123456789ABCDEF";
    const duetos::u32 max_bytes = (len > 32u) ? 32u : len;
    for (duetos::u32 row = 0u; row < max_bytes && pos + 1u < out_cap; row += 4u)
    {
        if (row > 0u && pos + 1u < out_cap)
        {
            out[pos++] = '\n';
        }
        for (duetos::u32 j = 0u; j < 4u; ++j)
        {
            if (row + j < max_bytes)
            {
                const duetos::u8 b = data[row + j];
                if (pos + 3u < out_cap)
                {
                    out[pos++] = kHex[(b >> 4) & 0xFu];
                    out[pos++] = kHex[b & 0xFu];
                    out[pos++] = ' ';
                }
            }
            else if (pos + 3u < out_cap)
            {
                out[pos++] = ' ';
                out[pos++] = ' ';
                out[pos++] = ' ';
            }
        }
        if (pos + 1u < out_cap)
        {
            out[pos++] = ' ';
        }
        for (duetos::u32 j = 0u; j < 4u && row + j < max_bytes && pos + 1u < out_cap; ++j)
        {
            const duetos::u8 b = data[row + j];
            out[pos++] = (b >= 0x20u && b <= 0x7Eu) ? static_cast<char>(b) : '.';
        }
    }
    out[pos] = '\0';
    return pos;
}

struct QuickLookState
{
    bool open = false;
    bool is_dir = false;
    QuickLookKind kind = QuickLookKind::Empty;
    duetos::u64 size_bytes = 0u;
    char name[64] = {};
    char path[96] = {};
    char volume[16] = {};
    char preview[256] = {};

    constexpr void Toggle() noexcept { open = !open; }
    constexpr void Open() noexcept { open = true; }
    constexpr void Close() noexcept { open = false; }

    constexpr void Populate(const char* file_name, const char* file_path, const char* vol_name, bool dir,
                            duetos::u64 file_size, const duetos::u8* bytes, duetos::u32 bytes_len) noexcept
    {
        auto copy_str = [](char* dst, duetos::u32 cap, const char* src) constexpr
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
            duetos::u32 i = 0u;
            while (src[i] != '\0' && i + 1u < cap)
            {
                dst[i] = src[i];
                ++i;
            }
            dst[i] = '\0';
        };

        is_dir = dir;
        size_bytes = file_size;
        copy_str(name, sizeof(name), (file_name != nullptr && file_name[0] != '\0') ? file_name : "(none)");
        copy_str(path, sizeof(path), (file_path != nullptr && file_path[0] != '\0') ? file_path : "/");
        copy_str(volume, sizeof(volume), (vol_name != nullptr && vol_name[0] != '\0') ? vol_name : "Disk");
        kind = ClassifyQuickLookBytes(bytes, bytes_len, dir);
        (void)FormatQuickLookPreview(bytes, bytes_len, kind, preview, sizeof(preview));
    }
};

/// True iff the inline Space Quick Look inspector is currently open in Files.
bool FilesIsQuickLookOpen();

/// Toggle the Space Quick Look inspector for the currently selected entry.
void FilesToggleQuickLook();

/// Close the Space Quick Look inspector if open.
void FilesCloseQuickLook();

} // namespace duetos::apps::files
