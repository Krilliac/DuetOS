#pragma once

#include "drivers/video/menu.h"
#include "drivers/video/theme.h"
#include "util/types.h"

/*
 * Start-menu /APPS enumeration.
 *
 * Scans the FAT32 root for `/APPS/<NAME>.MNF` "shortcut manifests" and
 * surfaces each one as an extra Start-menu item so a user can
 * add launchers without rebuilding the kernel.
 *
 * Manifest format (line-oriented ASCII, ≤ 512 bytes):
 *   name=My Calculator       ; display label (≤ 30 chars)
 *
 *   ; pick exactly ONE of:
 *   target=calculator        ; case-insensitive ThemeRole name
 *   kind=pe path=APPS/foo.exe  ; FAT32 path under APPS/ (single-line or multi-line)
 *   kind=elf path=APPS/bar
 *
 *   ; optional (for kind=pe / kind=elf):
 *   args=-opengl -windowed   ; printable ASCII arguments (≤ 127 chars)
 *
 * Recognised targets: calculator, notes, files, clock, settings,
 * gfxdemo, taskmanager, logview, imageview, about, help, browser,
 * calendar, sysmon, hexview, charmap, terminal. Unknown targets are
 * skipped (manifest ignored entirely; logged once).
 *
 * `kind=pe` / `kind=elf` invoke `SpawnPeFromFat32` / `SpawnElfFile` on
 * the validated `APPS/` FAT32 path using `CapSetUserLaunch()` and
 * `RamfsSandboxRoot()` (see `menu_dispatch.cpp`).
 * Paths containing traversal (`..`), backslashes, control characters,
 * leading slashes, or targets outside `APPS/` are rejected. `args=`
 * containing control characters is likewise rejected.
 *
 * Action-id range: kStartMenuAppsActionBase + slot. Resolution
 * goes through StartMenuAppsResolveLaunch(action, *out_kind, ...).
 */

namespace duetos::drivers::video
{

inline constexpr u32 kStartMenuAppsActionBase = 200;
inline constexpr u32 kStartMenuAppsMax = 16;

/// Discriminates how a slot's action fires.
enum class ShortcutKind : u8
{
    Role = 0, ///< target=<role> — raise the existing app window
    Pe = 1,   ///< kind=pe path=...  — SpawnPeFile from FAT32
    Elf = 2,  ///< kind=elf path=... — SpawnElfFile from FAT32
};

/// Scan FAT32 /APPS, populate the in-memory shortcut table.
/// Creates /APPS as an empty directory and plants
/// /APPS/SAMPLE.MNF as a documentation seed if neither exists.
/// No-op if FAT32 isn't mounted. Idempotent — a second call
/// re-reads the directory.
void StartMenuAppsScan();

/// Append discovered shortcuts to `items[*count..max]`. Each
/// label points into the module's static label pool so caller
/// must not free. `count` is updated; if `max` is reached
/// remaining shortcuts are dropped (logged once on serial).
void StartMenuAppsAppendTo(MenuItem* items, u32* count, u32 max);

/// Translate a fired action id to the target ThemeRole. Returns
/// false if the slot is a PE/ELF launch (use
/// `StartMenuAppsResolveLaunch` for those) or the action is out
/// of band. Kept for callers that only care about the role path.
bool StartMenuAppsResolve(u32 action_id, ThemeRole* out);

/// Full action-id resolver. Sets `*out_kind` and either
/// `*out_role` (Role kind) or `*out_path` (Pe / Elf kinds —
/// pointer into the slot's static path buffer, valid until the
/// next StartMenuAppsScan). Returns false on out-of-band ids
/// or unfilled slots.
bool StartMenuAppsResolveLaunch(u32 action_id, ShortcutKind* out_kind, ThemeRole* out_role, const char** out_path);

/// Extended action-id resolver returning the shortcut's display label and
/// optional `args=` string alongside kind/role/path. All out pointers are
/// optional (`nullptr` ignored) and borrow the slot's static buffers until
/// the next `StartMenuAppsScan`.
bool StartMenuAppsResolveLaunchEx(u32 action_id, ShortcutKind* out_kind, ThemeRole* out_role, const char** out_path,
                                  const char** out_label, const char** out_args);

/// Boot self-test. Builds a synthetic manifest in memory,
/// parses it, asserts the resulting role matches. Skipped if
/// FAT32 isn't mounted. Prints PASS / FAIL / SKIP to COM1.
void StartMenuAppsSelfTest();

// ---------------------------------------------------------------------------
// Wave 17: Category, Pinned, ABI-badge, and enumeration helpers for the
// Two-Column Aero-Fluent Start Menu (backwards-compatible with legacy APIs).
// ---------------------------------------------------------------------------

enum class StartMenuAppCategory : u8
{
    Core = 0,
    System = 1,
    Developer = 2,
    Productivity = 3,
    Utility = 4,
    UserApp = 5,
};

enum class StartMenuAppAbi : u8
{
    Duet = 0, // Matches ShellAbiKind::Duet
    Pe64 = 1, // Matches ShellAbiKind::Pe64
    Elf = 2,  // Matches ShellAbiKind::Elf
};

struct StartMenuAppInfo
{
    const char* label;
    ShortcutKind kind;
    ThemeRole role;
    StartMenuAppAbi abi;
    StartMenuAppCategory category;
    bool pinned;
    u32 action_id;
    const char* path;
    const char* args;
};

[[nodiscard]] constexpr StartMenuAppAbi StartMenuAbiFromShortcutKind(ShortcutKind kind) noexcept
{
    switch (kind)
    {
    case ShortcutKind::Pe:
        return StartMenuAppAbi::Pe64;
    case ShortcutKind::Elf:
        return StartMenuAppAbi::Elf;
    case ShortcutKind::Role:
    default:
        return StartMenuAppAbi::Duet;
    }
}

[[nodiscard]] constexpr const char* StartMenuAbiBadgeLabel(StartMenuAppAbi abi) noexcept
{
    switch (abi)
    {
    case StartMenuAppAbi::Pe64:
        return "PE64";
    case StartMenuAppAbi::Elf:
        return "ELF";
    case StartMenuAppAbi::Duet:
    default:
        return "DUET";
    }
}

[[nodiscard]] constexpr StartMenuAppCategory StartMenuCategoryForRole(ThemeRole role) noexcept
{
    switch (role)
    {
    case ThemeRole::Terminal:
    case ThemeRole::Files:
    case ThemeRole::Browser:
    case ThemeRole::Settings:
        return StartMenuAppCategory::Core;
    case ThemeRole::TaskManager:
    case ThemeRole::LogView:
    case ThemeRole::Sysmon:
    case ThemeRole::NotifyCenter:
    case ThemeRole::About:
        return StartMenuAppCategory::System;
    case ThemeRole::HexView:
    case ThemeRole::GfxDemo:
        return StartMenuAppCategory::Developer;
    case ThemeRole::Notes:
    case ThemeRole::Calendar:
    case ThemeRole::ImageView:
        return StartMenuAppCategory::Productivity;
    case ThemeRole::Calculator:
    case ThemeRole::Clock:
    case ThemeRole::CharMap:
    case ThemeRole::Help:
    default:
        return StartMenuAppCategory::Utility;
    }
}

[[nodiscard]] constexpr const char* StartMenuCategoryLabel(StartMenuAppCategory cat) noexcept
{
    switch (cat)
    {
    case StartMenuAppCategory::Core:
        return "Core";
    case StartMenuAppCategory::System:
        return "System";
    case StartMenuAppCategory::Developer:
        return "Developer";
    case StartMenuAppCategory::Productivity:
        return "Productivity";
    case StartMenuAppCategory::Utility:
        return "Utility";
    case StartMenuAppCategory::UserApp:
    default:
        return "Installed";
    }
}

[[nodiscard]] constexpr bool StartMenuIsDefaultPinnedRole(ThemeRole role) noexcept
{
    switch (role)
    {
    case ThemeRole::Terminal:
    case ThemeRole::Files:
    case ThemeRole::Browser:
    case ThemeRole::Notes:
    case ThemeRole::Calculator:
    case ThemeRole::Settings:
    case ThemeRole::Sysmon:
    case ThemeRole::Help:
        return true;
    default:
        return false;
    }
}

/// Number of discovered `/APPS/*.MNF` manifest shortcuts currently loaded.
u32 StartMenuAppCount();

/// Inspect the `index`-th discovered `/APPS/*.MNF` shortcut with resolved ABI,
/// category, pinned hint, and borrowed static strings (valid until next scan).
bool StartMenuAppAt(u32 index, StartMenuAppInfo* out);

} // namespace duetos::drivers::video
