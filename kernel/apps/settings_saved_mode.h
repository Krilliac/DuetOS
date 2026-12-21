#pragma once

#include "drivers/gpu/modeset.h"
#include "util/types.h"

/*
 * DuetOS -- the resolution Settings > Display remembers across reboots.
 *
 * Pure policy, no device or compositor access, so the hosted test
 * tests/host/test_settings_saved_mode.cpp runs the same code the kernel
 * runs. settings_display.cpp owns the one instance and supplies the
 * backend; core/session_restore.cpp reads and writes it as the
 * `display.mode=WxH` line of SESSION.CFG.
 *
 * Rules:
 *   - only Keep saves a mode. One that was applied but not confirmed is
 *     never saved, so a mode nobody could see cannot come back at boot;
 *   - only a mode the mode list offers is saved or loaded;
 *   - after boot the loaded mode is applied once, when the desktop owns
 *     the screen and a backend can switch; a busy backend is retried for a
 *     few ticks, then left for a later boot;
 *   - a mode that fails to apply is forgotten, so it cannot fail on every
 *     boot.
 *
 * The restore needs a `Backend`:
 *   bool DesktopOwnsScreen();          the compositor desktop, not the console
 *   void Geometry(u32* w, u32* h);     live framebuffer size
 *   bool ModesetAvailable();           a backend can switch right now
 *   bool SetMode(u32 w, u32 h);        switch and re-lay out; true iff applied
 *
 * Context: the caller holds CompositorLock (all Settings state does).
 * No allocation.
 */

namespace duetos::apps::settings
{

/// Ticks of SavedModeRestoreTick a loaded mode is owed after boot. More than
/// one, so a GPU driver domain that is busy on the first tick does not cost
/// the user their resolution.
inline constexpr u8 kSavedModeRestoreTries = 5;

/// Plain data; zero-initialised means "nothing kept".
struct SavedDisplayMode
{
    bool valid = false;
    u32 width = 0;
    u32 height = 0;
    u8 restore_tries = 0; // 0 = nothing owed
};

[[nodiscard]] constexpr bool SavedModeIsListed(u32 width, u32 height)
{
    return drivers::gpu::DisplayModeIndexFor(width, height) < drivers::gpu::kDisplayStandardModeCount;
}

/// The user confirmed the live mode `width` x `height` with Keep. A mode
/// the list does not offer could not be restored, so it clears the saved
/// mode instead (the next boot then follows the boot default, not an older
/// choice). Either way nothing from the session file is owed any more.
constexpr void SavedModeKeep(SavedDisplayMode& s, u32 width, u32 height)
{
    s.restore_tries = 0;
    s.valid = SavedModeIsListed(width, height);
    s.width = s.valid ? width : 0u;
    s.height = s.valid ? height : 0u;
}

/// SESSION.CFG carried `display.mode=WxH`. False, and `s` untouched, for a
/// mode the list does not offer (a hand-edited or damaged value).
constexpr bool SavedModeLoad(SavedDisplayMode& s, u32 width, u32 height)
{
    if (!SavedModeIsListed(width, height))
    {
        return false;
    }
    s.valid = true;
    s.width = width;
    s.height = height;
    s.restore_tries = kSavedModeRestoreTries;
    return true;
}

/// The mode to write as `display.mode=`. False when none is kept.
[[nodiscard]] constexpr bool SavedModeGet(const SavedDisplayMode& s, u32* width, u32* height)
{
    if (!s.valid || width == nullptr || height == nullptr)
    {
        return false;
    }
    *width = s.width;
    *height = s.height;
    return true;
}

/// True while the loaded mode is still to be applied (or given up on).
/// Window rectangles saved for that mode must not be applied, or saved
/// again, before this turns false.
[[nodiscard]] constexpr bool SavedModeRestorePending(const SavedDisplayMode& s)
{
    return s.restore_tries != 0;
}

enum class SavedModeStep : u8
{
    kNothingOwed, // no restore pending
    kWaiting,     // still owed: the console owns the screen, or the backend is busy
    kSettled,     // nothing to switch: already at that mode, superseded, or given up for this boot
    kApplied,     // switched to the saved mode
    kForgotten,   // the switch failed; the saved mode was dropped
};

/// One step of the after-boot restore. `confirm_pending` is true while
/// Settings waits for Keep on a mode the user just applied; that newer
/// choice wins over the one from the file.
template <class Backend> SavedModeStep SavedModeRestoreTick(Backend& be, SavedDisplayMode& s, bool confirm_pending)
{
    if (s.restore_tries == 0)
    {
        return SavedModeStep::kNothingOwed;
    }
    if (!s.valid || confirm_pending)
    {
        s.restore_tries = 0;
        return SavedModeStep::kSettled;
    }
    // The fullscreen console sizes itself once; leave the mode alone until
    // the desktop owns the screen.
    if (!be.DesktopOwnsScreen())
    {
        return SavedModeStep::kWaiting;
    }
    u32 live_w = 0;
    u32 live_h = 0;
    be.Geometry(&live_w, &live_h);
    if (live_w == s.width && live_h == s.height)
    {
        s.restore_tries = 0;
        return SavedModeStep::kSettled;
    }
    if (!be.ModesetAvailable())
    {
        // No backend that can switch on this boot, or its driver domain is
        // busy right now. The mode stays saved for a boot that has one.
        --s.restore_tries;
        return (s.restore_tries == 0) ? SavedModeStep::kSettled : SavedModeStep::kWaiting;
    }
    s.restore_tries = 0;
    if (be.SetMode(s.width, s.height))
    {
        return SavedModeStep::kApplied;
    }
    // A mode this display refuses must not be tried again every boot.
    s.valid = false;
    return SavedModeStep::kForgotten;
}

} // namespace duetos::apps::settings
