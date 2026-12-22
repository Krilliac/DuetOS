// tests/host/test_settings_saved_mode.cpp
//
// The resolution Settings > Display remembers across reboots
// (kernel/apps/settings_saved_mode.h), run against a fake display:
//   - only Keep saves a mode, and only one the mode list offers;
//   - a `display.mode=` value the list does not offer is dropped;
//   - the after-boot restore waits for the desktop, retries a busy backend
//     a bounded number of ticks, applies once, and forgets a mode that
//     fails to apply.
// The kernel's SESSION.CFG line for it (FormatPayload / ApplyOne) is checked
// on target by SessionRestoreSelfTest, and the Keep click by
// SettingsDisplaySelfTest.

#include "apps/settings_saved_mode.h"
#include "host_test_helper.h"

using namespace duetos::apps::settings;
using duetos::u32;

namespace
{

struct FakeDisplay
{
    bool desktop = true;
    bool available = true;
    bool set_mode_ok = true;
    u32 width = 1280u;
    u32 height = 800u;
    u32 set_mode_calls = 0u;

    bool DesktopOwnsScreen() const { return desktop; }
    void Geometry(u32* w, u32* h) const
    {
        *w = width;
        *h = height;
    }
    bool ModesetAvailable() const { return available; }
    bool SetMode(u32 w, u32 h)
    {
        ++set_mode_calls;
        if (!set_mode_ok)
            return false;
        width = w;
        height = h;
        return true;
    }
};

void TestKeepAndLoad()
{
    SavedDisplayMode s{};
    u32 w = 7u;
    u32 h = 7u;
    // Nothing kept: nothing to write, outputs untouched.
    EXPECT_FALSE(SavedModeGet(s, &w, &h));
    EXPECT_EQ(w, 7u);
    EXPECT_FALSE(SavedModeRestorePending(s));

    // Keep saves the live mode and owes no restore (it is live already).
    SavedModeKeep(s, 1920u, 1080u);
    EXPECT_TRUE(SavedModeGet(s, &w, &h));
    EXPECT_EQ(w, 1920u);
    EXPECT_EQ(h, 1080u);
    EXPECT_FALSE(SavedModeRestorePending(s));
    EXPECT_FALSE(SavedModeGet(s, nullptr, &h));
    EXPECT_FALSE(SavedModeGet(s, &w, nullptr));

    // Keep on a mode that could not be restored (not in the list, or no
    // framebuffer at all) clears the older choice instead of keeping it.
    SavedModeKeep(s, 1152u, 864u);
    EXPECT_FALSE(SavedModeGet(s, &w, &h));
    SavedModeKeep(s, 1440u, 900u);
    EXPECT_TRUE(SavedModeGet(s, &w, &h));
    SavedModeKeep(s, 0u, 0u);
    EXPECT_FALSE(SavedModeGet(s, &w, &h));

    // Load: a listed mode is taken and a restore is owed.
    EXPECT_TRUE(SavedModeLoad(s, 1024u, 768u));
    EXPECT_TRUE(SavedModeGet(s, &w, &h));
    EXPECT_EQ(w, 1024u);
    EXPECT_EQ(h, 768u);
    EXPECT_TRUE(SavedModeRestorePending(s));
    EXPECT_EQ(s.restore_tries, kSavedModeRestoreTries);

    // An unlisted value leaves the state exactly as it was.
    EXPECT_FALSE(SavedModeLoad(s, 1280u, 1024u));
    EXPECT_FALSE(SavedModeLoad(s, 3840u, 2160u));
    EXPECT_FALSE(SavedModeLoad(s, 0u, 0u));
    EXPECT_TRUE(SavedModeGet(s, &w, &h));
    EXPECT_EQ(w, 1024u);
    EXPECT_EQ(h, 768u);
    SavedDisplayMode empty{};
    EXPECT_FALSE(SavedModeLoad(empty, 1280u, 1024u));
    EXPECT_FALSE(empty.valid);
    EXPECT_FALSE(SavedModeRestorePending(empty));

    // Keep after a load: the user's new choice, nothing owed from the file.
    SavedModeKeep(s, 1600u, 900u);
    EXPECT_FALSE(SavedModeRestorePending(s));
    EXPECT_TRUE(SavedModeGet(s, &w, &h));
    EXPECT_EQ(w, 1600u);

    // Every mode the list offers can be kept and loaded.
    for (u32 i = 0u; i < duetos::drivers::gpu::kDisplayStandardModeCount; ++i)
    {
        const auto& m = duetos::drivers::gpu::kDisplayStandardModes[i];
        SavedDisplayMode each{};
        SavedModeKeep(each, m.width, m.height);
        EXPECT_TRUE(each.valid);
        SavedDisplayMode loaded{};
        EXPECT_TRUE(SavedModeLoad(loaded, m.width, m.height));
    }
}

void TestRestore()
{
    // Nothing owed: the display is not asked anything.
    {
        FakeDisplay d;
        SavedDisplayMode s{};
        EXPECT_TRUE(SavedModeRestoreTick(d, s, false) == SavedModeStep::kNothingOwed);
        SavedModeKeep(s, 1920u, 1080u);
        EXPECT_TRUE(SavedModeRestoreTick(d, s, false) == SavedModeStep::kNothingOwed);
        EXPECT_EQ(d.set_mode_calls, 0u);
    }
    // The usual boot: applied once, then nothing owed.
    {
        FakeDisplay d;
        SavedDisplayMode s{};
        EXPECT_TRUE(SavedModeLoad(s, 1920u, 1080u));
        EXPECT_TRUE(SavedModeRestoreTick(d, s, false) == SavedModeStep::kApplied);
        EXPECT_EQ(d.width, 1920u);
        EXPECT_EQ(d.height, 1080u);
        EXPECT_FALSE(SavedModeRestorePending(s));
        EXPECT_TRUE(s.valid); // still the saved mode
        EXPECT_TRUE(SavedModeRestoreTick(d, s, false) == SavedModeStep::kNothingOwed);
        EXPECT_EQ(d.set_mode_calls, 1u);
    }
    // The console owns the screen: wait, for as long as it takes, without
    // using up the tries.
    {
        FakeDisplay d;
        d.desktop = false;
        SavedDisplayMode s{};
        EXPECT_TRUE(SavedModeLoad(s, 1920u, 1080u));
        for (u32 i = 0u; i < 50u; ++i)
            EXPECT_TRUE(SavedModeRestoreTick(d, s, false) == SavedModeStep::kWaiting);
        EXPECT_TRUE(SavedModeRestorePending(s));
        EXPECT_EQ(d.set_mode_calls, 0u);
        d.desktop = true;
        EXPECT_TRUE(SavedModeRestoreTick(d, s, false) == SavedModeStep::kApplied);
    }
    // Already at the saved mode (the boot default is the kept one).
    {
        FakeDisplay d;
        SavedDisplayMode s{};
        EXPECT_TRUE(SavedModeLoad(s, 1280u, 800u));
        EXPECT_TRUE(SavedModeRestoreTick(d, s, false) == SavedModeStep::kSettled);
        EXPECT_FALSE(SavedModeRestorePending(s));
        EXPECT_TRUE(s.valid);
        EXPECT_EQ(d.set_mode_calls, 0u);
    }
    // A busy backend is retried, and a mode switch on a later tick works.
    {
        FakeDisplay d;
        d.available = false;
        SavedDisplayMode s{};
        EXPECT_TRUE(SavedModeLoad(s, 1920u, 1080u));
        EXPECT_TRUE(SavedModeRestoreTick(d, s, false) == SavedModeStep::kWaiting);
        EXPECT_TRUE(SavedModeRestoreTick(d, s, false) == SavedModeStep::kWaiting);
        d.available = true;
        EXPECT_TRUE(SavedModeRestoreTick(d, s, false) == SavedModeStep::kApplied);
        EXPECT_EQ(d.width, 1920u);
    }
    // No backend on this boot: given up after the tries, the mode stays
    // saved for a boot that has one.
    {
        FakeDisplay d;
        d.available = false;
        SavedDisplayMode s{};
        EXPECT_TRUE(SavedModeLoad(s, 1920u, 1080u));
        u32 waits = 0u;
        SavedModeStep step = SavedModeStep::kWaiting;
        while ((step = SavedModeRestoreTick(d, s, false)) == SavedModeStep::kWaiting && waits < 100u)
            ++waits;
        EXPECT_TRUE(step == SavedModeStep::kSettled);
        EXPECT_EQ(waits, static_cast<u32>(kSavedModeRestoreTries) - 1u);
        EXPECT_FALSE(SavedModeRestorePending(s));
        u32 w = 0u;
        u32 h = 0u;
        EXPECT_TRUE(SavedModeGet(s, &w, &h));
        EXPECT_EQ(w, 1920u);
        EXPECT_EQ(d.set_mode_calls, 0u);
        EXPECT_EQ(d.width, 1280u);
    }
    // A mode the display refuses is forgotten: not written again, not tried
    // again.
    {
        FakeDisplay d;
        d.set_mode_ok = false;
        SavedDisplayMode s{};
        EXPECT_TRUE(SavedModeLoad(s, 1920u, 1080u));
        EXPECT_TRUE(SavedModeRestoreTick(d, s, false) == SavedModeStep::kForgotten);
        u32 w = 0u;
        u32 h = 0u;
        EXPECT_FALSE(SavedModeGet(s, &w, &h));
        EXPECT_FALSE(SavedModeRestorePending(s));
        EXPECT_TRUE(SavedModeRestoreTick(d, s, false) == SavedModeStep::kNothingOwed);
        EXPECT_EQ(d.set_mode_calls, 1u);
    }
    // The user applied another mode before the restore ran and Settings is
    // waiting for Keep: that choice wins, the file's mode is not applied
    // over it, and it stays saved until Keep replaces it.
    {
        FakeDisplay d;
        SavedDisplayMode s{};
        EXPECT_TRUE(SavedModeLoad(s, 1920u, 1080u));
        EXPECT_TRUE(SavedModeRestoreTick(d, s, true) == SavedModeStep::kSettled);
        EXPECT_FALSE(SavedModeRestorePending(s));
        EXPECT_TRUE(s.valid);
        EXPECT_EQ(d.set_mode_calls, 0u);
    }
}

} // namespace

int main()
{
    TestKeepAndLoad();
    TestRestore();
    return duetos_host_test::finish_main("settings_saved_mode");
}
