// tests/host/test_session_display_mode.cpp
//
// SESSION.CFG `display.mode=WxH` (the resolution kept in Settings >
// Display): the strict value parser from kernel/core/session_restore.h and
// the "only a mode the list offers" rule session restore applies before it
// lets a saved mode near the display (kernel/drivers/gpu/modeset.h).

#include "core/session_restore.h"
#include "drivers/gpu/modeset.h"
#include "host_test_helper.h"

#include <cstdio>
#include <cstring>
#include <string>

using duetos::u32;
using duetos::core::SessionForEachLine;
using duetos::core::SessionParseDisplayMode;
using duetos::drivers::gpu::DisplayModeIndexFor;
using duetos::drivers::gpu::kDisplayStandardModeCount;
using duetos::drivers::gpu::kDisplayStandardModes;

int main()
{
    u32 w = 7u;
    u32 h = 7u;
    EXPECT_TRUE(SessionParseDisplayMode("1920x1080", &w, &h));
    EXPECT_EQ(w, 1920u);
    EXPECT_EQ(h, 1080u);
    EXPECT_TRUE(SessionParseDisplayMode("800x600", &w, &h));
    EXPECT_EQ(w, 800u);
    EXPECT_EQ(h, 600u);
    EXPECT_TRUE(SessionParseDisplayMode("65535x1", &w, &h));

    // Refused, and the outputs keep their last good value.
    w = 11u;
    h = 22u;
    const char* bad[] = {
        "",           "x",           "1920",         "1920x",      "x1080",
        "1920X1080",  "1920 x 1080", "1920x1080x32", "-1920x1080", "+1920x1080",
        "0x600",      "800x0",       "65536x768",    "1024x65536", "99999999999x768",
        "1920x1080 ", " 1920x1080",  "1920xx1080",   "0x1Fx0x1F",  "1e3x768",
    };
    for (const char* v : bad)
    {
        if (SessionParseDisplayMode(v, &w, &h))
            std::fprintf(stderr, "  accepted '%s'\n", v);
        EXPECT_FALSE(SessionParseDisplayMode(v, &w, &h));
    }
    EXPECT_EQ(w, 11u);
    EXPECT_EQ(h, 22u);
    EXPECT_FALSE(SessionParseDisplayMode(nullptr, &w, &h));
    EXPECT_FALSE(SessionParseDisplayMode("1920x1080", nullptr, &h));
    EXPECT_FALSE(SessionParseDisplayMode("1920x1080", &w, nullptr));

    // Every mode Settings offers survives format -> line split -> parse and
    // is found in the list again.
    for (u32 i = 0u; i < kDisplayStandardModeCount; ++i)
    {
        char payload[96];
        std::snprintf(payload, sizeof(payload), "theme=duet\ndisplay.mode=%ux%u\ntz.minutes=0\n",
                      kDisplayStandardModes[i].width, kDisplayStandardModes[i].height);
        u32 found = 0u;
        u32 pw = 0u;
        u32 ph = 0u;
        SessionForEachLine(payload, std::strlen(payload),
                           [&](const char* key, const char* val)
                           {
                               if (std::strcmp(key, "display.mode") == 0 && SessionParseDisplayMode(val, &pw, &ph))
                                   ++found;
                           });
        EXPECT_EQ(found, 1u);
        EXPECT_EQ(DisplayModeIndexFor(pw, ph), i);
    }

    // A well-formed mode the list does not offer (another monitor, a
    // hand-edited file): parses, and is then not in the list, so session
    // restore ignores it and the boot mode stays.
    EXPECT_TRUE(SessionParseDisplayMode("1280x1024", &w, &h));
    EXPECT_EQ(DisplayModeIndexFor(w, h), kDisplayStandardModeCount);
    EXPECT_TRUE(SessionParseDisplayMode("3840x2160", &w, &h));
    EXPECT_EQ(DisplayModeIndexFor(w, h), kDisplayStandardModeCount);

    // Window rectangles held back while the kept resolution is not live
    // (SessionRestoreApplyHeldWindows): a save writes the held axes, not the
    // boot screen's clamp of them, and leaves the other axes live.
    {
        using duetos::core::SessionHeldWinOverlay;
        using duetos::core::SessionHeldWinRecord;
        using duetos::core::SessionHeldWinRect;
        SessionHeldWinRect r{};
        u32 x = 830u; // 1470 clamped to a 1280-wide boot screen
        u32 y = 40u;
        u32 ww = 450u;
        u32 hh = 300u;
        SessionHeldWinOverlay(r, &x, &y, &ww, &hh); // nothing held: live values stay
        EXPECT_EQ(x, 830u);
        EXPECT_EQ(hh, 300u);

        SessionHeldWinRecord(r, 'x', 1470u);
        SessionHeldWinRecord(r, 'w', 500u);
        SessionHeldWinRecord(r, 'q', 9u); // not an axis
        EXPECT_EQ(r.have, static_cast<duetos::u8>(duetos::core::kSessionHeldX | duetos::core::kSessionHeldW));
        SessionHeldWinOverlay(r, &x, &y, &ww, &hh);
        EXPECT_EQ(x, 1470u);
        EXPECT_EQ(y, 40u);
        EXPECT_EQ(ww, 500u);
        EXPECT_EQ(hh, 300u);

        // A later line for the same axis wins; all four axes; null outputs
        // are skipped (the apply path asks for x and y only).
        SessionHeldWinRecord(r, 'x', 1400u);
        SessionHeldWinRecord(r, 'y', 77u);
        SessionHeldWinRecord(r, 'h', 0u); // a held zero is still held
        x = 1u;
        y = 2u;
        SessionHeldWinOverlay(r, &x, &y, nullptr, nullptr);
        EXPECT_EQ(x, 1400u);
        EXPECT_EQ(y, 77u);
        hh = 300u;
        SessionHeldWinOverlay(r, nullptr, nullptr, nullptr, &hh);
        EXPECT_EQ(hh, 0u);
    }

    return duetos_host_test::finish_main("session_display_mode");
}
