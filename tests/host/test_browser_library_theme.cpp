// Hosted ASan+UBSan unit tests for DuetOS Browser Aurora Light/Dark theme
// cohesion, DockSurface header controls & dock/float toggle, interactive
// Library dock layout/hit-testing, and DownloadLog/FormatDownloadBytes.
//
// Covers:
//   - kernel/apps/browser/tokens.h
//   - kernel/apps/browser/start_page.{h,cpp}
//   - kernel/apps/browser/tab_strip.{h,cpp}
//   - kernel/apps/browser/dock_surface.{h,cpp}

#include "apps/browser/dock_surface.h"
#include "apps/browser/omnibox_classify.h"
#include "apps/browser/start_page.h"
#include "apps/browser/tab_strip.h"
#include "apps/browser/tokens.h"
#include "host_test_helper.h"

#include <cstdio>

namespace
{

using namespace duetos::apps::browser;
using duetos::u32;

u32 LumaDiff(u32 a, u32 b)
{
    const u32 la = tokens::RgbLuma(a);
    const u32 lb = tokens::RgbLuma(b);
    return (la >= lb) ? (la - lb) : (lb - la);
}

void TestDarkAndLightPaletteCohesion()
{
    // Dark Duet themes resolve pixel-identical to the historical tokens.
    const tokens::BrowserPalette darkDuet = tokens::ResolvePalette(0x00141A22U);
    const tokens::BrowserPalette darkClassic = tokens::ResolvePalette(0x00101828U);
    const tokens::BrowserPalette darkHc = tokens::ResolvePalette(0x00000000U);
    EXPECT_FALSE(darkDuet.light);
    EXPECT_FALSE(darkClassic.light);
    EXPECT_FALSE(darkHc.light);
    EXPECT_EQ(darkDuet.canvas, tokens::kCanvas);
    EXPECT_EQ(darkDuet.panel, tokens::kPanel);
    EXPECT_EQ(darkDuet.panel_hi, tokens::kPanelHi);
    EXPECT_EQ(darkDuet.border, tokens::kBorder);
    EXPECT_EQ(darkDuet.ink, tokens::kInk);
    EXPECT_EQ(darkDuet.ink_mute, tokens::kInkMute);
    EXPECT_EQ(darkDuet.ink_dim, tokens::kInkDim);
    EXPECT_EQ(darkDuet.accent_teal, tokens::kAccentTeal);
    EXPECT_EQ(darkDuet.accent_amber, tokens::kAccentAmber);
    EXPECT_EQ(darkDuet.accent_danger, tokens::kAccentDanger);

    // DuetLight (0xECEEF1) and DuetClassic (0xFFFFFF) resolve to Aurora Light.
    const tokens::BrowserPalette lightDuet = tokens::ResolvePalette(0x00ECEEF1U);
    const tokens::BrowserPalette lightWhite = tokens::ResolvePalette(0x00FFFFFFU);
    EXPECT_TRUE(lightDuet.light);
    EXPECT_TRUE(lightWhite.light);
    EXPECT_EQ(lightDuet.canvas, tokens::kLightCanvas);
    EXPECT_EQ(lightDuet.panel, tokens::kLightPanel);
    EXPECT_EQ(lightDuet.panel_hi, tokens::kLightPanelHi);
    EXPECT_EQ(lightDuet.border, tokens::kLightBorder);
    EXPECT_EQ(lightDuet.ink, tokens::kLightInk);
    EXPECT_EQ(lightDuet.ink_mute, tokens::kLightInkMute);
    EXPECT_EQ(lightDuet.ink_dim, tokens::kLightInkDim);
    EXPECT_EQ(lightDuet.accent_teal, tokens::kLightAccentTeal);
    EXPECT_EQ(lightDuet.accent_amber, tokens::kLightAccentAmber);

    // Light surfaces must be bright, and all light-mode inks/accents must maintain
    // strong luma separation against canvas, panel, and panel_hi (no white-on-white).
    EXPECT_TRUE(tokens::RgbLuma(lightDuet.canvas) > 200U);
    EXPECT_TRUE(tokens::RgbLuma(lightDuet.panel) > 220U);
    EXPECT_TRUE(tokens::RgbLuma(lightDuet.panel_hi) >= 240U);
    EXPECT_TRUE(LumaDiff(lightDuet.ink, lightDuet.canvas) >= 150U);
    EXPECT_TRUE(LumaDiff(lightDuet.ink, lightDuet.panel) >= 160U);
    EXPECT_TRUE(LumaDiff(lightDuet.ink_bright, lightDuet.panel_hi) >= 200U);
    EXPECT_TRUE(LumaDiff(lightDuet.ink_hover, lightDuet.panel) >= 180U);
    EXPECT_TRUE(LumaDiff(lightDuet.ink_mute, lightDuet.panel) >= 120U);
    EXPECT_TRUE(LumaDiff(lightDuet.ink_dim, lightDuet.panel) >= 90U);
    EXPECT_TRUE(LumaDiff(lightDuet.accent_teal, lightDuet.panel_hi) >= 100U);
    EXPECT_TRUE(LumaDiff(lightDuet.accent_amber, lightDuet.panel_hi) >= 90U);

    // Dark surfaces must also preserve strong legibility.
    EXPECT_TRUE(tokens::RgbLuma(darkDuet.canvas) < 30U);
    EXPECT_TRUE(LumaDiff(darkDuet.ink, darkDuet.canvas) >= 160U);
    EXPECT_TRUE(LumaDiff(darkDuet.ink_hover, darkDuet.panel) >= 200U);

    // StartPage and TabStrip accent adaptation.
    StartPage sp;
    sp.InitDefault();
    EXPECT_EQ(sp.TileAccentForPalette(0, darkDuet), tokens::kAccentTeal);
    EXPECT_EQ(sp.TileAccentForPalette(1, darkDuet), tokens::kAccentAmber);
    EXPECT_EQ(sp.TileAccentForPalette(4, darkDuet), tokens::kInkDim);
    EXPECT_EQ(sp.TileAccentForPalette(0, lightDuet), tokens::kLightAccentTeal);
    EXPECT_EQ(sp.TileAccentForPalette(1, lightDuet), tokens::kLightAccentAmber);
    EXPECT_EQ(sp.TileAccentForPalette(4, lightDuet), tokens::kLightInkDim);
    EXPECT_EQ(sp.TileAccentForPalette(99, lightDuet), lightDuet.ink_dim);

    EXPECT_EQ(TabAccentColor(TabAccent::Native, false, darkDuet), tokens::kAccentTeal);
    EXPECT_EQ(TabAccentColor(TabAccent::Doc, false, darkDuet), tokens::kAccentAmber);
    EXPECT_EQ(TabAccentColor(TabAccent::Native, true, darkDuet), tokens::kAccentDanger);
    EXPECT_EQ(TabAccentColor(TabAccent::Native, false, lightDuet), tokens::kLightAccentTeal);
    EXPECT_EQ(TabAccentColor(TabAccent::Doc, false, lightDuet), tokens::kLightAccentAmber);
    EXPECT_EQ(TabAccentColor(TabAccent::Doc, true, lightDuet), tokens::kLightAccentDanger);

    // DuetAero (0x000B1120) and DuetAeroLight (0x00F4F8FD) palette cohesion & contrast.
    const tokens::BrowserPalette aeroDark = tokens::ResolvePalette(0x000B1120U);
    const tokens::BrowserPalette aeroLight = tokens::ResolvePalette(0x00F4F8FDU);
    EXPECT_FALSE(aeroDark.light);
    EXPECT_TRUE(aeroLight.light);
    EXPECT_EQ(aeroDark.accent_teal, tokens::kAeroDarkAccentSky);
    EXPECT_EQ(aeroLight.accent_teal, tokens::kAeroLightAccentSky);
    EXPECT_TRUE(LumaDiff(aeroDark.ink, aeroDark.panel) >= 180U);
    EXPECT_TRUE(LumaDiff(aeroDark.ink_bright, aeroDark.panel_hi) >= 200U);
    EXPECT_TRUE(LumaDiff(aeroLight.ink, aeroLight.panel) >= 190U);
    EXPECT_TRUE(LumaDiff(aeroLight.ink_mute, aeroLight.panel) >= 130U);
    EXPECT_TRUE(LumaDiff(aeroLight.accent_teal, aeroLight.panel_hi) >= 100U);
    EXPECT_EQ(sp.TileAccentForPalette(0, aeroDark), tokens::kAeroDarkAccentSky);
    EXPECT_EQ(sp.TileAccentForPalette(0, aeroLight), tokens::kAeroLightAccentSky);

    // StartPage default pins point to real reachable destinations (zero dead duetos.dev).
    EXPECT_STREQ(sp.tiles[0].url, "duet://welcome");
    EXPECT_STREQ(sp.tiles[1].url, "https://github.com/Krilliac/DuetOS/blob/main/wiki/Home.md");
    EXPECT_STREQ(sp.tiles[2].url, "https://github.com/Krilliac/DuetOS");
    EXPECT_STREQ(sp.tiles[3].url, "https://en.wikipedia.org/wiki/Main_Page");
    EXPECT_STREQ(sp.tiles[4].url, "");
}

void TestDockHeaderControlsAndToggle()
{
    const Rect client{10, 60, 800, 500};
    DockSurface d;

    // Hidden surface produces empty header/button rects and None hit.
    EXPECT_EQ(d.HeaderRect(client).w, 0U);
    EXPECT_EQ(d.CloseBtnRect(client).w, 0U);
    EXPECT_EQ(d.DockToggleBtnRect(client).w, 0U);
    EXPECT_EQ(static_cast<u32>(d.HitTestSurface(client, 100, 100)), static_cast<u32>(DockHeaderHit::None));

    // ToggleDockFloat on Hidden summons Floating first.
    d.ToggleDockFloat(client, DockEdge::Right);
    EXPECT_EQ(static_cast<u32>(d.mode), static_cast<u32>(DockMode::Floating));

    // ToggleDockFloat on Floating docks to preferred edge (Right).
    d.ToggleDockFloat(client, DockEdge::Right);
    EXPECT_EQ(static_cast<u32>(d.mode), static_cast<u32>(DockMode::Docked));
    EXPECT_EQ(static_cast<u32>(d.edge), static_cast<u32>(DockEdge::Right));

    // ToggleDockFloat on Docked pops back to Floating clamped inside client.
    d.ToggleDockFloat(client, DockEdge::Right);
    EXPECT_EQ(static_cast<u32>(d.mode), static_cast<u32>(DockMode::Floating));
    const Rect sr = d.SurfaceRect(client);
    EXPECT_TRUE(sr.x >= client.x && sr.y >= client.y);
    EXPECT_TRUE(sr.x + sr.w <= client.x + client.w);
    EXPECT_TRUE(sr.y + sr.h <= client.y + client.h);

    // Header controls sit inside HeaderRect and do not overlap each other.
    const Rect hdr = d.HeaderRect(client);
    const Rect close = d.CloseBtnRect(client);
    const Rect toggle = d.DockToggleBtnRect(client);
    EXPECT_TRUE(hdr.w > 0U && hdr.h == kDockHeaderH);
    EXPECT_TRUE(close.w == kDockHeaderBtnW && close.h > 0U);
    EXPECT_TRUE(toggle.w == kDockHeaderBtnW && toggle.h > 0U);
    EXPECT_TRUE(toggle.x + toggle.w < close.x);
    EXPECT_TRUE(close.x + close.w <= hdr.x + hdr.w);

    // Hit-test Close, ToggleDock, DragBar, Body, and outside.
    EXPECT_EQ(static_cast<u32>(d.HitTestSurface(client, close.x + 4, close.y + 4)),
              static_cast<u32>(DockHeaderHit::Close));
    EXPECT_EQ(static_cast<u32>(d.HitTestSurface(client, toggle.x + 4, toggle.y + 4)),
              static_cast<u32>(DockHeaderHit::ToggleDock));
    EXPECT_EQ(static_cast<u32>(d.HitTestSurface(client, hdr.x + 6, hdr.y + 6)),
              static_cast<u32>(DockHeaderHit::DragBar));
    EXPECT_EQ(static_cast<u32>(d.HitTestSurface(client, sr.x + 12, hdr.y + hdr.h + 10)),
              static_cast<u32>(DockHeaderHit::Body));
    EXPECT_EQ(static_cast<u32>(d.HitTestSurface(client, client.x, client.y)), static_cast<u32>(DockHeaderHit::None));

    // Tiny client rect safety: never underflows or exceeds client bounds.
    DockSurface tiny;
    const Rect smallClient{5, 5, 30, 18};
    tiny.SummonWithSize(smallClient, 42U, 62U, 220U, 170U);
    const Rect tr = tiny.SurfaceRect(smallClient);
    EXPECT_EQ(tr.x, 5U);
    EXPECT_EQ(tr.y, 5U);
    EXPECT_EQ(tr.w, 30U);
    EXPECT_EQ(tr.h, 18U);
    EXPECT_EQ(tiny.DockToggleBtnRect(smallClient).w, 0U);
}

void TestLibraryLayoutAndHitTesting()
{
    const Rect client{0, 64, 900, 520};
    DockSurface lib;
    lib.SummonWithSize(client, 42U, 62U, 220U, 170U);
    const Rect surf = lib.SurfaceRect(client);
    EXPECT_TRUE(surf.w >= 220U && surf.h >= 170U);

    // 3 section tabs tile the full surface width with zero overlap.
    const Rect tB = LibraryTabRect(surf, LibrarySection::Bookmarks);
    const Rect tH = LibraryTabRect(surf, LibrarySection::History);
    const Rect tD = LibraryTabRect(surf, LibrarySection::Downloads);
    EXPECT_EQ(tB.x, surf.x);
    EXPECT_EQ(tH.x, tB.x + tB.w);
    EXPECT_EQ(tD.x, tH.x + tH.w);
    EXPECT_EQ(tB.w + tH.w + tD.w, surf.w);
    EXPECT_EQ(tB.h, kLibraryTabBarH);

    // Tab hit-testing resolves all three sections accurately.
    const LibraryHit hB = LibraryHitTest(lib, client, tB.x + tB.w / 2U, tB.y + tB.h / 2U, 10U, 0U);
    const LibraryHit hH = LibraryHitTest(lib, client, tH.x + tH.w / 2U, tH.y + tH.h / 2U, 10U, 0U);
    const LibraryHit hD = LibraryHitTest(lib, client, tD.x + tD.w / 2U, tD.y + tD.h / 2U, 10U, 0U);
    EXPECT_EQ(static_cast<u32>(hB.kind), static_cast<u32>(LibraryHitKind::Tab));
    EXPECT_EQ(static_cast<u32>(hB.section), static_cast<u32>(LibrarySection::Bookmarks));
    EXPECT_EQ(static_cast<u32>(hH.kind), static_cast<u32>(LibraryHitKind::Tab));
    EXPECT_EQ(static_cast<u32>(hH.section), static_cast<u32>(LibrarySection::History));
    EXPECT_EQ(static_cast<u32>(hD.kind), static_cast<u32>(LibraryHitKind::Tab));
    EXPECT_EQ(static_cast<u32>(hD.section), static_cast<u32>(LibrarySection::Downloads));

    // Visible rows & scroll clamping.
    const u32 vis = LibraryVisibleRows(surf);
    EXPECT_TRUE(vis >= 4U);
    EXPECT_EQ(LibraryClampScroll(5U, 3U, vis), 0U);
    EXPECT_EQ(LibraryClampScroll(99U, vis + 4U, vis), 4U);
    EXPECT_EQ(LibraryClampScroll(2U, vis + 4U, vis), 2U);

    // Row hit-testing applies clamped scrollOffset.
    const Rect row1 = LibraryRowRect(surf, 1U);
    EXPECT_TRUE(row1.w > 0U && row1.h == kLibraryRowH);
    const LibraryHit hr = LibraryHitTest(lib, client, row1.x + 10U, row1.y + 8U, vis + 4U, 3U);
    EXPECT_EQ(static_cast<u32>(hr.kind), static_cast<u32>(LibraryHitKind::Row));
    EXPECT_EQ(hr.rowIndex, 4U);

    // Clicking past the last item returns Body (absorbed by panel, not a bogus row).
    const LibraryHit hPast = LibraryHitTest(lib, client, row1.x + 10U, row1.y + 8U, 1U, 0U);
    EXPECT_EQ(static_cast<u32>(hPast.kind), static_cast<u32>(LibraryHitKind::Body));

    // Header Close and ToggleDock buttons work through LibraryHitTest too.
    const Rect close = lib.CloseBtnRect(client);
    const Rect toggle = lib.DockToggleBtnRect(client);
    EXPECT_EQ(static_cast<u32>(LibraryHitTest(lib, client, close.x + 4U, close.y + 4U, 5U, 0U).kind),
              static_cast<u32>(LibraryHitKind::Close));
    EXPECT_EQ(static_cast<u32>(LibraryHitTest(lib, client, toggle.x + 4U, toggle.y + 4U, 5U, 0U).kind),
              static_cast<u32>(LibraryHitKind::ToggleDock));

    // Newest-first history index mapping.
    EXPECT_EQ(LibraryHistoryItemIndex(0U, 5U), 4U);
    EXPECT_EQ(LibraryHistoryItemIndex(4U, 5U), 0U);
    EXPECT_EQ(LibraryHistoryItemIndex(5U, 5U), 5U);
    EXPECT_EQ(LibraryHistoryItemIndex(0U, 0U), 0U);

    // Degenerate zero-size surface fails closed cleanly.
    const Rect zeroSurf{10, 10, 10, 10};
    EXPECT_EQ(LibraryTabRect(zeroSurf, LibrarySection::Bookmarks).w, 0U);
    EXPECT_EQ(LibraryListRect(zeroSurf).w, 0U);
    EXPECT_EQ(LibraryVisibleRows(zeroSurf), 0U);
    EXPECT_EQ(LibraryRowRect(zeroSurf, 0U).w, 0U);
}

void TestDownloadLogAndByteFormatting()
{
    DownloadLog log;
    EXPECT_EQ(log.count, 0U);

    // Null / empty filename is safely ignored.
    log.Record(nullptr, "http://a/", 10U, true);
    log.Record("", "http://a/", 10U, true);
    EXPECT_EQ(log.count, 0U);

    // Newest-first ordering.
    log.Record("FIRST.TXT", "http://example.com/first.txt", 42U, true);
    log.Record("SECOND.PDF", "http://example.com/second.pdf", 2048U, true);
    EXPECT_EQ(log.count, 2U);
    EXPECT_STREQ(log.entries[0].filename, "SECOND.PDF");
    EXPECT_EQ(log.entries[0].bytes, 2048U);
    EXPECT_STREQ(log.entries[1].filename, "FIRST.TXT");
    EXPECT_EQ(log.entries[1].bytes, 42U);

    // Capacity cap evicts oldest entry without overflow.
    for (u32 i = 0U; i < kDownloadHistoryCap + 5U; ++i)
    {
        char nm[16];
        nm[0] = 'F';
        nm[1] = static_cast<char>('0' + (i / 10U) % 10U);
        nm[2] = static_cast<char>('0' + (i % 10U));
        nm[3] = '\0';
        log.Record(nm, "http://cap.test/", i * 100U, true);
    }
    EXPECT_EQ(log.count, kDownloadHistoryCap);
    EXPECT_STREQ(log.entries[0].filename, "F20");

    // Oversized filename/url are cleanly truncated + NUL-terminated.
    char hugeName[kDownloadNameCap + 32];
    for (u32 i = 0U; i < sizeof(hugeName) - 1U; ++i)
        hugeName[i] = 'X';
    hugeName[sizeof(hugeName) - 1U] = '\0';
    log.Record(hugeName, nullptr, 123U, true);
    EXPECT_EQ(std::strlen(log.entries[0].filename), kDownloadNameCap - 1U);
    EXPECT_STREQ(log.entries[0].url, "");

    log.Clear();
    EXPECT_EQ(log.count, 0U);

    // Human-readable byte formatting.
    char buf[24];
    FormatDownloadBytes(0U, buf, sizeof(buf));
    EXPECT_STREQ(buf, "0 B");
    FormatDownloadBytes(512U, buf, sizeof(buf));
    EXPECT_STREQ(buf, "512 B");
    FormatDownloadBytes(1023U, buf, sizeof(buf));
    EXPECT_STREQ(buf, "1023 B");
    FormatDownloadBytes(1024U, buf, sizeof(buf));
    EXPECT_STREQ(buf, "1.0 KB");
    FormatDownloadBytes(1536U, buf, sizeof(buf));
    EXPECT_STREQ(buf, "1.5 KB");
    FormatDownloadBytes(1024U * 1024U, buf, sizeof(buf));
    EXPECT_STREQ(buf, "1.0 MB");
    FormatDownloadBytes(2U * 1024U * 1024U + 512U * 1024U, buf, sizeof(buf));
    EXPECT_STREQ(buf, "2.5 MB");

    // Tiny output buffer truncation safety.
    char tiny[4];
    FormatDownloadBytes(1536U, tiny, sizeof(tiny));
    EXPECT_EQ(tiny[3], '\0');
    FormatDownloadBytes(1536U, nullptr, 0U);
}

void TestAssistantLayoutStartChipsAndOmniboxIntent()
{
    const Rect client{0U, 64U, 900U, 540U};
    DockSurface ask;
    ask.SummonWithSize(client, kAssistantFloatWidthPct, kAssistantFloatHeightPct, kAssistantFloatMinW,
                       kAssistantFloatMinH);
    const Rect surf = ask.SurfaceRect(client);
    EXPECT_TRUE(surf.w >= kAssistantFloatMinW && surf.h >= kAssistantFloatMinH);

    // 4 quick-action chips sit below the header with zero overlap.
    Rect prevChip{};
    for (u32 i = 0U; i < kAssistantChipCount; ++i)
    {
        const Rect cr = AssistantChipRect(surf, i);
        EXPECT_TRUE(cr.w > 0U && cr.h > 0U);
        if (i > 0U)
        {
            EXPECT_TRUE(cr.x >= prevChip.x + prevChip.w);
        }
        prevChip = cr;
        const AssistantHit hit = AssistantHitTest(ask, client, cr.x + cr.w / 2U, cr.y + cr.h / 2U, true);
        EXPECT_EQ(static_cast<u32>(hit.kind), static_cast<u32>(AssistantHitKind::Chip));
        EXPECT_EQ(hit.chipIndex, i);
    }
    EXPECT_EQ(AssistantChipRect(surf, 99U).w, 0U);

    // Transcript, scrollbar, input pill & send button layout and hit-testing.
    const Rect tr = AssistantTranscriptRect(surf);
    const Rect sb = AssistantScrollbarRect(surf, true);
    const Rect pill = AssistantInputPillRect(surf);
    const Rect send = AssistantSendBtnRect(surf);
    EXPECT_TRUE(tr.w > 0U && tr.h >= kAssistantLineH * 4U);
    EXPECT_TRUE(AssistantVisibleLines(surf) >= 4U);
    EXPECT_TRUE(AssistantMaxCharsPerLine(surf, false) >= AssistantMaxCharsPerLine(surf, true));
    EXPECT_TRUE(sb.w == 8U && sb.h == tr.h);
    EXPECT_EQ(AssistantScrollbarRect(surf, false).w, 0U);
    EXPECT_TRUE(pill.y >= tr.y + tr.h);
    EXPECT_TRUE(send.w > 0U && pill.Contains(send.x, send.y));

    EXPECT_EQ(static_cast<u32>(AssistantHitTest(ask, client, send.x + 4U, send.y + 4U, true).kind),
              static_cast<u32>(AssistantHitKind::SendBtn));
    EXPECT_EQ(static_cast<u32>(AssistantHitTest(ask, client, pill.x + 8U, pill.y + 8U, true).kind),
              static_cast<u32>(AssistantHitKind::InputBox));
    EXPECT_EQ(static_cast<u32>(AssistantHitTest(ask, client, sb.x + 2U, sb.y + 8U, true).kind),
              static_cast<u32>(AssistantHitKind::Scrollbar));
    EXPECT_EQ(static_cast<u32>(AssistantHitTest(ask, client, tr.x + 12U, tr.y + 12U, true).kind),
              static_cast<u32>(AssistantHitKind::Transcript));

    // Degenerate tiny surface never underflows.
    const Rect tinySurf{4U, 4U, 12U, 12U};
    EXPECT_EQ(AssistantChipBarRect(tinySurf).w, 0U);
    EXPECT_EQ(AssistantInputPillRect(tinySurf).w, 0U);
    EXPECT_EQ(AssistantSendBtnRect(tinySurf).w, 0U);
    EXPECT_EQ(AssistantTranscriptRect(tinySurf).w, 0U);
    EXPECT_EQ(AssistantVisibleLines(tinySurf), 0U);
    EXPECT_EQ(AssistantMaxCharsPerLine(tinySurf, true), 0U);

    // StartPage quick-ask chips sit cleanly between PromptRect and TileRect.
    StartPage sp;
    sp.InitDefault();
    const Rect content{0U, 0U, 800U, 480U};
    const Rect pr = sp.PromptRect(content);
    const Rect t0 = sp.TileRect(0U, content);
    for (u32 i = 0U; i < kStartQuickChipCount; ++i)
    {
        const Rect qc = sp.QuickChipRect(i, content);
        EXPECT_TRUE(qc.w > 0U && qc.y > pr.y + pr.h && qc.y + qc.h < t0.y);
        const StartHit sh = sp.HitTest(content, qc.x + qc.w / 2U, qc.y + qc.h / 2U);
        EXPECT_EQ(static_cast<u32>(sh.kind), static_cast<u32>(StartHitKind::QuickAsk));
        EXPECT_EQ(sh.index, i);
        EXPECT_TRUE(StartPage::QuickChipLabel(i)[0] != '\0');
        EXPECT_TRUE(StartPage::QuickChipQuery(i)[0] != '\0');
    }
    EXPECT_EQ(sp.QuickChipRect(0U, Rect{0U, 0U, 200U, 200U}).w, 0U);

    // Omnibox intent classifier separates URLs, Assistant invocations, and web searches.
    EXPECT_EQ(static_cast<u32>(OmniboxClassifyInput("   ")), static_cast<u32>(OmniboxIntentKind::Empty));
    EXPECT_EQ(static_cast<u32>(OmniboxClassifyInput("example.com")), static_cast<u32>(OmniboxIntentKind::Url));
    EXPECT_EQ(static_cast<u32>(OmniboxClassifyInput("? summarize")), static_cast<u32>(OmniboxIntentKind::Assistant));
    EXPECT_EQ(static_cast<u32>(OmniboxClassifyInput("ask duetos shortcuts")),
              static_cast<u32>(OmniboxIntentKind::Assistant));
    EXPECT_EQ(static_cast<u32>(OmniboxClassifyInput("0xFF in dec")), static_cast<u32>(OmniboxIntentKind::Assistant));
    EXPECT_EQ(static_cast<u32>(OmniboxClassifyInput("12*34")), static_cast<u32>(OmniboxIntentKind::Assistant));
    // Ordinary searches, including ones that look a little like sums.
    static constexpr const char* kSearches[] = {
        "weather forecast", "c++ 20",     "f-16",       "b-52",
        "2026-12-21",       "24/7",       "9/11",       "10-20",
        "555-1234",         "x86",        "0x80070005", "rtx 4090",
        "c-130 plane",      "256 KiB",    "1920x1080",  "+1-800-555-1234",
        "ask reddit",       "what is 5g",
    };
    for (const char* typed : kSearches)
    {
        if (OmniboxClassifyInput(typed) != OmniboxIntentKind::WebSearch)
        {
            std::fprintf(stderr, "FAIL: \"%s\" is not a web search\n", typed);
            ++::duetos_host_test::failure_count();
        }
    }
}

} // namespace

int main()
{
    TestDarkAndLightPaletteCohesion();
    TestDockHeaderControlsAndToggle();
    TestLibraryLayoutAndHitTesting();
    TestDownloadLogAndByteFormatting();
    TestAssistantLayoutStartChipsAndOmniboxIntent();
    return ::duetos_host_test::finish_main("browser_library_theme");
}
