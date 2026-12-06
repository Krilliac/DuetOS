// test_palette_cc_quake_ql_wave17.cpp — hosted ASan+UBSan unit tests for
// Wave 17 Track 4 (Duet Aero Studio UX):
//   - Universal Command Palette (`quick_launcher_index.h`):
//       zero-UB EvaluateInlineArithmetic, OpenCommandPalette (/duetfs paths,
//       >shell commands, dynamic =math row, Aero/BSP/Workspace actions),
//       600px Aero wide HUD layout & legacy compatibility
//   - Unified Control Center (`tray_flyout.h`):
//       toggles (Guard/WireGuard/VT-d/AutoBSP/AeroTheme), brightness slider,
//       master + Per-PID HDA audio stream sliders/mute, S3 Sleep trigger
//   - Win+` Quake Shell Dropdown (`quake_shell.h`):
//       toggle, ease-out slide animation, clamping at 1024x768 & 1920x1080
//   - Space Quick Look in Files (`apps/files.h`):
//       magic-byte classification (ELF64/PE64/PNG/BMP/Text/Binary/Directory),
//       bounded ASCII/hex preview formatting, QuickLookState toggle/populate

#include "apps/files.h"
#include "drivers/video/quake_shell.h"
#include "drivers/video/quick_launcher_index.h"
#include "drivers/video/tray_flyout.h"
#include "host_test_helper.h"

#include <cstdio>
#include <cstring>

namespace
{

using duetos::i64;
using duetos::u32;
using duetos::u64;
using duetos::u8;
using duetos::apps::files::ClassifyQuickLookBytes;
using duetos::apps::files::FormatQuickLookPreview;
using duetos::apps::files::QuickLookKind;
using duetos::apps::files::QuickLookKindName;
using duetos::apps::files::QuickLookState;
using duetos::drivers::video::ComputeCommandPaletteLayout;
using duetos::drivers::video::ComputeQuakeShellLayout;
using duetos::drivers::video::ControlCenterAction;
using duetos::drivers::video::ControlCenterActionKind;
using duetos::drivers::video::ControlCenterAudioStream;
using duetos::drivers::video::ControlCenterComputeLayout;
using duetos::drivers::video::ControlCenterCoreState;
using duetos::drivers::video::ControlCenterLayout;
using duetos::drivers::video::ControlCenterToggleId;
using duetos::drivers::video::EvaluateInlineArithmetic;
using duetos::drivers::video::kQuickKeyEnter;
using duetos::drivers::video::kQuickLaunchBuiltInAppCount;
using duetos::drivers::video::kQuickLaunchSystemActionCount;
using duetos::drivers::video::QuakeShellCoreLayout;
using duetos::drivers::video::QuakeShellCoreState;
using duetos::drivers::video::QuickLaunchAction;
using duetos::drivers::video::QuickLaunchCommand;
using duetos::drivers::video::QuickLauncherCoreState;
using duetos::drivers::video::QuickLauncherLayout;
using duetos::drivers::video::QuickLaunchItem;
using duetos::drivers::video::QuickLaunchKind;

void TypeInto(QuickLauncherCoreState& s, const char* text)
{
    for (u32 i = 0u; text[i] != '\0'; ++i)
    {
        EXPECT_TRUE(s.FeedChar(text[i]));
    }
}

void TestInlineArithmeticEvaluator()
{
    i64 val = 0;

    // Operator precedence, parens, left-associativity.
    EXPECT_TRUE(EvaluateInlineArithmetic("2 + 3 * (4 - 1)", val));
    EXPECT_EQ(val, i64(11));

    EXPECT_TRUE(EvaluateInlineArithmetic("(2 + 3) * 4", val));
    EXPECT_EQ(val, i64(20));

    EXPECT_TRUE(EvaluateInlineArithmetic("20 - 5 - 3", val));
    EXPECT_EQ(val, i64(12));

    EXPECT_TRUE(EvaluateInlineArithmetic("100 / 3", val));
    EXPECT_EQ(val, i64(33));

    EXPECT_TRUE(EvaluateInlineArithmetic("100 % 7", val));
    EXPECT_EQ(val, i64(2));

    // Unary minus / plus.
    EXPECT_TRUE(EvaluateInlineArithmetic("-5 + 10", val));
    EXPECT_EQ(val, i64(5));

    EXPECT_TRUE(EvaluateInlineArithmetic("-(2 + 3) * 4", val));
    EXPECT_EQ(val, i64(-20));

    EXPECT_TRUE(EvaluateInlineArithmetic("2 * -3", val));
    EXPECT_EQ(val, i64(-6));

    EXPECT_TRUE(EvaluateInlineArithmetic("--7", val));
    EXPECT_EQ(val, i64(7));

    // Leading '=' and hexadecimal literals.
    EXPECT_TRUE(EvaluateInlineArithmetic("= 0xFF + 1", val));
    EXPECT_EQ(val, i64(256));

    EXPECT_TRUE(EvaluateInlineArithmetic("0x10 * 0x10", val));
    EXPECT_EQ(val, i64(256));

    EXPECT_TRUE(EvaluateInlineArithmetic("= 42", val));
    EXPECT_EQ(val, i64(42));

    // Division / modulo by zero rejected cleanly.
    EXPECT_FALSE(EvaluateInlineArithmetic("10 / 0", val));
    EXPECT_FALSE(EvaluateInlineArithmetic("10 % (5 - 5)", val));

    // 64-bit signed overflow & INT64_MIN edge cases rejected without UB.
    EXPECT_FALSE(EvaluateInlineArithmetic("9223372036854775807 + 1", val));
    EXPECT_TRUE(EvaluateInlineArithmetic("-9223372036854775807 - 1", val));
    EXPECT_EQ(val, (-9223372036854775807LL - 1LL));
    EXPECT_FALSE(EvaluateInlineArithmetic("(-9223372036854775807 - 1) - 1", val));
    EXPECT_FALSE(EvaluateInlineArithmetic("(-9223372036854775807 - 1) / -1", val));
    EXPECT_FALSE(EvaluateInlineArithmetic("(-9223372036854775807 - 1) % -1", val));
    EXPECT_FALSE(EvaluateInlineArithmetic("-(-9223372036854775807 - 1)", val));
    EXPECT_FALSE(EvaluateInlineArithmetic("3037000500 * 3037000500", val));
    EXPECT_FALSE(EvaluateInlineArithmetic("9223372036854775808", val));

    // Malformed / non-math / unbalanced / deep-nesting rejection.
    EXPECT_FALSE(EvaluateInlineArithmetic(nullptr, val));
    EXPECT_FALSE(EvaluateInlineArithmetic("", val));
    EXPECT_FALSE(EvaluateInlineArithmetic("   ", val));
    EXPECT_FALSE(EvaluateInlineArithmetic("=", val));
    EXPECT_FALSE(EvaluateInlineArithmetic("42", val)); // bare decimal doesn't hijack app search
    EXPECT_FALSE(EvaluateInlineArithmetic("0x", val));
    EXPECT_FALSE(EvaluateInlineArithmetic("(1 + 2", val));
    EXPECT_FALSE(EvaluateInlineArithmetic("1 + 2)", val));
    EXPECT_FALSE(EvaluateInlineArithmetic("terminal", val));
    EXPECT_FALSE(EvaluateInlineArithmetic("2 + foo", val));
    EXPECT_FALSE(
        EvaluateInlineArithmetic("((((((((((((((((((((((((((((((((((1))))))))))))))))))))))))))))))))))", val));
}

void TestUniversalCommandPalette()
{
    // Legacy built-in invariant remains intact.
    EXPECT_EQ(kQuickLaunchSystemActionCount, 8u);
    {
        QuickLauncherCoreState legacy{};
        legacy.OpenWithBuiltInCatalog();
        EXPECT_EQ(legacy.ItemCount(), kQuickLaunchBuiltInAppCount + kQuickLaunchSystemActionCount);
    }

    // OpenCommandPalette adds /duetfs paths, >shell commands, Aero/BSP/Workspace actions.
    QuickLauncherCoreState pal{};
    pal.OpenCommandPalette();
    EXPECT_TRUE(pal.IsOpen());
    EXPECT_TRUE(pal.ItemCount() > kQuickLaunchBuiltInAppCount + kQuickLaunchSystemActionCount);

    // Search /duetfs path.
    TypeInto(pal, "/duetfs/etc");
    EXPECT_TRUE(pal.MatchCount() >= 1u);
    const QuickLaunchItem* p0 = pal.MatchedItem(0u);
    EXPECT_TRUE(p0 != nullptr);
    EXPECT_EQ(p0->kind, QuickLaunchKind::Path);
    EXPECT_EQ(p0->cmd, QuickLaunchCommand::OpenPath);
    EXPECT_EQ(std::strcmp(p0->title, "/duetfs/etc"), 0);

    // Custom dynamic /duetfs path synthesis.
    pal.OpenCommandPalette();
    TypeInto(pal, "/duetfs/custom/file");
    EXPECT_TRUE(pal.MatchCount() >= 1u);
    EXPECT_EQ(pal.MatchedItem(0u)->kind, QuickLaunchKind::Path);
    EXPECT_EQ(std::strcmp(pal.MatchedItem(0u)->title, "/duetfs/custom/file"), 0);

    // Built-in >shell command.
    pal.OpenCommandPalette();
    TypeInto(pal, ">wg status");
    EXPECT_TRUE(pal.MatchCount() >= 1u);
    EXPECT_EQ(pal.MatchedItem(0u)->kind, QuickLaunchKind::ShellCmd);
    EXPECT_EQ(pal.MatchedItem(0u)->cmd, QuickLaunchCommand::RunShellCommand);
    EXPECT_EQ(std::strcmp(pal.MatchedItem(0u)->title, ">wg status"), 0);

    // Custom dynamic >shell command synthesis.
    pal.OpenCommandPalette();
    TypeInto(pal, ">ls -la");
    EXPECT_TRUE(pal.MatchCount() >= 1u);
    EXPECT_EQ(pal.MatchedItem(0u)->kind, QuickLaunchKind::ShellCmd);
    EXPECT_EQ(std::strcmp(pal.MatchedItem(0u)->title, ">ls -la"), 0);

    // Dynamic live math evaluation row ranked #0 + CopyMathResult action.
    pal.OpenCommandPalette();
    TypeInto(pal, "2 + 3 * (4 - 1)");
    EXPECT_TRUE(pal.HasMathResult());
    EXPECT_EQ(pal.MathResultValue(), i64(11));
    EXPECT_TRUE(pal.MatchCount() >= 1u);
    EXPECT_EQ(pal.MatchedItem(0u)->kind, QuickLaunchKind::MathResult);
    EXPECT_EQ(std::strcmp(pal.MatchedItem(0u)->title, "= 11"), 0);
    EXPECT_TRUE(pal.FeedKey(kQuickKeyEnter));
    const QuickLaunchAction math_act = pal.TakePendingAction();
    EXPECT_TRUE(math_act.IsValid());
    EXPECT_EQ(math_act.kind, QuickLaunchKind::MathResult);
    EXPECT_EQ(math_act.cmd, QuickLaunchCommand::CopyMathResult);
    EXPECT_EQ(math_act.math_value, i64(11));

    // Workspace 3 jump + Aero theme switch + BSP toggle.
    pal.OpenCommandPalette();
    TypeInto(pal, "workspace 3");
    EXPECT_TRUE(pal.FeedKey(kQuickKeyEnter));
    const QuickLaunchAction ws_act = pal.TakePendingAction();
    EXPECT_TRUE(ws_act.IsValid());
    EXPECT_EQ(ws_act.cmd, QuickLaunchCommand::SwitchWorkspace);
    EXPECT_EQ(ws_act.target, 2u);

    pal.OpenCommandPalette();
    TypeInto(pal, "theme: duet aero light");
    EXPECT_TRUE(pal.FeedKey(kQuickKeyEnter));
    const QuickLaunchAction aero_act = pal.TakePendingAction();
    EXPECT_TRUE(aero_act.IsValid());
    EXPECT_EQ(aero_act.cmd, QuickLaunchCommand::ThemeDuetAeroLight);

    // 600px Aero wide HUD vs 540px legacy layout.
    const QuickLauncherLayout wide = ComputeCommandPaletteLayout(1024u, 768u, 6u, true);
    const QuickLauncherLayout legacy_lay = ComputeCommandPaletteLayout(1024u, 768u, 6u, false);
    EXPECT_EQ(wide.panel_w, 600u);
    EXPECT_EQ(legacy_lay.panel_w, 540u);
    EXPECT_TRUE(wide.panel_x + wide.panel_w <= 1024u);
}

void TestControlCenterStateAndMixer()
{
    ControlCenterCoreState cc{};
    ControlCenterAudioStream streams[2]{};
    streams[0].pid = 118u;
    std::snprintf(streams[0].name, sizeof(streams[0].name), "Studio3D.exe");
    streams[0].volume = 68u;
    streams[0].muted = false;
    streams[0].abi_kind = 1u;

    streams[1].pid = 104u;
    std::snprintf(streams[1].name, sizeof(streams[1].name), "Duet Browser");
    streams[1].volume = 55u;
    streams[1].muted = false;
    streams[1].abi_kind = 0u;

    cc.SetStreams(streams, 2u);
    cc.SetBrightness(80u, true);
    cc.SetMasterAudio(82u, false);
    cc.Open(1000u, 724u, false);
    EXPECT_TRUE(cc.IsOpen());

    // Bottom-right layout stays strictly inside 1024x768.
    const ControlCenterLayout lay = cc.Layout(1024u, 768u);
    EXPECT_TRUE(lay.valid);
    EXPECT_TRUE(lay.panel.x + lay.panel.w <= 1024u);
    EXPECT_TRUE(lay.panel.y + lay.panel.h <= 768u);
    EXPECT_EQ(lay.visible_streams, 2u);

    // Top-right anchor below 26px top strip stays inside 1920x1080.
    const ControlCenterLayout top_lay = ControlCenterComputeLayout(1880u, 26u, 1920u, 1080u, 4u, true);
    EXPECT_TRUE(top_lay.valid);
    EXPECT_TRUE(top_lay.panel.y >= 26u);
    EXPECT_TRUE(top_lay.panel.x + top_lay.panel.w <= 1920u);
    EXPECT_TRUE(top_lay.panel.y + top_lay.panel.h <= 1080u);

    // Click WireGuard toggle (index 1).
    const bool wg_before = cc.ToggleState(ControlCenterToggleId::WireGuard);
    EXPECT_TRUE(cc.FeedMouse(lay.toggles[1].x + 8u, lay.toggles[1].y + 8u, true, false, true, 1024u, 768u));
    EXPECT_EQ(cc.ToggleState(ControlCenterToggleId::WireGuard), !wg_before);
    const ControlCenterAction wg_act = cc.TakePendingAction();
    EXPECT_EQ(wg_act.kind, ControlCenterActionKind::ToggleWireGuard);
    EXPECT_EQ(wg_act.bool_val, !wg_before);
    EXPECT_FALSE(cc.TakePendingAction().IsValid());

    // Click midpoint of Brightness slider -> ~50%.
    EXPECT_TRUE(cc.FeedMouse(lay.brightness_track.x + lay.brightness_track.w / 2u, lay.brightness_track.y + 2u, true,
                             false, true, 1024u, 768u));
    const ControlCenterAction bl_act = cc.TakePendingAction();
    EXPECT_EQ(bl_act.kind, ControlCenterActionKind::SetBrightness);
    EXPECT_EQ(bl_act.value, u8(50));
    EXPECT_EQ(cc.Brightness(), u8(50));
    // Release drag.
    EXPECT_TRUE(cc.FeedMouse(lay.brightness_track.x + lay.brightness_track.w, lay.brightness_track.y + 2u, false, true,
                             false, 1024u, 768u));

    // Per-PID stream 0 slider click at right edge -> 100%, pid == 118.
    EXPECT_TRUE(cc.FeedMouse(lay.stream_track[0].x + lay.stream_track[0].w, lay.stream_track[0].y + 2u, true, false,
                             true, 1024u, 768u));
    const ControlCenterAction s0_vol = cc.TakePendingAction();
    EXPECT_EQ(s0_vol.kind, ControlCenterActionKind::SetStreamVolume);
    EXPECT_EQ(s0_vol.pid, u64(118));
    EXPECT_EQ(s0_vol.value, u8(100));
    EXPECT_EQ(cc.StreamAt(0u)->volume, u8(100));
    EXPECT_TRUE(cc.FeedMouse(0u, 0u, false, true, false, 1024u, 768u));

    // Per-PID stream 1 mute click -> pid == 104, muted == true.
    EXPECT_TRUE(
        cc.FeedMouse(lay.stream_mute_btn[1].x + 4u, lay.stream_mute_btn[1].y + 4u, true, false, true, 1024u, 768u));
    const ControlCenterAction s1_mute = cc.TakePendingAction();
    EXPECT_EQ(s1_mute.kind, ControlCenterActionKind::ToggleStreamMute);
    EXPECT_EQ(s1_mute.pid, u64(104));
    EXPECT_TRUE(s1_mute.bool_val);
    EXPECT_TRUE(cc.StreamAt(1u)->muted);

    // S3 Sleep trigger emits SleepS3 and closes Control Center.
    EXPECT_TRUE(cc.FeedMouse(lay.s3_sleep_btn.x + 8u, lay.s3_sleep_btn.y + 8u, true, false, true, 1024u, 768u));
    const ControlCenterAction s3_act = cc.TakePendingAction();
    EXPECT_EQ(s3_act.kind, ControlCenterActionKind::SleepS3);
    EXPECT_FALSE(cc.IsOpen());
}

void TestQuakeShellLayoutAndAnimation()
{
    QuakeShellCoreState q{};
    EXPECT_FALSE(q.IsVisible());
    EXPECT_EQ(q.AnimProgress(), u8(0));

    // Degenerate viewport fails closed.
    EXPECT_FALSE(ComputeQuakeShellLayout(100u, 100u, 26u, 255u).valid);
    EXPECT_FALSE(ComputeQuakeShellLayout(1024u, 768u, 26u, 0u).valid);

    // Toggle open and step animation to full 255, verifying monotonic height.
    q.Toggle();
    EXPECT_TRUE(q.IsTargetOpen());
    EXPECT_TRUE(q.IsVisible());

    u32 prev_h = 0u;
    u32 steps = 0u;
    while (q.StepAnim())
    {
        ++steps;
        const QuakeShellCoreLayout lay = q.Layout(1024u, 768u, 26u);
        EXPECT_TRUE(lay.valid);
        EXPECT_EQ(lay.panel.y, 26u);
        EXPECT_TRUE(lay.panel.h >= prev_h);
        EXPECT_TRUE(lay.panel.x + lay.panel.w <= 1024u);
        EXPECT_TRUE(lay.panel.y + lay.panel.h <= 768u);
        prev_h = lay.panel.h;
    }
    EXPECT_TRUE(steps >= 4u && steps <= 12u);
    EXPECT_EQ(q.AnimProgress(), u8(255));

    // Check 1024x768 and 1920x1080 full open proportions (~70% W x ~42% H).
    const QuakeShellCoreLayout l1024 = q.Layout(1024u, 768u, 26u);
    EXPECT_TRUE(l1024.valid);
    EXPECT_EQ(l1024.panel.w, (1024u * 70u) / 100u);
    EXPECT_EQ(l1024.panel.h, (768u * 42u) / 100u);
    EXPECT_TRUE(l1024.visible_rows >= 10u);
    EXPECT_TRUE(l1024.visible_cols >= 60u);

    const QuakeShellCoreLayout l1920 = q.Layout(1920u, 1080u, 26u);
    EXPECT_TRUE(l1920.valid);
    EXPECT_EQ(l1920.panel.w, (1920u * 70u) / 100u);
    EXPECT_EQ(l1920.panel.h, (1080u * 42u) / 100u);
    EXPECT_EQ(l1920.panel.y, 26u);
    EXPECT_TRUE(l1920.panel.x + l1920.panel.w <= 1920u);
    EXPECT_TRUE(l1920.panel.y + l1920.panel.h <= 1080u);

    // Toggle closed and step back to 0.
    q.Toggle();
    EXPECT_FALSE(q.IsTargetOpen());
    while (q.StepAnim())
    {
    }
    EXPECT_EQ(q.AnimProgress(), u8(0));
    EXPECT_FALSE(q.IsVisible());
}

void TestFilesQuickLookClassificationAndState()
{
    // Directory & Empty.
    EXPECT_EQ(ClassifyQuickLookBytes(nullptr, 0u, true), QuickLookKind::Directory);
    EXPECT_EQ(ClassifyQuickLookBytes(nullptr, 0u, false), QuickLookKind::Empty);

    // ELF64 header.
    const u8 elf[16] = {0x7Fu, 'E', 'L', 'F', 2u, 1u, 1u, 0u};
    EXPECT_EQ(ClassifyQuickLookBytes(elf, sizeof(elf), false), QuickLookKind::Elf64);
    EXPECT_EQ(std::strcmp(QuickLookKindName(QuickLookKind::Elf64), "ELF64"), 0);

    // PE64 header with DOS MZ + e_lfanew pointing to "PE\0\0".
    u8 pe[80] = {};
    pe[0] = 'M';
    pe[1] = 'Z';
    pe[0x3C] = 64u;
    pe[64] = 'P';
    pe[65] = 'E';
    pe[66] = 0u;
    pe[67] = 0u;
    EXPECT_EQ(ClassifyQuickLookBytes(pe, sizeof(pe), false), QuickLookKind::Pe64);
    EXPECT_EQ(std::strcmp(QuickLookKindName(QuickLookKind::Pe64), "PE64"), 0);

    // PNG 8-byte signature.
    const u8 png[12] = {0x89u, 'P', 'N', 'G', 0x0Du, 0x0Au, 0x1Au, 0x0Au, 0u, 0u, 0u, 0u};
    EXPECT_EQ(ClassifyQuickLookBytes(png, sizeof(png), false), QuickLookKind::Png);

    // BMP signature.
    const u8 bmp[16] = {'B', 'M', 0x36u, 0x00u};
    EXPECT_EQ(ClassifyQuickLookBytes(bmp, sizeof(bmp), false), QuickLookKind::Bmp);

    // Plain ASCII text.
    const char txt[] = "struct ShellStyle {\n  bool aero = true;\n};\n";
    EXPECT_EQ(ClassifyQuickLookBytes(reinterpret_cast<const u8*>(txt), static_cast<u32>(sizeof(txt) - 1u), false),
              QuickLookKind::Text);

    // Generic binary payload.
    const u8 bin[8] = {0x01u, 0x02u, 0x00u, 0xFFu, 0xDEu, 0xADu, 0xBEu, 0xEFu};
    EXPECT_EQ(ClassifyQuickLookBytes(bin, sizeof(bin), false), QuickLookKind::Binary);

    // Preview formatting & tiny-buffer truncation safety.
    char preview[128] = {};
    const u32 n_txt = FormatQuickLookPreview(reinterpret_cast<const u8*>(txt), static_cast<u32>(sizeof(txt) - 1u),
                                             QuickLookKind::Text, preview, sizeof(preview));
    EXPECT_TRUE(n_txt > 10u);
    EXPECT_TRUE(std::strstr(preview, "ShellStyle") != nullptr);

    const u32 n_hex = FormatQuickLookPreview(elf, 8u, QuickLookKind::Elf64, preview, sizeof(preview));
    EXPECT_TRUE(n_hex > 10u);
    EXPECT_TRUE(std::strstr(preview, "7F 45 4C 46") != nullptr);

    char tiny[8] = {};
    (void)FormatQuickLookPreview(elf, 8u, QuickLookKind::Elf64, tiny, sizeof(tiny));
    EXPECT_EQ(tiny[sizeof(tiny) - 1u], '\0');

    // QuickLookState toggle & populate.
    QuickLookState ql{};
    EXPECT_FALSE(ql.open);
    ql.Toggle();
    EXPECT_TRUE(ql.open);
    ql.Populate("studio_app.exe", "DISK:/APPS/", "Disk", false, 2048u, pe, sizeof(pe));
    EXPECT_EQ(ql.kind, QuickLookKind::Pe64);
    EXPECT_EQ(ql.size_bytes, u64(2048));
    EXPECT_EQ(std::strcmp(ql.name, "studio_app.exe"), 0);
    EXPECT_EQ(std::strcmp(ql.volume, "Disk"), 0);
    ql.Toggle();
    EXPECT_FALSE(ql.open);
}

} // namespace

int main()
{
    TestInlineArithmeticEvaluator();
    TestUniversalCommandPalette();
    TestControlCenterStateAndMixer();
    TestQuakeShellLayoutAndAnimation();
    TestFilesQuickLookClassificationAndState();
    return duetos_host_test::finish_main(__FILE__);
}
