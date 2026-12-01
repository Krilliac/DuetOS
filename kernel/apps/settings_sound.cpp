#include "apps/settings.h"

#include "arch/x86_64/serial.h"
#include "drivers/audio/pcspk.h"
#include "drivers/video/app_widgets/app_label.h"
#include "drivers/video/app_widgets/widget_group.h"
#include "drivers/video/chrome_text.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/notify.h"
#include "drivers/video/sound_cue.h"
#include "drivers/video/theme.h"
#include "subsystems/audio/audio_backend.h"

namespace duetos::apps::settings
{

namespace
{

namespace audio = duetos::subsystems::audio;

// Master-volume slider step for the +/- keys (percent).
constexpr u8 kVolStep = 5;
constexpr u32 kSoundHeaderH = 14U;
constexpr u32 kSoundFooterH = 12U;
constexpr u32 kSoundTotalH = 118U;
constexpr u32 kBarYVirtual = 50U;
constexpr u32 kBarH = 10U;

constinit bool g_bar_dragging = false;

AppThemeSurface SoundSurface()
{
    const auto& th = duetos::drivers::video::ThemeCurrent();
    const u32 raw_bg = th.role_client[static_cast<u32>(duetos::drivers::video::ThemeRole::Settings)];
    return ResolveAppThemeSurface(raw_bg, th.desktop_bg, th.console_fg, th.taskbar_accent, th.accent_peer,
                                  th.taskbar_bg, th.glass_alpha, th.aurora_wallpaper);
}

void SoundBodyBounds(u32 y, u32 h, u32* body_y0, u32* body_y1, u32* view_h)
{
    *body_y0 = y + kSoundHeaderH + 2U;
    *body_y1 = (h > kSoundFooterH + 2U) ? (y + h - kSoundFooterH - 2U) : y;
    *view_h = (*body_y1 > *body_y0) ? (*body_y1 - *body_y0) : 0U;
}

void AppendDec(char* out, u32 cap, u32* o, u64 v)
{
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
    while (n > 0 && *o + 1 < cap)
        out[(*o)++] = tmp[--n];
}

void AppendStr(char* out, u32 cap, u32* o, const char* s)
{
    while (*s != '\0' && *o + 1 < cap)
        out[(*o)++] = *s++;
}

using duetos::drivers::video::ChromeTextRole;
using duetos::drivers::video::ChromeTextWeight;
using duetos::drivers::video::ThemeCurrent;
using duetos::drivers::video::app_widgets::AppLabel;
using duetos::drivers::video::app_widgets::Compose;
using duetos::drivers::video::app_widgets::MakeWidgetGroup;
using duetos::drivers::video::app_widgets::Rect;

// ---------------------------------------------------------------
// Pass D chrome: SOUND panel. Header (Title Bold) + footer
// (Caption hint band) AppLabels. The two read-only state rows
// (PC speaker engine, UI cues enabled/muted) and the three
// multi-key hint lines stay raw paint because the cue state
// recomposes every paint via SoundCueIsEnabled and the hint
// rows are heterogeneous cheat-sheet content that composes
// better in-line than as separate AppLabels.

constinit char g_snd_header[16] = "SOUND";
constinit char g_snd_footer[64] = "+/-:volume V:mute  M:cues  B:440Hz beep";

constinit auto g_settings_sound = MakeWidgetGroup(AppLabel{}, AppLabel{});

constinit bool g_settings_sound_bound = false;
constinit bool g_settings_sound_self_test_passed = false;

AppLabel& SndHeader()
{
    return g_settings_sound.chain.head;
}
AppLabel& SndFooter()
{
    return g_settings_sound.chain.tail.head;
}

void BindSettingsSoundOnce()
{
    const AppThemeSurface surf = SoundSurface();

    AppLabel& h = SndHeader();
    h.text = g_snd_header;
    h.role = ChromeTextRole::Title;
    h.weight = ChromeTextWeight::Bold;
    h.fg_rgb = surf.fg;
    h.bg_rgb = surf.bg;
    h.align_left = true;

    AppLabel& f = SndFooter();
    f.text = g_snd_footer;
    f.role = ChromeTextRole::Caption;
    f.weight = ChromeTextWeight::Regular;
    f.fg_rgb = surf.footer_fg;
    f.bg_rgb = surf.bg;
    f.align_left = true;
    g_settings_sound_bound = true;
}

void RebindSettingsSoundBounds(u32 x, u32 y, u32 w, u32 h)
{
    SndHeader().bounds = Rect{x, y, w, kSoundHeaderH};
    const u32 fy = (h > kSoundFooterH) ? y + h - kSoundFooterH : y;
    SndFooter().bounds = Rect{x, fy, w, kSoundFooterH};
}

void Draw(u32 x, u32 y, u32 w, u32 h)
{
    using duetos::drivers::video::ChromeTextDraw;
    using duetos::drivers::video::FramebufferDrawRect;
    using duetos::drivers::video::FramebufferFillRect;
    using duetos::drivers::video::FramebufferFillRoundRect;
    const AppThemeSurface surf = SoundSurface();
    const u32 bg = surf.bg;
    const u32 fg = surf.fg;
    const u32 dim = surf.fg_muted;
    if (w < 8 * 24 || h < 8 * 8)
        return;

    BindSettingsSoundOnce();
    RebindSettingsSoundBounds(x, y, w, h);
    Compose ctx{};
    g_settings_sound.PaintAll(ctx);

    u32 body_y0 = 0, body_y1 = 0, view_h = 0;
    SoundBodyBounds(y, h, &body_y0, &body_y1, &view_h);
    if (view_h == 0U)
        return;

    const u32 max_scroll = (kSoundTotalH > view_h) ? (kSoundTotalH - view_h) : 0U;
    u32 scroll_y = SettingsPanelScrollY(Panel::Sound);
    if (scroll_y > max_scroll)
    {
        scroll_y = max_scroll;
        SettingsSetPanelScrollY(Panel::Sound, scroll_y);
    }

    auto draw_scrolled_line = [&](u32 vy, ChromeTextRole role, const char* txt, u32 lfg)
    {
        const i64 sy = static_cast<i64>(body_y0) + static_cast<i64>(vy) - static_cast<i64>(scroll_y);
        if (sy >= static_cast<i64>(body_y0) && sy + 12 <= static_cast<i64>(body_y1))
            ChromeTextDraw(role, x, static_cast<u32>(sy), txt, lfg, bg);
    };

    draw_scrolled_line(0U, ChromeTextRole::Body, "PC SPEAKER ENGINE: PIT channel 2", dim);
    const bool enabled = duetos::drivers::video::SoundCueIsEnabled();
    draw_scrolled_line(16U, ChromeTextRole::Body, enabled ? "UI CUES: ENABLED" : "UI CUES: MUTED", fg);

    const u8 stored = audio::AudioGetMasterVolume();
    const bool vmuted = audio::AudioIsMuted();
    const u32 shown = vmuted ? 0u : stored;
    char vline[40];
    u32 vo = 0;
    AppendStr(vline, sizeof(vline), &vo, vmuted ? "MASTER VOLUME: MUTED (" : "MASTER VOLUME: ");
    AppendDec(vline, sizeof(vline), &vo, stored);
    AppendStr(vline, sizeof(vline), &vo, vmuted ? "%)" : "%");
    vline[vo] = '\0';
    draw_scrolled_line(34U, ChromeTextRole::Body, vline, fg);

    const i64 bar_y_s = static_cast<i64>(body_y0) + static_cast<i64>(kBarYVirtual) - static_cast<i64>(scroll_y);
    const u32 bar_w = (w > 16U) ? w - 10U : w;
    if (bar_y_s >= static_cast<i64>(body_y0) && bar_y_s + static_cast<i64>(kBarH) <= static_cast<i64>(body_y1) &&
        bar_w > 4U)
    {
        const u32 bar_y = static_cast<u32>(bar_y_s);
        if (surf.aurora)
            FramebufferFillRoundRect(x, bar_y, bar_w, kBarH, 4U, surf.surface_recess);
        else
            FramebufferFillRect(x, bar_y, bar_w, kBarH, surf.surface_recess);

        const u32 fill_w = (shown >= 100u) ? bar_w : (bar_w * shown) / 100u;
        if (fill_w > 0U)
        {
            const u32 fill_col = vmuted ? surf.fg_dim : surf.header_fg;
            if (surf.aurora && fill_w >= 8U)
                FramebufferFillRoundRect(x, bar_y, fill_w, kBarH, 4U, fill_col);
            else
                FramebufferFillRect(x, bar_y, fill_w, kBarH, fill_col);
        }
        FramebufferDrawRect(x, bar_y, bar_w, kBarH, surf.surface_line, 1U);
    }

    draw_scrolled_line(66U, ChromeTextRole::Caption, "+ / - : VOLUME UP/DOWN    V: TOGGLE MUTE", dim);
    draw_scrolled_line(78U, ChromeTextRole::Caption, "M: TOGGLE UI CUES", dim);
    draw_scrolled_line(90U, ChromeTextRole::Caption, "C: CLICK  E: ERROR  A: ALARM  H: CHIME", dim);
    draw_scrolled_line(102U, ChromeTextRole::Caption, "B: BEEP TEST (440 Hz, 200ms)", dim);

    if (kSoundTotalH > view_h && view_h > 8U && w >= 8U)
    {
        const u32 sb_x = x + w - 3U;
        FramebufferFillRect(sb_x, body_y0, 3U, view_h, surf.surface_recess);
        u32 thumb_h = (view_h * view_h) / kSoundTotalH;
        if (thumb_h < 12U)
            thumb_h = 12U;
        if (thumb_h > view_h)
            thumb_h = view_h;
        const u32 thumb_y = body_y0 + ((max_scroll > 0U) ? ((view_h - thumb_h) * scroll_y) / max_scroll : 0U);
        FramebufferFillRect(sb_x, thumb_y, 3U, thumb_h, surf.fg_dim);
    }
}

bool Mouse(u32 x, u32 y, u32 w, u32 h, u32 cx, u32 cy, bool press_edge, bool release_edge, bool left_down)
{
    u32 body_y0 = 0, body_y1 = 0, view_h = 0;
    SoundBodyBounds(y, h, &body_y0, &body_y1, &view_h);
    const u32 bar_w = (w > 16U) ? w - 10U : w;
    const u32 scroll_y = SettingsPanelScrollY(Panel::Sound);
    const i64 bar_y_s = static_cast<i64>(body_y0) + static_cast<i64>(kBarYVirtual) - static_cast<i64>(scroll_y);

    if (release_edge)
        g_bar_dragging = false;

    const bool hit_bar =
        (bar_w > 4U && bar_y_s >= static_cast<i64>(body_y0) &&
         bar_y_s + static_cast<i64>(kBarH) <= static_cast<i64>(body_y1) && cx >= x && cx < x + bar_w &&
         static_cast<i64>(cy) >= bar_y_s - 4 && static_cast<i64>(cy) < bar_y_s + static_cast<i64>(kBarH) + 4);

    if (press_edge && hit_bar)
        g_bar_dragging = true;

    if (g_bar_dragging && left_down && bar_w > 0U)
    {
        const u32 rel = (cx > x) ? ((cx - x < bar_w) ? (cx - x) : bar_w) : 0U;
        const u32 pct = (rel * 100U) / bar_w;
        audio::AudioSetMasterVolume(static_cast<u8>((pct > 100U) ? 100U : pct));
        audio::AudioSetMuted(false);
        return true;
    }
    return false;
}

void Metrics(u32 /*w*/, u32 h, u32* out_total_h, u32* out_view_h)
{
    u32 body_y0 = 0, body_y1 = 0;
    SoundBodyBounds(0U, h, &body_y0, &body_y1, out_view_h);
    *out_total_h = kSoundTotalH;
}

bool Key(char c)
{
    using duetos::drivers::video::SoundCueAlarm;
    using duetos::drivers::video::SoundCueChime;
    using duetos::drivers::video::SoundCueClick;
    using duetos::drivers::video::SoundCueError;
    using duetos::drivers::video::SoundCueIsEnabled;
    using duetos::drivers::video::SoundCueSetEnabled;

    // Master-volume controls. '+' (and '=') step up, '-' (and '_')
    // step down by kVolStep; adjusting un-mutes so the change is
    // audible immediately. 'V' toggles mute, retaining the stored
    // level so un-mute restores it.
    if (c == '+' || c == '=')
    {
        u32 v = audio::AudioGetMasterVolume();
        v = (v + kVolStep > 100u) ? 100u : v + kVolStep;
        audio::AudioSetMasterVolume(static_cast<u8>(v));
        audio::AudioSetMuted(false);
        duetos::drivers::video::NotifyShow("volume up");
        return true;
    }
    if (c == '-' || c == '_')
    {
        u32 v = audio::AudioGetMasterVolume();
        v = (v < kVolStep) ? 0u : v - kVolStep;
        audio::AudioSetMasterVolume(static_cast<u8>(v));
        audio::AudioSetMuted(false);
        duetos::drivers::video::NotifyShow("volume down");
        return true;
    }
    if (c == 'v' || c == 'V')
    {
        const bool now = !audio::AudioIsMuted();
        audio::AudioSetMuted(now);
        duetos::drivers::video::NotifyShow(now ? "audio: muted" : "audio: unmuted");
        return true;
    }

    if (c == 'm' || c == 'M')
    {
        const bool now = !SoundCueIsEnabled();
        SoundCueSetEnabled(now);
        duetos::drivers::video::NotifyShow(now ? "sound: enabled" : "sound: muted");
        return true;
    }
    if (c == 'c' || c == 'C')
    {
        SoundCueClick();
        return true;
    }
    if (c == 'e' || c == 'E')
    {
        SoundCueError();
        return true;
    }
    if (c == 'a' || c == 'A')
    {
        SoundCueAlarm();
        return true;
    }
    if (c == 'h' || c == 'H')
    {
        SoundCueChime();
        return true;
    }
    if (c == 'b' || c == 'B')
    {
        // Direct PIT beep — bypasses the cue mute so the user can
        // confirm the speaker is actually wired. 440 Hz / 200 ms.
        duetos::drivers::audio::PcSpeakerBeep(440, 200);
        return true;
    }
    return false;
}

} // namespace

void SettingsSoundInit()
{
    SettingsRegisterPanel(Panel::Sound, Draw, Key);
    SettingsRegisterPanelInput(Panel::Sound, Mouse, Metrics);
}

void SettingsSoundSelfTest()
{
    using duetos::arch::SerialWrite;
    bool ok = true;

    // Pass D chrome: bind + rebind only. Skipping PaintAll because
    // under TTF themes (duet*) AppLabel::PaintSelf routes into
    // TtfDrawString -> CompositeCoverage -> FramebufferBlendFill at
    // the synthetic (0,0) origin and races the compositor lock
    // before the WM is online (silent boot halt). The live Draw()
    // path exercises paint when the settings shell composes us.
    BindSettingsSoundOnce();
    RebindSettingsSoundBounds(0U, 0U, 256U, 120U);

    if (g_snd_header[0] == '\0' || g_snd_footer[0] == '\0')
        ok = false;
    if (SndHeader().text == nullptr || SndFooter().text == nullptr)
        ok = false;

    g_settings_sound_self_test_passed = ok;
    SerialWrite(ok ? "[settings-sound-selftest] PASS\n" : "[settings-sound-selftest] FAIL\n");
}

bool SettingsSoundSelfTestPassed()
{
    return g_settings_sound_self_test_passed;
}

} // namespace duetos::apps::settings
