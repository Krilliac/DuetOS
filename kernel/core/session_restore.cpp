#include "core/session_restore.h"

#include "accessibility/a11y_compositor.h"
#include "accessibility/speech_output.h"
#include "apps/calculator.h"
#include "apps/imageview.h"
#include "apps/settings.h"
#include "apps/settings_saved_mode.h"
#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "drivers/power/backlight.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/video/cursor.h"
#include "drivers/video/magnifier.h"
#include "drivers/video/osk.h"
#include "drivers/video/sound_cue.h"
#include "drivers/video/theme.h"
#include "drivers/video/widget.h"
#include "fs/fat32.h"
#include "i18n/ime_input_bridge.h"
#include "i18n/live_ui_hooks.h"
#include "i18n/locale_table.h"
#include "log/klog.h"
#include "sched/sched.h"
#include "subsystems/audio/audio_backend.h"
#include "sync/lockdep.h"
#include "time/timezone.h"
#include "util/string.h"

/*
 * SESSION.CFG round-trip.
 *
 * Layout decision: one file at the FAT32 root, plain ASCII
 * key=value lines. Reasons:
 *   - Hand-readable from `dmesg f` style streaming or any
 *     external FAT32 reader, so a user can debug a corrupt
 *     window position without a hex editor.
 *   - Forward-compatible: unknown keys are skipped, so adding
 *     a `win.0.minimized=1` field tomorrow doesn't break a
 *     boot that mounts an older file.
 *   - Tiny payload (< 256 bytes) so the whole file fits in a
 *     single FAT32 cluster + a single Read call.
 *
 * Throttle: every call to SessionRestoreSave() formats the
 * payload first, compares it byte-for-byte against the last
 * successfully-written copy held in g_last_payload, and skips
 * the FAT32 write if identical. With the 1 Hz autosave wired
 * up in main.cpp's ui-ticker, a stable session writes once and
 * then idles — the FAT mirror is not beaten flat.
 *
 * Re-entrancy: the FAT32 write path emits Trace logs, and
 * those Trace logs go through the persistent klog sink which
 * also issues FAT32 writes. The klog sink has its own
 * re-entrancy guard; we don't need a separate one here because
 * SessionRestoreSave is only ever called from task context
 * (ui-ticker, logout paths) and never from inside a klog
 * callback.
 */

namespace duetos::core
{

namespace
{

constexpr const char kCfgPath[] = "SESSION.CFG";
constexpr const char kStagingPath[] = "SESSION.TMP";
// Sized for: theme + every role window (four lines each) + the
// system-knob keys (mouse / kbd / sound / tz / calc / imageview) +
// the locale / accessibility keys. Append drops what does not fit,
// so a payload that reaches the cap has lost its tail keys: the
// boot self-test asserts the live payload stays below it.
constexpr u64 kPayloadCap = 2048;

constinit char g_last_payload[kPayloadCap] = {};
constinit u64 g_last_len = 0;
// 0, or 1 + the Fat32ReplaceStatus the last save failed with: the autosave's
// streak of equal failures warns once. Under g_session_mutex.
constinit u8 g_save_failure_said = 0;

// `display.brightness` as read from SESSION.CFG this boot (0..100), or
// kNoSavedBrightness. BacklightPersistGet only reports a level once one was
// actually APPLIED, so on a boot with no backlight device (or before the
// deferred restore lands) the save path re-emits the loaded value instead of
// dropping the key. Touched only under g_session_mutex (load + save).
constexpr u16 kNoSavedBrightness = 0xFFFF;
constinit u16 g_loaded_brightness = kNoSavedBrightness;

// Window rectangles held back for the kept resolution (session_restore.h,
// SessionRestoreApplyHeldWindows). ApplyOne fills the table; ApplyPayload
// arms it when the payload also left a saved resolution pending, and
// otherwise forgets it. While armed the table is read-only:
//   - FormatPayload (any saver, under g_session_mutex) writes it instead of
//     the live rectangles;
//   - the ui-ticker (under CompositorLock) applies it and disarms.
// The flag is the only shared word, stored last when arming, so neither
// reader needs the other's lock. ApplyPayload itself runs on the boot thread
// before the UI tasks exist, or in a self-test under CompositorLock.
constexpr u32 kHeldWinRoles = static_cast<u32>(drivers::video::ThemeRole::kCount);
constinit SessionHeldWinRect g_held_win[kHeldWinRoles] = {};
constinit u8 g_held_win_armed = 0;

bool HeldWinArmed()
{
    return __atomic_load_n(&g_held_win_armed, __ATOMIC_ACQUIRE) != 0;
}

constinit sched::Mutex g_session_mutex = {
    .owner = nullptr, .waiters = {}, .class_id = duetos::sync::kLockClassUnclassified};

class SessionGuard
{
  public:
    SessionGuard()
    {
        sched::Task* me = sched::CurrentTask();
        if (me == nullptr || g_session_mutex.owner == me)
        {
            owns_ = false;
            return;
        }
        sched::MutexLock(&g_session_mutex);
        owns_ = true;
    }
    ~SessionGuard()
    {
        if (owns_)
        {
            sched::MutexUnlock(&g_session_mutex);
        }
    }
    SessionGuard(const SessionGuard&) = delete;
    SessionGuard& operator=(const SessionGuard&) = delete;

  private:
    bool owns_ = false;
};

// Pull the canonical NUL-string helpers into scope so the
// session-restore parser code below can call them unqualified —
// previously this TU rolled its own near-identical copies of
// each (since retired into util/string.h).
using duetos::core::StrEqual;
using duetos::core::StrLen;

// Append `s` to `dst[*pos]`, bounded by cap. No-op on overflow.
void Append(char* dst, u64* pos, u64 cap, const char* s)
{
    while (*s != 0 && *pos + 1 < cap)
    {
        dst[(*pos)++] = *s++;
    }
}

void AppendU32(char* dst, u64* pos, u64 cap, u32 v)
{
    char tmp[12];
    u32 n = 0;
    if (v == 0)
    {
        tmp[n++] = '0';
    }
    while (v != 0)
    {
        tmp[n++] = static_cast<char>('0' + (v % 10));
        v /= 10;
    }
    // tmp is reversed; emit it in the right order.
    while (n > 0 && *pos + 1 < cap)
    {
        dst[(*pos)++] = tmp[--n];
    }
}

bool ParseU32(const char* s, u32 len, u32* out)
{
    return SessionParseU32(s, len, out);
}

void AppendI32(char* dst, u64* pos, u64 cap, i32 v)
{
    if (v < 0)
    {
        if (*pos + 1 < cap)
        {
            dst[(*pos)++] = '-';
        }
        // -INT32_MIN can't be represented; promote to u32 abs.
        const u32 abs_v = (v == static_cast<i32>(0x80000000)) ? 0x80000000u : static_cast<u32>(-v);
        AppendU32(dst, pos, cap, abs_v);
        return;
    }
    AppendU32(dst, pos, cap, static_cast<u32>(v));
}

bool ParseI32(const char* s, u32 len, i32* out)
{
    return SessionParseI32(s, len, out);
}

void AppendI64(char* dst, u64* pos, u64 cap, i64 v)
{
    bool neg = false;
    u64 mag;
    if (v < 0)
    {
        neg = true;
        // i64 min has no representable positive — handle it as
        // the unsigned 0x80000000'00000000 magnitude, identical to
        // -static_cast<u64>(v) under two's-complement semantics.
        mag = static_cast<u64>(-(v + 1)) + 1;
    }
    else
    {
        mag = static_cast<u64>(v);
    }
    char tmp[24];
    u32 n = 0;
    if (mag == 0)
    {
        tmp[n++] = '0';
    }
    while (mag != 0)
    {
        tmp[n++] = static_cast<char>('0' + (mag % 10));
        mag /= 10;
    }
    if (neg && *pos + 1 < cap)
    {
        dst[(*pos)++] = '-';
    }
    while (n > 0 && *pos + 1 < cap)
    {
        dst[(*pos)++] = tmp[--n];
    }
}

bool ParseI64(const char* s, u32 len, i64* out)
{
    return SessionParseI64(s, len, out);
}

const char* KeyboardLayoutName(drivers::input::KeyboardLayout l)
{
    using drivers::input::KeyboardLayout;
    switch (l)
    {
    case KeyboardLayout::US:
        return "us";
    case KeyboardLayout::UK:
        return "uk";
    case KeyboardLayout::Dvorak:
        return "dvorak";
    case KeyboardLayout::DE:
        return "de";
    case KeyboardLayout::FR:
        return "fr";
    case KeyboardLayout::Colemak:
        return "colemak";
    case KeyboardLayout::ES:
        return "es";
    }
    return "us";
}

bool KeyboardLayoutFromName(const char* name, drivers::input::KeyboardLayout* out)
{
    using drivers::input::KeyboardLayout;
    if (StrEqual(name, "us"))
    {
        *out = KeyboardLayout::US;
        return true;
    }
    if (StrEqual(name, "uk"))
    {
        *out = KeyboardLayout::UK;
        return true;
    }
    if (StrEqual(name, "dvorak"))
    {
        *out = KeyboardLayout::Dvorak;
        return true;
    }
    if (StrEqual(name, "de"))
    {
        *out = KeyboardLayout::DE;
        return true;
    }
    if (StrEqual(name, "fr"))
    {
        *out = KeyboardLayout::FR;
        return true;
    }
    if (StrEqual(name, "colemak"))
    {
        *out = KeyboardLayout::Colemak;
        return true;
    }
    if (StrEqual(name, "es"))
    {
        *out = KeyboardLayout::ES;
        return true;
    }
    return false;
}

void FormatPayload(char* dst, u64 cap, u64* len_out)
{
    namespace v = drivers::video;
    u64 pos = 0;
    Append(dst, &pos, cap, "theme=");
    Append(dst, &pos, cap, v::ThemeIdName(v::ThemeCurrentId()));
    Append(dst, &pos, cap, "\n");

    const bool held = HeldWinArmed();
    for (u32 i = 0; i < static_cast<u32>(v::ThemeRole::kCount); ++i)
    {
        const v::WindowHandle h = v::ThemeRoleWindow(static_cast<v::ThemeRole>(i));
        if (h == v::kWindowInvalid)
        {
            continue;
        }
        u32 x = 0;
        u32 y = 0;
        u32 w = 0;
        u32 hgt = 0;
        if (!v::WindowGetBounds(h, &x, &y, &w, &hgt))
        {
            continue;
        }
        if (held)
        {
            // Not the live rectangle: it is the boot screen's clamp of this
            // one, and writing it would lose the layout for good.
            SessionHeldWinOverlay(g_held_win[i], &x, &y, &w, &hgt);
        }
        else
        {
            // A resolution on trial has moved the windows for a screen
            // nobody confirmed (widget.h DesktopLayoutHoldBegin): the place
            // the window had before it is the one a save records.
            (void)v::DesktopLayoutHoldBounds(h, &x, &y, &w, &hgt);
        }
        Append(dst, &pos, cap, "win.");
        AppendU32(dst, &pos, cap, i);
        Append(dst, &pos, cap, ".x=");
        AppendU32(dst, &pos, cap, x);
        Append(dst, &pos, cap, "\n");

        Append(dst, &pos, cap, "win.");
        AppendU32(dst, &pos, cap, i);
        Append(dst, &pos, cap, ".y=");
        AppendU32(dst, &pos, cap, y);
        Append(dst, &pos, cap, "\n");

        // Width/height — captures user-driven resizes (e.g. the
        // ImageView Ctrl+wheel / +/- zoom path, which mutates
        // the window dimensions rather than a separate zoom
        // factor). Only emitted when the bounds query succeeds;
        // the apply side tolerates either field being absent.
        Append(dst, &pos, cap, "win.");
        AppendU32(dst, &pos, cap, i);
        Append(dst, &pos, cap, ".w=");
        AppendU32(dst, &pos, cap, w);
        Append(dst, &pos, cap, "\n");

        Append(dst, &pos, cap, "win.");
        AppendU32(dst, &pos, cap, i);
        Append(dst, &pos, cap, ".h=");
        AppendU32(dst, &pos, cap, hgt);
        Append(dst, &pos, cap, "\n");
    }

    // Mouse — double-click threshold (in compositor ticks),
    // sensitivity (0..255, identity = 128), and primary/secondary
    // button-swap flag.
    Append(dst, &pos, cap, "mouse.dblclick=");
    AppendU32(dst, &pos, cap, v::WindowDoubleClickTicks());
    Append(dst, &pos, cap, "\n");
    Append(dst, &pos, cap, "mouse.sens=");
    AppendU32(dst, &pos, cap, v::WindowMouseSensitivity());
    Append(dst, &pos, cap, "\n");
    Append(dst, &pos, cap, "mouse.btnswap=");
    AppendU32(dst, &pos, cap, v::WindowMouseButtonSwap() ? 1u : 0u);
    Append(dst, &pos, cap, "\n");

    // Keyboard — typematic indices + active layout.
    Append(dst, &pos, cap, "kbd.rate=");
    AppendU32(dst, &pos, cap, apps::settings::KeyboardTypematicRateIdx());
    Append(dst, &pos, cap, "\n");
    Append(dst, &pos, cap, "kbd.delay=");
    AppendU32(dst, &pos, cap, apps::settings::KeyboardTypematicDelayIdx());
    Append(dst, &pos, cap, "\n");
    Append(dst, &pos, cap, "kbd.layout=");
    Append(dst, &pos, cap, KeyboardLayoutName(drivers::input::Ps2KeyboardLayout()));
    Append(dst, &pos, cap, "\n");

    // Sound cues enable flag — drives the M-key toggle on the
    // Sound sub-panel.
    Append(dst, &pos, cap, "sound.cues=");
    AppendU32(dst, &pos, cap, v::SoundCueIsEnabled() ? 1u : 0u);
    Append(dst, &pos, cap, "\n");

    // Master output volume (0..100) + mute — the software-gain stage
    // the Sound sub-panel's +/- and V keys drive. Persisting both so
    // the level *and* the mute state survive a re-open / reboot.
    Append(dst, &pos, cap, "sound.volume=");
    AppendU32(dst, &pos, cap, subsystems::audio::AudioGetMasterVolume());
    Append(dst, &pos, cap, "\n");
    Append(dst, &pos, cap, "sound.muted=");
    AppendU32(dst, &pos, cap, subsystems::audio::AudioIsMuted() ? 1u : 0u);
    Append(dst, &pos, cap, "\n");

    // Panel backlight level (0..100): the last level the user or a restore
    // applied; falls back to the value loaded this boot when nothing was
    // applied yet, and is omitted when neither exists.
    {
        u8 pct = 0;
        bool have = drivers::power::BacklightPersistGet(&pct);
        if (!have && g_loaded_brightness != kNoSavedBrightness)
        {
            pct = static_cast<u8>(g_loaded_brightness);
            have = true;
        }
        if (have)
        {
            Append(dst, &pos, cap, "display.brightness=");
            AppendU32(dst, &pos, cap, pct);
            Append(dst, &pos, cap, "\n");
        }
    }

    // Resolution confirmed with Keep in Settings > Display (or loaded from
    // this file and not replaced since). Omitted until one was kept, so a
    // machine that never changed resolution follows the boot default.
    {
        u32 mode_w = 0;
        u32 mode_h = 0;
        if (apps::settings::SettingsDisplaySavedMode(&mode_w, &mode_h))
        {
            Append(dst, &pos, cap, "display.mode=");
            AppendU32(dst, &pos, cap, mode_w);
            Append(dst, &pos, cap, "x");
            AppendU32(dst, &pos, cap, mode_h);
            Append(dst, &pos, cap, "\n");
        }
    }

    // Timezone offset in minutes (signed; range -720..+840).
    Append(dst, &pos, cap, "tz.minutes=");
    AppendI32(dst, &pos, cap, time::TimezoneOffsetMinutes());
    Append(dst, &pos, cap, "\n");

    // NTP auto-sync flag — drives the N-key toggle on the DateTime panel.
    Append(dst, &pos, cap, "datetime.ntp=");
    AppendU32(dst, &pos, cap, apps::settings::DateTimeNtpEnabled() ? 1u : 0u);
    Append(dst, &pos, cap, "\n");

    // Locale: only when session 0 carries an explicit choice, so a
    // machine that never left the default keeps following it. The IME
    // mode is not a key of its own: the only thing that changes it is
    // the locale switch, which re-derives it on apply.
    if (i18n::HasSessionLocale(0u))
    {
        Append(dst, &pos, cap, "i18n.locale=");
        Append(dst, &pos, cap, i18n::LocaleTag(i18n::GetSessionLocale(0u)));
        Append(dst, &pos, cap, "\n");
    }

    // Accessibility: screen reader, on-screen keyboard, magnifier.
    Append(dst, &pos, cap, "a11y.screen_reader=");
    // The user-facing state: narrator output (caption strip), which is what
    // the Settings toggle drives. The compositor's own utterance-queue flag
    // is on by default and is not a user setting.
    AppendU32(dst, &pos, cap, i18n::UiNarratorOutputEnabled() ? 1u : 0u);
    Append(dst, &pos, cap, "\n");
    Append(dst, &pos, cap, "a11y.speech_rate=");
    AppendU32(dst, &pos, cap, accessibility::speech::SpeechRate());
    Append(dst, &pos, cap, "\n");
    Append(dst, &pos, cap, "a11y.speech_volume=");
    AppendU32(dst, &pos, cap, accessibility::speech::SpeechVolume());
    Append(dst, &pos, cap, "\n");
    Append(dst, &pos, cap, "a11y.osk=");
    AppendU32(dst, &pos, cap, v::OskIsVisible() ? 1u : 0u);
    Append(dst, &pos, cap, "\n");
    Append(dst, &pos, cap, "a11y.magnifier=");
    AppendU32(dst, &pos, cap, v::MagnifierIsActive() ? 1u : 0u);
    Append(dst, &pos, cap, "\n");

    // Calculator memory register — only emit when the user has
    // an active stash. The `memset` flag is what drives the M
    // indicator; on a fresh boot with no stash we don't bother
    // round-tripping a zero pair.
    if (apps::calculator::CalculatorMemorySet())
    {
        Append(dst, &pos, cap, "calc.mem=");
        AppendI64(dst, &pos, cap, apps::calculator::CalculatorMemoryValue());
        Append(dst, &pos, cap, "\ncalc.memset=1\n");
    }

    // ImageView last-loaded image (a root name, or the volume path of an
    // image opened from a subdirectory) -- empty string means "no
    // selection on the most recent boot", which the Apply path
    // ignores (no point selecting "" through SelectByName).
    const char* iv_name = apps::imageview::ImageViewCurrentName();
    if (iv_name != nullptr && iv_name[0] != '\0')
    {
        Append(dst, &pos, cap, "imageview.last=");
        Append(dst, &pos, cap, iv_name);
        Append(dst, &pos, cap, "\n");
    }

    *len_out = pos;
}

// Apply one already-split key=value. Returns true on a known-key
// match (regardless of whether the value applied cleanly).
bool ApplyOne(const char* key, const char* val)
{
    namespace v = drivers::video;
    if (StrEqual(key, "theme"))
    {
        v::ThemeId id;
        if (v::ThemeIdFromName(val, &id))
        {
            v::ThemeSet(id);
        }
        return true;
    }
    if (StrEqual(key, "mouse.dblclick"))
    {
        u32 num = 0;
        if (ParseU32(val, static_cast<u32>(StrLen(val)), &num))
        {
            v::WindowSetDoubleClickTicks(num);
        }
        return true;
    }
    if (StrEqual(key, "mouse.sens"))
    {
        u32 num = 0;
        if (ParseU32(val, static_cast<u32>(StrLen(val)), &num) && num <= 0xFF)
        {
            v::WindowSetMouseSensitivity(static_cast<u8>(num));
        }
        return true;
    }
    if (StrEqual(key, "mouse.btnswap"))
    {
        u32 num = 0;
        if (ParseU32(val, static_cast<u32>(StrLen(val)), &num))
        {
            v::WindowSetMouseButtonSwap(num != 0);
        }
        return true;
    }
    if (StrEqual(key, "kbd.rate") || StrEqual(key, "kbd.delay"))
    {
        u32 num = 0;
        if (!ParseU32(val, static_cast<u32>(StrLen(val)), &num))
        {
            return true; // known key, malformed value — ignore
        }
        // Read the current pair, replace just the field this key
        // names, then push both. Avoids depending on which of the
        // two keys the parser sees first.
        u8 rate = apps::settings::KeyboardTypematicRateIdx();
        u8 delay = apps::settings::KeyboardTypematicDelayIdx();
        if (StrEqual(key, "kbd.rate") && num <= 31)
        {
            rate = static_cast<u8>(num);
        }
        else if (StrEqual(key, "kbd.delay") && num <= 3)
        {
            delay = static_cast<u8>(num);
        }
        apps::settings::KeyboardSetTypematicIdx(rate, delay);
        return true;
    }
    if (StrEqual(key, "kbd.layout"))
    {
        drivers::input::KeyboardLayout l;
        if (KeyboardLayoutFromName(val, &l))
        {
            drivers::input::Ps2KeyboardSetLayout(l);
        }
        return true;
    }
    if (StrEqual(key, "sound.cues"))
    {
        u32 num = 0;
        if (ParseU32(val, static_cast<u32>(StrLen(val)), &num))
        {
            v::SoundCueSetEnabled(num != 0);
        }
        return true;
    }
    if (StrEqual(key, "sound.volume"))
    {
        u32 num = 0;
        if (ParseU32(val, static_cast<u32>(StrLen(val)), &num) && num <= 100u)
        {
            subsystems::audio::AudioSetMasterVolume(static_cast<u8>(num));
        }
        return true;
    }
    if (StrEqual(key, "display.brightness"))
    {
        u32 num = 0;
        if (ParseU32(val, static_cast<u32>(StrLen(val)), &num) && num <= 100u)
        {
            g_loaded_brightness = static_cast<u16>(num);
            // Applied now if a backlight is already probed, else at the next
            // successful probe (floored at kBacklightRestoreFloorPct).
            drivers::power::BacklightPersistLoad(static_cast<u8>(num));
        }
        return true;
    }
    if (StrEqual(key, "display.mode"))
    {
        u32 mode_w = 0;
        u32 mode_h = 0;
        if (SessionParseDisplayMode(val, &mode_w, &mode_h))
        {
            // Not applied here: the switch belongs to the compositor thread.
            // Settings keeps it and the ui-ticker applies it once the
            // desktop is up (SettingsDisplayRevertTick).
            apps::settings::SettingsDisplayLoadSavedMode(mode_w, mode_h);
        }
        return true;
    }
    if (StrEqual(key, "sound.muted"))
    {
        u32 num = 0;
        if (ParseU32(val, static_cast<u32>(StrLen(val)), &num))
        {
            subsystems::audio::AudioSetMuted(num != 0);
        }
        return true;
    }
    if (StrEqual(key, "tz.minutes"))
    {
        i32 num = 0;
        if (ParseI32(val, static_cast<u32>(StrLen(val)), &num) && num >= kSessionTzMinutesMin &&
            num <= kSessionTzMinutesMax)
        {
            time::SetTimezoneOffsetMinutes(num);
        }
        return true;
    }
    if (StrEqual(key, "datetime.ntp"))
    {
        u32 num = 0;
        if (ParseU32(val, static_cast<u32>(StrLen(val)), &num))
        {
            apps::settings::DateTimeSetNtpEnabled(num != 0);
        }
        return true;
    }
    if (StrEqual(key, "i18n.locale"))
    {
        // Exact canonical tags only. ParseLocaleTag maps anything it does
        // not know to en-US, so a damaged value would otherwise force an
        // en-US override instead of being ignored.
        for (u32 i = 0; i < i18n::kLocaleCount; ++i)
        {
            if (StrEqual(val, i18n::LocaleTag(static_cast<i18n::LocaleId>(i))))
            {
                // Same call the Settings locale button makes: sets the
                // session locale, re-derives the IME mode, refreshes the
                // bound a11y labels and announces the switch.
                (void)i18n::ApplySettingsLocaleSelection(0u, val, true);
                break;
            }
        }
        return true;
    }
    if (StrEqual(key, "a11y.screen_reader"))
    {
        u32 num = 0;
        if (ParseU32(val, static_cast<u32>(StrLen(val)), &num) && num <= 1u)
        {
            if (num != 0u)
            {
                // Captions need utterances: make sure the queue is on too.
                accessibility::GlobalA11yCompositor().SetScreenReaderEnabled(true);
            }
            i18n::UiSetNarratorOutputEnabled(num != 0u);
        }
        return true;
    }
    if (StrEqual(key, "a11y.speech_rate"))
    {
        u32 num = 0;
        if (ParseU32(val, static_cast<u32>(StrLen(val)), &num) && num >= accessibility::speech::kSpeechRateMinPct &&
            num <= accessibility::speech::kSpeechRateMaxPct)
        {
            accessibility::speech::SpeechSetRate(num);
        }
        return true;
    }
    if (StrEqual(key, "a11y.speech_volume"))
    {
        u32 num = 0;
        if (ParseU32(val, static_cast<u32>(StrLen(val)), &num) && num <= 100u)
        {
            accessibility::speech::SpeechSetVolume(num);
        }
        return true;
    }
    if (StrEqual(key, "a11y.osk"))
    {
        // Show only. Hidden is the boot default, and OskHide drops a
        // framebuffer snapshot, which this path (no CompositorLock) must
        // not do under a running compositor.
        u32 num = 0;
        if (ParseU32(val, static_cast<u32>(StrLen(val)), &num) && num == 1u)
        {
            v::OskShow();
        }
        return true;
    }
    if (StrEqual(key, "a11y.magnifier"))
    {
        u32 num = 0;
        if (ParseU32(val, static_cast<u32>(StrLen(val)), &num) && num == 1u && !v::MagnifierIsActive())
        {
            (void)v::MagnifierToggle();
        }
        return true;
    }
    if (StrEqual(key, "calc.mem"))
    {
        i64 num = 0;
        if (ParseI64(val, static_cast<u32>(StrLen(val)), &num))
        {
            // Tentatively stash the value. The matching memset=1
            // line that follows will lock in the M indicator. If
            // calc.memset never arrives (stripped file), the
            // value sits as a zeroed register from boot defaults
            // — exactly the no-stash state.
            apps::calculator::CalculatorMemoryRestore(num, true);
        }
        return true;
    }
    if (StrEqual(key, "calc.memset"))
    {
        u32 num = 0;
        if (ParseU32(val, static_cast<u32>(StrLen(val)), &num))
        {
            // Honor the explicit clear: memset=0 wipes whatever
            // calc.mem put in place (defensive; keeps the M flag
            // and the value coherent on a partially-written file).
            if (num == 0)
            {
                apps::calculator::CalculatorMemoryRestore(0, false);
            }
        }
        return true;
    }
    if (StrEqual(key, "imageview.last"))
    {
        // A root image is saved as its bare name, one opened from a
        // subdirectory as its full volume path; ImageViewSelectByName
        // resolves the path itself, so the restore reopens that file and
        // not a same-named root file.
        if (SessionImageNameValid(val) || SessionImagePathValid(val))
        {
            apps::imageview::ImageViewSelectByName(val);
        }
        return true;
    }
    // win.<role>.x | win.<role>.y | win.<role>.w | win.<role>.h
    u32 role = 0;
    char axis = 0;
    if (SessionParseWinRoleKey(key, static_cast<u32>(v::ThemeRole::kCount), &role, &axis))
    {
        u32 num = 0;
        if (!ParseU32(val, static_cast<u32>(StrLen(val)), &num))
        {
            return false;
        }
        // Also remembered, in case this payload turns out to carry a kept
        // resolution the screen is not at yet (ApplyPayload decides). The
        // move below then only gives a sane layout for the boot screen.
        if (!HeldWinArmed())
        {
            SessionHeldWinRecord(g_held_win[role], axis, num);
        }
        const v::WindowHandle h = v::ThemeRoleWindow(static_cast<v::ThemeRole>(role));
        if (h == v::kWindowInvalid)
        {
            return true; // known key, just no live window — accept silently
        }
        u32 cx = 0;
        u32 cy = 0;
        if (!v::WindowGetBounds(h, &cx, &cy, nullptr, nullptr))
        {
            return true;
        }
        if (axis == 'x')
        {
            v::WindowMoveTo(h, num, cy);
        }
        else if (axis == 'y')
        {
            v::WindowMoveTo(h, cx, num);
        }
        else if (axis == 'w')
        {
            // WindowResizeTo treats 0 as "leave unchanged" — pass
            // num for the width axis, 0 for height. The matching
            // .h line (if present) lands the height in a follow-up
            // call. WindowResizeTo clamps against the framebuffer
            // so a stale-config height bigger than the screen is
            // a no-op rather than a corruption.
            v::WindowResizeTo(h, num, 0);
        }
        else
        {
            v::WindowResizeTo(h, 0, num);
        }
        return true;
    }
    return false;
}

void HeldWinForget()
{
    __atomic_store_n(&g_held_win_armed, static_cast<u8>(0), __ATOMIC_RELEASE);
    for (SessionHeldWinRect& r : g_held_win)
    {
        r = SessionHeldWinRect{};
    }
}

void ApplyPayload(const char* buf, u64 len)
{
    HeldWinForget();
    SessionForEachLine(buf, len, [](const char* key, const char* val) { (void)ApplyOne(key, val); });
    // `display.mode=` comes after the win.* lines in the file, so only now
    // is it known whether those rectangles were for another screen size.
    if (apps::settings::SettingsDisplaySavedModeRestorePending())
    {
        __atomic_store_n(&g_held_win_armed, static_cast<u8>(1), __ATOMIC_RELEASE);
    }
    else
    {
        HeldWinForget();
    }
}

bool BytewiseEqual(const char* a, u64 la, const char* b, u64 lb)
{
    if (la != lb)
    {
        return false;
    }
    for (u64 i = 0; i < la; ++i)
    {
        if (a[i] != b[i])
        {
            return false;
        }
    }
    return true;
}

bool PayloadHasLine(const char* buf, u64 len, const char* line)
{
    const u64 n = StrLen(line);
    for (u64 i = 0; n != 0 && i + n <= len; ++i)
    {
        if ((i == 0 || buf[i - 1] == '\n') && BytewiseEqual(buf + i, n, line, n))
        {
            return true;
        }
    }
    return false;
}

// Locale / accessibility keys: apply through ApplyOne, read back the live
// state, check the keys are emitted, then put everything back. Needs no disk.
// Holds CompositorLock (OSK / magnifier are compositor state) and the session
// mutex, so neither a compose nor the 1 Hz autosave can observe the temporary
// values and write them to the user's SESSION.CFG.
bool I18nA11yKnobSelfCheck()
{
    namespace v = drivers::video;
    const bool have_task = sched::CurrentTask() != nullptr;
    if (have_task)
    {
        v::CompositorLock();
    }
    bool ok = true;
    {
        SessionGuard guard;
        auto& a11y = accessibility::GlobalA11yCompositor();
        auto& ime = i18n::GlobalImeInputBridge();
        const bool had_override = i18n::HasSessionLocale(0u);
        const i18n::LocaleId saved_loc = i18n::GetSessionLocale(0u);
        const auto saved_ime = ime.GetSessionImeMode(0u);
        const bool saved_sr = i18n::UiNarratorOutputEnabled();
        const bool saved_sr_queue = a11y.IsScreenReaderEnabled();
        const u32 saved_rate = accessibility::speech::SpeechRate();
        const u32 saved_volume = accessibility::speech::SpeechVolume();
        const bool saved_osk = v::OskIsVisible();
        const bool saved_mag = v::MagnifierIsActive();

        // A locale other than the current one, so the apply is observable.
        const bool cur_is_de = saved_loc == i18n::LocaleId::DeDe;
        const i18n::LocaleId want_loc = cur_is_de ? i18n::LocaleId::FrFr : i18n::LocaleId::DeDe;
        const char* want_tag = i18n::LocaleTag(want_loc);

        ok = ok && ApplyOne("i18n.locale", want_tag) && i18n::GetSessionLocale(0u) == want_loc;
        ok = ok && ime.GetSessionImeMode(0u) == i18n::DefaultImeModeForLocale(want_loc);
        // Unknown and non-canonical tags are ignored, not mapped to en-US.
        ok = ok && ApplyOne("i18n.locale", "xx-YY") && i18n::GetSessionLocale(0u) == want_loc;
        ok = ok && ApplyOne("i18n.locale", "") && i18n::GetSessionLocale(0u) == want_loc;

        ok = ok && ApplyOne("a11y.screen_reader", saved_sr ? "0" : "1") && i18n::UiNarratorOutputEnabled() == !saved_sr;
        ok = ok && ApplyOne("a11y.screen_reader", "7") && i18n::UiNarratorOutputEnabled() == !saved_sr;
        // Turning the narrator on also turns the utterance queue on.
        ok = ok && (saved_sr || a11y.IsScreenReaderEnabled());

        // Speech rate and volume: in range is applied, anything else ignored.
        ok = ok && ApplyOne("a11y.speech_rate", "150") && accessibility::speech::SpeechRate() == 150u;
        ok = ok && ApplyOne("a11y.speech_rate", "5000") && accessibility::speech::SpeechRate() == 150u;
        ok = ok && ApplyOne("a11y.speech_volume", "70") && accessibility::speech::SpeechVolume() == 70u;
        ok = ok && ApplyOne("a11y.speech_volume", "101") && accessibility::speech::SpeechVolume() == 70u;

        ok = ok && ApplyOne("a11y.osk", "1") && v::OskIsVisible();
        ok = ok && ApplyOne("a11y.osk", "0") && v::OskIsVisible(); // show only, never hides
        ok = ok && ApplyOne("a11y.magnifier", "1") && v::MagnifierIsActive();

        char buf[kPayloadCap];
        u64 len = 0;
        FormatPayload(buf, kPayloadCap, &len);
        // Below the cap: Append drops what does not fit, so a payload that
        // reached the cap has lost its tail keys.
        ok = ok && (len + 1 < kPayloadCap);
        char want_line[32];
        u64 wl = 0;
        Append(want_line, &wl, sizeof(want_line), "i18n.locale=");
        Append(want_line, &wl, sizeof(want_line), want_tag);
        Append(want_line, &wl, sizeof(want_line), "\n");
        want_line[wl] = '\0';
        ok = ok && PayloadHasLine(buf, len, want_line);
        ok = ok && PayloadHasLine(buf, len, saved_sr ? "a11y.screen_reader=0\n" : "a11y.screen_reader=1\n");
        ok = ok && PayloadHasLine(buf, len, "a11y.speech_rate=150\n");
        ok = ok && PayloadHasLine(buf, len, "a11y.speech_volume=70\n");
        ok = ok && PayloadHasLine(buf, len, "a11y.osk=1\n");
        ok = ok && PayloadHasLine(buf, len, "a11y.magnifier=1\n");

        // Put the live state back.
        if (!saved_mag && v::MagnifierIsActive())
        {
            (void)v::MagnifierToggle();
        }
        if (!saved_osk)
        {
            v::OskHide();
        }
        i18n::UiSetNarratorOutputEnabled(saved_sr);
        accessibility::speech::SpeechSetRate(saved_rate);
        accessibility::speech::SpeechSetVolume(saved_volume);
        a11y.SetScreenReaderEnabled(saved_sr_queue);
        (void)i18n::ApplySettingsLocaleSelection(0u, i18n::LocaleTag(saved_loc), false);
        if (!had_override)
        {
            (void)i18n::ClearSessionLocale(0u);
        }
        (void)ime.SetSessionImeMode(0u, saved_ime);
        // Drop the locale announcements this leg queued; nothing here is
        // news to the user.
        (void)i18n::UiDrainNarrationsToCue(false);
        ok = ok && i18n::GetSessionLocale(0u) == saved_loc && i18n::HasSessionLocale(0u) == had_override &&
             i18n::UiNarratorOutputEnabled() == saved_sr && a11y.IsScreenReaderEnabled() == saved_sr_queue &&
             v::OskIsVisible() == saved_osk && v::MagnifierIsActive() == saved_mag;
    }
    if (have_task)
    {
        v::CompositorUnlock();
    }
    return ok;
}

// True iff the payload FormatPayload builds right now has a line starting
// with `line` (include the trailing "\n" to match a whole line).
bool LivePayloadHasLine(const char* line)
{
    char buf[kPayloadCap];
    u64 len = 0;
    FormatPayload(buf, kPayloadCap, &len);
    return PayloadHasLine(buf, len, line);
}

// `display.mode=WxH`, through the real FormatPayload / ApplyOne and the real
// Settings state: no key while nothing was kept; a listed mode is loaded,
// owed a restore and written back; an unlisted or malformed value changes
// nothing. Needs no disk. CompositorLock keeps the ui-ticker from applying
// the synthetic mode, the session mutex keeps the autosave from writing it,
// and the user's state is put back before either is released.
bool DisplayModeKeySelfCheck()
{
    namespace v = drivers::video;
    namespace st = apps::settings;
    const bool have_task = sched::CurrentTask() != nullptr;
    if (have_task)
    {
        v::CompositorLock();
    }
    const char* failed = nullptr;
    {
        SessionGuard guard;
        st::SavedDisplayMode orig{};
        st::SettingsDisplaySavedModeSnapshot(&orig);
        u32 w = 0;
        u32 h = 0;

        st::SettingsDisplaySavedModePut(st::SavedDisplayMode{});
        if (LivePayloadHasLine("display.mode="))
        {
            failed = "display.mode written although no resolution was kept";
        }
        if (failed == nullptr && (!ApplyOne("display.mode", "1440x900") || !st::SettingsDisplaySavedMode(&w, &h) ||
                                  w != 1440 || h != 900 || !st::SettingsDisplaySavedModeRestorePending()))
        {
            failed = "display.mode=1440x900 was not loaded as the saved resolution";
        }
        if (failed == nullptr && !LivePayloadHasLine("display.mode=1440x900\n"))
        {
            failed = "the saved resolution is not written as display.mode=WxH";
        }
        if (failed == nullptr)
        {
            st::SettingsDisplaySavedModePut(st::SavedDisplayMode{});
            (void)ApplyOne("display.mode", "1280x1024"); // well-formed, not in the mode list
            (void)ApplyOne("display.mode", "1440x");
            (void)ApplyOne("display.mode", "");
            if (st::SettingsDisplaySavedMode(&w, &h) || LivePayloadHasLine("display.mode="))
            {
                failed = "an unlisted or malformed display.mode was kept";
            }
        }
        st::SettingsDisplaySavedModePut(orig);
    }
    if (have_task)
    {
        v::CompositorUnlock();
    }
    if (failed != nullptr)
    {
        KLOG_WARN("session", "self-test: display.mode sub-check FAILED");
        KLOG_WARN("session", failed);
    }
    return failed == nullptr;
}

// Window rectangles and a saved resolution that is still to be restored.
// SESSION.CFG's win.* lines were saved on the kept (larger) screen, but at
// boot the windows are laid out on the boot screen, clamped to it. Until the
// kept resolution is live the file's rectangles must stay what gets written:
// a save in between must not replace them with the clamped ones. Needs no
// disk; locks and clean-up as DisplayModeKeySelfCheck.
bool HeldWindowRectsSelfCheck()
{
    namespace v = drivers::video;
    namespace st = apps::settings;
    const bool have_task = sched::CurrentTask() != nullptr;
    if (have_task)
    {
        v::CompositorLock();
    }
    const char* failed = nullptr;
    {
        SessionGuard guard;
        u32 role = 0;
        v::WindowHandle win = v::kWindowInvalid;
        u32 ox = 0;
        u32 oy = 0;
        for (; role < static_cast<u32>(v::ThemeRole::kCount); ++role)
        {
            win = v::ThemeRoleWindow(static_cast<v::ThemeRole>(role));
            if (win != v::kWindowInvalid && v::WindowGetBounds(win, &ox, &oy, nullptr, nullptr))
            {
                break;
            }
            win = v::kWindowInvalid;
        }
        if (win == v::kWindowInvalid)
        {
            failed = "no role window to test with";
        }
        else
        {
            st::SavedDisplayMode orig{};
            st::SettingsDisplaySavedModeSnapshot(&orig);
            st::SettingsDisplaySavedModePut(st::SavedDisplayMode{});

            char x_line[32];
            char y_line[32];
            u64 xl = 0;
            u64 yl = 0;
            Append(x_line, &xl, sizeof(x_line), "win.");
            AppendU32(x_line, &xl, sizeof(x_line), role);
            Append(x_line, &xl, sizeof(x_line), ".x=60\n");
            x_line[xl] = '\0';
            Append(y_line, &yl, sizeof(y_line), "win.");
            AppendU32(y_line, &yl, sizeof(y_line), role);
            Append(y_line, &yl, sizeof(y_line), ".y=70\n");
            y_line[yl] = '\0';
            char synth[96];
            u64 sl = 0;
            Append(synth, &sl, sizeof(synth), x_line);
            Append(synth, &sl, sizeof(synth), y_line);
            Append(synth, &sl, sizeof(synth), "display.mode=1920x1080\n");
            ApplyPayload(synth, sl);
            if (!st::SettingsDisplaySavedModeRestorePending())
            {
                failed = "fixture: the saved resolution is not pending";
            }
            // What the boot screen does to a rectangle saved for a larger
            // one: it ends up somewhere else.
            v::WindowMoveTo(win, 20, 30);
            if (failed == nullptr && (!LivePayloadHasLine(x_line) || !LivePayloadHasLine(y_line)))
            {
                failed = "a save before the kept resolution is live replaced the saved window position";
            }
            // Still pending: nothing is applied yet.
            SessionRestoreApplyHeldWindows();
            u32 nx = 0;
            u32 ny = 0;
            if (failed == nullptr && (!v::WindowGetBounds(win, &nx, &ny, nullptr, nullptr) || nx != 20 || ny != 30))
            {
                failed = "held window position applied while the kept resolution was still pending";
            }
            // The switch happened (or was given up): the saved position
            // goes on the screen, and saves follow the live window again.
            st::SavedDisplayMode settled{};
            st::SettingsDisplaySavedModeSnapshot(&settled);
            settled.restore_tries = 0;
            st::SettingsDisplaySavedModePut(settled);
            SessionRestoreApplyHeldWindows();
            if (failed == nullptr && (!v::WindowGetBounds(win, &nx, &ny, nullptr, nullptr) || nx != 60 || ny != 70))
            {
                failed = "held window position not applied once the kept resolution settled";
            }
            v::WindowMoveTo(win, 20, 30);
            if (failed == nullptr && (LivePayloadHasLine(x_line) || LivePayloadHasLine(y_line)))
            {
                failed = "saves still write the held window position after it was applied";
            }

            HeldWinForget();
            st::SettingsDisplaySavedModePut(orig);
            v::WindowMoveTo(win, ox, oy);
        }
    }
    if (have_task)
    {
        v::CompositorUnlock();
    }
    if (failed != nullptr)
    {
        KLOG_WARN("session", "self-test: held window rectangles sub-check FAILED");
        KLOG_WARN("session", failed);
    }
    return failed == nullptr;
}

void ApplySavedSession()
{
    SessionGuard guard;
    namespace fat = fs::fat32;
    const fat::Volume* vol = fat::Fat32Volume(0);
    if (vol == nullptr)
    {
        return;
    }
    char buf[kPayloadCap];
    i64 n = -1;
    bool from_staging = false;
    const auto read_candidate = [&](const char* path) -> bool
    {
        fat::DirEntry entry;
        if (!fat::Fat32LookupPath(vol, path, &entry) || (entry.attributes & 0x10) != 0 || entry.size_bytes == 0 ||
            entry.size_bytes > kPayloadCap)
            return false;
        n = fat::Fat32ReadAt(vol, &entry, 0, buf, entry.size_bytes);
        return n == static_cast<i64>(entry.size_bytes);
    };

    // The final name remains authoritative while it exists: both names means
    // the save stopped before crossing the delete-old commit boundary (or only
    // staging cleanup failed). The staging name becomes the recovery source
    // only when the final name is absent.
    if (read_candidate(kCfgPath))
    {
        fat::DirEntry stale_staging;
        if (fat::Fat32LookupPath(vol, kStagingPath, &stale_staging) && !fat::Fat32DeleteAtPath(vol, kStagingPath))
        {
            KLOG_WARN("session", "SESSION.TMP stale cleanup deferred");
        }
    }
    else if (read_candidate(kStagingPath))
    {
        from_staging = true;
    }
    else
    {
        return; // first boot, or neither candidate is a complete payload
    }

    ApplyPayload(buf, static_cast<u64>(n));
    // Seed g_last_payload with what was just applied so the
    // first autosave doesn't write a no-op file.
    for (i64 i = 0; i < n; ++i)
    {
        g_last_payload[i] = buf[i];
    }
    g_last_len = static_cast<u64>(n);
    if (from_staging)
    {
        const fat::Fat32ReplaceStatus recovered =
            fat::Fat32ReplaceAtPathPreservingOld(vol, kCfgPath, kStagingPath, buf, static_cast<u64>(n));
        if (recovered == fat::Fat32ReplaceStatus::Committed ||
            recovered == fat::Fat32ReplaceStatus::CommittedStagingRetained)
        {
            KLOG_INFO("session", "applied and promoted SESSION.TMP recovery");
        }
        else
        {
            KLOG_WARN("session", "applied SESSION.TMP; promotion deferred");
        }
    }
    else
    {
        KLOG_INFO("session", "applied SESSION.CFG");
    }
}

} // namespace

void SessionRestoreApply()
{
    namespace v = drivers::video;
    const v::ThemeId boot_theme = v::ThemeCurrentId();
    ApplySavedSession();
    if (v::ThemeCurrentId() == boot_theme)
    {
        return;
    }
    // ThemeSet only switches the id. The taskbar, menus, window frames and
    // buttons keep the colours BootBringupDesktop published for the boot theme
    // until they are published again.
    // Then one frame, drawn as the shell's ApplyThemeAndRepaint draws it. The
    // boot theme's desktop is already on screen and the publish repaints only
    // the pointer, so without the frame the two themes stay mixed until the
    // ui-ticker's first compose, more than a second later. While the sign-in
    // gate is up DesktopCompose repaints its card instead of the desktop.
    // Under CompositorLock because the firewall toast worker and a peexec=
    // process can already run, and only after ApplySavedSession has dropped
    // the session mutex: the self-checks above take the two locks in the
    // opposite order.
    // Not in ApplyOne: the self-test feeds it a theme and only sets the id back.
    v::CompositorLock();
    v::ThemeApplyToAll();
    if (v::GetDisplayMode() == v::DisplayMode::Tty)
    {
        v::DesktopCompose(0x00000000, nullptr);
    }
    else
    {
        v::CursorHide();
        v::DesktopCompose(v::ThemeCurrent().desktop_bg, nullptr);
        v::CursorShow();
    }
    v::CompositorUnlock();
}

void SessionRestoreApplyHeldWindows()
{
    namespace v = drivers::video;
    if (!HeldWinArmed() || apps::settings::SettingsDisplaySavedModeRestorePending())
    {
        return;
    }
    for (u32 role = 0; role < kHeldWinRoles; ++role)
    {
        const SessionHeldWinRect& r = g_held_win[role];
        const v::WindowHandle h = v::ThemeRoleWindow(static_cast<v::ThemeRole>(role));
        if (r.have == 0 || h == v::kWindowInvalid)
        {
            continue;
        }
        // Size first: the move clamps with the size the window then has.
        // WindowResizeTo reads 0 as "leave this axis".
        if ((r.have & (kSessionHeldW | kSessionHeldH)) != 0)
        {
            v::WindowResizeTo(h, (r.have & kSessionHeldW) != 0 ? r.w : 0u, (r.have & kSessionHeldH) != 0 ? r.h : 0u);
        }
        u32 x = 0;
        u32 y = 0;
        if ((r.have & (kSessionHeldX | kSessionHeldY)) != 0 && v::WindowGetBounds(h, &x, &y, nullptr, nullptr))
        {
            SessionHeldWinOverlay(r, &x, &y, nullptr, nullptr);
            v::WindowMoveTo(h, x, y);
        }
    }
    // Disarm only: the table is left as it is, because a saver may be in
    // the middle of reading it. From here on saves write the live rects.
    __atomic_store_n(&g_held_win_armed, static_cast<u8>(0), __ATOMIC_RELEASE);
    KLOG_INFO("session", "window layout restored for the kept resolution");
}

void SessionRestoreSave()
{
    SessionGuard guard;
    namespace fat = fs::fat32;
    const fat::Volume* vol = fat::Fat32Volume(0);
    if (vol == nullptr)
    {
        return;
    }
    // A resolution on trial has moved the windows for a screen the user has
    // not confirmed. The save still happens: it carries the theme and every
    // setting, and the last one runs at power-off. FormatPayload writes each
    // window where it was before the trial. It reads the windows and that
    // hold without the compositor lock, so a trial that begins or ends
    // meanwhile could leave a payload with both layouts in it: format again.
    char buf[kPayloadCap];
    u64 len = 0;
    for (u32 attempt = 0; attempt < 3u; ++attempt)
    {
        const u32 epoch = drivers::video::DesktopLayoutHoldEpoch();
        FormatPayload(buf, kPayloadCap, &len);
        if ((epoch & 1u) == 0 && epoch == drivers::video::DesktopLayoutHoldEpoch())
        {
            break;
        }
        len = 0; // a mixed payload is never written
    }
    if (len == 0)
    {
        return;
    }
    if (BytewiseEqual(buf, len, g_last_payload, g_last_len))
    {
        // Unchanged; skip the FAT32 write. Nothing is left to save, so a
        // streak of refused saves ends here too: the change that failed was
        // taken back, and the next refusal is a new one.
        g_save_failure_said = 0;
        return;
    }
    const fat::Fat32ReplaceStatus replace = fat::Fat32ReplaceAtPathPreservingOld(vol, kCfgPath, kStagingPath, buf, len);
    if (replace != fat::Fat32ReplaceStatus::Committed && replace != fat::Fat32ReplaceStatus::CommittedStagingRetained)
    {
        // The autosave comes back every second. A save that keeps failing
        // the same way (Safe Mode refuses every write) says so once.
        const u8 failure = static_cast<u8>(1u + static_cast<u32>(replace));
        if (failure == g_save_failure_said)
        {
            return;
        }
        g_save_failure_said = failure;
        if (replace == fat::Fat32ReplaceStatus::OldPreserved)
            KLOG_WARN("session", "SESSION.CFG save not staged; existing config preserved");
        else if (replace == fat::Fat32ReplaceStatus::RecoveryStaged)
            KLOG_WARN("session", "SESSION.CFG commit failed; SESSION.TMP recovery retained");
        else
            KLOG_WARN("session", "SESSION.CFG replacement rejected");
        return;
    }
    g_save_failure_said = 0;
    if (replace == fat::Fat32ReplaceStatus::CommittedStagingRetained)
        KLOG_WARN("session", "SESSION.CFG committed; SESSION.TMP cleanup deferred");
    for (u64 i = 0; i < len; ++i)
    {
        g_last_payload[i] = buf[i];
    }
    g_last_len = len;
}

void SessionRestoreSelfTest()
{
    namespace fat = fs::fat32;
    namespace v = drivers::video;
    using arch::SerialWrite;
    SerialWrite("[session-selftest] enter\n");
    // Locale / accessibility keys first: this leg needs no disk, so it
    // must not sit behind the no-volume SKIP below.
    if (I18nA11yKnobSelfCheck())
    {
        SerialWrite("[session] a11y/locale self-test OK (locale + reader + osk + magnifier round-trip)\n");
    }
    else
    {
        SerialWrite("[session] a11y/locale self-test FAILED\n");
        KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, 0x08u);
    }
    if (DisplayModeKeySelfCheck())
    {
        SerialWrite("[session] display.mode self-test OK (absent / load / write / unlisted dropped)\n");
    }
    else
    {
        SerialWrite("[session] display.mode self-test FAILED\n");
        KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, 0x10u);
    }
    if (HeldWindowRectsSelfCheck())
    {
        SerialWrite("[session] held window rectangles self-test OK\n");
    }
    else
    {
        SerialWrite("[session] held window rectangles self-test FAILED\n");
        KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, 0x20u);
    }
    const fat::Volume* vol = fat::Fat32Volume(0);
    if (vol == nullptr)
    {
        SerialWrite("[session] self-test SKIP: no FAT32 volume\n");
        return;
    }
    SerialWrite("[session-selftest] vol acquired\n");
    // Round-trip a synthetic payload through ApplyPayload +
    // FormatPayload without touching the on-disk SESSION.CFG.
    // We don't want this self-test to clobber the user's saved
    // session state, so we operate purely in memory.
    // Pick a synthetic theme name that's actually registered. The
    // round-trip needs to switch *to* a different theme than the
    // current default (Classic), so we pick "amber" — known
    // registered, distinct from Classic.
    constexpr const char* kSynthTheme = "amber";
    char synth[256];
    u64 spos = 0;
    Append(synth, &spos, sizeof(synth), "theme=");
    Append(synth, &spos, sizeof(synth), kSynthTheme);
    Append(synth, &spos, sizeof(synth), "\nwin.0.x=42\nwin.0.y=84\nwin.0.w=320\nwin.0.h=240\n");
    // Synthetic system-knob block. Each of these values is
    // distinguishable from the boot defaults so a sub-check that
    // fails to apply leaves an observable gap.
    Append(synth, &spos, sizeof(synth),
           "mouse.dblclick=77\nmouse.sens=200\nmouse.btnswap=1\n"
           "kbd.rate=7\nkbd.delay=2\n"
           "sound.cues=0\n"
           "tz.minutes=-330\n"
           "datetime.ntp=1\n"
           "calc.mem=-12345\ncalc.memset=1\n");
    SerialWrite("[session-selftest] payload assembled\n");
    const v::ThemeId orig_theme = v::ThemeCurrentId();
    u32 ox = 0;
    u32 oy = 0;
    u32 ow = 0;
    u32 oh = 0;
    const v::WindowHandle calc = v::ThemeRoleWindow(v::ThemeRole::Calculator);
    const bool have_calc = (calc != v::kWindowInvalid) && v::WindowGetBounds(calc, &ox, &oy, &ow, &oh);
    SerialWrite("[session-selftest] orig snapshot done\n");

    // Snapshot the live system-knob state so we can restore it
    // after the round-trip — this self-test must not perturb
    // what the user / boot defaults left behind.
    const u32 orig_dblclick = v::WindowDoubleClickTicks();
    const u8 orig_sens = v::WindowMouseSensitivity();
    const bool orig_btnswap = v::WindowMouseButtonSwap();
    const u8 orig_kbd_rate = apps::settings::KeyboardTypematicRateIdx();
    const u8 orig_kbd_delay = apps::settings::KeyboardTypematicDelayIdx();
    const bool orig_sound = v::SoundCueIsEnabled();
    const i32 orig_tz = time::TimezoneOffsetMinutes();
    const bool orig_ntp = apps::settings::DateTimeNtpEnabled();
    const i64 orig_mem = apps::calculator::CalculatorMemoryValue();
    const bool orig_memset = apps::calculator::CalculatorMemorySet();

    SerialWrite("[session-selftest] calling ApplyPayload\n");
    ApplyPayload(synth, spos);
    SerialWrite("[session-selftest] ApplyPayload returned\n");

    bool ok = true;
    v::ThemeId got;
    const bool theme_known = v::ThemeIdFromName(kSynthTheme, &got);
    const bool theme_applied = theme_known && (v::ThemeCurrentId() == got);
    if (!theme_applied)
    {
        ok = false;
        // Sub-check failure detail. WARN so it always surfaces in any
        // sensible klog level, but routed through klog (not raw serial)
        // so it respects loglevel demotion in production builds.
        KLOG_WARN("session", "self-test: theme sub-check FAILED");
        KLOG_DEBUG_S("session", "  theme known", "want", kSynthTheme);
        KLOG_DEBUG_S("session", "  theme current", "current", v::ThemeIdName(v::ThemeCurrentId()));
        KLOG_DEBUG_V("session", "  theme known flag", theme_known ? 1u : 0u);
    }
    bool win_ok = true;
    u32 nx_dbg = 0;
    u32 ny_dbg = 0;
    u32 nw_dbg = 0;
    u32 nh_dbg = 0;
    bool got_bounds = false;
    if (have_calc)
    {
        got_bounds = v::WindowGetBounds(calc, &nx_dbg, &ny_dbg, &nw_dbg, &nh_dbg);
        if (!got_bounds || nx_dbg != 42 || ny_dbg != 84 || nw_dbg != 320 || nh_dbg != 240)
        {
            ok = false;
            win_ok = false;
        }
        // Restore the original calc geometry — both position
        // and size, so the test leaves no observable drift.
        v::WindowMoveTo(calc, ox, oy);
        v::WindowResizeTo(calc, ow, oh);
    }
    if (!win_ok)
    {
        KLOG_WARN("session", "self-test: window-geometry sub-check FAILED");
        KLOG_DEBUG_V("session", "  have_calc", have_calc ? 1u : 0u);
        KLOG_DEBUG_V("session", "  got_bounds", got_bounds ? 1u : 0u);
        KLOG_DEBUG_V("session", "  observed nx", nx_dbg);
        KLOG_DEBUG_V("session", "  observed ny", ny_dbg);
        KLOG_DEBUG_V("session", "  observed nw", nw_dbg);
        KLOG_DEBUG_V("session", "  observed nh", nh_dbg);
    }

    // System-knob round-trip checks. Each compares the live value
    // against the synthetic line above. A failure points to a
    // missing handler in ApplyOne or a parser regression.
    bool knob_ok = true;
    const u32 got_dblclick = v::WindowDoubleClickTicks();
    if (got_dblclick != 77)
    {
        knob_ok = false;
        KLOG_DEBUG_V("session", "  dblclick mismatch", got_dblclick);
    }
    const u32 got_sens = v::WindowMouseSensitivity();
    if (got_sens != 200)
    {
        knob_ok = false;
        KLOG_DEBUG_V("session", "  mouse sens mismatch", got_sens);
    }
    if (!v::WindowMouseButtonSwap())
    {
        knob_ok = false;
        KLOG_WARN("session", "  mouse.btnswap=1 line did not enable button swap");
    }
    const u8 got_kbd_rate = apps::settings::KeyboardTypematicRateIdx();
    const u8 got_kbd_delay = apps::settings::KeyboardTypematicDelayIdx();
    if (got_kbd_rate != 7 || got_kbd_delay != 2)
    {
        knob_ok = false;
        KLOG_DEBUG_V("session", "  kbd rate idx mismatch", got_kbd_rate);
        KLOG_DEBUG_V("session", "  kbd delay idx mismatch", got_kbd_delay);
    }
    if (v::SoundCueIsEnabled())
    {
        knob_ok = false;
        KLOG_WARN("session", "  sound.cues=0 line did not disable cues");
    }
    const i32 got_tz = time::TimezoneOffsetMinutes();
    if (got_tz != -330)
    {
        knob_ok = false;
        KLOG_DEBUG_V("session", "  tz.minutes mismatch (expected -330)", static_cast<u32>(got_tz));
    }
    if (!apps::settings::DateTimeNtpEnabled())
    {
        knob_ok = false;
        KLOG_WARN("session", "  datetime.ntp=1 line did not enable NTP flag");
    }
    const i64 got_mem = apps::calculator::CalculatorMemoryValue();
    const bool got_memset = apps::calculator::CalculatorMemorySet();
    if (got_mem != -12345 || !got_memset)
    {
        knob_ok = false;
        KLOG_WARN("session", "  calc.mem / calc.memset round-trip mismatch");
    }
    if (!knob_ok)
    {
        ok = false;
        KLOG_WARN("session", "self-test: system-knob sub-check FAILED");
    }

    // Restore the original system-knob state so this test leaves
    // no observable side effects.
    v::WindowSetDoubleClickTicks(orig_dblclick);
    v::WindowSetMouseSensitivity(orig_sens);
    v::WindowSetMouseButtonSwap(orig_btnswap);
    apps::settings::KeyboardSetTypematicIdx(orig_kbd_rate, orig_kbd_delay);
    v::SoundCueSetEnabled(orig_sound);
    time::SetTimezoneOffsetMinutes(orig_tz);
    apps::settings::DateTimeSetNtpEnabled(orig_ntp);
    apps::calculator::CalculatorMemoryRestore(orig_mem, orig_memset);

    // Restore original theme.
    v::ThemeSet(orig_theme);

    if (ok)
    {
        SerialWrite("[session] self-test OK (theme + window xy/wh + knob round-trip)\n");
    }
    else
    {
        SerialWrite("[session] self-test FAILED (see preceding sub-check log)\n");
        // Fire the GDB-attachable probe so a debugger session catches
        // the exact frame where the regression first surfaces. Encoded
        // value packs the three sub-check flags so the probe row tells
        // an at-a-glance reader which leg failed without re-greping.
        const u64 fail_value = (theme_applied ? 0u : 0x01u) | (win_ok ? 0u : 0x02u) | (knob_ok ? 0u : 0x04u);
        KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, fail_value);
    }
}

} // namespace duetos::core
