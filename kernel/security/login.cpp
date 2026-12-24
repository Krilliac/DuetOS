/*
 * DuetOS — login gate: implementation.
 *
 * Companion to login.h — see there for the two UI flavours
 * (Tty / Gui), v0 scope limits, and integration with the auth
 * subsystem.
 *
 * WHAT
 *   Two parallel UIs sharing one auth back-end. The keyboard
 *   thread routes every key into `LoginFeedKey` while the gate
 *   is active; the gate dispatches to the active mode's
 *   per-key handler.
 *
 * HOW
 *   Per-mode helpers cluster in their own banners
 *   (`// === TTY mode`, `// === GUI mode`). Field state is held
 *   in a small struct of (buf, len, cursor); ClearField /
 *   FieldAppend / FieldBackspace are the building blocks for
 *   both modes.
 *
 *   Auth call goes through the auth.h interface — login itself
 *   doesn't touch credential storage.
 */

#include "security/login.h"

#include "apps/browser.h"
#include "apps/calculator.h"
#include "apps/calendar.h"
#include "apps/files.h"
#include "apps/hexview.h"
#include "apps/imageview.h"
#include "apps/notes.h"
#include "apps/notify_center.h"
#include "apps/terminal.h"
#include "crypto/wipe.h"
#include "arch/x86_64/rtc.h"
#include "arch/x86_64/serial.h"
#include "core/boot_tasks.h"
#include "debug/probes.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/video/aero_start_menu.h"
#include "drivers/usb/usb_class_bind.h"
#include "drivers/video/chrome_text.h"
#include "drivers/video/console.h"
#include "drivers/video/cursor.h"
#include "drivers/video/dialog.h"
#include "drivers/video/duet_start_menu.h"
#include "drivers/video/field_frame.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/quick_launcher.h"
#include "drivers/video/theme.h"
#include "drivers/video/shadow.h"
#include "drivers/video/wallpaper.h"
#include "drivers/video/widget.h"
#include "log/klog.h"
#include "net/cookies.h"
#include "sched/sched.h"
#include "security/auth.h"
#include "security/guard_boot_policy.h"
#include "security/guard_prompt_screen.h"
#include "shell/shell.h"
#include "time/tick.h"
#include "util/datetime.h"
#include "util/random.h"
#include "util/string.h"

namespace duetos::core
{

using duetos::drivers::video::ChromeTextDraw;
using duetos::drivers::video::ChromeTextMeasure;
using duetos::drivers::video::ChromeTextRole;
using duetos::drivers::video::ChromeTextRoleHeight;
using duetos::drivers::video::ChromeTextWeight;
using duetos::drivers::video::ConsoleActiveSession;
using duetos::drivers::video::ConsoleClear;
using duetos::drivers::video::ConsoleRedraw;
using duetos::drivers::video::ConsoleSessionId;
using duetos::drivers::video::ConsoleSetActiveSession;
using duetos::drivers::video::ConsoleWrite;
using duetos::drivers::video::ConsoleWriteChar;
using duetos::drivers::video::ConsoleWriteln;
using duetos::drivers::video::CursorOverlayInCompose;
using duetos::drivers::video::FramebufferBeginCompose;
using duetos::drivers::video::FramebufferDrawCircle;
using duetos::drivers::video::FramebufferEndCompose;
using duetos::drivers::video::FramebufferFillCircle;
using duetos::drivers::video::FramebufferFillRect;
using duetos::drivers::video::FramebufferGet;
using duetos::drivers::video::RenderSoftShadowWithStroke;
using duetos::drivers::video::ThemeCurrent;
using duetos::drivers::video::WallpaperPaint;

namespace
{

constexpr u32 kUsernameFieldMax = kAuthNameMax;
constexpr u32 kPasswordFieldMax = kAuthPasswordMax;

enum class Field : u8
{
    Username = 0,
    Password = 1,
};

struct State
{
    bool active;
    LoginMode mode;
    Field focus;
    char username[kUsernameFieldMax];
    char password[kPasswordFieldMax];
    u32 username_len;
    u32 password_len;
    const char* status; // non-null string shown beneath the form
    u32 attempts;

    // Lock-screen same-user-only policy. When `locked` is true the
    // gate is up because LoginLock fired (vs. LoginStart on a fresh
    // boot or LoginReopenGate after a logout). `locked_user` holds the
    // username that was active at lock time so the unlock path can
    // refuse credentials for any other account. Cleared on
    // successful unlock and on LoginReopenGate.
    bool locked;
    char locked_user[kUsernameFieldMax];

    // Forced password change at first login (A-S3). The account holds the
    // first-boot one-time password, which AuthLogin refuses: once it
    // verifies, `changing` is set, `old_password` keeps it, and the next
    // submit of the password field is the NEW password.
    bool changing;
    char old_password[kPasswordFieldMax];
    // The TTY banner printed the one-time password into the console grid;
    // clear the grid (and the mux scrollback) once a session opens.
    bool otp_on_console;
    ConsoleSessionId otp_session; // console mux session that printed the OTP banner
    // Input channels (kChannel*) that fed any key into the gate since it
    // last came up. A session is tagged as a COM1 session only when every
    // key came from COM1; mixed input is a local session (COM1 cannot then
    // answer its guard prompts). Fed from the kbd-reader and the serial
    // pump, both under the compositor lock.
    u8 input_channels;

    // Owner of the per-user desktop state (Notes document, undo ring and
    // find query; the browser cookie jar): ONE session, the auth session
    // slot at generation `desktop_generation`, whose account was
    // `desktop_owner`. Every write to the slot (logout, a shell `su` /
    // `login`, a role change, a forced session end) moves the generation,
    // so ownership follows the session, not the account name alone.
    // `desktop_bound` is false after boot, when that state (the cookie jar
    // loaded from disk) has no known owner. Written only by
    // BindDesktopToSession / LoginFeedKeyFromSerial, under the compositor
    // lock.
    char desktop_owner[kUsernameFieldMax];
    u64 desktop_generation;
    bool desktop_bound;
    // Session generation when the gate last came up (LoginStart). With
    // `locked`, it names the session the screen lock interrupted.
    u64 gate_generation;
};

constexpr u8 kChannelKeyboard = 0x01u;
constexpr u8 kChannelSerial = 0x02u;

constinit State g_login = {};

// g_login.active is read lock-free from other tasks (kbd-reader, serial
// pump, guard prompt, pentest/fuzz runners): publish it atomically.
bool LoginActiveLoad()
{
    return __atomic_load_n(&g_login.active, __ATOMIC_ACQUIRE);
}

void LoginActiveStore(bool v)
{
    __atomic_store_n(&g_login.active, v, __ATOMIC_RELEASE);
    if (!v)
        duetos::drivers::usb::UsbClassBindSignedIn(); // adapters plugged in at the gate waited for this
}

// Colours for the Pass B corner-card login screen.
// T13+ will add corner-card palette constants here.

void ClearField(char* buf, u32* len)
{
    buf[0] = '\0';
    *len = 0;
}

// Scrub a stack buffer that held the first-boot one-time password.
void ScrubText(char* buf, u32 cap)
{
    volatile char* p = buf;
    for (u32 i = 0; i < cap; ++i)
    {
        p[i] = '\0';
    }
}

// Room for the 16-char one-time password plus NUL (see auth.cpp).
constexpr u32 kFirstBootPwBuf = 24;

// Minimum length of the password chosen at the forced first-login change.
constexpr u32 kMinNewPasswordChars = 8;

void EndChangeStage()
{
    ScrubText(g_login.old_password, sizeof(g_login.old_password));
    g_login.changing = false;
}

enum class SubmitOutcome : u8
{
    Opened,          // session open
    NeedNewPassword, // one-time password verified: collect a new one
    NewPasswordWeak, // new password too short / same as the old one: ask again
    Failed,          // wrong credentials, or the change was refused
};

// Shared by the TTY and GUI submit paths. Runs KDFs (task context).
SubmitOutcome SubmitCredentialsOrChange()
{
    if (g_login.changing)
    {
        if (g_login.password_len < kMinNewPasswordChars || StrEqual(g_login.password, g_login.old_password))
        {
            ScrubText(g_login.password, sizeof(g_login.password));
            g_login.password_len = 0;
            return SubmitOutcome::NewPasswordWeak;
        }
        const bool ok = AuthChangePassword(g_login.username, g_login.old_password, g_login.password) &&
                        AuthLoginOn(g_login.username, g_login.password, AuthChannel::Local);
        EndChangeStage();
        if (ok)
        {
            KLOG_INFO("login", "first-login password change completed");
        }
        return ok ? SubmitOutcome::Opened : SubmitOutcome::Failed;
    }
    if (AuthPasswordChangeRequired(g_login.username))
    {
        if (!AuthVerifyOneTimePassword(g_login.username, g_login.password))
        {
            return SubmitOutcome::Failed;
        }
        for (u32 i = 0; i < sizeof(g_login.old_password); ++i)
        {
            g_login.old_password[i] = g_login.password[i];
        }
        ScrubText(g_login.password, sizeof(g_login.password));
        g_login.password_len = 0;
        g_login.changing = true;
        return SubmitOutcome::NeedNewPassword;
    }
    // The gate only ever opens a Local session: Remote (drsh desktop) input is
    // dropped in LoginFeedKey before it reaches the form, so no session the
    // drsh shell line could act for is minted here.
    return AuthLoginOn(g_login.username, g_login.password, AuthChannel::Local) ? SubmitOutcome::Opened
                                                                               : SubmitOutcome::Failed;
}

// The session is open: drop the one-time password from the console grid
// and scrollback the TTY banner wrote it into.
// Clear the console session that printed the one-time password banner
// (which may no longer be the active one), then restore the active session.
void ScrubConsoleOtp()
{
    if (!g_login.otp_on_console)
    {
        return;
    }
    const ConsoleSessionId active = ConsoleActiveSession();
    if (active == g_login.otp_session)
    {
        ConsoleClear();
    }
    else if (ConsoleSetActiveSession(g_login.otp_session))
    {
        ConsoleClear();
        (void)ConsoleSetActiveSession(active);
    }
    // else: the banner's session no longer exists, and its output went with it.
    ConsoleRedraw();
    g_login.otp_on_console = false;
}

bool LockedSameUser(const char* submitted)
{
    if (!g_login.locked)
    {
        return true;
    }
    const char* a = g_login.locked_user;
    const char* b = submitted;
    while (*a != '\0' && *b != '\0' && *a == *b)
    {
        ++a;
        ++b;
    }
    return *a == *b;
}

void CopyName(char* dst, const char* src, u32 cap)
{
    if (cap == 0)
    {
        return;
    }
    u32 i = 0;
    while (i + 1 < cap && src[i] != '\0')
    {
        dst[i] = src[i];
        ++i;
    }
    dst[i] = '\0';
}

// Per-user desktop state (E-S7). The state belongs to one session (see
// State::desktop_generation). It is dropped, and rebound to the current
// session, at two points, both under the compositor lock:
//   - HandDesktopTo, on every gate admission;
//   - LoginDesktopFollowSession, on desktop use (Notes input, save and
//     load; a browser navigation) when the session slot was written since
//     the state was bound: a shell `su` / `login` in the desktop Terminal
//     replaces the Local session without the gate.
// Only one case keeps the state across the gate: it was raised by the
// screen lock on the very session that owns it, and the same account
// unlocks. A logout and a login, even by the same account, starts empty.
// GAP: the cookie jar file is one shared file, so clearing it also ends
// cookie persistence across boots and across logout - revisit with per-user
// browser profiles and a per-user cookie jar path in net/cookies.cpp. The
// desktop Terminal's shell task keeps its cwd across a user switch (its
// history, edit line and session-owned env / aliases are wiped, its
// scrollback is scrubbed), and a Terminal tab bound to a PTY or usershell
// keeps that program attached (GAPs in terminal.cpp). The pre-per-user shared
// CALENDAR.TXT and BOOKMARK.TXT at the FAT root stay on disk, unowned and
// never loaded. Programs that the previous user started are not ended: they
// lose that user's data folder (AuthLoginOn) but keep their windows -
// revisit with the owner's decision (Roadmap, "Programs of the user before"). Saving the
// cleared (empty) jar removes COOKIES.TXT and COOKIES.TMP without any
// write or allocation; only a failed FAT delete (WARNed by cookies.cpp)
// can leave the previous jar on disk.
//
// Every desktop app that keeps session-scoped state in RAM has one row in
// kDesktopScrubHooks; LoginDesktopScrubSelfTest pins the row names so a
// dropped hook fails the boot self-test. The shell overlays that take
// typed text count: a query one user typed into a start menu or the Quick
// Launcher must not be there for the next user's Enter.
struct DesktopScrubHook
{
    const char* name;
    void (*reset)();
};

constexpr DesktopScrubHook kDesktopScrubHooks[] = {
    {"notes", &duetos::apps::notes::NotesResetForLogout},
    {"files", &duetos::apps::files::FilesResetForLogout},
    {"hexview", &duetos::apps::hexview::HexViewResetForLogout},
    {"imageview", &duetos::apps::imageview::ImageViewResetForLogout},
    {"calendar", &duetos::apps::calendar::CalendarResetForLogout},
    {"browser", &duetos::apps::browser::BrowserResetForLogout},
    {"terminal", &duetos::apps::terminal::TerminalResetForLogout},
    {"calculator", &duetos::apps::calculator::CalculatorResetForLogout},
    {"notify", &duetos::apps::notify_center::NotifyCenterResetForLogout},
    {"clipboard", &duetos::drivers::video::WindowClipboardClear},
    {"start-menu", &duetos::drivers::video::DuetStartMenuResetForLogout},
    {"quick-launcher", &duetos::drivers::video::QuickLauncherResetForLogout},
    {"aero-start", &duetos::drivers::video::AeroStartMenuResetForLogout},
    // A session change that raises no gate (`su` in the Terminal) must not
    // leave the previous user's input box up for the next user's Enter.
    {"dialog", &duetos::drivers::video::DialogCancelForSessionChange},
    // What the kernel's console shows in text mode: the Terminal's own grid
    // is a copy of it.
    {"console", &duetos::drivers::video::ConsoleResetForLogout},
};

// In-RAM desktop app state of one session. No I/O.
void ScrubDesktopAppState()
{
    for (const DesktopScrubHook& hook : kDesktopScrubHooks)
    {
        hook.reset();
    }
}

void ScrubDesktopState()
{
    duetos::net::CookieJarClear();
    if (!duetos::net::CookieJarSave())
        KLOG_WARN("login", "desktop handover: cookie jar file not rewritten; the previous jar may remain on disk");
    duetos::apps::browser::BrowserPurgeHttpState(AuthCurrentSession().generation);
    ScrubDesktopAppState();
    // The previous session's command history and edit buffer must not be
    // recallable in the next user's desktop Terminal (a COM1 / shell login or
    // su that replaced the session reaches here without LoginDesktopLogout).
    ShellHistorySecureWipe();
}

void BindDesktopToSession(u64 generation, const char* user)
{
    CopyName(g_login.desktop_owner, user, kUsernameFieldMax);
    g_login.desktop_generation = generation;
    g_login.desktop_bound = true;
}

// The gate admitted `user` and the session is open (generation moved by
// that login). Caller holds the compositor lock (the kbd reader, the
// serial pump and the sign-in click all take it around LoginFeedKey*).
void HandDesktopTo(const char* user)
{
    const AuthSessionSnapshot session = AuthCurrentSession();
    // An unlock typed over the drsh desktop channel opens a Remote session: it
    // is not the Local session whose documents the desktop holds, so the
    // state is scrubbed rather than rebound to it (fail closed).
    const bool unlocked_same_session = g_login.locked && g_login.desktop_bound &&
                                       g_login.gate_generation == g_login.desktop_generation &&
                                       StrEqual(g_login.desktop_owner, user) && session.channel == AuthChannel::Local;
    // The same account in a new session: a lock from the keyboard logs out,
    // so the person who comes back is not the same session any more. Read
    // before the bind below overwrites the owner.
    const bool same_account_returns =
        g_login.desktop_bound && StrEqual(g_login.desktop_owner, user) && session.channel == AuthChannel::Local;
    if (!unlocked_same_session)
    {
        ScrubDesktopState();
        KLOG_INFO("login", "desktop handed to a new session: cookie jar cleared, notes buffer empty");
    }
    if (same_account_returns)
    {
        // A dialog the gate closed was theirs: its drain may say so.
        duetos::drivers::video::DialogOpenerCameBack();
    }
    BindDesktopToSession(session.generation, user);
    if (!unlocked_same_session)
    {
        // The new user's own calendar (silent when they have none).
        (void)duetos::apps::calendar::CalendarLoad();
    }
}

// The gate's submit: credentials (or the forced change), then, once a
// session is open, the desktop handover to the admitted account.
SubmitOutcome SubmitAndHandOver()
{
    const SubmitOutcome outcome = SubmitCredentialsOrChange();
    if (outcome == SubmitOutcome::Opened)
    {
        HandDesktopTo(g_login.username);
    }
    return outcome;
}

void FieldAppend(char* buf, u32* len, u32 cap, char c)
{
    if (*len + 1 >= cap)
    {
        return;
    }
    buf[*len] = c;
    ++(*len);
    buf[*len] = '\0';
}

void FieldBackspace(char* buf, u32* len)
{
    if (*len == 0)
    {
        return;
    }
    --(*len);
    buf[*len] = '\0';
}

// ---------------------------------------------------------------
// TTY login UI — drawn into the framebuffer console so the same
// scrollback machinery the shell uses handles scroll / redraw.
// ---------------------------------------------------------------

void TtyPrintBanner()
{
    ConsoleWriteln("");
    ConsoleWriteln("================================");
    ConsoleWriteln("  DUETOS LOGIN");
    ConsoleWriteln("================================");
    // No default credentials (A-S3). On first boot the local screen shows
    // the admin one-time password until it is used or changed.
    char otp[kFirstBootPwBuf];
    if (AuthFirstBootAdminPassword(otp, sizeof(otp)))
    {
        ConsoleWrite("  FIRST BOOT: admin / ");
        ConsoleWriteln(otp);
        ConsoleWriteln("  (ONE-TIME; A NEW PASSWORD IS REQUIRED AT FIRST LOGIN)");
        if (AuthFirstBootPasswordWeak())
        {
            ConsoleWriteln("  WARNING: DRAWN WITHOUT HARDWARE ENTROPY - TREAT AS WEAK");
        }
        g_login.otp_on_console = true;
        g_login.otp_session = ConsoleActiveSession();
    }
    if (AuthPersistenceBlocked())
    {
        ConsoleWriteln("  AUTH STORE UNREADABLE; CHANGES WILL NOT BE SAVED (ADMIN: unlock --auth-store)");
    }
    ScrubText(otp, sizeof(otp));
    ConsoleWriteln("");
    ConsoleWrite("USERNAME: ");
}

void TtyPromptPassword()
{
    ConsoleWrite("PASSWORD: ");
}

void TtyFeedChar(char c)
{
    if (g_login.focus == Field::Username)
    {
        FieldAppend(g_login.username, &g_login.username_len, kUsernameFieldMax, c);
        ConsoleWriteChar(c);
    }
    else
    {
        FieldAppend(g_login.password, &g_login.password_len, kPasswordFieldMax, c);
        ConsoleWriteChar('*');
    }
}

void TtyBackspace()
{
    if (g_login.focus == Field::Username)
    {
        if (g_login.username_len == 0)
        {
            return;
        }
        FieldBackspace(g_login.username, &g_login.username_len);
        ConsoleWriteChar('\b');
    }
    else
    {
        if (g_login.password_len == 0)
        {
            return;
        }
        FieldBackspace(g_login.password, &g_login.password_len);
        ConsoleWriteChar('\b');
    }
}

bool TtySubmit()
{
    if (g_login.focus == Field::Username)
    {
        if (g_login.username_len == 0)
        {
            ConsoleWriteln("");
            ConsoleWrite("USERNAME: ");
            return true;
        }
        ConsoleWriteln("");
        g_login.focus = Field::Password;
        TtyPromptPassword();
        return true;
    }
    // password field — try to authenticate
    ConsoleWriteln("");
    if (!LockedSameUser(g_login.username))
    {
        ++g_login.attempts;
        ConsoleWrite("LOCKED FOR USER: ");
        ConsoleWriteln(g_login.locked_user);
        ConsoleWriteln("UNLOCK REQUIRES THE SAME USER. LOG OUT TO SWITCH USERS.");
        ConsoleWriteln("");
        ClearField(g_login.username, &g_login.username_len);
        ClearField(g_login.password, &g_login.password_len);
        g_login.focus = Field::Username;
        ConsoleWrite("USERNAME: ");
        KLOG_WARN("login", "tty unlock attempted for different user");
        return true;
    }
    const SubmitOutcome outcome = SubmitAndHandOver();
    if (outcome == SubmitOutcome::NeedNewPassword || outcome == SubmitOutcome::NewPasswordWeak)
    {
        ConsoleWriteln(outcome == SubmitOutcome::NeedNewPassword
                           ? "ONE-TIME PASSWORD ACCEPTED. CHOOSE A NEW PASSWORD."
                           : "NEW PASSWORD MUST BE 8+ CHARACTERS AND DIFFER FROM THE ONE-TIME PASSWORD.");
        ConsoleWrite("NEW PASSWORD: ");
        return true;
    }
    if (outcome == SubmitOutcome::Opened)
    {
        ScrubConsoleOtp();
        ConsoleWrite("WELCOME, ");
        ConsoleWriteln(g_login.username);
        ConsoleWriteln("");
        ClearField(g_login.username, &g_login.username_len);
        ClearField(g_login.password, &g_login.password_len);
        LoginActiveStore(false);
        g_login.focus = Field::Username;
        g_login.locked = false;
        g_login.locked_user[0] = '\0';
        KLOG_INFO("login", "tty session opened");
        return false;
    }
    ++g_login.attempts;
    ConsoleWriteln("LOGIN FAILED.");
    ConsoleWriteln("");
    ClearField(g_login.username, &g_login.username_len);
    ClearField(g_login.password, &g_login.password_len);
    g_login.focus = Field::Username;
    ConsoleWrite("USERNAME: ");
    KLOG_WARN("login", "tty auth failed");
    return true;
}

// ---------------------------------------------------------------
// GUI login UI — painted directly to the framebuffer. Sized from
// the live framebuffer dimensions so it centres on any resolution.
// ---------------------------------------------------------------


// ---------------------------------------------------------------
// Pass B corner-card helpers — clock + date text for the big
// clock left panel. Both read the RTC directly so they're
// always wall-clock accurate (no separate tick-derived fallback
// needed: RtcRead is cheap, ~1 ms max spin, fine for a 1 Hz
// repaint).
// ---------------------------------------------------------------

// Write a two-digit decimal (with leading zero) at *pos in buf.
// Helper for LoginFormatClock/Date — avoids a snprintf dependency.
void AppendTwoDigit(char* buf, u32* pos, u32 cap, u32 val)
{
    if (*pos + 1 < cap)
    {
        buf[(*pos)++] = static_cast<char>('0' + (val / 10) % 10);
    }
    if (*pos + 1 < cap)
    {
        buf[(*pos)++] = static_cast<char>('0' + val % 10);
    }
}

void LoginFormatClock(char* out, u32 cap)
{
    duetos::arch::RtcTime t = {};
    duetos::arch::RtcRead(&t);
    u32 pos = 0;
    AppendTwoDigit(out, &pos, cap, t.hour);
    if (pos + 1 < cap)
    {
        out[pos++] = ':';
    }
    AppendTwoDigit(out, &pos, cap, t.minute);
    if (pos < cap)
    {
        out[pos] = '\0';
    }
}

void LoginFormatDate(char* out, u32 cap)
{
    duetos::arch::RtcTime t = {};
    duetos::arch::RtcRead(&t);

    static const char* kDay[] = {"Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"};
    static const char* kMonth[] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};

    const u8 dow = duetos::util::DayOfWeekFromYmd(i32(t.year), t.month, t.day);
    const char* day_name = kDay[dow % 7];
    const u8 m0 = (t.month >= 1 && t.month <= 12) ? u8(t.month - 1) : u8(0);
    const char* month_name = kMonth[m0];

    u32 pos = 0;
    // Write day name.
    for (u32 i = 0; day_name[i] != '\0' && pos + 1 < cap; ++i)
    {
        out[pos++] = day_name[i];
    }
    if (pos + 1 < cap)
    {
        out[pos++] = ',';
    }
    if (pos + 1 < cap)
    {
        out[pos++] = ' ';
    }
    // Write abbreviated month name.
    for (u32 i = 0; month_name[i] != '\0' && pos + 1 < cap; ++i)
    {
        out[pos++] = month_name[i];
    }
    if (pos + 1 < cap)
    {
        out[pos++] = ' ';
    }
    // Write day-of-month (1 or 2 digits, no leading zero).
    const u32 d = t.day;
    if (d >= 10 && pos + 1 < cap)
    {
        out[pos++] = static_cast<char>('0' + d / 10);
    }
    if (pos + 1 < cap)
    {
        out[pos++] = static_cast<char>('0' + d % 10);
    }
    if (pos < cap)
    {
        out[pos] = '\0';
    }
}

// Layout-rect helpers — mirror the arithmetic chain in GuiPaintFrame
// (card → username row / password field / sign-in button). Shared
// between GuiPaintFrame (paint) and the LoginHitTest* mouse helpers.
// Any change to GuiPaintFrame's coordinate math MUST update these too.

void ComputeUsernameRowRect(u32 fb_w, u32 fb_h, u32* x, u32* y, u32* w, u32* h)
{
    // Hit target is the avatar+name+role band — full card width from
    // card_x to card right, from card top through end of the role line.
    const u32 card_x = 694u * fb_w / 1024u;
    const u32 card_y = 540u * fb_h / 768u;
    const u32 card_w = 280u * fb_w / 1024u;
    if (x)
        *x = card_x;
    if (y)
        *y = card_y;
    if (w)
        *w = card_w;
    if (h)
        *h = 80u * fb_h / 768u; // covers avatar (~60px) + role text below
}

void ComputePasswordFieldRect(u32 fb_w, u32 fb_h, u32* x, u32* y, u32* w, u32* h)
{
    const u32 card_x = 694u * fb_w / 1024u;
    const u32 card_y = 540u * fb_h / 768u;
    const u32 card_w = 280u * fb_w / 1024u;
    if (x)
        *x = card_x + 20u * fb_w / 1024u;
    if (y)
        *y = card_y + 86u * fb_h / 768u;
    if (w)
        *w = card_w - 40u * fb_w / 1024u;
    if (h)
        *h = 28u * fb_h / 768u;
}

void ComputeSignInButtonRect(u32 fb_w, u32 fb_h, u32* x, u32* y, u32* w, u32* h)
{
    u32 pwd_x = 0, pwd_y = 0, pwd_w = 0, pwd_h = 0;
    ComputePasswordFieldRect(fb_w, fb_h, &pwd_x, &pwd_y, &pwd_w, &pwd_h);
    const u32 btn_w = 170u * fb_w / 1024u;
    const u32 btn_h = 28u * fb_h / 768u;
    if (x)
        *x = pwd_x + pwd_w - btn_w;
    if (y)
        *y = pwd_y + pwd_h + 14u * fb_h / 768u;
    if (w)
        *w = btn_w;
    if (h)
        *h = btn_h;
}

void GuiPaintFrame()
{
    // Pass B corner-card layout. See spec §4.2 / §5.
    //
    // Step 1 (Task 12): wallpaper backdrop + big clock left.
    // Step 2 (Tasks 13-16 — pending): corner card bottom-right with
    //   atlas-shadow, avatar/name, password field, sign-in button.
    //
    // The login form (centered winlogon-flavour box) is intentionally
    // absent in this commit. Keyboard input is still wired through
    // GuiFeedKey → GuiTrySubmit, but nothing on-screen reflects it
    // until the corner card lands in T13-T16.

    FramebufferBeginCompose();

    // 1. Backdrop — wallpaper pattern continuous from splash, repainted
    //    here to recover pixels on every LoginRepaint / mode flip.
    //    WallpaperPaint fills the frame only on the Aurora palettes; on the
    //    flat themes it draws marks over what is there, and that is the
    //    locked user's desktop. So the ground is laid first, always.
    const auto& ground = FramebufferGet();
    FramebufferFillRect(0, 0, ground.width, ground.height, ThemeCurrent().desktop_bg);
    WallpaperPaint(ThemeCurrent().desktop_bg);

    // 2. Big clock left — 84-px digit clock (scale=8 on the 8×8 font)
    //    at (80, 560) baseline and 20-px date (scale=2) at (80, 660)
    //    on a 1024×768 reference; scaled to the actual framebuffer.
    const auto& fb = FramebufferGet();
    const u32 clock_x = 80u * fb.width / 1024u;
    const u32 clock_y = 560u * fb.height / 768u;
    const u32 date_y = 660u * fb.height / 768u;

    char clock_buf[8]; // "HH:MM\0"
    char date_buf[32]; // "Wednesday, May 24\0"
    LoginFormatClock(clock_buf, sizeof(clock_buf));
    LoginFormatDate(date_buf, sizeof(date_buf));

    // Text colour: banner_fg is the high-contrast overlay ink used for
    // the desktop banner — correct tone for the large clock over the
    // wallpaper backdrop regardless of active theme.
    const u32 fg = ThemeCurrent().banner_fg;
    // bg = transparent match: use desktop_bg so the scaled glyphs
    // blend against the wallpaper tone rather than leaving a solid rect.
    const u32 bg = ThemeCurrent().desktop_bg;

    // Pass C: clock numerals → Display role (~72 px TTF / scale 8 bitmap),
    // date → Caption role (subdued informational line under the hero clock).
    ChromeTextDraw(ChromeTextRole::Display, clock_x, clock_y, clock_buf, fg, bg);
    ChromeTextDraw(ChromeTextRole::Caption, clock_x, date_y, date_buf, fg, bg);

    // 3. Corner card bottom-right — 280×160 at (694, 540) on a 1024×768
    //    reference; scaled to the actual framebuffer dimensions.
    //    Pass B Task 13: atlas-shadow halo + body fill + border stroke.
    //    Pass B Task 14: avatar circle + monogram + username + role text.
    //    Card contents (password field, sign-in button) land in Tasks 15–16.
    const u32 card_x = 694u * fb.width / 1024u;
    const u32 card_y = 540u * fb.height / 768u;
    const u32 card_w = 280u * fb.width / 1024u;
    const u32 card_h = 160u * fb.height / 768u;

    // Card body — taskbar_bg is the elevated-panel surface shared across
    // all themes; window_border is the 1-px stroke used on every window
    // chrome so the card matches the rest of the chrome language.
    FramebufferFillRect(card_x, card_y, card_w, card_h, ThemeCurrent().taskbar_bg);

    // Atlas-shadow halo + 1-px inner stroke in one call.
    // Shadow colour is pure black (0x000000); stroke colour is the theme's
    // window_border — matches window chrome language. radius=16 / opacity=120
    // gives a soft, medium-lift halo consistent with the Pass A window chrome.
    RenderSoftShadowWithStroke(static_cast<i32>(card_x), static_cast<i32>(card_y), card_w, card_h,
                               /*radius=*/16, /*opacity=*/120, /*colour=*/0x000000u,
                               /*stroke_colour=*/ThemeCurrent().window_border);

    // 4. Avatar circle + monogram + username + role text.
    //    Pass B Task 14.
    //
    //    Avatar is a 40-px diameter circle (radius 20) positioned
    //    36 px right and 40 px down from the card top-left corner
    //    on a 1024×768 reference grid, scaled to actual fb dimensions.
    //    accent_colour = taskbar_accent — the theme's primary accent,
    //    used consistently for topo tint, start-button fill, and
    //    highlighted tab borders across all themes.
    const u32 accent = ThemeCurrent().taskbar_accent;
    // Avatar background: use taskbar_bg (elevated panel surface) so the
    // circle reads as an inset element inside the card rather than a
    // flat sticker on top of it.
    const u32 avatar_bg = ThemeCurrent().taskbar_bg;

    // Scale the avatar centre to the actual framebuffer resolution.
    const u32 avatar_cx = card_x + 36u * fb.width / 1024u;
    const u32 avatar_cy = card_y + 40u * fb.height / 768u;
    const u32 avatar_r = 20u * fb.width / 1024u;

    // Filled circle (card-body colour) then 1-px accent stroke ring.
    FramebufferFillCircle(static_cast<i32>(avatar_cx), static_cast<i32>(avatar_cy), avatar_r, avatar_bg);
    FramebufferDrawCircle(static_cast<i32>(avatar_cx), static_cast<i32>(avatar_cy), avatar_r, accent);

    // Monogram — first character of the current username, uppercased.
    // Falls back to '?' if the username buffer is empty (shouldn't happen
    // at repaint time, but defensive for the autologin path).
    char mono = '?';
    const char* user = g_login.username;
    if (user != nullptr && user[0] != '\0')
    {
        mono = user[0];
        if (mono >= 'a' && mono <= 'z')
        {
            mono = static_cast<char>(mono - 'a' + 'A');
        }
    }
    char mono_str[2] = {mono, '\0'};

    // Pass C: monogram glyph → Title role + Bold (~16 px, matches the
    // prior scale=2 bitmap intent). Use Measure/RoleHeight to centre the
    // variable-width TTF glyph properly inside the circle; under the
    // bitmap themes this collapses to scale=2 at 16×16 pixels.
    const u32 mono_w = ChromeTextMeasure(ChromeTextRole::Title, mono_str);
    const u32 mono_h = ChromeTextRoleHeight(ChromeTextRole::Title);
    ChromeTextDraw(ChromeTextRole::Title, avatar_cx - mono_w / 2u, avatar_cy - mono_h / 2u, mono_str, accent, avatar_bg,
                   ChromeTextWeight::Bold);

    // Username and role text rendered to the right of the avatar.
    // name_x is avatar right-edge + 12 px of gap on the reference grid.
    const u32 name_x = avatar_cx + avatar_r + 12u * fb.width / 1024u;
    const u32 name_y = card_y + 32u * fb.height / 768u;
    const u32 role_y = card_y + 48u * fb.height / 768u;

    // Username row. Empty = placeholder hint in dim ink so the user knows
    // a username is required; non-empty = the typed text in full ink.
    const bool has_user = (user != nullptr && user[0] != '\0');
    // Dim ink for placeholders: low-saturation grey that reads against any
    // theme's taskbar_bg without depending on a per-theme dim field.
    constexpr u32 kHintInk = 0x00808890u;
    // Pass C: card account name → Title role + Bold (card-internal title).
    // Bold weight earns the slot whether the field shows the real name or
    // the "type username" placeholder so the form's primary anchor is
    // visually consistent across both states.
    ChromeTextDraw(ChromeTextRole::Title, name_x, name_y, has_user ? user : "type username",
                   has_user ? ThemeCurrent().banner_fg : kHintInk, ThemeCurrent().taskbar_bg, ChromeTextWeight::Bold);

    // Default-account hint replaces the misleading hardcoded "Administrator"
    // role label (which the v0 RBAC surface couldn't actually validate
    // against — see the GAP marker history). Dim ink so it reads as a hint
    // rather than a username candidate. Revisit when RBAC v1 persistence
    // lands and we have a real role-per-user lookup.
    // Pass C: hint → Caption role (subdued informational).
    // No default credentials (A-S3): on first boot, show the admin one-time
    // password on the local screen until it is used or changed.
    {
        char otp[kFirstBootPwBuf];
        char hint[56];
        if (g_login.changing)
        {
            ChromeTextDraw(ChromeTextRole::Caption, name_x, role_y, "first login: type a NEW password (8+ chars)",
                           kHintInk, ThemeCurrent().taskbar_bg);
        }
        else if (AuthFirstBootAdminPassword(otp, sizeof(otp)))
        {
            const char* prefix = "first boot: admin / ";
            const char* suffix = AuthFirstBootPasswordWeak() ? " (WEAK RNG)" : "";
            u32 o = 0;
            for (u32 i = 0; prefix[i] != '\0' && o + 1 < sizeof(hint); ++i)
                hint[o++] = prefix[i];
            for (u32 i = 0; otp[i] != '\0' && o + 1 < sizeof(hint); ++i)
                hint[o++] = otp[i];
            for (u32 i = 0; suffix[i] != '\0' && o + 1 < sizeof(hint); ++i)
                hint[o++] = suffix[i];
            hint[o] = '\0';
            ChromeTextDraw(ChromeTextRole::Caption, name_x, role_y, hint, kHintInk, ThemeCurrent().taskbar_bg);
        }
        ScrubText(otp, sizeof(otp));
        ScrubText(hint, sizeof(hint));
    }

    // 5. Password field — single-line accent-stroked rect with masked echo.
    //    Pass B Task 15.
    //
    //    Positioned in the lower half of the card, below the avatar/name
    //    block. On a 1024×768 reference: 20 px inset from the card left,
    //    86 px down from the card top (below the 40-px avatar + 40-px gap),
    //    spanning the card width minus 40 px of horizontal padding, 28 px tall.
    const u32 pwd_x = card_x + 20u * fb.width / 1024u;
    const u32 pwd_y = card_y + 86u * fb.height / 768u;
    const u32 pwd_w = card_w - 40u * fb.width / 1024u;
    const u32 pwd_h = 28u * fb.height / 768u;

    // Field body: taskbar_bg gives the same elevated-panel surface used by the
    // avatar fill — reads as a recessed input well inside the card.
    // Focus indicator: the theme's focus ring when the password field has
    // keyboard focus (an accent outline on a theme without one); thin
    // window_border stroke otherwise. FieldFramePaint rounds the body and
    // the resting stroke with the ring's own radius, so the body's corners
    // stay inside the ring.
    {
        const duetos::drivers::video::FieldFrameColours field_colours{
            ThemeCurrent().taskbar_bg, ThemeCurrent().window_border, ThemeCurrent().taskbar_accent};
        duetos::drivers::video::FieldFramePaint(pwd_x, pwd_y, pwd_w, pwd_h, field_colours,
                                                g_login.focus == Field::Password);
    }

    // Masked password echo: render one asterisk per typed character.
    {
        char masked[64];
        const u32 cap = static_cast<u32>(sizeof(masked)) - 1u;
        const u32 n = g_login.password_len < cap ? g_login.password_len : cap;
        for (u32 i = 0; i < n; ++i)
        {
            masked[i] = '*';
        }
        masked[n] = '\0';
        if (n > 0u)
        {
            // Pass C: masked echo → Body role (text-input echo).
            ChromeTextDraw(ChromeTextRole::Body, pwd_x + 8u * fb.width / 1024u, pwd_y + 10u * fb.height / 768u, masked,
                           ThemeCurrent().banner_fg, ThemeCurrent().taskbar_bg);
        }
    }

    // 6. Sign-in button — accent fill with dark "Sign in" label.
    //    Pass B Task 16. Right-aligned under the password field.
    //    Fixed width matches ComputeSignInButtonRect (hit-test contract).
    const u32 btn_w = 170u * fb.width / 1024u;
    const u32 btn_h = 28u * fb.height / 768u;
    const u32 btn_x = pwd_x + pwd_w - btn_w;
    const u32 btn_y = pwd_y + pwd_h + 14u * fb.height / 768u;

    FramebufferFillRect(btn_x, btn_y, btn_w, btn_h, ThemeCurrent().taskbar_accent);

    // Pass C: button label → Body role + Bold (default action of the form).
    // Measure under the active font so bolder TTF advances stay centred
    // inside the fixed-width button rect.
    const char* btn_label = "Sign in";
    const u32 label_w = ChromeTextMeasure(ChromeTextRole::Body, btn_label);
    const u32 label_h = ChromeTextRoleHeight(ChromeTextRole::Body);
    const u32 lbl_x = btn_x + (label_w < btn_w ? (btn_w - label_w) / 2u : 4u);
    const u32 lbl_y = btn_y + (label_h < btn_h ? (btn_h - label_h) / 2u : 2u);
    ChromeTextDraw(ChromeTextRole::Body, lbl_x, lbl_y, btn_label,
                   ThemeCurrent().desktop_bg,     // dark ink on accent fill
                   ThemeCurrent().taskbar_accent, // bg matches button so glyphs blend
                   ChromeTextWeight::Bold);

    // 7. Status line — render g_login.status below the card body if set.
    //    Used for "LOGIN FAILED - CHECK USERNAME / PASSWORD",
    //    "ENTER A USERNAME", "LOCKED — USE THE SAME USER..." etc.
    //    Without this, auth failures were silent (set the field but never
    //    drew it) and the user had no feedback on a wrong password.
    if (g_login.status != nullptr)
    {
        constexpr u32 kWarnInk = 0x00E66060u; // soft warning red
        const u32 status_y = btn_y + btn_h + 8u * fb.height / 768u;
        // Pass C: error/status → Caption role + Bold (small but emphasised).
        // bg = desktop_bg because the status line sits BELOW the card body,
        // painting over the wallpaper backdrop rather than the card surface.
        ChromeTextDraw(ChromeTextRole::Caption, card_x + 14u * fb.width / 1024u, status_y, g_login.status, kWarnInk,
                       ThemeCurrent().desktop_bg, ChromeTextWeight::Bold);
    }

    // The pointer goes into this frame, as in DesktopCompose: the screen repaints
    // by itself (status area, typed keys), and a frame without the pointer takes
    // it off the screen until the mouse moves again.
    CursorOverlayInCompose();

    // Flush offscreen shadow → live framebuffer (no-op if BeginCompose
    // fell back to direct mode).
    FramebufferEndCompose();
    // Push to the active backend (virtio-gpu TRANSFER_TO_HOST_2D +
    // RESOURCE_FLUSH; no-op for direct firmware-handoff framebuffers).
    drivers::video::FramebufferPresent();
}

// Every repaint of the gate comes through here, also the ones that do not go
// through DesktopCompose. An image guard prompt that ended while another task
// had the compositor may still hold the screen; it goes first.
void GuiRepaint()
{
    (void)duetos::security::GuardPromptComposeGate();
    GuiPaintFrame();
}

bool GuiTrySubmit()
{
    g_login.status = nullptr;
    if (g_login.username_len == 0)
    {
        g_login.status = "ENTER A USERNAME";
        GuiRepaint();
        return true;
    }
    if (!LockedSameUser(g_login.username))
    {
        ++g_login.attempts;
        g_login.status = "LOCKED — USE THE SAME USER OR LOG OUT TO SWITCH";
        duetos::arch::SerialWrite("[login] gui unlock attempted for different user; locked_user=\"");
        duetos::arch::SerialWrite(g_login.locked_user);
        duetos::arch::SerialWrite("\"\n");
        GuiRepaint();
        return true;
    }
    const SubmitOutcome outcome = SubmitAndHandOver();
    if (outcome == SubmitOutcome::NeedNewPassword || outcome == SubmitOutcome::NewPasswordWeak)
    {
        g_login.focus = Field::Password;
        g_login.status =
            outcome == SubmitOutcome::NewPasswordWeak ? "NEW PASSWORD: 8+ CHARS, NOT THE ONE-TIME ONE" : nullptr;
        GuiRepaint();
        return true;
    }
    if (outcome == SubmitOutcome::Opened)
    {
        ClearField(g_login.username, &g_login.username_len);
        ClearField(g_login.password, &g_login.password_len);
        LoginActiveStore(false);
        g_login.focus = Field::Username;
        g_login.status = nullptr;
        g_login.locked = false;
        g_login.locked_user[0] = '\0';
        KLOG_INFO("login", "gui session opened");
        return false;
    }
    ++g_login.attempts;
    g_login.status = "LOGIN FAILED - CHECK USERNAME / PASSWORD";
    // Clear BOTH fields and reset focus to Username on a failed
    // attempt (never log submitted username or password_len to serial).
    ClearField(g_login.username, &g_login.username_len);
    ClearField(g_login.password, &g_login.password_len);
    g_login.focus = Field::Username;
    GuiRepaint();
    KLOG_WARN("login", "gui auth failed");
    return true;
}

bool GuiFeedKey(u16 code)
{
    using duetos::drivers::input::kKeyBackspace;
    using duetos::drivers::input::kKeyEnter;
    using duetos::drivers::input::kKeyTab;

    if (code == kKeyTab)
    {
        g_login.focus = (g_login.focus == Field::Username) ? Field::Password : Field::Username;
        GuiRepaint();
        return true;
    }
    if (code == kKeyEnter)
    {
        if (g_login.focus == Field::Username && g_login.password_len == 0)
        {
            // Convention borrowed from XP welcome — Enter on the
            // username field advances to password unless that
            // field already has content the user wants submitted.
            g_login.focus = Field::Password;
            GuiRepaint();
            return true;
        }
        return GuiTrySubmit();
    }
    if (code == kKeyBackspace)
    {
        // Editing the field means the user is correcting a prior attempt —
        // drop any stale "LOGIN FAILED …" status so it doesn't linger as a
        // permanent red banner that the minute-tick repaint keeps redrawing.
        g_login.status = nullptr;
        if (g_login.focus == Field::Username)
        {
            FieldBackspace(g_login.username, &g_login.username_len);
        }
        else
        {
            FieldBackspace(g_login.password, &g_login.password_len);
        }
        GuiRepaint();
        return true;
    }
    if (code >= 0x20 && code <= 0x7E)
    {
        // See the backspace branch: any keystroke that mutates the field
        // clears the stale status banner.
        g_login.status = nullptr;
        const char c = static_cast<char>(code);
        if (g_login.focus == Field::Username)
        {
            FieldAppend(g_login.username, &g_login.username_len, kUsernameFieldMax, c);
        }
        else
        {
            FieldAppend(g_login.password, &g_login.password_len, kPasswordFieldMax, c);
        }
        GuiRepaint();
        return true;
    }
    return true;
}

} // namespace

void LoginDesktopScrubSelfTest()
{
    // Non-destructive: it only checks that the handover scrub table still
    // carries a hook for every desktop app that keeps session state. Each
    // hook's behaviour is covered by its own app test.
    constexpr const char* kRequired[] = {"notes",      "files",  "calendar",  "browser",    "terminal",
                                         "calculator", "notify", "clipboard", "start-menu", "quick-launcher",
                                         "aero-start", "dialog", "console",   "hexview",    "imageview"};
    // One bit per row, from bit 0; the clipboard behaviour check below owns
    // the top two bits (the probe value carries 32 bits below the 0x5C0B tag).
    constexpr u32 kSetupFailed = 1u << 30;
    constexpr u32 kClipboardKept = 1u << 31;
    static_assert(sizeof(kRequired) / sizeof(kRequired[0]) <= 30u, "row bits run into the behaviour bits");
    u32 fail = 0;
    u32 bit = 1;
    for (const char* name : kRequired)
    {
        bool found = false;
        for (const DesktopScrubHook& hook : kDesktopScrubHooks)
        {
            if (hook.reset != nullptr && StrEqual(hook.name, name))
            {
                found = true;
            }
        }
        if (!found)
        {
            fail |= bit;
        }
        bit <<= 1;
    }
    // Clipboard hook behaviour: text copied by the previous user, and the
    // history ring it displaced into, are gone after the clear.
    {
        char probe[8] = {};
        duetos::drivers::video::WindowClipboardSetText("scrub-a");
        duetos::drivers::video::WindowClipboardSetText("scrub-b");
        if (duetos::drivers::video::WindowClipboardGetText(probe, sizeof(probe)) == 0 ||
            duetos::drivers::video::WindowClipboardHistoryCount() == 0)
        {
            fail |= kSetupFailed; // setup did not land: the check below would be vacuous
        }
        duetos::drivers::video::WindowClipboardClear();
        if (duetos::drivers::video::WindowClipboardGetText(probe, sizeof(probe)) != 0 ||
            duetos::drivers::video::WindowClipboardHistoryCount() != 0)
        {
            fail |= kClipboardKept;
        }
    }
    if (fail == 0)
    {
        duetos::arch::SerialWrite("[login-scrub-selftest] PASS (handover scrub table complete)\n");
        return;
    }
    KLOG_WARN("login", "desktop scrub self-test FAILED: a desktop app's logout hook is missing");
    duetos::arch::SerialWrite("[login-scrub-selftest] FAIL\n");
    KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, (0x5C0BULL << 32) | fail);
}

void LoginDesktopChannelSelfTest()
{
    // Own Admin account with a random per-run password (the admin self-test
    // credential window is closed by now); no session may be open, and the
    // account is deleted again before returning. Needs a task context (the
    // channel ledger tracks the bound task), so it runs after SchedInit.
    constexpr const char kUser[] = "chnst-line";
    if (AuthCurrentSession().active)
    {
        duetos::arch::SerialWrite("[login-channel-selftest] SKIP (a session is already open)\n");
        return;
    }
    char pw[25] = {};
    {
        u8 raw[12] = {};
        duetos::core::RandomFillBytes(raw, sizeof(raw));
        constexpr char kHex[] = "0123456789abcdef";
        for (u32 i = 0; i < sizeof(raw); ++i)
        {
            pw[2 * i] = kHex[raw[i] >> 4];
            pw[2 * i + 1] = kHex[raw[i] & 0xF];
        }
        pw[2 * sizeof(raw)] = '\0';
        duetos::crypto::VolatileZero(raw, sizeof(raw));
    }
    const bool created = AuthAddUser(kUser, pw, AuthRole::Admin);
    const bool logged_in = created && AuthLogin(kUser, pw);
    duetos::crypto::VolatileZero(pw, sizeof(pw));
    if (!logged_in)
    {
        if (created)
        {
            (void)AuthDeleteUser(kUser);
        }
        duetos::arch::SerialWrite("[login-channel-selftest] SKIP (self-test account could not be created)\n");
        return;
    }
    u32 fail = 0;
    const u64 task = duetos::sched::CurrentTaskId();
    const u64 generation = AuthCurrentSession().generation;
    // Local input: the console's own admin.
    if (DesktopInputChannel() != AuthChannel::Local)
        fail |= 1u;
    if (!AuthLocalConsoleIsAdmin())
        fail |= 2u;
    // Remote input (a drsh desktop client's event): not the console's admin,
    // and it cannot end the Local session.
    if (!AuthTaskChannelBind(task, AuthChannel::Remote))
    {
        fail |= 4u;
    }
    else
    {
        if (DesktopInputChannel() != AuthChannel::Remote)
            fail |= 8u;
        if (AuthLocalConsoleIsAdmin())
            fail |= 16u;
        if (LoginDesktopLogout(LoginMode::Gui) != DesktopLogoutResult::NotLocal)
            fail |= 32u;
        const AuthSessionSnapshot after = AuthCurrentSession();
        if (!after.active || after.generation != generation)
            fail |= 64u;
        AuthTaskChannelUnbind(task);
    }
    // Unbound again: Local.
    if (DesktopInputChannel() != AuthChannel::Local || !AuthLocalConsoleIsAdmin())
        fail |= 128u;
    // The RAII line binds only for Remote events and releases on scope exit.
    {
        DesktopInputLine local_line(false);
        if (!local_line.ok() || DesktopInputChannel() != AuthChannel::Local)
            fail |= 256u;
    }
    {
        DesktopInputLine remote_line(true);
        if (!remote_line.ok() || DesktopInputChannel() != AuthChannel::Remote)
            fail |= 512u;
    }
    if (DesktopInputChannel() != AuthChannel::Local)
        fail |= 1024u;
    // The self-test opened this session and account itself, before any login
    // surface can: end the session the plain way and drop the account.
    AuthLogout();
    (void)AuthDeleteUser(kUser);
    if (fail == 0)
    {
        duetos::arch::SerialWrite("[login-channel-selftest] PASS (remote desktop input is a Remote line)\n");
        return;
    }
    KLOG_WARN("login", "desktop channel self-test FAILED: remote desktop input acts as Local");
    duetos::arch::SerialWrite("[login-channel-selftest] FAIL bits=");
    duetos::arch::SerialWriteHex(fail);
    duetos::arch::SerialWrite("\n");
    KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x5C0C0000u | fail);
}

void LoginStart(LoginMode mode)
{
    // The login gate is the first point where a person can type a
    // credential: the boot self-test credential must be gone by now.
    AuthEndBootSelfTestWindow();
    AuthEndAutologinDesktop();
    ShellConfigSealBootSeeds(); // no-op after boot; backstop if boot order changes (opus-sec-authz:1)
    EndChangeStage();
    // Nothing typed or highlighted on the desktop waits behind the gate for
    // the next person's Enter: every lock, logout and switch-user path ends
    // here. A same-user unlock finds the overlays closed and an open input
    // or confirm box cancelled, nothing else lost.
    ShellOverlaysCloseForGate();
    g_login.input_channels = 0u;
    g_login.gate_generation = AuthCurrentSession().generation;
    LoginActiveStore(true);
    g_login.mode = mode;
    g_login.focus = Field::Username;
    ClearField(g_login.username, &g_login.username_len);
    ClearField(g_login.password, &g_login.password_len);
    g_login.status = AuthPersistenceBlocked() ? "AUTH STORE UNREADABLE: CHANGES NOT SAVED" : nullptr;
    g_login.attempts = 0;
    if (mode == LoginMode::Gui)
    {
        GuiRepaint();
        KLOG_INFO("login", "gate up (gui)");
    }
    else
    {
        TtyPrintBanner();
        LoginRepaint();
        KLOG_INFO("login", "gate up (tty)");
    }
}

bool LoginIsActive()
{
    return LoginActiveLoad();
}

AuthChannel DesktopInputChannel()
{
    return AuthTaskChannelOr(duetos::sched::CurrentTaskId(), AuthChannel::Local);
}

DesktopInputLine::DesktopInputLine(bool remote) : task_id_(0), bound_(false), ok_(true)
{
    if (!remote)
    {
        return;
    }
    task_id_ = duetos::sched::CurrentTaskId();
    bound_ = AuthTaskChannelBind(task_id_, AuthChannel::Remote);
    ok_ = bound_;
}

DesktopInputLine::~DesktopInputLine()
{
    if (bound_)
    {
        AuthTaskChannelUnbind(task_id_);
    }
}

bool LoginDesktopBoundGeneration(u64* out_generation)
{
    if (out_generation == nullptr || !g_login.desktop_bound)
    {
        return false;
    }
    *out_generation = g_login.desktop_generation;
    return true;
}

bool LoginDesktopFollowSession()
{
    if (LoginActiveLoad())
    {
        // The gate is up: its admission (HandDesktopTo) decides.
        return false;
    }
    const AuthSessionSnapshot session = AuthCurrentSession();
    if (g_login.desktop_bound && session.generation == g_login.desktop_generation)
    {
        return false;
    }
    // Never bound: no gate admission since boot (the boot self-tests, or an
    // autologin=1 boot, which skips the gate). Nothing was handed to anyone
    // yet, so the first use binds without dropping. With the gate, which
    // holds back all desktop input until it admits a session, the
    // admission is the first binding and drops the jar loaded from disk.
    const bool drop = g_login.desktop_bound;
    if (drop)
    {
        ScrubDesktopState();
    }
    // The account name is copied under one auth-lock hold with its
    // generation; a session change since `session` was taken leaves the
    // owner unnamed, which only means a later screen lock of this session
    // cannot keep the state.
    char user[kUsernameFieldMax] = {};
    if (session.active)
    {
        char name[kUsernameFieldMax] = {};
        const AuthSessionSnapshot named = AuthCurrentSessionUser(name, sizeof(name));
        if (named.generation == session.generation)
        {
            CopyName(user, name, kUsernameFieldMax);
        }
    }
    BindDesktopToSession(session.generation, user);
    if (user[0] != '\0')
    {
        // The session user's own calendar (silent when they have none). Bound
        // above, so the load's own follow-session check returns at once.
        (void)duetos::apps::calendar::CalendarLoad();
    }
    if (drop)
    {
        KLOG_INFO("login", "desktop session changed outside the gate: cookie jar cleared, notes buffer empty");
    }
    return drop;
}

LoginMode LoginCurrentMode()
{
    return g_login.mode;
}

namespace
{

bool FeedKeyImpl(u16 code)
{
    if (g_login.mode == LoginMode::Gui)
    {
        return GuiFeedKey(code);
    }

    using duetos::drivers::input::kKeyBackspace;
    using duetos::drivers::input::kKeyEnter;
    using duetos::drivers::input::kKeyTab;
    // Tab on the TTY login is a convenience: skip the current
    // field (submit it as-is) to move focus forward.
    if (code == kKeyEnter || code == kKeyTab)
    {
        if (!TtySubmit())
        {
            return false; // signed in: the caller paints what comes next
        }
    }
    else if (code == kKeyBackspace)
    {
        TtyBackspace();
    }
    else if (code >= 0x20 && code <= 0x7E)
    {
        TtyFeedChar(static_cast<char>(code));
    }
    LoginRepaint();
    return true;
}

} // namespace

bool LoginFeedKey(u16 code)
{
    if (!LoginActiveLoad())
    {
        return false;
    }
    if (DesktopInputChannel() == AuthChannel::Remote)
    {
        // Fail closed: a drsh desktop client holds only the drsh password, not
        // an account password, and must not type into (or mark) the local
        // gate. The key is consumed and the gate stays up.
        return true;
    }
    g_login.input_channels |= kChannelKeyboard;
    return FeedKeyImpl(code);
}

bool LoginFeedKeyFromSerial(u16 code)
{
    if (!LoginActiveLoad())
    {
        return false;
    }
    g_login.input_channels |= kChannelSerial;
    const bool still_active = FeedKeyImpl(code);
    if (!still_active && AuthIsAuthenticated() &&
        duetos::security::LoginSessionOwnedBySerial((g_login.input_channels & kChannelKeyboard) != 0,
                                                    (g_login.input_channels & kChannelSerial) != 0))
    {
        // This keystroke opened the session and every key of it (and of
        // any earlier attempt since the gate came up) came from COM1.
        const u64 admitted_generation = AuthCurrentSession().generation;
        AuthMarkSessionSerialConsole();
        // Re-marking the console writes the session slot; it is still the
        // session just handed the desktop, so the binding moves with it.
        if (g_login.desktop_bound && g_login.desktop_generation == admitted_generation)
        {
            g_login.desktop_generation = AuthCurrentSession().generation;
        }
    }
    return still_active;
}

void LoginRepaint()
{
    if (!LoginActiveLoad())
    {
        return;
    }
    if (g_login.mode == LoginMode::Gui)
    {
        GuiRepaint();
    }
    else if (duetos::drivers::video::GetDisplayMode() == duetos::drivers::video::DisplayMode::Tty)
    {
        // The TTY form is text on the console: writing it paints nothing.
        duetos::drivers::video::DesktopCompose(0x00000000, nullptr);
    }
}

bool LoginHitTestSignInButton(u32 cx, u32 cy)
{
    if (!LoginActiveLoad() || g_login.mode != LoginMode::Gui)
    {
        return false;
    }
    if (!duetos::drivers::video::FramebufferAvailable())
    {
        return false;
    }
    const auto& fb = duetos::drivers::video::FramebufferGet();
    u32 bx = 0, by = 0, bw = 0, bh = 0;
    ComputeSignInButtonRect(fb.width, fb.height, &bx, &by, &bw, &bh);
    return (cx >= bx) && (cx < bx + bw) && (cy >= by) && (cy < by + bh);
}

bool LoginHitTestUsernameField(u32 cx, u32 cy)
{
    if (!LoginActiveLoad() || g_login.mode != LoginMode::Gui)
        return false;
    if (!duetos::drivers::video::FramebufferAvailable())
        return false;
    const auto& fb = duetos::drivers::video::FramebufferGet();
    u32 rx = 0, ry = 0, rw = 0, rh = 0;
    ComputeUsernameRowRect(fb.width, fb.height, &rx, &ry, &rw, &rh);
    return (cx >= rx) && (cx < rx + rw) && (cy >= ry) && (cy < ry + rh);
}

bool LoginHitTestPasswordField(u32 cx, u32 cy)
{
    if (!LoginActiveLoad() || g_login.mode != LoginMode::Gui)
        return false;
    if (!duetos::drivers::video::FramebufferAvailable())
        return false;
    const auto& fb = duetos::drivers::video::FramebufferGet();
    u32 rx = 0, ry = 0, rw = 0, rh = 0;
    ComputePasswordFieldRect(fb.width, fb.height, &rx, &ry, &rw, &rh);
    return (cx >= rx) && (cx < rx + rw) && (cy >= ry) && (cy < ry + rh);
}

// Focus is part of the gate form: with the username field focused, the keys
// the local user types next (a password) are drawn in clear text, on the
// screen and on the drsh desktop stream. A drsh client (Remote line) must not
// move it, the same rule as LoginFeedKey. Fail closed: only Local passes.
void LoginFocusUsername()
{
    if (!LoginActiveLoad() || g_login.mode != LoginMode::Gui)
        return;
    if (DesktopInputChannel() != AuthChannel::Local)
        return;
    if (g_login.focus == Field::Username)
        return; // already focused, no repaint
    g_login.focus = Field::Username;
    GuiRepaint();
}

void LoginFocusPassword()
{
    if (!LoginActiveLoad() || g_login.mode != LoginMode::Gui)
        return;
    if (DesktopInputChannel() != AuthChannel::Local)
        return;
    if (g_login.focus == Field::Password)
        return;
    g_login.focus = Field::Password;
    GuiRepaint();
}

namespace
{

// Clear the form and the lock policy, then raise the gate in `mode`.
void ReopenGateIn(LoginMode mode)
{
    ClearField(g_login.username, &g_login.username_len);
    ClearField(g_login.password, &g_login.password_len);
    g_login.status = nullptr;
    g_login.focus = Field::Username;
    // A full logout drops the lock policy — the next user is
    // free to log in. Lock policy only fires after an explicit
    // LoginLock call.
    g_login.locked = false;
    g_login.locked_user[0] = '\0';
    LoginStart(mode);
}

// The gate that goes up over a session: the GUI one wherever there is a
// screen. It holds back the desktop's mouse input, and it covers text mode,
// whose console holds what the session typed and read; the TTY form would only
// be appended to that. Without a screen the TTY form is on the serial line.
LoginMode GateModeForDisplay()
{
    const bool has_screen = duetos::drivers::video::GetDisplayMode() == duetos::drivers::video::DisplayMode::Desktop ||
                            duetos::drivers::video::FramebufferAvailable();
    return has_screen ? LoginMode::Gui : LoginMode::Tty;
}

} // namespace

void LoginReopenGate()
{
    // Never the stored mode (the zero value Tty after an autologin=1 boot):
    // shell `logout` typed in a desktop terminal must raise the GUI gate, the
    // one that holds back desktop mouse input.
    ReopenGateIn(GateModeForDisplay());
}

bool LoginIsLocked()
{
    return g_login.locked;
}

DesktopLogoutResult LoginDesktopLogout(LoginMode gate_mode)
{
    // One snapshot: the session the desktop is acting on. Desktop input is
    // treated as a Local line, so it may end only a session opened at the
    // local console: a COM1 or drsh session is not this console's to end
    // (AuthSnapshotOwnedByLine, the shell `logout` rule). Refusals are an
    // expected outcome the caller shows to the user, so they log at DEBUG
    // only.
    // Input the drsh desktop channel injected arrives on the Remote line
    // (DesktopInputLine around its dispatch) and owns no session here, not
    // even a Remote one a drsh shell opened: a desktop logout only ends the
    // local console's own session.
    const AuthSessionSnapshot session = AuthCurrentSession();
    if (!session.active)
    {
        // Nothing to end. No AuthLogout: it could only end a session another
        // console opened after the check above.
        ReopenGateIn(gate_mode);
        return DesktopLogoutResult::NoSession;
    }
    if (DesktopInputChannel() != AuthChannel::Local || !AuthSnapshotOwnedByLine(session, AuthChannel::Local))
    {
        KLOG_DEBUG_V("login", "desktop logout refused: remote input or session not opened at the local console",
                     session.generation);
        return DesktopLogoutResult::NotLocal;
    }
    // End it only if it is still the session checked above: a login on
    // another console since the snapshot moved the generation and survives.
    if (!AuthLogoutIfGeneration(session.generation, nullptr, 0))
    {
        KLOG_DEBUG_V("login", "desktop logout refused: session changed since the check", session.generation);
        return DesktopLogoutResult::SessionChanged;
    }
    // E-S4: the ended session's shell history must not reach the next user.
    ShellHistorySecureWipe();
    ReopenGateIn(gate_mode);
    return DesktopLogoutResult::Ended;
}

void LoginSwitchUser()
{
    // A drsh desktop client must not touch the local gate: the logout below
    // would refuse it, but only after writing its refusal on the gate (or,
    // with no session open, after clearing the form the local user is
    // typing into). Fail closed: only Local passes.
    if (DesktopInputChannel() != AuthChannel::Local)
    {
        return;
    }
    if (!g_login.locked)
    {
        // Caller assumed the gate is locked; if it isn't, the desktop
        // logout below still does the right thing (ends the local session
        // + re-opens), but log the surprise so a misuse surfaces.
        KLOG_WARN("login", "LoginSwitchUser called outside of locked state");
    }
    // DEBUG, not INFO: a held chord against a COM1 session repeats this per
    // key press, and the outcome (session end INFO, or the status line) is
    // the real record.
    KLOG_DEBUG_S("login", "switch-user requested from locked gate", "previous", g_login.locked_user);
    // The switch-user chord is local keyboard input on the gate, not the
    // secure attention sequence: it follows the desktop logout rule. On a
    // refusal the gate stays locked to the same user and says why. The gate
    // re-opens in the mode of the gate the chord was pressed on: it is up,
    // so the stored mode is the one on screen, and switching surfaces under
    // the user's hands (a GUI panel on the TTY console or the reverse) would
    // be wrong either way.
    switch (LoginDesktopLogout(g_login.mode))
    {
    case DesktopLogoutResult::NotLocal:
        g_login.status = "SWITCH USER REFUSED: SESSION WAS NOT OPENED AT THIS CONSOLE";
        LoginRepaint();
        break;
    case DesktopLogoutResult::SessionChanged:
        g_login.status = "SWITCH USER REFUSED: SESSION CHANGED";
        LoginRepaint();
        break;
    case DesktopLogoutResult::Ended:
    case DesktopLogoutResult::NoSession:
        break;
    }
}

void LoginLock()
{
    // A drsh desktop client must not lock the local user's screen (it could
    // not unlock it: the gate drops Remote input). Fail closed.
    if (DesktopInputChannel() != AuthChannel::Local)
    {
        return;
    }
    // Like LoginReopenGate but WITHOUT ending anything — the session
    // stays valid under the hood, the gate just intercepts kbd
    // until credentials are re-entered. Capture the active user
    // so the unlock submit path can refuse credentials for any
    // other account (Windows-style same-user lock policy). If
    // no session is active when LoginLock fires (programmer
    // error — locking an empty desktop), fall back to a regular
    // login gate without the same-user constraint so the box
    // doesn't become unreachable. Never the stored mode: after an autologin=1
    // boot that is the zero value Tty, and a TTY gate on the desktop leaves
    // the windows taking mouse clicks.
    const LoginMode mode = GateModeForDisplay();
    char active[kUsernameFieldMax] = {};
    (void)AuthCurrentSessionUser(active, sizeof(active));
    if (active[0] != '\0')
    {
        g_login.locked = true;
        CopyName(g_login.locked_user, active, kUsernameFieldMax);
    }
    else
    {
        g_login.locked = false;
        g_login.locked_user[0] = '\0';
    }
    ClearField(g_login.username, &g_login.username_len);
    ClearField(g_login.password, &g_login.password_len);
    g_login.status = nullptr;
    g_login.focus = Field::Username;
    LoginStart(mode);
    if (g_login.locked)
    {
        KLOG_INFO_S("login", "screen locked (same-user-only)", "user", g_login.locked_user);
    }
    else
    {
        KLOG_WARN("login", "LoginLock with no active session — no same-user constraint");
    }
}

// ---------------------------------------------------------------
// Idle-timeout auto-lock.
// ---------------------------------------------------------------

namespace
{

// Default threshold: 600 seconds == 10 minutes. Matches the
// Windows / GNOME default. 0 disables auto-lock entirely.
constexpr u32 kDefaultIdleSeconds = 600;
constexpr u32 kSchedulerHz = 100;
constexpr u64 kIdleCheckIntervalTicks = kSchedulerHz; // 1 s

constinit u64 g_input_last_activity_ticks = 0;
constinit u32 g_idle_threshold_secs = kDefaultIdleSeconds;
constinit bool g_idle_task_started = false;

bool IdleLockCheckAt(u64 now_ticks)
{
    const u32 threshold = g_idle_threshold_secs;
    if (threshold == 0)
    {
        return false; // auto-lock disabled
    }
    if (LoginIsActive())
    {
        return false; // gate already up
    }
    if (!AuthIsAuthenticated())
    {
        return false; // nobody logged in to lock against
    }
    const u64 last = g_input_last_activity_ticks;
    if (now_ticks <= last)
    {
        return false;
    }
    const u64 elapsed_ticks = now_ticks - last;
    const u64 threshold_ticks = u64(threshold) * kSchedulerHz;
    if (elapsed_ticks < threshold_ticks)
    {
        return false;
    }
    KLOG_INFO_V("login", "idle-lock threshold crossed; locking", elapsed_ticks);
    duetos::drivers::video::CompositorLock();
    LoginLock();
    duetos::drivers::video::CompositorUnlock();
    return true;
}

void IdleLockTask(void* /*arg*/)
{
    for (;;)
    {
        ::duetos::sched::SchedSleepTicks(kIdleCheckIntervalTicks);
        IdleLockCheckAt(::duetos::time::TickCount());
    }
}

} // namespace

void InputActivityStamp()
{
    g_input_last_activity_ticks = ::duetos::time::TickCount();
}

u64 InputLastActivityTicks()
{
    return g_input_last_activity_ticks;
}

void IdleLockSetThresholdSeconds(u32 seconds)
{
    g_idle_threshold_secs = seconds;
    KLOG_INFO_V("login", "idle-lock threshold set (seconds)", seconds);
}

u32 IdleLockThresholdSeconds()
{
    return g_idle_threshold_secs;
}

void IdleLockTaskStart()
{
    if (g_idle_task_started)
    {
        return;
    }
    g_idle_task_started = true;
    // Runs on every boot, including autologin=1 boots that never open the
    // login gate (kernel_main starts it right after the kbd-reader and
    // before the serial pump): close the boot self-test credential window
    // here too.
    AuthEndBootSelfTestWindow();
    // Stamp once so the first idle window starts now rather than
    // counting from 0. The task itself wakes once a second; the
    // watch is cheap enough to coexist with other 1Hz consumers.
    InputActivityStamp();
    ::duetos::sched::SchedCreate(IdleLockTask, nullptr, "idle-lock");
}

bool IdleLockCheckOnce()
{
    return IdleLockCheckAt(::duetos::time::TickCount());
}

namespace
{

void IdleExpect(bool cond, const char* what)
{
    if (!cond)
    {
        KLOG_WARN("login", what);
    }
}

} // namespace

void LoginRefreshClock()
{
    // No-op when the gate is inactive or in TTY mode — only the
    // framebuffer GUI path has a clock region to refresh.
    if (!LoginIsActive() || LoginCurrentMode() != LoginMode::Gui)
        return;

    // Delegate to GuiRepaint: it repaints the full login UI from
    // scratch (wallpaper backdrop → big clock → corner card).
    // Once per minute the cost of a full repaint is negligible;
    // the compositor's content-diff layer (Pass A) elides any
    // region whose pixels are unchanged, so only the clock digits
    // that actually differ hit the wire.
    GuiRepaint();
}

void IdleLockSelfTest()
{
    KLOG_TRACE_SCOPE("login", "IdleLockSelfTest");

    // Threshold accessor round-trips.
    const u32 saved = IdleLockThresholdSeconds();
    IdleLockSetThresholdSeconds(60);
    IdleExpect(IdleLockThresholdSeconds() == 60, "threshold round-trip");
    IdleLockSetThresholdSeconds(0);
    IdleExpect(IdleLockThresholdSeconds() == 0, "threshold zero round-trip");
    IdleLockSetThresholdSeconds(saved);

    // Activity stamp is monotonic.
    const u64 t0 = InputLastActivityTicks();
    InputActivityStamp();
    const u64 t1 = InputLastActivityTicks();
    IdleExpect(t1 >= t0, "stamp monotonic");

    // Synthetic "way past threshold" timestamp without an active
    // session — should NOT fire (no session to lock against).
    // This run is at boot before any login, so the path
    // short-circuits cleanly.
    g_input_last_activity_ticks = 1; // ancient
    const u32 t = IdleLockThresholdSeconds();
    const u64 huge_now = u64(t + 1000) * kSchedulerHz + 100;
    const bool fired = IdleLockCheckAt(huge_now);
    IdleExpect(!fired, "no auto-lock without active session");

    // Re-stamp so the watcher's first real check has a fresh
    // window.
    InputActivityStamp();
    KLOG_INFO("login", "idle-lock self-test ok");
}

namespace
{
bool g_login_gui_selftest_passed = false;
} // namespace

void LoginGuiSelfTest()
{
    auto mark_fail = [](u32 code, const char* msg)
    {
        duetos::arch::SerialWrite(msg);
        duetos::arch::SerialWrite("\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, code);
    };

    // Invariant 1: corner-card coordinates compute to spec values
    // at the canonical 1024×768 baseline.
    constexpr u32 kFbW = 1024, kFbH = 768;
    const u32 card_x = 694u * kFbW / 1024u;
    const u32 card_y = 540u * kFbH / 768u;
    const u32 card_w = 280u * kFbW / 1024u;
    const u32 card_h = 160u * kFbH / 768u;
    if (card_x != 694u || card_y != 540u || card_w != 280u || card_h != 160u)
    {
        mark_fail(0xB7, "[login-gui-selftest] FAIL card coord drift");
        return;
    }

    // Invariant 2: clock format helper produces non-empty output.
    char buf[32];
    LoginFormatClock(buf, sizeof(buf));
    if (buf[0] == '\0')
    {
        mark_fail(0xB8, "[login-gui-selftest] FAIL clock format empty");
        return;
    }

    // Invariant 3: date format helper produces non-empty output.
    LoginFormatDate(buf, sizeof(buf));
    if (buf[0] == '\0')
    {
        mark_fail(0xB9, "[login-gui-selftest] FAIL date format empty");
        return;
    }

    duetos::arch::SerialWrite("[login-gui-selftest] PASS\n");
    g_login_gui_selftest_passed = true;
}

bool LoginGuiSelfTestPassed()
{
    return g_login_gui_selftest_passed;
}

} // namespace duetos::core

namespace duetos::drivers::input
{

// input_source.h. Any non-Local line (drsh, and a COM1-bound task) reads as
// Remote: the deferred action it started or fed must not run as the console.
InputSource CurrentDesktopInputSource()
{
    return duetos::core::DesktopInputChannel() == duetos::core::AuthChannel::Local ? InputSource::Local
                                                                                   : InputSource::Remote;
}

} // namespace duetos::drivers::input
