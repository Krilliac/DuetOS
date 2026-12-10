// tests/host/test_apps_i18n_terminal_wave22.cpp
//
// Wave 22 host regression tests covering:
//   1. Windowed Terminal `/dev/pts` PTY binding (`kernel/apps/terminal.{h,cpp}`):
//      - `TerminalOpenPtySession`, `TerminalBindDevPtsSession`,
//        `TerminalUnbindDevPtsSession`, `TerminalGetSessionDevPts`,
//        `TerminalSessionIsPtyBacked`, `TerminalCloseSession` leak-free cleanup.
//      - Resize forwarding (`TerminalResizeSession`) -> `DevPtsIoctl(kIoctlTiocswinsz)`
//        with pixel dimensions and `SIGWINCH` callback delivery.
//      - Keystroke forwarding (`TerminalFeedChar` + `TerminalFeedArrow`) ->
//        `DevPtsWrite` (cooked text, Ctrl+C `SigInt`, raw ANSI arrow sequences).
//      - Master PTY output pumping (`TerminalPumpPtySessions` /
//        `TerminalPumpPtySession`: `DevPtsRead` -> `TerminalFeedBytesSession`)
//        into isolated per-session VT cell grids alongside boot `ConsoleMux`
//        session 0 without cross-talk.
//      - Preserved `TerminalSelfTest()` + `TerminalSelfTestPassed()` invariants.
//   2. Apps Localization (`duetos::i18n::LookupString`) & `GlobalA11yCompositor`
//      (`RegisterWindowLocalized` + `BindLocalizedLabel` + `RefreshLocalizedLabels`)
//      across Terminal (`kernel/apps/terminal.cpp`), Device Manager
//      (`kernel/apps/devicemgr.cpp`), and Notes (`kernel/apps/notes.cpp`) over
//      all 5 built-in locales (en-US, es-ES, fr-FR, de-DE, ja-JP).

#include "host_test_helper.h"

#include "accessibility/a11y_compositor.h"
#include "accessibility/screen_reader.h"
#include "apps/terminal.h"
#include "crypto_host_shims.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/tty/devpts.h"
#include "drivers/tty/pty.h"
#include "drivers/video/console_mux.h"
#include "i18n/locale_table.h"
#include "sync/spinlock.h"

#define DUETOS_DEVICEMGR_PURE_ONLY 1
#define DUETOS_DEVICEMGR_L10N_HELPERS 1
#include "apps/devicemgr.cpp"

#define DUETOS_NOTES_L10N_ONLY 1
#include "apps/notes.cpp"

#include <cstring>
#include <string>

namespace duetos::sync
{

IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{0u};
}

void SpinLockRelease(SpinLock&, IrqFlags) {}

} // namespace duetos::sync

namespace
{

using namespace duetos;
using namespace duetos::apps::terminal;
using namespace duetos::drivers::tty;
using namespace duetos::drivers::video;
using namespace duetos::i18n;
using namespace duetos::accessibility;

void ResetEnvironment()
{
    DevPtsResetAll();
    PtyResetAll();
    ConsoleMuxReset();
    ResetLocaleState();
    GlobalA11yCompositor().Reset(true, true);
    g_crypto_serial.clear();
}

// ===========================================================================
// 1. Terminal `/dev/pts` Open, Bind, Unbind, Saturation & Leak-Free Teardown
// ===========================================================================

void TestTerminalPtyBindLifecycleAndGuards()
{
    ResetEnvironment();
    TerminalInit(0u);

    EXPECT_TRUE(TerminalIsOpen());
    EXPECT_EQ(TerminalWindow(), 0u);
    EXPECT_EQ(TerminalActiveSession(), kConsoleSessionDefault);
    EXPECT_EQ(TerminalSessionCount(), 1u);
    EXPECT_FALSE(TerminalSessionIsPtyBacked(kConsoleSessionDefault));
    EXPECT_FALSE(TerminalGetSessionDevPts(kConsoleSessionDefault).IsValid());

    // Invalid binds fail closed without modifying session state.
    EXPECT_FALSE(TerminalBindDevPtsSession(kConsoleSessionInvalid, kInvalidDevPtsHandle, false));
    EXPECT_FALSE(TerminalBindDevPtsSession(kConsoleSessionDefault, kInvalidDevPtsHandle, false));
    EXPECT_FALSE(TerminalUnbindDevPtsSession(kConsoleSessionDefault));

    // Open a PTY-backed session via convenience helper.
    DevPtsHandle master_h = kInvalidDevPtsHandle;
    u32 pts_id = kInvalidPtyId;
    const ConsoleSessionId pty_sid = TerminalOpenPtySession("pty-shell", 42u, &master_h, &pts_id);
    EXPECT_NE(pty_sid, kConsoleSessionInvalid);
    EXPECT_TRUE(master_h.IsValid());
    EXPECT_TRUE(pts_id < kMaxPtyPairs);
    EXPECT_TRUE(TerminalSessionIsPtyBacked(pty_sid));
    EXPECT_EQ(TerminalGetSessionDevPts(pty_sid), master_h);
    EXPECT_EQ(TerminalSessionCount(), 2u);
    EXPECT_FALSE(DevPtsIsLocked(pts_id));

    // Foreign PID is denied (-EACCES); matching owner PID opens slave cleanly
    // and is REJECTED if passed to TerminalBindDevPtsSession.
    DevPtsHandle slave_h = kInvalidDevPtsHandle;
    EXPECT_EQ(DevPtsOpenPts(pts_id, 43u, &slave_h), kDevPtsErrAcces);
    EXPECT_FALSE(slave_h.IsValid());
    EXPECT_EQ(DevPtsOpenPts(pts_id, 42u, &slave_h), kDevPtsOk);
    EXPECT_TRUE(slave_h.IsValid());
    EXPECT_FALSE(TerminalBindDevPtsSession(kConsoleSessionDefault, slave_h, false));
    EXPECT_FALSE(TerminalSessionIsPtyBacked(kConsoleSessionDefault));

    // Switching to PTY session updates header to include "[PTY]".
    EXPECT_TRUE(TerminalSwitchSession(pty_sid));
    EXPECT_EQ(TerminalActiveSession(), pty_sid);
    EXPECT_TRUE(std::strstr(TerminalHeaderText(), "[PTY]") != nullptr);

    // Duplicate bind guard: binding an already-bound PTY master handle to
    // another active session (whether owns_handle=true or false) MUST be
    // rejected so two sessions can never compete on reads or double-close it.
    EXPECT_FALSE(TerminalBindDevPtsSession(kConsoleSessionDefault, master_h, /*owns_handle=*/true));
    EXPECT_FALSE(TerminalBindDevPtsSession(kConsoleSessionDefault, master_h, /*owns_handle=*/false));
    EXPECT_FALSE(TerminalSessionIsPtyBacked(kConsoleSessionDefault));
    EXPECT_EQ(TerminalGetSessionDevPts(pty_sid), master_h);

    // Non-owned manual bind + duplicate rejection + unbind leaves caller's master handle open.
    DevPtsHandle ext_master = kInvalidDevPtsHandle;
    EXPECT_EQ(DevPtsOpenPtmx(50u, &ext_master), kDevPtsOk);
    const ConsoleSessionId s_manual = TerminalCreateSession("manual");
    EXPECT_NE(s_manual, kConsoleSessionInvalid);
    EXPECT_TRUE(TerminalBindDevPtsSession(s_manual, ext_master, /*owns_handle=*/false));
    EXPECT_TRUE(TerminalSessionIsPtyBacked(s_manual));
    EXPECT_FALSE(TerminalBindDevPtsSession(kConsoleSessionDefault, ext_master, /*owns_handle=*/true));
    EXPECT_FALSE(TerminalSessionIsPtyBacked(kConsoleSessionDefault));
    EXPECT_TRUE(TerminalUnbindDevPtsSession(s_manual));
    EXPECT_FALSE(TerminalSessionIsPtyBacked(s_manual));

    // After unbinding from s_manual, ext_master can be cleanly bound to another session.
    EXPECT_TRUE(TerminalBindDevPtsSession(kConsoleSessionDefault, ext_master, /*owns_handle=*/false));
    EXPECT_TRUE(TerminalSessionIsPtyBacked(kConsoleSessionDefault));
    EXPECT_TRUE(TerminalUnbindDevPtsSession(kConsoleSessionDefault));
    EXPECT_FALSE(TerminalSessionIsPtyBacked(kConsoleSessionDefault));

    DevPtsHandleInfo ext_info{};
    EXPECT_TRUE(DevPtsGetHandleInfo(ext_master, &ext_info));
    EXPECT_EQ(ext_info.kind, DevPtsHandleKind::Master);
    EXPECT_FALSE(ext_info.hangup);

    // Fill remaining Terminal session slot (total kMaxTerminalSessions = 4) and
    // verify the 5th attempt fails without leaking a PTY pair or DevPtsHandle.
    const ConsoleSessionId s_fill = TerminalCreateSession("fill");
    EXPECT_NE(s_fill, kConsoleSessionInvalid);
    EXPECT_EQ(TerminalSessionCount(), kMaxTerminalSessions);

    const u32 handles_before_sat = DevPtsActiveHandleCount();
    const u32 ptys_before_sat = PtyActiveCount();
    DevPtsHandle sat_master = kInvalidDevPtsHandle;
    u32 sat_pts = kInvalidPtyId;
    EXPECT_EQ(TerminalOpenPtySession("overflow", 60u, &sat_master, &sat_pts), kConsoleSessionInvalid);
    EXPECT_FALSE(sat_master.IsValid());
    EXPECT_EQ(sat_pts, kInvalidPtyId);
    EXPECT_EQ(DevPtsActiveHandleCount(), handles_before_sat);
    EXPECT_EQ(PtyActiveCount(), ptys_before_sat);

    // Clean teardown releases every session, PTY pair, and handle.
    EXPECT_TRUE(TerminalCloseSession(s_fill));
    EXPECT_TRUE(TerminalCloseSession(s_manual));
    EXPECT_EQ(DevPtsCloseHandle(ext_master), kDevPtsOk);
    EXPECT_EQ(DevPtsCloseHandle(slave_h), kDevPtsOk);
    EXPECT_TRUE(TerminalCloseSession(pty_sid));

    EXPECT_EQ(TerminalActiveSession(), kConsoleSessionDefault);
    EXPECT_EQ(TerminalSessionCount(), 1u);
    EXPECT_EQ(DevPtsActiveHandleCount(), 0u);
    EXPECT_EQ(PtyActiveCount(), 0u);
}

// ===========================================================================
// 2. Resize Forwarding (`TIOCSWINSZ` + `SIGWINCH`), Keystrokes & Output Pump
// ===========================================================================

void TestTerminalPtyResizeKeystrokesAndPump()
{
    ResetEnvironment();
    TerminalInit(1u);

    DevPtsHandle master_h = kInvalidDevPtsHandle;
    u32 pts_id = kInvalidPtyId;
    const ConsoleSessionId pty_sid = TerminalOpenPtySession("pty-io", 70u, &master_h, &pts_id);
    EXPECT_NE(pty_sid, kConsoleSessionInvalid);

    DevPtsHandle slave_h = kInvalidDevPtsHandle;
    EXPECT_EQ(DevPtsOpenPts(pts_id, 70u, &slave_h), kDevPtsOk);

    // Register SIGWINCH observer before resizing.
    u32 winch_count = 0u;
    PtyWinsize last_winch{};
    struct WinchCtx
    {
        u32* count;
        PtyWinsize* ws;
    } wctx{&winch_count, &last_winch};
    auto on_winch = [](PtyId, const PtyWinsize& ws, void* ctx)
    {
        auto* w = static_cast<WinchCtx*>(ctx);
        ++(*w->count);
        *w->ws = ws;
    };
    EXPECT_TRUE(PtyRegisterWinchCallback(pts_id, on_winch, &wctx));

    // Zero dimensions rejected cleanly.
    EXPECT_FALSE(TerminalResizeSession(pty_sid, 0u, 24u, 0u, 0u));
    EXPECT_FALSE(TerminalResizeSession(pty_sid, 80u, 0u, 0u, 0u));
    EXPECT_EQ(winch_count, 0u);

    // Valid resize forwards rows, cols, xpixel, ypixel via TIOCSWINSZ and fires SIGWINCH.
    EXPECT_TRUE(TerminalResizeSession(pty_sid, 90u, 30u, 720u, 300u));
    EXPECT_EQ(winch_count, 1u);
    EXPECT_EQ(last_winch.cols, static_cast<u16>(90u));
    EXPECT_EQ(last_winch.rows, static_cast<u16>(30u));
    EXPECT_EQ(last_winch.xpixel, static_cast<u16>(720u));
    EXPECT_EQ(last_winch.ypixel, static_cast<u16>(300u));

    DevPtsWinsize queried{};
    EXPECT_EQ(DevPtsIoctl(slave_h, kIoctlTiocgwinsz, &queried, sizeof(queried)), kDevPtsOk);
    EXPECT_EQ(queried.ws_col, static_cast<u16>(90u));
    EXPECT_EQ(queried.ws_row, static_cast<u16>(30u));
    EXPECT_EQ(queried.ws_xpixel, static_cast<u16>(720u));
    EXPECT_EQ(queried.ws_ypixel, static_cast<u16>(300u));

    // Oversized resize clamps safely to (kMaxCols, kMaxRows).
    EXPECT_TRUE(TerminalResizeSession(pty_sid, 999u, 999u, 1600u, 900u));
    EXPECT_EQ(DevPtsIoctl(slave_h, kIoctlTiocgwinsz, &queried, sizeof(queried)), kDevPtsOk);
    EXPECT_EQ(queried.ws_col, static_cast<u16>(kMaxCols));
    EXPECT_EQ(queried.ws_row, static_cast<u16>(kMaxRows));
    EXPECT_TRUE(PtyRegisterWinchCallback(pts_id, nullptr, nullptr));

    // Switch to PTY session and test cooked keystroke input + Ctrl+C SIGINT.
    EXPECT_TRUE(TerminalSwitchSession(pty_sid));

    u32 sigint_count = 0u;
    auto on_sig = [](PtyId, PtySignalEvent sig, void* ctx)
    {
        if (sig == PtySignalEvent::SigInt)
        {
            ++(*static_cast<u32*>(ctx));
        }
    };
    EXPECT_TRUE(PtyRegisterSignalCallback(pts_id, on_sig, &sigint_count));

    const char cmd[] = "ls -la\n";
    for (u32 i = 0u; cmd[i] != '\0'; ++i)
    {
        EXPECT_TRUE(TerminalFeedChar(cmd[i]));
    }
    u8 slave_buf[64] = {};
    const i64 nread = DevPtsRead(slave_h, slave_buf, sizeof(slave_buf));
    EXPECT_EQ(nread, 7);
    EXPECT_EQ(std::memcmp(slave_buf, "ls -la\n", 7u), 0);

    // Ctrl+C (0x03) triggers SIGINT through PTY line discipline.
    EXPECT_TRUE(TerminalFeedChar(static_cast<char>(0x03)));
    EXPECT_EQ(sigint_count, 1u);
    EXPECT_TRUE(PtyRegisterSignalCallback(pts_id, nullptr, nullptr));

    // Drain any echoed bytes, switch PTY to raw mode, and verify arrow keys emit ANSI CSI.
    (void)TerminalPumpPtySessions();
    PtyTermios raw = PtyMakeRawTermios();
    EXPECT_EQ(DevPtsIoctl(slave_h, kIoctlTcsets, &raw, sizeof(raw)), kDevPtsOk);

    EXPECT_TRUE(TerminalFeedArrow(duetos::drivers::input::kKeyArrowUp));
    EXPECT_TRUE(TerminalFeedArrow(duetos::drivers::input::kKeyArrowDown));
    EXPECT_TRUE(TerminalFeedArrow(duetos::drivers::input::kKeyArrowLeft));
    EXPECT_TRUE(TerminalFeedArrow(duetos::drivers::input::kKeyArrowRight));
    const i64 arrow_n = DevPtsRead(slave_h, slave_buf, sizeof(slave_buf));
    EXPECT_EQ(arrow_n, 12);
    EXPECT_EQ(std::memcmp(slave_buf, "\x1b[A\x1b[B\x1b[D\x1b[C", 12u), 0);

    // Slave writes ANSI clear + 2 lines -> TerminalPumpPtySessions populates VT grid.
    const char slave_out[] = "\x1b[2J\x1b[1;1HHello PTY\r\nLineTwo";
    EXPECT_EQ(DevPtsWrite(slave_h, reinterpret_cast<const u8*>(slave_out), std::strlen(slave_out)),
              static_cast<i64>(std::strlen(slave_out)));
    const u32 pumped = TerminalPumpPtySessions();
    EXPECT_EQ(pumped, static_cast<u32>(std::strlen(slave_out)));

    char lines[4][64] = {};
    const u32 got_lines = TerminalSnapshotRecentLines(&lines[0][0], 4u, 64u);
    EXPECT_EQ(got_lines, 2u);
    EXPECT_STREQ(lines[0], "Hello PTY");
    EXPECT_STREQ(lines[1], "LineTwo");

    // Non-PTY boot ConsoleMux session 0 stays 100% isolated from PTY output.
    EXPECT_TRUE(TerminalSwitchSession(kConsoleSessionDefault));
    TerminalClearScreen();
    ConsoleMuxWriteSessionStr(kConsoleSessionDefault, "BOOT_SHELL");
    char s0_lines[2][64] = {};
    const u32 s0_got = TerminalSnapshotRecentLines(&s0_lines[0][0], 2u, 64u);
    EXPECT_EQ(s0_got, 1u);
    EXPECT_STREQ(s0_lines[0], "BOOT_SHELL");

    EXPECT_EQ(DevPtsCloseHandle(slave_h), kDevPtsOk);
    EXPECT_TRUE(TerminalCloseSession(pty_sid));
    EXPECT_EQ(DevPtsActiveHandleCount(), 0u);
    EXPECT_EQ(PtyActiveCount(), 0u);
}

// ===========================================================================
// 3. Preserved `TerminalSelfTest()` Invariant
// ===========================================================================

void TestTerminalSelfTestPasses()
{
    ResetEnvironment();
    TerminalInit(2u);
    TerminalSelfTest();
    EXPECT_TRUE(TerminalSelfTestPassed());
    EXPECT_TRUE(g_crypto_serial.find("[terminal-selftest] PASS\n") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("[terminal-selftest] FAIL") == std::string::npos);
    EXPECT_EQ(DevPtsActiveHandleCount(), 0u);
    EXPECT_EQ(PtyActiveCount(), 0u);
}

// ===========================================================================
// 4. Apps Localization (`i18n::LookupString`) & `GlobalA11yCompositor` Binding
//    Across Terminal, Device Manager, and Notes
// ===========================================================================

void TestAppsLocalizationAndA11yBridge()
{
    ResetEnvironment();

    // Register all three apps on session 0:
    //   - Terminal with WindowHandle 0 -> a11y_win_id = 1u (validates 0-handle bias!)
    //   - Device Manager with a11y_win_id = 2u
    //   - Notes with a11y_win_id = 3u
    TerminalInit(0u);
    EXPECT_TRUE(duetos::apps::devicemgr::detail::RegisterDeviceMgrA11y(2u, 0u));
    EXPECT_TRUE(duetos::apps::notes::detail::RegisterNotesA11y(3u, 0u));

    auto& a11y = GlobalA11yCompositor();
    EXPECT_EQ(a11y.WindowCount(), 3u);

    const u32 term_win_node = a11y.ResolveNode(1u);
    const u32 term_lbl_node = a11y.ResolveNode(1u, 1u);
    const u32 dm_win_node = a11y.ResolveNode(2u);
    const u32 dm_hdr_node = a11y.ResolveNode(2u, duetos::apps::devicemgr::detail::kDmA11yWidgetHeader);
    const u32 dm_ok_node = a11y.ResolveNode(2u, duetos::apps::devicemgr::detail::kDmA11yWidgetStatus);
    const u32 notes_win_node = a11y.ResolveNode(3u);
    const u32 notes_open_node = a11y.ResolveNode(3u, duetos::apps::notes::detail::kNotesA11yWidgetOpen);
    const u32 notes_save_node = a11y.ResolveNode(3u, duetos::apps::notes::detail::kNotesA11yWidgetSave);
    const u32 notes_find_node = a11y.ResolveNode(3u, duetos::apps::notes::detail::kNotesA11yWidgetFind);
    const u32 notes_close_node = a11y.ResolveNode(3u, duetos::apps::notes::detail::kNotesA11yWidgetClose);

    EXPECT_NE(term_win_node, kInvalidNodeId);
    EXPECT_NE(term_lbl_node, kInvalidNodeId);
    EXPECT_NE(dm_win_node, kInvalidNodeId);
    EXPECT_NE(dm_hdr_node, kInvalidNodeId);
    EXPECT_NE(dm_ok_node, kInvalidNodeId);
    EXPECT_NE(notes_win_node, kInvalidNodeId);
    EXPECT_NE(notes_open_node, kInvalidNodeId);
    EXPECT_NE(notes_save_node, kInvalidNodeId);
    EXPECT_NE(notes_find_node, kInvalidNodeId);
    EXPECT_NE(notes_close_node, kInvalidNodeId);

    // Check EnUs initial strings across all 3 apps.
    A11yNode snap{};
    char dm_hdr[64] = {};
    duetos::apps::devicemgr::detail::FormatDeviceMgrHeader(dm_hdr, sizeof(dm_hdr), 0u);
    EXPECT_STREQ(TerminalHeaderText(), "Terminal");
    EXPECT_STREQ(dm_hdr, "Device Manager");
    EXPECT_STREQ(duetos::apps::devicemgr::detail::DeviceMgrOkStatusLabel(0u), "OK");
    EXPECT_STREQ(duetos::apps::notes::detail::NotesOpenButtonLabel(0u), "Open File");
    EXPECT_STREQ(duetos::apps::notes::detail::NotesSaveButtonLabel(0u), "Save File");
    EXPECT_STREQ(duetos::apps::notes::detail::NotesFindPlaceholderLabel(0u), "Search...");
    EXPECT_STREQ(duetos::apps::notes::detail::NotesCloseLabel(0u), "Close");

    EXPECT_TRUE(GetNode(term_win_node, &snap));
    EXPECT_STREQ(snap.name, "Terminal");
    EXPECT_TRUE(GetNode(dm_win_node, &snap));
    EXPECT_STREQ(snap.name, "Device Manager");
    EXPECT_TRUE(GetNode(notes_win_node, &snap));
    EXPECT_STREQ(snap.name, "Notes");
    EXPECT_TRUE(GetNode(notes_open_node, &snap));
    EXPECT_STREQ(snap.name, "Open File");
    EXPECT_TRUE(GetNode(notes_save_node, &snap));
    EXPECT_STREQ(snap.name, "Save File");

    // Verify all 4 non-English built-in locales refresh both UI chrome strings
    // and bound A11yCompositorBridge accessible names cleanly.
    struct LocaleCase
    {
        LocaleId locale;
        const char* term;
        const char* dm;
        const char* ok;
        const char* open;
        const char* save;
        const char* search;
        const char* close;
    };

    constexpr LocaleCase kCases[] = {
        {LocaleId::EsEs, "Terminal", "Administrador de dispositivos", "Aceptar", "Abrir archivo", "Guardar archivo",
         "Buscar...", "Cerrar"},
        {LocaleId::FrFr, "Terminal", "Gestionnaire de p\xC3\xA9riph\xC3\xA9riques", "OK", "Ouvrir un fichier",
         "Enregistrer le fichier", "Rechercher...", "Fermer"},
        {LocaleId::DeDe, "Terminal", "Ger\xC3\xA4te-Manager", "OK",
         ("Datei \xC3\xB6"
          "ffnen"),
         "Datei speichern", "Suchen...",
         ("Schlie\xC3\x9F"
          "en")},
        {LocaleId::JaJp, "\xE3\x82\xBF\xE3\x83\xBC\xE3\x83\x9F\xE3\x83\x8A\xE3\x83\xAB",
         ("\xE3\x83\x87\xE3\x83\x90\xE3\x82\xA4\xE3\x82\xB9"
          "\xE3\x83\x9E\xE3\x83\x8D\xE3\x83\xBC\xE3\x82\xB8\xE3\x83\xA3\xE3\x83\xBC"),
         "OK", "\xE3\x83\x95\xE3\x82\xA1\xE3\x82\xA4\xE3\x83\xAB\xE3\x82\x92\xE9\x96\x8B\xE3\x81\x8F",
         "\xE3\x83\x95\xE3\x82\xA1\xE3\x82\xA4\xE3\x83\xAB\xE3\x82\x92\xE4\xBF\x9D\xE5\xAD\x98",
         "\xE6\xA4\x9C\xE7\xB4\xA2...", "\xE9\x96\x89\xE3\x81\x98\xE3\x82\x8B"},
    };

    for (const auto& tc : kCases)
    {
        EXPECT_TRUE(SetSessionLocale(0u, tc.locale));
        TerminalRefreshLocalization(0u);
        duetos::apps::devicemgr::detail::FormatDeviceMgrHeader(dm_hdr, sizeof(dm_hdr), 0u);

        EXPECT_STREQ(TerminalHeaderText(), tc.term);
        EXPECT_STREQ(dm_hdr, tc.dm);
        EXPECT_STREQ(duetos::apps::devicemgr::detail::DeviceMgrOkStatusLabel(0u), tc.ok);
        EXPECT_STREQ(duetos::apps::notes::detail::NotesOpenButtonLabel(0u), tc.open);
        EXPECT_STREQ(duetos::apps::notes::detail::NotesSaveButtonLabel(0u), tc.save);
        EXPECT_STREQ(duetos::apps::notes::detail::NotesFindPlaceholderLabel(0u), tc.search);
        EXPECT_STREQ(duetos::apps::notes::detail::NotesCloseLabel(0u), tc.close);

        // A11y nodes refreshed across all 3 windows (10 bound nodes total).
        EXPECT_TRUE(GetNode(term_win_node, &snap));
        EXPECT_STREQ(snap.name, tc.term);
        EXPECT_TRUE(GetNode(term_lbl_node, &snap));
        EXPECT_STREQ(snap.name, tc.term);
        EXPECT_TRUE(GetNode(dm_win_node, &snap));
        EXPECT_STREQ(snap.name, tc.dm);
        EXPECT_TRUE(GetNode(dm_hdr_node, &snap));
        EXPECT_STREQ(snap.name, tc.dm);
        EXPECT_TRUE(GetNode(dm_ok_node, &snap));
        EXPECT_STREQ(snap.name, tc.ok);
        // Notes window must stay "Notes" (never mis-bound to MsgId::Files).
        EXPECT_TRUE(GetNode(notes_win_node, &snap));
        EXPECT_STREQ(snap.name, "Notes");
        EXPECT_TRUE(GetNode(notes_open_node, &snap));
        EXPECT_STREQ(snap.name, tc.open);
        EXPECT_TRUE(GetNode(notes_save_node, &snap));
        EXPECT_STREQ(snap.name, tc.save);
        EXPECT_TRUE(GetNode(notes_find_node, &snap));
        EXPECT_STREQ(snap.name, tc.search);
        EXPECT_TRUE(GetNode(notes_close_node, &snap));
        EXPECT_STREQ(snap.name, tc.close);
    }

    // Closing all 3 windows destroys every owned a11y node with zero leaks.
    EXPECT_TRUE(a11y.CloseWindow(1u));
    EXPECT_TRUE(a11y.CloseWindow(2u));
    EXPECT_TRUE(a11y.CloseWindow(3u));
    EXPECT_EQ(a11y.WindowCount(), 0u);
    EXPECT_EQ(NodeCount(), 0u);
}

} // namespace

int main()
{
    TestTerminalPtyBindLifecycleAndGuards();
    TestTerminalPtyResizeKeystrokesAndPump();
    TestTerminalSelfTestPasses();
    TestAppsLocalizationAndA11yBridge();
    return duetos_host_test::finish_main("test_apps_i18n_terminal_wave22");
}
