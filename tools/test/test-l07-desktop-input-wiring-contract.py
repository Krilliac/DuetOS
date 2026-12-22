#!/usr/bin/env python3
"""Contract: the desktop input readers tag Remote events and the secure
attention chord refuses them (lane L07-user-isolation).

WHY
    The host tests drive the pure helpers (SecureAttentionChordAllowed, the
    drsh Remote tagging) and the boot self-test drives DesktopInputLine, but
    none of them would notice a revert of the reader wiring: deleting the
    DesktopInputLine in KbdReaderTask / MouseReaderTask, or the Remote check in
    the Ctrl+Alt+K branch, would leave every other check green while a drsh
    desktop client again acts as the local console.
    K1  KbdReaderTask builds a DesktopInputLine from ev.source and drops the
        event when the bind failed.
    K2  MouseReaderTask builds a DesktopInputLine from p.source and drops the
        packet when the bind failed.
    K3  The Ctrl+Alt+K branch checks SecureAttentionChordAllowed(ev.source)
        and DesktopInputChannel() before it calls AuthLogout.
    K4  MouseReaderTask takes its packets through AcquireArbitratedPacket
        (button state per input line), records each delivery, and feeds the
        widget table and the per-app pointer handlers only through the guarded
        route_to_apps path. The behaviour is in tests/host/
        test_pointer_line_guard.cpp; this pins that the reader uses it.
    K5  The gate's focus setters, LoginSwitchUser and LoginLock refuse a
        non-Local input line.
    K6  Deferred dialog / drag-and-drop callbacks are drained only through the
        helpers that bind the Remote line, and the drivers refuse a Remote
        item on the Local line.
    K7  Only Local input stamps the idle auto-lock clock.
    K8  Every shell edit entry point opens a ShellRemoteEditScope before it
        touches the line, and ShellSubmit takes the Remote mark inside the
        snapshot hold and binds Remote around Dispatch. The behaviour is in
        tests/host/test_w3s_e2_shell.cpp (TestL07*).
    K9  Quick Launcher and Aero start menu actions run only through the
        *OnItsLine helpers, and every feed entry of both overlays records the
        feeding line. The behaviour is in tests/host/test_l07_overlay_line.cpp.
    K10 The Terminal PASTE menu item goes only through TerminalPasteClipboard
        (printable bytes only, Remote line for a clipboard the console did not
        write); every clipboard store records its origin, the Win32 syscall
        writes as untrusted, and nothing else pastes the clipboard into the
        shell. The behaviour is in tests/host/test_w3s_e2_shell.cpp
        (TestL07Clipboard*, TestL07PasteNeverSubmits).
    K11 A classic popup menu action (start menu, context menus) is dispatched
        by the readers only through DispatchBootMenuActionOnItsLine with the
        menu's line mark, and every menu.cpp entry that opens, navigates or
        re-highlights the menu records the feeding line. The behaviour is in
        tests/host/test_l07_overlay_line.cpp (the popup menu block).
    K12 An on-screen keyboard key is queued on the line of the pointer that
        pressed it: the kernel OskHandleMouse records the dispatching line
        before it feeds the keyboard, the press path stamps the emitted key,
        and the default sink injects only what OskToKeyEvent built (which
        copies the line). Every KeyboardInjectEvent caller is classified, so
        a new injector cannot arrive untagged. The behaviour is in
        tests/host/test_osk_input_line.cpp.

USAGE
    python3 tools/test/test-l07-desktop-input-wiring-contract.py
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = (ROOT / "kernel" / "core" / "boot_tasks.cpp").read_text(encoding="utf-8")


class DesktopInputWiring(unittest.TestCase):
    def test_kbd_reader_binds_line(self) -> None:
        m = re.search(
            r"DesktopInputLine\s+\w+\(\s*ev\.source\s*==\s*duetos::drivers::input::InputSource::Remote\s*\);\s*"
            r"if\s*\(\s*!\w+\.ok\(\)\s*\)\s*continue;",
            SRC,
        )
        self.assertIsNotNone(m, "KbdReaderTask lost its DesktopInputLine(ev.source) + ok() drop")

    def test_mouse_reader_binds_line(self) -> None:
        m = re.search(
            r"DesktopInputLine\s+\w+\(\s*p\.source\s*==\s*duetos::drivers::input::InputSource::Remote\s*\);\s*"
            r"if\s*\(\s*!\w+\.ok\(\)\s*\)\s*\{(?:\s*//[^\n]*\n)*\s*if\s*\(cancel_packet\)\s*"
            r"line_deferred\.valid\s*=\s*false;\s*continue;\s*\}",
            SRC,
        )
        self.assertIsNotNone(
            m, "MouseReaderTask lost its DesktopInputLine(p.source) + ok() drop (or the deferred-packet drop)"
        )

    def test_mouse_reader_arbitrates_button_state_per_line(self) -> None:
        reader = SRC[SRC.index("\nvoid MouseReaderTask(void*)") :]
        reader = reader[: reader.index("\nvoid WinTimerTickerTask(void*)")]
        # Every packet comes through the arbiter; nothing reads the ring directly.
        self.assertEqual(reader.count("AcquireArbitratedPacket("), 1)
        self.assertEqual(reader.count("AcquireCoalescedPacket(pending)"), 1)
        self.assertNotIn("Ps2MouseReadPacket", reader)
        acquire = reader.index("AcquireArbitratedPacket(")
        bind = reader.index("DesktopInputLine input_line(")
        deliver = reader.index("line_arbiter.desktop.Deliver(p.source, buttons_eff);")
        # The one place that finds the button edges, for every surface.
        edge = reader.index("pointer.Step(duetos::drivers::video::OverlaySurfaceAt(cx, cy), left_down, right_down);")
        self.assertLess(acquire, bind)
        self.assertLess(bind, deliver)
        self.assertLess(deliver, edge)
        # Asked before the packet is recorded: a button that was down already is no press of an app.
        self.assertLess(reader.index("const u8 apps_buttons = line_arbiter.AppsButtons(buttons_eff);"), deliver)
        self.assertEqual(reader.count("duetos::u8 app_mask = apps_buttons;"), 1)
        # The display-mode skip drops the packet waiting behind a cancel packet too.
        tty = reader[reader.index("DisplayMode::Tty") : edge]
        self.assertRegex(tty, r"if\s*\(cancel_packet\)\s*line_deferred\.valid\s*=\s*false;\s*continue;")
        # The widget table and the app handlers are fed only inside route_to_apps.
        lam = reader[reader.index("auto route_to_apps = [&]") :]
        lam = lam[: lam.index("\n        };\n")]
        outside = reader.replace(lam, "")
        # Each app with its window, and only the one on top is told where the pointer is.
        rows = re.findall(r"\{&(duetos::apps::\w+::\w+)Window,\s*&(duetos::apps::\w+::\w+)MouseInput\}", lam)
        self.assertEqual(len(rows), 18)
        self.assertTrue(all(window == mouse for window, mouse in rows), rows)
        self.assertEqual(lam.count("app.mouse_input(on_top ? cx : ~0u, on_top ? cy : ~0u, raw_mask);"), 1)
        self.assertEqual(lam.count("WidgetRouteMouse(cx, cy, eff_mask)"), 1)
        # (DbgMouseInput(cx, cy, true) is a press-edge call with no held state.)
        self.assertFalse("MouseInput(cx, cy, p.buttons" in outside, "an app handler is fed outside route_to_apps")
        self.assertEqual(len(re.findall(r"\w+MouseInput\(cx, cy,", outside)), 1)
        self.assertNotIn("WidgetRouteMouse(", re.sub(r"//[^\n]*", "", outside))
        # Two guarded call sites: the cancel packet, and the normal path.
        self.assertEqual(outside.count("route_to_apps("), 2)
        self.assertRegex(
            outside,
            r"if\s*\(cancel_packet\s*&&\s*line_arbiter\.apps\.Held\(\)\)\s*\{\s*route_to_apps\(0, 0\);\s*"
            r"line_arbiter\.apps\.Deliver\(duetos::drivers::input::InputSource::Remote, 0\);",
        )
        self.assertRegex(
            outside,
            r"if\s*\([^{}]*!apps_served\s*&&\s*!line_arbiter\.apps\.NeedsCancel\(p\.source\)\)\s*\{[^{}]*"
            r"route_to_apps\(app_mask, app_mask\);\s*line_arbiter\.apps\.Deliver\(p\.source, app_mask\);",
        )
        # The cancel is delivered after the gate branch returned.
        gate = outside.index("duetos::core::LoginFocusUsername();")
        self.assertLess(gate, outside.index("if (cancel_packet && line_arbiter.apps.Held())"))
        # Trailing-motion coalescing stays on the dispatched packet's line.
        self.assertIn("tail.source = current.source;", SRC)

    def test_deferred_callbacks_run_on_their_line(self) -> None:
        for name, probe in (("DialogDrainResolved", "DialogPendingNeedsRemoteLine"),
                            ("DndDrainResolved", "DndPendingNeedsRemoteLine")):
            # Only the binding helper calls the driver drain.
            self.assertEqual(SRC.count(f"duetos::drivers::video::{name}()"), 2, name)
            self.assertRegex(
                SRC,
                rf"if\s*\(duetos::drivers::video::{probe}\(\)\s*&&\s*"
                r"duetos::core::DesktopInputChannel\(\)\s*==\s*duetos::core::AuthChannel::Local\)\s*\{\s*"
                r"duetos::core::DesktopInputLine remote_line\(true\);\s*"
                rf"return remote_line\.ok\(\)\s*&&\s*duetos::drivers::video::{name}\(\);",
            )
        video = ROOT / "kernel" / "drivers" / "video"
        dialog = (video / "dialog.cpp").read_text(encoding="utf-8")
        self.assertIn("if (g_pending.remote && !on_remote_line)\n            return false;", dialog)
        self.assertEqual(dialog.count("NoteInputLine();"), 3)  # key, char, click
        self.assertEqual(dialog.count("g_state.remote = CalledFromRemoteLine();"), 2)  # both Open calls
        self.assertIn("g_pending.remote = g_state.remote;", dialog)
        dnd = (video / "dnd.cpp").read_text(encoding="utf-8")
        self.assertIn("if (g_pending_drop.remote && !on_remote_line)\n            return false;", dnd)

    def test_only_local_input_stamps_idle_clock(self) -> None:
        inp = ROOT / "kernel" / "drivers" / "input"
        for rel, var in (("ps2kbd.cpp", "ev"), ("ps2mouse.cpp", "p")):
            src = (inp / rel).read_text(encoding="utf-8")
            self.assertEqual(src.count("InputActivityStamp();"), 1, rel)
            self.assertRegex(
                src,
                rf"if\s*\({var}\.source\s*==\s*InputSource::Local\)\s*\{{\s*duetos::core::InputActivityStamp\(\);",
                rel,
            )

    def test_secure_attention_refuses_remote(self) -> None:
        start = SRC.index("(ev.code == 'k' || ev.code == 'K'))")
        # The lock body is LockScreenFromKeyboard (shared with the Ctrl+Alt+Del
        # secure screen's "lock"); the refusal must come before the chord calls it.
        logout = SRC.index("LockScreenFromKeyboard();", start)
        guard = SRC[start:logout]
        self.assertIn("SecureAttentionChordAllowed(ev.source)", guard)
        self.assertIn("DesktopInputChannel() != duetos::core::AuthChannel::Local", guard)
        self.assertIn("continue;", guard)
        helper = SRC[SRC.index("\nvoid LockScreenFromKeyboard()\n{") :]
        helper = helper[: helper.index("\n}\n")]
        self.assertIn("duetos::core::AuthLogout();", helper)
        # The chord is Local-only: OnScreen / Internal / Remote are all refused.
        src_h = (ROOT / "kernel" / "drivers" / "input" / "input_source.h").read_text(encoding="utf-8")
        self.assertIn("return source == InputSource::Local;", src_h)

    def test_gate_never_mints_remote_session(self) -> None:
        login = (ROOT / "kernel" / "security" / "login.cpp").read_text(encoding="utf-8")
        self.assertNotIn("kChannelRemote", login)
        self.assertNotIn("GateInputChannel", login)
        self.assertNotIn("AuthLoginOn(g_login.username, g_login.password, AuthChannel::Remote", login)
        feed = login[login.index("\nbool LoginFeedKey(u16 code)"):]
        feed = feed[: feed.index("\n}\n")]
        self.assertIn("DesktopInputChannel() == AuthChannel::Remote", feed)
        self.assertLess(feed.index("return true;"), feed.index("FeedKeyImpl(code)"))
        lock = login[login.index("\nvoid LoginLock()"):]
        lock = lock[: lock.index("g_login.locked")]
        self.assertIn("DesktopInputChannel() != AuthChannel::Local", lock)

    def test_gate_refuses_remote_focus_and_switch_user(self) -> None:
        login = (ROOT / "kernel" / "security" / "login.cpp").read_text(encoding="utf-8")
        for sig in ("\nvoid LoginFocusUsername()", "\nvoid LoginFocusPassword()"):
            body = login[login.index(sig) :]
            body = body[: body.index("\n}\n")]
            guard = body.index("if (DesktopInputChannel() != AuthChannel::Local)\n        return;")
            self.assertLess(guard, body.index("g_login.focus ="), sig)
        switch = login[login.index("\nvoid LoginSwitchUser()") :]
        switch = switch[: switch.index("\n}\n")]
        guard = switch.index("if (DesktopInputChannel() != AuthChannel::Local)")
        self.assertLess(guard, switch.index("LoginDesktopLogout("))
        self.assertLess(guard, switch.index("g_login.locked"))
        # The focus setters are the only gate entry the mouse reader has
        # besides LoginFeedKey (which drops Remote itself).
        reader = SRC[SRC.index("\nvoid MouseReaderTask(void*)") :]
        reader = reader[: reader.index("\nvoid WinTimerTickerTask(void*)")]
        calls = set(re.findall(r"duetos::core::(Login\w+)\(", reader))
        self.assertEqual(
            calls,
            {"LoginIsActive", "LoginHitTestSignInButton", "LoginFeedKey",
             "LoginHitTestPasswordField", "LoginFocusPassword", "LoginHitTestUsernameField", "LoginFocusUsername"},
        )

    def test_shell_edits_carry_the_remote_mark(self) -> None:
        shell = ROOT / "kernel" / "shell"
        src = (shell / "shell.cpp").read_text(encoding="utf-8")
        complete = (shell / "shell_complete.cpp").read_text(encoding="utf-8")
        for text, sig, first_write in (
            (src, "\nvoid ShellFeedChar(char c)", "g_input[len] = c;"),
            (src, "\nvoid ShellBackspace()", "g_input[len - 1u] = '\\0';"),
            (src, "\nvoid ShellHistoryPrev()", "g_history_lock"),
            (src, "\nvoid ShellHistoryNext()", "g_history_lock"),
            (complete, "\nvoid ShellTabComplete()", "SpinLockGuard input_guard(g_input_lock)"),
        ):
            body = text[text.index(sig) :]
            body = body[: body.index("\n}\n")]
            scope = body.index("ShellRemoteEditScope remote_edit;")
            self.assertLess(scope, body.index(first_write), sig)
            # The scope (it takes the auth ledger lock) opens outside the leaf g_input_lock.
            lock = "SpinLockGuard input_guard(g_input_lock)"
            if lock in body:
                self.assertLess(scope, body.index(lock), sig)
        # The completer writes the live line only in ExtendLine, which runs
        # only under ShellTabComplete (through the two completers it calls).
        self.assertEqual(complete.count("ExtendLine("), 3)  # definition + one call in each completer
        for name in ("CompleteCommandName(", "CompletePath("):
            self.assertEqual(complete.count(name), 2, name)  # definition + the call in ShellTabComplete
            tab = complete[complete.index("\nvoid ShellTabComplete()") :]
            self.assertIn(name, tab, name)
        # No other writer of the live line: shell.cpp (feeders and the
        # holds), shell_complete.cpp (under ShellTabComplete) and
        # shell_state.cpp (the locked swap ReplaceLine / history recall use).
        writers = set()
        # (g_input / g_len are declared in shell_internal.h.)
        for path in sorted((ROOT / "kernel").rglob("*.cpp")):
            text = path.read_text(encoding="utf-8", errors="replace")
            if '"shell/shell_internal.h"' not in text:
                continue
            if re.search(r"\bg_input\[[^\]]*\]\s*=[^=]|\bg_len\s*=[^=]|\+\+g_len|g_len\+\+|--g_len", text):
                writers.add(path.relative_to(ROOT).as_posix())
        self.assertEqual(
            writers,
            {"kernel/shell/shell.cpp", "kernel/shell/shell_complete.cpp", "kernel/shell/shell_state.cpp"},
        )
        submit = src[src.index("\nvoid ShellSubmit()") :]
        submit = submit[: submit.index("\n}\n")]
        hold_end = submit.index("ShellHoldPoint::SubmitReMarkChecked")
        take = submit.index("__atomic_exchange_n(&g_line_from_remote, false, __ATOMIC_SEQ_CST)")
        self.assertLess(submit.index("__atomic_load_n(&g_remote_edits, __ATOMIC_SEQ_CST)"), take)
        self.assertLess(take, hold_end)
        refuse = submit.index("if (serial_origin && remote_origin)")
        push = submit.index("HistoryPush(")
        bind = submit.index("AuthTaskChannelBind(task_id, AuthChannel::Remote)")
        self.assertIn("if (line_from_remote && own_line == AuthChannel::Local)", submit)
        self.assertLess(push, bind)
        dispatch = submit.index("Dispatch(line);")
        self.assertLess(refuse, push)
        self.assertIn("if (!remote_origin && !ShellLineHasSecret(", submit)
        self.assertLess(bind, dispatch)

    def test_overlay_actions_run_on_their_line(self) -> None:
        for name in ("ExecuteQuickLaunchAction", "ExecuteAeroStartAction"):
            calls = re.findall(rf"\b{name}\(([^)]*)\);", SRC)
            self.assertEqual(calls, ["act"], f"{name} is called outside its OnItsLine helper")
            helper = SRC[SRC.index(f"\nvoid {name}OnItsLine(") :]
            helper = helper[: helper.index("\n}\n")]
            self.assertIn("DesktopInputLine remote_line(needs_remote_line &&", helper)
            self.assertLess(helper.index("if (!remote_line.ok())"), helper.index(f"{name}(act);"))
            # Kbd and mouse reader each; the Quick Launcher's helper also
            # serves the Duet start menu (kbd + mouse again).
            want = 4 if name == "ExecuteQuickLaunchAction" else 2
            self.assertEqual(len(re.findall(rf"\b{name}OnItsLine\(\w+, \w+_remote\);", SRC)), want, name)
        video = ROOT / "kernel" / "drivers" / "video"
        for rel, var, sigs in (
            ("quick_launcher.cpp", "g_launcher_line",
             ("QuickLauncherFeedKey(", "QuickLauncherFeedChar(", "QuickLauncherFeedMouse(")),
            ("aero_start_menu.cpp", "g_menu_line",
             ("AeroStartMenuFeedKey(", "AeroStartMenuFeedChar(", "AeroStartMenuHandleMouse(")),
            ("duet_start_menu.cpp", "g_duet_line",
             ("DuetStartMenuFeedKey(", "DuetStartMenuFeedChar(", "DuetStartMenuHandleMouse(",
              "DuetStartMenuWheel(")),
        ):
            src = (video / rel).read_text(encoding="utf-8")
            self.assertEqual(src.count(f"{var}.Open(input::CurrentDesktopInputSource());"), 1, rel)
            for sig in sigs:
                body = src[src.index("\nbool " + sig) :]
                body = body[: body.index("\n}\n")]
                self.assertIn(f"{var}.Feed(input::CurrentDesktopInputSource());", body, sig)

    def test_popup_menu_actions_run_on_their_line(self) -> None:
        # The readers hand a fired row to the helper, never straight to the
        # dispatcher; the helper is the one caller with a menu-chosen action.
        self.assertEqual(len(re.findall(r"\bDispatchBootMenuAction\((?:fired|action)\b", SRC)), 1)
        self.assertEqual(
            re.findall(r"\bDispatchBootMenuActionOnItsLine\(([^()]*)\);", SRC),
            ["fired, ctx_before, window_identity_before, menu_remote", "action, ctx, window_identity, menu_remote"],
        )
        helper = SRC[SRC.index("\nvoid DispatchBootMenuActionOnItsLine(") :]
        helper = helper[: helper.index("\n}\n")]
        bind = helper.index("DesktopInputLine remote_line(needs_remote_line &&")
        refuse = helper.index("if (!remote_line.ok())")
        dispatch = helper.index("DispatchBootMenuAction(action, ctx, window_identity);")
        self.assertLess(bind, refuse)
        self.assertLess(refuse, dispatch)
        # A refused TrackPopupMenu pick still completes its waiting syscall.
        self.assertIn("TrackPopupCompleteFromKernel(0);", helper[refuse:dispatch])
        # Each reader reads the mark right after the call that may fire.
        for fire in (
            "video::MenuFeedKey(static_cast<duetos::u16>(ev.code));",
            "video::MenuItemAt(cx, cy);",
        ):
            self.assertEqual(SRC.count(fire), 1, fire)
            after = SRC[SRC.index(fire) + len(fire) :]
            self.assertTrue(
                after.lstrip().startswith("const bool menu_remote = duetos::drivers::video::MenuNeedsRemoteLine();"),
                fire,
            )
        # Nothing but the two readers activates a menu row.
        activators = re.compile(r"\bMenu(?:FeedKey|ActivateHover|ItemAt)\(")
        for path in sorted((ROOT / "kernel").rglob("*.cpp")):
            rel = path.relative_to(ROOT).as_posix()
            if rel in ("kernel/core/boot_tasks.cpp", "kernel/drivers/video/menu.cpp"):
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("//"))
            self.assertIsNone(activators.search(code), rel)
        menu = (ROOT / "kernel" / "drivers" / "video" / "menu.cpp").read_text(encoding="utf-8")
        self.assertEqual(menu.count("g_popup_line.Open(input::CurrentDesktopInputSource());"), 1)
        opened = menu[menu.index("\nvoid MenuOpen(") :]
        opened = opened[: opened.index("\n}\n")]
        self.assertIn("g_popup_line.Open(input::CurrentDesktopInputSource());", opened)
        for sig in (
            "void MenuOpenSubmenu(",
            "bool MenuPopSubmenu(",
            "u32 MenuItemAt(",
            "bool MenuTrackHoverAt(",
            "void MenuSetHover(",
            "void MenuMoveHover(",
            "u32 MenuFeedKey(",
        ):
            body = menu[menu.index("\n" + sig) :]
            body = body[: body.index("\n}\n")]
            self.assertIn("g_popup_line.Feed(input::CurrentDesktopInputSource());", body, sig)
        needs = menu[menu.index("\nbool MenuNeedsRemoteLine()") :]
        needs = needs[: needs.index("\n}\n")]
        self.assertIn("return g_popup_line.NeedsRemoteLine();", needs)
        # Writers of the highlight and the stack depth all sit in those
        # entries (MenuOpen, MenuOpenSubmenu, MenuPopSubmenu, MenuClose,
        # MenuTrackHoverAt, MenuSetHover, MenuMoveHover).
        self.assertEqual(len(re.findall(r"hovered_row = ", menu)), 9)
        self.assertEqual(len(re.findall(r"(?:\+\+|--)g_panel_depth|g_panel_depth = ", menu)), 6)

    def test_terminal_paste_keeps_the_clipboard_line(self) -> None:
        menu = (ROOT / "kernel" / "core" / "menu_dispatch.cpp").read_text(encoding="utf-8")
        case = menu[menu.index("    case 71: // PASTE") :]
        case = case[: case.index("    case 72:")]
        self.assertEqual(case.split(), "case 71: // PASTE TerminalPasteClipboard(); break;".split())
        paste = menu[menu.index("\nvoid TerminalPasteClipboard()") :]
        paste = paste[: paste.index("\n}\n")]
        origin = paste.index("WindowClipboardIsRemoteOrigin()")
        bind = paste.index("DesktopInputLine remote_line(remote_origin && own_line == duetos::core::AuthChannel::Local);")
        refuse = paste.index("if (!remote_line.ok())")
        strip = paste.index("if (c < 0x20 || c > 0x7E)")
        feed = paste.index("TerminalFeedChar(c);")
        self.assertLess(origin, bind)
        self.assertLess(bind, refuse)
        self.assertLess(refuse, strip)
        self.assertLess(strip, feed)
        self.assertEqual(paste.count("TerminalFeedChar("), 1)
        # The paste helper is the only place a clipboard read feeds the
        # Terminal or the shell: the other readers are Notes (text only), the
        # Browser (its address bar and the Assistant's question line take
        # printable ASCII and a paste never submits), the Win32 read syscall,
        # the rotate toast and the login scrub self-test.
        readers = set()
        feeders = re.compile(r"TerminalFeedChar(?:Direct)?\(|ShellFeedChar\(|ShellSubmit\(")
        for path in sorted((ROOT / "kernel").rglob("*.cpp")):
            text = path.read_text(encoding="utf-8", errors="replace")
            if re.search(r"WindowClipboard(?:GetText|HistoryGet)\(", text):
                rel = path.relative_to(ROOT).as_posix()
                readers.add(rel)
                if rel == "kernel/core/boot_tasks.cpp":
                    reads = re.findall(r"WindowClipboard(?:GetText|HistoryGet)\(([^)]*)\)", text)
                    self.assertEqual(reads, ["preview, sizeof(preview"], rel)
                elif rel not in ("kernel/core/menu_dispatch.cpp", "kernel/drivers/video/widget.cpp"):
                    self.assertIsNone(feeders.search(text), rel)
        self.assertEqual(
            readers,
            {"kernel/apps/browser.cpp", "kernel/apps/notes.cpp", "kernel/core/boot_tasks.cpp",
             "kernel/core/menu_dispatch.cpp", "kernel/drivers/video/widget.cpp", "kernel/security/login.cpp",
             "kernel/subsystems/win32/window_syscall.cpp"},
        )
        widget = (ROOT / "kernel" / "drivers" / "video" / "widget.cpp").read_text(encoding="utf-8")
        store = widget[widget.index("\nvoid ClipboardStore(const char* text, bool remote)") :]
        store = store[: store.index("\n}\n")]
        self.assertIn("ClipboardHistoryPushFront(prev, prev_len, prev_remote);", store)
        self.assertIn("g_clipboard_remote = remote;", store)
        # Writers of the active text: the declaration, ClipboardStore and the
        # history rotate (WindowClipboardClear scrubs through a volatile alias).
        write = r"\bg_clipboard\[[^\]]*\]\s*=[^=]"
        self.assertEqual(len(re.findall(write, widget)), 5)
        self.assertEqual(len(re.findall(write, store)), 2)
        self.assertIn(
            "ClipboardStore(text, input::CurrentDesktopInputSource() != input::InputSource::Local);", widget
        )
        rotate = widget[widget.index("\nbool WindowClipboardHistoryRotate()") :]
        rotate = rotate[: rotate.index("\n}\n")]
        self.assertIn("g_clipboard_remote = g_clipboard_hist[0].remote || remote_pick;", rotate)
        self.assertIn("ClipboardHistoryPushFront(old_active, old_active_len, old_active_remote);", rotate)
        self.assertEqual(len(re.findall(write, rotate)), 2)
        syscall = (ROOT / "kernel" / "subsystems" / "win32" / "window_syscall.cpp").read_text(encoding="utf-8")
        self.assertIn("WindowClipboardSetTextUntrusted(text);", syscall)
        self.assertNotIn("WindowClipboardSetText(", syscall)

    def test_osk_keys_keep_their_input_line(self) -> None:
        video = ROOT / "kernel" / "drivers" / "video"
        osk = (video / "osk.cpp").read_text(encoding="utf-8")
        conv = (video / "osk_key_event.h").read_text(encoding="utf-8")
        # The conversion copies the emitted key's line.
        body = conv[conv.index("constexpr input::KeyEvent OskToKeyEvent(const OskEmittedKey& ev) noexcept") :]
        body = body[: body.index("\n}\n")]
        self.assertIn(
            "ke.source = ev.source == input::InputSource::Local ? input::kKeySourceOnScreen : ev.source;", body
        )
        self.assertEqual(body.count("ke.source ="), 1)
        # The default sink injects only the converted event.
        sink = osk[osk.index("\nvoid DefaultKernelOskSink(") :]
        sink = sink[: sink.index("\n}\n")]
        self.assertIn("const input::KeyEvent ke = OskToKeyEvent(ev);", sink)
        self.assertEqual(sink.count("KeyboardInjectEvent("), 1)
        self.assertIn("input::KeyboardInjectEvent(ke);", sink)
        self.assertNotIn("KeyEvent ke = {}", sink)
        self.assertEqual(osk.count("KeyboardInjectEvent(ke)"), 1)
        # The press path stamps every emitted key with the state's line.
        press = osk[osk.index("\nbool OskPressKey(OskState& state, u32 row, u32 col) noexcept") :]
        press = press[: press.index("\n}\n")]
        stamp = press.index("ev.source = state.EmitSource();")
        self.assertLess(stamp, press.index("state.pressed_ev = ev;"))
        self.assertLess(stamp, press.index("state.emit_fn(ev, state.emit_ctx);"))
        # Each modifier change records the feeding line.
        for change in (
            "state.shift_state = CycleStickyModifier(state.shift_state);",
            "state.ctrl_state = CycleStickyModifier(state.ctrl_state);",
            "state.alt_state = CycleStickyModifier(state.alt_state);",
            "state.caps_lock = !state.caps_lock;",
        ):
            self.assertIn(change + "\n        state.NoteModifierChange();", press, change)
        # The kernel entry records the dispatching line before the feed. It is
        # the only kernel feed of the global keyboard (the second
        # OskFeedMouse(g_osk is the DUETOS_HOST_TEST build of the same entry).
        kernel_half, host_half = osk.split("#else // DUETOS_HOST_TEST")
        self.assertEqual(kernel_half.count("OskFeedMouse(g_osk,"), 1)
        self.assertEqual(host_half.count("OskFeedMouse(g_osk,"), 1)
        for call in ("OskPressKey(g_osk", "OskTapKey(g_osk", "OskReleaseKey(g_osk"):
            self.assertNotIn(call, osk)
        entry = kernel_half[kernel_half.index("\nbool OskHandleMouse(u32 x, u32 y, bool press_edge, bool release_edge)") :]
        entry = entry[: entry.index("\n}\n")]
        self.assertLess(
            entry.index("g_osk.feed_source = input::CurrentDesktopInputSource();"),
            entry.index("OskFeedMouse(g_osk,"),
        )
        self.assertEqual(osk.count("feed_source ="), 1)

    def test_every_key_injector_is_classified(self) -> None:
        # Who calls KeyboardInjectEvent, and what line its events carry. A new
        # caller fails here until it is added with its tagging.
        hardware = {  # the machine's own keyboards: Local by construction
            # HidKeyboardDeliverEvent, for USB, Bluetooth and virtio keyboards
            "kernel/drivers/input/hid_keyboard.cpp",
        }
        remote = {  # not a local keyboard: must tag Remote
            "kernel/net/drsh/drsh_desktop.cpp": "MakeRemoteKeyEvent(",
            "kernel/drivers/virtio/virtio_console.cpp": "ev.source = duetos::drivers::input::kKeySourceRemote;",
            "kernel/net/rdp_listener_platform.cpp": "ev.source = input::kKeySourceRemote;",
        }
        carried = {  # forwards the line of the input that produced the key
            "kernel/drivers/video/osk.cpp": "OskToKeyEvent(ev)",
        }
        internal = {  # kernel's own events: reader wake (kKeyNone), boot-time GUI fuzz / pentest
            "kernel/security/broker.cpp",
            "kernel/security/gui_fuzz.cpp",
            "kernel/security/pentest_gui.cpp",
        }
        # KeyboardUnreadEvent hands the event just read back to the reader,
        # unchanged (so with the source it came with): a prompt and the secure
        # screen that find the login gate up.
        unread = {"kernel/security/broker.cpp", "kernel/security/secure_attention.cpp"}
        callers = set()
        unread_callers = set()
        for path in sorted((ROOT / "kernel").rglob("*.cpp")):
            text = path.read_text(encoding="utf-8", errors="replace")
            code = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
            code = re.sub(r"//[^\n]*", "", code)
            for arg in re.findall(r"\bKeyboardUnreadEvent\(([^)]*)\)", code):
                if arg != "const KeyEvent& ev":  # its definition in ps2kbd.cpp
                    unread_callers.add(path.relative_to(ROOT).as_posix())
                    self.assertEqual(arg, "ev", path)
            if re.search(r"\bKeyboardInjectEvent\(", code) and not re.search(
                r"\nvoid KeyboardInjectEvent\(const KeyEvent& ev\)\n\{", code
            ):
                rel = path.relative_to(ROOT).as_posix()
                callers.add(rel)
                for table in (remote, carried):
                    if rel in table:
                        self.assertIn(table[rel], code, rel)
        self.assertEqual(callers, hardware | set(remote) | set(carried) | internal)
        self.assertEqual(unread_callers, unread)
        # The RDP listener's pointer packets carry the same Remote line as its keys.
        rdp = (ROOT / "kernel" / "net" / "rdp_listener_platform.cpp").read_text(encoding="utf-8")
        inject_mouse = rdp[rdp.index("\nvoid InjectMouse(") :]
        inject_mouse = inject_mouse[: inject_mouse.index("\n}\n")]
        self.assertLess(
            inject_mouse.index("pk.source = input::InputSource::Remote;"),
            inject_mouse.index("input::MouseInjectPacket(pk);"),
        )
        # The broker's wake is the no-op sentinel, not a key. Its prompt, ended by the login gate, hands the event it
        # read back (KeyboardUnreadEvent, above).
        broker = (ROOT / "kernel" / "security" / "broker.cpp").read_text(encoding="utf-8")
        self.assertEqual(broker.count("KeyboardInjectEvent("), 1)
        self.assertRegex(
            broker,
            r"bool PromptYieldsToGate\(const duetos::drivers::input::KeyEvent& ev,[^)]*\)\s*\{[^{}]*"
            r"duetos::drivers::input::KeyboardUnreadEvent\(ev\);",
        )
        self.assertRegex(
            broker,
            r"wake\.code = duetos::drivers::input::kKeyNone;\s*wake\.is_release = false;\s*"
            r"(?://[^\n]*\n\s*)*wake\.source = duetos::drivers::input::kKeySourceInternal;\s*"
            r"duetos::drivers::input::KeyboardInjectEvent\(wake\);",
        )


if __name__ == "__main__":
    unittest.main()
