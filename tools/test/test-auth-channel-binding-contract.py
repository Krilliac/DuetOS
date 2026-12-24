#!/usr/bin/env python3
"""Contract: every non-local kernel-shell feeder binds its input channel.

WHY
    `unlock --auth-store` (AuthReplaceUnreadableStore) and shell `login` /
    `su` (AuthLoginOn) act on the console a line was typed on
    (security/auth.h AuthChannel: Local, Serial, Remote). The shell learns it
    only from the per-task binding (AuthTaskChannelBind) that the feeder
    holds while the line runs; an unbound task counts as Local. So:
      - the serial-input pump binds Serial around ShellSubmit,
      - a drsh session task binds Remote around Dispatch and refuses to run
        a line it could not bind,
      - the shell has exactly one source of truth (the binding), with no
        task-name inference a renamed or new feeder could slip past,
      - the keyboard and COM1 share one line buffer, so every COM1 edit is
        bracketed by ShellSerialEditScope (marked before and after, counted
        while open) and ShellSubmit snapshots the line before reading that
        origin, both in one g_history_lock hold (a history wipe clears the
        mark under that lock, so it cannot land between them), and drops a
        line whose session was wiped after the snapshot instead of
        dispatching it: a marked line runs bound as Serial whoever submits it (a
        mixed line takes the lower trust); every clear of the mark (submit,
        Ctrl+C discard, history wipe, session switch) runs in the same
        g_history_lock hold that takes or drops the line it marks. COM1 edits
        never take that lock, so one can land or end anywhere inside the
        hold; the order inside it keeps COM1 text marked (over-marking a
        local line at worst; x86-64 TSO for the feeder's plain g_len): Ctrl+C
        and the wipe clear the mark BEFORE they drop the line; submit reads
        the open-edit count BEFORE taking the mark, then re-marks the next
        line when text or an open edit is left; a session switch takes the
        mark before the ring swap (outgoing line only) and again after it,
        count first, marking both lines for a mark raised during the swap,
      - history entries keep their origin: a recall of a COM1-typed entry
        (arrows, `!!`, `!N`, in ShellSubmit or nested in Dispatch) runs as
        Serial again,
      - a binding sits on the bound task's abandonable-ownership ledger, so
        the reaper releases the slot of a task killed mid-line, and claim /
        release run under a cancellation deferral (no leak window),
      - unlock --auth-store's final authority check and the account-table
        snapshot it writes happen under one g_auth_lock hold,
      - every shell admin gate is line-bound: role and session console come
        from one auth snapshot (AuthCurrentSession, one g_auth_lock hold) and
        must match the line's channel (AuthSnapshotAdminOnLine), so a COM1 or
        drsh line never borrows a keyboard admin's session; the installer's
        grant check uses the same snapshot and also refuses Remote sessions,
      - shell elevation leases are line-bound: RequireCap's lease path also
        needs the owner stamp `elevate` set for this line and session
        generation, and `elevate` drops another line's leases first,
      - `elevate` serves only the line that owns the session: one snapshot
        (AuthSnapshotOwnedByLine) is checked before `off`, the argument
        parse, the slot, the claim and any broker call; drsh lines never
        reach the broker (its prompt reads the local keyboard); the claim
        runs only after the cap / role parsed; the generation captured
        before the prompt is re-checked after the broker returns; the
        broker prompt names the console that asked; the RequireCap hint is
        shown only to a line `elevate` would serve,
      - desktop (GUI) admin gates and the guard prompt never read the
        console-global role: GUI gates require a Local admin session, the
        guard prompt reads one snapshot and re-checks its generation,
      - `logout` ends only the session it checked: after the owner check it
        calls AuthLogoutIfGeneration with the snapshot's generation (one
        g_auth_lock hold) and raises the gate (LoginReopenGate) only when that
        ended it, so a login on another console between the check and the
        logout survives; deleting the logged-in user ends its session in the
        deletion's own lock hold, and the desktop's quick-launch lock never
        logs out on its "no session" branch,
      - desktop (GUI) logouts end only a session opened at the local console
        and only the one they checked: Settings "Log out", the menu LOG OUT,
        the Aero Start lock and the locked gate's switch-user chord all go
        through LoginDesktopLogout (one snapshot, Local only, then
        AuthLogoutIfGeneration, then the gate in the mode the caller names:
        GUI for the desktop callers, the on-screen gate's mode for
        switch-user, never the stored mode for a desktop caller); LoginLock
        and LoginReopenGate (shell `logout`) take their mode from the display; the COM1 gate login's Local-then-
        Serial marking runs inside one compositor lock hold; the only plain
        AuthLogout calls left outside auth.cpp are the secure attention
        chord Ctrl+Alt+K (physical presence) and the broker boot self-test,
      - there is no separate session-channel getter to pair with AuthIsAdmin,
      - the session generation moves on every write to the session slot.

Behaviour of the binding table and of every session/request channel pairing:
tests/host/test_auth_persist_wave22.cpp; the snapshot, the generation and the
gate decisions: tests/host/test_auth_snapshot_as.cpp; the desktop logout
rule: tests/host/test_auth_gui_logout_gl.cpp.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LOGIN = (ROOT / "kernel/security/login.cpp").read_text(encoding="utf-8")
BOOT_TASKS = (ROOT / "kernel/core/boot_tasks.cpp").read_text(encoding="utf-8")
SERIAL = (ROOT / "kernel/core/serial_input.cpp").read_text(encoding="utf-8")
DRSH = (ROOT / "kernel/net/drsh/drsh_shell.cpp").read_text(encoding="utf-8")
SHELL_SEC = (ROOT / "kernel/shell/shell_security.cpp").read_text(encoding="utf-8")
SHELL = (ROOT / "kernel/shell/shell.cpp").read_text(encoding="utf-8")
SHELL_DISPATCH = (ROOT / "kernel/shell/shell_dispatch.cpp").read_text(encoding="utf-8")
SHELL_STATE = (ROOT / "kernel/shell/shell_state.cpp").read_text(encoding="utf-8")
AUTH = (ROOT / "kernel/security/auth.cpp").read_text(encoding="utf-8")
AUTH_H = (ROOT / "kernel/security/auth.h").read_text(encoding="utf-8")
INSTALLER = (ROOT / "kernel/fs/installer.cpp").read_text(encoding="utf-8")
GUARD = (ROOT / "kernel/security/guard.cpp").read_text(encoding="utf-8")
SHELL_DIR = ROOT / "kernel/shell"
KERNEL_DIR = ROOT / "kernel"


def body(src: str, signature: str) -> str:
    start = src.index(signature)
    return src[start : src.index("\n}", start) + 2]


def span(src: str, signature: str) -> tuple[int, int]:
    start = src.index(signature)
    return start, src.index("\n}", start) + 2


def strip_cpp_comments(src: str) -> str:
    """Blank // and /* */ comments (newlines kept, string literals untouched)."""

    def blank(m: re.Match[str]) -> str:
        text = m.group(0)
        return text if text[0] in "\"'" else re.sub(r"[^\n]", " ", text)

    return re.sub(r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|//[^\n]*|/\*.*?\*/', blank, src, flags=re.S)


class AuthChannelBindingContract(unittest.TestCase):
    def test_serial_pump_binds_serial_around_submit(self) -> None:
        bind = SERIAL.index("AuthTaskChannelBind(task_id, AuthChannel::Serial)")
        submit = SERIAL.index("ShellSubmit();", bind)
        unbind = SERIAL.index("AuthTaskChannelUnbind(task_id)", submit)
        self.assertLess(bind, submit)
        self.assertLess(submit, unbind)
        self.assertEqual(SERIAL.count("ShellSubmit();"), 1, "every submit must be bound")
        # A failed bind returns before the submit.
        refuse = SERIAL[bind:submit]
        self.assertIn("return;", refuse)

    def test_drsh_binds_remote_around_dispatch(self) -> None:
        bind = DRSH.index("AuthTaskChannelBind(task_id, duetos::core::AuthChannel::Remote)")
        dispatch = DRSH.index("shell::internal::Dispatch(line_buf)", bind)
        unbind = DRSH.index("AuthTaskChannelUnbind(task_id)", dispatch)
        self.assertLess(bind, dispatch)
        self.assertLess(dispatch, unbind)
        self.assertEqual(DRSH.count("shell::internal::Dispatch("), 1)
        self.assertRegex(DRSH[bind:dispatch], r"if \(bound\)")

    def test_shell_reads_only_the_binding(self) -> None:
        fn = body(SHELL_SEC, "duetos::core::AuthChannel ShellLineChannel()")
        self.assertIn("AuthTaskChannelOr(sched::CurrentTaskId(), duetos::core::AuthChannel::Local)", fn)
        self.assertNotIn("TaskName", fn)
        self.assertIsNone(re.search(r'StrEq\([^)]*"serial-input"', SHELL_SEC))

    def test_channel_sensitive_commands_use_the_line_channel(self) -> None:
        self.assertIn("AuthReplaceUnreadableStore(ShellLineChannel(), argv[2])", SHELL_SEC)
        self.assertGreaterEqual(SHELL_SEC.count("AuthLoginOn("), 3)  # su, login, login with new password
        self.assertIsNone(re.search(r"\bAuthLogin\(argv", SHELL_SEC))

    def test_every_serial_edit_is_bracketed(self) -> None:
        fn = body(SERIAL, "void HandleByte(")
        self.assertNotIn("ShellNoteSerialInput", SERIAL)
        for edit in ("ShellFeedChar(", "ShellBackspace();", "ShellTabComplete();", "ShellHistoryPrev();",
                     "ShellHistoryNext();"):
            self.assertEqual(fn.count(edit), 1, edit)
            at = fn.index(edit)
            prev = fn.rfind("ShellSerialEditScope serial_edit;", 0, at)
            self.assertNotEqual(prev, -1, f"{edit} not bracketed")
            # The scope opens right before the edit, in the same block.
            self.assertEqual(fn[prev + len("ShellSerialEditScope serial_edit;") : at].strip(), "", edit)
        begin = body(SHELL, "void ShellSerialEditBegin()")
        self.assertLess(begin.index("__atomic_fetch_add(&g_serial_edits"), begin.index("g_line_from_serial, true"))
        end = body(SHELL, "void ShellSerialEditEnd()")
        self.assertLess(end.index("g_line_from_serial, true"), end.index("__atomic_fetch_sub(&g_serial_edits"))

    def test_marked_line_runs_as_serial(self) -> None:
        fn = body(SHELL, "void ShellSubmit()")
        snapshot = fn.index("line[i] = g_input[i];")
        reset = fn.index("g_len = 0;", snapshot)
        take = fn.index("__atomic_exchange_n(&g_line_from_serial, false")
        edits = fn.index("__atomic_load_n(&g_serial_edits")
        bind = fn.index("AuthTaskChannelBind(task_id, AuthChannel::Serial)")
        dispatch = fn.index("Dispatch(line);")
        unbind = fn.index("AuthTaskChannelUnbind(task_id)", dispatch)
        # Snapshot and reset before the origin is read; the open-edit count
        # is read before the mark is taken (End marks, then decrements).
        self.assertLess(snapshot, reset)
        self.assertLess(reset, edits)
        self.assertLess(edits, take)
        self.assertLess(take, bind)
        self.assertLess(bind, dispatch)
        self.assertLess(dispatch, unbind)
        self.assertNotIn("Dispatch(g_input)", fn)
        # Bound only when the line is marked and no binding exists yet; a
        # failed bind discards the line instead of running it as Local.
        self.assertIn("line_from_serial && duetos::core::AuthTaskChannelOr(task_id, AuthChannel::Local) == "
                      "AuthChannel::Local", fn)
        refuse = fn[bind:dispatch]
        self.assertIn("return;", refuse)
        self.assertEqual(fn.count("Dispatch("), 1)
        # Line and origin come out of ONE g_history_lock hold. A wipe clears
        # the mark under that lock; reading it after the release let a wipe in
        # the gap turn a COM1 line into a Local one.
        hold = fn.index("SpinLockGuard guard(g_history_lock);")
        hold_end = fn.index("\n    }\n", hold)
        self.assertLess(hold, snapshot)
        self.assertLess(take, hold_end)
        self.assertLess(edits, hold_end)
        # A wipe after the snapshot drops the line: the generation is re-checked
        # under the lock after the bind, right before Dispatch, and the drop
        # path releases the binding and returns without dispatching.
        recheck = fn.index("wiped_since_snapshot = g_history_wipe_gen != submit_wipe_gen;")
        recheck_hold = fn.rindex("SpinLockGuard guard(g_history_lock);", 0, recheck)
        self.assertNotIn("\n    }\n", fn[recheck_hold:recheck])
        self.assertLess(bind, recheck_hold)
        self.assertLess(recheck, dispatch)
        drop = fn[recheck:dispatch]
        self.assertIn("if (wiped_since_snapshot)", drop)
        self.assertIn("AuthTaskChannelUnbind(task_id)", drop)
        self.assertIn("return;", drop)
        # History keeps the origin; a recalled COM1 entry runs as Serial.
        self.assertIn("HistoryRecallInto(line, recalled, sizeof(recalled), &recalled_serial)", fn)
        self.assertIn("line_from_serial = line_from_serial || recalled_serial;", fn)
        self.assertIn("submit_wipe_gen = g_history_wipe_gen;", fn)
        self.assertIn("HistoryPush(line, line_from_serial, &submit_wipe_gen)", fn)

    def test_history_recall_keeps_origin(self) -> None:
        for name in ("void ShellHistoryPrev()", "void ShellHistoryNext()"):
            fn = body(SHELL, name)
            self.assertLess(
                fn.index("HistoryEntryFromSerial(entry)"),
                fn.rindex("ReplaceLineIfWipeGen(entry, wipe_gen, &g_line_from_serial, from_serial)"),
                name,
            )
            self.assertIn("wipe_gen = g_history_wipe_gen;", fn, name)
        rep = body(SHELL_STATE, "bool ReplaceLineIfWipeGen(")
        self.assertIn("g_history_wipe_gen != expected_wipe_gen", rep)
        self.assertIn("__atomic_store_n(line_from_serial, true, __ATOMIC_SEQ_CST)", rep)
        start = SHELL_DISPATCH.index("if (line[0] == '!')")
        recall = SHELL_DISPATCH[start : SHELL_DISPATCH.index("        return;\n    }\n", start)]
        bind = recall.index("AuthTaskChannelBind(task_id, duetos::core::AuthChannel::Serial)")
        self.assertIn("&recalled_serial)", recall[:bind])
        self.assertLess(bind, recall.index("Dispatch(recalled);"))
        self.assertLess(recall.index("Dispatch(recalled);"), recall.index("AuthTaskChannelUnbind(task_id)"))
        push = body(SHELL_STATE, "bool HistoryPush(const char* line, bool from_serial, const u64* expected_wipe_gen)")
        self.assertIn("g_history_wipe_gen != *expected_wipe_gen", push)
        push_locked = body(SHELL_STATE, "void HistoryPushLocked(const char* line, bool from_serial)")
        self.assertIn("g_history_serial", push_locked)

    def test_mark_cleared_on_discard_and_parked_per_session(self) -> None:
        # Ctrl+C drops the line and its mark in ONE g_history_lock hold.
        # Clearing the mark after the buffer's hold let a complete COM1 edit
        # land in the fresh line in between; the late clear erased its mark
        # and a local Enter then ran COM1-typed text as Local.
        intr = body(SHELL, "void ShellInterruptLine()")
        self.assertEqual(intr.count("SpinLockGuard guard(g_history_lock)"), 1)
        self.assertNotIn("ReplaceLine(", intr)  # its own hold would split the two
        hold = intr.index("SpinLockGuard guard(g_history_lock);")
        hold_end = intr.index("\n    }\n", hold)
        self.assertLess(hold, intr.index("g_len = 0;"))
        self.assertLess(intr.index("VolatileZero(g_input, kInputMax);"), hold_end)
        clear_mark = intr.index("__atomic_store_n(&g_line_from_serial, false, __ATOMIC_SEQ_CST);")
        self.assertLess(hold, clear_mark)
        self.assertLess(clear_mark, hold_end)
        # Clear before drop: COM1 edits never take g_history_lock, so an edit
        # can land between any two statements of the hold. With the mark
        # cleared last, a complete edit landing after the drop kept its text
        # and lost its mark; cleared first, it can only over-mark.
        self.assertLess(clear_mark, intr.index("g_len = 0;"))
        self.assertLess(clear_mark, intr.index("VolatileZero(g_input, kInputMax);"))
        # No unlocked re-clear of the buffer or the mark after the hold.
        self.assertEqual(intr.count("g_len = 0;"), 1)
        self.assertEqual(intr.count("g_line_from_serial"), 1)
        self.assertNotIn("g_input[0]", intr)
        # The history wipe: every mark (live and parked) cleared before the
        # live line, the rings and the saved edit buffers are zeroed, all in
        # its one hold.
        wipe = body(SHELL, "void ShellHistorySecureWipe()")
        self.assertEqual(wipe.count("SpinLockGuard guard(g_history_lock)"), 1)
        wipe_hold = wipe.index("SpinLockGuard guard(g_history_lock);")
        wipe_clear = wipe.index("__atomic_store_n(&g_line_from_serial, false, __ATOMIC_SEQ_CST);")
        wipe_origins = wipe.index("HistoryOriginWipeAllLocked();")
        wipe_buffers = wipe.index("ShellMuxWipeAllHistory(LiveSessionView());")
        self.assertEqual([wipe_hold, wipe_clear, wipe_origins, wipe_buffers],
                         sorted([wipe_hold, wipe_clear, wipe_origins, wipe_buffers]))
        self.assertEqual(wipe.count("g_line_from_serial"), 1)
        # Submit: the open-edit count is read BEFORE the mark is taken. End
        # stores the mark before it decrements, so a count of 0 read first
        # means End's mark precedes the take. Taking first let an edit begun
        # before a Ctrl+C / wipe cleared the mark end between the take and
        # the count read (mark consumed as false, count already 0): its text
        # ran as Local. After the take, still in the hold, text or an open
        # edit left in the buffer re-marks the next line (an edit whose End
        # mark the take consumed leaves its text marked).
        sub = body(SHELL, "void ShellSubmit()")
        sub_hold = sub.index("SpinLockGuard guard(g_history_lock);")
        sub_hold_end = sub.index("\n    }\n", sub_hold)
        sub_zero = sub.index("VolatileZero(g_input, kInputMax);", sub_hold)
        sub_fence = sub.index("__atomic_thread_fence(__ATOMIC_SEQ_CST);", sub_zero)
        sub_edits = sub.index(
            "const bool edit_was_open = __atomic_load_n(&g_serial_edits, __ATOMIC_SEQ_CST) != 0u;", sub_fence)
        sub_take = sub.index(
            "const bool exchanged = __atomic_exchange_n(&g_line_from_serial, false, __ATOMIC_SEQ_CST);")
        sub_merge = sub.index("line_from_serial = exchanged || edit_was_open;", sub_take)
        left_len = sub.index("const u32 left_len = __atomic_load_n(&g_len, __ATOMIC_SEQ_CST);", sub_merge)
        recheck = sub.index(
            "if (left_len != 0u || __atomic_load_n(&g_serial_edits, __ATOMIC_SEQ_CST) != 0u)", left_len)
        remark = sub.index("__atomic_store_n(&g_line_from_serial, true, __ATOMIC_SEQ_CST);", recheck)
        sub_order = [sub_hold, sub_zero, sub_fence, sub_edits, sub_take, sub_merge, left_len, recheck, remark,
                     sub_hold_end]
        self.assertEqual(sub_order, sorted(sub_order))
        self.assertEqual(sub.count("__atomic_exchange_n(&g_line_from_serial"), 1)
        self.assertEqual(sub.count("__atomic_store_n(&g_line_from_serial, true"), 1)
        # Keystroke writers outside the lock never clear the mark.
        for name in ("void ShellFeedChar(char c)", "void ShellBackspace()"):
            self.assertNotIn("g_line_from_serial", body(SHELL, name), name)
        sw = body(SHELL, "bool ShellSwitchSession(")
        self.assertIn("HistoryOriginSwitchLocked(prev_sid, sid, outgoing)", sw)
        self.assertIn("__atomic_exchange_n(&g_line_from_serial, false", sw)
        self.assertEqual(sw.count("SpinLockGuard guard(g_history_lock)"), 1)
        # Switch: COM1 edits land or end anywhere in this hold too. The mark
        # is taken once BEFORE the ring swap (text already in the outgoing
        # line, parked with it only) and again after it, count read first;
        # a mark raised during the swap or an edit still open marks BOTH the
        # parked outgoing line and the incoming live line. One take after
        # the swap parked a mark raised during it on the outgoing session
        # while the COM1 text sat in the incoming line, which ran Local.
        sw_hold = sw.index("SpinLockGuard guard(g_history_lock);")
        sw_hold_end = sw.index("\n    }\n", sw_hold)
        sw_before = sw.index(
            "const bool before = __atomic_exchange_n(&g_line_from_serial, false, __ATOMIC_SEQ_CST);", sw_hold)
        sw_swap = sw.index("switched = ShellMuxSwitchLive(sid, LiveSessionView(), &fell_back);", sw_before)
        sw_fence = sw.index("__atomic_thread_fence(__ATOMIC_SEQ_CST);", sw_swap)
        sw_edits = sw.index(
            "const bool edit_open = __atomic_load_n(&g_serial_edits, __ATOMIC_SEQ_CST) != 0u;", sw_fence)
        sw_during = sw.index(
            "const bool during = __atomic_exchange_n(&g_line_from_serial, false, __ATOMIC_SEQ_CST);", sw_edits)
        sw_out = sw.index("const bool outgoing = before || during || edit_open;", sw_during)
        sw_park = sw.index("if (HistoryOriginSwitchLocked(prev_sid, sid, outgoing) || during || edit_open)", sw_out)
        sw_keep = sw.index("else if (before || during)", sw_park)
        sw_order = [sw_hold, sw_before, sw_swap, sw_fence, sw_edits, sw_during, sw_out, sw_park, sw_keep,
                    sw_hold_end]
        self.assertEqual(sw_order, sorted(sw_order))
        self.assertEqual(sw.count("__atomic_exchange_n(&g_line_from_serial"), 2)
        self.assertEqual(sw.count("__atomic_store_n(&g_line_from_serial, false"), 0)
        # A session closed externally falls back to session 0: its marks are
        # reloaded with its ring, the closed session's dropped, all under one
        # g_history_lock hold.
        active = body(SHELL, "duetos::drivers::video::ConsoleSessionId ShellActiveSession()")
        self.assertNotIn("ConsoleMuxIsSessionOpen", active)
        self.assertEqual(active.count("SpinLockGuard guard(g_history_lock)"), 1)
        resolve = active.index("ShellMuxResolveActive(LiveSessionView(), &fell_back)")
        self.assertLess(resolve, active.index("LoadFallbackOriginLocked();"))
        self.assertIn("ShellMuxSwitchLive(sid, LiveSessionView(), &fell_back)", sw)
        self.assertIn("prev_sid = duetos::drivers::video::kConsoleSessionDefault;", sw)
        # The fallback only raises the live mark (a concurrent COM1 mark stays).
        load = body(SHELL, "void LoadFallbackOriginLocked()")
        self.assertIn("__atomic_store_n(&g_line_from_serial, true", load)
        self.assertNotIn("false", load)
        fallback = body(SHELL_STATE, "bool HistoryOriginFallbackLocked()")
        self.assertIn("g_history_serial = g_session_history_serial[0];", fallback)

    def test_binding_released_by_reaper(self) -> None:
        bind = body(AUTH, "bool AuthTaskChannelBind(u64 task_id, AuthChannel channel)")
        self.assertIn("task_id != duetos::sched::CurrentTaskId()", bind)
        self.assertIn("SchedTrackCurrentAbandonableOwnership(&claimed->abandon)", bind)
        unbind = body(AUTH, "void AuthTaskChannelUnbind(u64 task_id)")
        self.assertIn("SchedUntrackCurrentAbandonableOwnership(&bound->abandon)", unbind)
        # Claim/track and untrack/free run with cancellation deferred.
        for fn in (bind, unbind):
            guard = fn.index("ScopedTaskCancellationDeferral no_cancel;")
            self.assertLess(guard, fn.index("SpinLockGuard guard(g_auth_lock)"))
        release = body(AUTH, "void ReleaseAbandonedTaskChannel(")
        self.assertIn("*tc = TaskChannel{};", release)
        # The node must stay the first member (reinterpret_cast in the callback).
        struct = AUTH[AUTH.index("struct TaskChannel\n{") :]
        first_member = struct.split("\n")[3].strip()
        self.assertTrue(first_member.startswith("duetos::sched::AbandonableOwnershipNode abandon;"), first_member)

    def test_replace_authority_and_snapshot_under_one_lock(self) -> None:
        # SavePersistedImpl takes the persist mutex and runs the body in
        # SavePersistedHeld (the sealed-store migration calls the body with
        # the mutex already held).
        impl = body(AUTH, "bool SavePersistedImpl(bool replace_unreadable, const ReplaceAuthority* authority)\n{")
        self.assertLess(impl.index("AuthPersistMutexGuard persist_guard;"),
                        impl.index("return SavePersistedHeld(replace_unreadable, authority);"))
        fn = body(AUTH, "bool SavePersistedHeld(bool replace_unreadable, const ReplaceAuthority* authority)\n{")
        lock = fn.index("duetos::sync::SpinLockGuard guard(g_auth_lock);")
        check = fn.index("AuthReplaceResult::SessionChanged", lock)
        encode = fn.index("EncodeSnapshotPlainLocked(plain, &payload_bytes)", check)
        # No lock release between the check and the encode: the guard's
        # scope closes only after the encode.
        self.assertNotIn("\n    }\n", fn[lock:encode].replace("        }\n", ""))
        self.assertNotIn("AuthExportSnapshot(", fn)

    def test_session_snapshot_is_one_lock_hold(self) -> None:
        fn = body(AUTH, "AuthSessionSnapshot AuthCurrentSession()")
        self.assertEqual(fn.count("SpinLockGuard guard(g_auth_lock)"), 1)
        self.assertIn("snapshot.generation = g_session_generation;", fn)
        for call in ("AuthIsAdmin()", "AuthCurrentRole()"):
            self.assertNotIn(call, fn)
        owned = body(AUTH_H, "constexpr bool AuthSnapshotOwnedByLine(")
        self.assertIn("snapshot.active && snapshot.channel == line", owned)
        rule = body(AUTH_H, "constexpr bool AuthSnapshotAdminOnLine(")
        self.assertIn("AuthSnapshotOwnedByLine(snapshot, line)", rule)
        self.assertIn("snapshot.role == AuthRole::Admin", rule)
        # The two-read pattern (role from one call, console from another)
        # has no API to be rebuilt from.
        for gone in ("AuthSessionChannel", "AuthSessionOnSerial"):
            self.assertNotIn(gone, AUTH_H)
            self.assertNotIn(gone, AUTH)
        local = body(AUTH, "bool AuthLocalConsoleIsAdmin()")
        self.assertIn("AuthSnapshotAdminOnLine(AuthCurrentSession(), AuthChannel::Local)", local)

    @staticmethod
    def _innermost_block_end(src: str, at: int) -> int:
        # Index of the brace closing the innermost block that contains `at`.
        depth = 0
        for i in range(at, len(src)):
            if src[i] == "{":
                depth += 1
            elif src[i] == "}":
                if depth == 0:
                    return i
                depth -= 1
        raise AssertionError("unbalanced braces after offset %d" % at)

    def test_generation_bumped_on_every_session_write(self) -> None:
        # Every statement that can write g_session (its address taken, a whole
        # or member assignment, a copy into a member) is followed by the bump
        # inside the same innermost block.
        writes = [m.start() for m in re.finditer(
            r"&g_session\b"
            r"|(?<!Session )\bg_session\s*=(?!=)"  # not the constinit definition
            r"|\bg_session\.\w+(?:\[[^\]]*\])?\s*=(?!=)"
            r"|\b(?:StrCopy|MemCopy|MemSet|memcpy|memset)\(\s*&?g_session\.", AUTH)]
        self.assertGreaterEqual(len(writes), 12)
        for at in writes:
            close = self._innermost_block_end(AUTH, at)
            self.assertTrue("SessionChangedLocked();" in AUTH[at:close], AUTH[at:at + 80])
        # The counter is written only by the bump helper.
        bump = body(AUTH, "void SessionChangedLocked()")
        counter_writes = [m.start() for m in re.finditer(
            r"\+\+g_session_generation|g_session_generation\s*(?:[+\-]=|=(?!=))|g_session_generation\+\+", AUTH)]
        self.assertEqual(len(counter_writes), 2)  # constinit definition + the bump
        self.assertIn("++g_session_generation;", bump)

    def test_shell_admin_gates_are_line_bound(self) -> None:
        # No kernel gate reads the console-global role. The only callers left
        # are the GUI pentest's banners / its "is the probe session really a
        # non-admin" precondition, which describe the session, not a line.
        allowed = {"security/auth.cpp", "security/pentest_gui.cpp"}
        for path in sorted(KERNEL_DIR.rglob("*.cpp")):
            rel = path.relative_to(KERNEL_DIR).as_posix()
            if rel in allowed:
                continue
            src = path.read_text(encoding="utf-8", errors="replace")
            self.assertIsNone(re.search(r"\bAuthIsAdmin\(\)", src), rel)
        line_admin = body(SHELL_SEC, "bool ShellLineIsAdmin()")
        self.assertIn("AuthSnapshotAdminOnLine(duetos::core::AuthCurrentSession(), ShellLineChannel())", line_admin)
        # RequireAdmin uses the one rule, and its denial does not reveal an
        # admin session on another console.
        require = body(SHELL_SEC, "bool RequireAdmin(const char* cmd)")
        self.assertIn("if (ShellLineIsAdmin())", require)
        self.assertNotIn("AuthSnapshotAdminOnLine", require)
        self.assertNotIn("OTHER CONSOLE", require.upper().replace("THE CONSOLE THAT OWNS", "OTHER CONSOLE"))
        require_cap = body(SHELL_SEC, "bool RequireCap(")
        self.assertIn("if (ShellLineIsAdmin())", require_cap)
        whoami = SHELL_DIR / "shell_extra.cpp"
        self.assertIn('ShellLineIsAdmin() ? "  (admin)" : ""', whoami.read_text(encoding="utf-8"))

    def test_shell_elevation_leases_are_line_bound(self) -> None:
        require_cap = body(SHELL_SEC, "bool RequireCap(")
        # Lease first, owner second (the owner is stamped before the lease).
        self.assertIn("ProcessHasCap(&g_shell_proc, cap) && ShellElevationOwnedByLine()", require_cap)
        self.assertEqual(require_cap.count("ProcessHasCap("), 1)
        owned = body(SHELL_SEC, "bool ShellElevationOwnedByLine()")
        self.assertEqual(owned.count("AuthCurrentSession()"), 1)
        self.assertIn("PackShellElevationOwner(ShellLineChannel(), session.generation)", owned)
        self.assertIn("if (!session.active)", owned)
        claim = body(SHELL_SEC, "void ClaimShellElevationForLine(duetos::core::AuthChannel line, u64 generation)")
        self.assertIn("PackShellElevationOwner(line, generation)", claim)
        self.assertNotIn("AuthCurrentSession", claim)  # the caller's snapshot, not a second read
        self.assertLess(claim.index("ClearShellElevation();"),
                        claim.index("__atomic_store_n(&g_shell_elevation_owner, owner"))
        clear = body(SHELL_SEC, "inline void ClearShellElevation()")
        self.assertIn("__atomic_store_n(&g_shell_elevation_owner, u64{0}", clear)
        # Every broker call in `elevate` runs after the claim, inside the
        # one-elevate-at-a-time guard.
        elevate = body(SHELL_SEC, "void CmdElevate(u32 argc, char** argv)")
        claim_at = elevate.index("ClaimShellElevationForLine(line, session.generation);")
        busy_at = elevate.index("if (!slot.Held())")
        self.assertLess(busy_at, claim_at)
        # The slot is on the holder's reaper ledger, claimed and released
        # with cancellation deferred, so a killed shell task cannot wedge it.
        slot = SHELL_SEC[SHELL_SEC.index("class ElevateSlot"):SHELL_SEC.index("void ClaimShellElevationForLine(")]
        ctor = slot[slot.index("    ElevateSlot()"):slot.index("    ~ElevateSlot()")]
        self.assertLess(ctor.index("ScopedTaskCancellationDeferral no_cancel;"), ctor.index("__atomic_exchange_n("))
        self.assertLess(ctor.index("__atomic_exchange_n("), ctor.index("SchedTrackCurrentAbandonableOwnership("))
        dtor = slot[slot.index("    ~ElevateSlot()"):]
        self.assertLess(dtor.index("ScopedTaskCancellationDeferral no_cancel;"),
                        dtor.index("SchedUntrackCurrentAbandonableOwnership("))
        release = body(SHELL_SEC, "void ReleaseAbandonedElevateSlot(")
        self.assertIn("__atomic_store_n(&g_shell_elevate_in_flight, 0u", release)
        self.assertNotIn("BrokerRequestElevation(", elevate)  # only through RequestShellLease
        calls = [m.start() for m in re.finditer(r"RequestShellLease\(", elevate)]
        self.assertEqual(len(calls), 2)  # role bundle loop + single cap
        for at in calls:
            self.assertLess(claim_at, at)
        self.assertNotIn("ShellIsElevatedNow", SHELL_SEC)

    def test_elevate_serves_only_the_session_owner(self) -> None:
        elevate = body(SHELL_SEC, "void CmdElevate(u32 argc, char** argv)")
        self.assertEqual(elevate.count("duetos::core::AuthCurrentSession()"), 1)
        snapshot = elevate.index("const duetos::core::AuthSessionSnapshot session = duetos::core::AuthCurrentSession();")
        owned = elevate.index("if (!duetos::core::AuthSnapshotOwnedByLine(session, line))")
        refused = elevate.index("ELEVATE: DENIED (THIS CONSOLE DOES NOT OWN THE SESSION)", owned)
        off = elevate.index('StrEq(argv[1], "off")')
        remote = elevate.index("if (line == duetos::core::AuthChannel::Remote)")
        parse = elevate.index("if (!ParseElevateTarget(argc, argv, &target))")
        slot = elevate.index("const ElevateSlot slot;")
        claim = elevate.index("ClaimShellElevationForLine(line, session.generation);")
        first_lease = elevate.index("RequestShellLease(")
        # snapshot -> owner check (refusal returns) -> off -> drsh refusal ->
        # parse -> slot -> claim -> broker.
        order = [snapshot, owned, refused, off, remote, parse, slot, claim, first_lease]
        self.assertEqual(order, sorted(order))
        self.assertIn("return;", elevate[refused:off])
        self.assertIn("return;", elevate[remote:parse])
        self.assertNotIn("ClearShellElevation", elevate[:off])
        self.assertNotIn("ParseCapArg", elevate)  # parsed only in ParseElevateTarget
        # Every lease result is checked against the captured generation
        # before it is reported.
        for at in [m.start() for m in re.finditer(r"RequestShellLease\(", elevate)]:
            check = elevate.index("if (!ElevationSessionUnchanged(session))", at)
            self.assertLess(check, elevate.index("ConsoleWrite", check))
        unchanged = body(SHELL_SEC, "bool ElevationSessionUnchanged(")
        self.assertIn("duetos::core::AuthCurrentSession().generation == asked.generation", unchanged)
        self.assertLess(unchanged.index("return true;"), unchanged.index("ClearShellElevation();"))
        lease = body(SHELL_SEC, "duetos::security::BrokerOutcome RequestShellLease(")
        self.assertIn("req.origin = line == duetos::core::AuthChannel::Serial", lease)
        self.assertIn("BrokerRequestElevation(req)", lease)
        # The RequireCap hint follows the same rule.
        require_cap = body(SHELL_SEC, "bool RequireCap(")
        self.assertIn("AuthSnapshotOwnedByLine(AuthCurrentSession(), line) && line != AuthChannel::Remote",
                      require_cap)
        self.assertIn("if (line_may_elevate && user != nullptr", require_cap)

    def test_logout_serves_only_the_session_owner(self) -> None:
        logout = body(SHELL_SEC, "void CmdLogout()")
        self.assertEqual(logout.count("duetos::core::AuthCurrentSession()"), 1)
        self.assertNotIn("AuthIsAuthenticated", logout)
        snapshot = logout.index("const duetos::core::AuthSessionSnapshot session = duetos::core::AuthCurrentSession();")
        inactive = logout.index("if (!session.active)")
        owned = logout.index("if (!duetos::core::AuthSnapshotOwnedByLine(session, ShellLineChannel()))")
        refused = logout.index("LOGOUT: DENIED (THIS CONSOLE DOES NOT OWN THE SESSION)", owned)
        clear = logout.index("ClearShellElevation();")
        end = logout.index("if (!duetos::core::AuthLogoutIfGeneration(session.generation, user, sizeof(user)))")
        changed = logout.index("LOGOUT: SESSION CHANGED SINCE THE CHECK; NOTHING ENDED", end)
        bye = logout.index("LOGOUT: GOODBYE, ", changed)
        reopen = logout.index("LoginReopenGate();")
        # snapshot -> no-session return -> owner check (refusal returns) ->
        # drop the leases -> end the session only at the checked generation
        # (else return without the gate) -> goodbye -> gate. Nothing is
        # dropped before the owner check.
        order = [snapshot, inactive, owned, refused, clear, end, changed, bye, reopen]
        self.assertEqual(order, sorted(order))
        self.assertIn("return;", logout[inactive:owned])
        self.assertIn("return;", logout[refused:clear])
        self.assertIn("return;", logout[changed:bye])
        self.assertEqual(logout.count("ClearShellElevation"), 1)
        # No unconditional logout: neither AuthLogout nor LoginReopen (which
        # calls it), and the goodbye names the user the logout ended.
        self.assertNotIn("AuthLogout()", logout)
        self.assertNotIn("LoginReopen()", logout)
        self.assertNotIn("AuthCurrentUserName", logout)
        self.assertIn("ConsoleWriteln(user);", logout)

    def test_conditional_logout_is_one_lock_hold(self) -> None:
        fn = body(AUTH, "bool AuthLogoutIfGeneration(u64 generation, char* ended_user, u32 ended_user_cap)")
        self.assertEqual(fn.count("SpinLockGuard guard(g_auth_lock)"), 1)
        check = fn.index("if (g_session_generation == generation && g_session.active)")
        copy = fn.index("StrCopy(ended_user, g_session.name, ended_user_cap);", check)
        end = fn.index("ended = EndSessionLocked();", copy)
        log = fn.index('KLOG_INFO("auth", "session end");', end)
        self.assertEqual([check, copy, end, log], sorted([check, copy, end, log]))
        self.assertIn("bool AuthLogoutIfGeneration(u64 generation, char* ended_user, u32 ended_user_cap);", AUTH_H)
        # The gate half does not touch the session, and no unconditional
        # logout-plus-gate helper (the old LoginReopen) remains to call.
        self.assertNotIn("AuthLogout", body(LOGIN, "void LoginReopenGate()"))
        self.assertNotIn("AuthLogout", body(LOGIN, "void ReopenGateIn(LoginMode mode)"))
        self.assertNotIn("void LoginReopen()", LOGIN)
        # Deleting the logged-in user ends the session under the deletion's
        # own hold, never by a later AuthLogout.
        delete = body(AUTH, "bool AuthDeleteUser(const char* username)")
        self.assertNotIn("AuthLogout()", delete)
        lock = delete.index("SpinLockGuard guard(g_auth_lock)")
        match = delete.index("was_session_user = g_session.active && StrEqual(g_session.name, a->name);", lock)
        end = delete.index("(void)EndSessionLocked();", match)
        self.assertLess(end, self._innermost_block_end(delete, lock))
        # The quick-launch lock's "no session" branch has nothing to end.
        start = BOOT_TASKS.index("case QuickLaunchCommand::LockScreen:")
        case = BOOT_TASKS[start:BOOT_TASKS.index("break;", start)]
        self.assertIn("duetos::core::AuthIsAuthenticated()", case)
        self.assertNotIn("AuthLogout(", case)

    def test_desktop_logout_ends_only_the_local_session_it_checked(self) -> None:
        fn = body(LOGIN, "DesktopLogoutResult LoginDesktopLogout(LoginMode gate_mode)")
        self.assertEqual(fn.count("AuthCurrentSession()"), 1)
        self.assertNotIn("AuthIsAuthenticated", fn)
        self.assertNotIn("AuthLogout()", fn)
        snapshot = fn.index("const AuthSessionSnapshot session = AuthCurrentSession();")
        inactive = fn.index("if (!session.active)")
        no_session = fn.index("return DesktopLogoutResult::NoSession;", inactive)
        local = fn.index(
            "if (DesktopInputChannel() != AuthChannel::Local || !AuthSnapshotOwnedByLine(session, AuthChannel::Local))"
        )
        not_local = fn.index("return DesktopLogoutResult::NotLocal;", local)
        end = fn.index("if (!AuthLogoutIfGeneration(session.generation, nullptr, 0))")
        changed = fn.index("return DesktopLogoutResult::SessionChanged;", end)
        wipe = fn.index("ShellHistorySecureWipe();", changed)
        gate = fn.index("ReopenGateIn(gate_mode);", wipe)
        ended = fn.index("return DesktopLogoutResult::Ended;", gate)
        order = [snapshot, inactive, no_session, local, not_local, end, changed, wipe, gate, ended]
        self.assertEqual(order, sorted(order))
        self.assertEqual(fn.count("ShellHistorySecureWipe();"), 1)
        self.assertNotIn("ShellHistorySecureWipe", fn[:changed])
        # The gate goes up only with nothing to end or after the checked
        # session ended, and always in the caller's mode (never the stored,
        # possibly stale, g_login.mode); a refusal changes nothing and logs
        # at DEBUG only.
        self.assertEqual(fn.count("ReopenGateIn(gate_mode);"), 2)
        self.assertLess(fn.index("ReopenGateIn(gate_mode);"), no_session)
        self.assertNotIn("ReopenGateIn", fn[local:end])
        self.assertNotIn("ReopenGateIn", fn[end:changed])
        self.assertNotIn("LoginReopenGate", fn)
        self.assertNotIn("g_login.mode", fn)
        self.assertNotIn("LoginStart(", fn)
        reopen_in = body(LOGIN, "void ReopenGateIn(LoginMode mode)")
        self.assertIn("LoginStart(mode);", reopen_in)
        self.assertNotIn("g_login.mode", reopen_in)
        reopen = body(LOGIN, "void LoginReopenGate()")
        self.assertIn("ReopenGateIn(GateModeForDisplay());", reopen)
        self.assertNotIn("g_login.mode", reopen)
        # LoginLock: the same choice, never the stored mode.
        lock = body(LOGIN, "void LoginLock()")
        self.assertIn("const LoginMode mode = GateModeForDisplay();", lock)
        self.assertNotIn("g_login.mode", lock)
        display = body(LOGIN, "LoginMode GateModeForDisplay()")
        # On every screen the GUI gate: the text one shows the session's console.
        self.assertRegex(display, r"DisplayMode::Desktop\s*\|\|\s*duetos::drivers::video::FramebufferAvailable\(\)")
        self.assertRegex(display, r"\?\s*LoginMode::Gui\s*:\s*LoginMode::Tty;")
        # The COM1 gate login opens the session as Local and re-marks it
        # Serial afterwards; a desktop logout (always under the compositor
        # lock) must not land between the two, so the serial pump feeds the
        # gate inside one compositor lock hold.
        feed = SERIAL.index("LoginFeedKeyFromSerial(code);")
        self.assertEqual(SERIAL.count("LoginFeedKeyFromSerial("), 1)
        self.assertTrue(SERIAL[:feed].rstrip().endswith("drivers::video::CompositorLock();"))
        self.assertTrue(SERIAL[feed:].split("\n", 2)[1].strip() == "drivers::video::CompositorUnlock();")
        serial_feed = body(LOGIN, "bool LoginFeedKeyFromSerial(u16 code)")
        self.assertLess(serial_feed.index("FeedKeyImpl(code)"), serial_feed.index("AuthMarkSessionSerialConsole();"))
        self.assertNotIn("KLOG_WARN", fn)
        self.assertNotIn("KLOG_INFO", fn)
        self.assertEqual(fn.count("KLOG_DEBUG_V("), 2)

        # Every desktop logout goes through it and nothing else ends the session.
        # LOG OUT in Settings and in the menus is one function: it asks when
        # programs are open, then logs out and ends the desktop's turn.
        settings = (KERNEL_DIR / "apps/settings.cpp").read_text(encoding="utf-8")
        menu = (KERNEL_DIR / "core/menu_dispatch.cpp").read_text(encoding="utf-8")
        logout = (KERNEL_DIR / "core/desktop_logout.cpp").read_text(encoding="utf-8")
        start = menu.index("case 43: // LOG OUT")
        menu_43 = menu[start : menu.index("case 50:", start)]
        for name, src in {"settings": body(settings, "void DoLogOut()"), "menu 43": menu_43}.items():
            self.assertEqual(src.count("duetos::core::DesktopLogoutRequest();"), 1, name)
            for banned in ("AuthLogout", "LoginDesktopLogout(", "LoginReopen", "LoginStart("):
                self.assertNotIn(banned, src, name)
        log_out_now = body(logout, "void LogOutNow()")
        order = [
            log_out_now.index(step)
            for step in (
                "const u64 turn = DesktopTurnNow();",
                "LoginDesktopLogout(",
                "if (refusal != nullptr)",
                "return;",
                "AuthEndDesktopTurn(turn);",
            )
        ]
        self.assertEqual(order, sorted(order))
        start = BOOT_TASKS.index("case AeroStartActionKind::LockScreen:")
        aero_lock = BOOT_TASKS[start : BOOT_TASKS.index("break;", start)]
        callers = {
            "desktop log out": log_out_now.replace("LoginMode::Gui", "duetos::core::LoginMode::Gui"),
            "aero-start lock": aero_lock,
            "LoginSwitchUser": body(LOGIN, "void LoginSwitchUser()"),
        }
        for name, src in callers.items():
            self.assertEqual(src.count("LoginDesktopLogout("), 1, name)
            for banned in ("AuthLogout(", "LoginReopen(", "LoginStart("):
                self.assertNotIn(banned, src, name)
        for name in ("desktop log out", "aero-start lock"):
            # Desktop logouts raise the GUI gate: the stored mode is Tty
            # after an autologin boot and a TTY gate lets the mouse through.
            self.assertIn("LoginDesktopLogout(duetos::core::LoginMode::Gui)", callers[name], name)
            self.assertIn("DesktopLogoutRefusalText(", callers[name], name)
            self.assertIn("NotifyKind::Warning", callers[name], name)
        # Switch-user re-opens in the mode of the gate it was pressed on.
        self.assertIn("LoginDesktopLogout(g_login.mode)", callers["LoginSwitchUser"])
        # Plain AuthLogout outside auth.cpp: only the secure attention chord
        # (physical presence: ends any session), the login channel self-test (its
        # own throwaway session) and the broker self-tests (BrokerSelfTest,
        # BrokerRateLimitSelfTest, BrokerSessionBindingSelfTest: their own
        # synthetic sessions, before any login surface). Every broker.cpp call
        # must sit inside a Broker*SelfTest body. Nothing calls a LoginReopen
        # any more.
        sites = []
        for path in sorted(KERNEL_DIR.rglob("*.cpp")):
            rel = path.relative_to(KERNEL_DIR).as_posix()
            if rel == "security/auth.cpp":
                continue
            src = path.read_text(encoding="utf-8", errors="replace")
            sites += [rel] * len(re.findall(r"\bAuthLogout\(\)", src))
            self.assertIsNone(re.search(r"\bLoginReopen\(\)", src), rel)
        self.assertEqual(sorted(set(sites)), ["core/boot_tasks.cpp", "security/broker.cpp", "security/login.cpp"])
        # The login.cpp call is the channel self-test ending its own throwaway session.
        selftest = body(LOGIN, "void LoginDesktopChannelSelfTest()")
        self.assertEqual(selftest.count("AuthLogout();"), 1)
        self.assertEqual(LOGIN.count("AuthLogout();"), 1)
        self.assertEqual(sites.count("core/boot_tasks.cpp"), 1)
        broker = (KERNEL_DIR / "security/broker.cpp").read_text(encoding="utf-8", errors="replace")
        defs = [(m.start(), m.group(1)) for m in re.finditer(r"(?m)^(?:static\s+)?(?:void|bool|int)\s+(\w+)\s*\(", broker)]
        for m in re.finditer(r"\bAuthLogout\(\)", broker):
            owner = [name for pos, name in defs if pos < m.start()]
            self.assertTrue(owner and re.fullmatch(r"Broker\w*SelfTest|BindPromptAnswerAfterSessionSwap", owner[-1]),
                            f"broker.cpp AuthLogout() outside a Broker*SelfTest body or its prompt hook (in {owner[-1] if owner else '?'})")
        # The lock body is one function with two callers: the Ctrl+Alt+K chord
        # and "lock" on the Ctrl+Alt+Del secure screen.
        sas = BOOT_TASKS.index("void LockScreenFromKeyboard()\n{")
        sas_body = BOOT_TASKS[sas : BOOT_TASKS.index("\n}\n", sas)]
        self.assertIn("duetos::core::AuthLogout();", sas_body)
        self.assertIn("duetos::core::ShellHistorySecureWipe();", sas_body)
        self.assertLess(sas_body.index("duetos::core::AuthLogout();"),
                        sas_body.index("duetos::core::ShellHistorySecureWipe();"))
        self.assertIn("secure attention sequence", BOOT_TASKS[sas - 1200 : sas])
        chord = BOOT_TASKS.index("if (ctrl && alt && (ev.code == 'k' || ev.code == 'K'))")
        # The first `continue;` is the Remote-input refusal branch (L07); the
        # chord's own work (LockScreenFromKeyboard) ends at the second.
        refusal_end = BOOT_TASKS.index("continue;", chord)
        self.assertIn("SecureAttentionChordAllowed(ev.source)", BOOT_TASKS[chord:refusal_end])
        self.assertNotIn("LockScreenFromKeyboard();", BOOT_TASKS[chord:refusal_end])
        self.assertIn("LockScreenFromKeyboard();", BOOT_TASKS[refusal_end : BOOT_TASKS.index("continue;", refusal_end + 1)])
        sak = BOOT_TASKS.index("if (ev.code == kKeySecureAttention)")
        self.assertIn("LockScreenFromKeyboard();", BOOT_TASKS[sak : BOOT_TASKS.index("continue;", sak)])
        broker = (KERNEL_DIR / "security/broker.cpp").read_text(encoding="utf-8")
        tail = broker[broker.index("BrokerSetPromptHook(nullptr);") :]
        self.assertLess(tail.index("not the desktop logout rule"), tail.index("if (!had_session)"))
        self.assertLess(tail.index("if (!had_session)"), tail.index("duetos::core::AuthLogout();"))

    def test_broker_prompt_names_the_requesting_console(self) -> None:
        broker_h = (KERNEL_DIR / "security/broker.h").read_text(encoding="utf-8")
        self.assertIn("const char* origin;", broker_h[broker_h.index("struct BrokerRequest"):])
        broker = (KERNEL_DIR / "security/broker.cpp").read_text(encoding="utf-8")
        run = body(broker, "PromptResult RunPrompt(const char* reason, const char* origin, char* out_pw, u32 cap,")
        for path in ("RunPromptDeferred(reason, origin, out_pw, cap)", "DefaultPromptCli(reason, origin, out_pw, cap, request_id)",
                     "DefaultPromptGui(reason, origin, out_pw, cap, request_id)"):
            self.assertIn(path, run)
        self.assertIn("req.origin, pw, sizeof(pw))", body(broker, "BrokerOutcome BrokerRequestElevation("))
        self.assertIn("StrCopyBounded(g_deferred.origin, origin", broker)
        self.assertIn("RunPrompt(reason_local, origin_local,", body(broker, "bool BrokerKbdReaderPumpDeferred()"))
        # The GUI prompt paints through PaintGuiPrompt (normal panel and the
        # Ctrl+Alt+Del secure screen share it); the origin reaches it in the view.
        self.assertIn('"FROM:"', body(broker, "void PaintGuiPrompt("))
        self.assertIn("view.origin = origin;", body(broker, "bool DefaultPromptGui("))
        self.assertIn('"[elevate] requested from "', body(broker, "bool DefaultPromptCli("))

    def test_guard_prompt_reads_one_snapshot(self) -> None:
        fn = body(GUARD, "PromptChoice PromptUser(")
        self.assertNotIn("AuthIsAdmin", fn)
        self.assertNotIn("AuthIsAuthenticated", fn)
        self.assertEqual(fn.count("const duetos::core::AuthSessionSnapshot session = duetos::core::AuthCurrentSession();"),
                         1)
        self.assertIn("session.channel != duetos::core::AuthChannel::Remote", fn)
        self.assertIn("session_on_serial = session.channel == duetos::core::AuthChannel::Serial", fn)
        self.assertIn("duetos::core::AuthCurrentSession().generation != session.generation", fn)

    def test_desktop_gates_require_a_local_admin(self) -> None:
        sites = {
            "apps/dbg.cpp": 3,
            "apps/dbg_render.cpp": 1,
            "apps/taskman.cpp": 2,
            # Eject gate, Rescan gate, and DeviceMgrSelfTest choosing which
            # Rescan outcome (granted / refused) to expect.
            "apps/devicemgr.cpp": 3,
            "core/boot_tasks.cpp": 1,
            # Case 63 DEBUGGER. MenuReboot / MenuShutdown use
            # AuthLocalConsoleMayPower (test_power_gates below).
            "core/menu_dispatch.cpp": 1,
            "drivers/video/desktop_icons.cpp": 1,
        }
        for rel, count in sites.items():
            src = (KERNEL_DIR / rel).read_text(encoding="utf-8")
            self.assertEqual(src.count("duetos::core::AuthLocalConsoleIsAdmin()"), count, rel)

    def test_power_gates(self) -> None:
        # Reboot / shut down: whoever is signed in at the machine, or an admin
        # on the line that owns the session. Every UI and shell path asks it.
        for rel, fns in {
            "core/menu_dispatch.cpp": ("void MenuReboot()", "void MenuShutdown()"),
            "apps/settings.cpp": ("bool PowerActionAllowed()",),
        }.items():
            src = (KERNEL_DIR / rel).read_text(encoding="utf-8")
            for fn in fns:
                self.assertEqual(body(src, fn).count("duetos::core::AuthLocalConsoleMayPower()"), 1, fn)
        dispatch = (KERNEL_DIR / "shell/shell_dispatch.cpp").read_text(encoding="utf-8")
        for name in ("REBOOT", "SHUTDOWN"):
            self.assertEqual(dispatch.count(f'if (!RequirePowerRight("{name}"))'), 1, name)
        # `halt` only parks a CPU: no user action, still admin.
        self.assertEqual(dispatch.count('if (!RequireAdmin("HALT"))'), 1)
        # The random-click fuzzer must not switch the machine off.
        fuzz = (KERNEL_DIR / "security/gui_fuzz.cpp").read_text(encoding="utf-8")
        self.assertIn("AuthRestrictPowerToAdmin();", fuzz)
        # An autologin desktop counts as signed in on lab kernels only.
        mark = body(AUTH, "void AuthMarkAutologinDesktop()")
        self.assertIn("if constexpr (kLabBuild)", mark)
        self.assertIn("g_autologin_desktop = false;", body(AUTH, "void SessionChangedLocked()"))
        login = (KERNEL_DIR / "security/login.cpp").read_text(encoding="utf-8")
        start = body(login, "void LoginStart(LoginMode mode)")
        self.assertLess(start.index("AuthEndAutologinDesktop();"), start.index("LoginActiveStore(true);"))

    def test_devicemgr_eject_and_rescan_are_local_admin_gated(self) -> None:
        # Device Manager has two privileged entry points, the RSCN and EJECT
        # toolbar clicks. Each must reach its effect (the PCI re-walk, the
        # virtio detach) only through its own AuthLocalConsoleIsAdmin gate.
        # Identifier counts run on comment-stripped code, so a function
        # pointer, an address-of or a lambda that bypasses a gate is counted.
        code = strip_cpp_comments((KERNEL_DIR / "apps/devicemgr.cpp").read_text(encoding="utf-8"))
        bind = span(code, "void BindDevicemgrOnce()\n{")
        rescan_body = span(code, "bool RescanPciBus()\n{")
        click_rescan = span(code, "void ClickRescan()\n{")
        click_eject = span(code, "void ClickEject()\n{")
        selftest = span(code, "void DeviceMgrSelfTest()\n{")

        def sites(pattern: str) -> list[int]:
            return [m.start() for m in re.finditer(pattern, code)]

        def inside(pos: int, region: tuple[int, int]) -> bool:
            return region[0] <= pos < region[1]

        # Wiring: a click reaches a handler only through the table that
        # BindDevicemgrOnce installs, RSCN -> ClickRescan, EJECT -> ClickEject.
        bind_src = code[bind[0] : bind[1]]
        self.assertIn('kLabels[kDmActionBtnCount] = {"RSCN", "EJECT"};', bind_src)
        self.assertIn("kClicks[kDmActionBtnCount] = {ClickRescan, ClickEject};", bind_src)
        self.assertIn("btn->on_click = kClicks[i];", bind_src)
        self.assertEqual(len(sites(r"\bon_click\b")), 1, "on_click is set only from the kClicks table")

        # One local-admin read in each click handler, plus the self-test
        # choosing which RSCN outcome (granted / refused) to expect.
        admin = sites(r"\bAuthLocalConsoleIsAdmin\s*\(")
        self.assertEqual(len(admin), 3)
        for region, name in ((click_rescan, "ClickRescan"), (click_eject, "ClickEject"), (selftest, "self-test")):
            self.assertEqual(sum(inside(p, region) for p in admin), 1, name)

        # RSCN: the gate is the first statement, its refusal block returns,
        # and the handler's only effect is the re-walk after it.
        rescan_src = code[click_rescan[0] : click_rescan[1]]
        gate = re.match(
            r"void ClickRescan\(\)\n\{\s*if \(!duetos::core::AuthLocalConsoleIsAdmin\(\)\)\s*\{[^{}]*\breturn;\s*\}",
            rescan_src)
        self.assertIsNotNone(gate, "ClickRescan must open with a refusing local-admin gate")
        self.assertEqual(rescan_src.count("RescanPciBus()"), 1)
        self.assertGreater(rescan_src.index("RescanPciBus()"), gate.end())
        self.assertNotIn("PciTeardown", rescan_src)
        self.assertNotIn("PciEnumerate", rescan_src)

        # The ungated re-walk body: defined once (file-local), called once
        # from the gated RSCN handler and once from the boot self-test, and
        # never named any other way (no function pointer, no other caller).
        uses = sites(r"\bRescanPciBus\b")
        self.assertEqual(len(uses), 3, "RescanPciBus: definition plus exactly two calls")
        self.assertEqual(uses[0], rescan_body[0] + len("bool "))
        calls = uses[1:]
        for pos in calls:
            self.assertEqual(code[pos : pos + len("RescanPciBus()")], "RescanPciBus()")
        self.assertEqual(sum(inside(p, click_rescan) for p in calls), 1)
        self.assertEqual(sum(inside(p, selftest) for p in calls), 1)
        anon_open = code.index("\nnamespace\n{")
        anon_close = re.compile(r"\n\} +\n").search(code, anon_open).start()  # "} // namespace", comment blanked
        self.assertTrue(anon_open < rescan_body[0] < anon_close)
        for tok in ("PciTeardown", "PciEnumerate"):
            for pos in sites(r"\b" + tok + r"\b"):
                self.assertTrue(inside(pos, rescan_body) or inside(pos, selftest), tok + " outside the re-walk")
        for path in sorted(KERNEL_DIR.rglob("*.cpp")):
            if path.name != "devicemgr.cpp":
                self.assertNotIn("RescanPciBus", path.read_text(encoding="utf-8", errors="replace"),
                                 path.relative_to(KERNEL_DIR).as_posix())

        # EJECT: the request carries the local-admin bit (set once), the
        # pure gate refuses a non-admin first, and a refusal returns before
        # the detach. The detach and the detached mark happen nowhere else.
        eject_src = code[click_eject[0] : click_eject[1]]
        self.assertEqual(len(re.findall(r"\bcaller_is_admin\s*=", eject_src)), 1)
        assign = eject_src.index("target.caller_is_admin = duetos::core::AuthLocalConsoleIsAdmin();")
        evaluate = eject_src.index("const detail::EjectDecision decision = detail::EvaluateEjectRequest(target);")
        refuse = re.compile(r"if \(decision != detail::EjectDecision::Allow\)\s*\{[^{}]*\breturn;\s*\}").search(
            eject_src, evaluate)
        self.assertIsNotNone(refuse, "an Eject refusal must return")
        self.assertLess(assign, evaluate)
        self.assertEqual(eject_src.count("EvaluateEjectRequest("), 1)
        detach = sites(r"\bVirtioPciDetachDevice\s*\(")
        self.assertEqual(len(detach), 1)
        self.assertTrue(inside(detach[0], click_eject))
        self.assertGreater(detach[0] - click_eject[0], refuse.end())
        marks = sites(r"\bMarkDeviceDetached\s*\(")
        self.assertEqual(len(marks), 2, "MarkDeviceDetached: definition plus the one Eject call")
        self.assertTrue(inside(marks[1], click_eject))
        self.assertGreater(marks[1] - click_eject[0], refuse.end())
        self.assertRegex(
            code, r"constexpr EjectDecision EvaluateEjectRequest\(const EjectTarget& t\)\n\{\s*"
            r"if \(!t\.caller_is_admin\)\s*return EjectDecision::DenyCapability;")

    def test_installer_grant_check_is_one_snapshot(self) -> None:
        fn = body(INSTALLER, "bool CallerMaySpendInstallGrant()")
        self.assertEqual(fn.count("core::AuthCurrentSession()"), 1)
        self.assertNotIn("AuthIsAdmin", fn)
        self.assertIn("AuthSnapshotAdminOnLine(session, line)", fn)
        self.assertIn("session.channel != core::AuthChannel::Remote", fn)
        self.assertNotIn("GAP:", INSTALLER[INSTALLER.index("// The install authority"):INSTALLER.index(
            "bool CallerMaySpendInstallGrant()")])


if __name__ == "__main__":
    unittest.main()
