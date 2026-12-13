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
        origin: a marked line runs bound as Serial whoever submits it (a
        mixed line takes the lower trust), with no window between mark and
        edit; the mark follows its console session and is cleared when the
        line is submitted or discarded,
      - history entries keep their origin: a recall of a COM1-typed entry
        (arrows, `!!`, `!N`, in ShellSubmit or nested in Dispatch) runs as
        Serial again,
      - a binding sits on the bound task's abandonable-ownership ledger, so
        the reaper releases the slot of a task killed mid-line, and claim /
        release run under a cancellation deferral (no leak window),
      - unlock --auth-store's final authority check and the account-table
        snapshot it writes happen under one g_auth_lock hold.

Behaviour of the binding table and of every session/request channel pairing:
tests/host/test_auth_persist_wave22.cpp.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SERIAL = (ROOT / "kernel/core/serial_input.cpp").read_text(encoding="utf-8")
DRSH = (ROOT / "kernel/net/drsh/drsh_shell.cpp").read_text(encoding="utf-8")
SHELL_SEC = (ROOT / "kernel/shell/shell_security.cpp").read_text(encoding="utf-8")
SHELL = (ROOT / "kernel/shell/shell.cpp").read_text(encoding="utf-8")
SHELL_DISPATCH = (ROOT / "kernel/shell/shell_dispatch.cpp").read_text(encoding="utf-8")
SHELL_STATE = (ROOT / "kernel/shell/shell_state.cpp").read_text(encoding="utf-8")
AUTH = (ROOT / "kernel/security/auth.cpp").read_text(encoding="utf-8")


def body(src: str, signature: str) -> str:
    start = src.index(signature)
    return src[start : src.index("\n}", start) + 2]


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
        # Snapshot and reset before the origin is read.
        self.assertLess(snapshot, reset)
        self.assertLess(reset, take)
        self.assertLess(take, edits)
        self.assertLess(edits, bind)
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
        # History keeps the origin; a recalled COM1 entry runs as Serial.
        self.assertIn("HistoryRecallInto(line, recalled, sizeof(recalled), &recalled_serial)", fn)
        self.assertIn("line_from_serial = line_from_serial || recalled_serial;", fn)
        self.assertIn("HistoryPush(line, line_from_serial)", fn)

    def test_history_recall_keeps_origin(self) -> None:
        for name in ("void ShellHistoryPrev()", "void ShellHistoryNext()"):
            fn = body(SHELL, name)
            self.assertLess(fn.index("HistoryEntryFromSerial(entry)"), fn.rindex("ReplaceLine(entry)"), name)
        start = SHELL_DISPATCH.index("if (line[0] == '!')")
        recall = SHELL_DISPATCH[start : SHELL_DISPATCH.index("        return;\n    }\n", start)]
        bind = recall.index("AuthTaskChannelBind(task_id, duetos::core::AuthChannel::Serial)")
        self.assertIn("&recalled_serial)", recall[:bind])
        self.assertLess(bind, recall.index("Dispatch(recalled);"))
        self.assertLess(recall.index("Dispatch(recalled);"), recall.index("AuthTaskChannelUnbind(task_id)"))
        push = body(SHELL_STATE, "void HistoryPush(const char* line, bool from_serial)")
        self.assertIn("g_history_serial", push)

    def test_mark_cleared_on_discard_and_parked_per_session(self) -> None:
        intr = body(SHELL, "void ShellInterruptLine()")
        self.assertIn("__atomic_store_n(&g_line_from_serial, false", intr)
        sw = body(SHELL, "bool ShellSwitchSession(")
        self.assertIn("HistoryOriginSwitch(prev_sid, sid, outgoing)", sw)
        self.assertIn("__atomic_exchange_n(&g_line_from_serial, false", sw)
        # A session closed externally falls back to session 0: its marks are
        # reloaded with its ring, the closed session's dropped.
        # One observation: the resolve's own open-check reports the fallback
        # (a second check could miss a close from another task).
        active = body(SHELL, "duetos::drivers::video::ConsoleSessionId ShellActiveSession()")
        self.assertNotIn("ConsoleMuxIsSessionOpen", active)
        resolve = active.index("ShellMuxResolveActive(LiveSessionView(), &fell_back)")
        self.assertLess(resolve, active.index("LoadFallbackOrigin();"))
        self.assertIn("ShellMuxSwitchLive(sid, LiveSessionView(), &fell_back)", sw)
        self.assertIn("prev_sid = duetos::drivers::video::kConsoleSessionDefault;", sw)
        # The fallback only raises the live mark (a concurrent COM1 mark stays).
        load = body(SHELL, "void LoadFallbackOrigin()")
        self.assertIn("__atomic_store_n(&g_line_from_serial, true", load)
        self.assertNotIn("false", load)
        fallback = body(SHELL_STATE, "bool HistoryOriginFallback()")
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


if __name__ == "__main__":
    unittest.main()
