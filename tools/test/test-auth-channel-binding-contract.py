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
      - the keyboard and COM1 share one line buffer, so every COM1 edit marks
        the line and a marked line runs bound as Serial whoever submits it
        (a mixed line takes the lower trust); the mark follows its console
        session and is cleared when the line is submitted or discarded,
      - a binding sits on the bound task's abandonable-ownership ledger, so
        the reaper releases the slot of a task killed mid-line,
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

    def test_every_serial_edit_marks_the_line(self) -> None:
        fn = body(SERIAL, "void HandleByte(")
        for edit in ("ShellFeedChar(", "ShellBackspace();", "ShellTabComplete();", "ShellHistoryPrev();",
                     "ShellHistoryNext();"):
            self.assertEqual(fn.count(edit), 1, edit)
            at = fn.index(edit)
            prev = fn.rfind("ShellNoteSerialInput();", 0, at)
            self.assertNotEqual(prev, -1, f"{edit} not marked")
            # The mark is the statement right before the edit.
            self.assertEqual(fn[prev + len("ShellNoteSerialInput();") : at].strip(), "", edit)

    def test_marked_line_runs_as_serial(self) -> None:
        fn = body(SHELL, "void ShellSubmit()")
        take = fn.index("__atomic_exchange_n(&g_line_from_serial, false")
        bind = fn.index("AuthTaskChannelBind(task_id, AuthChannel::Serial)")
        dispatch = fn.index("Dispatch(g_input);")
        unbind = fn.index("AuthTaskChannelUnbind(task_id)", dispatch)
        self.assertLess(take, bind)
        self.assertLess(bind, dispatch)
        self.assertLess(dispatch, unbind)
        # Bound only when the line is marked and no binding exists yet; a
        # failed bind discards the line instead of running it as Local.
        self.assertIn("line_from_serial && duetos::core::AuthTaskChannelOr(task_id, AuthChannel::Local) == "
                      "AuthChannel::Local", fn)
        refuse = fn[bind:dispatch]
        self.assertIn("return;", refuse)
        self.assertEqual(fn.count("Dispatch("), 1)

    def test_mark_cleared_on_discard_and_parked_per_session(self) -> None:
        intr = body(SHELL, "void ShellInterruptLine()")
        self.assertIn("__atomic_store_n(&g_line_from_serial, false", intr)
        sw = body(SHELL, "bool ShellSwitchSession(")
        self.assertIn("g_session_line_from_serial[prev_sid] = outgoing", sw)
        self.assertIn("__atomic_exchange_n(&g_line_from_serial, incoming", sw)

    def test_binding_released_by_reaper(self) -> None:
        bind = body(AUTH, "bool AuthTaskChannelBind(u64 task_id, AuthChannel channel)")
        self.assertIn("task_id != duetos::sched::CurrentTaskId()", bind)
        self.assertIn("SchedTrackCurrentAbandonableOwnership(&claimed->abandon)", bind)
        unbind = body(AUTH, "void AuthTaskChannelUnbind(u64 task_id)")
        self.assertIn("SchedUntrackCurrentAbandonableOwnership(&bound->abandon)", unbind)
        release = body(AUTH, "void ReleaseAbandonedTaskChannel(")
        self.assertIn("*tc = TaskChannel{};", release)
        # The node must stay the first member (reinterpret_cast in the callback).
        struct = AUTH[AUTH.index("struct TaskChannel\n{") :]
        first_member = struct.split("\n")[3].strip()
        self.assertTrue(first_member.startswith("duetos::sched::AbandonableOwnershipNode abandon;"), first_member)

    def test_replace_authority_and_snapshot_under_one_lock(self) -> None:
        fn = body(AUTH, "bool SavePersistedImpl(bool replace_unreadable, const ReplaceAuthority* authority)\n{")
        lock = fn.index("duetos::sync::SpinLockGuard guard(g_auth_lock);")
        check = fn.index("AuthReplaceResult::SessionChanged", lock)
        encode = fn.index("EncodeSnapshotPlainLocked(plain, &payload_bytes)", check)
        # No lock release between the check and the encode: the guard's
        # scope closes only after the encode.
        self.assertNotIn("\n    }\n", fn[lock:encode].replace("        }\n", ""))
        self.assertNotIn("AuthExportSnapshot(", fn)


if __name__ == "__main__":
    unittest.main()
