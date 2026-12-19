#!/usr/bin/env python3
"""Contract: foreign-volume and NFS mount helpers have a production caller (LG-netfs U7/U8).

WHY
    U7  `VfsMountForeignFat32ReadOnly` / `VfsMountForeignExfatReadOnly` were
        called only from boot self-tests, so an operator could not mount a
        foreign FAT32 or exFAT volume at all.
    U8  `VfsMountNfsExport` (and `NfsMountWithSession`) had no production
        caller either: the NFS client could be probed but never mounted.
        `VfsMountSmb2Share` had none as well: there was no SMB-over-TCP
        transport, and a password typed on the command line would echo and
        land in shell history. `mount -t smb2` now connects over TCP 445
        (smb2_tcp.cpp), defaults to read-only, refuses to run before the
        kernel RNG is seeded (NTLMv2 client challenge), and its password
        word is masked and kept out of history (shell_secret_line.h).
    The shell `mount` command is the entry point. It stays behind the
    existing admin gate, foreign FAT32/exFAT mounts are read-only with no
    way to ask for read-write, and NFS defaults to read-only.

USAGE
    python3 tools/test/test-netfs-mount-wiring-contract.py
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def code_only(rel: str) -> str:
    """Source text with comments and string literals blanked out."""
    path = ROOT / rel
    if not path.exists():
        return ""
    source = path.read_text(encoding="utf-8")
    pattern = re.compile(
        r"//[^\n]*|/\*[\s\S]*?\*/|\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'",
        re.MULTILINE,
    )
    return pattern.sub(" ", source)


def production_sources() -> dict[str, str]:
    """Kernel sources outside self-tests and the helpers' own definitions."""
    out: dict[str, str] = {}
    for path in (ROOT / "kernel").rglob("*.cpp"):
        rel = path.relative_to(ROOT).as_posix()
        if "selftest" in rel or rel.endswith("fs/mount.cpp"):
            continue
        out[rel] = code_only(rel)
    return out


DISPATCH = code_only("kernel/shell/shell_dispatch.cpp")
ATTACH = code_only("kernel/shell/shell_netfs_mount.cpp")
REQUEST = code_only("kernel/fs/mount_request.h")
SECRET_LINE = (ROOT / "kernel/shell/shell_secret_line.h").read_text(encoding="utf-8")


class NetfsMountWiringContract(unittest.TestCase):
    def test_helpers_have_a_production_caller(self) -> None:
        sources = production_sources()
        for helper in (
            "VfsMountForeignFat32ReadOnly",
            "VfsMountForeignExfatReadOnly",
            "VfsMountNfsExport",
            "NfsMountWithSession",
        ):
            callers = [rel for rel, text in sources.items() if re.search(r"\b" + helper + r"\s*\(", text)]
            # nfs_transport.cpp defines NfsMountWithSession and calls it from its own self-test.
            callers = [rel for rel in callers if not rel.endswith("net/nfs_transport.cpp")]
            self.assertTrue(callers, f"{helper} has no production caller")

    def test_mount_with_arguments_routes_to_attach_behind_admin_gate(self) -> None:
        bodies = [
            b
            for b in re.findall(r"if\s*\(\s*StrEq\s*\(\s*cmd\s*,\s*\)\s*\)\s*\{([\s\S]*?)\n    \}", DISPATCH)
            if "CmdMount" in b
        ]
        self.assertEqual(len(bodies), 1, "expected exactly one dispatch branch calling CmdMount")
        body = bodies[0]
        gate = body.find("RequireAdmin")
        attach = body.find("CmdMountAttach")
        self.assertGreaterEqual(gate, 0, "mount branch lost its admin gate")
        self.assertGreater(attach, gate, "CmdMountAttach must run after RequireAdmin")

    def test_foreign_volumes_are_read_only_and_nfs_defaults_read_only(self) -> None:
        self.assertRegex(ATTACH, r"\bVfsMountForeignFat32ReadOnly\s*\(")
        self.assertRegex(ATTACH, r"\bVfsMountForeignExfatReadOnly\s*\(")
        # The parser refuses read-write for foreign block volumes ...
        self.assertRegex(REQUEST, r"read_write\s*&&\s*\(?\s*out->type\s*==\s*FsType::Fat32")
        # ... and NFS is read-only unless the request asked for rw.
        self.assertRegex(ATTACH, r"VfsMountNfsExport\s*\([^;]*!\s*req\.read_write")

    def test_detach_only_touches_mounts_the_command_made(self) -> None:
        self.assertRegex(ATTACH, r"\bFindAttached\s*\(")
        self.assertRegex(ATTACH, r"\bNfsUnregisterMount\s*\(")
        self.assertRegex(ATTACH, r"\bNfsSocketSessionClose\s*\(")
        self.assertRegex(ATTACH, r"\bVfsUmount\s*\(")

    def test_smb2_share_mount_has_a_production_caller(self) -> None:
        sources = production_sources()
        callers = [rel for rel, text in sources.items() if re.search(r"\bVfsMountSmb2Share\s*\(", text)]
        self.assertTrue(callers, "VfsMountSmb2Share has no production caller")
        # Over the real TCP transport, read-only unless asked, RNG-gated.
        self.assertRegex(ATTACH, r"\bSmb2TcpMount\s*\(")
        self.assertRegex(ATTACH, r"\bMakeKernelNfsNetOps\s*\(")
        self.assertRegex(ATTACH, r"VfsMountSmb2Share\s*\([^;]*!\s*req\.read_write")
        self.assertRegex(ATTACH, r"\bRandomIsSeeded\s*\(")
        # Detach unregisters (waits for in-flight I/O) and closes the socket.
        self.assertRegex(ATTACH, r"\bSmb2UnregisterMount\s*\(")
        self.assertRegex(ATTACH, r"\bSmb2TcpClose\s*\(")

    def test_smb2_password_word_is_masked(self) -> None:
        # The `mount` row of the secret-verb table masks from word 5 whatever
        # word 1 is (a `$NAME` there is substituted after the echo), and the
        # parser refuses an option after the first operand, so every accepted
        # SMB2 word order puts the password at word 5 or later.
        row = re.search(r'\{\s*"mount"\s*,\s*nullptr\s*,\s*nullptr\s*,\s*5u\s*\}', SECRET_LINE)
        self.assertIsNotNone(row, "kShellSecretVerbs has no {\"mount\", nullptr, nullptr, 5u} row")
        self.assertRegex(REQUEST, r"npos\s*!=\s*0u")


if __name__ == "__main__":
    unittest.main()
