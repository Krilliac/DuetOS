#!/usr/bin/env python3
"""Contract test for Deep Pass lane FIX-dp-kshell (kernel/shell hardening).

Pins wiring across kernel/shell/{shell_dispatch,shell_display,shell_exec,
shell_filesystem,shell_debug,shell_complete}.cpp and shell_fs_gate.h:
  1. db:s37:00 / gm:s37:04: CmdAutonomic gates mode/shields/weights mutations
     on RequireAdmin while keeping read-only status queries accessible.
  2. db:s37:01 / gm:s37:06: ShellSpawnExternalStage uses CapSetUserLaunch()
     for ShellExternalKind::PeExec (no kCapFsWrite escalation).
  3. db:s37:02: shell file readers enforce kCapFsRead via ShellRequireFsRead*
     (preserving the pre-login boot seed window and private builtin pipes).
  4. gm:s37:00 / gm:s37:05: tracer and perf are RequireAdmin-gated in both
     Dispatch and their handlers; CmdTracerDump and CmdTracerKind allocate the
     EventRecord snapshot buffer on kheap (KMalloc/KFree), never on the stack.
  5. gm:s37:01: CmdFbdump validates info.bpp == 32 + pitch and chunks rows in
     bounded strips so >1024 px framebuffers cannot overflow stack row_buf.
  6. gm:s37:02: CmdReadelf guards e_phoff/step/56 against u64 wraparound.
  7. gm:s37:03: CompletePath copies TmpFsEnumerate names into owned storage.
  8. gm:s38:01: base64 is authorized in shell_dispatch.cpp via
     ShellBase64Authorize (admin + dst path validation for writes; FsRead for
     reads) without touching shell_wget.cpp.
  9. Non-regression: `gfx stats` remains ungated before RequireAdmin("GFX").
"""

from __future__ import annotations

import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SHELL_DIR = ROOT / "kernel" / "shell"


def read_text(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def fn_body(src: str, sig: str) -> str:
    idx = src.index(sig)
    end = src.index("\n}", idx)
    return src[idx : end + 2]


def dispatch_arm(dispatch_src: str, cmd: str) -> str:
    disp = dispatch_src[dispatch_src.index("void Dispatch(char* line)") :]
    m = re.search(rf'if \((?:[^\n]*\|\|\s*)?StrEq\(cmd, "{re.escape(cmd)}"\)(?:\s*\|\|[^\n]*)?\)\n    \{{', disp)
    if not m:
        raise AssertionError(f"dispatch arm for {cmd!r} not found")
    start = m.start()
    end = disp.index("\n    }\n", start)
    return disp[start : end + 6]


class FixDpKshellContract(unittest.TestCase):
    def test_autonomic_mutations_require_admin(self) -> None:
        disp = read_text("kernel/shell/shell_display.cpp")
        body = fn_body(disp, "void CmdAutonomic(u32 argc, char** argv)")
        self.assertIn('RequireAdmin("AUTONOMIC MODE")', body)
        self.assertIn('RequireAdmin("AUTONOMIC SHIELDS")', body)
        self.assertIn('RequireAdmin("AUTONOMIC WEIGHTS")', body)
        self.assertLess(body.index('RequireAdmin("AUTONOMIC MODE")'), body.index("PolicyModeSet("))
        self.assertLess(body.index('RequireAdmin("AUTONOMIC SHIELDS")'), body.index("ShieldMasterSet("))
        self.assertLess(body.index('RequireAdmin("AUTONOMIC WEIGHTS")'), body.index("NeuralPolicyResetWeights()"))

    def test_piped_peexec_uses_user_launch_caps(self) -> None:
        src = read_text("kernel/shell/shell_exec.cpp")
        body = fn_body(src, "bool ShellSpawnExternalStage(")
        self.assertIn("CapSetUserLaunch()", body)
        self.assertIn("ShellExternalKind::PeExec", body)
        # Must not unconditionally assign ShellPeerLaunchCaps() for all kinds.
        self.assertNotIn("const duetos::core::CapSet caps = ShellPeerLaunchCaps();", body)

    def test_tracer_and_perf_admin_gated_and_heap_allocated(self) -> None:
        dispatch = read_text("kernel/shell/shell_dispatch.cpp")
        tracer_arm = dispatch_arm(dispatch, "tracer")
        perf_arm = dispatch_arm(dispatch, "perf")
        self.assertIn('RequireAdmin("TRACER")', tracer_arm)
        self.assertLess(tracer_arm.index('RequireAdmin("TRACER")'), tracer_arm.index("CmdTracer("))
        self.assertIn('RequireAdmin("PERF")', perf_arm)
        self.assertLess(perf_arm.index('RequireAdmin("PERF")'), perf_arm.index("CmdPerf("))

        dbg = read_text("kernel/shell/shell_debug.cpp")
        self.assertNotIn("EventRecord all[duetos::diag::kEventRingCapacity]", dbg)
        self.assertNotIn("EventRecord buf[kBatch]", dbg)
        dump = fn_body(dbg, "void CmdTracerDump()")
        kind = fn_body(dbg, "void CmdTracerKind(const char* name)")
        for name, fn in (("CmdTracerDump", dump), ("CmdTracerKind", kind)):
            self.assertIn("duetos::mm::KMalloc(", fn, name)
            self.assertIn("duetos::mm::KFree(", fn, name)
        tracer_fn = fn_body(dbg, "void CmdTracer(u32 argc, char** argv)")
        perf_fn = fn_body(dbg, "void CmdPerf(u32 argc, char** argv)")
        self.assertIn('RequireAdmin("TRACER")', tracer_fn)
        self.assertIn('RequireAdmin("PERF")', perf_fn)

    def test_fbdump_checks_bpp_pitch_and_chunks_rows(self) -> None:
        src = read_text("kernel/shell/shell_display.cpp")
        body = fn_body(src, "void CmdFbdump(u32 argc, char** argv)")
        self.assertIn("info.bpp != 32", body)
        self.assertIn("info.pitch", body)
        self.assertIn("kRowChunkPixels", body)
        self.assertNotIn("kRowBufMax = 1024 * 3", body)

    def test_readelf_guards_u64_wrap(self) -> None:
        src = read_text("kernel/shell/shell_exec.cpp")
        body = fn_body(src, "void CmdReadelf(u32 argc, char** argv)")
        self.assertNotIn("if (off + 56 > n)", body)
        self.assertIn("n64 - e_phoff", body)
        self.assertIn("n64 - off < 56", body)

    def test_complete_path_copies_tmpfs_names(self) -> None:
        src = read_text("kernel/shell/shell_complete.cpp")
        self.assertIn("owned_names[kCompleteMax][duetos::fs::kTmpFsNameMax]", src)
        body = fn_body(src, "void CompletePath(const char* line, u32 len, u32 partial_start)")
        self.assertNotIn("c->items[c->count].name = name;", body)
        self.assertIn("c->owned_names[c->count]", body)

    def test_base64_and_file_readers_gated_in_dispatch_and_fs(self) -> None:
        gate_h = SHELL_DIR / "shell_fs_gate.h"
        self.assertTrue(gate_h.exists(), "kernel/shell/shell_fs_gate.h missing")
        gate_src = gate_h.read_text(encoding="utf-8")
        self.assertIn('RequireAdmin("BASE64")', gate_src)
        self.assertIn("RequireCap(::duetos::core::kCapFsRead", gate_src)
        self.assertIn("ShellFatDstPathValid", gate_src)

        dispatch = read_text("kernel/shell/shell_dispatch.cpp")
        b64_arm = dispatch_arm(dispatch, "base64")
        self.assertIn("ShellBase64Authorize(argc, argv)", b64_arm)
        self.assertLess(b64_arm.index("ShellBase64Authorize"), b64_arm.index("CmdBase64("))

        for cmd in ("cp", "mv", "wc", "source", "readelf", "sha256sum", "xxd", "tr", "crc32", "cmp", "hexdump",
                    "stat", "tac", "nl", "rev", "checksum", "du"):
            arm = dispatch_arm(dispatch, cmd)
            self.assertIn("ShellRequireFsRead", arm, f"{cmd} missing FsRead gate in Dispatch")

        fs_src = read_text("kernel/shell/shell_filesystem.cpp")
        for fn_sig in (
            "void CmdCat(u32 argc, char** argv)",
            "void CmdFatcat(u32 argc, char** argv)",
            "void CmdFatls(u32 argc, char** argv)",
            "void CmdLs(u32 argc, char** argv)",
            "void CmdFind(u32 argc, char** argv)",
            "void CmdHead(u32 argc, char** argv)",
            "void CmdTail(u32 argc, char** argv)",
            "void CmdSort(u32 argc, char** argv)",
            "void CmdUniq(u32 argc, char** argv)",
            "void CmdGrep(u32 argc, char** argv)",
        ):
            body = fn_body(fs_src, fn_sig)
            self.assertIn("ShellRequireFsRead", body, f"{fn_sig} missing FsRead gate")

        # Non-regression: gfx stats stays readable on COM1 before RequireAdmin("GFX").
        gfx_arm = dispatch_arm(dispatch, "gfx")
        self.assertLess(gfx_arm.index('StrEq(argv[1], "stats")'), gfx_arm.index('RequireAdmin("GFX")'))


if __name__ == "__main__":
    unittest.main()
