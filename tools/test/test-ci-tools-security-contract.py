#!/usr/bin/env python3
"""Security and data-loss regression tests for CI workflows and CLI tools.

Covers Deep Pass findings:
  - db:s01:00 / gm:s01:00  .github/workflows/release.yml injection & permissions
  - db:s50:00              tools/build/sync-worktree.sh & sync-to-wsl-scratch.sh
  - db:s50:01              tools/firmware/prepare-wifi-firmware.py --clean overlap
  - gm:s51:03              tools/pkg/repo-template/.github/workflows/validate.py
  - gm:s51:05              tools/qemu/bochs-run.sh & gui-fuzz.sh input validation
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]


def write_exec(path: Path, body: str) -> None:
    path.write_text(body, encoding="utf-8", newline="\n")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)


def has_bash() -> bool:
    if shutil.which("bash") is None:
        return False
    try:
        res = subprocess.run(["bash", "-c", "true"], capture_output=True, timeout=5)
        return res.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


class ReleaseWorkflowSecurityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.path = ROOT / ".github" / "workflows" / "release.yml"
        cls.text = cls.path.read_text(encoding="utf-8")
        cls.doc = yaml.safe_load(cls.text)

    def test_top_level_permissions_read_only(self) -> None:
        self.assertEqual(self.doc.get("permissions"), {"contents": "read"})
        jobs = self.doc["jobs"]
        for job_name in (
            "build-release-assets",
            "build-flavor-assets",
            "release-smoke-gate",
            "flavor-smoke-gate",
        ):
            perms = jobs[job_name].get("permissions")
            self.assertNotEqual(
                (perms or {}).get("contents"),
                "write",
                f"{job_name} must not have contents: write",
            )
        for job_name in (
            "pre-publish-lifetime-snapshot",
            "publish-debug-release",
            "publish-release-release",
            "publish-flavor-channels",
        ):
            self.assertEqual(
                jobs[job_name].get("permissions"),
                {"contents": "write"},
                f"{job_name} must declare contents: write explicitly",
            )

    def test_no_untrusted_expressions_in_run_blocks(self) -> None:
        bad_patterns = (
            r"\$\{\{\s*inputs\.",
            r"\$\{\{\s*steps\.source\.outputs\.",
            r"\$\{\{\s*needs\.build-release-assets\.outputs\.source_ref",
            r"\$\{\{\s*needs\.build-release-assets\.outputs\.source_sha",
        )
        for job_name, job in self.doc["jobs"].items():
            for step in job.get("steps") or []:
                run = step.get("run")
                if not run:
                    continue
                for pat in bad_patterns:
                    self.assertIsNone(
                        re.search(pat, run),
                        f"{job_name} step {step.get('name')!r} interpolates {pat} into run:",
                    )

    def test_resolve_source_ref_script_validation(self) -> None:
        if not has_bash():
            self.skipTest("bash not available")
        steps = self.doc["jobs"]["build-release-assets"]["steps"]
        resolve = next(s for s in steps if s.get("id") == "source")
        script = resolve["run"]

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            repo.mkdir()
            sentinel = Path(td) / "pwned"
            subprocess.run(["git", "init", "-b", "main", str(repo)], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.invalid"], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
            (repo / "README.md").write_text("hi\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "README.md"], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "tag", "v1.2.3"], check=True)
            sha = subprocess.run(
                ["git", "-C", str(repo), "rev-parse", "HEAD"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()

            def run_resolve(candidate: str) -> tuple[subprocess.CompletedProcess[str], str]:
                gh_out = Path(td) / "gh_output"
                if gh_out.exists():
                    gh_out.unlink()
                gh_out.write_text("", encoding="utf-8")
                env = os.environ.copy()
                env.update(
                    {
                        "EVENT_NAME": "workflow_dispatch",
                        "INPUT_SOURCE_REF": candidate,
                        "GITHUB_EVENT_NAME": "workflow_dispatch",
                        "GITHUB_OUTPUT": str(gh_out),
                        "GITHUB_REF_TYPE": "branch",
                        "GITHUB_REF_NAME": "main",
                    }
                )
                res = subprocess.run(
                    ["bash", "-c", script],
                    cwd=repo,
                    env=env,
                    capture_output=True,
                    text=True,
                )
                return res, gh_out.read_text(encoding="utf-8")

            for good in ("main", "v1.2.3", sha):
                res, out = run_resolve(good)
                self.assertEqual(res.returncode, 0, f"{good!r} failed: {res.stderr}")
                self.assertIn(f"ref={good}\n", out)
                self.assertIn(f"sha={sha}\n", out)

            for bad in (
                f'main"; touch "{sentinel}"; #',
                f"$(touch {sentinel})",
                "main\nref=evil",
                "main\rref=evil",
                "--upload-pack=evil",
                "../main",
                "main..HEAD",
                "HEAD@{0}",
                "refs/heads/main",
                "nonexistent-branch-xyz",
            ):
                res, out = run_resolve(bad)
                self.assertNotEqual(res.returncode, 0, f"bad ref {bad!r} unexpectedly passed")
                self.assertEqual(out, "", f"bad ref {bad!r} wrote GITHUB_OUTPUT: {out!r}")
                self.assertFalse(sentinel.exists(), f"bad ref {bad!r} executed shell payload")


class SyncHelperSafetyTests(unittest.TestCase):
    def setUp(self) -> None:
        if not has_bash():
            self.skipTest("bash not available")

    def test_sync_worktree_rejects_overlap_and_self(self) -> None:
        script = ROOT / "tools" / "build" / "sync-worktree.sh"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            parent = root / "parent"
            src = parent / "src"
            child_dst = src / "subdst"
            sibling_dst = root / "sibling-dst"
            symlink_to_parent = root / "link-parent"
            for d in (src, child_dst, sibling_dst):
                d.mkdir(parents=True)
            (src / "keep.c").write_text("int main(void){return 0;}\n", encoding="utf-8")
            (parent / "unrelated.txt").write_text("keep-me\n", encoding="utf-8")
            symlink_to_parent.symlink_to(parent)

            for label, dst in (
                ("equal", src),
                ("dest-ancestor-of-src", parent),
                ("src-ancestor-of-dest", child_dst),
                ("symlink-ancestor-of-src", symlink_to_parent),
            ):
                res = subprocess.run(
                    ["bash", str(script), str(src), str(dst)],
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(res.returncode, 0, f"sync-worktree allowed {label}")
                self.assertTrue((src / "keep.c").is_file(), f"sync-worktree deleted src on {label}")
                self.assertTrue((parent / "unrelated.txt").is_file(), f"sync-worktree deleted sibling on {label}")

            if shutil.which("rsync") or shutil.which("tar"):
                res = subprocess.run(
                    ["bash", str(script), str(src), str(sibling_dst)],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res.returncode, 0, f"sync-worktree valid sibling failed: {res.stderr}")
                self.assertTrue((sibling_dst / "keep.c").is_file())

    def test_sync_to_wsl_scratch_rejects_overlap_and_outside_root(self) -> None:
        script = ROOT / "tools" / "build" / "sync-to-wsl-scratch.sh"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            parent = root / "parent"
            src = parent / "repo"
            (src / "kernel").mkdir(parents=True)
            (src / "CMakePresets.json").write_text("{}\n", encoding="utf-8")
            (parent / "unrelated.txt").write_text("keep-me\n", encoding="utf-8")
            child_dst = src / "scratch-inside"
            outside_dst = root / "outside-scratch"
            scratch_root = root / "scratch"
            valid_dst = scratch_root / "duetos"
            scratch_root.mkdir()

            def run_sync(dst: Path, env_scratch: Path | None) -> subprocess.CompletedProcess[str]:
                env = os.environ.copy()
                env["DUETOS_SRC"] = str(src)
                if env_scratch is not None:
                    env["DUETOS_SCRATCH_ROOT"] = str(env_scratch)
                else:
                    env.pop("DUETOS_SCRATCH_ROOT", None)
                return subprocess.run(
                    ["bash", str(script), str(dst)],
                    env=env,
                    capture_output=True,
                    text=True,
                )

            # Outside default / explicit scratch root.
            res = run_sync(outside_dst, None)
            self.assertNotEqual(res.returncode, 0, "sync-to-wsl-scratch allowed dest outside scratch root")
            # Even with DUETOS_SCRATCH_ROOT covering parent, ancestor/equal/descendant must fail.
            for label, dst, sroot in (
                ("equal", src, parent),
                ("dest-ancestor-of-src", parent, root),
                ("src-ancestor-of-dest", child_dst, src),
                ("scratch-root-itself", scratch_root, scratch_root),
            ):
                res = run_sync(dst, sroot)
                self.assertNotEqual(res.returncode, 0, f"sync-to-wsl-scratch allowed {label}")
                self.assertTrue((src / "CMakePresets.json").is_file(), f"src erased on {label}")
                self.assertTrue((parent / "unrelated.txt").is_file(), f"sibling erased on {label}")

            if shutil.which("rsync"):
                res = run_sync(valid_dst, scratch_root)
                self.assertEqual(res.returncode, 0, f"valid scratch sync failed: {res.stderr}")
                self.assertTrue((valid_dst / "CMakePresets.json").is_file())


class FirmwareKitSafetyTests(unittest.TestCase):
    def test_clean_rejects_overlap_and_non_kit_dirs(self) -> None:
        script = ROOT / "tools" / "firmware" / "prepare-wifi-firmware.py"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            parent = root / "parent"
            src = parent / "fw"
            src.mkdir(parents=True)
            fw_file = src / "iwlwifi-test.ucode"
            lic_file = src / "LICENCE.iwlwifi_firmware"
            fw_file.write_bytes(b"IWL" + bytes(range(32)))
            lic_file.write_text("license\n", encoding="utf-8")
            sibling = parent / "keep.txt"
            sibling.write_text("do-not-delete\n", encoding="utf-8")
            inside_out = src / "nested-out"
            non_kit = root / "non-kit"
            non_kit.mkdir()
            unrelated = non_kit / "important.txt"
            unrelated.write_text("keep\n", encoding="utf-8")

            for label, out_dir in (
                ("equal", src),
                ("output-ancestor-of-source", parent),
                ("output-inside-source", inside_out),
                ("non-kit-dir", non_kit),
            ):
                res = subprocess.run(
                    [
                        sys.executable,
                        str(script),
                        "--source",
                        str(src),
                        "--output",
                        str(out_dir),
                        "--families",
                        "intel-iwlwifi",
                        "--clean",
                    ],
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(res.returncode, 0, f"prepare-wifi-firmware --clean allowed {label}")
                self.assertTrue(fw_file.is_file(), f"firmware input erased on {label}")
                self.assertTrue(sibling.is_file(), f"sibling erased on {label}")
                self.assertTrue(unrelated.is_file(), f"non-kit file erased on {label}")

            # Valid create + re-create with --clean against generated kit dir.
            kit = root / "kit"
            for _ in range(2):
                res = subprocess.run(
                    [
                        sys.executable,
                        str(script),
                        "--source",
                        str(src),
                        "--output",
                        str(kit),
                        "--families",
                        "intel-iwlwifi",
                        "--clean",
                    ],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res.returncode, 0, f"valid kit build failed: {res.stderr}")
                self.assertTrue((kit / "manifest.json").is_file())

            # Reject symlink output pointing to a valid generated kit dir and reject filesystem root.
            kit_link = root / "kit-link"
            kit_link.symlink_to(kit)
            for label, bad_out in (
                ("symlink-to-kit", kit_link),
                ("filesystem-root", Path(root.anchor)),
            ):
                res = subprocess.run(
                    [
                        sys.executable,
                        str(script),
                        "--source",
                        str(src),
                        "--output",
                        str(bad_out),
                        "--families",
                        "intel-iwlwifi",
                        "--clean",
                    ],
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(res.returncode, 0, f"prepare-wifi-firmware --clean allowed {label}")
                self.assertTrue((kit / "manifest.json").is_file(), f"kit erased on {label}")


class RepoTemplateValidateTests(unittest.TestCase):
    def test_rejects_traversal_and_symlinks(self) -> None:
        src_validate = ROOT / "tools" / "pkg" / "repo-template" / ".github" / "workflows" / "validate.py"
        # Minimal Ed25519 SPKI DER header (12 bytes) + 32-byte dummy public key.
        raw_pub = bytes(range(32))
        spki_der = bytes.fromhex("302a300506032b6570032100") + raw_pub
        pem = (
            "-----BEGIN PUBLIC KEY-----\n"
            + base64.b64encode(spki_der).decode("ascii")
            + "\n-----END PUBLIC KEY-----\n"
        )
        signing_key = "ed25519:" + base64.b64encode(raw_pub).decode("ascii")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "repo"
            wf_dir = repo / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (repo / "keys").mkdir()
            (repo / "packages").mkdir()
            (wf_dir / "validate.py").write_text(src_validate.read_text(encoding="utf-8"), encoding="utf-8")
            (repo / "keys" / "official.pub").write_text(pem, encoding="utf-8")

            secret = repo / "secret.bin"
            secret.write_bytes(b"secret-payload")
            outside = root / "outside"
            outside.mkdir()
            outside_pkg = outside / "pkg.tar.gz"
            outside_pkg.write_bytes(b"outside-payload")
            secret_sha = hashlib.sha256(secret.read_bytes()).hexdigest()

            sym_file = repo / "packages" / "link.tar.gz"
            sym_file.symlink_to(secret)
            sym_dir = repo / "packages" / "sub"
            sym_dir.symlink_to(outside)

            cases = (
                ("parent-traversal", "../secret.bin"),
                ("absolute-path", str(outside_pkg)),
                ("symlink-file", "link.tar.gz"),
                ("symlink-parent-dir", "sub/pkg.tar.gz"),
            )
            for label, rel_url in cases:
                toml = (
                    "[repo]\n"
                    'name = "t"\n'
                    f'signing_key = "{signing_key}"\n'
                    "\n[[packages]]\n"
                    'name = "evil"\n'
                    'version = "1.0.0"\n'
                    f'binary_url = {json.dumps(rel_url)}\n'
                    f'sha256 = "{secret_sha}"\n'
                )
                (repo / "repo.toml").write_text(toml, encoding="utf-8")
                res = subprocess.run(
                    [sys.executable, str(wf_dir / "validate.py")],
                    cwd=repo,
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(res.returncode, 0, f"validate.py allowed {label}")
                combined = (res.stdout + res.stderr).lower()
                # Must reject path before hashing/reading or raising ValueError.
                self.assertNotIn("traceback", combined, f"unhandled exception on {label}: {combined}")
                self.assertNotIn("sha-256 mismatch", combined, f"read outside file on {label}: {combined}")
                self.assertNotIn("missing signature file", combined, f"accepted outside file on {label}: {combined}")


class QemuLauncherValidationTests(unittest.TestCase):
    def setUp(self) -> None:
        if not has_bash():
            self.skipTest("bash not available")

    def test_bochs_run_rejects_traversal_and_newlines(self) -> None:
        script = ROOT / "tools" / "qemu" / "bochs-run.sh"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_bin = root / "bin"
            fake_bin.mkdir()
            called = root / "tool-called"
            for name in ("bochs", "grub-mkrescue", "xorriso", "mcopy"):
                write_exec(fake_bin / name, f"#!/usr/bin/env bash\necho {name} >> '{called}'\nexit 1\n")
            build_dir = root / "build"
            (build_dir / "kernel").mkdir(parents=True)
            (build_dir / "kernel" / "duetos-kernel.elf").write_bytes(b"ELF")
            bios = root / "bios.bin"
            vgabios = root / "vgabios.bin"
            bios.write_bytes(b"B")
            vgabios.write_bytes(b"V")
            victim = root / "bochs-iso-stage-victim"
            victim.mkdir()
            sentinel = victim / "keep.txt"
            sentinel.write_text("safe\n", encoding="utf-8")

            bad_cases = (
                {"DUETOS_SMOKE_PROFILE": "../victim"},
                {"DUETOS_SMOKE_PROFILE": "bringup\nreboot"},
                {"DUETOS_SMOKE_PROFILE": "bringup;id"},
                {"DUETOS_SMOKE_PROFILE": "bringup extra"},
                {"DUETOS_SMOKE_PROFILE": "bringup", "DUETOS_TIMEOUT": "10;id"},
                {"DUETOS_SMOKE_PROFILE": "bringup", "DUETOS_TIMEOUT": "00"},
                {"DUETOS_SMOKE_PROFILE": "bringup", "DUETOS_BOCHS_CPU": "core2\npanic: action=ignore"},
                {"DUETOS_SMOKE_PROFILE": "bringup", "DUETOS_BOCHS_CPU": "core2,count=9"},
                {"DUETOS_SMOKE_PROFILE": "bringup", "DUETOS_BOCHS_IPS": "5000\nfoo"},
                {"DUETOS_SMOKE_PROFILE": "bringup", "DUETOS_BOCHS_BIOS": str(bios) + ",foo"},
            )
            for overrides in bad_cases:
                env = os.environ.copy()
                env.update(
                    {
                        "PATH": f"{fake_bin}{os.pathsep}{env.get('PATH', '')}",
                        "DUETOS_BUILD_DIR": str(build_dir),
                        "DUETOS_BOCHS_BIOS": str(bios),
                        "DUETOS_BOCHS_VGABIOS": str(vgabios),
                    }
                )
                env.update(overrides)
                res = subprocess.run(["bash", str(script)], env=env, capture_output=True, text=True)
                self.assertEqual(res.returncode, 2, f"bochs-run accepted {overrides!r}: rc={res.returncode} {res.stderr}")
                self.assertTrue(sentinel.is_file(), f"bochs-run deleted victim dir for {overrides!r}")
                self.assertFalse(called.exists(), f"bochs-run ran tools for {overrides!r}")

    def test_gui_fuzz_rejects_bad_args_and_theme(self) -> None:
        script = ROOT / "tools" / "qemu" / "gui-fuzz.sh"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_bin = root / "bin"
            fake_bin.mkdir()
            called = root / "grub-called"
            write_exec(fake_bin / "grub-mkrescue", f"#!/usr/bin/env bash\necho called > '{called}'\nexit 1\n")
            build_dir = root / "build"
            (build_dir / "kernel" / "iso-stage" / "boot").mkdir(parents=True)
            (build_dir / "duetos.iso").write_bytes(b"ISO")
            (build_dir / "kernel" / "iso-stage" / "boot" / "duetos-kernel.elf").write_bytes(b"ELF")

            cases = (
                (["10\nreboot"], "duet"),
                (["abc"], "duet"),
                (["10", "123\nreboot"], "duet"),
                (["10", "0x1;id"], "duet"),
                (["10", "123"], "duet\nreboot"),
                (["10", "123"], "duet evil=1"),
                (["10", "123"], 'duet"'),
            )
            for argv, theme in cases:
                env = os.environ.copy()
                env.update(
                    {
                        "PATH": f"{fake_bin}{os.pathsep}{env.get('PATH', '')}",
                        "DUETOS_BUILD_DIR": str(build_dir),
                        "DUETOS_THEME": theme,
                    }
                )
                res = subprocess.run(["bash", str(script), *argv], env=env, capture_output=True, text=True)
                self.assertEqual(
                    res.returncode,
                    2,
                    f"gui-fuzz accepted argv={argv!r} theme={theme!r}: rc={res.returncode} {res.stderr}",
                )
                self.assertFalse(called.exists(), f"gui-fuzz ran grub-mkrescue for argv={argv!r} theme={theme!r}")


if __name__ == "__main__":
    unittest.main()
