#!/usr/bin/env python3
"""Contract tests for Route A VFIO passthrough, hw-passthrough smoke, and gm:s51:05.

Covers:
  - tools/qemu/vfio-args.sh (BDF parsing, argv/env collection, fail-closed host
    preflight against a fake DUETOS_VFIO_HOST_ROOT sysfs/dev tree);
  - tools/qemu/run.sh VFIO argv emission, KVM pinning, vIOMMU caching-mode=on,
    memlock warning, and gm:s51:05 input validation for DUETOS_SMOKE_PROFILE,
    DUETOS_BOOT_STALL, and DUETOS_EXTRA_CMDLINE before rm -rf / grub.cfg writes;
  - tools/test/profile-boot-smoke.sh hw-passthrough profile (SKIP gates,
    emulated-ID collision refusal, exact kernel PCI enumeration matching,
    .devices recording, and run.sh emulated-ID sync).

No physical VFIO device, QEMU, GRUB, OVMF, KVM, or root access is required.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from qemu_run_harness import (  # noqa: E402
    BDF,
    ROOT,
    clean_env,
    launch,
    make_fake_host,
    tmpdir,
    write_exec,
)

HELPER = ROOT / "tools/qemu/vfio-args.sh"
RUN_SH = ROOT / "tools/qemu/run.sh"
PROFILE_SH = ROOT / "tools/test/profile-boot-smoke.sh"
VFIO_DEV = "vfio-pci,host=0000:03:00.0,id=vfio0"
VFIO_DEV_1 = "vfio-pci,host=0000:04:00.0,id=vfio1"
POSIX_BASH = shutil.which("bash") is not None and os.name == "posix"

COLLECT = "\n".join(
    [
        'duetos_vfio_collect "$@"',
        'echo "BDFS=${DUETOS_VFIO_BDFS[*]}"',
        'echo "REST=${DUETOS_VFIO_REST_ARGS[*]}"',
        'echo "DEV=${DUETOS_VFIO_DEVICE_ARGS[*]}"',
    ]
)


def run_bash(body: str, *args: str, **extra: str) -> subprocess.CompletedProcess[str]:
    script = 'set -euo pipefail\nsource "$DUETOS_TEST_HELPER"\n' + body
    return subprocess.run(
        ["bash", "-c", script, "bash", *args],
        capture_output=True,
        text=True,
        check=False,
        env=clean_env(DUETOS_TEST_HELPER=str(HELPER), **extra),
    )


@unittest.skipUnless(POSIX_BASH, "needs a POSIX bash host")
class VfioBdfParsing(unittest.TestCase):
    def test_helper_exists(self) -> None:
        self.assertTrue(HELPER.is_file(), f"missing {HELPER}")

    def test_normalizes_short_full_and_wide_domain(self) -> None:
        cases = (
            ("03:00.0", "0000:03:00.0"),
            ("0000:0A:1F.7", "0000:0a:1f.7"),
            ("0001:ff:00.3", "0001:ff:00.3"),
            ("10000:00:01.0", "10000:00:01.0"),
            ("deadbeef:12:0a.4", "deadbeef:12:0a.4"),
        )
        for raw, want in cases:
            with self.subTest(raw=raw):
                r = run_bash('duetos_vfio_normalize_bdf "$1"', raw)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(r.stdout.strip(), want)

    def test_rejects_malformed_and_injecting_bdf(self) -> None:
        bad = (
            "03:20.0",
            "03:00.8",
            "zz:00.0",
            "3:00.0",
            "123:03:00.0",
            "123456789:03:00.0",
            "0000:03:00.0,x-no-mmap=on",
            "0000:03:00.0 ",
            " 0000:03:00.0",
            "03:00.0\n04:00.0",
            "../03:00.0",
            "",
        )
        for raw in bad:
            with self.subTest(raw=raw):
                r = run_bash('duetos_vfio_normalize_bdf "$1"', raw)
                self.assertNotEqual(r.returncode, 0, f"unexpectedly accepted {raw!r}")


@unittest.skipUnless(POSIX_BASH, "needs a POSIX bash host")
class VfioArgvSplit(unittest.TestCase):
    def fields(self, r: subprocess.CompletedProcess[str]) -> dict[str, str]:
        self.assertEqual(r.returncode, 0, r.stderr)
        return dict(line.split("=", 1) for line in r.stdout.splitlines())

    def test_collect_merges_env_and_argv_and_strips_option(self) -> None:
        r = run_bash(
            COLLECT,
            "-s",
            "--vfio",
            "03:00.0",
            "-S",
            "--vfio=0000:04:00.1",
            DUETOS_VFIO="05:00.0, 03:00.0",
        )
        f = self.fields(r)
        self.assertEqual(f["BDFS"], "0000:05:00.0 0000:03:00.0 0000:04:00.1")
        self.assertEqual(f["REST"], "-s -S")
        self.assertEqual(
            f["DEV"],
            "-device vfio-pci,host=0000:05:00.0,id=vfio0 "
            "-device vfio-pci,host=0000:03:00.0,id=vfio1 "
            "-device vfio-pci,host=0000:04:00.1,id=vfio2",
        )

    def test_collect_without_vfio_forwards_everything(self) -> None:
        f = self.fields(run_bash(COLLECT, "-s", "-S"))
        self.assertEqual((f["BDFS"], f["REST"], f["DEV"]), ("", "-s -S", ""))

    def test_dangling_or_malformed_vfio_is_usage_error(self) -> None:
        self.assertEqual(run_bash(COLLECT, "-s", "--vfio").returncode, 2)
        self.assertEqual(run_bash(COLLECT, "--vfio", "03:00.0,x=1").returncode, 2)
        self.assertEqual(run_bash(COLLECT, "--vfio=").returncode, 2)
        self.assertEqual(run_bash(COLLECT, DUETOS_VFIO="nope").returncode, 2)
        self.assertEqual(run_bash(COLLECT, DUETOS_VFIO="03:00.0\n04:00.0").returncode, 2)


@unittest.skipUnless(POSIX_BASH, "needs a POSIX bash host")
class VfioPreflight(unittest.TestCase):
    def check(self, extra_env: dict[str, str] | None = None, bdf: str = BDF, **host) -> subprocess.CompletedProcess[str]:
        root = tmpdir(self)
        make_fake_host(root, **host)
        return run_bash(
            'duetos_vfio_preflight "$1"',
            bdf,
            DUETOS_VFIO_HOST_ROOT=str(root),
            **(extra_env or {}),
        )

    def test_accepts_isolated_vfio_bound_device(self) -> None:
        r = self.check()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_accepts_pcieport_peer(self) -> None:
        r = self.check(peer_driver="pcieport")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_rejects_nonexistent_device(self) -> None:
        r = self.check(bdf="0000:99:00.0")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("no such PCI device", r.stdout)

    def test_rejects_host_driver(self) -> None:
        r = self.check(driver="e1000e")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("not vfio-pci", r.stdout)

    def test_rejects_boot_vga(self) -> None:
        r = self.check(boot_vga=1)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("boot VGA", r.stdout)

    def test_rejects_mass_storage_without_opt_in(self) -> None:
        r = self.check(pci_class="0x010802")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("mass-storage", r.stdout)

    def test_allows_mass_storage_with_opt_in(self) -> None:
        r = self.check({"DUETOS_VFIO_ALLOW_STORAGE": "1"}, pci_class="0x010802")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_rejects_missing_class_file(self) -> None:
        r = self.check(pci_class=None)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("class", r.stdout)

    def test_rejects_missing_iommu_group(self) -> None:
        r = self.check(group=None)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("no IOMMU group", r.stdout)

    def test_rejects_group_peer_held_by_host_driver(self) -> None:
        r = self.check(peer_driver="snd_hda_intel")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("IOMMU group 7", r.stdout)

    def test_rejects_missing_vfio_container_node(self) -> None:
        r = self.check(container=False)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("VFIO container", r.stdout)

    def test_rejects_missing_vfio_group_node(self) -> None:
        r = self.check(group_node=False)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("/dev/vfio/7", r.stdout)

    def test_rejects_traversal_bdf_directly(self) -> None:
        r = self.check(bdf="../0000:03:00.0")
        self.assertNotEqual(r.returncode, 0)


@unittest.skipUnless(POSIX_BASH, "needs a POSIX bash host")
class RunShEmitsVfioArgv(unittest.TestCase):
    def test_vfio_flag_becomes_vfio_pci_device(self) -> None:
        res = launch(self, ["@ISO", "--vfio", "03:00.0", "-s", "-S"])
        self.assertEqual(res.proc.returncode, 0, res.proc.stderr[-3000:])
        self.assertIsNotNone(res.argv, res.proc.stderr[-3000:])
        argv = res.argv
        self.assertNotIn("--vfio", argv)
        self.assertNotIn("03:00.0", argv)
        i = argv.index(VFIO_DEV)
        self.assertEqual(argv[i - 1], "-device")
        self.assertLess(i, argv.index("-boot"))
        self.assertEqual(argv[-2:], ["-s", "-S"])
        self.assertIn("q35,accel=kvm", argv)

    def test_vfio_before_iso_keeps_leading_iso_backcompat(self) -> None:
        res = launch(self, ["--vfio=03:00.0", "@ISO"])
        self.assertEqual(res.proc.returncode, 0, res.proc.stderr[-3000:])
        self.assertIsNotNone(res.argv, res.proc.stderr[-3000:])
        self.assertIn(f"file={res.iso},index=2,media=cdrom,readonly=on,format=raw", res.argv)
        self.assertNotIn(str(res.iso), res.argv)
        self.assertIn(VFIO_DEV, res.argv)

    def test_repeatable_and_env_merge_dedup(self) -> None:
        res = launch(
            self,
            ["@ISO", "--vfio", "03:00.0", "--vfio=04:00.0"],
            {"DUETOS_VFIO": "0000:03:00.0"},
            host={"extra_devices": [{"bdf": "0000:04:00.0", "group": "8", "device": "0x1534"}]},
        )
        self.assertEqual(res.proc.returncode, 0, res.proc.stderr[-3000:])
        self.assertIsNotNone(res.argv, res.proc.stderr[-3000:])
        vfio_tokens = [a for a in res.argv if a.startswith("vfio-pci,")]
        self.assertEqual(vfio_tokens, [VFIO_DEV, VFIO_DEV_1])

    def test_viommu_switches_to_caching_mode(self) -> None:
        res = launch(self, ["@ISO", "--vfio=0000:03:00.0"], {"DUETOS_IOMMU_DEVICE": "1"})
        self.assertEqual(res.proc.returncode, 0, res.proc.stderr[-3000:])
        self.assertIsNotNone(res.argv, res.proc.stderr[-3000:])
        viommu = res.argv.index("intel-iommu,intremap=off,caching-mode=on")
        self.assertLess(viommu, res.argv.index(VFIO_DEV))

    def test_without_vfio_argv_has_no_vfio_device(self) -> None:
        res = launch(self, ["@ISO", "-s"])
        self.assertEqual(res.proc.returncode, 0, res.proc.stderr[-3000:])
        self.assertIsNotNone(res.argv, res.proc.stderr[-3000:])
        self.assertFalse(any(a.startswith("vfio-pci") for a in res.argv))
        self.assertTrue({"q35,accel=tcg", "q35,accel=kvm:tcg"} & set(res.argv))

    def test_vfio_refuses_missing_kvm_unless_accel_pinned(self) -> None:
        res = launch(self, ["@ISO", "--vfio", "03:00.0"], host={"kvm": False})
        self.assertEqual(res.proc.returncode, 1, res.proc.stderr)
        self.assertIn("needs a usable /dev/kvm", res.proc.stderr)
        self.assertIsNone(res.argv)

        pinned = launch(self, ["@ISO", "--vfio", "03:00.0"], {"DUETOS_ACCEL": "tcg"}, host={"kvm": False})
        self.assertEqual(pinned.proc.returncode, 0, pinned.proc.stderr)
        self.assertIsNotNone(pinned.argv)
        self.assertIn("q35,accel=tcg", pinned.argv)

    def test_preflight_refusal_stops_before_qemu(self) -> None:
        res = launch(self, ["@ISO"], {"DUETOS_VFIO": "0000:99:00.0"})
        self.assertEqual(res.proc.returncode, 1, res.proc.stderr)
        self.assertIn("no such PCI device", res.proc.stderr)
        self.assertIsNone(res.argv)

    def test_malformed_bdf_is_usage_error(self) -> None:
        res = launch(self, ["@ISO", "--vfio", "03:00.0,romfile=/x"])
        self.assertEqual(res.proc.returncode, 2, res.proc.stderr)
        self.assertIn("invalid PCI address", res.proc.stderr)
        self.assertIsNone(res.argv)

    def test_storage_refused_without_opt_in_and_allowed_with_opt_in(self) -> None:
        refused = launch(self, ["@ISO", "--vfio", "03:00.0"], host={"pci_class": "0x010802"})
        self.assertEqual(refused.proc.returncode, 1, refused.proc.stderr)
        self.assertIn("mass-storage", refused.proc.stderr)
        self.assertIsNone(refused.argv)

        allowed = launch(
            self,
            ["@ISO", "--vfio", "03:00.0"],
            {"DUETOS_VFIO_ALLOW_STORAGE": "1"},
            host={"pci_class": "0x010802"},
        )
        self.assertEqual(allowed.proc.returncode, 0, allowed.proc.stderr)
        self.assertIsNotNone(allowed.argv)
        self.assertIn(VFIO_DEV, allowed.argv)

    def test_memlock_warning_fires_only_when_below_guest_ram(self) -> None:
        if os.geteuid() == 0:
            self.skipTest("memlock warning is skipped for root")
        low = launch(self, ["@ISO", "--vfio", "03:00.0"], {"DUETOS_RAM": "512M"}, pre_bash="ulimit -S -l 1024")
        self.assertEqual(low.proc.returncode, 0, low.proc.stderr)
        self.assertIn("locked-memory limit", low.proc.stderr)

        enough = launch(self, ["@ISO", "--vfio", "03:00.0"], {"DUETOS_RAM": "1M"}, pre_bash="ulimit -S -l 2048 || true")
        self.assertEqual(enough.proc.returncode, 0, enough.proc.stderr)
        # Check current soft limit if raising to 2048 failed on a restricted box
        lim_proc = subprocess.run(["bash", "-c", "ulimit -l"], capture_output=True, text=True, check=True)
        lim = lim_proc.stdout.strip()
        if lim == "unlimited" or (lim.isdigit() and int(lim) >= 1024):
            self.assertNotIn("locked-memory limit", enough.proc.stderr)


@unittest.skipUnless(POSIX_BASH, "needs a POSIX bash host")
class RunShGrubInputSanitization(unittest.TestCase):
    """Deep Pass gm:s51:05: run.sh validates SMOKE_PROFILE / BOOT_STALL / EXTRA_CMDLINE."""

    def test_rejects_smoke_profile_traversal_and_injection(self) -> None:
        bad_profiles = (
            "../victim",
            "bringup/../../victim",
            "bringup\nreboot",
            "bringup\rreboot",
            "bringup;reboot",
            "bringup extra",
            'bringup"foo',
            "bringup$(id)",
        )
        for prof in bad_profiles:
            with self.subTest(profile=prof):
                root = tmpdir(self)
                victim = root / "victim"
                victim.mkdir()
                sentinel = victim / "keep.txt"
                sentinel.write_text("safe\n", encoding="utf-8")
                res = launch(self, [], {"DUETOS_SMOKE_PROFILE": prof}, root=root)
                self.assertEqual(res.proc.returncode, 2, f"accepted {prof!r}: rc={res.proc.returncode} {res.proc.stderr}")
                self.assertTrue(sentinel.is_file(), f"deleted victim dir for {prof!r}")
                self.assertFalse(res.grub_called, f"grub-mkrescue ran for {prof!r}")
                self.assertIsNone(res.argv, f"qemu ran for {prof!r}")

    def test_rejects_boot_stall_injection(self) -> None:
        bad_stalls = (
            "smoke-tail\nreboot",
            "smoke-tail\rreboot",
            "smoke-tail;reboot",
            "smoke-tail extra",
            "$(id)",
            'smoke"tail',
        )
        for stall in bad_stalls:
            with self.subTest(stall=stall):
                res = launch(self, [], {"DUETOS_SMOKE_PROFILE": "bringup", "DUETOS_BOOT_STALL": stall})
                self.assertEqual(res.proc.returncode, 2, f"accepted {stall!r}: rc={res.proc.returncode} {res.proc.stderr}")
                self.assertFalse(res.grub_called, f"grub-mkrescue ran for {stall!r}")
                self.assertIsNone(res.argv, f"qemu ran for {stall!r}")

    def test_rejects_extra_cmdline_grub_metachars_and_newlines(self) -> None:
        bad_extras = (
            "kpti=on\nreboot",
            "kpti=on\rreboot",
            "kpti=on;reboot",
            "kpti=on $(id)",
            "kpti=on `id`",
            'kpti=on "evil"',
            "kpti=on 'evil'",
            "kpti=on | cat",
            "kpti=on & bg",
            "kpti=on #comment",
            "kpti=on { reboot",
            r"kpti=on \nreboot",
        )
        for mode_env in ({}, {"DUETOS_SMOKE_PROFILE": "bringup"}):
            for extra in bad_extras:
                with self.subTest(mode=mode_env, extra=extra):
                    env = dict(mode_env)
                    env["DUETOS_EXTRA_CMDLINE"] = extra
                    res = launch(self, [], env)
                    self.assertEqual(
                        res.proc.returncode,
                        2,
                        f"accepted {extra!r} ({mode_env}): rc={res.proc.returncode} {res.proc.stderr}",
                    )
                    self.assertFalse(res.grub_called, f"grub-mkrescue ran for {extra!r}")
                    self.assertIsNone(res.argv, f"qemu ran for {extra!r}")

    def test_accepts_valid_smoke_profile_boot_stall_and_extra_cmdline(self) -> None:
        extra = "kpti=on elfexec=/bin/app.elf elfexec_args=a%20b,c+d:1@2"
        res = launch(
            self,
            [],
            {
                "DUETOS_SMOKE_PROFILE": "bringup",
                "DUETOS_BOOT_STALL": "smoke-tail",
                "DUETOS_EXTRA_CMDLINE": extra,
            },
        )
        self.assertEqual(res.proc.returncode, 0, res.proc.stderr[-3000:])
        self.assertTrue(res.grub_called)
        self.assertIsNotNone(res.grub_cfg)
        want_line = " ".join(
            [
                "multiboot2",
                "/boot/duetos-kernel.elf",
                f"boot=desktop smoke=bringup autologin=1 boot-stall=smoke-tail {extra}",
            ]
        )
        self.assertIn(want_line, res.grub_cfg)
        self.assertIsNotNone(res.argv)


FAKE_PROFILE_RUN_SH = r"""#!/usr/bin/env bash
set -eo pipefail
printf '%s\n' "${DUETOS_SMOKE_PROFILE:-}" > "${FAKE_PROFILE_CAPTURE}"
printf '%s\n' '[boot] DuetOS build flavor: Debug'
printf '%s\n' 'boot : metrics bringup-complete'
printf '%s\n' '  pci 0x0000000000000000:0x0000000000000000.0x0000000000000000  vid=0x0000000000008086(Intel) did=0x00000000000029c0 class=0x0000000000000006/0x0000000000000000/0x0000000000000000 (bridge / host bridge)'
if [[ -n "${FAKE_EXTRA_SERIAL:-}" ]]; then
    printf '%b\n' "${FAKE_EXTRA_SERIAL}"
fi
printf '%s\n' '[smp] online=4/4'
printf '%s\n' '[boot-report] begin'
printf '%s\n' '[boot-report] result=pass'
printf '[smoke] profile=%s complete\n' "${DUETOS_SMOKE_PROFILE:-}"
exit 33
"""


@unittest.skipUnless(POSIX_BASH, "needs a POSIX bash host")
class HwPassthroughProfileRuns(unittest.TestCase):
    def run_profile(
        self,
        *,
        extra_env: dict[str, str] | None = None,
        host: dict | None = None,
        extra_serial: str = "",
    ) -> tuple[subprocess.CompletedProcess[str], Path, Path]:
        root = tmpdir(self)
        (root / "tools/test").mkdir(parents=True)
        (root / "tools/qemu").mkdir(parents=True)
        build = root / "build"
        build.mkdir()
        fakebin = root / "bin"
        fakebin.mkdir()
        shutil.copy2(PROFILE_SH, root / "tools/test/profile-boot-smoke.sh")
        shutil.copy2(ROOT / "tools/test/verify-boot-verdict.py", root / "tools/test/verify-boot-verdict.py")
        shutil.copy2(ROOT / "tools/test/lockdep-pairs.sh", root / "tools/test/lockdep-pairs.sh")
        shutil.copy2(ROOT / "tools/test/boot-flavor.sh", root / "tools/test/boot-flavor.sh")
        shutil.copy2(ROOT / "tools/test/lockdep-allowlist.txt", root / "tools/test/lockdep-allowlist.txt")
        if HELPER.is_file():
            shutil.copy2(HELPER, root / "tools/qemu/vfio-args.sh")
        write_exec(root / "tools/qemu/run.sh", FAKE_PROFILE_RUN_SH)
        write_exec(fakebin / "qemu-system-x86_64", "#!/usr/bin/env bash\nexit 0\n")
        host_root = root / "fakehost"
        make_fake_host(host_root, **(host or {}))
        cap = root / "profile-captured.txt"
        env = clean_env(
            PATH=f"{fakebin}{os.pathsep}{os.environ.get('PATH', '')}",
            DUETOS_VFIO_HOST_ROOT=str(host_root),
            DUETOS_GDB_TRANSPORT="pty",
            FAKE_PROFILE_CAPTURE=str(cap),
            FAKE_EXTRA_SERIAL=extra_serial,
            **(extra_env or {}),
        )
        proc = subprocess.run(
            ["bash", str(root / "tools/test/profile-boot-smoke.sh"), "hw-passthrough", str(build)],
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        return proc, build, cap

    def test_skips_without_vfio(self) -> None:
        proc, _, cap = self.run_profile()
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        self.assertIn("DUETOS_VFIO", proc.stderr)
        self.assertFalse(cap.exists())

    def test_fails_on_malformed_vfio(self) -> None:
        proc, _, cap = self.run_profile(extra_env={"DUETOS_VFIO": "03:00.0,evil=1"})
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertFalse(cap.exists())

    def test_skips_when_preflight_fails(self) -> None:
        proc, _, cap = self.run_profile(extra_env={"DUETOS_VFIO": BDF}, host={"driver": "e1000e"})
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        self.assertIn("SKIP:", proc.stderr)
        self.assertFalse(cap.exists())

    def test_refuses_emulated_id_collision(self) -> None:
        proc, _, cap = self.run_profile(
            extra_env={"DUETOS_VFIO": BDF},
            host={"vendor": "0x8086", "device": "0x10d3"},
        )
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("emulated QEMU model", proc.stderr)
        self.assertFalse(cap.exists())

    def test_passes_with_matching_guest_pci_line_and_writes_devices_file(self) -> None:
        pci_line = (
            "  pci 0x0000000000000000:0x000000000000000a.0x0000000000000000  "
            "vid=0x0000000000008086(Intel) did=0x0000000000001533 "
            "class=0x0000000000000002/0x0000000000000000/0x0000000000000000 (network / Ethernet)"
        )
        proc, build, cap = self.run_profile(
            extra_env={"DUETOS_VFIO": BDF, "DUETOS_HW_EXPECT": "[e1000] real link up;"},
            extra_serial=f"{pci_line}\\n[e1000] real link up",
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(cap.read_text(encoding="utf-8").strip(), "bringup")
        devices_file = build / "smoke-hw-passthrough.devices"
        self.assertTrue(devices_file.is_file(), "smoke-hw-passthrough.devices not written")
        dev_text = devices_file.read_text(encoding="utf-8")
        self.assertIn(BDF, dev_text)
        self.assertIn("8086:1533", dev_text)
        self.assertIn("did=0x0000000000001533", dev_text)

    def test_fails_when_device_absent_from_guest_log(self) -> None:
        proc, _, _ = self.run_profile(extra_env={"DUETOS_VFIO": BDF})
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("MISSING:", proc.stdout)
        self.assertIn("0x0000000000001533", proc.stdout)

    def test_fails_when_vid_and_did_only_appear_on_different_devices(self) -> None:
        # vid=8086 is already on the host bridge line (29c0); add a different vendor with did=1533.
        other = (
            "  pci 0x0000000000000000:0x000000000000000b.0x0000000000000000  "
            "vid=0x00000000000010ec(Realtek) did=0x0000000000001533 "
            "class=0x0000000000000002/0x0000000000000000/0x0000000000000000 (network / Ethernet)"
        )
        proc, _, _ = self.run_profile(extra_env={"DUETOS_VFIO": BDF}, extra_serial=other)
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("MISSING:", proc.stdout)


class EmulatedIdSyncContract(unittest.TestCase):
    """Keep HW_PASSTHROUGH_EMULATED_IDS in sync with run.sh's QEMU_ARGS PCI models."""

    PCI_MODEL_IDS = {
        "nvme": "1b36:0010",
        "ahci": "8086:2922",
        "qemu-xhci": "1b36:000d",
        "e1000e": "8086:10d3",
        "virtio-rng-pci": "1af4:1044",
        "virtio-balloon-pci": "1af4:1045",
        "virtio-blk-pci": "1af4:1042",
        "intel-hda": "8086:2668",
    }
    NON_PCI_MODELS = {"isa-debug-exit", "ide-hd", "usb-kbd", "usb-mouse", "hda-output"}

    def test_profile_emulated_id_list_covers_all_run_sh_pci_devices(self) -> None:
        run_text = RUN_SH.read_text(encoding="utf-8")
        m_args = re.search(r"QEMU_ARGS=\((.*?)^\)", run_text, re.S | re.M)
        self.assertIsNotNone(m_args, "QEMU_ARGS block not found in run.sh")
        models = set(re.findall(r'-device\s+"([a-z0-9-]+)', m_args.group(1)))
        self.assertTrue(models, "no -device models parsed from QEMU_ARGS")

        prof_text = PROFILE_SH.read_text(encoding="utf-8")
        m_ids = re.search(r'HW_PASSTHROUGH_EMULATED_IDS="([^"]+)"', prof_text)
        self.assertIsNotNone(m_ids, "HW_PASSTHROUGH_EMULATED_IDS missing from profile-boot-smoke.sh")
        emulated = set(m_ids.group(1).split())

        # q35 built-ins always present in run.sh's q35 machine
        for builtin_id in ("8086:29c0", "8086:2918", "8086:2922", "8086:2930", "1234:1111"):
            self.assertIn(builtin_id, emulated, f"q35 built-in {builtin_id} missing")

        for model in sorted(models):
            if model in self.NON_PCI_MODELS:
                continue
            self.assertIn(model, self.PCI_MODEL_IDS, f"unmapped PCI -device model {model!r} in run.sh")
            want_id = self.PCI_MODEL_IDS[model]
            self.assertIn(want_id, emulated, f"model {model} ({want_id}) missing from HW_PASSTHROUGH_EMULATED_IDS")


if __name__ == "__main__":
    unittest.main()
