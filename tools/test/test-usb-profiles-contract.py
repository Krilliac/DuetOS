#!/usr/bin/env python3
"""Offline contract tests for turnkey USB profile tooling and bare-metal recon.

Covers:
  - tools/image/make-usb-profiles.sh
  - tools/hw-recon/duetos-baremetal-recon.sh
  - tools/test/usb-profiles-smoke.sh

Runs fast (<5s), completely offline, with zero QEMU, root, or host block-device
access. Automatically discovered by tools/test/run-contract-tests.py.
"""

from __future__ import annotations

import concurrent.futures
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MAKE_PROFILES = ROOT / "tools" / "image" / "make-usb-profiles.sh"
RECON = ROOT / "tools" / "hw-recon" / "duetos-baremetal-recon.sh"
SMOKE = ROOT / "tools" / "test" / "usb-profiles-smoke.sh"

ALL_SCRIPTS = (MAKE_PROFILES, RECON, SMOKE)

FORBIDDEN_COMMAND_PATTERNS = (
    ("dd of=/dev", re.compile(r"\bdd\b[^\n#]*\bof=/dev\b")),
    ("mount", re.compile(r"(^|[;&|`(\s])mount(\s|$)")),
    ("losetup", re.compile(r"(^|[;&|`(\s])losetup(\s|$)")),
    ("fdisk", re.compile(r"(^|[;&|`(\s])fdisk(\s|$)")),
    ("diskpart", re.compile(r"(^|[;&|`(\s])diskpart(\s|$)", re.IGNORECASE)),
    ("sudo", re.compile(r"(^|[;&|`(\s])sudo(\s|$)")),
)


def _find_bash() -> Path | None:
    if os.name == "nt":
        for candidate in (
            Path(r"C:\Program Files\Git\bin\bash.exe"),
            Path(r"C:\Program Files\Git\usr\bin\bash.exe"),
        ):
            if candidate.is_file():
                return candidate
        which = shutil.which("bash")
        if which:
            p = Path(which)
            # Avoid the Windows System32 WSL shim, which expects Linux paths.
            if p.parent.name.lower() != "system32":
                return p
        return None
    which = shutil.which("bash")
    if which:
        return Path(which)
    fallback = Path("/bin/bash")
    return fallback if fallback.is_file() else None


def _to_bash_path(path: Path) -> str:
    # Preserve symlinks: Path.resolve() would dereference symlink test targets.
    abs_path = Path(os.path.abspath(str(path)))
    if os.name != "nt":
        return str(abs_path)
    drive = abs_path.drive.rstrip(":").lower()
    if drive:
        return f"/{drive}/{abs_path.relative_to(abs_path.anchor).as_posix()}"
    return abs_path.as_posix()


def _bash_env() -> dict[str, str]:
    env = os.environ.copy()
    if os.name == "nt":
        env["MSYS_NO_PATHCONV"] = "1"
        env["MSYS2_ARG_CONV_EXCL"] = "*"
    return env


def _run_bash(
    bash_bin: Path,
    args: list[str],
    *,
    timeout: int = 20,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(bash_bin), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=_bash_env(),
        timeout=timeout,
        check=False,
    )


def _strip_comments_and_heredocs(text: str) -> list[tuple[int, str]]:
    """Return executable (non-comment, non-heredoc-body) lines with line numbers."""
    active_lines: list[tuple[int, str]] = []
    heredoc_end: str | None = None
    heredoc_re = re.compile(r"<<-?\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?")
    for lineno, line in enumerate(text.splitlines(), 1):
        if heredoc_end is not None:
            if line.strip() == heredoc_end:
                heredoc_end = None
            continue
        stripped = line.lstrip()
        if stripped.startswith("#") or not stripped:
            continue
        active_lines.append((lineno, line))
        match = heredoc_re.search(line)
        if match:
            heredoc_end = match.group(1)
    return active_lines


class StaticSafetyAndFormatContractTests(unittest.TestCase):
    def test_scripts_exist_have_lf_line_endings_and_strict_mode(self) -> None:
        for script in ALL_SCRIPTS:
            with self.subTest(script=script.name):
                self.assertTrue(script.is_file(), f"missing {script}")
                raw = script.read_bytes()
                self.assertNotIn(b"\r\n", raw, f"{script.name} contains CRLF line endings")
                text = raw.decode("utf-8")
                self.assertTrue(text.startswith("#!/usr/bin/env bash\n"))
                self.assertIn("set -euo pipefail", text)

    def test_scripts_enforce_device_path_guards(self) -> None:
        bodies: dict[str, str] = {}
        func_re = re.compile(r"(check_ancestors_not_device\(\)\n\{.*?\n\})", re.DOTALL)
        for script in ALL_SCRIPTS:
            with self.subTest(script=script.name):
                text = script.read_text(encoding="utf-8")
                self.assertIn("is_device_like_path()", text)
                self.assertIn("check_ancestors_not_device()", text)
                self.assertIn("/dev/*", text)
                self.assertIn("physicaldrive", text.lower())
                self.assertIn(r"\\\\.\\*", text)
                self.assertIn("-b ", text)
                self.assertIn("-L ", text)
                m = func_re.search(text)
                self.assertIsNotNone(m, f"{script.name} missing check_ancestors_not_device() body")
                body = m.group(1)  # type: ignore[union-attr]
                self.assertIn("cd -- ", body)
                self.assertIn("pwd -P", body)
                self.assertIn("dirname -- ", body)
                self.assertIn("basename -- ", body)
                self.assertIn("readlink -- ", body)
                bodies[script.name] = body

        reference = bodies[MAKE_PROFILES.name]
        for name, body in bodies.items():
            with self.subTest(parity_with=name):
                self.assertEqual(
                    body,
                    reference,
                    f"{name} check_ancestors_not_device() diverged from {MAKE_PROFILES.name}",
                )

    def test_scripts_never_invoke_forbidden_block_or_privilege_commands(self) -> None:
        for script in ALL_SCRIPTS:
            text = script.read_text(encoding="utf-8")
            exec_lines = _strip_comments_and_heredocs(text)
            for label, pattern in FORBIDDEN_COMMAND_PATTERNS:
                for lineno, line in exec_lines:
                    with self.subTest(script=script.name, forbidden=label, line=lineno):
                        self.assertIsNone(
                            pattern.search(line),
                            f"{script.name}:{lineno} must not invoke {label!r}: {line.strip()}",
                        )

    def test_usb_profiles_smoke_wires_required_profiles_and_flags(self) -> None:
        text = SMOKE.read_text(encoding="utf-8")
        for token in (
            "make-usb-profiles.sh",
            "--profile all",
            "build/usb-profiles",
            "--no-qemu",
            "--uefi-direct",
            "duetos-hw-probe=1",
            "no-disk-write=1",
            "10.77.0.2/30",
            "10.77.0.1/30",
            "BOOTX64.EFI",
            "DUETOS_DIRECT.EFI",
            "qmp-env.sh",
            "duetos-baremetal-recon.sh",
            "--log-image",
            "DUETLOGS",
        ):
            with self.subTest(token=token):
                self.assertIn(token, text)

    def test_bash_syntax_check_passes_on_all_scripts(self) -> None:
        bash_bin = _find_bash()
        if bash_bin is None:
            self.skipTest("bash not available on host")
        for script in ALL_SCRIPTS:
            with self.subTest(script=script.name):
                res = _run_bash(bash_bin, ["-n", _to_bash_path(script)])
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)


class MakeUsbProfilesNegativeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.bash = _find_bash()
        if self.bash is None:
            self.skipTest("bash not available on host")
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.tmp = Path(self.tempdir.name)
        self.kernel = self.tmp / "dummy-kernel.elf"
        self.kernel.write_bytes(b"\x7fELF" + b"\x00" * 60)

    def _run_profiles(self, *extra_args: str) -> subprocess.CompletedProcess[str]:
        return _run_bash(
            self.bash,  # type: ignore[arg-type]
            [_to_bash_path(MAKE_PROFILES), "--kernel", _to_bash_path(self.kernel), *extra_args],
        )

    def test_rejects_device_paths_even_with_force(self) -> None:
        cases = (
            "/dev/sda",
            "/dev/nvme0n1",
            "/dev",
            r"\\.\PhysicalDrive0",
            "PhysicalDrive1",
            r"\\.\E:",
            "//./PhysicalDrive0",
        )
        for bad_out in cases:
            for extra in ((), ("--force",)):
                with self.subTest(out_dir=bad_out, extra=extra):
                    res = self._run_profiles("--out-dir", bad_out, *extra)
                    self.assertEqual(res.returncode, 2, res.stdout + res.stderr)
                    self.assertIn("refusing device-like --out-dir", res.stderr)

    def test_rejects_regular_file_and_symlink_out_dir_even_with_force(self) -> None:
        existing_file = self.tmp / "regular.img"
        existing_file.write_bytes(b"data")
        res_file = self._run_profiles("--out-dir", _to_bash_path(existing_file), "--force")
        self.assertEqual(res_file.returncode, 2, res_file.stdout + res_file.stderr)
        self.assertIn("refusing non-directory or symlink --out-dir", res_file.stderr)

        real_dir = self.tmp / "real-out"
        real_dir.mkdir()
        link_dir = self.tmp / "link-out"
        link_created = False
        try:
            os.symlink(real_dir, link_dir, target_is_directory=True)
            link_created = True
        except OSError:
            # Fall back to Git Bash symlink if Windows lacks SeCreateSymbolicLinkPrivilege.
            mk = _run_bash(
                self.bash,  # type: ignore[arg-type]
                ["-c", f'ln -s "{_to_bash_path(real_dir)}" "{_to_bash_path(link_dir)}"'],
            )
            check_l = _run_bash(
                self.bash,  # type: ignore[arg-type]
                ["-c", f'[[ -L "{_to_bash_path(link_dir)}" ]]'],
            )
            link_created = mk.returncode == 0 and check_l.returncode == 0

        if not link_created:
            self.skipTest("host environment cannot create symlinks")

        for suffix in ("", "/"):
            with self.subTest(trailing_slash=bool(suffix)):
                res_link = self._run_profiles(
                    "--out-dir",
                    _to_bash_path(link_dir) + suffix,
                    "--force",
                )
                self.assertEqual(res_link.returncode, 2, res_link.stdout + res_link.stderr)
                self.assertIn("refusing non-directory or symlink --out-dir", res_link.stderr)

        target_dir = self.tmp / "target-symlink-dir"
        target_dir.mkdir()
        target_link = target_dir / "duetos-node.img"
        try:
            os.symlink(existing_file, target_link)
            res_target = self._run_profiles("--out-dir", _to_bash_path(target_dir), "--force")
            self.assertEqual(res_target.returncode, 2, res_target.stdout + res_target.stderr)
            self.assertIn("refusing non-regular output target", res_target.stderr)
        except OSError:
            pass

    def test_rejects_bad_profile_and_out_of_range_sizes(self) -> None:
        out = _to_bash_path(self.tmp / "out")

        res_prof = self._run_profiles("--out-dir", out, "--profile", "laptop")
        self.assertEqual(res_prof.returncode, 2)
        self.assertIn("--profile must be all, node, main, generic, or probe", res_prof.stderr)

        for bad_size in ("0", "32", "63", "4097", "08", "abc"):
            with self.subTest(size_mib=bad_size):
                res_sz = self._run_profiles("--out-dir", out, "--size-mib", bad_size)
                self.assertEqual(res_sz.returncode, 2, res_sz.stdout + res_sz.stderr)
                self.assertIn("--size-mib must be an integer from 64 through 4096", res_sz.stderr)

        for bad_log in ("0", "2", "03", "65", "eight"):
            with self.subTest(log_mib=bad_log):
                res_log = self._run_profiles("--out-dir", out, "--log-partition-mib", bad_log)
                self.assertEqual(res_log.returncode, 2, res_log.stdout + res_log.stderr)
                self.assertIn("--log-partition-mib must be an integer from 4 through 64", res_log.stderr)

        res_fit = self._run_profiles("--out-dir", out, "--size-mib", "64", "--log-partition-mib", "40")
        self.assertEqual(res_fit.returncode, 2)
        self.assertIn("leaves less than 32 MiB for the ESP", res_fit.stderr)

    def test_smoke_and_recon_also_reject_device_paths(self) -> None:
        for bad_dev in ("/dev/sda", r"\\.\PhysicalDrive0"):
            with self.subTest(script="usb-profiles-smoke.sh", target=bad_dev):
                res = _run_bash(
                    self.bash,  # type: ignore[arg-type]
                    [
                        _to_bash_path(SMOKE),
                        "--kernel",
                        _to_bash_path(self.kernel),
                        "--out-dir",
                        bad_dev,
                        "--force",
                        "--no-qemu",
                    ],
                )
                self.assertEqual(res.returncode, 2, res.stdout + res.stderr)
                self.assertIn("refusing device-like --out-dir", res.stderr)

            with self.subTest(script="duetos-baremetal-recon.sh", target=bad_dev):
                res_img = _run_bash(
                    self.bash,  # type: ignore[arg-type]
                    [_to_bash_path(RECON), "--log-image", bad_dev],
                )
                self.assertEqual(res_img.returncode, 2, res_img.stdout + res_img.stderr)
                self.assertIn("refusing non-regular or missing --log-image", res_img.stderr)

                sample = self.tmp / "ok.log"
                sample.write_text("boot : metrics bringup-complete\n", encoding="utf-8")
                res_out = _run_bash(
                    self.bash,  # type: ignore[arg-type]
                    [_to_bash_path(RECON), "--log", _to_bash_path(sample), "--output", bad_dev],
                )
                self.assertEqual(res_out.returncode, 2, res_out.stdout + res_out.stderr)
                self.assertIn("refusing device-like --output", res_out.stderr)


class BaremetalReconClassificationTests(unittest.TestCase):
    _NODE1_LOG = "\n".join(
        [
            "[t=12.40ms] [cpu] vendor=\"AuthenticAMD\" brand=\"AMD Ryzen 7 255\"",
            "[smp] online=16/16",
            "[acpi] rsdp rev=2",
            "[acpi] sci_int=9",
            "[acpi] mcfg=0xf0000000 seg=0 bus=0..255",
            "[dmar] present=no (table absent)",
            "[ivrs] present=yes iv_info=0x0000000000203043 ivhds=1 ivmds=0",
            "[amdvi] iommu[0] base=0xfed80000 devid=0x2 seg=0",
            "  pci 0x03:0x00.0x00  vid=0x1002(AMD) did=0x7590 class=0x03/0x00/0x00 (Display / VGA) bar0=0x0000001000000000/0x0000000400000000(m64)>4g msi msix pcie link=Gen4x8 rebar",
            "  pci 0x06:0x00.0x00  vid=0x10ec(Realtek) did=0x8125 class=0x02/0x00/0x00 (Network / Ethernet) bar2=0x00000000fc400000/0x0000000000010000(m64) msix pcie",
            "[gpu-probe] vid=0x1002 did=0x7590 family=gfx12-navi4x",
            "[gpu/amd] gfx12-navi4x safety-gated (read-only GOP fallback; no legacy CP_RB0 MMIO)",
            "[video/fb] GOP 1920x1080x32 BGRX base=0x1000000000",
            "drivers/net/rtl8125 : controller online chip=RTL8125BG",
            "[net-stack] static iface=0 ip=10.77.0.2/30 gw=10.77.0.1",
            "[boot] no-disk-write=1 active — skipping minidump::DiskPersistSelfTest",
            "[fs/fat32] self-test: no-disk-write=1 active — skipping CRUD phases (probe + mount only)",
            "[hw-probe] cpu_vendor=AuthenticAMD phys_bits=48 inv_tsc=1 pci=22 smbus_i2c=2 gpu=1 nic=1 fb=1920x1080x32@0x1000000000 iommu=amd-vi:passthrough safe=0 no_disk_write=1",
            "boot : metrics bringup-complete",
        ]
    ) + "\n"

    _MAIN_LOG = "\n".join(
        [
            "[t=18.25ms] [cpu] vendor=\"AuthenticAMD\" brand=\"AMD Ryzen 9 9900X3D\"",
            "[smp] online=24/24",
            "[acpi] rsdp rev=2",
            "[acpi] sci_int=9",
            "[acpi] mcfg=0xf0000000 seg=0 bus=0..255",
            "[dmar] present=no (table absent)",
            "[ivrs] present=yes iv_info=0x0000000000203043 ivhds=1 ivmds=0",
            "[amdvi] iommu[0] base=0xfed80000 devid=0x2 seg=0",
            "  pci 0x01:0x00.0x00  vid=0x10de(NVIDIA) did=0x2c05 class=0x03/0x00/0x00 (Display / VGA) bar0=0x00000000f6000000/0x0000000001000000(m32) bar1=0x0000004000000000/0x0000000400000000(m64)>4g msix pcie link=Gen5x16 rebar",
            "[gpu-probe] vid=0x10de did=0x2c05 family=blackwell-rtx-5000",
            "[gpu/nvidia] PMC_BOOT_0=0x00000000 PMC_BOOT_42=0x1b310000 PMC_BOOT_8=0x00000000 arch=GB203-blackwell",
            "[gpu/nvidia] PMC_INTR_EN_0=0x0 PFIFO_INTR=0x0 (quiet) PBUS_INTR_0=0x0 PFB[0]=0x0 BAR1_SIZE=0x400000000 VRAM_MB=0x4000",
            "[gpu/nvidia] GSP bring-up reached phase=RingsAllocated; GSP boot needs real hardware + signed firmware — stopping",
            "[video/fb] GOP 3840x2160x32 BGRX base=0x4000000000",
            "[net-stack] static iface=0 ip=10.77.0.1/30 gw=10.77.0.2",
            "[nvme] controller 0 online",
            "boot : metrics bringup-complete",
        ]
    ) + "\n"

    _QEMU_LOG = "\n".join(
        [
            "[t=5.10ms] [cpu] vendor=\"GenuineIntel\" brand=\"QEMU Virtual CPU\"",
            "[smp] online=4/4",
            "[acpi] rsdp rev=2",
            "[acpi] lapic=0xfee00000 cpus=0x4",
            "[acpi] sci_int=9",
            "[acpi] mcfg=0xb0000000 seg=0 bus=0..255",
            "[dmar] present=yes haw=39 drhds=1 rmrrs=0 flags=0x0",
            "[ivrs] present=no (table absent)",
            "  pci 0x00:0x01.0x00  vid=0x1234(QEMU) did=0x1111 class=0x03/0x00/0x00 (Display / VGA) bar0=0x00000000fd000000/0x0000000001000000(m32)",
            "[gpu-probe] vid=0x1234 did=0x1111 family=qemu-bochs-vga",
            "[video/fb] GOP 1024x768x32 BGRX base=0xfd000000",
            "[iommu] enabling IOMMU policy=passthrough unity_regions=2",
            "[net] virtio-net iface=0 link=up",
            "[boot] no-disk-write=1 active — skipping minidump::DiskPersistSelfTest",
            "[boot] no-disk-write=1 active — skipping FAT32 write self-tests (chrome-only screenshot)",
            "LOCKDEP: USAGE: LOCKDEP PANIC ON|OFF",
            "    FAULT-INJECT PANIC        DELIBERATE KERNEL PANIC",
            "[hw-probe] cpu_vendor=GenuineIntel phys_bits=40 inv_tsc=1 pci=8 smbus_i2c=1 gpu=1 nic=1 fb=1024x768x32@0xfd000000 iommu=intel-vtd:passthrough safe=0 no_disk_write=1",
            "boot : metrics bringup-complete",
        ]
    ) + "\n"

    _PANIC_LOG = "\n".join(
        [
            "[smp] online=4/4",
            "[E] drivers/nvme : admin queue submission timed out",
            "KERNEL PANIC: unhandled page fault at 0xffffffff80123456",
            "[panic-summary] subsystem=arch/traps msg=\"#PF Page fault\" value=0xdeadbeef",
        ]
    ) + "\n"

    @classmethod
    def setUpClass(cls) -> None:
        cls.bash = _find_bash()
        if cls.bash is None:
            raise unittest.SkipTest("bash not available on host")
        cls._tempdir = tempfile.TemporaryDirectory()
        cls.tmp = Path(cls._tempdir.name)
        samples = {
            "node1": cls._NODE1_LOG,
            "main": cls._MAIN_LOG,
            "ovmf-qemu": cls._QEMU_LOG,
            "panic": cls._PANIC_LOG,
        }
        jobs: list[tuple[str, bool, Path]] = []
        for name, content in samples.items():
            log_path = cls.tmp / f"{name}.log"
            log_path.write_text(content, encoding="utf-8", newline="\n")
            jobs.append((name, False, log_path))
            jobs.append((name, True, log_path))

        def _exec(job: tuple[str, bool, Path]) -> tuple[tuple[str, bool], subprocess.CompletedProcess[str]]:
            name, strict, path = job
            args = [_to_bash_path(RECON)]
            if strict:
                args.append("--strict")
            args.extend(["--log", _to_bash_path(path)])
            return (name, strict), _run_bash(cls.bash, args)  # type: ignore[arg-type]

        cls.results: dict[tuple[str, bool], subprocess.CompletedProcess[str]] = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            for key, completed in pool.map(_exec, jobs):
                cls.results[key] = completed

    @classmethod
    def tearDownClass(cls) -> None:
        if hasattr(cls, "_tempdir"):
            cls._tempdir.cleanup()

    def test_node1_rx9060xt_gfx12_fail_closed_and_rtl8125(self) -> None:
        res_default = self.results[("node1", False)]
        self.assertEqual(res_default.returncode, 0, res_default.stdout + res_default.stderr)
        out = res_default.stdout

        self.assertIn("platform    : Node1 (AMD GFX12 RX 9060 XT + Realtek RTL8125)", out)
        self.assertIn("duetos-hw-probe=1", out)
        self.assertIn("no-disk-write=1", out)
        self.assertIn("completion  : reached", out)
        self.assertIn("DMAR=absent  IVRS=present  MCFG=present  FADT=present", out)
        self.assertIn("detected PCIe device lines: 2", out)
        self.assertIn("above-4GiB BARs: 1   rebar_devices=1", out)
        self.assertIn("AMD RDNA 4 / GFX12 (RX 9060 XT / Navi 4x) [fail-closed safety-gated]", out)
        self.assertIn("safety-gate : ACTIVE", out)
        self.assertIn("nic-class   : Realtek RTL8125 2.5GbE detected", out)
        self.assertIn("zero-write  : CONFIRMED (no-disk-write=1 active;", out)
        self.assertIn("SUMMARY: fatal=0  errors=0  warnings=0  safety_gated=1  missing_drivers=0", out)
        self.assertIn("VERDICT: DEGRADED", out)

        res_strict = self.results[("node1", True)]
        self.assertEqual(res_strict.returncode, 1, res_strict.stdout + res_strict.stderr)

    def test_main_rtx5070ti_gb203_classification(self) -> None:
        res_default = self.results[("main", False)]
        self.assertEqual(res_default.returncode, 0, res_default.stdout + res_default.stderr)
        out = res_default.stdout

        self.assertIn("platform    : Main (NVIDIA Blackwell GB203 / RTX 5070 Ti)", out)
        self.assertIn("DMAR=absent  IVRS=present", out)
        self.assertIn("above-4GiB BARs: 2   rebar_devices=1", out)
        self.assertIn("NVIDIA Blackwell / GB203 (RTX 5070 Ti / 5080) [GSP gated / read-only]", out)
        self.assertIn("safety-gate : ACTIVE", out)
        self.assertIn("zero-write  : inactive", out)
        self.assertIn("VERDICT: DEGRADED", out)

        res_strict = self.results[("main", True)]
        self.assertEqual(res_strict.returncode, 1, res_strict.stdout + res_strict.stderr)

    def test_ovmf_qemu_clean_probe_passes_default_and_strict(self) -> None:
        for strict in (False, True):
            with self.subTest(strict=strict):
                res = self.results[("ovmf-qemu", strict)]
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                out = res.stdout
                self.assertIn("platform    : OVMF / QEMU virtual machine", out)
                self.assertIn("duetos-hw-probe=1", out)
                self.assertIn("no-disk-write=1", out)
                self.assertIn("MADT=present  DMAR=present  IVRS=absent  MCFG=present  FADT=present", out)
                self.assertIn("gpu-class   : QEMU / OVMF virtual GPU", out)
                self.assertIn("safety-gate : none observed", out)
                self.assertIn("iommu-status: DMAR=present  IVRS=absent  mode=iommu=intel-vtd:passthrough", out)
                self.assertIn("zero-write  : CONFIRMED (no-disk-write=1 active;", out)
                self.assertIn("SUMMARY: fatal=0  errors=0  warnings=0  safety_gated=0  missing_drivers=0", out)
                self.assertIn("VERDICT: READY", out)

    def test_a_hidden_pci_table_is_not_reported_as_zero_devices(self) -> None:
        # A release boot writes the PCI table only with loglevel=d, so a
        # capture without it says nothing about how many devices there are.
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "release.log"
            log.write_bytes(b"[boot] DuetOS kernel reached long mode.\n[boot] All subsystems online.\n")
            res = subprocess.run(
                [shutil.which("bash"), RECON.as_posix(), "--log", log.as_posix()],
                capture_output=True,
                text=True,
                cwd=ROOT,
            )
        self.assertIn("table hidden, boot with loglevel=d", res.stdout, res.stdout + res.stderr)
        self.assertNotIn("detected PCIe device lines: 0", res.stdout)

    def test_panic_and_error_log_exits_1_and_reports_blocked(self) -> None:
        for strict in (False, True):
            with self.subTest(strict=strict):
                res = self.results[("panic", strict)]
                self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
                out = res.stdout
                self.assertIn("11. FLAGS & FINDINGS", out)
                self.assertIn("FATAL / PANIC (2):", out)
                self.assertIn("ERRORS [E] (1):", out)
                self.assertIn("VERDICT: BLOCKED", out)


class ParentCanonicalizationHardeningTests(unittest.TestCase):
    """Wave 25 MINOR #3: verify parent-dir canonicalization & symlink hardening."""

    _HELPER_RE = re.compile(
        r"(is_device_like_path\(\)\n\{.*?\n\}\n\nstrip_trailing_slashes\(\)\n\{.*?\n\}\n\ncheck_ancestors_not_device\(\)\n\{.*?\n\})",
        re.DOTALL,
    )

    def setUp(self) -> None:
        self.bash = _find_bash()
        if self.bash is None:
            self.skipTest("bash not available on host")
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.tmp = Path(self.tempdir.name)
        self.kernel = self.tmp / "dummy-kernel.elf"
        self.kernel.write_bytes(b"\x7fELF" + b"\x00" * 60)

    def _make_symlink(self, target: Path | str, link: Path, *, is_dir: bool = False) -> bool:
        try:
            os.symlink(target, link, target_is_directory=is_dir)
            return True
        except OSError:
            return False

    def _extract_helpers(self, script: Path) -> str:
        text = script.read_text(encoding="utf-8")
        m = self._HELPER_RE.search(text)
        self.assertIsNotNone(m, f"failed to extract guard helpers from {script.name}")
        return m.group(1)  # type: ignore[union-attr]

    def test_all_three_scripts_reject_existing_file_under_symlinked_device_parent(self) -> None:
        # Create a real target directory whose canonical path matches is_device_like_path
        # (*physicaldrive*), place existing regular files inside it, and reach them through
        # an innocent-looking symlinked parent directory name.
        dev_like_dir = self.tmp / "sim_physicaldrive0_root"
        dev_like_dir.mkdir()
        existing_file = dev_like_dir / "existing.img"
        existing_file.write_bytes(b"\x7fELF" + b"\x00" * 60)
        existing_log = dev_like_dir / "existing.log"
        existing_log.write_text("boot : metrics bringup-complete\n", encoding="utf-8", newline="\n")

        innocent_link = self.tmp / "innocent_parent"
        if not self._make_symlink(dev_like_dir, innocent_link, is_dir=True):
            self.skipTest("host environment cannot create directory symlinks")

        via_link_file = _to_bash_path(innocent_link / "existing.img")
        via_link_log = _to_bash_path(innocent_link / "existing.log")
        via_link_child_dir = _to_bash_path(innocent_link / "new-out-dir")
        ok_log = self.tmp / "clean.log"
        ok_log.write_text("boot : metrics bringup-complete\n", encoding="utf-8", newline="\n")

        # 1. make-usb-profiles.sh: existing regular --kernel, --uefi-direct, and nested --out-dir
        res_mk_kern = _run_bash(
            self.bash,  # type: ignore[arg-type]
            [
                _to_bash_path(MAKE_PROFILES),
                "--kernel",
                via_link_file,
                "--out-dir",
                _to_bash_path(self.tmp / "ok-out"),
            ],
        )
        self.assertEqual(res_mk_kern.returncode, 2, res_mk_kern.stdout + res_mk_kern.stderr)
        self.assertIn("refusing device-like kernel path", res_mk_kern.stderr)

        res_mk_uefi = _run_bash(
            self.bash,  # type: ignore[arg-type]
            [
                _to_bash_path(MAKE_PROFILES),
                "--kernel",
                _to_bash_path(self.kernel),
                "--uefi-direct",
                via_link_file,
                "--out-dir",
                _to_bash_path(self.tmp / "ok-out2"),
            ],
        )
        self.assertEqual(res_mk_uefi.returncode, 2, res_mk_uefi.stdout + res_mk_uefi.stderr)
        self.assertIn("refusing device-like UEFI direct loader path", res_mk_uefi.stderr)

        res_mk_out = _run_bash(
            self.bash,  # type: ignore[arg-type]
            [
                _to_bash_path(MAKE_PROFILES),
                "--kernel",
                _to_bash_path(self.kernel),
                "--out-dir",
                via_link_child_dir,
            ],
        )
        self.assertEqual(res_mk_out.returncode, 2, res_mk_out.stdout + res_mk_out.stderr)
        self.assertIn("refusing device-like --out-dir ancestor", res_mk_out.stderr)

        # 2. duetos-baremetal-recon.sh: existing regular --output, --log, and --log-image
        res_rec_out = _run_bash(
            self.bash,  # type: ignore[arg-type]
            [
                _to_bash_path(RECON),
                "--log",
                _to_bash_path(ok_log),
                "--output",
                via_link_file,
            ],
        )
        self.assertEqual(res_rec_out.returncode, 2, res_rec_out.stdout + res_rec_out.stderr)
        self.assertIn("refusing device-like --output ancestor", res_rec_out.stderr)

        res_rec_log = _run_bash(
            self.bash,  # type: ignore[arg-type]
            [_to_bash_path(RECON), "--log", via_link_log],
        )
        self.assertEqual(res_rec_log.returncode, 2, res_rec_log.stdout + res_rec_log.stderr)
        self.assertIn("log file not found or not a regular file", res_rec_log.stderr)

        res_rec_img = _run_bash(
            self.bash,  # type: ignore[arg-type]
            [_to_bash_path(RECON), "--log-image", via_link_file],
        )
        self.assertEqual(res_rec_img.returncode, 2, res_rec_img.stdout + res_rec_img.stderr)
        self.assertIn("refusing non-regular or missing --log-image", res_rec_img.stderr)

        # 3. usb-profiles-smoke.sh: existing regular --kernel and nested --out-dir
        res_smk_kern = _run_bash(
            self.bash,  # type: ignore[arg-type]
            [
                _to_bash_path(SMOKE),
                "--kernel",
                via_link_file,
                "--out-dir",
                _to_bash_path(self.tmp / "ok-smoke"),
                "--no-qemu",
            ],
        )
        self.assertEqual(res_smk_kern.returncode, 2, res_smk_kern.stdout + res_smk_kern.stderr)
        self.assertIn("refusing device-like kernel path", res_smk_kern.stderr)

        res_smk_out = _run_bash(
            self.bash,  # type: ignore[arg-type]
            [
                _to_bash_path(SMOKE),
                "--kernel",
                _to_bash_path(self.kernel),
                "--out-dir",
                via_link_child_dir,
                "--no-qemu",
            ],
        )
        self.assertEqual(res_smk_out.returncode, 2, res_smk_out.stdout + res_smk_out.stderr)
        self.assertIn("refusing device-like --out-dir ancestor", res_smk_out.stderr)

    def test_check_ancestors_parent_canonicalization_and_symlink_edge_cases(self) -> None:
        # Build benign + simulated-/dev + broken + loop fixtures.
        benign_real = self.tmp / "benign_real"
        benign_real.mkdir()
        benign_file = benign_real / "image.img"
        benign_file.write_bytes(b"ok")
        benign_link = self.tmp / "benign_link"

        sim_dev_root = self.tmp / "sim_dev_shm"
        sim_dev_root.mkdir()
        sim_dev_file = sim_dev_root / "image.img"
        sim_dev_file.write_bytes(b"dev-backed")
        link_to_sim_dev = self.tmp / "symlink_to_dev_shm"

        if not self._make_symlink(benign_real, benign_link, is_dir=True):
            self.skipTest("host environment cannot create symlinks")
        self.assertTrue(self._make_symlink(sim_dev_root, link_to_sim_dev, is_dir=True))

        # Symlink pointing to a file inside the symlinked simulated-/dev directory.
        file_symlink_into_dev = self.tmp / "file_link_into_dev.img"
        self.assertTrue(self._make_symlink(link_to_sim_dev / "image.img", file_symlink_into_dev))

        # Broken symlink pointing at a non-existent device path.
        broken_dev_link = self.tmp / "broken_dev_link"
        self.assertTrue(self._make_symlink("/dev/nonexistent_duetos_disk", broken_dev_link))

        # Symlink loop (a -> b -> a).
        loop_a = self.tmp / "loop_a"
        loop_b = self.tmp / "loop_b"
        self.assertTrue(self._make_symlink(loop_b, loop_a))
        self.assertTrue(self._make_symlink(loop_a, loop_b))

        sim_dev_canon = _run_bash(
            self.bash,  # type: ignore[arg-type]
            ["-c", f'cd -- "{_to_bash_path(link_to_sim_dev)}" && pwd -P'],
        )
        self.assertEqual(sim_dev_canon.returncode, 0, sim_dev_canon.stderr)
        sim_dev_prefix = sim_dev_canon.stdout.strip()
        self.assertTrue(sim_dev_prefix.endswith("/sim_dev_shm"), sim_dev_prefix)

        for script in ALL_SCRIPTS:
            helpers = self._extract_helpers(script)
            # Wrap is_device_like_path only to additionally treat sim_dev_prefix as /dev
            # so simulated /dev/shm parent canonicalization runs on Windows & Linux alike.
            harness = (
                "set -euo pipefail\n"
                + helpers
                + "\n"
                + f'SIM_DEV_PREFIX="{sim_dev_prefix}"\n'
                + 'eval "$(declare -f is_device_like_path | sed \'1s/is_device_like_path/orig_is_device_like_path/\')"\n'
                + "is_device_like_path() {\n"
                + '    if orig_is_device_like_path "$1"; then return 0; fi\n'
                + '    case "$1" in "${SIM_DEV_PREFIX}"|"${SIM_DEV_PREFIX}"/*) return 0 ;; esac\n'
                + "    return 1\n"
                + "}\n"
                + 'check_ancestors_not_device "$1"\n'
            )

            cases = (
                ("benign_regular_under_symlink_parent", _to_bash_path(benign_link / "image.img"), 0),
                ("existing_regular_under_symlink_to_dev_shm", _to_bash_path(link_to_sim_dev / "image.img"), 1),
                ("file_symlink_targeting_dev_shm_file", _to_bash_path(file_symlink_into_dev), 1),
                ("broken_symlink_to_dev", _to_bash_path(broken_dev_link), 1),
                ("child_under_broken_symlink_to_dev", _to_bash_path(broken_dev_link / "child.img"), 1),
                ("symlink_loop", _to_bash_path(loop_a), 1),
            )
            for label, target_path, want_rc in cases:
                with self.subTest(script=script.name, case=label):
                    res = _run_bash(self.bash, ["-c", harness, "_", target_path])  # type: ignore[arg-type]
                    self.assertEqual(
                        res.returncode,
                        want_rc,
                        f"{script.name} {label} rc={res.returncode} want={want_rc} stderr={res.stderr}",
                    )

    def test_posix_real_dev_shm_symlink_parent_rejected(self) -> None:
        if os.name == "nt":
            return
        dev_shm = Path("/dev/shm")
        if not dev_shm.is_dir() or not os.access(dev_shm, os.W_OK):
            self.skipTest("/dev/shm not writable on this POSIX host")

        fd, shm_file_str = tempfile.mkstemp(prefix="duetos-usb-guard-", suffix=".img", dir="/dev/shm")
        os.close(fd)
        shm_file = Path(shm_file_str)
        self.addCleanup(lambda: shm_file.unlink(missing_ok=True))

        link_to_shm = self.tmp / "symlink_to_dev_shm"
        os.symlink(dev_shm, link_to_shm, target_is_directory=True)
        via_link = str(link_to_shm / shm_file.name)

        for script in ALL_SCRIPTS:
            helpers = self._extract_helpers(script)
            with self.subTest(script=script.name):
                res = _run_bash(
                    self.bash,  # type: ignore[arg-type]
                    ["-c", f'set -euo pipefail\n{helpers}\ncheck_ancestors_not_device "$1"\n', "_", via_link],
                )
                self.assertNotEqual(res.returncode, 0, f"{script.name} allowed real /dev/shm file via symlink parent")


if __name__ == "__main__":
    unittest.main(verbosity=2)
