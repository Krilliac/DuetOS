#!/usr/bin/env python3
"""Hermetic driver for tools/qemu/run.sh, shared by launcher contract tests.

Copies run.sh and the helpers it sources into a temp tree, replaces
make-gpt-image.py with a stub, and puts fake qemu-system-x86_64 and
grub-mkrescue shims on PATH that record argv and staged grub.cfg contents.
No QEMU, OVMF, GRUB, mtools, KVM, or root access is required.

Not a test-* module, so run-contract-tests.py does not auto-discover it;
run with `--self-test` to verify the harness helpers directly.
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
QEMU_DIR = ROOT / "tools/qemu"
# Every sibling run.sh sources from SCRIPT_DIR besides make-gpt-image.py.
# Missing entries (e.g. vfio-args.sh before Route A lands) are skipped so
# regression guards run on both sides of the change.
LAUNCHER_FILES = ("run.sh", "make-scratch-disk.sh", "qmp-env.sh", "vfio-args.sh")
BDF = "0000:03:00.0"

FAKE_QEMU = """#!/usr/bin/env bash
printf '%s\\0' "$@" > "${DUETOS_TEST_ARGV_OUT}"
"""

FAKE_GRUB_MKRESCUE = """#!/usr/bin/env bash
set -euo pipefail
out=""
stage=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        -o)
            out="$2"
            shift 2
            ;;
        --compress=*)
            shift
            ;;
        *)
            stage="$1"
            shift
            ;;
    esac
done
if [[ -n "${DUETOS_TEST_GRUB_CALLED:-}" ]]; then
    printf 'called\\n' >> "${DUETOS_TEST_GRUB_CALLED}"
fi
if [[ -n "${DUETOS_TEST_GRUB_FAIL:-}" ]]; then
    printf '%s\\n' "${DUETOS_TEST_GRUB_FAIL}" >&2
    exit 1
fi
if [[ -n "${DUETOS_TEST_GRUB_CFG_OUT:-}" && -n "${stage}" && -f "${stage}/boot/grub/grub.cfg" ]]; then
    cp "${stage}/boot/grub/grub.cfg" "${DUETOS_TEST_GRUB_CFG_OUT}"
fi
if [[ -n "${out}" ]]; then
    printf 'FAKEISO' > "${out}"
fi
"""

STUB_GPT_IMAGE = """import pathlib, sys
pathlib.Path(sys.argv[1]).touch()
"""


@dataclass
class Launch:
    proc: subprocess.CompletedProcess[str]
    argv: list[str] | None
    iso: Path
    build_dir: Path
    root: Path
    grub_called: bool
    grub_cfg: str | None


def clean_env(**extra: str) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("DUETOS_")}
    env.update(extra)
    return env


def tmpdir(test: unittest.TestCase) -> Path:
    path = Path(tempfile.mkdtemp(prefix="duetos-vfio-"))
    test.addCleanup(shutil.rmtree, path, ignore_errors=True)
    return path


def write_exec(path: Path, body: str) -> None:
    path.write_text(body, encoding="utf-8", newline="\n")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def add_fake_pci_device(
    root: Path,
    bdf: str = BDF,
    *,
    driver: str | None = "vfio-pci",
    group: str | None = "7",
    boot_vga: int | None = None,
    peer_driver: str | None = None,
    peer_bdf: str | None = None,
    pci_class: str | None = "0x020000",
    vendor: str = "0x8086",
    device: str = "0x1533",
    container: bool = True,
    group_node: bool = True,
) -> None:
    sysfs = root / "sys"
    dev = sysfs / "bus/pci/devices" / bdf
    dev.mkdir(parents=True, exist_ok=True)
    (dev / "vendor").write_text(f"{vendor}\n", encoding="utf-8", newline="\n")
    (dev / "device").write_text(f"{device}\n", encoding="utf-8", newline="\n")
    if pci_class is not None:
        (dev / "class").write_text(f"{pci_class}\n", encoding="utf-8", newline="\n")
    if driver:
        drv = sysfs / "bus/pci/drivers" / driver
        drv.mkdir(parents=True, exist_ok=True)
        drv_link = dev / "driver"
        if drv_link.exists() or drv_link.is_symlink():
            drv_link.unlink()
        drv_link.symlink_to(drv)
    if boot_vga is not None:
        (dev / "boot_vga").write_text(f"{boot_vga}\n", encoding="utf-8", newline="\n")
    if group is None:
        return
    members = sysfs / "kernel/iommu_groups" / group / "devices"
    members.mkdir(parents=True, exist_ok=True)
    grp_link = dev / "iommu_group"
    if grp_link.exists() or grp_link.is_symlink():
        grp_link.unlink()
    grp_link.symlink_to(members.parent)
    mem_link = members / bdf
    if mem_link.exists() or mem_link.is_symlink():
        mem_link.unlink()
    mem_link.symlink_to(dev)
    if peer_driver is not None:
        pbdf = peer_bdf or f"{bdf[:-1]}1"
        peer = sysfs / "bus/pci/devices" / pbdf
        peer.mkdir(parents=True, exist_ok=True)
        if peer_driver:
            pdrv = sysfs / "bus/pci/drivers" / peer_driver
            pdrv.mkdir(parents=True, exist_ok=True)
            pdrv_link = peer / "driver"
            if pdrv_link.exists() or pdrv_link.is_symlink():
                pdrv_link.unlink()
            pdrv_link.symlink_to(pdrv)
        pmem_link = members / pbdf
        if pmem_link.exists() or pmem_link.is_symlink():
            pmem_link.unlink()
        pmem_link.symlink_to(peer)
    vfio = root / "dev/vfio"
    vfio.mkdir(parents=True, exist_ok=True)
    if group_node:
        (vfio / group).write_text("", encoding="utf-8", newline="\n")
    if container:
        (vfio / "vfio").write_text("", encoding="utf-8", newline="\n")


def make_fake_host(
    root: Path,
    *,
    bdf: str = BDF,
    extra_devices: list[dict] | None = None,
    driver: str | None = "vfio-pci",
    group: str | None = "7",
    boot_vga: int | None = None,
    peer_driver: str | None = None,
    pci_class: str | None = "0x020000",
    vendor: str = "0x8086",
    device: str = "0x1533",
    container: bool = True,
    group_node: bool = True,
    kvm: bool = True,
) -> None:
    add_fake_pci_device(
        root,
        bdf=bdf,
        driver=driver,
        group=group,
        boot_vga=boot_vga,
        peer_driver=peer_driver,
        pci_class=pci_class,
        vendor=vendor,
        device=device,
        container=container,
        group_node=group_node,
    )
    for spec in extra_devices or ():
        add_fake_pci_device(root, **spec)
    dev_dir = root / "dev"
    dev_dir.mkdir(parents=True, exist_ok=True)
    if kvm:
        (dev_dir / "kvm").write_text("", encoding="utf-8", newline="\n")


def launch(
    test: unittest.TestCase,
    argv: list[str],
    env: dict[str, str] | None = None,
    host: dict | None = None,
    *,
    root: Path | None = None,
    pre_bash: str = "",
) -> Launch:
    """Run a copied run.sh; @ISO and @BUILD in argv/env expand to temp paths."""
    if root is None:
        root = tmpdir(test)
    qemu_dir = root / "repo/tools/qemu"
    qemu_dir.mkdir(parents=True, exist_ok=True)
    for name in LAUNCHER_FILES:
        src = QEMU_DIR / name
        if src.is_file():
            shutil.copy2(src, qemu_dir / name)
    (qemu_dir / "make-gpt-image.py").write_text(STUB_GPT_IMAGE, encoding="utf-8", newline="\n")
    build = root / "build"
    (build / "kernel").mkdir(parents=True, exist_ok=True)
    (build / "kernel/duetos-kernel.elf").write_bytes(b"\x7fELF" + b"\0" * 60)
    fakebin = root / "bin"
    fakebin.mkdir(parents=True, exist_ok=True)
    write_exec(fakebin / "qemu-system-x86_64", FAKE_QEMU)
    write_exec(fakebin / "grub-mkrescue", FAKE_GRUB_MKRESCUE)
    iso = root / "duetos.iso"
    iso.write_bytes(b"\0" * 2048)
    make_fake_host(root, **(host or {}))
    argv_out = root / "qemu-argv"
    grub_called = root / "grub-called"
    grub_cfg_out = root / "captured-grub.cfg"
    merged = clean_env(
        PATH=f"{fakebin}{os.pathsep}{os.environ.get('PATH', '')}",
        DUETOS_BUILD_DIR=str(build),
        DUETOS_LEGACY="1",
        DUETOS_QMP="0",
        DUETOS_GDB_TRANSPORT="pty",
        DUETOS_NO_SXS_FIXTURE="1",
        DUETOS_VFIO_HOST_ROOT=str(root),
        DUETOS_TEST_ARGV_OUT=str(argv_out),
        DUETOS_TEST_GRUB_CALLED=str(grub_called),
        DUETOS_TEST_GRUB_CFG_OUT=str(grub_cfg_out),
    )
    for key, value in (env or {}).items():
        merged[key] = value.replace("@ISO", str(iso)).replace("@BUILD", str(build))
    expanded_argv = [a.replace("@ISO", str(iso)).replace("@BUILD", str(build)) for a in argv]
    if pre_bash:
        cmd = [
            "bash",
            "-c",
            f'{pre_bash}\nexec bash "$1" "${{@:2}}"',
            "bash",
            str(qemu_dir / "run.sh"),
            *expanded_argv,
        ]
    else:
        cmd = ["bash", str(qemu_dir / "run.sh"), *expanded_argv]
    proc = subprocess.run(cmd, env=merged, capture_output=True, text=True, timeout=120, check=False)
    recorded: list[str] | None = None
    if argv_out.exists():
        raw = argv_out.read_bytes()
        parts = raw.split(b"\0")
        if parts and parts[-1] == b"":
            parts = parts[:-1]
        recorded = [p.decode("utf-8", errors="replace") for p in parts]
    cfg_text = grub_cfg_out.read_text(encoding="utf-8") if grub_cfg_out.exists() else None
    return Launch(proc, recorded, iso, build, root, grub_called.exists(), cfg_text)


def _self_test() -> int:
    env = clean_env(DUETOS_FOO="bar")
    assert env.get("DUETOS_FOO") == "bar", env
    assert not any(k.startswith("DUETOS_") and k != "DUETOS_FOO" for k in env), env
    assert (QEMU_DIR / "run.sh").is_file(), "tools/qemu/run.sh missing"
    print("qemu_run_harness: self-test OK")
    return 0


if __name__ == "__main__":
    if "--self-test" in sys.argv[1:]:
        raise SystemExit(_self_test())
    raise SystemExit("qemu_run_harness.py is a helper module; pass --self-test to self-check")
