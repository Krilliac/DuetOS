#!/usr/bin/env python3
"""Repeatable live-OS functional, desktop-UX, and defensive-security E2E runner.

Boots an isolated DuetOS guest under QEMU (KVM when available, TCG fallback) —
or attaches to an existing guest via ``--connect-only`` — and drives:
  1. Desktop boot readiness + linear framebuffer verification
  2. Start menu open/close via QMP keystrokes
  3. Quick-Search launcher invocation + query typing + Escape dismiss
  4. Multi-app launches (Calculator, Notepad, Task Manager) + Alt+Tab cycling
  5. Window snap (left/right), keyboard resize, and mouse titlebar drag
  6. Runtime theme cycling + Classic strip switch
  7. Taskbar Show-Desktop toggle + window visibility restore
  8. Authenticated DRSH wire-attack suite, safe OS probes, unprivileged
     capability-denial checks, DRSH remote-desktop frame capture, and purple
     team self-test / scorecard verification
  9. Serial log health gate (0 panics, 0 CPU exceptions, 0 KASAN/UBSAN faults)

Outputs lossless PNG screenshots and a structured ``summary.json`` artifact.
"""

from __future__ import annotations

import argparse
import binascii
import hashlib
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import zlib
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Sequence

REPO_ROOT = Path(__file__).resolve().parents[2]
SECURITY_DIR = REPO_ROOT / "tools" / "security"
if str(SECURITY_DIR) not in sys.path:
    sys.path.insert(0, str(SECURITY_DIR))

ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")

GRUB_GFX_PREAMBLE = """\
if loadfont unicode ; then
    insmod gfxterm
    if [ "${feature_all_video_module}" = "y" ] ; then
        insmod all_video
    else
        insmod vbe
        insmod vga
        insmod efi_gop
        insmod efi_uga
    fi
    set gfxmode=1024x768x32
    set gfxpayload=keep
    terminal_output gfxterm
fi
set timeout=0
set default=0
"""

CHAR_TO_QCODE: dict[str, list[str]] = {
    " ": ["spc"],
    "-": ["minus"],
    "=": ["equal"],
    "+": ["shift", "equal"],
    "/": ["slash"],
    ".": ["dot"],
    ",": ["comma"],
    "\n": ["ret"],
}
for _ch in "abcdefghijklmnopqrstuvwxyz0123456789":
    CHAR_TO_QCODE[_ch] = [_ch]
for _ch in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
    CHAR_TO_QCODE[_ch] = ["shift", _ch.lower()]


class QmpError(RuntimeError):
    """Raised when a QMP connection or command fails."""


@dataclass
class FrameMetrics:
    path: str
    width: int
    height: int
    sha256: str
    unique_colors_sampled: int
    non_black_ratio: float
    pixel_delta_vs_prev: float = 0.0
    _sample: bytes = field(default=b"", repr=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "width": self.width,
            "height": self.height,
            "sha256": self.sha256,
            "unique_colors_sampled": self.unique_colors_sampled,
            "non_black_ratio": round(self.non_black_ratio, 5),
            "pixel_delta_vs_prev": round(self.pixel_delta_vs_prev, 5),
        }


@dataclass
class StageResult:
    name: str
    ok: bool
    duration_ms: float
    screenshots: list[dict[str, Any]] = field(default_factory=list)
    serial_markers_seen: list[str] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)
    error: str = ""


def _png_chunk(tag: bytes, payload: bytes) -> bytes:
    crc = binascii.crc32(tag + payload) & 0xFFFFFFFF
    return struct.pack(">I", len(payload)) + tag + payload + struct.pack(">I", crc)


def parse_ppm_p6(blob: bytes) -> tuple[int, int, bytes]:
    """Parse a binary P6 PPM image into ``(width, height, rgb_bytes)``."""
    pos = 0
    tokens: list[bytes] = []
    while len(tokens) < 4:
        while pos < len(blob) and blob[pos : pos + 1] in (b" ", b"\t", b"\r", b"\n"):
            pos += 1
        if pos < len(blob) and blob[pos : pos + 1] == b"#":
            while pos < len(blob) and blob[pos : pos + 1] != b"\n":
                pos += 1
            continue
        start = pos
        while pos < len(blob) and blob[pos : pos + 1] not in (b" ", b"\t", b"\r", b"\n", b"#"):
            pos += 1
        if start == pos:
            raise ValueError("truncated PPM header")
        tokens.append(blob[start:pos])

    if tokens[0] != b"P6":
        raise ValueError(f"unsupported PPM magic {tokens[0]!r}")
    width, height, maxval = int(tokens[1]), int(tokens[2]), int(tokens[3])
    if width <= 0 or height <= 0 or maxval != 255:
        raise ValueError(f"invalid PPM geometry {width}x{height} maxval={maxval}")
    if pos >= len(blob) or blob[pos : pos + 1] not in (b" ", b"\t", b"\r", b"\n"):
        raise ValueError("missing single-byte separator after PPM maxval")
    pos += 1
    expected = width * height * 3
    rgb = blob[pos : pos + expected]
    if len(rgb) != expected:
        raise ValueError(f"short PPM pixel data ({len(rgb)} < {expected})")
    return width, height, rgb


def convert_ppm_to_png(ppm_path: Path, png_path: Path, prev: FrameMetrics | None = None) -> FrameMetrics:
    """Convert a P6 PPM file to lossless 24-bit PNG and compute pixel metrics."""
    width, height, rgb = parse_ppm_p6(ppm_path.read_bytes())
    stride = width * 3
    scanlines = bytearray((stride + 1) * height)
    for row in range(height):
        src = row * stride
        dst = row * (stride + 1)
        scanlines[dst] = 0
        scanlines[dst + 1 : dst + 1 + stride] = rgb[src : src + stride]

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    png_bytes = (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", zlib.compress(bytes(scanlines), level=6))
        + _png_chunk(b"IEND", b"")
    )
    png_path.parent.mkdir(parents=True, exist_ok=True)
    png_path.write_bytes(png_bytes)
    digest = hashlib.sha256(png_bytes).hexdigest()

    total_pixels = width * height
    step_px = max(1, total_pixels // 16384)
    sample = bytearray()
    colors: set[tuple[int, int, int]] = set()
    non_black = 0
    sampled = 0
    for px in range(0, total_pixels, step_px):
        off = px * 3
        r, g, b = rgb[off], rgb[off + 1], rgb[off + 2]
        sample.extend((r, g, b))
        colors.add((r, g, b))
        if r > 8 or g > 8 or b > 8:
            non_black += 1
        sampled += 1

    sample_bytes = bytes(sample)
    delta = 0.0
    if prev is not None and len(prev._sample) == len(sample_bytes) and sampled > 0:
        changed = 0
        for idx in range(0, len(sample_bytes), 3):
            if sample_bytes[idx : idx + 3] != prev._sample[idx : idx + 3]:
                changed += 1
        delta = changed / sampled

    return FrameMetrics(
        path=str(png_path),
        width=width,
        height=height,
        sha256=digest,
        unique_colors_sampled=len(colors),
        non_black_ratio=(non_black / sampled) if sampled else 0.0,
        pixel_delta_vs_prev=delta,
        _sample=sample_bytes,
    )


class QmpClient:
    """Line-delimited JSON QMP client supporting unix: and tcp: endpoints."""

    def __init__(
        self,
        sock: socket.socket,
        screen_w: int = 1024,
        screen_h: int = 768,
        pointer_pause_s: float = 0.014,
    ) -> None:
        self.sock = sock
        self.stream = sock.makefile("rwb", buffering=0)
        self.screen_w = screen_w
        self.screen_h = screen_h
        self.cur_x = screen_w // 2
        self.cur_y = screen_h // 2
        self.pointer_pause_s = pointer_pause_s

    @classmethod
    def connect(cls, endpoint: str, timeout: float = 15.0, screen_w: int = 1024, screen_h: int = 768) -> QmpClient:
        deadline = time.monotonic() + timeout
        last_err: BaseException | None = None
        while time.monotonic() < deadline:
            sock: socket.socket | None = None
            try:
                if endpoint.startswith("tcp:"):
                    _, host, port_str = endpoint.split(":", 2)
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(5.0)
                    sock.connect((host, int(port_str)))
                else:
                    path = endpoint[5:] if endpoint.startswith("unix:") else endpoint
                    if not hasattr(socket, "AF_UNIX"):
                        raise QmpError("AF_UNIX sockets require Linux/WSL; use tcp:host:port on Windows")
                    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    sock.settimeout(5.0)
                    sock.connect(path)
                client = cls(sock, screen_w=screen_w, screen_h=screen_h)
                client._handshake()
                return client
            except (OSError, ValueError, QmpError) as exc:
                last_err = exc
                if sock is not None:
                    sock.close()
                time.sleep(0.15)
        raise QmpError(f"failed to connect to QMP endpoint {endpoint!r}: {last_err}")

    def _handshake(self) -> None:
        greeting_raw = self.stream.readline()
        if not greeting_raw:
            raise QmpError("QMP socket closed before greeting")
        greeting = json.loads(greeting_raw.decode("utf-8"))
        if "QMP" not in greeting:
            raise QmpError(f"unexpected QMP greeting: {greeting!r}")
        self.execute("qmp_capabilities")

    def execute(self, command: str, arguments: dict[str, Any] | None = None) -> Any:
        req: dict[str, Any] = {"execute": command}
        if arguments is not None:
            req["arguments"] = arguments
        self.stream.write((json.dumps(req) + "\r\n").encode("utf-8"))
        while True:
            line = self.stream.readline()
            if not line:
                raise QmpError(f"QMP closed while awaiting reply to {command!r}")
            msg = json.loads(line.decode("utf-8"))
            if "error" in msg:
                raise QmpError(f"QMP {command!r} failed: {msg['error']}")
            if "return" in msg:
                return msg["return"]

    def send_key(self, keys: Sequence[str], hold_time_ms: int = 70, settle_s: float = 0.08) -> None:
        key_list = [{"type": "qcode", "data": k} for k in keys]
        self.execute("send-key", {"keys": key_list, "hold-time": hold_time_ms})
        if settle_s > 0:
            time.sleep(settle_s)

    def type_text(self, text: str, gap_s: float = 0.06) -> None:
        for ch in text:
            qcodes = CHAR_TO_QCODE.get(ch)
            if qcodes is None:
                raise ValueError(f"unmapped character {ch!r} for QMP send-key")
            self.send_key(qcodes, hold_time_ms=50, settle_s=gap_s)

    def hmp(self, command_line: str) -> str:
        res = self.execute("human-monitor-command", {"command-line": command_line})
        return str(res) if res is not None else ""

    def calibrate_origin(self) -> None:
        # QEMU's PS/2 mouse splits deltas > ~31 into burst packets that can
        # overflow DuetOS's 16-slot ring; <= 30 px at ~70 Hz stays 1-to-1.
        for _ in range(36):
            self.hmp("mouse_move -30 -30")
            if self.pointer_pause_s > 0:
                time.sleep(self.pointer_pause_s)
        self.cur_x = 0
        self.cur_y = 0

    def pin_bottom_right(self) -> None:
        for _ in range(36):
            self.hmp("mouse_move 30 30")
            if self.pointer_pause_s > 0:
                time.sleep(self.pointer_pause_s)
        self.cur_x = self.screen_w - 1
        self.cur_y = self.screen_h - 1

    def move_to(self, tx: int, ty: int) -> None:
        tx = max(0, min(self.screen_w - 1, tx))
        ty = max(0, min(self.screen_h - 1, ty))
        while self.cur_x != tx or self.cur_y != ty:
            dx = max(-30, min(30, tx - self.cur_x))
            dy = max(-30, min(30, ty - self.cur_y))
            self.hmp(f"mouse_move {dx} {dy}")
            self.cur_x += dx
            self.cur_y += dy
            if self.pointer_pause_s > 0:
                time.sleep(self.pointer_pause_s)

    def click(self, x: int, y: int, button: int = 1, hold_s: float = 0.05) -> None:
        self.move_to(x, y)
        self.hmp(f"mouse_button {button}")
        time.sleep(hold_s)
        self.hmp("mouse_button 0")
        time.sleep(0.08)

    def drag(self, x0: int, y0: int, x1: int, y1: int, hold_s: float = 0.08) -> None:
        self.move_to(x0, y0)
        self.hmp("mouse_button 1")
        time.sleep(0.05)
        self.move_to(x1, y1)
        time.sleep(hold_s)
        self.hmp("mouse_button 0")
        time.sleep(0.08)

    def screendump_png(
        self,
        png_path: Path,
        scratch_dir: Path,
        prev: FrameMetrics | None = None,
        keep_ppm: bool = False,
    ) -> FrameMetrics:
        ppm_path = scratch_dir / f"{png_path.stem}.ppm"
        if ppm_path.exists():
            ppm_path.unlink()
        self.execute("screendump", {"filename": str(ppm_path)})
        metrics = convert_ppm_to_png(ppm_path, png_path, prev=prev)
        if not keep_ppm and ppm_path.exists():
            ppm_path.unlink()
        return metrics

    def close(self) -> None:
        try:
            self.stream.close()
        finally:
            self.sock.close()


def _parse_int_auto(token: str) -> int:
    s = token.strip()
    if s.startswith(("0x", "0X")):
        return int(s, 16)
    return int(s, 10)


PURPLE_ATTACKS_RE = re.compile(
    r"\[purple\]\s+attacks:\s+run=(0x[0-9a-fA-F]+|\d+)\s+passed=(0x[0-9a-fA-F]+|\d+)\s+"
    r"failed=(0x[0-9a-fA-F]+|\d+)\s+skipped=(0x[0-9a-fA-F]+|\d+)"
)
PURPLE_EVENTS_RE = re.compile(
    r"\[purple\]\s+events:\s+observed=(0x[0-9a-fA-F]+|\d+)\s+dropped=(0x[0-9a-fA-F]+|\d+)\s+"
    r"runbooks=(0x[0-9a-fA-F]+|\d+)\s+policy_changes=(0x[0-9a-fA-F]+|\d+)"
)
PURPLE_COVERAGE_RE = re.compile(r"\[purple\]\s+coverage:\s+(0x[0-9a-fA-F]+|\d+)%")

HARD_FAULT_RE = re.compile(
    r"PANIC|TRIPLE|kernel oops|task-kill|#GP at|#PF at|#UD at|unhandled exception|"
    r"triple fault|recursive-panic|canary corrupted|\[panic-summary\]|"
    r"\*\* CPU EXCEPTION \*\*|#UD Invalid opcode|#GP General protection|#PF Page fault|"
    r"\[panic\] CPU halted|UBSAN|KASAN"
)
DELIBERATE_SELFTEST_RE = re.compile(
    r"selftest|self-test|deliberately|injected|expected|sanity line|unwind-guard|kasan-test|ubsan-test",
    re.IGNORECASE,
)


def parse_purple_scorecard(text: str) -> dict[str, Any]:
    """Parse ``[purple] self-test`` and ``[purple] scorecard:`` blocks from serial/shell text."""
    clean = ANSI_ESCAPE_RE.sub("", text)
    selftest_pass = "[purple] self-test PASS" in clean
    selftest_fail = "[purple] self-test FAIL" in clean

    attacks_matches = list(PURPLE_ATTACKS_RE.finditer(clean))
    events_matches = list(PURPLE_EVENTS_RE.finditer(clean))
    cov_matches = list(PURPLE_COVERAGE_RE.finditer(clean))
    scorecard: dict[str, Any] | None = None
    if attacks_matches:
        am = attacks_matches[-1]
        scorecard = {
            "attacks_run": _parse_int_auto(am.group(1)),
            "attacks_passed": _parse_int_auto(am.group(2)),
            "attacks_failed": _parse_int_auto(am.group(3)),
            "attacks_skipped": _parse_int_auto(am.group(4)),
        }
        if events_matches:
            em = events_matches[-1]
            scorecard.update(
                {
                    "events_observed": _parse_int_auto(em.group(1)),
                    "events_dropped": _parse_int_auto(em.group(2)),
                    "runbooks_emitted": _parse_int_auto(em.group(3)),
                    "policy_changes_seen": _parse_int_auto(em.group(4)),
                }
            )
        if cov_matches:
            scorecard["coverage_pct"] = _parse_int_auto(cov_matches[-1].group(1))

    scorecard_ok = True
    if scorecard is not None:
        scorecard_ok = scorecard["attacks_run"] > 0 and scorecard["attacks_failed"] == 0
    return {
        "selftest_pass": selftest_pass,
        "selftest_fail": selftest_fail,
        "scorecard_present": scorecard is not None,
        "scorecard": scorecard,
        "ok": (selftest_pass or scorecard is not None) and (not selftest_fail) and scorecard_ok,
    }


def analyze_serial_health(serial_text: str) -> dict[str, Any]:
    """Scan a DuetOS COM1 transcript for completion sentinels and hard faults."""
    clean = ANSI_ESCAPE_RE.sub("", serial_text)
    lines = clean.splitlines()
    bringup_complete = any("bringup-complete" in ln for ln in lines)
    fb_online = any("[video/fb] online" in ln for ln in lines)
    no_fb_tag = any("no framebuffer tag" in ln for ln in lines)
    smp_online = ""
    hard_faults: list[str] = []

    for ln in lines:
        smp_match = re.search(r"\[smp\] online=\d+/\d+", ln)
        if smp_match:
            smp_online = smp_match.group(0)
        if HARD_FAULT_RE.search(ln) and not DELIBERATE_SELFTEST_RE.search(ln):
            hard_faults.append(ln.strip()[:220])

    return {
        "ok": bringup_complete and len(hard_faults) == 0,
        "bringup_complete": bringup_complete,
        "framebuffer_online": fb_online,
        "no_framebuffer_tag": no_fb_tag,
        "smp_sentinel": smp_online,
        "line_count": len(lines),
        "hard_fault_count": len(hard_faults),
        "hard_fault_samples": hard_faults[:10],
    }


def choose_free_port(host: str = "127.0.0.1") -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind((host, 0))
        return int(probe.getsockname()[1])


def drsh_autostart_in_cache(build_dir: Path) -> bool:
    cache = build_dir / "CMakeCache.txt"
    if not cache.is_file():
        return False
    for line in cache.read_text(encoding="utf-8", errors="ignore").splitlines():
        if line.startswith("DUETOS_DRSH_AUTOSTART:BOOL="):
            return line.rsplit("=", 1)[-1].strip() == "ON"
    return False


def stage_desktop_iso(build_dir: Path, work_dir: Path, theme: str = "duet", extra_cmdline: str = "") -> Path:
    kernel_candidates = (
        build_dir / "kernel" / "duetos-kernel.elf",
        build_dir / "kernel" / "iso-stage" / "boot" / "duetos-kernel.elf",
    )
    kernel_elf = next((cand for cand in kernel_candidates if cand.is_file()), None)
    if kernel_elf is None:
        raise FileNotFoundError(f"duetos-kernel.elf not found under {build_dir}")

    stage_dir = work_dir / "iso-stage"
    if stage_dir.exists():
        shutil.rmtree(stage_dir)
    (stage_dir / "boot" / "grub").mkdir(parents=True, exist_ok=True)
    shutil.copy2(kernel_elf, stage_dir / "boot" / "duetos-kernel.elf")

    cmdline = f"boot=desktop theme={theme} smoke=none autologin=1 {extra_cmdline}".strip()
    grub_cfg = (
        GRUB_GFX_PREAMBLE
        + 'menuentry "DuetOS Live UX & Security Suite" {\n'
        + f"    multiboot2 /boot/duetos-kernel.elf {cmdline}\n"
        + "    boot\n"
        + "}\n"
    )
    (stage_dir / "boot" / "grub" / "grub.cfg").write_text(grub_cfg, encoding="utf-8")

    iso_path = work_dir / "duetos-live-suite.iso"
    subprocess.check_call(
        ["grub-mkrescue", "--compress=xz", "-o", str(iso_path), str(stage_dir)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return iso_path


def read_serial_text(serial_log: Path) -> str:
    if not serial_log.is_file():
        return ""
    try:
        return ANSI_ESCAPE_RE.sub("", serial_log.read_text(encoding="utf-8", errors="replace"))
    except OSError:
        return ""


def wait_for_serial_marker(
    serial_log: Path,
    marker: str,
    timeout: float,
    proc: subprocess.Popen[bytes] | None = None,
) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            return marker in ANSI_ESCAPE_RE.sub("", read_serial_text(serial_log))
        if marker in ANSI_ESCAPE_RE.sub("", read_serial_text(serial_log)):
            return True
        time.sleep(0.2)
    return False


def launch_start_menu_app(qmp: QmpClient, root_steps: int, sub_steps: int, step_delay: float = 0.08) -> None:
    nav_pause = min(0.14, max(0.005, step_delay * 1.5))
    qmp.send_key(["ctrl", "esc"], settle_s=nav_pause)
    for _ in range(root_steps):
        qmp.send_key(["down"], settle_s=nav_pause)
    qmp.send_key(["right"], settle_s=nav_pause)
    for _ in range(sub_steps):
        qmp.send_key(["down"], settle_s=nav_pause)
    qmp.send_key(["ret"], settle_s=min(0.28, max(0.01, step_delay * 3.0)))


def _frame_rendered_ok(frame: FrameMetrics) -> bool:
    """Verify a captured frame is a genuine non-black multi-color desktop surface."""
    return (
        frame.width >= 640
        and frame.height >= 480
        and frame.non_black_ratio >= 0.05
        and frame.unique_colors_sampled >= 4
    )


def run_ux_stages(
    qmp: QmpClient,
    serial_log: Path,
    shots_dir: Path,
    scratch_dir: Path,
    step_delay: float = 0.08,
    keep_ppm: bool = False,
) -> tuple[list[StageResult], FrameMetrics | None]:
    stages: list[StageResult] = []
    last_frame: FrameMetrics | None = None
    idle_frame: FrameMetrics | None = None

    # 1. Desktop ready
    t0 = time.monotonic()
    qmp.calibrate_origin()
    qmp.move_to(qmp.screen_w // 2, qmp.screen_h // 2)
    f_ready = qmp.screendump_png(shots_dir / "01-desktop-ready.png", scratch_dir, prev=None, keep_ppm=keep_ppm)
    qmp.screen_w, qmp.screen_h = f_ready.width, f_ready.height
    last_frame = idle_frame = f_ready
    ready_ok = _frame_rendered_ok(f_ready)
    stages.append(
        StageResult(
            name="boot_desktop_ready",
            ok=ready_ok,
            duration_ms=round((time.monotonic() - t0) * 1000, 1),
            screenshots=[f_ready.to_dict()],
            serial_markers_seen=["bringup-complete"] if "bringup-complete" in read_serial_text(serial_log) else [],
        )
    )

    # 2. Start menu
    t0 = time.monotonic()
    qmp.send_key(["ctrl", "esc"], settle_s=max(0.22, step_delay * 2))
    f_start = qmp.screendump_png(shots_dir / "02-start-menu.png", scratch_dir, prev=last_frame, keep_ppm=keep_ppm)
    last_frame = f_start
    qmp.send_key(["ctrl", "esc"], settle_s=max(0.18, step_delay * 2))
    ser = read_serial_text(serial_log)
    markers = [m for m in ("[ui] ^Esc Start menu toggle",) if m in ser]
    stages.append(
        StageResult(
            name="start_menu",
            ok=_frame_rendered_ok(f_start) and f_start.pixel_delta_vs_prev > 0.008,
            duration_ms=round((time.monotonic() - t0) * 1000, 1),
            screenshots=[f_start.to_dict()],
            serial_markers_seen=markers,
        )
    )

    # 3. Quick-Search launcher (Ctrl+Space + query + Esc)
    t0 = time.monotonic()
    baseline_before_qs = qmp.screendump_png(shots_dir / "03a-before-quick-search.png", scratch_dir, prev=last_frame, keep_ppm=keep_ppm)
    qmp.send_key(["ctrl", "spc"], settle_s=max(0.15, step_delay * 2))
    qmp.type_text("calc", gap_s=step_delay)
    f_qs = qmp.screendump_png(shots_dir / "03b-quick-search.png", scratch_dir, prev=baseline_before_qs, keep_ppm=keep_ppm)
    qmp.send_key(["esc"], settle_s=max(0.12, step_delay))
    last_frame = f_qs
    stages.append(
        StageResult(
            name="quick_search",
            ok=_frame_rendered_ok(f_qs),
            duration_ms=round((time.monotonic() - t0) * 1000, 1),
            screenshots=[f_qs.to_dict()],
            details={"overlay_repainted": f_qs.pixel_delta_vs_prev > 0.001},
        )
    )
    return stages, idle_frame


def run_ux_window_stages(
    qmp: QmpClient,
    serial_log: Path,
    shots_dir: Path,
    scratch_dir: Path,
    idle_frame: FrameMetrics | None,
    step_delay: float = 0.08,
    keep_ppm: bool = False,
) -> list[StageResult]:
    stages: list[StageResult] = []

    # 4. App launches (Calculator, Notepad, Task Manager) + Alt+Tab
    t0 = time.monotonic()
    launch_start_menu_app(qmp, 0, 0, step_delay=step_delay)  # Calculator
    qmp.type_text("7+5=", gap_s=step_delay)
    launch_start_menu_app(qmp, 0, 1, step_delay=step_delay)  # Notepad
    launch_start_menu_app(qmp, 2, 1, step_delay=step_delay)  # Task Manager
    f_apps = qmp.screendump_png(shots_dir / "04a-apps-launched.png", scratch_dir, prev=idle_frame, keep_ppm=keep_ppm)
    qmp.send_key(["alt", "tab"], settle_s=max(0.28, step_delay * 3))
    f_alttab = qmp.screendump_png(shots_dir / "04b-alt-tab.png", scratch_dir, prev=f_apps, keep_ppm=keep_ppm)
    ser = read_serial_text(serial_log)
    markers = [m for m in ("[ui] menu fire", "[ui] alt-tab") if m in ser]
    stages.append(
        StageResult(
            name="app_launches_and_alt_tab",
            ok=(
                _frame_rendered_ok(f_apps)
                and _frame_rendered_ok(f_alttab)
                and f_apps.pixel_delta_vs_prev > 0.01
                and f_alttab.pixel_delta_vs_prev > 0.005
            ),
            duration_ms=round((time.monotonic() - t0) * 1000, 1),
            screenshots=[f_apps.to_dict(), f_alttab.to_dict()],
            serial_markers_seen=markers,
            details={"apps_launched": ["calculator", "notepad", "taskmanager"]},
        )
    )

    # 5. Window snap, resize, and mouse titlebar drag
    t0 = time.monotonic()
    snap_settle = min(0.45, max(0.02, step_delay * 4.5))
    qmp.send_key(["ctrl", "alt", "left"], settle_s=snap_settle)
    f_snap_l = qmp.screendump_png(shots_dir / "05a-window-snap-left.png", scratch_dir, prev=f_alttab, keep_ppm=keep_ppm)
    # Drag right edge to exercise live mouse resize, then drag titlebar, then snap right.
    edge_x = max(48, qmp.screen_w // 2 - 1)
    edge_y = max(64, qmp.screen_h // 2)
    qmp.drag(edge_x, edge_y, min(qmp.screen_w - 64, edge_x + 80), edge_y)
    drag_x0 = min(220, max(40, qmp.screen_w // 4))
    drag_y0 = min(16, max(8, qmp.screen_h // 48))
    drag_x1 = min(qmp.screen_w - 80, drag_x0 + 120)
    drag_y1 = min(qmp.screen_h - 80, drag_y0 + 84)
    qmp.drag(drag_x0, drag_y0, drag_x1, drag_y1)
    qmp.send_key(["ctrl", "alt", "right"], settle_s=snap_settle)
    f_drag_snap = qmp.screendump_png(shots_dir / "05b-window-drag-snap-resize.png", scratch_dir, prev=f_snap_l, keep_ppm=keep_ppm)
    ser = read_serial_text(serial_log)
    snap_markers = [m for m in ("[ui] snap-left", "[ui] snap-right", "[ui] resize") if m in ser]
    stages.append(
        StageResult(
            name="window_drag_snap_resize",
            ok=(
                _frame_rendered_ok(f_snap_l)
                and _frame_rendered_ok(f_drag_snap)
                and f_snap_l.pixel_delta_vs_prev > 0.01
                and f_drag_snap.pixel_delta_vs_prev > 0.01
            ),
            duration_ms=round((time.monotonic() - t0) * 1000, 1),
            screenshots=[f_snap_l.to_dict(), f_drag_snap.to_dict()],
            serial_markers_seen=snap_markers,
        )
    )

    # 6. Runtime theme cycling + Classic full-width strip switch
    t0 = time.monotonic()
    theme_settle = min(0.35, max(0.02, step_delay * 3.5))
    qmp.send_key(["ctrl", "alt", "y"], settle_s=theme_settle)
    qmp.send_key(["ctrl", "alt", "1"], settle_s=theme_settle)
    f_theme = qmp.screendump_png(shots_dir / "06-theme-cycled.png", scratch_dir, prev=f_drag_snap, keep_ppm=keep_ppm)
    ser = read_serial_text(serial_log)
    theme_markers = [m for m in ("[ui] theme ->", "[ui] theme set ->") if m in ser]
    stages.append(
        StageResult(
            name="theme_cycling",
            ok=_frame_rendered_ok(f_theme) and f_theme.pixel_delta_vs_prev > 0.01,
            duration_ms=round((time.monotonic() - t0) * 1000, 1),
            screenshots=[f_theme.to_dict()],
            serial_markers_seen=theme_markers,
        )
    )

    # 7. Taskbar Show Desktop sliver toggle + restore
    t0 = time.monotonic()
    rail_x = max(0, qmp.screen_w - 7)
    rail_y = max(0, qmp.screen_h - 14)
    qmp.pin_bottom_right()
    qmp.click(rail_x, rail_y)
    time.sleep(min(0.2, max(0.01, step_delay * 2)))
    f_sd_on = qmp.screendump_png(shots_dir / "07a-show-desktop-on.png", scratch_dir, prev=f_theme, keep_ppm=keep_ppm)
    qmp.click(rail_x, rail_y)
    time.sleep(min(0.2, max(0.01, step_delay * 2)))
    f_sd_off = qmp.screendump_png(shots_dir / "07b-show-desktop-restored.png", scratch_dir, prev=f_sd_on, keep_ppm=keep_ppm)
    qmp.send_key(["ctrl", "alt", "4"], settle_s=theme_settle)
    ser = read_serial_text(serial_log)
    sd_markers = [m for m in ("[ui] show-desktop ON", "[ui] show-desktop OFF") if m in ser]
    stages.append(
        StageResult(
            name="show_desktop",
            ok=(
                _frame_rendered_ok(f_sd_on)
                and _frame_rendered_ok(f_sd_off)
                and f_sd_on.pixel_delta_vs_prev > 0.01
                and f_sd_off.pixel_delta_vs_prev > 0.01
            ),
            duration_ms=round((time.monotonic() - t0) * 1000, 1),
            screenshots=[f_sd_on.to_dict(), f_sd_off.to_dict()],
            serial_markers_seen=sd_markers,
            details={"rail_click": [rail_x, rail_y]},
        )
    )
    return stages


def run_drsh_and_purple_stage(
    host: str,
    port: int,
    password: str,
    serial_log: Path,
    shots_dir: Path,
    connect_timeout: float = 15.0,
    drsh_expected: bool = True,
    purple_live_shell: bool = False,
) -> StageResult:
    t0 = time.monotonic()
    serial_text = read_serial_text(serial_log)
    purple_info = parse_purple_scorecard(serial_text)

    if not drsh_expected and port <= 0:
        return StageResult(
            name="drsh_security_and_purple_scorecard",
            ok=purple_info["ok"],
            duration_ms=round((time.monotonic() - t0) * 1000, 1),
            details={"drsh_enabled": False, "purple": purple_info},
        )

    import drsh_attack
    import drsh_desktop
    import drsh_os_attack
    from drsh_wire import DrshSession

    pw_bytes = password.encode("utf-8")
    screenshots: list[dict[str, Any]] = []
    details: dict[str, Any] = {"drsh_enabled": True, "endpoint": f"{host}:{port}"}

    try:
        wire_checks = drsh_attack.run_wire_suite(host, port, pw_bytes, connect_timeout=connect_timeout)
        wire_failed = [name for name, ok, _detail in wire_checks if not ok]
        details["wire_suite"] = {
            "passed": len(wire_checks) - len(wire_failed),
            "failed": len(wire_failed),
            "failed_names": wire_failed,
        }

        os_findings: list[drsh_os_attack.Finding] = []
        shell = drsh_os_attack.Shell(host, port, pw_bytes, connect_timeout=connect_timeout)
        try:
            drsh_os_attack.run_vectors(shell, ["network", "escape"], os_findings)
            # Defensive RBAC assertions: unprivileged DRSH must deny kernel-mutating commands.
            cap_denials: dict[str, bool] = {}
            for gated_cmd in ("poke 0x0 0x41", "halt", "attacksim"):
                resp = shell.run(gated_cmd, timeout=5.0)
                cap_denials[gated_cmd] = drsh_os_attack.response_indicates_blocked(resp)
            if purple_live_shell:
                purple_out = shell.run("purple", timeout=20.0)
                if "[purple] scorecard:" in purple_out:
                    purple_info = parse_purple_scorecard(serial_text + "\n" + purple_out)
                else:
                    cap_denials["purple"] = drsh_os_attack.response_indicates_blocked(purple_out)
            else:
                purple_resp = shell.run("purple", timeout=5.0)
                cap_denials["purple"] = drsh_os_attack.response_indicates_blocked(purple_resp)
            details["unprivileged_cap_denials"] = cap_denials
        finally:
            shell.close()

        high_findings = [f.title for f in os_findings if f.severity in {"CRITICAL", "HIGH"}]
        details["os_safe_probes"] = {
            "total": len(os_findings),
            "high_impact": len(high_findings),
            "high_titles": high_findings,
        }

        # Authenticated DRSH desktop tile stream + opaque RGB PNG verification.
        desk_session = DrshSession.connect(host, port, pw_bytes, timeout=connect_timeout)
        try:
            desk_session.open_desktop(256, 192)
            desk_frame = drsh_desktop.receive_frame(desk_session, timeout=20.0)
        finally:
            desk_session.close()
        drsh_png = shots_dir / "08-drsh-desktop.png"
        drsh_sha = drsh_desktop.write_png(drsh_png, desk_frame)
        png_hdr = drsh_png.read_bytes()[:26]
        png_w, png_h, _bit_depth, png_color_type = struct.unpack(">IIBB", png_hdr[16:26])
        desk_shot = {
            "path": str(drsh_png),
            "width": png_w,
            "height": png_h,
            "color_type": png_color_type,
            "sha256": drsh_sha,
        }
        screenshots.append(desk_shot)
        details["drsh_desktop"] = desk_shot

        # Refresh purple summary from latest serial output as well.
        purple_latest = parse_purple_scorecard(read_serial_text(serial_log))
        if purple_latest["scorecard_present"] or not purple_info["scorecard_present"]:
            purple_info = purple_latest
        details["purple"] = purple_info

        all_caps_denied = all(details["unprivileged_cap_denials"].values())
        stage_ok = (
            len(wire_failed) == 0
            and len(high_findings) == 0
            and all_caps_denied
            and png_color_type == 2
            and png_w == 256
            and png_h == 192
            and purple_info["ok"]
        )
        return StageResult(
            name="drsh_security_and_purple_scorecard",
            ok=stage_ok,
            duration_ms=round((time.monotonic() - t0) * 1000, 1),
            screenshots=screenshots,
            details=details,
        )
    except Exception as exc:
        details["purple"] = purple_info
        return StageResult(
            name="drsh_security_and_purple_scorecard",
            ok=False,
            duration_ms=round((time.monotonic() - t0) * 1000, 1),
            screenshots=screenshots,
            details=details,
            error=f"{type(exc).__name__}: {exc}",
        )


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    default_preset = os.environ.get("DUETOS_PRESET", "x86_64-debug")
    default_build = Path(os.environ.get("DUETOS_BUILD_DIR", str(REPO_ROOT / "build" / default_preset)))
    parser = argparse.ArgumentParser(description="Live DuetOS functional, desktop-UX, and security E2E suite")
    parser.add_argument("--build-dir", type=Path, default=default_build)
    parser.add_argument("--out-dir", type=Path, default=None, help="directory for summary.json, screenshots, and logs")
    parser.add_argument("--theme", default=os.environ.get("DUETOS_THEME", "duet"))
    parser.add_argument("--smp", default=os.environ.get("DUETOS_SMP", "4,sockets=1,cores=2,threads=2"))
    parser.add_argument("--boot-timeout", type=float, default=120.0)
    parser.add_argument("--settle", type=float, default=2.5)
    parser.add_argument("--step-delay", type=float, default=0.08)
    parser.add_argument("--connect-only", action="store_true", help="attach to an already-running QMP/DRSH guest")
    parser.add_argument("--qmp-endpoint", default="", help="unix:/path or tcp:host:port for --connect-only")
    parser.add_argument("--serial-log", type=Path, default=None, help="existing serial.log path for --connect-only")
    parser.add_argument("--drsh-host", default=os.environ.get("DRSH_HOST", "127.0.0.1"))
    parser.add_argument("--drsh-port", type=int, default=0, help="loopback DRSH port (0 = auto when booting QEMU)")
    parser.add_argument("--drsh-password", default=os.environ.get("DRSH_PASSWORD", "test"), help=argparse.SUPPRESS)
    parser.add_argument("--drsh-mode", choices=("auto", "require", "skip"), default="auto")
    parser.add_argument("--purple-live-shell", action="store_true", help="invoke 'purple' command over DRSH")
    parser.add_argument("--keep-ppm", action="store_true")
    return parser.parse_args(argv)


def run_suite(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    suite_start = time.monotonic()
    out_dir = (
        args.out_dir.resolve()
        if args.out_dir is not None
        else Path(tempfile.mkdtemp(prefix="duetos-live-e2e-")).resolve()
    )
    shots_dir = out_dir / "screenshots"
    shots_dir.mkdir(parents=True, exist_ok=True)
    serial_log = (args.serial_log if args.serial_log is not None else out_dir / "serial.log").resolve()

    qemu_proc: subprocess.Popen[bytes] | None = None
    sock_tempdir: tempfile.TemporaryDirectory[str] | None = None
    qmp: QmpClient | None = None
    stages: list[StageResult] = []
    drsh_port = args.drsh_port
    drsh_expected = False

    try:
        if args.connect_only:
            if not args.qmp_endpoint:
                raise ValueError("--connect-only requires --qmp-endpoint")
            qmp_endpoint = args.qmp_endpoint
            drsh_expected = args.drsh_mode == "require" or (args.drsh_mode == "auto" and drsh_port > 0)
        else:
            build_dir = args.build_dir.resolve()
            iso_path = stage_desktop_iso(build_dir, out_dir, theme=args.theme)
            nvme_img = out_dir / "nvme0.img"
            sata_img = out_dir / "sata0.img"
            ovmf_vars = out_dir / "ovmf-vars.fd"
            ovmf_code = Path(os.environ.get("DUETOS_OVMF_CODE", "/usr/share/OVMF/OVMF_CODE_4M.fd"))
            ovmf_vars_tpl = Path(os.environ.get("DUETOS_OVMF_VARS", "/usr/share/OVMF/OVMF_VARS_4M.fd"))
            subprocess.check_call([sys.executable, str(REPO_ROOT / "tools" / "qemu" / "make-gpt-image.py"), str(nvme_img)])
            subprocess.check_call([sys.executable, str(REPO_ROOT / "tools" / "qemu" / "make-gpt-image.py"), str(sata_img)])
            shutil.copy2(ovmf_vars_tpl, ovmf_vars)
            if serial_log.exists():
                serial_log.unlink()

            has_drsh_build = drsh_autostart_in_cache(build_dir)
            drsh_expected = args.drsh_mode == "require" or (args.drsh_mode == "auto" and has_drsh_build)
            if args.drsh_mode != "skip" and drsh_port == 0:
                drsh_port = choose_free_port(args.drsh_host)

            sock_tempdir = tempfile.TemporaryDirectory(prefix="duetos-e2e-qmp-")
            qmp_sock_path = Path(sock_tempdir.name) / "qmp.sock"
            qmp_endpoint = f"unix:{qmp_sock_path}"
            accel = "q35,accel=kvm:tcg" if os.access("/dev/kvm", os.R_OK | os.W_OK) else "q35"
            netdev = f"user,id=net0,hostfwd=tcp:{args.drsh_host}:{drsh_port}-:4322" if drsh_port > 0 else "user,id=net0"
            cmd = [
                "qemu-system-x86_64",
                "-machine", accel, "-cpu", "max", "-smp", str(args.smp), "-m", "512M",
                "-display", "none", "-vga", "std",
                "-serial", f"file:{serial_log}",
                "-qmp", f"unix:{qmp_sock_path},server=on,wait=off",
                "-no-reboot", "-no-shutdown",
                "-drive", f"file={nvme_img},if=none,id=nvme0,format=raw",
                "-device", "nvme,serial=cafebabe,drive=nvme0",
                "-device", "ahci,id=ahci1",
                "-drive", f"file={sata_img},if=none,id=sata0,format=raw",
                "-device", "ide-hd,bus=ahci1.0,drive=sata0",
                # Omit usb-kbd/usb-mouse so QMP send-key and HMP mouse_move route
                # directly to i8042 PS/2 IRQ 1 & IRQ 12 (matching desktop-qmp-session.sh).
                "-netdev", netdev, "-device", "e1000e,netdev=net0,mac=52:54:00:12:34:56",
                "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf_code}",
                "-drive", f"if=pflash,format=raw,file={ovmf_vars}",
                "-cdrom", str(iso_path), "-boot", "d",
            ]
            qemu_proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        if not wait_for_serial_marker(serial_log, "bringup-complete", timeout=args.boot_timeout, proc=qemu_proc):
            raise RuntimeError(f"guest never emitted bringup-complete within {args.boot_timeout}s ({serial_log})")
        if drsh_expected:
            if not wait_for_serial_marker(serial_log, "listening on TCP port", timeout=30.0, proc=qemu_proc):
                raise RuntimeError("expected DRSH listener ('listening on TCP port'), but marker never appeared")
        if args.settle > 0:
            time.sleep(args.settle)

        qmp = QmpClient.connect(qmp_endpoint, timeout=15.0)
        qmp.pointer_pause_s = min(0.014, max(0.0, args.step_delay * 0.2))
        ux_head, idle_frame = run_ux_stages(qmp, serial_log, shots_dir, out_dir, step_delay=args.step_delay, keep_ppm=args.keep_ppm)
        stages.extend(ux_head)
        stages.extend(run_ux_window_stages(qmp, serial_log, shots_dir, out_dir, idle_frame, step_delay=args.step_delay, keep_ppm=args.keep_ppm))

        if args.drsh_mode != "skip":
            stages.append(
                run_drsh_and_purple_stage(
                    args.drsh_host, drsh_port, args.drsh_password, serial_log, shots_dir,
                    drsh_expected=drsh_expected, purple_live_shell=args.purple_live_shell,
                )
            )

        t_health = time.monotonic()
        health = analyze_serial_health(read_serial_text(serial_log))
        stages.append(StageResult(name="serial_health_gate", ok=health["ok"], duration_ms=round((time.monotonic() - t_health) * 1000, 1), details=health))

        if not args.connect_only and qmp is not None:
            try:
                qmp.execute("quit")
            except Exception:
                pass
    finally:
        if qmp is not None:
            qmp.close()
        if qemu_proc is not None and qemu_proc.poll() is None:
            qemu_proc.terminate()
            try:
                qemu_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                qemu_proc.kill()
                qemu_proc.wait(timeout=5)
        if sock_tempdir is not None:
            sock_tempdir.cleanup()

    overall_ok = bool(stages) and all(st.ok for st in stages)
    summary = {
        "schema_version": 1,
        "ok": overall_ok,
        "duration_s": round(time.monotonic() - suite_start, 3),
        "out_dir": str(out_dir),
        "serial_log": str(serial_log),
        "stage_count": len(stages),
        "stages_passed": sum(1 for st in stages if st.ok),
        "stages_failed": [st.name for st in stages if not st.ok],
        "stages": [asdict(st) for st in stages],
    }
    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary, (0 if overall_ok else 1)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        summary, rc = run_suite(args)
        for st in summary["stages"]:
            print(f"[{'PASS' if st['ok'] else 'FAIL'}] {st['name']} ({st['duration_ms']}ms)", flush=True)
        print(f"SUITE {'PASS' if summary['ok'] else 'FAIL'} stages={summary['stages_passed']}/{summary['stage_count']} out={summary['out_dir']}", flush=True)
        return rc
    except Exception as exc:
        print(f"SUITE ERROR: {exc}", file=sys.stderr, flush=True)
        return 2


if __name__ == "__main__":
    sys.exit(main())
