#!/usr/bin/env python3
"""Contract: microphone capture uses dedicated kCapAudioCapture, not kCapInput."""
import argparse
import pathlib
import re
import sys


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo-root", default=str(pathlib.Path(__file__).resolve().parents[2]))
    root = pathlib.Path(ap.parse_args().repo_root)
    fails = []

    proc_h = (root / "kernel/proc/process.h").read_text(encoding="utf-8", errors="replace")
    if not re.search(r"\bkCapAudioCapture\s*=\s*14\b", proc_h):
        fails.append("kernel/proc/process.h: missing kCapAudioCapture = 14")

    audio_cpp = (root / "kernel/syscall/audio_syscall.cpp").read_text(encoding="utf-8", errors="replace")
    if "CallerMayCaptureAudio" not in audio_cpp:
        fails.append("kernel/syscall/audio_syscall.cpp: missing CallerMayCaptureAudio")
    m = re.search(r"bool\s+CallerMayCaptureAudio\s*\([^)]*\)\s*\{([^}]*)\}", audio_cpp)
    if not m:
        fails.append("kernel/syscall/audio_syscall.cpp: cannot find CallerMayCaptureAudio body")
    else:
        body = m.group(1)
        if "kCapAudioCapture" not in body or "kCapInput" in body:
            fails.append("kernel/syscall/audio_syscall.cpp: CallerMayCaptureAudio must check kCapAudioCapture, not kCapInput")
    if "GAP: microphone shares kCapInput" in audio_cpp or "GAP: microphone shares kCapInput" in proc_h:
        fails.append("stale GAP: microphone shares kCapInput marker survives")

    fronts = ("kernel/syscall/", "kernel/subsystems/linux/", "kernel/subsystems/win32/", "kernel/shell/")
    for p in sorted((root / "kernel").rglob("*.cpp")):
        rel = p.relative_to(root).as_posix()
        if not rel.startswith(fronts):
            continue
        text = p.read_text(encoding="utf-8", errors="replace")
        if re.search(r"\b(CaptureStart|ReadCapturePcmS16Stereo)\(", text) and "kCapAudioCapture" not in text:
            fails.append(f"{rel}: reads the capture ring without a kCapAudioCapture gate")

    rbac_text = "".join(
        (root / r).read_text(encoding="utf-8", errors="replace")
        for r in ("kernel/security/rbac.cpp", "kernel/security/rbac_persist.cpp", "kernel/security/rbac_internal.h")
        if (root / r).exists()
    )
    if "kCapAudioCapture" in rbac_text:
        fails.append("rbac: no built-in role may be granted kCapAudioCapture by name")

    srcs = list((root / "kernel").rglob("*.cpp")) + list((root / "kernel").rglob("*.h"))
    if not any('"AudioCapture"' in p.read_text(encoding="utf-8", errors="replace") for p in srcs):
        fails.append('kernel: cap-name table lacks "AudioCapture"')

    abi_text = (root / "abi/native_syscalls.json").read_text(encoding="utf-8", errors="replace")
    if "SYS_AUDIO_READ" in abi_text and "kCapAudioCapture" not in abi_text:
        fails.append("abi/native_syscalls.json: audio capture docs still lack kCapAudioCapture")

    for f in fails:
        print("FAIL:", f)
    if fails:
        return 1
    print("[audio-capture-cap-contract] PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
