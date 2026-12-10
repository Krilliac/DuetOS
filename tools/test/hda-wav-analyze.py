#!/usr/bin/env python3
"""Analyse a QEMU `-audiodev wav` capture for a test tone.

Used by tools/test/qemu-hda-audible-smoke.sh to prove that the DuetOS HDA
driver produced audible output: the capture must contain at least
--min-tone-sec seconds of windows whose dominant frequency is within
--tol-pct of --freq, the energy-weighted dominant frequency over every
active window must be that same tone, and the tone windows must be louder
than --min-rms-dbfs.

Standard library only (no numpy). Tolerates a WAV header whose RIFF/data
sizes were never finalised (QEMU killed before wav_fini): the data chunk
then runs to end of file.

Exit status: 0 PASS, 1 FAIL (analysis ran, criteria not met), 2 unusable
input (missing/short/unsupported file).
"""

import argparse
import cmath
import math
import struct
import sys


def read_wav(path):
    with open(path, "rb") as f:
        blob = f.read()
    if len(blob) < 12 or blob[0:4] != b"RIFF" or blob[8:12] != b"WAVE":
        raise ValueError("not a RIFF/WAVE file")
    pos = 12
    fmt = None
    data = None
    while pos + 8 <= len(blob):
        cid = blob[pos:pos + 4]
        size = struct.unpack_from("<I", blob, pos + 4)[0]
        body = pos + 8
        if cid == b"fmt ":
            if size < 16:
                raise ValueError("fmt chunk too short")
            tag, ch, rate, _brate, _align, bits = struct.unpack_from("<HHIIHH", blob, body)
            fmt = (tag, ch, rate, bits)
        elif cid == b"data":
            end = body + size
            if size == 0 or size == 0xFFFFFFFF or end > len(blob):
                end = len(blob)  # header never finalised: data runs to EOF
            data = blob[body:end]
            break
        pos = body + size + (size & 1)
    if fmt is None or data is None:
        raise ValueError("missing fmt or data chunk")
    tag, ch, rate, bits = fmt
    if tag not in (1, 0xFFFE) or bits != 16 or ch < 1 or rate <= 0:
        raise ValueError("unsupported format tag=%d ch=%d bits=%d" % (tag, ch, bits))
    frame = 2 * ch
    n = len(data) // frame
    samples = struct.unpack_from("<%dh" % (n * ch), data, 0)
    mono = [0.0] * n
    inv = 1.0 / (32768.0 * ch)
    for i in range(n):
        acc = 0
        base = i * ch
        for c in range(ch):
            acc += samples[base + c]
        mono[i] = acc * inv
    return rate, ch, mono


def fft(x):
    """Iterative radix-2 FFT of a complex list whose length is a power of 2."""
    n = len(x)
    a = list(x)
    j = 0
    for i in range(1, n):
        bit = n >> 1
        while j & bit:
            j ^= bit
            bit >>= 1
        j |= bit
        if i < j:
            a[i], a[j] = a[j], a[i]
    size = 2
    while size <= n:
        half = size >> 1
        step = cmath.exp(-2j * math.pi / size)
        for start in range(0, n, size):
            w = 1 + 0j
            for k in range(start, start + half):
                t = w * a[k + half]
                a[k + half] = a[k] - t
                a[k] = a[k] + t
                w *= step
        size <<= 1
    return a


def peak_freq(power, rate, n):
    """Dominant frequency from a power spectrum, parabolic interpolation on
    log magnitude around the peak bin (DC excluded)."""
    k = max(range(1, len(power)), key=lambda i: power[i])
    if 1 <= k < len(power) - 1:
        a = math.log(power[k - 1] + 1e-30)
        b = math.log(power[k] + 1e-30)
        c = math.log(power[k + 1] + 1e-30)
        den = a - 2 * b + c
        delta = 0.5 * (a - c) / den if den != 0 else 0.0
    else:
        delta = 0.0
    return (k + delta) * rate / n


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("wav")
    ap.add_argument("--freq", type=float, default=1000.0)
    ap.add_argument("--tol-pct", type=float, default=2.0)
    ap.add_argument("--min-rms-dbfs", type=float, default=-30.0)
    ap.add_argument("--min-tone-sec", type=float, default=0.8)
    ap.add_argument("--window", type=int, default=4096)
    args = ap.parse_args()

    try:
        rate, ch, mono = read_wav(args.wav)
    except (OSError, ValueError, struct.error) as e:
        print("hda-wav-analyze: UNUSABLE %s: %s" % (args.wav, e))
        return 2
    n = args.window
    if n & (n - 1) or n < 256:
        print("hda-wav-analyze: --window must be a power of two >= 256")
        return 2
    if len(mono) < n:
        print("hda-wav-analyze: UNUSABLE capture too short (%d frames)" % len(mono))
        return 2

    hann = [0.5 - 0.5 * math.cos(2 * math.pi * i / (n - 1)) for i in range(n)]
    tol = args.freq * args.tol_pct / 100.0
    total_power = [0.0] * (n // 2)
    active = 0
    tone_windows = []
    tone_rms = []
    tone_ranges = []
    max_rms_db = -200.0
    for w in range(len(mono) // n):
        seg = mono[w * n:(w + 1) * n]
        rms = math.sqrt(sum(s * s for s in seg) / n)
        rms_db = 20 * math.log10(rms) if rms > 0 else -200.0
        max_rms_db = max(max_rms_db, rms_db)
        if rms_db < args.min_rms_dbfs:
            continue
        active += 1
        spec = fft([seg[i] * hann[i] for i in range(n)])
        power = [abs(spec[i]) ** 2 for i in range(n // 2)]
        for i in range(n // 2):
            total_power[i] += power[i]
        f = peak_freq(power, rate, n)
        if abs(f - args.freq) <= tol:
            tone_windows.append(f)
            tone_rms.append(rms_db)
            tone_ranges.append((w * n, (w + 1) * n))

    dur = len(mono) / rate
    if active == 0:
        print("hda-wav-analyze: FAIL rate=%d ch=%d duration=%.3fs: no window above %.1f dBFS (max %.1f dBFS) - "
              "capture is silent" % (rate, ch, dur, args.min_rms_dbfs, max_rms_db))
        return 1

    dominant = peak_freq(total_power, rate, n)
    tone_sec = len(tone_windows) * n / rate
    median_rms = sorted(tone_rms)[len(tone_rms) // 2] if tone_rms else -200.0

    # Zero-crossing cross-check over the full-level tone windows (windows
    # within 1 dB of the median, so partially-filled edge windows do not skew
    # the count).
    rising = 0
    span = 0
    for (lo, hi), r in zip(tone_ranges, tone_rms):
        if r < median_rms - 1.0:
            continue
        for i in range(lo + 1, hi):
            if mono[i - 1] < 0.0 <= mono[i]:
                rising += 1
        span += hi - lo
    zc_freq = rising * rate / span if span else 0.0

    ok_dom = abs(dominant - args.freq) <= tol
    ok_len = tone_sec >= args.min_tone_sec
    ok_rms = median_rms >= args.min_rms_dbfs
    verdict = "PASS" if (ok_dom and ok_len and ok_rms) else "FAIL"
    print("hda-wav-analyze: %s rate=%d ch=%d duration=%.3fs active_windows=%d dominant_hz=%.2f "
          "tone_windows=%d tone_sec=%.3f tone_median_rms_dbfs=%.2f zero_cross_hz=%.2f "
          "target=%.1f+/-%.1fHz rms_floor=%.1fdBFS min_tone_sec=%.2f"
          % (verdict, rate, ch, dur, active, dominant, len(tone_windows), tone_sec, median_rms, zc_freq,
             args.freq, tol, args.min_rms_dbfs, args.min_tone_sec))
    if not ok_dom:
        print("hda-wav-analyze:   dominant frequency %.2f Hz outside %.1f +/- %.1f Hz" % (dominant, args.freq, tol))
    if not ok_len:
        print("hda-wav-analyze:   only %.3fs of tone (need %.2fs)" % (tone_sec, args.min_tone_sec))
    if not ok_rms:
        print("hda-wav-analyze:   tone RMS %.2f dBFS below floor %.1f" % (median_rms, args.min_rms_dbfs))
    return 0 if verdict == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
