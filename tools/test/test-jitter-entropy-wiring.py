#!/usr/bin/env python3
"""Contract: TSC-jitter entropy collector ordering, L2 buffer, and RandomMix gate."""
import argparse
import pathlib
import re
import sys


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo-root", default=str(pathlib.Path(__file__).resolve().parents[2]))
    root = pathlib.Path(ap.parse_args().repo_root)
    fails = []

    jitter_path = root / "kernel/util/random_jitter.cpp"
    if not jitter_path.is_file():
        print("FAIL: kernel/util/random_jitter.cpp missing")
        return 1
    jsrc = jitter_path.read_text(encoding="utf-8", errors="replace")

    m_mem = re.search(r"kJitterMemBytes\s*=\s*(\d+)u?\s*\*\s*1024u?", jsrc)
    if not m_mem or int(m_mem.group(1)) < 64:
        fails.append("random_jitter.cpp: kJitterMemBytes must be >= 64 KiB (past L1D)")
    if "kJitterStartupSamples = 1024" not in jsrc:
        fails.append("random_jitter.cpp: missing SP 800-90B 1024-sample start-up minimum")

    mix_pos = jsrc.find("RandomMix(")
    health_pos = jsrc.find("if (!health_ok)")
    count_pos = jsrc.find("if (healthy < kRandomJitterRequiredSamples)")
    if mix_pos < 0 or health_pos < 0 or count_pos < 0 or not (health_pos < count_pos < mix_pos):
        fails.append("random_jitter.cpp: RandomMix must follow both !health_ok and healthy-count refusal gates")

    boot_src = (root / "kernel/core/boot_bringup.cpp").read_text(encoding="utf-8", errors="replace")
    dev_pos = boot_src.find("void BootBringupDevices(")
    dev_body = boot_src[dev_pos:]
    v_pos = dev_body.find("duetos::drivers::virtio::VirtioInit();")
    j_pos = dev_body.find("RandomCollectJitter();")
    f_pos = dev_body.find("PersistenceFlushDeferredSeals();")
    if v_pos < 0 or j_pos < 0 or f_pos < 0 or not (v_pos < j_pos < f_pos):
        fails.append("boot_bringup.cpp: RandomCollectJitter must run after VirtioInit and before PersistenceFlushDeferredSeals")

    rand_h = (root / "kernel/util/random.h").read_text(encoding="utf-8", errors="replace")
    if "RandomCollectJitter" not in rand_h:
        fails.append("random.h: missing RandomCollectJitter declaration")
    if "no jitter-entropy collector" in rand_h:
        fails.append("random.h: stale no-jitter-entropy GAP survives")

    rand_cpp = (root / "kernel/util/random.cpp").read_text(encoding="utf-8", errors="replace")
    if "pool seeded from hardware RNG" in rand_cpp:
        fails.append("random.cpp: stale hardware-only seeded log line survives")

    for f in fails:
        print("FAIL:", f)
    if fails:
        return 1
    print("[jitter-entropy-wiring] PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
