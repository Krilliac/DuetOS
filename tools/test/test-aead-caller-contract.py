#!/usr/bin/env python3
"""Contract: every security AEAD seal result is checked; persistence KEKs are wiped non-elidably."""
import argparse
import pathlib
import re
import sys


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo-root", default=str(pathlib.Path(__file__).resolve().parents[2]))
    root = pathlib.Path(ap.parse_args().repo_root)
    errors = []
    for path in sorted((root / "kernel").rglob("*.cpp")):
        if path.name == "chacha20_poly1305.cpp":
            continue
        text = path.read_text(errors="replace")
        for m in re.finditer(r"\bChaCha20Poly1305Encrypt\s*\(", text):
            before = re.sub(r"(?:\w+::)+$", "", text[max(0, m.start() - 48):m.start()].rstrip()).rstrip()
            if not (before.endswith("if (!") or before.endswith("=") or before.endswith("return")):
                line = text.count("\n", 0, m.start()) + 1
                errors.append(f"{path.relative_to(root).as_posix()}:{line}: unchecked ChaCha20Poly1305Encrypt result")
    pers = (root / "kernel/security/persistence.cpp").read_text()
    if pers.count("ScopeWipe wipe_kek") < 2:
        errors.append("persistence.cpp: both KEK buffers must be wiped via crypto::ScopeWipe")
    if re.search(r"kek\[i\]\s*=\s*0", pers):
        errors.append("persistence.cpp: elidable plain-loop KEK wipe survives")
    for e in errors:
        print("FAIL:", e)
    if errors:
        return 1
    print("[aead-caller-contract] PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
