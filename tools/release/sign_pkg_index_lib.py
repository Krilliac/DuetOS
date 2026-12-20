"""Sign a DuetOS package index (kernel/fs/pkg_index.h) with Ed25519.

Usage:
  sign-pkg-index.py (--seed-file <file> | --dev) --key-id <16hex> <index-file> -o <sig-file>
The signature (64 raw bytes) covers "DUETOS-PKGIDX-SIG-V1\\0" || SHA-256(index), the exact
message kernel/fs/pkg_index_sig.cpp verifies. Seeds come from gen-signing-key.sh (outside the
repo); --dev uses the public DEV key that lab builds trust.
"""
import argparse
import hashlib
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import ed25519_ref  # noqa: E402
import make_dupk_lib  # noqa: E402

DOMAIN = b"DUETOS-PKGIDX-SIG-V1\0"


def sign_index(seed, index):
    return ed25519_ref.sign(seed, DOMAIN + hashlib.sha256(index).digest())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed-file")
    ap.add_argument("--dev", action="store_true")
    ap.add_argument("--key-id", required=True)
    ap.add_argument("index")
    ap.add_argument("-o", "--output", required=True)
    a = ap.parse_args()
    if a.dev == bool(a.seed_file) or len(a.key_id) != 16:
        sys.exit("give exactly one of --seed-file / --dev, and a 16-hex --key-id")
    seed = make_dupk_lib.DEV_SEED if a.dev else make_dupk_lib.read_seed(a.seed_file)
    pathlib.Path(a.output).write_bytes(sign_index(seed, pathlib.Path(a.index).read_bytes()))


if __name__ == "__main__":
    main()
