"""DuetOS DUPK v1 signed-update bundle builder library (layout: kernel/fs/updater.h).

Usage:
  make-dupk.py pubkey <seed-file|dev> <keyid16hex> [domain]
      print the DUETOS_RELEASE_KEYS_FILE line for a signing seed (domain: update|package)
  make-dupk.py build (--seed-file <file> | --dev) --key-id <16hex> --epoch N \
               [--kernel duetos-kernel.elf] [--efi BOOTX64.EFI] -o out.dupk

--dev signs with the public DEV key that lab builds (DUETOS_LAB_BUILD=ON) trust; it
is for tests and local lab boots only. The seed file holds the 32-byte Ed25519 secret as 64 hex characters. Generate
it OUTSIDE the repository with tools/release/gen-signing-key.sh and keep
release seeds offline. Never commit a seed.
"""
import argparse
import hashlib
import pathlib
import struct
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import ed25519_ref  # noqa: E402

HEADER = 160
PAYLOAD_DOMAIN = b"DUETOS-DUPK-PAYLOAD-V1\0"
SIGN_DOMAIN = b"DUETOS-DUPK-SIG-V1\0"
MAX_BUNDLE = 64 * 1024 * 1024


# DEV key (lab builds only; see dev-release-keys.txt). The seed is derived from
# a published phrase: it is NOT a secret, and no release build ever trusts it.
DEV_SEED = hashlib.sha256(b"DUETOS-DEV-SIGNING-KEY-NOT-FOR-RELEASE-v1").digest()


def read_seed(path):
    text = pathlib.Path(path).read_text().strip()
    if len(text) != 64:
        sys.exit("seed file must hold 64 hex characters")
    return bytes.fromhex(text)


def build(seed, key_id, epoch, kernel, efi):
    flags = (1 if kernel else 0) | (2 if efi else 0)
    if flags == 0:
        sys.exit("need --kernel and/or --efi")
    koff = HEADER if kernel else 0
    eoff = (HEADER + len(kernel)) if efi else 0
    h = hashlib.sha256()
    h.update(PAYLOAD_DOMAIN)
    h.update(struct.pack("<Q", len(kernel)) + kernel)
    h.update(struct.pack("<Q", len(efi)) + efi)
    head = b"DUPK" + struct.pack("<IQII", 1, epoch, flags, 0)
    head += struct.pack("<QQQQ", koff, len(kernel), eoff, len(efi))
    head += h.digest() + key_id
    assert len(head) == 96
    sig = ed25519_ref.sign(seed, SIGN_DOMAIN + head)
    out = head + sig + kernel + efi
    if len(out) > MAX_BUNDLE:
        sys.exit("bundle exceeds the 64 MiB cap")
    return out


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    pk = sub.add_parser("pubkey")
    pk.add_argument("seed_file")
    pk.add_argument("key_id")
    pk.add_argument("domain", nargs="?", default="update", choices=["update", "package"])
    b = sub.add_parser("build")
    b.add_argument("--seed-file")
    b.add_argument("--dev", action="store_true")
    b.add_argument("--key-id", required=True)
    b.add_argument("--epoch", type=int, required=True)
    b.add_argument("--kernel")
    b.add_argument("--efi")
    b.add_argument("-o", "--output", required=True)
    a = ap.parse_args()
    if a.cmd == "pubkey":
        if len(a.key_id) != 16:
            sys.exit("key id must be 16 hex characters")
        seed = DEV_SEED if a.seed_file == "dev" else read_seed(a.seed_file)
        print(f"{a.domain} {a.key_id.lower()} {ed25519_ref.pubkey(seed).hex()}")
        return
    if len(a.key_id) != 16:
        sys.exit("key id must be 16 hex characters")
    if a.dev == bool(a.seed_file):
        sys.exit("give exactly one of --seed-file or --dev")
    seed = DEV_SEED if a.dev else read_seed(a.seed_file)
    kernel = pathlib.Path(a.kernel).read_bytes() if a.kernel else b""
    efi = pathlib.Path(a.efi).read_bytes() if a.efi else b""
    pathlib.Path(a.output).write_bytes(build(seed, bytes.fromhex(a.key_id), a.epoch, kernel, efi))


if __name__ == "__main__":
    main()
