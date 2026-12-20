#!/usr/bin/env python3
"""DuetOS DUPK v1 signed-update bundle builder: thin CLI over make_dupk_lib.py.

See make_dupk_lib.py for usage. Examples:
  make-dupk.py pubkey <seed-file|dev> <keyid16hex> [update|package]
  make-dupk.py build (--seed-file <file> | --dev) --key-id <16hex> --epoch N \
               [--kernel duetos-kernel.elf] [--efi BOOTX64.EFI] -o out.dupk
"""
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import make_dupk_lib  # noqa: E402

if __name__ == "__main__":
    make_dupk_lib.main()
