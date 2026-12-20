#!/usr/bin/env python3
"""Sign a DuetOS package index with Ed25519: thin CLI over sign_pkg_index_lib.py (see its usage)."""
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import sign_pkg_index_lib  # noqa: E402

if __name__ == "__main__":
    sign_pkg_index_lib.main()
