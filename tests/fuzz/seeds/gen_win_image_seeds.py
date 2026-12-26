#!/usr/bin/env python3
# DuetOS seed generator for fuzz_win_image: the PNG and BMP files of
# tests/host/gen_gwd_image_fixtures.py, which reach every colour type, filter
# and DEFLATE block kind the decoder has code for.
#
# USAGE  python3 gen_win_image_seeds.py <out_dir>

import os
import sys

from _seeds import out_dir, write

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "host"))

from gen_gwd_image_fixtures import fixtures  # noqa: E402


def main():
    out = out_dir("win_image")
    for name, data in fixtures().items():
        write(out, name, data)
    print(f"seeded {out}: {len(os.listdir(out))} files")


if __name__ == "__main__":
    main()
