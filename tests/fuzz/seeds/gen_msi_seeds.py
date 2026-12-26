#!/usr/bin/env python3
"""Seeds for fuzz_msi: the fixture packages (first byte 0 = package path) and
their cabinets (first byte 1 = cabinet path). Most cabinets carry no checksums:
with them, almost every mutation would stop at the checksum instead of reaching
the decoder."""

import importlib.util
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_SPEC = importlib.util.spec_from_file_location(
    "msi_fixture", os.path.join(_HERE, "..", "..", "..", "tools", "build", "make-msi-fixture.py")
)
fixture = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(fixture)


def main():
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    seeds = {"pkg_" + v: b"\x00" + fixture.package(v) for v in ("good", "nochecksum", "custom", "link_full")}
    files = [("HelloFile", fixture.HELLO), ("BigFile", fixture.BIG)]
    seeds["cab_mszip"] = b"\x01" + fixture.cabinet(files, 1, checksums=False)
    seeds["cab_stored"] = b"\x01" + fixture.cabinet(files, 0, checksums=False)
    seeds["cab_checksum"] = b"\x01" + fixture.cabinet(files, 1)
    for name, blob in seeds.items():
        with open(os.path.join(out, name), "wb") as handle:
            handle.write(blob)


if __name__ == "__main__":
    main()
