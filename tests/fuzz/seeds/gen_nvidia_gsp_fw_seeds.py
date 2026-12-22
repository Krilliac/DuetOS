#!/usr/bin/env python3
# DuetOS NVIDIA GSP firmware-image fuzz seed generator.
#
# WHAT  Emits synthetic GSP container images past the 4-byte
#       bin_magic gate (0x10de) + 4-byte bin_ver gate (1) +
#       header_offset == 24 gate. Three seeds:
#         - turing_ga100.bin: 76-byte inner descriptor +
#           ELF-magic-prefixed payload (TU10x / GA100 class).
#         - ga102_plus.bin:   84-byte inner descriptor +
#           ELF-magic-prefixed payload (GA102+ / Ada / etc.).
#         - non_elf.bin:      76-byte descriptor + payload
#           that does NOT start with ELF magic — exercises
#           the `payload_looks_elf == false` branch the
#           parser must accept as still-valid.
#       and for the parsers behind it:
#         - gsp_elf.bin / wrapped_elf.bin: ELF64 RISC-V image with
#           .fwimage and two .fwsignature_* sections, bare and
#           inside the container.
#         - hs_v2.bin / wrapped_hs_v2.bin: high-security header v2
#           at offset 0 and as the container's descriptor.
#
# WHY   The container layout is 4 nested length-prefix gates:
#       magic + version + header_offset + data_offset/size.
#       Random mutation can't hit the 0x10de magic in any
#       reasonable budget; seeded coverage gets the
#       descriptor-classification + payload-bounds walker
#       exercised on cycle 1.
#
# USAGE  python3 gen_nvidia_gsp_fw_seeds.py <out_dir>

import os
import struct
import sys


HEADER_BYTES = 24
DESC_BYTES_TURING = 76
DESC_BYTES_GA102 = 84
MAGIC = 0x10DE


def make_image(desc_bytes: int, payload: bytes) -> bytes:
    header_offset = HEADER_BYTES
    data_offset = header_offset + desc_bytes
    data_size = len(payload)
    # Total = header + descriptor + payload, rounded up to 256.
    total = data_offset + data_size
    total_padded = (total + 0xFF) & ~0xFF
    hdr = struct.pack("<IIIIII",
                      MAGIC,         # bin_magic
                      1,             # bin_ver
                      total_padded,  # bin_size
                      header_offset, # header_offset
                      data_offset,   # data_offset
                      data_size)     # data_size
    # Descriptor: opaque payload of `desc_bytes` zero bytes.
    desc = b"\x00" * desc_bytes
    blob = hdr + desc + payload
    # Pad up to the declared total_padded so the parser's
    # `data_offset + data_size <= blob_size` check passes
    # against the actual blob length.
    blob += b"\x00" * (total_padded - len(blob))
    return blob


def gsp_elf() -> bytes:
    names = b"\x00.shstrtab\x00.fwimage\x00.fwsignature_gb20x\x00.fwsignature_ad10x\x00"
    parts = [(b"", 0), (names, 3), (b"\x30" * 64, 1), (b"\xc0" * 32, 1), (b"\xd0" * 32, 1)]
    labels = [b"", b".shstrtab", b".fwimage", b".fwsignature_gb20x", b".fwsignature_ad10x"]
    body, table = b"", b""
    for (data, kind), label in zip(parts, labels):
        name_at = names.index(label + b"\x00")
        table += struct.pack("<IIQQQQIIQQ", name_at, kind, 0, 0, 64 + len(body), len(data), 0, 0, 1, 0)
        body += data
    ident = b"\x7fELF\x02\x01\x01".ljust(16, b"\x00")
    ehdr = ident + struct.pack("<HHIQQQIHHHHHH", 1, 243, 1, 0, 0, 64 + len(body), 0, 64, 0, 0, 64, len(parts), 1)
    return ehdr + body + table


def hs_header(base: int) -> bytes:
    """nvfw_hs_header_v2 whose spans lie in the 96 bytes from `base` on."""
    return struct.pack("<9I", base, 16, base + 16, 32, base + 48, base + 56, base + 64, 32, 2)


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "corpus/nvidia_gsp_fw"
    os.makedirs(out, exist_ok=True)

    # ELF-magic-prefixed payload — what real GSP images carry.
    elf_payload = b"\x7fELF" + b"\x02\x01\x01\x00" + b"\x00" * 200

    # Turing / GA100 (76-byte descriptor).
    open(os.path.join(out, "turing_ga100.bin"), "wb").write(
        make_image(DESC_BYTES_TURING, elf_payload))

    # GA102+ / Ada / Hopper / Blackwell (84-byte descriptor).
    open(os.path.join(out, "ga102_plus.bin"), "wb").write(
        make_image(DESC_BYTES_GA102, elf_payload))

    # Non-ELF payload — exercises payload_looks_elf == false branch.
    non_elf = b"COMPRESSED" + b"\x00" * 200
    open(os.path.join(out, "non_elf.bin"), "wb").write(
        make_image(DESC_BYTES_TURING, non_elf))

    # The inner ELF, bare and inside a container.
    open(os.path.join(out, "gsp_elf.bin"), "wb").write(gsp_elf())
    open(os.path.join(out, "wrapped_elf.bin"), "wb").write(
        make_image(DESC_BYTES_GA102, gsp_elf()))

    # High-security header v2, bare and in the descriptor's place.
    open(os.path.join(out, "hs_v2.bin"), "wb").write(hs_header(36) + bytes(range(96)))
    image = bytearray(make_image(DESC_BYTES_GA102, elf_payload))
    image[HEADER_BYTES:HEADER_BYTES + 36] = hs_header(HEADER_BYTES + DESC_BYTES_GA102)
    open(os.path.join(out, "wrapped_hs_v2.bin"), "wb").write(image)

    print(f"seeded {out}: {len(os.listdir(out))} files")


if __name__ == "__main__":
    main()
