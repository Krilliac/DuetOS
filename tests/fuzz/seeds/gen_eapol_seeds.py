#!/usr/bin/env python3
"""DuetOS EAPOL-Key fuzz seed generator.

Emits valid IEEE 802.1X / 802.11i EAPOL-Key frames (M1 without key data,
M2 with RSN IE key data + HMAC-SHA1 MIC, M3 with encrypted KDE + MIC) so
fuzz_eapol starts past the 99-byte minimum length, packet-type, body-length,
and MIC-verification gates.

USAGE: python3 gen_eapol_seeds.py <out_dir>
"""

import hashlib
import hmac
import os
import struct
import sys

TEST_KCK = bytes(range(0xA0, 0xB0))


def build_eapol_key(key_info: int, key_data: bytes = b"", patch_mic: bool = False) -> bytes:
    body = bytearray()
    body.append(2)                                  # descriptor_type = RSN (2)
    body += struct.pack(">HH", key_info, 16)        # key_info, key_length (CCMP-128)
    body += bytes([0, 0, 0, 0, 0, 0, 0, 1])         # replay_counter
    body += bytes(range(0x10, 0x30))                # key_nonce (32B)
    body += bytes(16)                               # key_iv (16B)
    body += bytes(8)                                # key_rsc (8B)
    body += bytes(8)                                # reserved (8B)
    mic_off = 4 + len(body)
    body += bytes(16)                               # key_mic (16B, zero before HMAC)
    body += struct.pack(">H", len(key_data))        # key_data_len
    body += key_data

    frame = bytearray(struct.pack(">BBH", 2, 3, len(body))) + body
    if patch_mic:
        digest = hmac.new(TEST_KCK, bytes(frame), hashlib.sha1).digest()[:16]
        frame[mic_off : mic_off + 16] = digest
    return bytes(frame)


def main() -> None:
    out = sys.argv[1] if len(sys.argv) > 1 else "corpus/eapol"
    os.makedirs(out, exist_ok=True)
    rsn_ie = bytes([
        0x30, 0x14, 0x01, 0x00,
        0x00, 0x0F, 0xAC, 0x04,
        0x01, 0x00, 0x00, 0x0F, 0xAC, 0x04,
        0x01, 0x00, 0x00, 0x0F, 0xAC, 0x02,
        0x00, 0x00,
    ])
    seeds = {
        "m1_basic.bin": build_eapol_key(0x008A, b"", patch_mic=False),
        "m2_mic_rsn.bin": build_eapol_key(0x010A, rsn_ie, patch_mic=True),
        "m3_mic_enc.bin": build_eapol_key(0x13CA, rsn_ie + bytes(16), patch_mic=True),
        "m4_mic_empty.bin": build_eapol_key(0x030A, b"", patch_mic=True),
    }
    for name, data in seeds.items():
        with open(os.path.join(out, name), "wb") as fh:
            fh.write(data)
    print(f"seeded {out}: {len(os.listdir(out))} files")


if __name__ == "__main__":
    main()
