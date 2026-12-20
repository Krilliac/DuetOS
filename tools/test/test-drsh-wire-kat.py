#!/usr/bin/env python3
"""Known-answer contract test: tools/security/drsh_wire.py vs the kernel DRSH v2 derivation.

The vectors use the fixed PMK and nonces of tests/host/test_drsh_frame.cpp
(pmk = 1..10 zero padded to 32 bytes, nonce_s = 11 22 33 44 zero padded to 16,
nonce_c = 55 66 77 88 zero padded to 16) and the construction documented in
kernel/net/drsh/drsh.h (DeriveSessionKeys / ComputeFrameMac). If the kernel
wire format changes and this client does not follow, this test fails.
"""

from __future__ import annotations

import socket
import struct
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "security"))

import drsh_wire as w  # noqa: E402

PMK = bytes([1, 2, 3, 4, 5, 6, 7, 8, 9, 10]) + bytes(22)
NS = bytes([0x11, 0x22, 0x33, 0x44]) + bytes(12)
NC = bytes([0x55, 0x66, 0x77, 0x88]) + bytes(12)

ENC = "8a9f2a95de12881c60b59d3f505bd75f"
MAC_S2C = "cc82e7f81eb1a3bb29a46dd810df21fa1c107b94f95971de54b63599c1d25fdc"
MAC_C2S = "a66b88abad642793df79a56b38d5a0854994a74827e76fd044fa3313b1cbaaf9"
CTR_S2C = "90af5ef382c9a61dbe9d0b9527b832df"
CTR_C2S = "38fa75978179b21dd3688b7c09a316c5"
FRAME_MAC_S_SEQ5 = "1e5ef9d752897ee847e8cffbdcc57df9"


class DrshWireKnownAnswerTests(unittest.TestCase):
    def test_version_matches_kernel(self) -> None:
        header = (ROOT / "kernel" / "net" / "drsh" / "drsh.h").read_text()
        self.assertIn("kDrshVersion = 0x0002", header)
        self.assertEqual(w.DRSH_VERSION, 0x0002)

    def test_session_key_derivation(self) -> None:
        enc, mac_s2c, mac_c2s, ctr_s2c, ctr_c2s = w.derive_session_keys(PMK, NS, NC)
        self.assertEqual(enc.hex(), ENC)
        self.assertEqual(mac_s2c.hex(), MAC_S2C)
        self.assertEqual(mac_c2s.hex(), MAC_C2S)
        self.assertEqual(ctr_s2c.hex(), CTR_S2C)
        self.assertEqual(ctr_c2s.hex(), CTR_C2S)
        self.assertNotEqual(mac_s2c, mac_c2s)

    def test_frame_mac_binds_direction_and_sequence(self) -> None:
        key = bytes.fromhex(MAC_S2C)
        header = struct.pack(">BBH", w.FRAME_CHANNEL_DATA, 1, 3)
        ct = b"\xaa\xbb\xcc"
        mac = w.compute_frame_mac(key, w.DIR_S2C, 5, header, ct)
        self.assertEqual(mac.hex(), FRAME_MAC_S_SEQ5)
        self.assertNotEqual(mac, w.compute_frame_mac(key, w.DIR_C2S, 5, header, ct))
        self.assertNotEqual(mac, w.compute_frame_mac(key, w.DIR_S2C, 6, header, ct))

    def test_session_roundtrip_against_kernel_style_peer(self) -> None:
        enc, mac_s2c, mac_c2s, ctr_s2c, ctr_c2s = w.derive_session_keys(PMK, NS, NC)
        client_sock, server_sock = socket.socketpair()
        try:
            session = w.DrshSession(client_sock, enc, mac_c2s, mac_s2c, ctr_s2c, ctr_c2s, tx_seq=0, rx_seq=1)
            # Client frame: seq 0, 'C', c2s key.
            session.send_authenticated(w.FRAME_PING, w.CH_CONTROL, b"")
            frame_type, channel, ct, mac, header = w.recv_frame(server_sock)
            self.assertEqual(w.compute_frame_mac(mac_c2s, w.DIR_C2S, 0, header, ct), mac)
            self.assertEqual(session.tx_seq, 1)
            # Server frame at seq 1 ('S', s2c key) is accepted and advances rx_seq.
            hdr = struct.pack(">BBH", w.FRAME_PONG, w.CH_CONTROL, 0)
            server_sock.sendall(hdr + w.compute_frame_mac(mac_s2c, w.DIR_S2C, 1, hdr, b""))
            self.assertEqual(session.recv_authenticated(), (w.FRAME_PONG, w.CH_CONTROL, b""))
            self.assertEqual(session.rx_seq, 2)
            # Replay of the same frame (stale seq) is rejected.
            server_sock.sendall(hdr + w.compute_frame_mac(mac_s2c, w.DIR_S2C, 1, hdr, b""))
            with self.assertRaises(w.DrshProtocolError):
                session.recv_authenticated()
        finally:
            server_sock.close()
            client_sock.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
