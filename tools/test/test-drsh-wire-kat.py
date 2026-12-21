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
        self.assertIn("kDrshVersion = 0x0003", header)
        self.assertEqual(w.DRSH_VERSION, 0x0003)
        self.assertIn("kDrshPbkdfIters = 100000", header)
        self.assertEqual(w.DRSH_PBKDF_ITERS, 100000)

    def test_spake2p_drsh_v3_vector_matches_cpp(self) -> None:
        salt = bytes(range(0x10, 0x20))
        ns = bytes(range(0xA0, 0xB0))
        nc = bytes(range(0xB0, 0xC0))
        w0, w1 = w.spake2p_derive_w0_w1(b"correct horse", salt, 2)
        self.assertEqual(w0.to_bytes(32, "big").hex(), "35e6321d35af52c29ea5a5cb6f86e1ca12a19486aeee2875d84c6052039ae96d")
        self.assertEqual(w1.to_bytes(32, "big").hex(), "a0e535fcf12f33a2bf209e729134c5eefd4aa8c41e3e1467b1c3e36c23d461f9")
        x = int.from_bytes(b"\x11" * 32, "big")
        share_p = w.spake2p_compute_share_p(x, w0)
        share_v = bytes.fromhex(
            "048c73dedc07aeb6dd3583242ce7019bec25bd0de367aa521aa524582a1a6983"
            "2cd8a60f47b58859d6352b9826c8801e8a06d2a45c36fe56094e0a581b42b24b97"
        )
        self.assertEqual(
            share_p.hex(),
            "04e8591e7a80f1aa8f2ec1f8b8959bd15f9a51833316e8988025e31bc4211e2b"
            "5209f9ab994a40ae6630bda3607830e38d3e837b9331be7a9c4541d6268a5e0664",
        )
        k_shared, confirm_p, confirm_v = w.spake2p_prover_keys(
            x, w0, w1, share_p, share_v, w._SPAKE2P_CTX_PREFIX + ns + nc
        )
        self.assertEqual(k_shared.hex(), "ed37ba189067c039d67c3d4fb40e0733ed43fe142fd681111b17e41ee80801b5")
        self.assertEqual(confirm_p.hex(), "8588804006c855ce1e0dde3662423a3abf818e9e74f046a47a0f4551bce55f09")
        self.assertEqual(confirm_v.hex(), "ee7c6c442141dc61f4562ab576b193bf87a1f018a7487edd24ad4c3012bddc5a")

    def test_client_rejects_kdf_downgrade(self) -> None:
        client_sock, server_sock = socket.socketpair()
        try:
            def fake_server() -> None:
                _t, _c, _p, _m, _h = w.recv_frame(server_sock)
                hello_s = struct.pack(">IH", w.DRSH_MAGIC, w.DRSH_VERSION) + (b"\x01" * 16)
                server_sock.sendall(w.build_frame(w.FRAME_HELLO_S, w.CH_CONTROL, hello_s))
                sp_s = (b"\x02" * 16) + struct.pack(">I", 4096) + w._SPAKE2P_M
                server_sock.sendall(w.build_frame(w.FRAME_SPAKE2P_S, w.CH_CONTROL, sp_s))

            import threading
            t = threading.Thread(target=fake_server)
            t.start()
            with self.assertRaises(w.DrshProtocolError):
                w.DrshSession.establish(client_sock, b"pw")
            t.join()
        finally:
            server_sock.close()
            client_sock.close()

    def test_client_rejects_excessive_kdf_iters(self) -> None:
        client_sock, server_sock = socket.socketpair()
        try:
            def fake_server() -> None:
                _t, _c, _p, _m, _h = w.recv_frame(server_sock)
                hello_s = struct.pack(">IH", w.DRSH_MAGIC, w.DRSH_VERSION) + (b"\x01" * 16)
                server_sock.sendall(w.build_frame(w.FRAME_HELLO_S, w.CH_CONTROL, hello_s))
                sp_s = (b"\x02" * 16) + struct.pack(">I", w.DRSH_MAX_PBKDF_ITERS + 1) + w._SPAKE2P_M
                server_sock.sendall(w.build_frame(w.FRAME_SPAKE2P_S, w.CH_CONTROL, sp_s))

            import threading
            t = threading.Thread(target=fake_server)
            t.start()
            with self.assertRaises(w.DrshProtocolError):
                w.DrshSession.establish(client_sock, b"pw")
            t.join()
        finally:
            server_sock.close()
            client_sock.close()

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
