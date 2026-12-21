#!/usr/bin/env python3
"""Strict host-side framing for DuetOS Remote SHell (DRSH).

This module is deliberately transport-only: it validates the published DRSH
wire contract, drives one authenticated session, and has no knowledge of the
individual validation scenarios that use it.  Both host-side harnesses import
it so handshake and counter rules have one implementation.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import socket
import struct
import time
from dataclasses import dataclass
from typing import Callable, Optional, Tuple


DRSH_MAGIC = 0x44525348
DRSH_VERSION = 0x0003
DRSH_VERSION_LEGACY_V2 = 0x0002
DRSH_MAX_PAYLOAD = 4096
DRSH_NONCE_BYTES = 16
DRSH_CHALLENGE_BYTES = 32
DRSH_HMAC_TAG_BYTES = 16
DRSH_ENC_KEY_BYTES = 16
DRSH_MAC_KEY_BYTES = 32
DRSH_CTR_BYTES = 16
DRSH_PBKDF_ITERS = 100000
DRSH_MIN_PBKDF_ITERS = 100000
DRSH_MAX_PBKDF_ITERS = 10_000_000
DRSH_PMK_BYTES = 32
DRSH_SPAKE2P_SALT_BYTES = 16
DRSH_SPAKE2P_POINT_BYTES = 65
DRSH_SPAKE2P_CONFIRM_BYTES = 32
DRSH_FRAME_HDR = 4
DIR_C2S = b"C"
DIR_S2C = b"S"

FRAME_HELLO_C = 1
FRAME_HELLO_S = 2
FRAME_CHALLENGE = 3  # legacy v2 only
FRAME_AUTH = 4
FRAME_AUTH_OK = 5
FRAME_AUTH_FAIL = 6
FRAME_SPAKE2P_C = 7
FRAME_SPAKE2P_S = 8
FRAME_CHANNEL_OPEN = 10
FRAME_CHANNEL_ACK = 11
FRAME_CHANNEL_DENY = 12
FRAME_CHANNEL_DATA = 13
FRAME_CHANNEL_CLOSE = 14
FRAME_DISCONNECT = 20
FRAME_PING = 30
FRAME_PONG = 31

CH_CONTROL = 0
CH_SHELL = 1
CH_DESKTOP = 2
KIND_SHELL = 0
KIND_DESKTOP = 1
SHELL_PROMPT = b"drsh$ "


class DrshProtocolError(RuntimeError):
    """A peer frame failed the published DRSH wire contract."""


class DrshDisconnected(ConnectionError):
    """The peer closed the byte stream before a complete frame arrived."""


def require_crypto() -> None:
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # noqa: F401
    except ImportError as error:
        raise RuntimeError("DRSH authenticated transport requires: pip install cryptography") from error


def tcp_connect(host: str, port: int, timeout: float = 5.0) -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    sock.connect((host, port))
    return sock


def recv_exact(sock: socket.socket, count: int) -> bytes:
    data = bytearray()
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise DrshDisconnected("peer closed")
        data.extend(chunk)
    return bytes(data)


def build_frame(frame_type: int, channel: int, payload: bytes, mac: Optional[bytes] = None) -> bytes:
    if not 0 <= frame_type <= 0xFF or not 0 <= channel <= 0xFF:
        raise ValueError("frame type and channel must fit in one byte")
    if len(payload) > DRSH_MAX_PAYLOAD:
        raise ValueError(f"payload exceeds DRSH maximum of {DRSH_MAX_PAYLOAD} bytes")
    header = struct.pack(">BBH", frame_type, channel, len(payload))
    if mac is None:
        mac = b"\x00" * DRSH_HMAC_TAG_BYTES
    if len(mac) != DRSH_HMAC_TAG_BYTES:
        raise ValueError("invalid DRSH MAC length")
    return header + payload + mac


def recv_frame(sock: socket.socket) -> Tuple[int, int, bytes, bytes, bytes]:
    header = recv_exact(sock, DRSH_FRAME_HDR)
    frame_type, channel, payload_len = struct.unpack(">BBH", header)
    if payload_len > DRSH_MAX_PAYLOAD:
        raise DrshProtocolError(f"peer payload length {payload_len} exceeds {DRSH_MAX_PAYLOAD}")
    payload = recv_exact(sock, payload_len) if payload_len else b""
    mac = recv_exact(sock, DRSH_HMAC_TAG_BYTES)
    return frame_type, channel, payload, mac, header


def derive_pmk(password: bytes, nonce_s: bytes) -> bytes:
    if len(nonce_s) != DRSH_NONCE_BYTES:
        raise ValueError("invalid server nonce length")
    return hashlib.pbkdf2_hmac("sha256", password, b"DRSH-PMK" + nonce_s, DRSH_PBKDF_ITERS, DRSH_PMK_BYTES)


def compute_auth_response(pmk: bytes, nonce_s: bytes, nonce_c: bytes, challenge: bytes) -> bytes:
    return hmac.new(pmk, b"DRSH-AUTH" + nonce_s + nonce_c + challenge, hashlib.sha256).digest()


def derive_session_keys(pmk: bytes, nonce_s: bytes, nonce_c: bytes) -> Tuple[bytes, bytes, bytes, bytes, bytes]:
    """Return (enc_key, mac_s2c, mac_c2s, ctr_s2c, ctr_c2s) from session key material."""

    def kdf(tag: bytes) -> bytes:
        return hmac.new(pmk, tag + nonce_s + nonce_c, hashlib.sha256).digest()

    return (
        kdf(b"DRSH-ENC")[:DRSH_ENC_KEY_BYTES],
        kdf(b"DRSH-MSC")[:DRSH_MAC_KEY_BYTES],
        kdf(b"DRSH-MCS")[:DRSH_MAC_KEY_BYTES],
        kdf(b"DRSH-IVS")[:DRSH_CTR_BYTES],
        kdf(b"DRSH-IVC")[:DRSH_CTR_BYTES],
    )


# NIST P-256 + RFC 9383 SPAKE2+ (SPAKE2+-P256-SHA256-HKDF-SHA256-HMAC-SHA256).
_P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_P256_A = _P256_P - 3
_P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_P256_G = (
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)
_SPAKE2P_M = bytes.fromhex(
    "04886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f"
    "5ff355163e43ce224e0b0e65ff02ac8e5c7be09419c785e0ca547d55a12e2d20"
)
_SPAKE2P_N = bytes.fromhex(
    "04d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49"
    "07d60aa6bfade45008a636337f5168c64d9bd36034808cd564490b1e656edbe7"
)
_SPAKE2P_CTX_PREFIX = b"DRSH-v3-SPAKE2+-P256-SHA256-HKDF-SHA256-HMAC-SHA256"
_SPAKE2P_ID_P = b"drsh-client"
_SPAKE2P_ID_V = b"drsh-server"


def _p256_point_valid(pt: Tuple[int, int]) -> bool:
    x, y = pt
    return 0 <= x < _P256_P and 0 <= y < _P256_P and (y * y - (x * x * x + _P256_A * x + _P256_B)) % _P256_P == 0


def _p256_decode(raw: bytes) -> Tuple[int, int]:
    if len(raw) != DRSH_SPAKE2P_POINT_BYTES or raw[0] != 0x04:
        raise DrshProtocolError("invalid P-256 point encoding")
    pt = (int.from_bytes(raw[1:33], "big"), int.from_bytes(raw[33:65], "big"))
    if not _p256_point_valid(pt):
        raise DrshProtocolError("P-256 point is not on curve")
    return pt


def _p256_encode(pt: Optional[Tuple[int, int]]) -> bytes:
    if pt is None:
        raise DrshProtocolError("P-256 point at infinity")
    return b"\x04" + pt[0].to_bytes(32, "big") + pt[1].to_bytes(32, "big")


def _p256_add(p1: Optional[Tuple[int, int]], p2: Optional[Tuple[int, int]]) -> Optional[Tuple[int, int]]:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % _P256_P == 0:
            return None
        lam = (3 * x1 * x1 + _P256_A) * pow(2 * y1, _P256_P - 2, _P256_P) % _P256_P
    else:
        lam = (y2 - y1) * pow(x2 - x1, _P256_P - 2, _P256_P) % _P256_P
    x3 = (lam * lam - x1 - x2) % _P256_P
    y3 = (lam * (x1 - x3) - y1) % _P256_P
    return (x3, y3)


def _p256_neg(pt: Tuple[int, int]) -> Tuple[int, int]:
    return (pt[0], (-pt[1]) % _P256_P)


def _p256_mul(k: int, pt: Tuple[int, int]) -> Optional[Tuple[int, int]]:
    k %= _P256_N
    acc: Optional[Tuple[int, int]] = None
    cur: Optional[Tuple[int, int]] = pt
    while k:
        if k & 1:
            acc = _p256_add(acc, cur)
        cur = _p256_add(cur, cur)
        k >>= 1
    return acc


def _hkdf_sha256(salt: bytes, ikm: bytes, info: bytes, length: int) -> bytes:
    prk = hmac.new(salt if salt else b"\x00" * 32, ikm, hashlib.sha256).digest()
    out = bytearray()
    block = b""
    counter = 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


def _lp(field: bytes) -> bytes:
    return struct.pack("<Q", len(field)) + field


def spake2p_derive_w0_w1(password: bytes, salt: bytes, iterations: int) -> Tuple[int, int]:
    if len(salt) != DRSH_SPAKE2P_SALT_BYTES or iterations <= 0:
        raise ValueError("invalid SPAKE2+ salt or iterations")
    raw = hashlib.pbkdf2_hmac("sha256", password, salt, iterations, 80)
    w0 = int.from_bytes(raw[:40], "big") % _P256_N
    w1 = int.from_bytes(raw[40:], "big") % _P256_N
    if w0 == 0 or w1 == 0:
        raise DrshProtocolError("degenerate SPAKE2+ scalar")
    return w0, w1


def spake2p_compute_share_p(x: int, w0: int) -> bytes:
    if not 1 <= x < _P256_N or not 1 <= w0 < _P256_N:
        raise ValueError("SPAKE2+ scalar out of range")
    return _p256_encode(_p256_add(_p256_mul(x, _P256_G), _p256_mul(w0, _p256_decode(_SPAKE2P_M))))


def spake2p_prover_keys(
    x: int,
    w0: int,
    w1: int,
    share_p: bytes,
    share_v: bytes,
    ctx: bytes,
    id_p: bytes = _SPAKE2P_ID_P,
    id_v: bytes = _SPAKE2P_ID_V,
) -> Tuple[bytes, bytes, bytes]:
    """Return (k_shared, confirm_p, confirm_v) per RFC 9383 §3.4."""
    pt_p = _p256_decode(share_p)
    pt_v = _p256_decode(share_v)
    w0n = _p256_mul(w0, _p256_decode(_SPAKE2P_N))
    if w0n is None:
        raise DrshProtocolError("degenerate w0*N point")
    diff = _p256_add(pt_v, _p256_neg(w0n))
    if diff is None:
        raise DrshProtocolError("peer shareV cancels w0*N (point at infinity)")
    z_pt = _p256_mul(x, diff)
    v_pt = _p256_mul(w1, diff)
    tt = (
        _lp(ctx)
        + _lp(id_p)
        + _lp(id_v)
        + _lp(_SPAKE2P_M)
        + _lp(_SPAKE2P_N)
        + _lp(_p256_encode(pt_p))
        + _lp(_p256_encode(pt_v))
        + _lp(_p256_encode(z_pt))
        + _lp(_p256_encode(v_pt))
        + _lp(w0.to_bytes(32, "big"))
    )
    k_main = hashlib.sha256(tt).digest()
    confirm_keys = _hkdf_sha256(b"", k_main, b"ConfirmationKeys", 64)
    k_shared = _hkdf_sha256(b"", k_main, b"SharedKey", 32)
    confirm_p = hmac.new(confirm_keys[:32], _p256_encode(pt_v), hashlib.sha256).digest()
    confirm_v = hmac.new(confirm_keys[32:], _p256_encode(pt_p), hashlib.sha256).digest()
    return k_shared, confirm_p, confirm_v


def spake2p_random_scalar() -> int:
    while True:
        val = int.from_bytes(os.urandom(32), "big")
        if 1 <= val < _P256_N:
            return val


def increment_ctr(counter: bytes, blocks: int) -> bytes:
    if len(counter) != DRSH_CTR_BYTES:
        raise ValueError("invalid DRSH counter length")
    if blocks < 0:
        raise ValueError("counter increment must be non-negative")
    return ((int.from_bytes(counter, "big") + blocks) & ((1 << 128) - 1)).to_bytes(DRSH_CTR_BYTES, "big")


def aes_ctr_xor(key: bytes, counter: bytes, data: bytes) -> bytes:
    require_crypto()
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    cipher = Cipher(algorithms.AES(key), modes.CTR(counter))
    cryptor = cipher.encryptor()
    return cryptor.update(data) + cryptor.finalize()


def compute_frame_mac(mac_key: bytes, direction: bytes, seq: int, header: bytes, ciphertext: bytes) -> bytes:
    """HMAC-SHA256(mac_key, dir || seq_be64 || hdr || ct)[:16] (DRSH v2)."""
    if len(direction) != 1:
        raise ValueError("direction label must be one byte")
    message = direction + struct.pack(">Q", seq) + header + ciphertext
    return hmac.new(mac_key, message, hashlib.sha256).digest()[:DRSH_HMAC_TAG_BYTES]


@dataclass
class DrshSession:
    """One authenticated DRSH connection with independent directional CTRs."""

    sock: socket.socket
    enc_key: bytes
    tx_mac_key: bytes
    rx_mac_key: bytes
    ctr_s2c: bytes
    ctr_c2s: bytes
    tx_seq: int = 0
    rx_seq: int = 0
    active_channel: Optional[int] = None
    closed: bool = False

    @classmethod
    def connect(
        cls,
        host: str,
        port: int,
        password: bytes,
        timeout: float = 5.0,
        min_iters: int = DRSH_MIN_PBKDF_ITERS,
        max_iters: int = DRSH_MAX_PBKDF_ITERS,
    ) -> "DrshSession":
        return cls.establish(
            tcp_connect(host, port, timeout),
            password,
            min_iters=min_iters,
            max_iters=max_iters,
        )

    @classmethod
    def establish(
        cls,
        sock: socket.socket,
        password: bytes,
        nonce_c: Optional[bytes] = None,
        min_iters: int = DRSH_MIN_PBKDF_ITERS,
        max_iters: int = DRSH_MAX_PBKDF_ITERS,
    ) -> "DrshSession":
        require_crypto()
        nonce_c = os.urandom(DRSH_NONCE_BYTES) if nonce_c is None else nonce_c
        if len(nonce_c) != DRSH_NONCE_BYTES:
            raise ValueError("invalid client nonce length")

        hello = struct.pack(">IH", DRSH_MAGIC, DRSH_VERSION) + nonce_c
        sock.sendall(build_frame(FRAME_HELLO_C, CH_CONTROL, hello))

        frame_type, channel, payload, mac, _ = recv_frame(sock)
        if frame_type != FRAME_HELLO_S or channel != CH_CONTROL or len(payload) != 6 + DRSH_NONCE_BYTES:
            raise DrshProtocolError("invalid ServerHello frame")
        if mac != b"\x00" * DRSH_HMAC_TAG_BYTES:
            raise DrshProtocolError("pre-auth ServerHello has a nonzero MAC")
        magic, version = struct.unpack(">IH", payload[:6])
        if magic != DRSH_MAGIC or version != DRSH_VERSION:
            raise DrshProtocolError("unsupported ServerHello magic or version")
        nonce_s = payload[6:]

        frame_type, channel, sp_s, mac, _ = recv_frame(sock)
        if (
            frame_type != FRAME_SPAKE2P_S
            or channel != CH_CONTROL
            or len(sp_s) != DRSH_SPAKE2P_SALT_BYTES + 4 + DRSH_SPAKE2P_POINT_BYTES
        ):
            raise DrshProtocolError("invalid Spake2pS frame")
        if mac != b"\x00" * DRSH_HMAC_TAG_BYTES:
            raise DrshProtocolError("pre-auth Spake2pS has a nonzero MAC")
        salt = sp_s[:DRSH_SPAKE2P_SALT_BYTES]
        iters = struct.unpack(">I", sp_s[DRSH_SPAKE2P_SALT_BYTES : DRSH_SPAKE2P_SALT_BYTES + 4])[0]
        if iters < min_iters:
            raise DrshProtocolError(f"server KDF iterations {iters} below minimum {min_iters}")
        if iters > max_iters:
            raise DrshProtocolError(f"server KDF iterations {iters} above maximum {max_iters}")
        share_v = sp_s[DRSH_SPAKE2P_SALT_BYTES + 4 :]

        w0, w1 = spake2p_derive_w0_w1(password, salt, iters)
        x = spake2p_random_scalar()
        share_p = spake2p_compute_share_p(x, w0)
        sock.sendall(build_frame(FRAME_SPAKE2P_C, CH_CONTROL, share_p))

        ctx = _SPAKE2P_CTX_PREFIX + nonce_s + nonce_c
        k_shared, confirm_p, confirm_v = spake2p_prover_keys(x, w0, w1, share_p, share_v, ctx)
        sock.sendall(build_frame(FRAME_AUTH, CH_CONTROL, confirm_p))

        enc_key, mac_s2c, mac_c2s, ctr_s2c, ctr_c2s = derive_session_keys(k_shared, nonce_s, nonce_c)
        frame_type, channel, ciphertext, mac, header = recv_frame(sock)
        if frame_type == FRAME_AUTH_FAIL:
            if channel != CH_CONTROL or ciphertext or mac != b"\x00" * DRSH_HMAC_TAG_BYTES:
                raise DrshProtocolError("invalid AUTH_FAIL frame")
            raise DrshProtocolError("server rejected credentials")
        # AUTH_OK carries confirmV encrypted inside the server's first authenticated frame (s2c seq 0).
        expected_mac = compute_frame_mac(mac_s2c, DIR_S2C, 0, header, ciphertext)
        if not hmac.compare_digest(mac, expected_mac):
            raise DrshProtocolError("authenticated AUTH_OK frame failed MAC validation")
        if frame_type != FRAME_AUTH_OK or channel != CH_CONTROL or len(ciphertext) != DRSH_SPAKE2P_CONFIRM_BYTES:
            raise DrshProtocolError("invalid authenticated AUTH_OK frame")
        rx_confirm_v = aes_ctr_xor(enc_key, ctr_s2c, ciphertext)
        if not hmac.compare_digest(rx_confirm_v, confirm_v):
            raise DrshProtocolError("server SPAKE2+ confirmV mismatch")
        ctr_s2c = increment_ctr(ctr_s2c, (len(ciphertext) + 15) // 16)
        return cls(sock, enc_key, mac_c2s, mac_s2c, ctr_s2c, ctr_c2s, tx_seq=0, rx_seq=1)

    def _ensure_open(self) -> None:
        if self.closed:
            raise DrshDisconnected("DRSH session is closed")

    def send_authenticated(self, frame_type: int, channel: int, plaintext: bytes) -> None:
        self._ensure_open()
        if len(plaintext) > DRSH_MAX_PAYLOAD:
            raise ValueError(f"payload exceeds DRSH maximum of {DRSH_MAX_PAYLOAD} bytes")
        header = struct.pack(">BBH", frame_type, channel, len(plaintext))
        ciphertext = aes_ctr_xor(self.enc_key, self.ctr_c2s, plaintext) if plaintext else b""
        mac = compute_frame_mac(self.tx_mac_key, DIR_C2S, self.tx_seq, header, ciphertext)
        self.sock.sendall(header + ciphertext + mac)
        self.tx_seq += 1
        self.ctr_c2s = increment_ctr(self.ctr_c2s, (len(plaintext) + 15) // 16)

    def recv_authenticated(self) -> Tuple[int, int, bytes]:
        self._ensure_open()
        frame_type, channel, ciphertext, mac, header = recv_frame(self.sock)
        expected_mac = compute_frame_mac(self.rx_mac_key, DIR_S2C, self.rx_seq, header, ciphertext)
        if not hmac.compare_digest(mac, expected_mac):
            self.closed = True
            try:
                self.sock.close()
            finally:
                raise DrshProtocolError("post-auth DRSH frame failed MAC validation")
        self.rx_seq += 1
        plaintext = aes_ctr_xor(self.enc_key, self.ctr_s2c, ciphertext) if ciphertext else b""
        self.ctr_s2c = increment_ctr(self.ctr_s2c, (len(ciphertext) + 15) // 16)
        return frame_type, channel, plaintext

    def expect_authenticated(self, expected_type: int, expected_channel: int) -> bytes:
        frame_type, channel, plaintext = self.recv_authenticated()
        if frame_type != expected_type or channel != expected_channel:
            raise DrshProtocolError(
                f"unexpected post-auth frame type={frame_type} channel={channel}; "
                f"expected type={expected_type} channel={expected_channel}"
            )
        return plaintext

    def open_shell(self) -> None:
        self.open_channel(KIND_SHELL, CH_SHELL)
        greeting = self.expect_authenticated(FRAME_CHANNEL_DATA, CH_SHELL)
        if greeting != SHELL_PROMPT:
            raise DrshProtocolError("shell channel did not begin with the DRSH prompt")

    def open_channel(self, kind: int, expected_channel: int, parameters: bytes = b"") -> None:
        if self.active_channel is not None:
            raise DrshProtocolError("a DRSH channel is already active")
        if not 0 <= kind <= 0xFF or not 1 <= expected_channel <= 0xFF:
            raise ValueError("invalid DRSH channel kind or identifier")
        if len(parameters) > 255:
            raise ValueError("DRSH channel parameters are too large")
        self.send_authenticated(FRAME_CHANNEL_OPEN, CH_CONTROL, bytes([kind]) + parameters)
        channel_id = self.expect_authenticated(FRAME_CHANNEL_ACK, CH_CONTROL)
        if channel_id != bytes([expected_channel]):
            raise DrshProtocolError("invalid channel ACK payload")
        self.active_channel = expected_channel

    def open_desktop(self, width: int = 0, height: int = 0) -> None:
        if width == 0 and height == 0:
            parameters = b""
        elif 1 <= width <= 0xFFFF and 1 <= height <= 0xFFFF:
            parameters = struct.pack(">HH", width, height)
        else:
            raise ValueError("desktop dimensions must both be zero or fit u16")
        self.open_channel(KIND_DESKTOP, CH_DESKTOP, parameters)

    def run_shell_command(self, command: str, timeout: float = 3.0) -> str:
        if self.active_channel != CH_SHELL:
            raise DrshProtocolError("shell channel is not open")
        self.send_authenticated(FRAME_CHANNEL_DATA, CH_SHELL, (command + "\n").encode("utf-8"))
        old_timeout = self.sock.gettimeout()
        self.sock.settimeout(timeout)
        try:
            output = []
            while True:
                frame_type, channel, plaintext = self.recv_authenticated()
                if frame_type == FRAME_DISCONNECT:
                    self.closed = True
                    raise DrshDisconnected("server disconnected during shell command")
                if frame_type != FRAME_CHANNEL_DATA or channel != CH_SHELL:
                    raise DrshProtocolError("unexpected frame while waiting for shell response")
                if plaintext == SHELL_PROMPT:
                    return b"".join(output).decode("utf-8", errors="replace")
                output.append(plaintext)
        finally:
            if not self.closed:
                self.sock.settimeout(old_timeout)

    def close(self) -> None:
        if self.closed:
            return
        try:
            if self.active_channel is not None:
                self.send_authenticated(FRAME_CHANNEL_CLOSE, self.active_channel, b"")
        except (OSError, DrshProtocolError):
            pass
        finally:
            self.closed = True
            self.sock.close()


def wait_for_clean_close(session: DrshSession, timeout: float = 2.0) -> bool:
    """Return true only for an authenticated orderly disconnect or EOF."""
    old_timeout = session.sock.gettimeout()
    session.sock.settimeout(timeout)
    try:
        frame_type, channel, plaintext = session.recv_authenticated()
        if frame_type == FRAME_DISCONNECT and channel == CH_CONTROL and not plaintext:
            session.closed = True
            return True
        return False
    except (DrshDisconnected, socket.timeout):
        session.closed = True
        return True
    finally:
        if not session.closed:
            session.sock.settimeout(old_timeout)
