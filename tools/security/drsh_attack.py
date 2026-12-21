#!/usr/bin/env python3
"""Non-destructive DRSH wire attack smoke suite.

The suite validates hostile framing and pre-auth starvation behavior without
running guest shell commands other than a tiny liveness canary for post-test
health checks.
Disruptive OS-command probes live in drsh_os_attack.py and require an explicit
destructive opt-in there.
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import struct
import sys
import time
from pathlib import Path
from typing import Sequence

_SECURITY_DIR = Path(__file__).resolve().parent
if str(_SECURITY_DIR) not in sys.path:
    sys.path.insert(0, str(_SECURITY_DIR))

from drsh_wire import (
    CH_CONTROL,
    DRSH_HMAC_TAG_BYTES,
    DRSH_MAGIC,
    DRSH_NONCE_BYTES,
    DRSH_SPAKE2P_SALT_BYTES,
    DRSH_VERSION,
    FRAME_AUTH,
    FRAME_AUTH_FAIL,
    FRAME_DISCONNECT,
    FRAME_HELLO_C,
    FRAME_PING,
    FRAME_PONG,
    FRAME_SPAKE2P_C,
    _SPAKE2P_CTX_PREFIX,
    DrshDisconnected,
    DrshProtocolError,
    DrshSession,
    build_frame,
    recv_frame,
    spake2p_compute_share_p,
    spake2p_derive_w0_w1,
    spake2p_prover_keys,
    spake2p_random_scalar,
    tcp_connect,
    wait_for_clean_close,
)

SETTLE_SECONDS = 0.1
SLOWLORIS_RETRY_TIMEOUT = 20.0
DEFAULT_CONNECT_TIMEOUT = 15.0


def record(results: list[tuple[str, bool, str]], name: str, ok: bool, detail: str = "") -> None:
    print(f"{'PASS' if ok else 'FAIL'} {name} {detail}".strip(), flush=True)
    results.append((name, ok, detail))


def connect_session(host: str, port: int, password: bytes, timeout: float = DEFAULT_CONNECT_TIMEOUT) -> DrshSession:
    last_error: BaseException | None = None
    for _attempt in range(3):
        try:
            return DrshSession.connect(host, port, password, timeout=timeout)
        except DrshProtocolError:
            raise
        except (DrshDisconnected, OSError) as error:
            last_error = error
            time.sleep(SETTLE_SECONDS)
    assert last_error is not None
    raise last_error


def health(
    results: list[tuple[str, bool, str]],
    name: str,
    host: str,
    port: int,
    password: bytes,
    connect_timeout: float = DEFAULT_CONNECT_TIMEOUT,
) -> None:
    session: DrshSession | None = None
    output = ""
    try:
        session = connect_session(host, port, password, timeout=connect_timeout)
        session.open_shell()
        # Keep the post-attack liveness canary intentionally small. `help`
        # can produce enough output on a slow TCG guest to consume the whole
        # timeout window and strand DRSH v0's single authenticated session.
        output = session.run_shell_command("id", timeout=max(10.0, connect_timeout))
    finally:
        if session is not None:
            session.close()
    time.sleep(SETTLE_SECONDS)
    record(results, name, len(output.strip()) > 0, f"bytes={len(output)}")


def malformed_hello(
    results: list[tuple[str, bool, str]],
    host: str,
    port: int,
    password: bytes,
    connect_timeout: float = DEFAULT_CONNECT_TIMEOUT,
) -> None:
    sock = tcp_connect(host, port, timeout=connect_timeout)
    try:
        sock.sendall(build_frame(FRAME_HELLO_C, CH_CONTROL, b"bad"))
        sock.settimeout(2.5)
        frame_type, _channel, _payload, _mac, _header = recv_frame(sock)
        ok = frame_type in (FRAME_AUTH_FAIL, FRAME_DISCONNECT)
        detail = f"frame={frame_type}"
    except (socket.timeout, ConnectionResetError, DrshDisconnected, DrshProtocolError, OSError) as error:
        ok = True
        detail = type(error).__name__
    finally:
        sock.close()
        time.sleep(SETTLE_SECONDS)
    record(results, "malformed_hello_refused", ok, detail)
    health(results, "health_after_malformed", host, port, password, connect_timeout)


def replay_auth(
    results: list[tuple[str, bool, str]],
    host: str,
    port: int,
    password: bytes,
    connect_timeout: float = DEFAULT_CONNECT_TIMEOUT,
) -> None:
    nonce_c = os.urandom(DRSH_NONCE_BYTES)
    first = tcp_connect(host, port, timeout=connect_timeout)
    try:
        first.sendall(build_frame(FRAME_HELLO_C, CH_CONTROL, struct.pack(">IH", DRSH_MAGIC, DRSH_VERSION) + nonce_c))
        _type, _channel, payload, _mac, _header = recv_frame(first)
        nonce_s = payload[6:]
        _type, _channel, sp_s, _mac, _header = recv_frame(first)
        salt = sp_s[:DRSH_SPAKE2P_SALT_BYTES]
        iters = struct.unpack(">I", sp_s[DRSH_SPAKE2P_SALT_BYTES : DRSH_SPAKE2P_SALT_BYTES + 4])[0]
        share_v = sp_s[DRSH_SPAKE2P_SALT_BYTES + 4 :]
        w0, w1 = spake2p_derive_w0_w1(password, salt, iters)
        x = spake2p_random_scalar()
        share_p = spake2p_compute_share_p(x, w0)
        _k_shared, auth, _confirm_v = spake2p_prover_keys(x, w0, w1, share_p, share_v, _SPAKE2P_CTX_PREFIX + nonce_s + nonce_c)
    finally:
        first.close()
    time.sleep(SETTLE_SECONDS)

    second = tcp_connect(host, port, timeout=connect_timeout)
    try:
        second.sendall(build_frame(FRAME_HELLO_C, CH_CONTROL, struct.pack(">IH", DRSH_MAGIC, DRSH_VERSION) + nonce_c))
        _type, _channel, _payload, _mac, _header = recv_frame(second)
        _type, _channel, sp_s2, _mac, _header = recv_frame(second)
        share_v2 = sp_s2[DRSH_SPAKE2P_SALT_BYTES + 4 :]
        second.sendall(build_frame(FRAME_SPAKE2P_C, CH_CONTROL, share_p))
        second.sendall(build_frame(FRAME_AUTH, CH_CONTROL, auth))
        frame_type, _channel, _payload, _mac, _header = recv_frame(second)
    finally:
        second.close()
    time.sleep(SETTLE_SECONDS)
    record(results, "replay_auth_rejected", frame_type == FRAME_AUTH_FAIL and share_v2 != share_v)
    health(results, "health_after_replay", host, port, password, connect_timeout)


def bad_mac(
    results: list[tuple[str, bool, str]],
    host: str,
    port: int,
    password: bytes,
    connect_timeout: float = DEFAULT_CONNECT_TIMEOUT,
) -> None:
    session = connect_session(host, port, password, timeout=connect_timeout)
    session.sock.sendall(struct.pack(">BBH", FRAME_PING, CH_CONTROL, 0) + (b"X" * DRSH_HMAC_TAG_BYTES))
    session.sock.settimeout(2.0)
    ok = True
    try:
        data = session.sock.recv(64)
        ok = not data or data[0] != FRAME_PONG
        detail = f"bytes={len(data)}"
    except (socket.timeout, ConnectionResetError, OSError) as error:
        ok = not isinstance(error, socket.timeout)
        detail = type(error).__name__
    finally:
        session.sock.close()
        time.sleep(SETTLE_SECONDS)
    record(results, "bad_mac_session_refused", ok, detail)
    health(results, "health_after_bad_mac", host, port, password, connect_timeout)


def unknown_frame(
    results: list[tuple[str, bool, str]],
    host: str,
    port: int,
    password: bytes,
    connect_timeout: float = DEFAULT_CONNECT_TIMEOUT,
) -> None:
    session = connect_session(host, port, password, timeout=connect_timeout)
    session.send_authenticated(99, CH_CONTROL, b"")
    ok = wait_for_clean_close(session, timeout=2.0)
    session.sock.close()
    time.sleep(SETTLE_SECONDS)
    record(results, "unknown_frame_disconnects", ok)
    health(results, "health_after_unknown_frame", host, port, password, connect_timeout)


def slowloris(
    results: list[tuple[str, bool, str]],
    host: str,
    port: int,
    password: bytes,
    connect_timeout: float = DEFAULT_CONNECT_TIMEOUT,
) -> None:
    holder = tcp_connect(host, port, timeout=connect_timeout)
    try:
        start = time.time()
        try:
            # The guest-side pre-auth timeout is intentionally short in
            # scheduler ticks, but under TCG a handful of guest ticks can be
            # several wall-clock seconds while the serial log is busy. Give the
            # security property enough host time to show up: the silent holder
            # must age out and a real admin handshake must then complete.
            probe = DrshSession.connect(host, port, password, timeout=SLOWLORIS_RETRY_TIMEOUT)
            probe.close()
            record(results, "slowloris_parallel_auth_after_timeout", True, f"latency={time.time() - start:.2f}s")
        except Exception as error:
            record(
                results,
                "slowloris_parallel_auth_after_timeout",
                False,
                f"{type(error).__name__} latency={time.time() - start:.2f}s",
            )
    finally:
        holder.close()
        time.sleep(SETTLE_SECONDS)
    health(results, "health_after_slowloris_release", host, port, password, connect_timeout)


def run_wire_suite(
    host: str,
    port: int,
    password: bytes,
    connect_timeout: float = DEFAULT_CONNECT_TIMEOUT,
) -> list[tuple[str, bool, str]]:
    results: list[tuple[str, bool, str]] = []
    health(results, "baseline_auth_shell", host, port, password, connect_timeout)
    malformed_hello(results, host, port, password, connect_timeout)
    replay_auth(results, host, port, password, connect_timeout)
    bad_mac(results, host, port, password, connect_timeout)
    unknown_frame(results, host, port, password, connect_timeout)
    slowloris(results, host, port, password, connect_timeout)
    return results


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Non-destructive DRSH wire attack smoke suite")
    parser.add_argument("--host", default=os.environ.get("DRSH_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("DRSH_PORT", "4322")))
    parser.add_argument("--password", default=os.environ.get("DRSH_PASSWORD", "test"), help=argparse.SUPPRESS)
    parser.add_argument("--connect-timeout", type=float, default=DEFAULT_CONNECT_TIMEOUT)
    parser.add_argument("--json-out", type=Path, default=None)
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    if not 1 <= args.port <= 65535 or args.connect_timeout <= 0:
        print("invalid port or connect-timeout", file=sys.stderr)
        return 2

    password = args.password.encode("utf-8")
    results = run_wire_suite(args.host, args.port, password, connect_timeout=args.connect_timeout)
    failed = [result for result in results if not result[1]]
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "passed": len(results) - len(failed),
            "failed": len(failed),
            "checks": [{"name": n, "ok": ok, "detail": d} for n, ok, d in results],
        }
        args.json_out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"SUMMARY passed={len(results) - len(failed)} failed={len(failed)}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
