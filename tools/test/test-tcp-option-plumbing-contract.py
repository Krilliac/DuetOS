#!/usr/bin/env python3
"""Contract: socket-level TCP options reach the TCB; the sender gates on the SWS/Nagle policy; keep-alive is bounded."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def code_only(source: str) -> str:
    token = re.compile(r"//[^\r\n]*|/\*.*?\*/|\"(?:\\.|[^\"\\])*\"", re.DOTALL)
    return token.sub(lambda m: "".join("\n" if c == "\n" else " " for c in m.group(0)), source)


def body(source: str, name: str) -> str:
    """Body of the first DEFINITION of function `name` (a column-0 or namespace-level signature, not a call)."""
    code = code_only(source)
    pattern = re.compile(
        r"^(?:[A-Za-z_][\w:<>\*&\s]*?\s)?\**&?" + re.escape(name) + r"\s*\([^;{}]*\)\s*(?:const\s*)?\{",
        re.MULTILINE,
    )
    match = pattern.search(code)
    if match is None:
        raise AssertionError(f"missing function definition: {name}")
    opening = match.end() - 1
    depth = 0
    for index in range(opening, len(code)):
        if code[index] == "{":
            depth += 1
        elif code[index] == "}":
            depth -= 1
            if depth == 0:
                return code[opening + 1 : index]
    raise AssertionError(f"unterminated: {name}")


class TcpOptionPlumbingContract(unittest.TestCase):
    def test_setters_forward_to_tcp(self) -> None:
        sock = read("kernel/net/socket.cpp")
        apply_body = body(sock, "ApplyStreamOptionsToTcbs")
        self.assertIn("tcp::SetNoDelay(", apply_body)
        self.assertIn("tcp::SetKeepAlive(", apply_body)
        self.assertIn("SyncStreamOptions(", body(sock, "SocketSetTcpNodelay"))
        self.assertIn("SyncStreamOptions(", body(sock, "SocketSetKeepAlive"))

    def test_no_initializer_list_in_kernel_tu(self) -> None:
        apply_body = body(read("kernel/net/socket.cpp"), "ApplyStreamOptionsToTcbs")
        self.assertNotRegex(apply_body, r"for\s*\([^)]*:\s*\{", "std::initializer_list is not available in the kernel")

    def test_commit_sites_forward(self) -> None:
        sock = read("kernel/net/socket.cpp")
        for fn in ("SocketConnect", "SocketConnectV6"):
            self.assertIn("SyncStreamOptions(", body(sock, fn), f"{fn} does not forward options to its TCB")
        accept = body(sock, "SocketAcceptNonblocking")
        self.assertIn("SyncStreamOptions(", accept)
        # accepted children inherit both flags from the listener
        code = code_only(accept)
        self.assertRegex(code, r"opt_keepalive\s*=\s*listener_keepalive")
        self.assertRegex(code, r"opt_tcp_nodelay\s*=\s*listener_nodelay")

    def test_tcb_slots_reset_option_state(self) -> None:
        reset = body(read("kernel/net/tcp.cpp"), "ResetTcbStorage")
        for field in ("nodelay", "keepalive_on", "keepalive_deadline", "keepalive_unanswered", "max_snd_wnd", "sws_override"):
            self.assertRegex(reset, rf"\bt\.{field}\s*=", f"ResetTcbStorage does not reset {field}")

    def test_set_keepalive_is_idempotent(self) -> None:
        sk = body(read("kernel/net/tcp.cpp"), "SetKeepAlive")
        self.assertRegex(sk, r"keepalive_on\s*==\s*on")

    def test_linux_so_keepalive(self) -> None:
        src = read("kernel/subsystems/linux/syscall_socket.cpp")
        self.assertIn("SocketSetKeepAlive(", body(src, "DoSetsockopt"))
        self.assertIn("SocketGetKeepAlive(", body(src, "DoGetsockopt"))

    def test_retired_plumbing_gaps(self) -> None:
        self.assertNotIn("GAP: no caller", read("kernel/net/tcp.cpp"))
        self.assertNotIn(
            "SO_KEEPALIVE (and every SOL_SOCKET option not handled above)",
            read("kernel/subsystems/linux/syscall_socket.cpp"),
        )
        self.assertNotIn("winsock_syscall.cpp", read("kernel/subsystems/linux/syscall_socket.h"))

    def test_in_kernel_senders_opt_into_nodelay(self) -> None:
        for rel in (
            "kernel/net/tls_socket.cpp",
            "kernel/net/tls_revocation_net.cpp",
            "kernel/net/net_smoke.cpp",
            "kernel/net/nfs_transport.cpp",
            "kernel/net/drsh/drsh_server.cpp",
            "kernel/shell/shell_network.cpp",
            "kernel/shell/shell_wget.cpp",
            "kernel/apps/browser.cpp",
        ):
            # Raw text, statement-anchored: browser.cpp holds a '"' char literal that code_only() cannot blank.
            self.assertRegex(
                read(rel), r"(?m)^\s*(?:\w+::)*SocketSetTcpNodelay\(", f"{rel} must opt into TCP_NODELAY"
            )

    def test_keepalive_is_bounded_and_rearmed(self) -> None:
        tick = body(read("kernel/net/tcp_timer.cpp"), "TimerTick")
        self.assertIn("KeepAliveDecide(", tick)
        self.assertIn("KeepAliveAction::Drop", tick)
        seg = read("kernel/net/tcp_segment.cpp")
        deliver = body(seg, "DeliverSegment")
        note = deliver.find("NoteKeepAliveActivity(")
        self.assertNotEqual(note, -1)
        # Must run right after the acceptability test and before the dup-ACK / pure-ACK legs.
        self.assertLess(deliver.find("SegmentSeqAcceptable("), note)
        self.assertLess(note, deliver.find("bool handshake_ack"))

    def test_drain_gates_on_sender_policy(self) -> None:
        seg = read("kernel/net/tcp_segment.cpp")
        drain = body(seg, "DrainSendBuffer")
        gate = drain.find("SenderMaySend(")
        send = drain.find("SendSegment(t, sb.flags")
        self.assertNotEqual(gate, -1)
        self.assertNotEqual(send, -1)
        self.assertLess(gate, send)
        self.assertNotIn("GAP: no Nagle coalescing", seg)
        self.assertNotIn("GAP: no sender-side silly-window avoidance", seg)

    def test_linux_write_on_ip_datagram_socket_is_atomic(self) -> None:
        write = body(read("kernel/subsystems/linux/syscall_socket.cpp"), "SocketFdWrite")
        self.assertIn("DgramStage", write)
        self.assertIn("-90", write)  # -EMSGSIZE, never a truncated datagram
        self.assertNotIn("kStageCap", write)


class Ipv6NdpResolveContract(unittest.TestCase):
    def test_next_hop_solicits_on_cache_miss(self) -> None:
        sock = read("kernel/net/socket.cpp")
        hop = body(sock, "ResolveIpv6UnicastNextHop")
        self.assertIn("DecideIpv6NextHop(", hop)
        self.assertIn("Ipv6ResolveNeighbor(", hop)
        self.assertNotIn("GAP: a cache miss does not send a Neighbor Solicitation", sock)

    def test_wrapper_runs_the_resolver_with_global_cache(self) -> None:
        wrapper = body(read("kernel/net/ipv6.cpp"), "Ipv6ResolveNeighbor")
        self.assertIn("NdpResolveWithSolicit(", wrapper)

    def test_v6_connect_resolves_before_tcp(self) -> None:
        connect = body(read("kernel/net/socket.cpp"), "SocketConnectV6")
        resolve = connect.find("ResolveIpv6UnicastNextHop(")
        tcp_call = connect.find("tcp::ConnectV6(")
        self.assertNotEqual(resolve, -1)
        self.assertNotEqual(tcp_call, -1)
        self.assertLess(resolve, tcp_call)

    def test_ws2_32_options_reach_socket_op(self) -> None:
        hdr = code_only(read("kernel/syscall/syscall.h"))
        self.assertRegex(hdr, r"kSockOpSetOpt\s*=\s*19\s*;")
        self.assertRegex(hdr, r"kSockOpGetOpt\s*=\s*20\s*;")
        cpp = code_only(read("kernel/syscall/syscall.cpp"))
        start = cpp.index("case kSockOpSetOpt:")
        seg = cpp[start : start + 3000]
        self.assertIn("SocketOwnedPin", seg)
        for fn in ("SocketSetKeepAlive(", "SocketSetTcpNodelay(", "SocketSetReuseAddr(",
                   "SocketGetKeepAlive(", "SocketGetTcpNodelay(", "SocketGetReuseAddr("):
            self.assertIn(fn, seg)
        ws2 = code_only(read("userland/libs/ws2_32/ws2_32.c"))
        self.assertRegex(ws2, r"ws2_op\(\s*19\b")
        self.assertRegex(ws2, r"ws2_op\(\s*20\b")


if __name__ == "__main__":
    unittest.main()
