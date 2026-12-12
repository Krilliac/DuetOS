#!/usr/bin/env python3
"""Contract: socket syscalls resolve handles against the caller; DNS readers
use their own query receipt; Linux sockets are KFile-owned; memfd seals are
not faked.

WHY
    Deep-pass L3 findings, all on paths no host test can drive end to end:

    D-S3  The native SYS_SOCKET_OP handler took `frame->rsi` as a raw index
          into the 256-slot global pool for bind/connect/listen/accept/
          sendto/recvfrom/shutdown/close/getsockname/getpeername/poll. Any
          process holding kCapNet could read, inject, steal accepts on, or
          close another process's (or a kernel-owned) socket. Every one of
          those ops must now go through SocketOwnedPin (or SocketReleaseOwned
          for close), which resolves (idx, caller pid) under the pool lock.
    D-S13 The Linux socket()/accept()/socketpair() paths stamped the creating
          PID as owner, so the process-exit sweep killed sockets a forked
          child had inherited. Linux sockets are held by their KFile and must
          never be stamped.
    D-S7  kSockOpResolveA, the shell nslookup/net-test/wget resolvers and the
          net smoke used the receipt-less NetDnsQueryA/NetDnsResultRead pair,
          which reads whichever query is current: a concurrent resolver's
          answer. Only kernel/apps/browser.cpp may still use it (another lane
          converts it).
    B-S21 F_ADD_SEALS returned success without enforcing any seal.

    The behavioural halves live in tests/host/test_net_socket_ownership_deep,
    test_linux_scm_rights_generation_deep and test_linux_memfd_lifetime_deep.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
KERNEL = ROOT / "kernel"


def read(rel: str) -> str:
    return (KERNEL / rel).read_text(encoding="utf-8")


def socket_op_block(src: str) -> str:
    start = src.index("case SYS_SOCKET_OP:")
    end = src.index("case SYS_DIR_OPEN:", start)
    return src[start:end]


def case_body(block: str, label: str) -> str:
    start = block.index(f"case {label}:")
    nxt = re.compile(r"\n        case kSockOp\w+:|\n        default:")
    m = nxt.search(block, start + 1)
    return block[start : m.start() if m else len(block)]


class SocketOwnershipDnsReceiptContract(unittest.TestCase):
    def setUp(self) -> None:
        self.syscall = read("syscall/syscall.cpp")
        self.block = socket_op_block(self.syscall)

    def test_every_native_socket_op_resolves_against_the_caller(self) -> None:
        for label in (
            "kSockOpBind",
            "kSockOpConnect",
            "kSockOpListen",
            "kSockOpAccept",
            "kSockOpSendto",
            "kSockOpRecvfrom",
            "kSockOpShutdown",
            "kSockOpGetSock",
            "kSockOpGetPeer",
            "kSockOpPollEvents",
        ):
            body = case_body(self.block, label)
            self.assertIn("SocketOwnedPin owned(static_cast<u32>(frame->rsi), caller_pid)", body, label)
            # The raw user index is never used after resolution.
            self.assertNotRegex(body, r"const u32 (idx|listen_idx|sock_idx) = static_cast<u32>\(frame->rsi\)", label)
        close = case_body(self.block, "kSockOpClose")
        self.assertIn("SocketReleaseOwned(static_cast<u32>(frame->rsi), caller_pid)", close)
        self.assertNotIn("SocketRelease(static_cast<u32>(frame->rsi))", close)

    def test_native_create_and_accept_stamp_the_caller(self) -> None:
        self.assertIn("SocketSetOwner(static_cast<u32>(idx), caller_pid)", case_body(self.block, "kSockOpCreate"))
        self.assertIn("SocketSetOwner(static_cast<u32>(accepted), caller_pid)", case_body(self.block, "kSockOpAccept"))

    def test_linux_sockets_are_never_stamped_with_a_native_owner(self) -> None:
        linux = read("subsystems/linux/syscall_socket.cpp")
        self.assertNotIn("SocketSetOwner(", linux)
        # SCM_RIGHTS targets are generation-tagged refs captured before the send.
        self.assertIn("SocketUnixPeerRef(idx)", linux)
        self.assertIn("SocketFindUnixBoundRef(", linux)
        self.assertNotIn("SocketUnixPeerOf(idx)", linux)

    def test_dns_callers_use_their_own_receipt(self) -> None:
        resolve = case_body(self.block, "kSockOpResolveA")
        self.assertIn("NetDnsQueryA(iface_index, config.dns, host, caller_pid, &receipt)", resolve)
        self.assertIn("NetDnsResultRead(receipt)", resolve)
        receiptless_read = re.compile(r"NetDnsResultRead\(\s*\)")
        receiptless_query = re.compile(r"NetDnsQueryA\([^;()]*(\([^;()]*\)[^;()]*)*\)")
        for rel in (
            "syscall/syscall.cpp",
            "shell/shell_network.cpp",
            "shell/shell_wget.cpp",
            "net/net_smoke.cpp",
        ):
            src = read(rel)
            self.assertIsNone(receiptless_read.search(src), rel)
            for call in receiptless_query.finditer(src):
                self.assertIn("&", call.group(0), f"{rel}: receipt-less {call.group(0)}")

    def test_dns_receipt_carries_owner(self) -> None:
        header = read("net/stack.h")
        self.assertRegex(header, r"struct DnsQueryReceipt\s*\{[^}]*u64 owner;")
        self.assertRegex(header, r"struct DnsResult\s*\{[^}]*bool superseded;")

    def test_memfd_seals_are_not_claimed(self) -> None:
        fcntl = read("subsystems/linux/syscall_fd.cpp")
        m = re.search(r"case 1033:.*?return finish\((\w+)\);", fcntl, re.S)
        self.assertIsNotNone(m)
        self.assertEqual(m.group(1), "kEINVAL")
        m = re.search(r"case 1034:.*?return finish\((\w+)\);", fcntl, re.S)
        self.assertIsNotNone(m)
        self.assertEqual(m.group(1), "kEINVAL")


if __name__ == "__main__":
    unittest.main()
