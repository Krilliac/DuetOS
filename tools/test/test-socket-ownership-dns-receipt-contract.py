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
          answer. Every caller now holds a DnsQueryReceipt (browser.cpp too),
          and the receipt-less overloads plus the caller-less
          SocketFdRetain are deleted so they cannot come back.
    B-S21 F_ADD_SEALS must never fake success on non-memfd descriptors (L10
          enforces real memfd seals via MemfdAddSeals / MemfdGetSeals and
          rejects non-memfd fds with -EPERM/-EINVAL).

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
            "kSockOpAcceptFlags",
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
        self.assertIn(
            "SocketSetOwner(static_cast<u32>(accepted), caller_pid)", case_body(self.block, "kSockOpAcceptFlags")
        )

    def test_linux_sockets_are_never_stamped_with_a_native_owner(self) -> None:
        linux = read("subsystems/linux/syscall_socket.cpp")
        self.assertNotIn("SocketSetOwner(", linux)
        # SCM_RIGHTS targets are generation-tagged refs captured before the send.
        self.assertIn("SocketUnixPeerRef(idx)", linux)
        self.assertIn("SocketFindUnixBoundRef(", linux)
        self.assertNotIn("SocketUnixPeerOf(idx)", linux)

    def test_dns_callers_use_their_own_receipt(self) -> None:
        resolve = case_body(self.block, "kSockOpResolveA")
        self.assertRegex(resolve, r"NetDnsResolveA\(iface_index, config\.dns, host, caller_pid,")
        blocking = read("net/dns_resolve.cpp")
        self.assertIn("NetDnsQueryRouted(iface_index, resolver_ip, name, owner, route, &receipt)", blocking)
        self.assertIn("NetDnsResultWait(receipt, ", blocking)
        receiptless_read = re.compile(r"NetDnsResult(?:Read|Wait)\(\s*\)")
        receiptless_query = re.compile(r"NetDnsQuery(?:A|Routed)\([^;()]*(\([^;()]*\)[^;()]*)*\)")
        for rel in (
            "syscall/syscall.cpp",
            "net/dns_resolve.cpp",
            "shell/shell_network.cpp",
            "shell/shell_wget.cpp",
            "net/net_smoke.cpp",
            "net/tls_revocation_net.cpp",
            "apps/browser.cpp",
            "shell/shell_resolver.cpp",
        ):
            src = read(rel)
            # Whoever takes a receipt gives its place in the shared table back, on every way out.
            receipts = re.findall(r"DnsQueryReceipt (\w+) = [\w:]*kInvalidDnsQueryReceipt;", src)
            # The system call leaves its lookup to NetDnsResolveA; a direct one there needs a receipt like any other.
            if receiptless_query.search(src):
                self.assertTrue(receipts, rel)
            for name in receipts:
                self.assertRegex(src, rf"DnsQueryHold \w+\({name}\);", rel)
            self.assertIsNone(receiptless_read.search(src), rel)
            for call in receiptless_query.finditer(src):
                self.assertIn("&", call.group(0), f"{rel}: receipt-less {call.group(0)}")

    def test_receiptless_dns_overloads_are_gone(self) -> None:
        # No kernel source may call or declare the receipt-less pair.
        receiptless_read = re.compile(r"NetDnsResultRead\(\s*\)")
        for path in sorted(KERNEL.rglob("*")):
            if path.suffix not in (".cpp", ".h", ".inc"):
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            self.assertIsNone(receiptless_read.search(text), f"{path.relative_to(ROOT)}: NetDnsResultRead()")
        # Every declaration/definition of the pair in the stack takes a receipt.
        decl_query = re.compile(r"^bool NetDnsQuery(?:A|Routed)\(([^;{]*)\)\s*[;{]", re.M)
        decl_read = re.compile(r"^DnsResult NetDnsResultRead\(([^;{()]*)\)\s*[;{]", re.M)
        for rel in ("net/stack.h", "net/stack.cpp"):
            src = read(rel)
            queries = decl_query.findall(src)
            reads = decl_read.findall(src)
            self.assertTrue(queries, f"{rel}: no NetDnsQueryA declaration found")
            self.assertTrue(reads, f"{rel}: no NetDnsResultRead declaration found")
            for args in queries:
                self.assertIn("DnsQueryReceipt*", args, f"{rel}: receipt-less NetDnsQueryA({args})")
            for args in reads:
                self.assertIn("DnsQueryReceipt", args, f"{rel}: receipt-less NetDnsResultRead({args})")
            for args in queries + reads:
                self.assertNotRegex(
                    args, r"DnsQueryReceipt\s*\*\s*\w*\s*=", f"{rel}: receipt parameter has a default ({args})"
                )

    def test_caller_less_socket_fd_retain_is_gone(self) -> None:
        for rel in ("subsystems/linux/syscall_socket.cpp", "subsystems/linux/syscall_socket.h"):
            self.assertNotIn("SocketFdRetain", read(rel), rel)
        for path in sorted(KERNEL.rglob("*.cpp")):
            self.assertNotIn("SocketFdRetain", path.read_text(encoding="utf-8", errors="replace"), str(path))

    def test_dns_receipt_carries_owner(self) -> None:
        header = read("net/stack.h")
        self.assertRegex(header, r"struct DnsQueryReceipt\s*\{[^}]*u64 owner;")
        self.assertRegex(header, r"struct DnsResult\s*\{[^}]*bool superseded;")

    def test_memfd_seals_are_not_claimed(self) -> None:
        fcntl = read("subsystems/linux/syscall_fd.cpp")
        m_case = re.search(r"case 1033:.*?case 1034:(.*?)default:", fcntl, re.S)
        self.assertIsNotNone(m_case)
        case_body = m_case.group(1)
        self.assertIn("return finish(FcntlHandleSeals(&acquired, cmd, arg));", case_body)
        self.assertNotRegex(case_body, r"\breturn\s+(?:finish\s*\(\s*)?0\b")

        m_fn = re.search(r"i64 FcntlHandleSeals\([^)]*\)\s*\{(.*?)\n\}", fcntl, re.S)
        self.assertIsNotNone(m_fn)
        body = m_fn.group(1)
        # Non-memfd descriptors must default to -EINVAL (or -EPERM for read-only
        # F_ADD_SEALS) and never receive fake success; only state == 14 memfds
        # delegate to MemfdGetSeals / MemfdAddSeals while keeping the OFD guard.
        self.assertNotRegex(body, r"\breturn\s+0\s*;")
        self.assertRegex(body, r"if\s*\(\s*!fd_writable\s*\)\s*\{[^}]*return\s+kEPERM\s*;", re.S)
        self.assertIn("i64 rc = kEINVAL;", body)
        self.assertRegex(
            body,
            r"if\s*\(\s*acquired->snapshot\.state\s*==\s*14\s*\)\s*\{[^}]*"
            r"rc\s*=\s*\(\s*cmd\s*==\s*1034\s*\)\s*\?\s*MemfdGetSeals\(memfd_idx\)\s*:\s*"
            r"MemfdAddSeals\(memfd_idx,\s*arg,\s*fd_writable\)\s*;",
            re.S,
        )


if __name__ == "__main__":
    unittest.main()
