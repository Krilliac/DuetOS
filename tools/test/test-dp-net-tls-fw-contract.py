#!/usr/bin/env python3
"""Hostile structural contract for Deep Pass lane FIX-dp-net-tls-fw.

Covers all 6 findings:
  - gm:s29:00: FwEvaluate never calls NotifyShowKind/CompositorLock on packet path;
               denial toasts queue under g_firewall_lock and drain asynchronously.
  - gm:s31:00: TLS 1.2 fails closed when cert_verify_cb or ocsp_staple_cb is null.
  - gm:s38:00: shell_wget.cpp installs x509::Verify-backed cert_verify_cb and wipes secrets.
  - gm:s33:00: x509_verify.cpp excludes synthetic fixture roots from production TrustStoreAt.
  - gm:s31:01: socket.cpp pins loopback/AF_UNIX pipe ops across concurrent SocketShutdown.
  - gm:s31:02: socket.{h,cpp} validates AF_UNIX peer family + generation and clears is_ipv6/src_ip6.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def code_only(source: str) -> str:
    masked = list(source)

    def blank(begin: int, end: int) -> None:
        for i in range(begin, end):
            if masked[i] not in "\r\n":
                masked[i] = " "

    i = 0
    n = len(source)
    while i < n:
        if source.startswith("//", i):
            end = source.find("\n", i + 2)
            end = n if end < 0 else end
            blank(i, end)
            i = end
            continue
        if source.startswith("/*", i):
            end = source.find("*/", i + 2)
            if end < 0:
                raise AssertionError("unterminated block comment")
            end += 2
            blank(i, end)
            i = end
            continue
        if source[i] == '"' or (source[i] == "'" and not (i > 0 and source[i - 1].isalnum())):
            q = source[i]
            end = i + 1
            while end < n:
                if source[end] == "\\":
                    end += 2
                    continue
                if source[end] == q:
                    end += 1
                    break
                end += 1
            else:
                raise AssertionError("unterminated string literal")
            blank(i, end)
            i = end
            continue
        i += 1
    return "".join(masked)


def matching(source: str, opening: int, left: str, right: str) -> int:
    depth = 0
    for i in range(opening, len(source)):
        if source[i] == left:
            depth += 1
        elif source[i] == right:
            depth -= 1
            if depth == 0:
                return i
    raise AssertionError(f"unterminated {left}{right}")


def function_body(source_text: str, name: str) -> str:
    source = code_only(source_text)
    for m in re.finditer(rf"\b{re.escape(name)}\s*\(", source):
        op = source.find("(", m.start())
        cp = matching(source, op, "(", ")")
        tail = source[cp + 1 :]
        if re.match(r"\s*(?:const\b\s*)?(?:noexcept\b\s*)?\{", tail):
            ob = source.find("{", cp + 1)
            return source[ob + 1 : matching(source, ob, "{", "}")]
    raise AssertionError(f"missing function definition: {name}")


class DpNetTlsFwContractTests(unittest.TestCase):
    def test_gm_s29_00_firewall_defers_toast_off_packet_path(self) -> None:
        fw = read("kernel/net/firewall.cpp")
        fw_h = read("kernel/net/firewall.h")
        self.assertIn("FwDrainPendingToasts", fw_h, "missing FwDrainPendingToasts in firewall.h")
        self.assertIn("FwPendingToastCount", fw_h, "missing FwPendingToastCount in firewall.h")
        eval_body = function_body(fw, "FwEvaluate")
        self.assertNotIn("NotifyShowKind", eval_body, "FwEvaluate must not call NotifyShowKind")
        self.assertNotIn("CompositorLock", eval_body, "FwEvaluate must not call CompositorLock")
        self.assertIn("EnqueuePendingToastLocked", eval_body, "FwEvaluate must enqueue toast")
        self.assertIn("WaitQueueWakeOne", eval_body, "FwEvaluate must wake toast worker")
        drain_body = function_body(fw, "FwDrainPendingToasts")
        self.assertIn("SpinLockAcquire(g_firewall_lock)", drain_body, "drain must lock g_firewall_lock")
        self.assertIn("SpinLockRelease(g_firewall_lock", drain_body, "drain must unlock g_firewall_lock")
        self.assertIn("CompositorLock()", drain_body, "drain must hold CompositorLock around NotifyShowKind")
        self.assertIn("NotifyShowKind(", drain_body, "drain must call NotifyShowKind")
        self.assertIn("CompositorUnlock()", drain_body, "drain must release CompositorLock")
        self.assertLess(drain_body.find("SpinLockRelease(g_firewall_lock"), drain_body.find("CompositorLock()"))
        worker_body = function_body(fw, "FwToastWorkerEntry")
        self.assertIn("FwDrainPendingToasts", worker_body, "worker must call FwDrainPendingToasts")
        self.assertIn("WaitQueueBlockTimeout", worker_body, "worker must park with WaitQueueBlockTimeout")

    def test_gm_s31_00_tls12_callbacks_fail_closed(self) -> None:
        tls_cpp = read("kernel/net/tls.cpp")
        dispatch = function_body(tls_cpp, "DispatchServerHandshake")
        self.assertNotRegex(dispatch, r"c->cert_verify_cb\s*!=\s*nullptr\s*&&", "cert_verify_cb fails open")
        self.assertNotRegex(dispatch, r"c->ocsp_staple_cb\s*!=\s*nullptr\s*&&", "ocsp_staple_cb fails open")
        self.assertGreaterEqual(len(re.findall(r"c->cert_verify_cb\s*==\s*nullptr", dispatch)), 2)
        self.assertRegex(dispatch, r"c->ocsp_staple_cb\s*==\s*nullptr")

    def test_gm_s38_00_wget_verifies_tls_certificates_and_wipes_secrets(self) -> None:
        wget = read("kernel/shell/shell_wget.cpp")
        self.assertIn('#include "net/x509_verify.h"', wget, "shell_wget.cpp must include x509_verify.h")
        self.assertIn('#include "time/timekeeper.h"', wget, "shell_wget.cpp must include timekeeper.h")
        verify_body = function_body(wget, "WgetVerifyCertificateBody")
        self.assertIn("x509::Verify(", verify_body, "WgetVerifyCertificateBody must call x509::Verify")
        self.assertIn("RealtimeUnixFloored()", verify_body, "WgetVerifyCertificateBody must use RealtimeUnixFloored")
        hs_body = function_body(wget, "TlsHandshakeOverSocket")
        self.assertIn("cert_verify_cb", hs_body, "TlsHandshakeOverSocket must install cert_verify_cb")
        self.assertIn("WgetVerifyCertificateBody", hs_body, "TlsHandshakeOverSocket must wire WgetVerifyCertificateBody")
        self.assertIn("ConnectionSetEcdheKey", hs_body, "TlsHandshakeOverSocket must seed ECDHE key")
        fetch_body = function_body(wget, "DoHttpsFetch")
        self.assertIn("ConnectionWipeSecrets", fetch_body, "DoHttpsFetch must wipe TLS secrets")

    def test_gm_s33_00_x509_production_store_excludes_fixture_roots(self) -> None:
        x509 = code_only(read("kernel/net/x509_verify.cpp"))
        self.assertNotIn("kFixtureAnchors", x509, "kFixtureAnchors must not be in production trust store")
        self.assertRegex(x509, r"constexpr\s+u32\s+kTrustStoreCount\s*=\s*kRealRootCount\s*;")
        selftest = function_body(read("kernel/net/x509_verify.cpp"), "X509VerifySelfTest")
        self.assertIn("Verify(kFixtureLeafDer", selftest, "selftest must assert production store rejects RSA fixture")
        self.assertIn("Verify(kEcFixtureLeafDer", selftest, "selftest must assert production store rejects EC fixture")

    def test_gm_s31_01_socket_pins_loopback_pipes_across_shutdown(self) -> None:
        sock_h = code_only(read("kernel/net/socket.h"))
        sock_cpp = read("kernel/net/socket.cpp")
        for field in (
            "loopback_pipe_recv_ops",
            "loopback_pipe_send_ops",
            "loopback_pipe_recv_release_due",
            "loopback_pipe_send_release_due",
        ):
            self.assertIn(field, sock_h, f"missing {field} in socket.h")
        for fn in (
            "SocketSendStream",
            "SocketRecvStream",
            "SocketPollEvents",
            "SocketStreamReadReady",
            "SocketStreamWriteReady",
            "SocketSendStreamNonblocking",
            "SocketRecvStreamNonblocking",
        ):
            self.assertIn("LoopbackPipeOpGuard", function_body(sock_cpp, fn), f"{fn} missing LoopbackPipeOpGuard")
        shut = function_body(sock_cpp, "SocketShutdown")
        self.assertIn("loopback_pipe_recv_release_due", shut, "SocketShutdown must defer recv pipe release")
        self.assertIn("loopback_pipe_send_release_due", shut, "SocketShutdown must defer send pipe release")

    def test_gm_s31_02_unix_dgram_checks_family_generation_and_clears_v6(self) -> None:
        sock_h = code_only(read("kernel/net/socket.h"))
        sock_cpp = read("kernel/net/socket.cpp")
        self.assertIn("unix_peer_generation", sock_h, "missing unix_peer_generation in socket.h")
        send_body = function_body(sock_cpp, "SocketSendUnixDgram")
        self.assertIn("target.family != kSocketDomainUnix", send_body, "missing family check in SocketSendUnixDgram")
        self.assertIn("unix_peer_generation", send_body, "missing generation check in SocketSendUnixDgram")
        self.assertIn("d.is_ipv6 = false;", send_body, "missing d.is_ipv6 = false in SocketSendUnixDgram")
        self.assertIn("d.src_ip6 = {};", send_body, "missing d.src_ip6 = {} in SocketSendUnixDgram")
        alloc_body = function_body(sock_cpp, "SocketAllocForOwner")
        self.assertIn("rx[i] = SocketDgram{};", alloc_body, "SocketAllocForOwner must zero-init udp_rx")
        peer_ref = function_body(sock_cpp, "SocketUnixPeerRef")
        self.assertIn("peer.family != kSocketDomainUnix", peer_ref, "missing family check in SocketUnixPeerRef")
        self.assertIn("unix_peer_generation", peer_ref, "missing generation check in SocketUnixPeerRef")

    def test_userland_socket_entry_points_charge_the_caller(self) -> None:
        # The host tests drive SocketAllocForOwner; nothing there links the
        # two syscall files, so pin the pid each entry point passes.
        native = code_only(read("kernel/syscall/syscall.cpp"))
        create = native[native.index("case kSockOpCreate:") : native.index("case kSockOpBind:")]
        self.assertRegex(create, r"SocketAllocForOwner\([^;]*\bcaller_pid\);")
        linux = read("kernel/subsystems/linux/syscall_socket.cpp")
        self.assertRegex(function_body(linux, "DoSocket"), r"SocketAllocForOwner\([^;]*p->pid\)")
        self.assertRegex(function_body(linux, "DoSocketpair"), r"SocketPairUnix\([^;]*p->pid\b")
        for source in (native, code_only(linux)):
            self.assertNotRegex(source, r"\bSocketAlloc\(")
        # The process's own cap is EMFILE to a Linux caller; ENFILE says the
        # system table is full.
        for name in ("DoSocket", "DoSocketpair"):
            self.assertRegex(function_body(linux, name), r"kSocketAllocOwnerLimit\s*\?\s*kEMFILE\s*:\s*kENFILE")


if __name__ == "__main__":
    unittest.main(verbosity=2)
