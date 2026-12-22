#!/usr/bin/env python3
"""Contract: one browser fetch is bounded in time and stack, and logs no URL.

browser.cpp cannot be linked into a host test, so this pins the wiring around
the units that test_http_fetch_hardening, test_dns_retry_callers and
test_tls_revocation_fetch exercise for real:
  1. every network entry point arms a FetchGuard, and both socket reads poll it
     (a trickling server cannot hold the browser, Stop and logout end a fetch);
  2. no HttpResult temporary (37 KiB) is built on a 128 KiB worker stack, and
     the compiler enforces a frame limit on the files of that call chain;
  3. a landed URL that does not fit is refused, and no landed URL is logged.
"""

from __future__ import annotations

import os
import re
import unittest
from pathlib import Path

ROOT = Path(os.environ.get("DUETOS_CONTRACT_ROOT") or Path(__file__).resolve().parents[2])


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def body(src: str, signature: str) -> str:
    """Text of the first DEFINITION (not a declaration) starting with signature."""
    start = src.index("\n" + signature) + 1
    while src.find(";", start, src.find("{", start)) != -1:
        start = src.index("\n" + signature, start) + 1
    return src[start : src.index("\n}", start) + 2]


def function_bodies(src: str) -> dict[str, str]:
    """name -> text (comments stripped) of every function defined at column 0."""
    src = re.sub(r"//[^\n]*", "", src)
    out: dict[str, str] = {}
    for m in re.finditer(r"^[A-Za-z_][\w:<>*& ]*?[ *&](\w+)\([^;{}]*\)\n\{\n.*?^\}", src, re.M | re.S):
        out[m.group(1)] = out.get(m.group(1), "") + m.group(0)
    return out


BROWSER = read("kernel/apps/browser.cpp")
TLS = read("kernel/net/tls_socket.cpp")
REVOCATION = read("kernel/net/tls_revocation_net.cpp")


class BrowserFetchLimits(unittest.TestCase):
    def test_every_network_entry_point_arms_the_guard(self) -> None:
        self.assertIn("FetchGuardScope", body(BROWSER, "void DoFetch("))
        # Every function that resolves a name or opens a connection arms the
        # guard, or is used only by functions that do (connect hooks).
        functions = function_bodies(BROWSER)
        self.assertGreater(len(functions), 200)
        pending = {"ResolveHost", "OpenTransport"}
        armed: set[str] = set()
        seen: set[str] = set()
        while pending:
            callee = pending.pop()
            seen.add(callee)
            users = {n for n, b in functions.items() if n != callee and re.search(rf"\b{callee}\b", b)}
            self.assertTrue(users, f"{callee} opens the network and nothing guarded uses it")
            for user in users - seen:
                if "FetchGuardScope" in functions[user]:
                    armed.add(user)
                else:
                    pending.add(user)
        self.assertLessEqual({"FetchUrl", "PrivFetchTransport", "BrowserRemoteLlmTransport"}, armed)

    def test_reads_and_dns_poll_the_guard(self) -> None:
        self.assertIn("BrowserFetchInterrupted", body(BROWSER, "i64 PlainTransportRead("))
        self.assertIn("BrowserFetchInterrupted()", body(BROWSER, "bool ResolveHost("))
        self.assertIn("BrowserFetchInterrupted()", body(BROWSER, "FetchStatus OpenTransport("))
        self.assertIn("TlsSocketSetInterruptCheck(BrowserFetchInterrupted)", body(BROWSER, "void InstallTlsVerifierOnce("))
        self.assertIn("TlsSocketSetIdleLimit(BrowserFetchIdleTicks)", body(BROWSER, "void InstallTlsVerifierOnce("))
        self.assertIn("TlsSocketInterrupted", body(TLS, "i64 SocketTransportRead("))
        self.assertIn("TlsSocketInterrupted()", body(REVOCATION, "bool ResolveIpv4("))
        self.assertIn("TlsSocketInterrupted()", body(REVOCATION, "i64 SockRead("))
        # Polling only works if the socket itself wakes up that often.
        for src in (BROWSER, TLS, REVOCATION):
            self.assertRegex(src, r"SocketSetRecvTimeout\([^;]*kStreamRecvPollTicks\)")

    def test_stop_and_logout_cancel_the_fetch(self) -> None:
        for fn in ("void RequestStopLocked(", "void BrowserResetForLogout("):
            self.assertIn("FetchCancelAllLocked()", body(BROWSER, fn), fn)
        self.assertIn("RequestStopLocked()", body(BROWSER, "void ClickReload("))
        # Any other way to stop a load goes through RequestStopLocked too, or
        # the worker would sit out its network wait first.
        self.assertEqual(BROWSER.count("stop_requested = true"), 2)

    def test_page_fetch_stops_at_its_buffer(self) -> None:
        self.assertIn("spec->stop_at_cap = allow_truncate;", body(BROWSER, "FetchStatus FetchUrl("))

    def test_no_http_result_temporary_on_the_stack(self) -> None:
        for path in sorted((ROOT / "kernel").rglob("*.cpp")):
            text = path.read_text(encoding="utf-8", errors="replace")
            self.assertIsNone(re.search(r"\*\w+ = (\w+::)*HttpResult\{\}", text), str(path.relative_to(ROOT)))
        self.assertNotRegex(body(BROWSER, "bool PrivFetchTransport("), r"HttpResult \w+\{\}")

    def test_compiler_enforces_the_frame_limit(self) -> None:
        cmake = read("kernel/CMakeLists.txt")
        m = re.search(r"set_property\(SOURCE([^)]*)APPEND PROPERTY COMPILE_OPTIONS -Wframe-larger-than=(\d+)", cmake)
        self.assertIsNotNone(m, "no -Wframe-larger-than on the fetch call chain")
        for rel in ("apps/browser.cpp", "net/http.cpp", "net/http_pool.cpp", "net/tls_revocation_net.cpp"):
            self.assertIn(rel, m.group(1))
        self.assertLessEqual(int(m.group(2)), 16384)

    def test_start_fetch_refuses_before_it_copies(self) -> None:
        start = body(BROWSER, "void StartFetch(")
        self.assertLess(start.index("StrLen(url) >= kUrlCap"), start.index("StrCopyCap(g_state.url, kUrlCap, url)"))

    def test_landed_url_is_refused_or_hidden(self) -> None:
        self.assertIn("!LandedUrlUsable(result->final_url, final_url_cap)", body(BROWSER, "FetchStatus FetchUrl("))
        for m in re.finditer(r"KLOG_\w+\([^;]*;", BROWSER):
            self.assertNotRegex(m.group(0), r"effective_url|final_url|[^_]url\)", m.group(0))


if __name__ == "__main__":
    unittest.main(verbosity=1)
