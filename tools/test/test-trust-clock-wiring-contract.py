#!/usr/bin/env python3
"""Contract: the trust-clock call sites from lane LSEC-sec-crypto.

WHY
    tests/host/test_realtime_floor.cpp pins the pure helpers
    (time/realtime_floor.h); these checks pin that the kernel still calls
    them, so reverting a call site would not leave the host test green.
    1  BrowserCertVerify must take its x509 clock from RealtimeUnixFloored.
    2  RevocationNowUnix (OCSP / CRL freshness) must too.
    3  NtpOnUdp must convert the transmit timestamp through NtpSecondsToUnix
       (era pivot) and must not subtract the 1900 offset by hand.
    4  The Settings NTP branch must call NtpStepAllowed before RtcWrite.

USAGE
    python3 tools/test/test-trust-clock-wiring-contract.py
"""

from __future__ import annotations

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
K = ROOT / "kernel"


def body(src: str, signature: str) -> str:
    start = src.index(signature)
    brace = src.index("{", start)
    depth = 0
    for i in range(brace, len(src)):
        if src[i] == "{":
            depth += 1
        elif src[i] == "}":
            depth -= 1
            if depth == 0:
                return src[brace : i + 1]
    raise AssertionError("unbalanced braces after " + signature)


def read(rel: str) -> str:
    return (K / rel).read_text(encoding="utf-8")


class TrustClockWiring(unittest.TestCase):
    def test_browser_cert_verify_uses_floored_clock(self) -> None:
        b = body(read("apps/browser.cpp"), "bool BrowserCertVerify(")
        self.assertIn("RealtimeUnixFloored", b)
        self.assertNotIn("NowUnix()", b)

    def test_revocation_now_uses_floored_clock(self) -> None:
        b = body(read("net/tls_revocation_net.cpp"), "u64 RevocationNowUnix()")
        self.assertIn("RealtimeUnixFloored", b)

    def test_ntp_reply_is_era_pivoted(self) -> None:
        b = body(read("net/stack.cpp"), "void NtpOnUdp(")
        self.assertIn("NtpSecondsToUnix", b)
        self.assertNotIn("kNtpToUnixEpochOffset", b)

    def test_settings_ntp_checks_step_before_rtc_write(self) -> None:
        src = read("apps/settings_datetime.cpp")
        branch = src[src.index("c == 'n' || c == 'N'") :]
        guard = branch.index("if (!duetos::time::NtpStepAllowed(")
        write = branch.index("RtcWrite(&t)")
        self.assertLess(guard, write)


if __name__ == "__main__":
    unittest.main()
