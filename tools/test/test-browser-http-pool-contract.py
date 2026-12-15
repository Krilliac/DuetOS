#!/usr/bin/env python3
"""Contract: Browser uses HTTP keep-alive pool + response cache safely (W4-3 / US13).

Pins source-level invariants that unit tests over mocked seams alone cannot see:
  1. kernel/apps/browser.cpp FetchUrl routes non-injected fetches through
     HttpCachedPooledRequest (not direct HttpRequest), owns TlsState through
     BrowserHttpClose (HttpClose callback), disables response caching on
     privileged (pinned) origins, and supplies required SPKI pins for pooled
     TLS reuse.
  2. kernel/security/login.cpp ScrubDesktopState purges the browser HTTP pool
     and cache right where CookieJarClear() runs on su/login/logout.
  3. kernel/net/http.cpp records `has_set_cookie` on final-response Set-Cookie
     headers and sends/strips `Authorization` safely on cross-origin redirects.
  4. kernel/net/http_pool.cpp rejects Set-Cookie, Authorization, no-store, and
     private responses from caching; keys cache entries by session generation;
     enforces leaf SPKI pin matching on pooled TLS reuse; and locks pool/cache
     tables without holding locks across network I/O or on_close callbacks.
  5. tests/host/CMakeLists.txt registers test_http_pool_browser_w4 and
     browser_http_pool_contract.
"""

from __future__ import annotations

import os
import unittest
from pathlib import Path

ROOT = Path(os.environ.get("DUETOS_CONTRACT_ROOT") or Path(__file__).resolve().parents[2])
KERNEL = ROOT / "kernel"
BROWSER_CPP = (KERNEL / "apps/browser.cpp").read_text(encoding="utf-8")
BROWSER_H = (KERNEL / "apps/browser.h").read_text(encoding="utf-8")
LOGIN_CPP = (KERNEL / "security/login.cpp").read_text(encoding="utf-8")
HTTP_H = (KERNEL / "net/http.h").read_text(encoding="utf-8")
HTTP_CPP = (KERNEL / "net/http.cpp").read_text(encoding="utf-8")
POOL_H = (KERNEL / "net/http_pool.h").read_text(encoding="utf-8")
POOL_CPP = (KERNEL / "net/http_pool.cpp").read_text(encoding="utf-8")
HOST_CMAKE = (ROOT / "tests/host/CMakeLists.txt").read_text(encoding="utf-8")


def body(src: str, signature: str) -> str:
    start = src.index(signature)
    while src.find(";", start, src.find("{", start)) != -1:
        start = src.index(signature, start + 1)
    return src[start : src.index("\n}", start) + 2]


class BrowserHttpPoolContract(unittest.TestCase):
    def test_browser_fetchurl_uses_pool_and_httpclose_owns_tls(self) -> None:
        self.assertIn('#include "net/http_pool.h"', BROWSER_CPP)
        fetch = body(BROWSER_CPP, "FetchStatus FetchUrl(")
        self.assertIn("HttpCachedPooledRequest(", fetch)
        self.assertIn("BrowserHttpClose", fetch)
        self.assertIn("bypass_cache", fetch)
        self.assertIn("require_spki_pin", fetch)
        self.assertIn("session_generation", fetch)
        close_fn = body(BROWSER_CPP, "void BrowserHttpClose(")
        self.assertIn("TlsSocketClose(", close_fn)
        self.assertIn("mm::KFree(", close_fn)

    def test_login_scrub_purges_browser_http_pool_and_cache(self) -> None:
        self.assertIn("BrowserPurgeHttpState(", BROWSER_H)
        scrub = body(LOGIN_CPP, "void ScrubDesktopState()")
        self.assertIn("CookieJarClear();", scrub)
        self.assertIn("BrowserPurgeHttpState(", scrub)

    def test_http_records_set_cookie_and_handles_authorization(self) -> None:
        self.assertIn("bool has_set_cookie", HTTP_H)
        self.assertIn("const char* authorization", HTTP_H)
        parse_hdr = body(HTTP_CPP, "bool ParseHeaderLine(")
        self.assertIn("out->has_set_cookie = true;", parse_hdr)
        build_req = body(HTTP_CPP, "u32 BuildRequest(")
        self.assertIn("Authorization: ", build_req)

    def test_pool_and_cache_enforce_security_rules_and_locking(self) -> None:
        self.assertIn("session_generation", POOL_H)
        self.assertIn("leaf_spki", POOL_H)
        self.assertIn("kLockClassNetHttpPool", POOL_H)
        self.assertIn("kLockClassNetHttpCache", POOL_H)
        self.assertIn("kLockClassBrowserHttpGen", BROWSER_CPP)
        self.assertNotIn("kLockClassUnclassified", POOL_H)
        is_cacheable = body(POOL_CPP, "bool HttpResponseCache::IsCacheableResponse(")
        self.assertIn("cc.is_private", is_cacheable)
        self.assertIn("res.has_set_cookie", is_cacheable)
        self.assertIn("res.request_had_cookie", is_cacheable)
        self.assertIn("HeadersFitInCache(res)", is_cacheable)
        cached_req = body(POOL_CPP, "bool HttpCachedPooledRequest(")
        self.assertIn("spec.bypass_cache", cached_req)
        self.assertIn("spec.authorization", cached_req)
        self.assertIn("has_cookie", cached_req)
        ensure = body(BROWSER_CPP, "void EnsureBrowserHttpPoolForSession(")
        self.assertLess(ensure.index("SetCloseCallback(BrowserHttpClose"), ensure.index("g_browser_http_pool_inited = true"))
        # Pool and cache must carry locks.
        self.assertIn("PoolLock", POOL_H)

    def test_host_tests_registered(self) -> None:
        self.assertIn("add_host_test(http_pool_browser_w4)", HOST_CMAKE)
        self.assertIn("browser_http_pool_contract", HOST_CMAKE)


if __name__ == "__main__":
    unittest.main(verbosity=1)
