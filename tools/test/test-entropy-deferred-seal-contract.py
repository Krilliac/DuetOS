#!/usr/bin/env python3
"""Contract: entropy-readiness CPU seed health check and deferred-seal wiring (w3s-a7).

Pins four load-bearing invariants that unit tests over mocked seams alone
cannot enforce:
  1. kernel/util/random.cpp SeedDrbgFromCpuLocked runs CreditHealthCheck()
     before CreditLocked(), and RandomInit demotes a health-failed CPU RNG off
     raw RDRAND/RDSEED draws so a stuck-at-constant CPU RNG cannot make
     RandomIsSeeded() return true.
  2. kernel/core/boot_bringup.cpp BootBringupDevices registers the deferred-seal
     handler BEFORE VirtioInit(), checks both AuthSyncPersisted() and
     RbacSyncPersisted() return values (no discarded saves, klog-only without
     raw SerialWrite), and calls PersistenceFlushDeferredSeals() AFTER
     VirtioInit().
  3. kernel/drivers/virtio/virtio.cpp RegisterVirtioModule calls
     PersistenceFlushDeferredSeals() AFTER VirtioInit() inside the
     drivers/virtio fault-domain init callback so late seeding on a domain
     restart flushes refused boot-time seals.
  4. kernel/security/persistence.cpp PersistenceFlushDeferredSeals checks for a
     null handler before claiming the deferred marker, and re-arms the marker
     with a WARN when the handler reports failure.

DUETOS_CONTRACT_ROOT overrides the repo root for RED mutation proofs.
"""

from __future__ import annotations

import os
import re
import unittest
from pathlib import Path


ROOT = Path(os.environ.get("DUETOS_CONTRACT_ROOT") or Path(__file__).resolve().parents[2])


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def strip_cpp_comments(source: str) -> str:
    # Blank // and /* */ comments while preserving string literals and newlines.
    out: list[str] = []
    i = 0
    n = len(source)
    while i < n:
        ch = source[i]
        if ch == '"':
            j = i + 1
            while j < n:
                if source[j] == "\\" and j + 1 < n:
                    j += 2
                elif source[j] == '"':
                    j += 1
                    break
                else:
                    j += 1
            out.append(source[i:j])
            i = j
        elif ch == "'" and i + 1 < n:
            j = i + 1
            while j < n:
                if source[j] == "\\" and j + 1 < n:
                    j += 2
                elif source[j] == "'":
                    j += 1
                    break
                else:
                    j += 1
            out.append(source[i:j])
            i = j
        elif ch == "/" and i + 1 < n and source[i + 1] == "/":
            j = source.find("\n", i)
            if j < 0:
                j = n
            out.append(" " * (j - i))
            i = j
        elif ch == "/" and i + 1 < n and source[i + 1] == "*":
            j = source.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append("".join("\n" if c == "\n" else " " for c in source[i:j]))
            i = j
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def function_body(source: str, signature: str) -> str:
    start = source.find(signature)
    if start < 0:
        raise AssertionError(f"missing {signature!r}")
    brace = source.find("{", start)
    if brace < 0:
        raise AssertionError(f"missing opening brace for {signature!r}")
    depth = 0
    for i in range(brace, len(source)):
        if source[i] == "{":
            depth += 1
        elif source[i] == "}":
            depth -= 1
            if depth == 0:
                return source[brace : i + 1]
    raise AssertionError(f"unterminated {signature!r}")


class EntropyDeferredSealContract(unittest.TestCase):
    def test_cpu_seed_runs_credit_health_check_and_demotes(self) -> None:
        random_src = strip_cpp_comments(read("kernel/util/random.cpp"))
        seed_fn = function_body(random_src, "SeedDrbgFromCpuLocked(")
        hc = seed_fn.find("CreditHealthCheck(")
        cr = seed_fn.find("CreditLocked(")
        self.assertGreaterEqual(hc, 0, "SeedDrbgFromCpuLocked must call CreditHealthCheck")
        self.assertGreaterEqual(cr, 0, "SeedDrbgFromCpuLocked must call CreditLocked")
        self.assertLess(hc, cr, "CreditHealthCheck must precede CreditLocked in SeedDrbgFromCpuLocked")
        init_fn = function_body(random_src, "void RandomInit()")
        self.assertIn("g_tier = EntropyTier::Splitmix;", init_fn)
        self.assertIn("KLOG_WARN(", init_fn)

    def test_boot_bringup_registers_checked_handler_and_flushes_after_virtio(self) -> None:
        boot_src = strip_cpp_comments(read("kernel/core/boot_bringup.cpp"))
        devices_fn = function_body(boot_src, "void BootBringupDevices(")
        reg_pos = devices_fn.find("PersistenceSetDeferredSealHandler(")
        virtio_pos = devices_fn.find("duetos::drivers::virtio::VirtioInit();")
        flush_pos = devices_fn.find("PersistenceFlushDeferredSeals();")
        self.assertGreaterEqual(reg_pos, 0, "BootBringupDevices must register deferred-seal handler")
        self.assertGreaterEqual(virtio_pos, 0, "BootBringupDevices must call VirtioInit")
        self.assertGreaterEqual(flush_pos, 0, "BootBringupDevices must call PersistenceFlushDeferredSeals")
        self.assertLess(reg_pos, virtio_pos, "handler must be registered before VirtioInit")
        self.assertLess(virtio_pos, flush_pos, "PersistenceFlushDeferredSeals must run after VirtioInit")

        handler_body = function_body(devices_fn[reg_pos:], "[]()")
        self.assertIn("AuthSyncPersisted()", handler_body)
        self.assertIn("RbacSyncPersisted()", handler_body)
        self.assertIsNone(
            re.search(r"\(\s*void\s*\)\s*(?:duetos::core::)?AuthSyncPersisted\s*\(", handler_body),
            "deferred-seal handler must not discard AuthSyncPersisted() result",
        )
        self.assertIsNone(
            re.search(r"\(\s*void\s*\)\s*(?:duetos::security::)?RbacSyncPersisted\s*\(", handler_body),
            "deferred-seal handler must not discard RbacSyncPersisted() result",
        )
        self.assertNotIn("SerialWrite(", handler_body, "deferred-seal handler must use klog only, not raw SerialWrite")
        self.assertIn("return false;", handler_body)
        self.assertIn("return true;", handler_body)

    def test_virtio_domain_restart_flushes_deferred_seals(self) -> None:
        virtio_src = strip_cpp_comments(read("kernel/drivers/virtio/virtio.cpp"))
        reg_fn = function_body(virtio_src, "RegisterVirtioModule()")
        init_cb = function_body(reg_fn, "[]() -> ::duetos::core::Result<void>")
        virtio_pos = init_cb.find("VirtioInit();")
        flush_pos = init_cb.find("PersistenceFlushDeferredSeals();")
        self.assertGreaterEqual(virtio_pos, 0, "drivers/virtio init callback must call VirtioInit")
        self.assertGreaterEqual(flush_pos, 0, "drivers/virtio init callback must call PersistenceFlushDeferredSeals")
        self.assertLess(virtio_pos, flush_pos, "PersistenceFlushDeferredSeals must run after VirtioInit")

    def test_flush_preserves_marker_on_null_or_failed_handler(self) -> None:
        pers_src = strip_cpp_comments(read("kernel/security/persistence.cpp"))
        flush_fn = function_body(pers_src, "bool PersistenceFlushDeferredSeals()")
        null_pos = flush_fn.find("handler == nullptr")
        take_pos = flush_fn.find("PersistenceTakeDeferredSeal()")
        rearm_pos = flush_fn.find("ExchangeRefusedUnseeded(1u)")
        self.assertGreaterEqual(null_pos, 0)
        self.assertGreaterEqual(take_pos, 0)
        self.assertGreaterEqual(rearm_pos, 0)
        self.assertLess(null_pos, take_pos, "must check handler == nullptr before claiming marker")
        self.assertLess(take_pos, rearm_pos, "must re-arm marker if handler() fails after claiming")
        self.assertIn("KLOG_WARN(", flush_fn)


if __name__ == "__main__":
    unittest.main()
