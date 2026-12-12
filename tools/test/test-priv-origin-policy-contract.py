#!/usr/bin/env python3
"""DP-22 contract: privileged browser origins come only from the signed policy.

1. No compiled-in privileged origin: the per-rule predicate and the browser
   enforcement path carry no origin literal, and the unsigned runtime pin
   setters (SpkiPinConfigure*) do not exist anywhere in the kernel.
2. The committed fixture header kernel/web/priv_origin_policy_test_vectors.h is
   exactly what tools/build/priv-origin-sign.py produces (RSA-PKCS1-v1.5 is
   deterministic, so every fixture except the throwaway-key one must match
   byte for byte).
3. The tool refuses malformed origin specs before signing anything.

Needs python3 `cryptography` (same dependency as tools/build/fw-sign.py).
"""

from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FAILURES: list[str] = []


def check(cond: bool, msg: str) -> None:
    if not cond:
        FAILURES.append(msg)


def no_compiled_origin() -> None:
    pred_path = ROOT / "kernel/apps/browser/privileged/origin_predicate.cpp"
    pred = re.sub(r"//[^\n]*", "", pred_path.read_text(encoding="utf-8"))  # comments may cite examples
    check('"claude.ai"' not in pred and '"/code"' not in pred,
          "origin_predicate.cpp still hard-codes a privileged host/path")
    browser = (ROOT / "kernel/apps/browser.cpp").read_text(encoding="utf-8")
    enforcement = browser[browser.find("struct PrivUrlView"):browser.find("bool CurrentUrlIsPrivilegedOrigin()")]
    check(enforcement != "", "browser.cpp: PrivUrlView..CurrentUrlIsPrivilegedOrigin block not found")
    check("claude.ai" not in enforcement, "browser.cpp enforcement path names a privileged host")
    check("PrivOriginPolicyActive()" in enforcement, "browser.cpp enforcement does not consult the signed policy")
    for path in (ROOT / "kernel").rglob("*.[ch]*"):
        if path.suffix not in (".h", ".cpp"):
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        if re.search(r"\bSpkiPinConfigure\w*\b", text):
            FAILURES.append(f"{path.relative_to(ROOT)}: unsigned runtime pin setter SpkiPinConfigure* is back")


def header_arrays(text: str) -> dict[str, bytes]:
    arrays = {}
    for m in re.finditer(r"inline constexpr u8 (k\w+)\[\] = \{(.*?)\};", text, re.S):
        arrays[m.group(1)] = bytes(int(v, 16) for v in re.findall(r"0x([0-9A-Fa-f]{2})", m.group(2)))
    return arrays


def fixture_in_sync(tool) -> None:
    from cryptography.hazmat.primitives import serialization

    key = serialization.load_pem_private_key(
        (ROOT / "tools/build/fw-signing-keys/dev-fw-signing-private.pem").read_bytes(), password=None)
    payload = tool.build_payload(tool.FIXTURE_VERSION, tool._fixture_entries())
    bad = bytearray(payload)
    bad[tool.HEADER_BYTES:tool.HEADER_BYTES + 9] = b"Claude.AI"
    expected = {
        "kPolicyFixtureValid": tool.sign_policy(payload, key, 1),
        "kPolicyFixtureUnsigned": tool.build_envelope(payload),
        "kPolicyFixtureBadEntry": tool.sign_policy(bytes(bad), key, 1),
        "kPolicyFixtureWrongType": tool.sign_policy(payload, key, 1, short_name=b"ath9k-htc-custom", family=3),
    }
    committed = header_arrays((ROOT / "kernel/web/priv_origin_policy_test_vectors.h").read_text(encoding="utf-8"))
    for name, blob in expected.items():
        check(committed.get(name) == blob, f"{name} in priv_origin_policy_test_vectors.h is stale; re-run "
              "tools/build/priv-origin-sign.py --emit-test-fixture")
    wrong = committed.get("kPolicyFixtureWrongKey", b"")
    valid = expected["kPolicyFixtureValid"]
    check(len(wrong) == len(valid) and wrong[:-256] == valid[:-256] and wrong[-256:] != valid[-256:],
          "kPolicyFixtureWrongKey must be the valid policy with a different signature")


def tool_rejects_bad_specs(tool) -> None:
    pin = "12" * 32
    bad_specs = [
        [f"Claude.ai/code caps=all pin={pin}"],          # uppercase host
        [f"claude.ai/code/ caps=all pin={pin}"],         # trailing slash
        [f"claude.ai/code/../x caps=all pin={pin}"],     # dot segment
        [f"claude.ai/code pin={pin}"],                   # no caps
        [f"claude.ai/code caps=root pin={pin}"],         # unknown cap
        ["claude.ai/code caps=all pin=" + "00" * 32],     # placeholder pin
        ["claude.ai/code caps=all"],                      # no pin
        [f"claude.ai:0/code caps=all pin={pin}"],         # port 0
        [f"claude.ai/code caps=all pin={pin}"] * 2,       # duplicate origin
        [f"h{i}.test/x caps=net pin={pin}" for i in range(5)],  # too many origins
    ]
    for specs in bad_specs:
        try:
            tool.build_payload(1, [tool.parse_origin_spec(s) for s in specs])
        except ValueError:
            continue
        FAILURES.append(f"priv-origin-sign.py accepted a malformed policy: {specs}")
    try:
        tool.build_payload(0, [tool.parse_origin_spec(f"claude.ai/code caps=all pin={pin}")])
        FAILURES.append("priv-origin-sign.py accepted policy version 0")
    except ValueError:
        pass


def main() -> int:
    no_compiled_origin()
    try:
        import cryptography  # noqa: F401
    except ImportError:
        print("FAIL: python3 cryptography is required (pip install cryptography / apt install python3-cryptography)")
        return 1
    spec = importlib.util.spec_from_file_location("priv_origin_sign", ROOT / "tools/build/priv-origin-sign.py")
    tool = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tool)
    fixture_in_sync(tool)
    tool_rejects_bad_specs(tool)
    if FAILURES:
        for f in FAILURES:
            print(f"FAIL: {f}")
        return 1
    print("PASS: privileged origins come only from the signed policy; fixture in sync; tool rejects bad specs")
    return 0


if __name__ == "__main__":
    sys.exit(main())
