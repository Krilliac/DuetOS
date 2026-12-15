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
4. (dp22b) The policy comes only from the boot image: the loader reads the
   blob embedded at build time (DUETOS_PRIV_ORIGIN_POLICY) and touches no file
   system; there is no runtime policy path.
5. (dp22b) One signing root per build: a release build never trusts the dev
   key for policies (priv_origin_policy_trust.h static_asserts, the parser
   binds the trailer pubkey id), and DUETOS_FW_TRUST_ROOT_HEADER is a real
   CMake option that reaches the compiler.
6. (dp22b) The arm confirmation dialog names the exact origin and bindings
   (PrivOriginPolicyDescribe), for the entry recorded when it opened.
7. (dp22b review 2) Firmware: the dev root is a firmware root only in Debug,
   DUETOS_FW_REQUIRE_SIGNATURE is a real CMake option defaulting ON outside
   Debug, production roots must be RSA-2048+ with an odd e >= 65537, and an
   embedded policy signed by the wrong key fails the build.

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


def read(rel: str) -> str:
    path = ROOT / rel
    if not path.is_file():
        FAILURES.append(f"{rel} is missing")
        return ""
    return path.read_text(encoding="utf-8")


def image_only_source() -> None:
    load = read("kernel/web/priv_origin_policy_load.cpp")
    code = re.sub(r"//[^\n]*|/\*.*?\*/", "", load, flags=re.S)
    for banned in ("fat32", "Fat32", "Vfs", "Ramfs", "exfat", "Exfat", "KMalloc"):
        check(banned not in code, f"priv_origin_policy_load.cpp references {banned}: the policy must come only "
              "from the embedded boot-image blob")
    check("#include DUETOS_PRIV_ORIGIN_POLICY_BLOB_HEADER" in load,
          "priv_origin_policy_load.cpp does not embed the build-time policy blob")
    for path in (ROOT / "kernel").rglob("*.[ch]*"):
        if path.suffix in (".h", ".cpp") and "kPolicyPath" in path.read_text(encoding="utf-8", errors="replace"):
            FAILURES.append(f"{path.relative_to(ROOT)}: a runtime policy path (kPolicyPath) is back")
    cmake = read("CMakeLists.txt")
    check(re.search(r"set\(DUETOS_PRIV_ORIGIN_POLICY\s+\"\"\s+CACHE\s+FILEPATH", cmake) is not None,
          "root CMakeLists.txt lacks the DUETOS_PRIV_ORIGIN_POLICY cache option")
    check("DUETOS_PRIV_ORIGIN_POLICY_BLOB_HEADER=" in cmake,
          "root CMakeLists.txt does not pass DUETOS_PRIV_ORIGIN_POLICY_BLOB_HEADER to the compiler")


def single_root_per_build() -> None:
    trust = read("kernel/web/priv_origin_policy_trust.h")
    check("DUETOS_BUILD_FLAVOR == 1" in trust and "&core::kFwDevTrustRoot" in trust,
          "priv_origin_policy_trust.h: the dev root must be selected only for DUETOS_BUILD_FLAVOR == 1")
    release = trust[trust.find("#elif"):trust.find("#endif")]
    check(release != "" and "kFwDevTrustRoot" not in release,
          "priv_origin_policy_trust.h: a non-debug branch names the dev root")
    check("kPrivOriginDevRootFlavour || !kPrivOriginHasTrustRoot || !PrivOriginRootIsDevKey(kPrivOriginTrustRoot)"
          in trust,
          "priv_origin_policy_trust.h: the release static_assert against the dev key is gone")
    # kPrivOriginHasTrustRoot stands in for `kPrivOriginTrustRoot != nullptr` (GCC rejects the
    # pointer test in a constant expression). Pin it per branch: true for the dev and the
    # production root, false only where the root is nullptr, so the assert above cannot be
    # short-circuited by a wrong flag.
    flags = re.findall(r"kPrivOriginHasTrustRoot = (true|false);\s*\n\s*inline constexpr const "
                       r"core::FwTrustRoot\* kPrivOriginTrustRoot = ([^;]+);", trust)
    check(flags == [("true", "&core::kFwDevTrustRoot"), ("true", "&core::kFwProductionTrustRoot"),
                    ("false", "nullptr")],
          "priv_origin_policy_trust.h: kPrivOriginHasTrustRoot does not match kPrivOriginTrustRoot in every branch")
    parse = read("kernel/web/priv_origin_policy.cpp")
    check("pkg.signature_pubkey_id != kPrivOriginTrustRoot->pubkey_id" in parse,
          "PrivOriginPolicyParse no longer binds the trailer pubkey id to the build's root")
    fwt = read("kernel/loader/firmware_package_trust.h")
    check("#include DUETOS_FW_TRUST_ROOT_HEADER" in fwt and "kFwProductionTrustRoot" in fwt,
          "firmware_package_trust.h does not implement the DUETOS_FW_TRUST_ROOT_HEADER override")
    cmake = read("CMakeLists.txt")
    check(re.search(r"set\(DUETOS_FW_TRUST_ROOT_HEADER\s+\"\"\s+CACHE\s+FILEPATH", cmake) is not None
          and "DUETOS_FW_TRUST_ROOT_HEADER=" in cmake,
          "root CMakeLists.txt lacks a working DUETOS_FW_TRUST_ROOT_HEADER option")


def firmware_flavour_split() -> None:
    fwt = read("kernel/loader/firmware_package_trust.h")
    split = fwt.find("inline constexpr bool kFwDevRootTrusted = true;")
    other = fwt.find("inline constexpr bool kFwDevRootTrusted = false;")
    check(0 <= split < other, "firmware_package_trust.h: no Debug/other split for kFwDevRootTrusted")
    release = fwt[other:fwt.find("#endif\n#endif", other)]
    check(release != "" and "kFwDevTrustRoot" not in release,
          "firmware_package_trust.h: a non-Debug firmware root set names the dev root")
    check("DUETOS_BUILD_FLAVOR == 1" in fwt[:split], "firmware_package_trust.h: the dev root split is not on Debug")
    check("kFwDevRootTrusted || !FwTrustRootsContainDevKey()" in fwt,
          "firmware_package_trust.h: the release static_assert against the dev firmware key is gone")
    check("static_assert(FwTrustRootKeyShapeOk(kFwProductionTrustRoot)" in fwt and "r.modulus_len != 256u" in fwt
          and "(r.modulus_be[0] & 0x80u) == 0u" in fwt and "(r.modulus_be[r.modulus_len - 1u] & 1u) == 0u" in fwt
          and "e >= 65537u" in fwt, "firmware_package_trust.h: production root key-shape static_assert is gone")
    cmake = read("CMakeLists.txt")
    m = re.search(r"if\(_duetos_is_debug\)\s*set\(_duetos_fw_sig_default OFF\)\s*else\(\)\s*"
                  r"set\(_duetos_fw_sig_default ON\)", cmake)
    check(m is not None, "root CMakeLists.txt: DUETOS_FW_REQUIRE_SIGNATURE must default OFF in Debug, ON otherwise")
    check("option(DUETOS_FW_REQUIRE_SIGNATURE" not in cmake and "_DUETOS_FW_SIG_AUTO" in cmake,
          "root CMakeLists.txt: the signature default is cache-sticky across flavour changes again")
    check(re.search(r"if\(NOT _duetos_is_debug AND NOT DUETOS_FW_REQUIRE_SIGNATURE\)\s*message\(WARNING", cmake)
          is not None, "root CMakeLists.txt: no warning when a non-Debug build turns firmware signatures off")
    check("add_compile_definitions(DUETOS_FW_REQUIRE_SIGNATURE=1)" in cmake,
          "root CMakeLists.txt does not pass DUETOS_FW_REQUIRE_SIGNATURE to the compiler")
    check("file(TO_CMAKE_PATH \"${DUETOS_FW_TRUST_ROOT_HEADER}\"" in cmake,
          "root CMakeLists.txt: the trust-root header path is not normalised to forward slashes")
    fwp = read("kernel/loader/firmware_package.cpp")
    check("#if defined(DUETOS_FW_REQUIRE_SIGNATURE) && !DUETOS_FW_REQUIRE_SIGNATURE" in fwp,
          "FwPackageSignatureRequired must fail closed when DUETOS_FW_REQUIRE_SIGNATURE is undefined")
    check("KLOG_" not in re.sub(r"//[^\n]*", "", fwp),
          "firmware_package.cpp logs again: a self-test refusal could mask a later real one")
    ldr = read("kernel/loader/firmware_loader.cpp")
    check("fs::RamfsIsNodeMutable(n)" in ldr and "WarnPackageRefused(req, pkg)" in ldr,
          "firmware_loader.cpp: raw blobs must be image-only and every refused package must WARN")
    check("if (!kFwDevRootTrusted)" in fwp and "if (FwPackageSignatureRequired())" in fwp,
          "FwPackageSelfTest is not flavour-aware (would panic a release+selftests boot)")
    load = read("kernel/web/priv_origin_policy_load.cpp")
    check("EmbeddedPolicyPubkeyId() == kPrivOriginTrustRoot->pubkey_id" in load,
          "an embedded policy signed by the wrong key no longer fails the build")
    chrome = read("kernel/apps/browser/priv_chrome_selftest.cpp")
    check("kPrivOriginDevRootFlavour" in chrome,
          "priv_chrome_selftest.cpp expects the dev-signed fixture to parse in every flavour")


def confirm_names_origin() -> None:
    browser = (ROOT / "kernel/apps/browser.cpp").read_text(encoding="utf-8")
    def body_of(sig: str) -> str:
        start = browser.find(sig)
        return browser[start:browser.find("\n}\n", start)] if start >= 0 else ""
    draw = body_of("void DrawPrivConfirm(")
    describe = body_of("bool PrivConfirmDescribe(")
    check("PrivConfirmDescribe(" in draw and "PrivOriginPolicyDescribe(" in describe,
          "DrawPrivConfirm does not name the exact origin + bindings (PrivOriginPolicyDescribe)")
    check("g_priv_confirm_idx" in describe, "the confirm dialog does not describe the entry recorded at open time")
    check("described ? pal.accent_danger" in draw, "DrawPrivConfirm no longer disables Arm when nothing is described")
    click = browser[browser.find("if (yes.Contains(cx, cy))"):]
    check("PrivConfirmDescribe(" in click[:1200], "the Arm click no longer refuses an undescribable dialog")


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
        "kPolicyFixtureOverlap": tool.sign_policy(tool._raw_payload(tool.FIXTURE_VERSION, tool._overlap_entries()),
                                                  key, 1),
    }
    committed = header_arrays((ROOT / "kernel/web/priv_origin_policy_test_vectors.h").read_text(encoding="utf-8"))
    for name, blob in expected.items():
        check(committed.get(name) == blob, f"{name} in priv_origin_policy_test_vectors.h is stale; re-run "
              "tools/build/priv-origin-sign.py --emit-test-fixture")
    wrong = committed.get("kPolicyFixtureWrongKey", b"")
    valid = expected["kPolicyFixtureValid"]
    check(len(wrong) == len(valid) and wrong[:-256] == valid[:-256] and wrong[-256:] != valid[-256:],
          "kPolicyFixtureWrongKey must be the valid policy with a different signature")
    # The throwaway "production" fixture: same envelope + payload as the valid
    # one, trailer id = PROD_TEST_PUBKEY_ID, and it really verifies against the
    # committed modulus (so the release host test exercises a genuine root).
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
    prod = committed.get("kPolicyFixtureProd", b"")
    modulus = committed.get("kPolicyFixtureProdModulus", b"")
    body = len(valid) - 256 - 16
    check(len(prod) == len(valid) and prod[:body] == valid[:body] and
          int.from_bytes(prod[body + 12:body + 14], "little") == tool.PROD_TEST_PUBKEY_ID,
          "kPolicyFixtureProd must be the valid policy re-signed under PROD_TEST_PUBKEY_ID")
    try:
        pub = rsa.RSAPublicNumbers(65537, int.from_bytes(modulus, "big")).public_key()
        pub.verify(prod[-256:], prod[:body], padding.PKCS1v15(), hashes.SHA256())
    except Exception as exc:  # noqa: BLE001 - any failure means the fixture is unusable
        FAILURES.append(f"kPolicyFixtureProd does not verify against kPolicyFixtureProdModulus: {exc!r}")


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
        [f"claude.ai/code caps=all pin={pin}", f"claude.ai/code/admin caps=net pin={pin}"],  # nested prefix
        [f"claude.ai/ caps=all pin={pin}", f"claude.ai/code caps=net pin={pin}"],  # "/" overlaps all
    ]
    for specs in bad_specs:
        try:
            tool.build_payload(1, [tool.parse_origin_spec(s) for s in specs])
        except ValueError:
            continue
        FAILURES.append(f"priv-origin-sign.py accepted a malformed policy: {specs}")
    for a, b, want in (("/code", "/codex", False), ("/code", "/code/x", True), ("/", "/a", True),
                       ("/a/b", "/a/c", False), ("/code", "/code", True)):
        check(tool.prefixes_overlap(a, b) == want and tool.prefixes_overlap(b, a) == want,
              f"prefixes_overlap({a!r}, {b!r}) != {want}")
    try:
        tool.build_payload(0, [tool.parse_origin_spec(f"claude.ai/code caps=all pin={pin}")])
        FAILURES.append("priv-origin-sign.py accepted policy version 0")
    except ValueError:
        pass


def main() -> int:
    no_compiled_origin()
    image_only_source()
    single_root_per_build()
    confirm_names_origin()
    firmware_flavour_split()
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
    print("PASS: privileged origins come only from the signed boot-image policy; one root per build (no dev key "
          "in release); confirm dialog names the origin; fixture in sync; tool rejects bad specs")
    return 0


if __name__ == "__main__":
    sys.exit(main())
