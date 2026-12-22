#!/usr/bin/env python3
"""Every embedded Win32 DLL is rebuilt when any header under userland/libs changes.

The DLL rules in kernel/CMakeLists.txt have no depfile. A header that a rule
does not name leaves the old DLL in the kernel image while the build reports
success (duet_path.h and duet_cmdline.h did). So no rule names headers one by
one for this purpose: all of them take one globbed list, checked here.
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CMAKE = (ROOT / "kernel/CMakeLists.txt").read_text(encoding="utf-8")
LIST = "DUETOS_DLL_HEADERS"
failures = []


def check(ok, text):
    if not ok:
        failures.append(text)


def body(kind, name):
    m = re.search(rf"^{kind}\({name}\b.*?^end{kind}\(\)", CMAKE, re.M | re.S)
    check(m is not None, f"{kind} {name} is gone: teach this test the new rule")
    return m.group(0) if m else ""


glob = re.search(rf"file\(GLOB {LIST} CONFIGURE_DEPENDS(.*?)\)", CMAKE, re.S)
check(glob is not None, f"no file(GLOB {LIST} CONFIGURE_DEPENDS ...)")
patterns = re.findall(r'"\$\{CMAKE_SOURCE_DIR\}/([^"]+)"', glob.group(1)) if glob else []
listed = {p for pattern in patterns for p in ROOT.glob(pattern)}
headers = set((ROOT / "userland/libs").rglob("*.h"))
check(len(headers) >= 80, f"only {len(headers)} headers found under userland/libs")
missing = sorted(str(p.relative_to(ROOT)) for p in headers - listed)
check(not missing, f"{len(missing)} headers outside {LIST}, e.g. {missing[:3]}")

for name in ("duetos_embed_32bit_stub_dll", "duetos_stub_dll"):
    check(
        re.search(rf"DEPENDS[^)]*\$\{{{LIST}\}}", body("macro", name)) is not None,
        f"{name}: its rule does not depend on {LIST}",
    )
blob = body("function", "duetos_embed_blob")
check(
    re.search(
        rf'if\(EB_SRC MATCHES "/userland/libs/"\)\s*set\(_dll_headers \$\{{{LIST}\}}\)', blob
    )
    is not None
    and re.search(r"DEPENDS[^)]*\$\{_dll_headers\}", blob) is not None,
    f"duetos_embed_blob: sources under userland/libs do not depend on {LIST}",
)

if failures:
    print("\n".join("FAIL: " + f for f in failures))
    sys.exit(1)
print(f"PASS: {len(headers)} headers under userland/libs reach every DLL rule")
