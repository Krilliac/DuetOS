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


def commands(name):
    """Every NAME(...) of the file, up to its own closing bracket."""
    for m in re.finditer(rf"^ *{name}\(", CMAKE, re.M):
        depth, quoted, i = 1, False, m.end()
        while depth:
            c = CMAKE[i]
            if c == '"' and CMAKE[i - 1] != "\\":
                quoted = not quoted
            elif not quoted:
                depth += (c == "(") - (c == ")")
            i += 1
        yield CMAKE[m.start() : i]


# A rule written out by hand counts as well (steam_api64.dll was one), also
# when it names the sources through a variable of the file. (One that starts
# with "_" belongs to a macro or function, and those are checked above.)
names = {s.split("(", 1)[1].split()[0] for s in commands("set") if "/userland/libs/" in s}
names = {n for n in names if not n.startswith("_")}
rules = [
    r
    for r in commands("add_custom_command")
    if "/userland/libs/" in r or any(f"${{{n}}}" in r for n in names)
]
check(rules, "no rule names userland/libs: this test reads the rules wrongly")
for rule in rules:
    check(f"${{{LIST}}}" in rule, "a rule names userland/libs without the list: " + " ".join(rule.split())[:130])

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
