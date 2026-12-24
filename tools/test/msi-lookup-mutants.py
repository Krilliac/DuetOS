#!/usr/bin/env python3
"""msi-lookup-mutants.py - does a test notice when msi.dll guesses?

msi.dll asks whether a file, a registry key or a value exists and gets one of
three answers: there, not there, could not look (userland/libs/msi/msi_install.h).
Reading "could not look" as "not there" once deleted the cached package of an
installed product. This script undoes that rule one place at a time, in a copy
of the sources, and runs tests/host/test_msi_binding.cpp and
test_msi_installer.cpp against each copy. A mutant no test notices is a
SURVIVOR: either a test is missing or the place does not matter (then mark it
EQUIVALENT here and say why).

Run it after changing the lookups in msi.c / msi_install.h / msi_cfb.h or their
tests. It compiles about 50 times (a few minutes), without sanitizers.

    tools/test/msi-lookup-mutants.py [name-regex]

Env: CXX (default clang++-18). Exit code 1 when a mutant survives that is not
marked EQUIVALENT, or when a pattern no longer matches the source (the table
below then needs the new text).

Known equivalents, both in MsiApply: ignoring a failed removal of an empty
entry, or a failed look at the entry's mark, ends at the next check with "an
Uninstall entry for this product code already exists".
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile

wt = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
only = re.compile(sys.argv[1]) if len(sys.argv) > 1 else None
tmp = tempfile.mkdtemp(prefix="msi-mutants-")
root = f"{tmp}/m"
subprocess.run([sys.executable, "-B", f"{wt}/tools/build/make-msi-fixture.py", "--header", f"{tmp}/msi_fixture.h"],
               check=True)
I, C = "userland/libs/msi/msi_install.h", "userland/libs/msi/msi.c"
F = "userland/libs/msi/msi_cfb.h"
B, T = "binding", "installer"

# name, file, old, new, tests that should notice
M = [
    ("baseline", None, None, None, ""),
    ("rv3-2 order", I, 'u32 failed = h->reg_delete_value(h->ctx, key, "WindowsInstaller");', "u32 failed = 0;", T),
    ("uninstall unknown->absent", I, "    if (ours != MSI_ABSENT)\n        return MsiCannotLook(h);\n", "", B),
    ("uninstall leftover unknown->absent", I,
     "    if (left_over == MSI_UNKNOWN)\n        return MsiCannotLook(h);\n    if (left_over == MSI_ABSENT)",
     "    if (left_over != MSI_PRESENT)", B + T),
    ("uninstall leftover unknown->1605", I, "    if (left_over == MSI_UNKNOWN)\n        return MsiCannotLook(h);\n", "", B + T),
    ("uninstall drop-empty result ignored", I,
     "    const u32 rc = MsiDropEmptyEntry(h, key);\n    if (rc)\n        return rc;\n",
     "    (void)MsiDropEmptyEntry(h, key);\n", B),
    ("EQUIVALENT apply drop-empty result ignored", I, "        rc = MsiDropEmptyEntry(h, key);", "        (void)MsiDropEmptyEntry(h, key);", B),
    ("apply unknown->absent", I,
     "    if (installed != MSI_ABSENT || own == MSI_UNKNOWN)\n        return MsiCannotLook(h);\n", "", B),
    ("apply installed unknown->absent", I, "if (installed != MSI_ABSENT || own == MSI_UNKNOWN)", "if (own == MSI_UNKNOWN)", B),
    ("EQUIVALENT apply own unknown->absent", I, "if (installed != MSI_ABSENT || own == MSI_UNKNOWN)", "if (installed != MSI_ABSENT)", B),
    ("apply leftover unknown->absent", I, "    else if (left_over != MSI_ABSENT)\n        rc = MsiCannotLook(h);\n", "", B),
    ("drop entry unknown->absent", I, "h->reg_key_exists(h->ctx, key) != MSI_ABSENT)", "h->reg_key_exists(h->ctx, key) == MSI_PRESENT)", T),
    ("preflight file unknown->absent", I,
     "        if (there == MSI_ABSENT)\n            continue;\n        if (there != MSI_PRESENT)\n            return MsiCannotLook(h);\n        if (!f->permanent)",
     "        if (there != MSI_PRESENT)\n            continue;\n        if (!f->permanent)", B + T),
    ("preflight file unknown->present", I,
     "        if (there != MSI_PRESENT)\n            return MsiCannotLook(h);\n        if (!f->permanent)", "        if (!f->permanent)", T),
    ("preflight value unknown->absent", I,
     "        if (there == MSI_ABSENT)\n            continue;\n        if (there != MSI_PRESENT)\n            return MsiCannotLook(h);\n        if (!r->permanent)",
     "        if (there != MSI_PRESENT)\n            continue;\n        if (!r->permanent)", B + T),
    ("preflight value unknown->present", I,
     "        if (there != MSI_PRESENT)\n            return MsiCannotLook(h);\n        if (!r->permanent)", "        if (!r->permanent)", T),
    ("entry_had unknown ignored", I,
     "    if (!rc && !MsiKeyHad(h, key, &entry_had))\n        rc = MsiCannotLook(h);\n",
     "    if (!rc)\n        (void)MsiKeyHad(h, key, &entry_had);\n", B + T),
    ("late value unknown->absent", I, "h->reg_value_exists(h->ctx, r->key, r->name) != MSI_ABSENT) ||",
     "h->reg_value_exists(h->ctx, r->key, r->name) == MSI_PRESENT) ||", T),
    ("late keyhad unknown ignored", I, "|| !MsiKeyHad(h, r->key, &had))", "|| (MsiKeyHad(h, r->key, &had), 0))", B + T),
    ("keyhad unknown->absent", I, "            return there == MSI_ABSENT;", "            return 1;", B + T),
    ("own entry mark unknown->absent", I, "h->file_exists(h->ctx, cache) : marked;", "h->file_exists(h->ctx, cache) : MSI_ABSENT;", B),
    ("own entry cache unknown->absent", I, "? h->file_exists(h->ctx, cache) : marked;",
     "? (h->file_exists(h->ctx, cache) == MSI_PRESENT) : marked;", B),
    ("uninstall without profile", I,
     "    if (!MsiProfileKnown(h->profile)) /* and with it where the cached package is */\n        return MsiReport(h, MSI_ERR_INSTALL_FAILURE, \"the user's profile folder is not known\");\n", "", B),
    ("host file unknown->absent", C, "error == ERROR_PATH_NOT_FOUND ? MSI_ABSENT : MSI_UNKNOWN;", "error == ERROR_PATH_NOT_FOUND ? MSI_ABSENT : MSI_ABSENT;", B),
    ("host file: path not found -> unknown", C, "error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND ? MSI_ABSENT", "error == ERROR_FILE_NOT_FOUND ? MSI_ABSENT", B),
    ("reg lookup unknown->absent", C, "rc == (LSTATUS)ERROR_FILE_NOT_FOUND ? MSI_ABSENT : MSI_UNKNOWN;", "rc == (LSTATUS)ERROR_FILE_NOT_FOUND ? MSI_ABSENT : MSI_ABSENT;", B),
    ("delete refused, query believed", C, "error != ERROR_ACCESS_DENIED && error != ERROR_SHARING_VIOLATION && ", "", B),
    ("delete: sharing violation, query believed", C, "error != ERROR_ACCESS_DENIED && error != ERROR_SHARING_VIOLATION && ", "error != ERROR_ACCESS_DENIED && ", B),
    ("delete: access denied, query believed", C, "error != ERROR_ACCESS_DENIED && error != ERROR_SHARING_VIOLATION && ", "error != ERROR_SHARING_VIOLATION && ", B),
    ("value lookup: open failure -> absent", C, "    if (rc != 0)\n        return RegLookup(rc);\n    rc = RegQueryValueExA(h, name, 0, 0, 0, &len);",
     "    if (rc != 0)\n        return MSI_ABSENT;\n    rc = RegQueryValueExA(h, name, 0, 0, 0, &len);", B),
    ("product value: open failure -> unknown product", C,
     "return RegLookup(st) == MSI_ABSENT ? MSI_ERR_UNKNOWN_PRODUCT : ERROR_BAD_CONFIGURATION;", "return MSI_ERR_UNKNOWN_PRODUCT;", B),
    ("product value: query failure -> rc", C,
     "return st != (LSTATUS)ERROR_MORE_DATA && RegLookup(st) == MSI_UNKNOWN ? ERROR_BAD_CONFIGURATION : rc;", "return rc;", B),
    ("enum: open failure -> end of list", C,
     "return RegLookup(st) == MSI_ABSENT ? ERROR_NO_MORE_ITEMS : ERROR_BAD_CONFIGURATION;", "return ERROR_NO_MORE_ITEMS;", B),
    ("enum: unreadable product skipped", C, "        if (found == ERROR_BAD_CONFIGURATION) /* a product would be missing from the list */\n            rc = found;\n", "", B),
    ("state: bad config -> unknown", C, "    if (rc == ERROR_BAD_CONFIGURATION)\n        return INSTALLSTATE_BADCONFIG;\n", "", B),
    ("delete-key-if-empty: failure -> done", C,
     "        rc = RegDeleteKeyA(HKCU, key);\n    return rc == (LSTATUS)ERROR_FILE_NOT_FOUND ? 0u : RegStatus(rc);",
     "        rc = RegDeleteKeyA(HKCU, key);\n    return 0u;", B),
    ("cfb: tree not checked", F, " || !MsiCfbTreeIsSound(c))", ")", T),
]

flags = [os.environ.get("CXX", "clang++-18"), "-std=c++23", "-O1", "-w", "-I", f"{wt}/kernel", "-I", tmp,
         "-I", f"{wt}/tests/host"]
survivors = []
for name, path, old, new, want in M:
    if only and not only.search(name):
        continue
    shutil.rmtree(root, ignore_errors=True)
    os.makedirs(f"{root}/tests/host")
    shutil.copytree(f"{wt}/userland/libs/msi", f"{root}/userland/libs/msi")
    for t in (B, T):
        shutil.copy(f"{wt}/tests/host/test_msi_{t}.cpp", f"{root}/tests/host/")
    if path:
        p = f"{root}/{path}"
        s = open(p).read()
        if s.count(old) != 1:
            print(f"{name}: PATTERN x{s.count(old)} (script out of date)")
            survivors.append(name + " [pattern]")
            continue
        open(p, "w").write(s.replace(old, new))
    out = [name]
    killed = False
    for t in (B, T):
        if path and t not in want and want:
            continue
        exe = f"{root}/{t}"
        c = subprocess.run(flags + [f"{root}/tests/host/test_msi_{t}.cpp", "-o", exe], capture_output=True, text=True)
        if c.returncode:
            out.append(f"{t} COMPILE-ERROR {c.stderr.splitlines()[:3]}")
            continue
        r = subprocess.run([exe], capture_output=True, text=True, timeout=300)
        fails = (r.stdout + r.stderr).count("FAIL: EXPECT")
        out.append(f"{t} rc={r.returncode} fails={fails}")
        killed |= r.returncode != 0
    if path and not killed:
        survivors.append(name)
    print(" | ".join(out), flush=True)
shutil.rmtree(tmp, ignore_errors=True)
print("SURVIVORS:", survivors if survivors else "none")
sys.exit(1 if any(not name.startswith("EQUIVALENT") for name in survivors) else 0)
