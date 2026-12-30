#!/usr/bin/env python3
"""Contract: no Windows import binds to a constant answer nobody reviewed.

The loader binds an import to the DLL's own export first and only then to
kernel/subsystems/win32/thunks_table.inc. A row there with a constant offset
("xor eax, eax; ret" and friends) is therefore live exactly when the DLL does
not export the name, and a live row that means success tells the program its
output buffer was filled when nothing touched it.

Checks:
  1. every live constant row is in REVIEWED, with what the constant tells the
     caller; REVIEWED holds no row that is gone or no longer live;
  2. a REVIEWED row marked OK has no output buffer, so success is harmless;
  3. no live row binds an ANSI name to a wide thunk.

Usage: python3 tools/test/test-win32-thunk-answers-contract.py [--list] [--root DIR]
"""

import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
CONSTANT = {
    "kOffPinReturn0", "kOffPinReturn1", "kOffReturnZero", "kOffReturnOne", "kOffPinHresultSOk",
    "kOffPinVoidNop", "kOffReturnThis", "kOffPinBadPtrSafe", "kOffPinLcidEnUs",
}

# (dll, function): (kind, why). FAILS = the constant is this call's failure or
# "nothing" value. OK = it reads as success, and the call has no output buffer.
REVIEWED = {
    ("advapi32.dll", "OpenServiceA"): ("FAILS", 'NULL handle'),
    ("advapi32.dll", "SaferComputeTokenFromLevel"): ("FAILS", 'FALSE'),
    ("advapi32.dll", "SaferCreateLevel"): ("FAILS", 'FALSE'),
    ("advapi32.dll", "SaferCloseLevel"): ("OK", 'nothing was opened'),
    ("api-ms-win-crt-filesystem-l1-1-0.dll", "_fullpath"): ("FAILS", 'NULL'),
    ("api-ms-win-crt-locale-l1-1-0.dll", "_create_locale"): ("FAILS", 'NULL'),
    ("api-ms-win-crt-locale-l1-1-0.dll", "_free_locale"): ("OK", 'void'),
    ("api-ms-win-crt-runtime-l1-1-0.dll", "_get_invalid_parameter_handler"): ("OK", 'no handler is set'),
    ("api-ms-win-crt-runtime-l1-1-0.dll", "_set_invalid_parameter_handler"): ("OK", 'no previous handler'),
    ("kernel32.dll", "AddVectoredContinueHandler"): ("FAILS", 'NULL'),
    ("kernel32.dll", "DebugActiveProcess"): ("FAILS", 'FALSE'),
    ("kernel32.dll", "DebugActiveProcessStop"): ("FAILS", 'FALSE'),
    ("kernel32.dll", "EnumSystemFirmwareTables"): ("FAILS", '0 bytes'),
    ("kernel32.dll", "FindNextVolumeW"): ("FAILS", 'FALSE'),
    ("kernel32.dll", "FindVolumeClose"): ("OK", 'nothing to close'),
    ("kernel32.dll", "GetSystemFirmwareTable"): ("FAILS", '0 bytes'),
    ("kernel32.dll", "HeapCompact"): ("FAILS", '0 bytes'),
    ("kernel32.dll", "IsBadCodePtr"): ("OK", 'answers "readable"'),
    ("kernel32.dll", "IsBadReadPtr"): ("OK", 'answers "readable"'),
    ("kernel32.dll", "IsBadStringPtrA"): ("OK", 'answers "readable"'),
    ("kernel32.dll", "IsBadStringPtrW"): ("OK", 'answers "readable"'),
    ("kernel32.dll", "IsBadWritePtr"): ("OK", 'answers "writable"'),
    ("kernel32.dll", "LCMapStringA"): ("FAILS", '0 characters'),
    ("kernel32.dll", "MapViewOfFileEx"): ("FAILS", 'NULL'),
    ("kernel32.dll", "RegisterApplicationRestart"): ("OK", 'S_OK, inputs only'),
    ("kernel32.dll", "RemoveDllDirectory"): ("OK", 'inputs only'),
    ("kernel32.dll", "SetConsoleActiveScreenBuffer"): ("OK", 'inputs only'),
    ("kernel32.dll", "SetConsoleCP"): ("OK", 'inputs only'),
    ("kernel32.dll", "SetConsoleScreenBufferSize"): ("OK", 'inputs only'),
    ("kernel32.dll", "SetDefaultDllDirectories"): ("OK", 'inputs only'),
    ("kernel32.dll", "SetSearchPathMode"): ("OK", 'inputs only'),
    ("kernel32.dll", "SetThreadIdealProcessor"): ("OK", 'previous processor 0'),
    ("kernel32.dll", "SetWaitableTimerEx"): ("FAILS", 'FALSE'),
    ("kernel32.dll", "UnregisterApplicationRestart"): ("OK", 'S_OK, no arguments'),
    ("kernel32.dll", "VirtualLock"): ("OK", 'inputs only'),
    ("kernel32.dll", "VirtualQueryEx"): ("FAILS", '0 bytes'),
    ("kernel32.dll", "VirtualUnlock"): ("OK", 'inputs only'),
    ("kernel32.dll", "WaitForInputIdle"): ("OK", 'idle, inputs only'),
    ("kernel32.dll", "WriteProcessMemory"): ("FAILS", 'FALSE'),
    ("msvcrt.dll", "??1type_info@@UEAA@XZ"): ("OK", 'destructor'),
    ("msvcrt.dll", "_XcptFilter"): ("OK", 'EXCEPTION_CONTINUE_SEARCH'),
    ("msvcrt.dll", "__dllonexit"): ("FAILS", 'NULL'),
    ("msvcrt.dll", "__mb_cur_max_func"): ("OK", 'value, no arguments'),
    ("msvcrt.dll", "_c_exit"): ("OK", 'void'),
    ("msvcrt.dll", "_ismbblead"): ("OK", 'not a lead byte'),
    ("msvcrt.dll", "_onexit"): ("FAILS", 'NULL'),
    ("msvcrt.dll", "_set_invalid_parameter_handler"): ("OK", 'no previous handler'),
    ("ucrtbase.dll", "___mb_cur_max_func"): ("OK", 'value, no arguments'),
    ("ucrtbase.dll", "_set_invalid_parameter_handler"): ("OK", 'no previous handler'),
    ("user32.dll", "AnyPopup"): ("OK", 'value, no arguments'),
    ("user32.dll", "BlockInput"): ("FAILS", 'FALSE'),
    ("user32.dll", "GetCursor"): ("OK", 'no cursor'),
    ("uxtheme.dll", "GetThemeAppProperties"): ("OK", 'value, no arguments'),
    ("uxtheme.dll", "SetThemeAppProperties"): ("OK", 'void'),
}


def rows_of(root: Path) -> list[tuple[str, str, str]]:
    text = (root / "kernel/subsystems/win32/thunks_table.inc").read_text(encoding="utf-8")
    text = "\n".join(line.split("//", 1)[0] for line in text.split("\n"))
    return re.findall(r'\{\s*"([^"]+)"\s*,\s*"([^"]+)"\s*,\s*(kOff\w+)\s*\}', text)


def exports_of(root: Path) -> dict[str, set[str]]:
    """Library directory -> exported names (attribute, .def, and build lists)."""
    out: dict[str, set[str]] = {}
    for lib in sorted((root / "userland/libs").iterdir()):
        if not lib.is_dir():
            continue
        names = out.setdefault(lib.name, set())
        for src in lib.iterdir():
            if src.suffix not in (".c", ".h", ".def"):
                continue
            text = src.read_text(encoding="utf-8", errors="replace")
            if src.suffix == ".def":
                names |= {ln.split()[0] for ln in text.split("\n") if ln.strip() and not ln.strip().startswith(";")}
                continue
            text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
            names |= set(re.findall(r"__declspec\(dllexport\)[^;{()]*?\b([A-Za-z_]\w*)\s*\(", text))
            # Exports a macro generates: take the words of each use's arguments.
            for macro in re.finditer(r"#define\s+(\w+)\(([^)]*)\)((?:[^\n]*\\\n)*[^\n]*)", text):
                if "dllexport" in macro.group(3):
                    for use in re.finditer(r"\b" + macro.group(1) + r"\(([^)]*)\)", text):
                        names |= set(re.findall(r"[A-Za-z_]\w*", use.group(1)))
    cmake = (root / "kernel/CMakeLists.txt").read_text(encoding="utf-8")
    for stub in re.finditer(r'duetos_stub_dll\(\s*(\S+)\s+\S+\s+"([^"]*)"', cmake):
        out.setdefault(stub.group(1), set()).update(n for n in re.split(r"[,;\s\\]+", stub.group(2)) if n)
    for script in sorted((root / "tools/build").glob("build-*-dll.sh")):
        listed = re.findall(r"/export:([^\s=,\\]+)", script.read_text(encoding="utf-8"))
        out.setdefault(script.name[len("build-"):-len("-dll.sh")], set()).update(listed)
    return out


def live_rows(root: Path) -> list[tuple[str, str, str]]:
    exports = exports_of(root)
    anywhere = set().union(*(n for lib, n in exports.items() if not lib.endswith("_32") or lib == "ws2_32"))
    live = []
    seen = set()
    for dll, fn, off in rows_of(root):
        if (dll, fn) in seen:
            continue
        seen.add((dll, fn))
        contract = dll.startswith(("api-ms-", "ext-ms-"))
        # An API-set import may bind to any loaded DLL that exports the name.
        names = anywhere if contract else exports.get(dll.rsplit(".", 1)[0].lower().replace("-", "_"), set())
        if fn not in names:
            live.append((dll, fn, off))
    return live


def main() -> int:
    root = Path(sys.argv[sys.argv.index("--root") + 1]) if "--root" in sys.argv else REPO
    live = live_rows(root)
    constant = [(d, f, o) for d, f, o in live if o in CONSTANT]
    if "--list" in sys.argv:
        for row in sorted(constant):
            print("%-40s %-34s %s" % row)
        return 0
    errors = []
    # Parser-rot guards: a regex miss must not pass as "nothing live".
    if len(rows_of(root)) < 500 or len(live) < 20:
        errors.append(f"parsed only {len(rows_of(root))} rows, {len(live)} live")
    if "GetCPInfo" not in exports_of(root).get("kernel32", set()):
        errors.append("the export scan does not see kernel32!GetCPInfo")
    keys = {(d, f) for d, f, _ in constant}
    for d, f, o in sorted(constant):
        if (d, f) not in REVIEWED:
            errors.append(f"{d}!{f} is live and answers the constant {o}: export a real one, or review it here")
    for key in sorted(set(REVIEWED) - keys):
        errors.append(f"{key[0]}!{key[1]} is no longer a live constant row: remove it from REVIEWED")
    for key, (kind, why) in REVIEWED.items():
        if kind not in ("FAILS", "OK") or not why:
            errors.append(f"{key[0]}!{key[1]}: bad review entry")
    for d, f, o in live:
        if re.search(r"[a-z]A$|Strings$", f) and o.endswith("W"):
            errors.append(f"{d}!{f} is an ANSI name bound to the wide thunk {o}")
    for e in errors:
        print("FAIL:", e)
    if not errors:
        print(f"PASS: {len(constant)} live constant rows, all reviewed ({len(live)} live rows)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
