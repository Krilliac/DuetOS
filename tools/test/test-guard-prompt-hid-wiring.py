#!/usr/bin/env python3
"""Contract: the Security Guard consent prompt can be answered from a USB HID keyboard.

Pins the call sites a host test cannot reach:
  - the HID report handler (hid_keyboard.cpp) offers each newly pressed ASCII key to
    HidConsoleOfferChar before delivering it to the shell;
  - guard.cpp arms the capture for the prompt's lifetime (HidConsoleCaptureBegin/End),
    drains it in FlushPromptInput, and reads it in the key poll after PS/2;
  - the prompt claims g_prompt_active with an atomic exchange (one prompt at a time);
  - every image name guard.cpp writes to the serial log goes through WriteImageName, so
    a program's file name cannot forge a guard line (test_guard_prompt_gp shows the
    behaviour for the prompt; this also covers LogReport and GateWithOptions);
  - the old 'PS/2 only' GAP marker is gone.
"""
import pathlib
import re
import sys

root = pathlib.Path(__file__).resolve().parents[2]
guard = (root / "kernel/security/guard.cpp").read_text(encoding="utf-8")
hid = (root / "kernel/drivers/input/hid_keyboard.cpp").read_text(encoding="utf-8")
fail = []


def need(cond, msg):
    if not cond:
        fail.append(msg)


need("HidConsoleOfferChar(" in hid, "hid_keyboard.cpp never offers a key to HidConsoleOfferChar")
m = re.search(r"HidConsoleOfferChar\(.*?KeyboardInjectEvent\(", hid, re.S)
need(m is not None, "HidConsoleOfferChar must run before KeyboardInjectEvent in HidKeyboardDiffAndInject")
need("!evs[i].is_release" in hid, "HID offer must skip release edges")
need("HidConsoleCaptureBegin()" in guard and "HidConsoleCaptureEnd()" in guard,
     "guard.cpp must arm/disarm the HID capture around the prompt")
need(guard.count("HidConsoleTryReadChar()") >= 2, "guard.cpp must read AND flush the HID capture queue")
need("HidConsolePending()" in guard, "FlushPromptInput must drain pending HID keys")
need("__atomic_exchange_n(&g_prompt_active" in guard, "prompt must be exclusive (atomic claim of g_prompt_active)")
need("reads the raw PS/2 ring only" not in guard, "stale 'PS/2 only' GAP marker still present")
code = re.sub(r"//[^\n]*", "", guard)
raw = re.findall(r"\bSerialWrite(?:N|Untrusted)?\s*\([^;]*\bdesc\s*(?:\.|->)\s*name\b[^;]*;", code)
need(len(raw) == 1 and raw[0].startswith("SerialWriteUntrusted("),
     f"write image names with WriteImageName only, found: {raw}")
need(code.count("WriteImageName(desc)") >= 5, "a guard line that names the image no longer uses WriteImageName")
if fail:
    for f in fail:
        print("FAIL:", f)
    sys.exit(1)
print("guard-prompt-hid-wiring: PASS")
