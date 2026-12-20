#!/usr/bin/env python3
"""Contract (L19 fix cycle 1): the physical-presence check cannot be satisfied over drsh.

The drsh desktop channel injects KeyEvents into the hardware keyboard ring, and lines typed
into the desktop terminal run on unbound tasks (channel Local), so `tpm baseline reseal
confirm` and `update floor-reset confirm` must (a) tag injected events, (b) refuse while a
desktop channel is open, (c) retype the admin password at command time with every prompt key
checked for the remote tag.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
fails = []


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8", errors="replace")


kbd = read("kernel/drivers/input/ps2kbd.h")
desk = read("kernel/net/drsh/drsh_desktop.cpp")
brk = read("kernel/security/broker.cpp")
brkh = read("kernel/security/broker.h")
sh = read("kernel/shell/shell_security.cpp")
bs = read("kernel/shell/shell_bootslot.cpp")
pres = read("kernel/security/local_presence.h")
vcon = read("kernel/drivers/virtio/virtio_console.cpp")

if "kKeySourceRemote" not in kbd or not re.search(r"(?:u8|InputSource)\s+source\s*;", kbd):
    fails.append("ps2kbd.h: KeyEvent must carry a source tag with kKeySourceRemote")
m = re.search(r"void HandleInputKey\(.*?\n}\n", desk, re.S)
if not m or "ev.source = duetos::drivers::input::kKeySourceRemote" not in m.group(0):
    fails.append("drsh_desktop.cpp: HandleInputKey must tag the injected KeyEvent as remote")
mv = re.search(r"KeyEvent ev\{\};.*?KeyboardInjectEvent\(ev\);", vcon, re.S)
if not mv or "ev.source = duetos::drivers::input::kKeySourceRemote" not in mv.group(0):
    fails.append("virtio_console.cpp: virtio-console RX bytes must be injected tagged remote, never local (owner decision 4)")
if "DrshDesktopChannelOpen" not in desk or "DesktopOpenGuard" not in desk:
    fails.append("drsh_desktop.cpp: open desktop channels must be counted (DrshDesktopChannelOpen)")
if brk.count("kKeySourceRemote") < 2 or "g_prompt_saw_remote" not in brk:
    fails.append("broker.cpp: both password prompts must record remote-tagged keys")
if "BrokerConfirmLocalAdminPassword" not in brkh or "LocalAdminResult::RemoteKeystroke" not in brk:
    fails.append("broker: BrokerConfirmLocalAdminPassword must refuse RemoteKeystroke")
if "DecidePresence" not in pres:
    fails.append("local_presence.h: verdict function missing")
if not re.search(r"bool RequireLocalPresence\(.*?DrshDesktopChannelOpen\(\).*?BrokerConfirmLocalAdminPassword", sh, re.S):
    fails.append("shell_security.cpp: RequireLocalPresence must check the open desktop channel, then the local password")
if not re.search(r'StrEq\(argv\[3\], "confirm"\).*?RequireLocalPresence\("TPM BASELINE RESEAL"\).*?TpmReprovisionSealedBaseline', sh, re.S):
    fails.append("shell_security.cpp: reseal must call RequireLocalPresence before TpmReprovisionSealedBaseline")
if not re.search(r'RequireLocalPresence\("UPDATE FLOOR-RESET"\).*?SealUpdateFloorReset', bs, re.S):
    fails.append("shell_bootslot.cpp: floor-reset must call RequireLocalPresence before SealUpdateFloorReset")
for f in fails:
    print("FAIL:", f)
print("PASS" if not fails else f"{len(fails)} failure(s)")
sys.exit(1 if fails else 0)
