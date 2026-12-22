#!/usr/bin/env python3
"""f002-fastnav-repro.py - reproduce F-002 keyboard input-drop at a fast
key rate. Opens the Start menu and navigates to a target app at
F002_KEY_DELAY seconds per key (default 0.06, the rate that USED to drop
keys), screendumping each state. Compare the resulting app to the
expected one: if keys were dropped the highlight lands SHORT and the
wrong app opens.

ENV:
  F002_KEY_DELAY  seconds between key presses (default 0.06)
  F002_TARGET     app id from LAUNCH_QUERY (default firewall)
  EXPLORE_SHOT_DIR  dir for screendumps (default /tmp)

Invoked: f002-fastnav-repro.py <MON_SOCK> <SERIAL_LOG>.
"""
import os, socket, sys, time

mon_p, slog = sys.argv[1], sys.argv[2]
SHOT_DIR = os.environ.get("EXPLORE_SHOT_DIR", "/tmp")
DELAY = float(os.environ.get("F002_KEY_DELAY", "0.06"))
TARGET = os.environ.get("F002_TARGET", "firewall")

# The start menu is type-to-launch now (duet_start_menu_core.h): the fast
# key stream this repro sends is the app's name, typed at DELAY per key.
# A dropped key shows as a shorter query and, usually, the wrong app.
# Correctness is judged by the OPENED app. Names with a doubled letter
# ("network status" has none; "settings" has "tt") exercise the same-key
# re-press path F-002 was about.
LAUNCH_QUERY = {
    "calculator": "calculator", "files": "files", "imageview": "image viewer",
    "settings": "settings", "netstatus": "network status", "firewall": "firewall",
    "dbg": "duetos debugger",
}

s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
for _ in range(200):
    try:
        s.connect(mon_p); break
    except (FileNotFoundError, ConnectionRefusedError):
        time.sleep(0.25)
s.settimeout(0.1)
time.sleep(0.5)

def drain():
    try:
        while s.recv(65536):
            pass
    except Exception:
        pass

def hmp(line):
    s.sendall((line + "\n").encode()); time.sleep(0.04); drain()

def key(name, n=1, delay=DELAY):
    for _ in range(n):
        hmp(f"sendkey {name}"); time.sleep(delay)

def shot(name):
    path = os.path.join(SHOT_DIR, f"f002-{name}.ppm")
    drain(); hmp(f"screendump {path}"); time.sleep(0.5); print(f"SHOT {path}", flush=True)

drain()
os.makedirs(SHOT_DIR, exist_ok=True)
query = LAUNCH_QUERY[TARGET]
print(f"F-002 repro: target={TARGET} query={query!r} key_delay={DELAY}s", flush=True)
shot("desktop")
key("ctrl-esc"); time.sleep(0.4); shot("menu")
for ch in query:
    key("spc" if ch == " " else ch)
shot("highlight")  # the query and the selected result BEFORE Enter
key("ret"); time.sleep(1.0)
shot("open")
print("f002-fastnav-repro done for", TARGET, flush=True)
sys.exit(0)
