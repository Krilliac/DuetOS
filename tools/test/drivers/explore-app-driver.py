#!/usr/bin/env python3
"""explore-app-driver.py - structured single-app exploration for the
usability campaign. Opens EXPLORE_APP, exercises its primary workflow,
screendumps every meaningful state into EXPLORE_SHOT_DIR for vision
grading. Never asserts PASS. Invoked: explore-app-driver.py <MON_SOCK> <SERIAL_LOG>.

Launch mechanisms (EXPLORE_LAUNCH):
  startmenu  (default) open the Start menu with Ctrl+Esc, type the app's
             name into its search field and press Enter. Works for EVERY
             registered app: the Duet start menu
             (kernel/drivers/video/duet_start_menu_core.h) searches the
             Quick Launcher catalog, focuses the field on open and ranks
             an exact title first. Pure sendkey, no pixel-clicking. See
             LAUNCH_QUERY for the text typed per app.
  icon       double-click one of the 4 desktop icons registered in the
             2x2 row-major grid (boot_bringup.cpp + desktop_icons.cpp):
               0 Task Manager (62, 66)   1 Kernel Log (158, 66)
               2 Inspect      (62, 158)  3 Files      (158, 158)"""
import os, socket, sys, time

mon_p, slog = sys.argv[1], sys.argv[2]
APP = os.environ.get("EXPLORE_APP", "files")
SHOT_DIR = os.environ.get("EXPLORE_SHOT_DIR", "/tmp")
LAUNCH = os.environ.get("EXPLORE_LAUNCH", "startmenu")
# Default icon coordinates match `files` (index 3 in the 2x2 row-major grid).
ICON_X = int(os.environ.get("EXPLORE_ICON_X", "158"))
ICON_Y = int(os.environ.get("EXPLORE_ICON_Y", "158"))
# Optional app-specific interaction: a comma-separated list of QEMU HMP
# sendkey names typed after the window opens (instead of the default
# "t,e,s,t"). A literal "shot" token captures an intermediate screendump
# named typed-<N>.ppm so multi-step flows (e.g. calculator digit entry,
# settings tab nav) can be graded frame-by-frame. Example:
#   EXPLORE_KEYS="kp_7,kp_8,shot,kp_9,ret"
KEYS = os.environ.get("EXPLORE_KEYS", "t,e,s,t")

SCRW, SCRH = 1024, 768

# Text typed into the Start menu's search field per EXPLORE_APP value. Each
# is the app's exact title in kQuickLaunchBuiltInApps
# (kernel/drivers/video/quick_launcher_index.h), lower-cased: an exact
# title scores highest, so Enter launches it.
LAUNCH_QUERY = {
    "calculator": "calculator",
    "notes":      "notepad",
    "notepad":    "notepad",
    "files":      "files",
    "clock":      "clock",
    "calendar":   "calendar",
    "browser":    "browser",
    "imageview":  "image viewer",
    "gfxdemo":    "gfx demo",
    "about":      "about duetos",
    "help":       "help",
    "hexview":    "hex viewer",
    "charmap":    "character map",
    "terminal":   "terminal",
    "settings":   "settings",
    "taskman":    "task manager",
    "taskmanager":"task manager",
    "sysmon":     "system monitor",
    "logview":    "kernel log",
    "notify_center": "notifications",
    "notifycenter":  "notifications",
    "netstatus":  "network status",
    "devicemgr":  "device manager",
    "firewall":   "firewall",
    "dbg":        "duetos debugger",
    "debugger":   "duetos debugger",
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

# QEMU's pointer is relative; the guest clamps to screen, so we mirror that
# and track our own notion of where the cursor is (same model the proven
# chaos-gui-driver uses). A one-shot pin-to-origin drops/clamps unreliably.
cur = [SCRW // 2, SCRH // 2]

def move_to(tx, ty):
    tx = max(0, min(SCRW - 1, tx))
    ty = max(0, min(SCRH - 1, ty))
    while cur[0] != tx or cur[1] != ty:
        dx = max(-40, min(40, tx - cur[0]))
        dy = max(-40, min(40, ty - cur[1]))
        hmp(f"mouse_move {dx} {dy}")
        cur[0] += dx; cur[1] += dy
        time.sleep(0.006)

def click(x, y, btn=1):
    move_to(x, y); hmp(f"mouse_button {btn}"); time.sleep(0.05); hmp("mouse_button 0")

def double_click(x, y):
    click(x, y); time.sleep(0.08); click(x, y)

def key(name, n=1):
    # Inter-key spacing. Pre-F-002 this had to be 0.18s because the
    # kbd-reader's VBox auto-repeat suppressor ran on EVERY host and ate
    # any same-key re-press inside ~100ms of its release — so a fast
    # start-menu nav landed short and opened the wrong app. That
    # suppressor is now VBox-only (kernel/core/boot_tasks.cpp), so on
    # QEMU/real-HW fast keys are delivered verbatim. We keep a modest
    # 0.09s here only to give QEMU's HMP time to flush each sendkey
    # (back-to-back monitor commands can otherwise coalesce); 0.06s
    # nav was verified correct after the fix.
    for _ in range(n):
        hmp(f"sendkey {name}"); time.sleep(0.09)

def shot(name):
    path = os.path.join(SHOT_DIR, f"{APP}-{name}.ppm")
    drain(); hmp(f"screendump {path}"); time.sleep(0.5); print(f"SHOT {path}", flush=True)

def launch_icon():
    double_click(ICON_X, ICON_Y)

def type_text(text):
    for ch in text:
        hmp("sendkey spc" if ch == " " else f"sendkey {ch}"); time.sleep(0.09)

def launch_startmenu():
    query = LAUNCH_QUERY.get(APP)
    if query is None:
        print(f"WARN no start-menu query for {APP}; falling back to icon", flush=True)
        launch_icon(); return
    # Ctrl+Esc opens the start menu with its search field focused.
    key("ctrl-esc"); time.sleep(0.4); shot("menu")
    type_text(query); time.sleep(0.5); shot("search")
    key("ret")

drain()
os.makedirs(SHOT_DIR, exist_ok=True)
shot("desktop")
if LAUNCH == "startmenu":
    launch_startmenu()
else:
    launch_icon()
time.sleep(1.5); shot("open")
shot_seq = 0
for k in [t for t in KEYS.split(",") if t]:
    if k == "shot":
        shot(f"typed-{shot_seq}"); shot_seq += 1; continue
    hmp(f"sendkey {k}"); time.sleep(0.05)
shot("typed")
hmp("sendkey ret"); time.sleep(0.5); shot("enter")
hmp("sendkey alt-spc"); time.sleep(0.3); shot("sysmenu")
hmp("sendkey esc"); time.sleep(0.2)
hmp("sendkey alt-f4"); time.sleep(0.5); shot("closed")
print("explore-app-driver done for", APP, flush=True)
sys.exit(0)
