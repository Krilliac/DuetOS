#!/usr/bin/env python3
"""chaos-pe-driver.py — PE spawn/kill storm + handle-table exhaustion driver.

Drives desktop-qmp-session.sh over the HMP monitor. Goal: spawn many
processes/windows as fast as possible (rapid double-clicks on desktop
icons + Start-menu app/PE shortcuts), churn open/close via title-bar X,
and try to exhaust the Win32 ~64/type handle table. Watches the serial
log for spawn vs teardown balance and for crash/wedge/panic markers.

HMP contract (per harness header):
  mouse_move DX DY   relative pointer motion
  mouse_button N     1=left 2=right 4=middle; 0=release (double-click =
                     two quick down/up pairs within the dbl-click window)
  screendump path

This is a chaos/robustness test: it never asserts "PASS"; it dumps the
spawn/release tally + any crash evidence and exits 0 so the harness
preserves the serial log for offline boot-log-analyze.

Invoked as: python3 chaos-pe-driver.py <MON_SOCK> <SERIAL_LOG>
"""
import socket, sys, time

mon_p, slog = sys.argv[1], sys.argv[2]
DURATION = float(__import__("os").environ.get("CHAOS_SECS", "78"))


def logtext():
    try:
        return open(slog, "rb").read().decode("utf-8", "replace")
    except FileNotFoundError:
        return ""


s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
connected = False
for _ in range(120):
    try:
        s.connect(mon_p)
        connected = True
        break
    except (FileNotFoundError, ConnectionRefusedError):
        time.sleep(0.25)
if not connected:
    print("FAIL: could not connect to QEMU monitor socket %s" % mon_p, file=sys.stderr, flush=True)
    sys.exit(2)
s.settimeout(0.05)
time.sleep(0.5)


def drain():
    try:
        while s.recv(65536):
            pass
    except Exception:
        pass


drain()

SCRW, SCRH = 1024, 768
# Stateful relative-pointer model (matches chaos-gui-driver & explore-app-driver):
# a one-shot `mouse_move -4000 -4000` pin-to-origin drops/clamps unreliably in QEMU.
cur = [SCRW // 2, SCRH // 2]


def hmp(line):
    s.sendall((line + "\n").encode())
    time.sleep(0.02)
    drain()


def move_to(tx, ty):
    tx = max(0, min(SCRW - 1, tx))
    ty = max(0, min(SCRH - 1, ty))
    while cur[0] != tx or cur[1] != ty:
        dx = max(-40, min(40, tx - cur[0]))
        dy = max(-40, min(40, ty - cur[1]))
        hmp("mouse_move %d %d" % (dx, dy))
        cur[0] += dx
        cur[1] += dy
        time.sleep(0.006)


def key(name, n=1):
    for _ in range(n):
        hmp("sendkey %s" % name)
        time.sleep(0.06)


def click():
    hmp("mouse_button 1")
    time.sleep(0.03)
    hmp("mouse_button 0")
    time.sleep(0.03)


def dblclick():
    hmp("mouse_button 1"); time.sleep(0.02); hmp("mouse_button 0"); time.sleep(0.04)
    hmp("mouse_button 1"); time.sleep(0.02); hmp("mouse_button 0"); time.sleep(0.05)


def dblclick_at(x, y):
    move_to(x, y)
    dblclick()


def count(txt, needle):
    return txt.count(needle)


print("=== chaos-pe-driver: PE spawn/kill storm (%.0fs) ===" % DURATION, flush=True)
mark = len(logtext())
start = time.time()
deadline = start + DURATION

# Real 2x2 row-major desktop icon grid (boot_bringup.cpp + desktop_icons.cpp):
#   0 Task Manager (62, 66)   1 Kernel Log (158, 66)
#   2 Inspect      (62, 158)  3 Files      (158, 158)
icon_centers = [
    (20 + (idx % 2) * 96 + 42, 24 + (idx // 2) * 92 + 42)
    for idx in range(4)
]

# Start-menu launches: the text typed into the Duet start menu's search
# field (duet_start_menu_core.h), Enter activates the top result.
#   "duetos notes" = the /APPS shortcut SAMPLE.MNF plants (a user shortcut
#                    launch path; a PE shortcut name works the same way)
#   the rest       = built-in apps
menu_targets = ["duetos notes", "calculator", "notepad", "terminal"]

rounds = 0
while time.time() < deadline:
    rounds += 1
    # --- Phase A: desktop-icon double-click storm (window raise churn) ---
    for (ix, iy) in icon_centers:
        if time.time() >= deadline:
            break
        dblclick_at(ix, iy)

    # --- Phase B: Start-menu keyboard launch (a /APPS shortcut + built-in apps) ---
    for query in menu_targets:
        if time.time() >= deadline:
            break
        key("ctrl-esc")
        time.sleep(0.15)
        for ch in query:
            key("spc" if ch == " " else ch)
        time.sleep(0.15)
        key("ret")
        time.sleep(0.10)

    # --- Phase C: close churn — Alt+F4 closes the active top window cleanly,
    # supplemented by titlebar-corner clicks. ---
    if time.time() < deadline:
        for _ in range(3):
            if time.time() >= deadline:
                break
            key("alt-f4")
            time.sleep(0.05)

    # periodic progress so a wedge is visible in driver stdout
    el = time.time() - start
    txt = logtext()[mark:]
    sp = count(txt, "[win] create")
    rel = count(txt, "[proc] release: done")
    icl = count(txt, "[ui] desktop icon launch")
    print("  t=%4.1fs round=%d  win-create=%d  proc-release-done=%d  icon-launch=%d"
          % (el, rounds, sp, rel, icl), flush=True)

# Settle so trailing teardowns flush to the log.
time.sleep(4.0)
hmp("screendump /tmp/chaos-pe-final.ppm")
time.sleep(0.5)

txt = logtext()[mark:]
full = logtext()

def grepc(t, needle):
    return sum(1 for ln in t.splitlines() if needle in ln)

win_create   = count(txt, "[win] create")
as_freed     = grepc(txt, "[as] regions freed")
rel_done     = count(txt, "[proc] release: done")
rel_post_as  = count(txt, "[proc] release: post-AS")
spawn_ok     = grepc(txt, "LAUNCH OK pid=")
spawn_fail   = grepc(txt, "LAUNCH FAIL")
icon_launch  = count(txt, "[ui] desktop icon launch")
htable_full  = sum(1 for ln in txt.splitlines()
                   if ("handle" in ln.lower() and ("full" in ln.lower() or "exhaust" in ln.lower()
                       or "refus" in ln.lower() or "capacity" in ln.lower())))
htable_oor   = grepc(txt, "Remove: handle out of range")  # deliberate sweep noise

panic   = sum(1 for ln in txt.splitlines() if "PANIC" in ln or "TRIPLE" in ln or "kernel oops" in ln)
gp_uaf  = sum(1 for ln in txt.splitlines()
              if "use-after-free" in ln or "double-free" in ln or "double free" in ln
              or "#GP" in ln or "#PF" in ln or "#UD" in ln)

print("\n=== chaos-pe storm summary ===", flush=True)
print("  rounds executed:            %d" % rounds)
print("  [win] create:               %d" % win_create)
print("  /APPS LAUNCH OK pid=:        %d" % spawn_ok)
print("  /APPS LAUNCH FAIL:           %d" % spawn_fail)
print("  [ui] desktop icon launch:   %d" % icon_launch)
print("  [proc] release: post-AS:    %d" % rel_post_as)
print("  [proc] release: done:       %d" % rel_done)
print("  [as] regions freed:         %d" % as_freed)
print("  handle-table refuse/full:   %d" % htable_full)
print("  handle out-of-range sweep:  %d (deliberate selftest noise)" % htable_oor)
print("  PANIC/TRIPLE/oops:          %d" % panic)
print("  #GP/#PF/#UD/UAF/dbl-free:    %d" % gp_uaf)
print("  --- spawn vs teardown balance ---")
print("  spawn-ish (win_create+spawn_ok) = %d ; teardown (rel_done) = %d"
      % (win_create + spawn_ok, rel_done))

# Echo any genuinely scary lines (filter the known-deliberate sweep).
scary = [ln for ln in txt.splitlines()
         if ("PANIC" in ln or "TRIPLE" in ln or "kernel oops" in ln
             or "use-after-free" in ln or "double free" in ln or "double-free" in ln)]
for ln in scary[:20]:
    print("  !! " + ln.strip()[-100:])

print("RESULT: chaos run complete (see counts; analyze serial log offline)", flush=True)
sys.exit(0)
