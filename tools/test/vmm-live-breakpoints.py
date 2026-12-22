#!/usr/bin/env python3
"""Live check: duetos-vmm stops a real kernel at a breakpoint set at the first stop.

tests/host/test_vmm_breakpoints.cpp proves the decisions; this runs the tool
itself. Windows only (WHP), so it is run by hand, not by CI.

  stub    gdb connects to --gdb, sets the breakpoint before the guest has run
          one instruction, and continues. `monitor read` must show the same
          bytes there as gdb's own `x`.
  bridge  no gdb on the port: a native debugger halts duetos-vmm.exe at --break
          and calls vmm_dbg::Claim() and Bp(), as VS's Immediate window would.
          Then Run(), and a second breakpoint, to show that the guest gets past
          the first one.
  late    bridge: a Step() that a timer interrupt interrupts, with a breakpoint
          in the interrupt handler. TF then comes back when the handler
          returns, long after the step is over; the guest must not see it.
          Then the same with a Release() before the handler returns.

Usage:  python tools/test/vmm-live-breakpoints.py --kernel <duetos-kernel.elf>
            [--vmm tools/vmm/build/Debug/duetos-vmm.exe] [--mode stub|bridge|late|all]
            [--break-at kernel_main] [--then <symbol>] [--secs 0] [--mem 768]
            (a <symbol> late in the boot, such as TpmSelfTest, needs --secs 540)
            [--gdb-port 0]     (bridge: also open the stub, nobody connects)
            [--step] [--guest-traps]
Needs a Windows gdb and llvm-pdbutil on PATH; the .pdb next to the .exe.
Exit:   0 = every stop happened where it should, 1 = one did not.
"""

from __future__ import annotations

import argparse
import re
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
# Offsets in GuestStopState (tools/vmm/src/debug/host_stop.h).
RIP_SYM, REASON = 160, 320
NAME_BUF = RIP_SYM + 100  # unused tail of rip_sym: gdb cannot malloc a string argument


def run_gdb(commands: list[str], secs: int, args: list[str]) -> str:
    with tempfile.TemporaryDirectory() as tmp:
        script = Path(tmp) / "cmds.gdb"
        script.write_text("\n".join(commands) + "\n", encoding="ascii", newline="\n")
        proc = subprocess.Popen(["gdb", "-nx", "-batch", "-x", str(script), *args], stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        try:
            out, _ = proc.communicate(timeout=secs)
        except subprocess.TimeoutExpired:
            # /T: the program under a native gdb dies with it.
            subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)], capture_output=True)
            out, _ = proc.communicate()
            out += b"\n[check] time limit reached: gdb was still waiting for the guest\n"
        return out.decode("utf-8", "replace")


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def show(text: str) -> None:
    keep = re.compile(r"\[vmm|\[check\]|^stop|^Breakpoint|^Error|could not|^Cannot|^= |kernel_main|\[traps\] self|debug/bp|#BP|#DB")
    for line in text.splitlines():
        if keep.search(line) and "vpci" not in line:
            print("   ", line[:170])


def check_stub(opt: argparse.Namespace) -> bool:
    port = free_port()
    with tempfile.TemporaryDirectory() as tmp, open(Path(tmp) / "vmm.log", "w+b") as log:
        vmm = subprocess.Popen([opt.vmm, "--kernel", opt.kernel, "--mem", str(opt.mem), "--no-window", "--gdb", str(port)],
                               stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
        try:
            for _ in range(opt.secs * 2):
                if vmm.poll() is not None or b"waiting for a client" in Path(log.name).read_bytes():
                    break
                time.sleep(0.5)
            cmds = ["set confirm off", "set pagination off", "set tcp connect-timeout 20", f"target remote localhost:{port}",
                    r'printf "stop 0: rip=%p\n", $rip', f"x/8xb &{opt.break_at}", f"monitor read {opt.break_at} 8",
                    f"break {opt.break_at}", "continue",
                    r'printf "stop 1: rip=%p\n", $rip', "info symbol $rip"]
            if opt.then:
                cmds += [f"break {opt.then}", "continue", r'printf "stop 2: rip=%p\n", $rip', "info symbol $rip"]
            out = run_gdb(cmds, opt.secs, [opt.kernel])
        finally:
            vmm.kill()
            vmm.wait()
        show(Path(log.name).read_text(encoding="utf-8", errors="replace"))
    show(out)
    hits = re.findall(r"^Breakpoint \d+, .*?(\w+) \(", out, re.M)
    want = [opt.break_at] + ([opt.then] if opt.then else [])
    print("    hit:", hits, "wanted:", want)
    # Before the breakpoint is planted, so both show the kernel's own code.
    by_x = re.search(r"^0x[0-9a-f]+ <[^>]*>:((?:\s+0x[0-9a-f]{2}){8})\s*$", out, re.M)
    by_monitor = re.search(rf"^{opt.break_at} addr=.*\n(.*)", out, re.M)
    code = [m[1].replace("0x", "").split() if m else [] for m in (by_x, by_monitor)]
    print("    code by x:", code[0], "by monitor read:", code[1])
    return hits == want and len(code[0]) == 8 and code[0] == code[1]


def bridge_symbols(vmm: Path) -> dict[str, int]:
    """Offsets from the image base; ASLR moves the base on every run."""
    dump = subprocess.run(["llvm-pdbutil", "dump", "--publics", str(vmm.with_suffix(".pdb"))], capture_output=True, text=True,
                          check=True).stdout
    sections = [int(v, 16) for v in re.findall(
        r"VirtualAddress: (0x[0-9A-F]+)",
        subprocess.run(["llvm-readobj", "--sections", str(vmm)], capture_output=True, text=True, check=True).stdout)]
    found = {}
    names = {name: "vmm_dbg" for name in ("Claim", "Release", "Bp", "Clr", "Run", "Step", "WriteB")}
    for name, scope in (names | {"PassTrapOn": "Vmm", "g_stop_state": "vmm"}).items():
        m = re.search(rf"`\?{name}@{scope}@[^`]*`\s*\n\s*flags = \w+, addr = (\d+):(\d+)", dump)
        if not m:
            sys.exit(f"{name} is not in the PDB of {vmm}")
        found[name] = sections[int(m[1]) - 1] + int(m[2])
    return found


class Bridge:
    """gdb commands that call vmm_dbg:: in a duetos-vmm.exe halted at --break."""

    def __init__(self, vmm: str) -> None:
        self.sym = bridge_symbols(Path(vmm))
        self.fn = {name: f"($base + {off:#x})" for name, off in self.sym.items()}
        self.run = f'call ((void(*)()){self.fn["Run"]})()'
        self.step = f'call ((void(*)()){self.fn["Step"]})()'
        self.claim, self.release = (f'printf "= {name}() -> %s\\n", ((char*(*)()){self.fn[name]})()'
                                    for name in ("Claim", "Release"))
        self.start = ["set confirm off", "set pagination off", "run",
                      "set $base = (unsigned long long)$_tlb->process_environment_block->image_base_address", self.claim]

    def state(self, off: int) -> str:
        return f"($base + {self.sym['g_stop_state'] + off:#x})"

    def by_name(self, call: str, name: str) -> list[str]:
        buf = self.state(NAME_BUF)
        return [f'set {{char[{len(name) + 1}]}}{buf} = "{name}"',
                f'printf "= {call}({name}) -> %d\\n", ((unsigned char(*)(char*)){self.fn[call]})((char*){buf})']

    def stop(self, n: int) -> str:
        return (f'printf "stop {n}: guest %s reason=%d\\n", (char*){self.state(RIP_SYM)}, '
                f'*(unsigned char*){self.state(REASON)}')


def run_bridge(opt: argparse.Namespace, cmds: list[str]) -> tuple[str, list[tuple[str, str, str]]]:
    args = ["--args", opt.vmm, "--kernel", opt.kernel, "--mem", str(opt.mem), "--no-window", "--break"]
    if opt.gdb_port:
        args += ["--gdb", str(opt.gdb_port)]
    out = run_gdb([*cmds, "kill"], opt.secs, args)
    if opt.raw:
        print(out)
    show(out)
    stops = re.findall(r"^stop (\d): guest (.*?) reason=(\d)", out, re.M)
    print("    stops:", stops)
    return out, stops


def entry_of(name: str, where: str) -> bool:
    """`where` is g_stop_state.rip_sym: a mangled name and an offset."""
    return re.search(rf"(^|\d){name}(Ev|Ey)?\+0x0 ", where) is not None


def check_late(opt: argparse.Namespace) -> bool:
    task, handler = "SchedSleepTicks", "TimerHandler"
    b = Bridge(opt.vmm)
    cmds = [*b.start, *b.by_name("Bp", task), "continue", b.stop(1),
            *b.by_name("Clr", task), b.step, "continue", b.stop(2),
            # The guest's timer runs on while it is stopped, so the interrupt is
            # due before the next instruction.
            *b.by_name("Bp", handler), "shell sleep 1", b.step, "continue", b.stop(3),
            # The handler returns and TF comes back; then the next tick, and
            # then a task that runs.
            b.run, "continue", b.stop(4),
            *b.by_name("Clr", handler), *b.by_name("Bp", task), b.run, "continue", b.stop(5),
            # Again, but the bridge has let go when TF comes back. PassTrapOn()
            # is where the VMM then deals with it.
            *b.by_name("Bp", handler), "shell sleep 1", b.step, "continue", b.stop(6),
            b.release, f'tbreak *{b.fn["PassTrapOn"]}', b.run, "continue",
            f'printf "= late step after Release(): %d\\n", $pc == {b.fn["PassTrapOn"]}',
            b.claim, "continue", b.stop(7), *b.by_name("Clr", handler), b.run, "continue", b.stop(8)]
    out, stops = run_bridge(opt, cmds)
    want = [(task, "3"), ("", "1"), (handler, "3"), (handler, "3"), (task, "3"), (handler, "3"), (handler, "3"), (task, "3")]
    kernel_stopped = "[gdb-server] stop generation" in out
    print("    the guest's own debugger was entered:", kernel_stopped)
    return (not kernel_stopped and "= late step after Release(): 1" in out and len(stops) == len(want)
            and all(r == reason and (not name or entry_of(name, where)) for (name, reason), (_, where, r) in zip(want, stops)))


def check_bridge(opt: argparse.Namespace) -> bool:
    b = Bridge(opt.vmm)
    cmds = [*b.start, *b.by_name("Bp", opt.break_at), "continue", b.stop(1)]
    if opt.step:
        cmds += [b.step, "continue", b.stop(2)]
    if opt.then:
        cmds += [*b.by_name("Bp", opt.then), b.run, "continue", b.stop(3)]
    if opt.guest_traps:
        # The kernel stands its int3 and debug-register self-tests down when it
        # is told of a debugger. Clear that flag: they must pass all the same.
        name = "g_debug_stub"
        cmds += [f'set {{char[{len(name) + 1}]}}{b.state(NAME_BUF)} = "{name}"',
                 f'call ((void(*)(char*, unsigned char)){b.fn["WriteB"]})((char*){b.state(NAME_BUF)}, 0)',
                 "while 1", b.run, "continue", b.stop(4), "end"]
    out, stops = run_bridge(opt, cmds)

    def at(n: str, name: str) -> bool:
        return any(s == n and r == "3" and entry_of(name, where) for s, where, r in stops)

    ok = at("1", opt.break_at)
    if opt.step:
        ok = ok and any(s == "2" and r == "1" for s, _, r in stops)
    if opt.then:
        ok = ok and at("3", opt.then)
    if opt.guest_traps:
        for line in ("self-test OK \u2014 #BP and spurious both recovered", r"debug/bp : self-test OK"):
            seen = re.search(line, out) is not None
            print(f"    guest log {line!r}: {'seen' if seen else 'MISSING'}")
            ok = ok and seen
    return ok


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--kernel", required=True)
    ap.add_argument("--vmm", default=str(ROOT / "tools/vmm/build/Debug/duetos-vmm.exe"))
    ap.add_argument("--mode", choices=("stub", "bridge", "late", "all"), default="all")
    ap.add_argument("--break-at", default="kernel_main")
    ap.add_argument("--then", default="")
    ap.add_argument("--step", action="store_true", help="bridge: Step() once between the two breakpoints")
    ap.add_argument("--guest-traps", action="store_true",
                    help="bridge, needs --then TrapsSelfTest: the kernel's own int3 and #DB self-tests must still pass")
    ap.add_argument("--secs", type=int, default=0,
                    help="limit per mode (180, late: 900); starting gdb and the VMM alone can take 45 s on a busy PC")
    ap.add_argument("--mem", type=int, default=768)
    ap.add_argument("--gdb-port", type=int, default=0)
    ap.add_argument("--raw", action="store_true", help="bridge: print everything")
    opt = ap.parse_args()
    ok = True
    for mode, check in (("stub", check_stub), ("bridge", check_bridge), ("late", check_late)):
        if opt.mode in (mode, "all"):
            print(f"[{mode}]")
            limit = opt.secs or (900 if mode == "late" else 180)
            good = check(argparse.Namespace(**{**vars(opt), "secs": limit}))
            print(f"[{mode}] {'PASS' if good else 'FAIL'}")
            ok = ok and good
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
