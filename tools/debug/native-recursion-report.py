#!/usr/bin/env python3
"""Report native recursion and stack frame sizes from compiled kernel code.

Why: a kernel task has 128 KiB of stack and no way to recover from running off
its end, so every recursion that untrusted data can drive (page scripts, style
sheets, file formats) needs a check of the stack that is left. This lists the
call cycles in the compiled code that contain no such check, with the measured
frame size of each function, and the most stack that can go between two checks.

Usage:
  tools/debug/native-recursion-report.py [--guard NAME]... [--frames REGEX] FILE...

FILE is an object file or an unstripped ELF (with LTO only the ELF holds code).
Frame sizes are those of the build you pass. For the cycles use objects built
with -O0: an inlined guard is no longer visible as a call, so its function
counts as unchecked. For a source that the kernel always optimises (web/js),
append -O0 to its command from compile_commands.json. OBJDUMP names the
disassembler (default llvm-objdump-18). --guard adds a function whose callers
count as checked (defaults: NativeStackLow, WebStackExhausted,
ParseStackExhausted). --frames prints the frame size of matching functions.

Limits: calls through a pointer are not followed, and a cycle that is bounded
by a depth counter or by its data is listed too; read it before changing it.
"""

import argparse
import os
import re
import subprocess
import sys

DEFAULT_GUARDS = ["NativeStackLow", "WebStackExhausted", "ParseStackExhausted"]

HEADER = re.compile(r"^[0-9a-f]+ <(.+)>:$")
CALL = re.compile(r"\t(?:callq?|jmp)\s+0x[0-9a-f]+ <([^>+]+)(\+0x[0-9a-f]+)?>")
RELOC = re.compile(r"^\s+[0-9a-f]+:\s+R_X86_64_(?:PLT32|PC32)\s+(\S+?)-0x4$")
SUB = re.compile(r"\tsubq\s+\$(0x[0-9a-f]+), %rsp")
ALIGN = re.compile(r"\tandq\s+\$-(0x[0-9a-f]+), %rsp")


def parse(path, frames, calls):
    objdump = os.environ.get("OBJDUMP", "llvm-objdump-18")
    done = subprocess.run([objdump, "-dr", "--no-show-raw-insn", path], capture_output=True, text=True)
    if done.returncode != 0:
        sys.exit(f"{path}: {done.stderr.strip()} (an LTO object holds no machine code: pass the linked ELF)")
    text = done.stdout
    cur = None
    target = None  # callee named on the call line; a relocation on the next line replaces it
    for line in text.splitlines():
        reloc = RELOC.match(line)
        if target is not None:
            calls[cur].add(reloc.group(1) if reloc else target)
            calls[cur].discard("")
            target = None
        if reloc:
            continue
        head = HEADER.match(line)
        if head:
            cur = head.group(1)
            frames[cur] = 8  # return address
            calls.setdefault(cur, set())
            continue
        if cur is None:
            continue
        if "\tpushq" in line:
            frames[cur] += 8
            continue
        for pattern in (SUB, ALIGN):
            hit = pattern.search(line)
            if hit:
                frames[cur] += int(hit.group(1), 16)
        call = CALL.search(line)
        if call:
            # An unresolved call in an object file points at the instruction
            # after it, which says nothing: only the relocation counts.
            inside = call.group(2) is not None or ("call" not in line and call.group(1) == cur)
            target = "" if inside else call.group(1)


def components(calls):
    """Strongly connected components (Tarjan, iterative)."""
    index, low, on, stack, out = {}, {}, set(), [], []
    for root in calls:
        if root in index:
            continue
        work = [(root, iter(calls[root]))]
        index[root] = low[root] = len(index)
        stack.append(root)
        on.add(root)
        while work:
            node, it = work[-1]
            for nxt in it:
                if nxt not in calls:
                    continue
                if nxt not in index:
                    index[nxt] = low[nxt] = len(index)
                    stack.append(nxt)
                    on.add(nxt)
                    work.append((nxt, iter(calls[nxt])))
                    break
                if nxt in on:
                    low[node] = min(low[node], index[nxt])
            else:
                work.pop()
                if work:
                    low[work[-1][0]] = min(low[work[-1][0]], low[node])
                if low[node] == index[node]:
                    comp = []
                    while True:
                        top = stack.pop()
                        on.discard(top)
                        comp.append(top)
                        if top == node:
                            break
                    if len(comp) > 1 or node in calls[node]:
                        out.append(comp)
    return out


def reach(frames, calls, checked):
    """For each checked function: the most stack its callees take before the
    next check runs, and the path. A checked callee counts its own frame (the
    check runs after the frame is set up); a cycle counts once."""
    best = {}

    def cost(fn, active):
        if fn in best:
            return best[fn]
        if fn in active:
            return 0, ()
        own = frames.get(fn, 0)
        if fn in checked:
            best[fn] = (own, (fn,))
            return best[fn]
        top, path = 0, ()
        for nxt in calls.get(fn, ()):
            got, sub = cost(nxt, active | {fn})
            if got > top:
                top, path = got, sub
        if not active:
            best[fn] = (own + top, (fn,) + path)
            return best[fn]
        return own + top, (fn,) + path

    sys.setrecursionlimit(100000)
    out = []
    for fn in checked:
        top, path = 0, ()
        for nxt in calls[fn]:
            got, sub = cost(nxt, frozenset())
            if got > top:
                top, path = got, sub
        out.append((top, fn, path))
    return sorted(out, reverse=True)


def demangle(names):
    done = subprocess.run(["c++filt", "-p"], input="\n".join(names), capture_output=True, text=True)
    return dict(zip(names, done.stdout.splitlines())) if done.returncode == 0 else {n: n for n in names}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("files", nargs="+")
    ap.add_argument("--guard", action="append", default=[])
    ap.add_argument("--frames")
    ap.add_argument("--paths", type=int, default=5, help="how many worst paths to print (default 5)")
    args = ap.parse_args()
    guards = DEFAULT_GUARDS + args.guard

    frames, calls = {}, {}
    for path in args.files:
        parse(path, frames, calls)
    if not calls:
        sys.exit("no code found: nothing was checked")
    pretty = demangle(sorted(frames))

    checked = {fn for fn, outs in calls.items() if any(g in out for out in outs for g in guards)}
    open_calls = {fn: {o for o in outs if o not in checked} for fn, outs in calls.items() if fn not in checked}
    cycles = components(open_calls)
    print(f"functions={len(calls)} with-stack-check={len(checked)} cycles-without-check={len(cycles)}")
    for comp in sorted(cycles, key=lambda c: -sum(frames[f] for f in c)):
        print(f"cycle: {len(comp)} function(s), {sum(frames[f] for f in comp)} bytes if each runs once")
        for fn in sorted(comp, key=lambda f: -frames[f]):
            print(f"  {frames[fn]:6d}  {pretty.get(fn, fn)}")
    print("most stack used between one check and the next (compare with the guard margin):")
    for top, fn, path in reach(frames, calls, checked)[: args.paths]:
        print(f"  {top:6d}  after the check in {pretty.get(fn, fn)}")
        for step in path:
            print(f"          {frames.get(step, 0):6d}  {pretty.get(step, step)}")
    if args.frames:
        want = re.compile(args.frames)
        print("frames:")
        for fn in sorted(frames, key=lambda f: -frames[f]):
            if want.search(pretty.get(fn, fn)):
                print(f"  {frames[fn]:6d}  {pretty.get(fn, fn)}")


if __name__ == "__main__":
    main()
