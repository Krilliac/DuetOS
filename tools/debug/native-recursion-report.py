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

Two functions can share a name: each source may have its own function of
internal linkage (static, anonymous namespace). They are kept apart and shown
as "name [file: source at address]"; a call reaches the one in its own file.
A global name that several files define (an inline function) is one function
with the largest of the frames. The result does not depend on the order of
the files.

Limits: calls through a pointer are not followed, and a cycle that is bounded
by a depth counter or by its data is listed too; read it before changing it.
"Most stack" adds up every function of an unchecked cycle, so it is an upper
bound. In a whole kernel ELF one cycle of hundreds of functions (scheduler and
logging) dominates it: pass the objects of one subsystem for a useful number.
"""

import argparse
import os
import re
import subprocess
import sys

DEFAULT_GUARDS = ["NativeStackLow", "WebStackExhausted", "ParseStackExhausted"]

HEADER = re.compile(r"^([0-9a-f]+) <(.+)>:$")
CALL = re.compile(r"\t(?:callq?|jmp)\s+0x([0-9a-f]+) <([^>+]+)(\+0x[0-9a-f]+)?>")
RELOC = re.compile(r"^\s+[0-9a-f]+:\s+R_X86_64_(?:PLT32|PC32)\s+(\S+?)-0x4$")
SUB = re.compile(r"\tsubq\s+\$(0x[0-9a-f]+), %rsp")
ALIGN = re.compile(r"\tandq\s+\$-(0x[0-9a-f]+), %rsp")
# address, seven flag columns (the first says local or global), section, size, name
SYMBOL = re.compile(r"^([0-9a-f]+) (.)(.{6}) (\S+)\t[0-9a-f]+ (?:\.\w+ )?(.+)$")


class Function:
    def __init__(self, name, addr, origin, local):
        self.name, self.addr, self.origin, self.local = name, addr, origin, local
        self.frame = 8  # return address
        self.targets = set()  # (name, address or None when a relocation named it)
        self.key = name


def parse(path):
    """The functions of one file. A name is not an identity: two sources can
    each have a function of internal linkage with the same name, so every
    function keeps where it comes from and whether its symbol is local."""
    objdump = os.environ.get("OBJDUMP", "llvm-objdump-18")
    done = subprocess.run([objdump, "-dr", "-t", "--no-show-raw-insn", path], capture_output=True, text=True)
    if done.returncode != 0:
        sys.exit(f"{path}: {done.stderr.strip()} (an LTO object holds no machine code: pass the linked ELF)")
    symbols, source = {}, None  # (name, address) -> (local, source file of a linked ELF)
    functions = []
    cur = None
    target = None  # callee named on the call line; a relocation on the next line replaces it
    for line in done.stdout.splitlines():
        symbol = SYMBOL.match(line)
        if symbol:
            if "f" in symbol.group(3):  # a file symbol: the local symbols after it belong to that source
                source = symbol.group(5)
            else:
                symbols.setdefault((symbol.group(5), int(symbol.group(1), 16)), (symbol.group(2) == "l", source))
            continue
        reloc = RELOC.match(line)
        if target is not None:
            cur.targets.add((reloc.group(1), None) if reloc else target)
            cur.targets.discard(("", None))
            target = None
        if reloc:
            continue
        head = HEADER.match(line)
        if head:
            name, addr = head.group(2), int(head.group(1), 16)
            local, origin = symbols.get((name, addr), (False, None))
            # Only a linked file can hold a name twice; there the source and the address tell them apart.
            cur = Function(name, addr, f"{path}: {origin} at 0x{addr:x}" if local and origin else path, local)
            functions.append(cur)
            continue
        if cur is None:
            continue
        if "\tpushq" in line:
            cur.frame += 8
            continue
        for pattern in (SUB, ALIGN):
            hit = pattern.search(line)
            if hit:
                cur.frame += int(hit.group(1), 16)
        call = CALL.search(line)
        if call:
            # An unresolved call in an object file points at the instruction
            # after it, which says nothing: only the relocation counts.
            addr = int(call.group(1), 16)
            inside = call.group(3) is not None or ("call" not in line and (call.group(2), addr) == (cur.name, cur.addr))
            target = ("", None) if inside else (call.group(2), addr)
    if target is not None:  # the output ends with a call, as a file whose last function ends in a tail call
        cur.targets.add(target)
        cur.targets.discard(("", None))
    return functions


def link(files):
    """Give every function a key and resolve the calls: {key: frame},
    {key: callee keys}, {key: name}. A local function whose name is defined
    anywhere else gets its origin into the key and is called only from its own
    file. A global name defined twice (an inline function in two objects, a
    file passed twice) is one function with the largest frame, so the result
    never depends on the order of the files."""
    everything = [fn for functions in files for fn in functions]
    count = {}
    for fn in everything:
        count[fn.name] = count.get(fn.name, 0) + 1
    for fn in everything:
        if fn.local and count[fn.name] > 1:
            fn.key = f"{fn.name} [{fn.origin}]"
    frames, calls, names = {}, {}, {}
    for functions in files:
        by_name = {}
        for fn in functions:
            by_name.setdefault(fn.name, []).append(fn)
        for fn in functions:
            frames[fn.key] = max(frames.get(fn.key, 0), fn.frame)
            names[fn.key] = fn.name
            outs = calls.setdefault(fn.key, set())
            for name, addr in fn.targets:
                # With function sections a call of a local function names its section.
                if name not in count and name.startswith(".text.") and name[6:] in by_name:
                    name = name[6:]
                here = by_name.get(name, [])
                exact = [callee for callee in here if callee.addr == addr]
                # Without a matching address every candidate counts: too much stack, never too little.
                outs.update(callee.key for callee in (exact if len(here) > 1 and exact else here) or ())
                if not here:
                    outs.add(name)
    return frames, calls, names


def components(calls):
    """Strongly connected components, callees first (Tarjan, iterative)."""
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
                    out.append(comp)
    return out


def reach(frames, calls, checked):
    """For each checked function: the most stack its callees take before the
    next check runs, and the path. A checked callee counts its own frame (the
    check runs after the frame is set up); a cycle counts each of its functions
    once, wherever it is entered."""
    best = {fn: (frames[fn], (fn,)) for fn in checked}

    def worst(callees):
        return max((best[fn] for fn in callees if fn in best), default=(0, ()))

    for comp in components({fn: outs for fn, outs in calls.items() if fn not in checked}):
        top, path = worst({nxt for fn in comp for nxt in calls[fn]})
        total = top + sum(frames[fn] for fn in comp)
        # Sorted, so that the same code prints the same report on every run.
        members = tuple(sorted(comp, key=lambda fn: (-frames[fn], fn)))
        best.update((fn, (total, members + path)) for fn in comp)
    return sorted(((*worst(calls[fn]), fn) for fn in checked), reverse=True)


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

    frames, calls, names = link([parse(path) for path in args.files])
    if not calls:
        sys.exit("no code found: nothing was checked")
    plain = demangle(sorted(set(names.values())))
    pretty = {key: plain.get(name, name) + key[len(name):] for key, name in names.items()}

    checked = {fn for fn, outs in calls.items() if any(g in names.get(out, out) for out in outs for g in guards)}
    open_calls = {fn: {o for o in outs if o not in checked} for fn, outs in calls.items() if fn not in checked}
    cycles = [comp for comp in components(open_calls) if len(comp) > 1 or comp[0] in open_calls[comp[0]]]
    print(f"functions={len(calls)} with-stack-check={len(checked)} cycles-without-check={len(cycles)}")
    for comp in sorted(cycles, key=lambda c: (-sum(frames[f] for f in c), sorted(c))):
        print(f"cycle: {len(comp)} function(s), {sum(frames[f] for f in comp)} bytes if each runs once")
        for fn in sorted(comp, key=lambda f: (-frames[f], f)):
            print(f"  {frames[fn]:6d}  {pretty.get(fn, fn)}")
    print("most stack used between one check and the next (compare with the guard margin):")
    for top, path, fn in reach(frames, calls, checked)[: args.paths]:
        print(f"  {top:6d}  after the check in {pretty.get(fn, fn)}")
        for step in path:
            print(f"          {frames.get(step, 0):6d}  {pretty.get(step, step)}")
    if args.frames:
        want = re.compile(args.frames)
        print("frames:")
        for fn in sorted(frames, key=lambda f: (-frames[f], f)):
            if want.search(pretty.get(fn, fn)):
                print(f"  {frames[fn]:6d}  {pretty.get(fn, fn)}")


if __name__ == "__main__":
    main()
