#!/usr/bin/env python3
"""Contract: tools/debug/native-recursion-report.py keeps functions of the same name apart.

WHY
    The report is cited for the kernel's stack margins. It stored frames by
    symbol name: of two sources that each have `namespace { int Walk(int); }`
    it kept the frame of the file named last and merged the calls of both, so
    a 4 KiB frame was reported as 112 bytes or the other way round, and a
    stack check in one Walk hid the unchecked recursion of the other.

CHECKS
    The tool runs on disassembly that llvm-objdump-18 printed for the sources
    below (clang++-18 -O0 -ffreestanding -fno-stack-protector -mno-red-zone,
    d.cpp also with -ffunction-sections; lines without a frame, call or
    symbol cut), handed to it by a stand-in
    for OBJDUMP, so it runs in a job without a compiler. Where clang++-18,
    ld.lld-18 and llvm-objdump-18 exist the sources are also compiled and
    measured for real.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / "tools/debug/native-recursion-report.py"
WALK = "_ZN12_GLOBAL__N_14WalkEi"

SOURCES = {
    "a.cpp": """void Sink(char*);
namespace { int Walk(int n) { char buf[4096]; Sink(buf); return n ? Walk(n - 1) + buf[0] : 0; } }
int EnterA(int n) { return Walk(n); }
""",
    "b.cpp": """bool NativeStackLow();
void Sink(char*);
namespace { int Walk(int n) { char buf[64]; Sink(buf); if (NativeStackLow()) return 0; return n ? Walk(n - 1) + buf[0] : 0; } }
int EnterB(int n) { return Walk(n); }
""",
    "c.cpp": """int EnterA(int);
int EnterB(int);
void Sink(char*) {}
bool NativeStackLow() { return false; }
static int Only(int n) { return n ? Only(n - 1) : 0; }
extern "C" void _start() { EnterA(3); EnterB(3); Only(3); }
""",
    "d.cpp": """static int Pong(int);
static int Ping(int n) { return n ? Pong(n - 1) : 0; }
static int Pong(int n) { return n ? Ping(n - 1) : 1; }
int EnterD(int n) { return Ping(n); }
""",
}

DUMPS = {
    "a.o": """
SYMBOL TABLE:
0000000000000000 l    df *ABS*\t0000000000000000 a.cpp
0000000000000000 l    d  .text\t0000000000000000 .text
0000000000000020 l     F .text\t000000000000005f _ZN12_GLOBAL__N_14WalkEi
0000000000000000 g     F .text\t0000000000000019 _Z6EnterAi
0000000000000000         *UND*\t0000000000000000 _Z4SinkPc

Disassembly of section .text:

0000000000000000 <_Z6EnterAi>:
       0:      \tpushq\t%rbp
       4:      \tsubq\t$0x10, %rsp
       e:      \tcallq\t0x20 <_ZN12_GLOBAL__N_14WalkEi>

0000000000000020 <_ZN12_GLOBAL__N_14WalkEi>:
      20:      \tpushq\t%rbp
      24:      \tsubq\t$0x1020, %rsp
      35:      \tcallq\t0x3a <_ZN12_GLOBAL__N_14WalkEi+0x1a>
\t\t0000000000000036:  R_X86_64_PLT32\t_Z4SinkPc-0x4
      4a:      \tcallq\t0x20 <_ZN12_GLOBAL__N_14WalkEi>
      5e:      \tjmp\t0x70 <_ZN12_GLOBAL__N_14WalkEi+0x50>
""",
    "b.o": """
SYMBOL TABLE:
0000000000000000 l    df *ABS*\t0000000000000000 b.cpp
0000000000000000 l    d  .text\t0000000000000000 .text
0000000000000020 l     F .text\t000000000000006e _ZN12_GLOBAL__N_14WalkEi
0000000000000000 g     F .text\t0000000000000019 _Z6EnterBi
0000000000000000         *UND*\t0000000000000000 _Z4SinkPc
0000000000000000         *UND*\t0000000000000000 _Z14NativeStackLowv

Disassembly of section .text:

0000000000000000 <_Z6EnterBi>:
       0:      \tpushq\t%rbp
       4:      \tsubq\t$0x10, %rsp
       e:      \tcallq\t0x20 <_ZN12_GLOBAL__N_14WalkEi>

0000000000000020 <_ZN12_GLOBAL__N_14WalkEi>:
      20:      \tpushq\t%rbp
      24:      \tsubq\t$0x60, %rsp
      2f:      \tcallq\t0x34 <_ZN12_GLOBAL__N_14WalkEi+0x14>
\t\t0000000000000030:  R_X86_64_PLT32\t_Z4SinkPc-0x4
      34:      \tcallq\t0x39 <_ZN12_GLOBAL__N_14WalkEi+0x19>
\t\t0000000000000035:  R_X86_64_PLT32\t_Z14NativeStackLowv-0x4
      41:      \tjmp\t0x52 <_ZN12_GLOBAL__N_14WalkEi+0x32>
      62:      \tcallq\t0x20 <_ZN12_GLOBAL__N_14WalkEi>
      70:      \tjmp\t0x7f <_ZN12_GLOBAL__N_14WalkEi+0x5f>
""",
    "c.o": """
SYMBOL TABLE:
0000000000000000 l    df *ABS*\t0000000000000000 c.cpp
0000000000000000 l    d  .text\t0000000000000000 .text
0000000000000050 l     F .text\t000000000000003b _ZL4Onlyi
0000000000000000 g     F .text\t000000000000000f _Z4SinkPc
0000000000000010 g     F .text\t000000000000000d _Z14NativeStackLowv
0000000000000020 g     F .text\t0000000000000024 _start
0000000000000000         *UND*\t0000000000000000 _Z6EnterAi
0000000000000000         *UND*\t0000000000000000 _Z6EnterBi

Disassembly of section .text:

0000000000000000 <_Z4SinkPc>:
       0:      \tpushq\t%rbp
       4:      \tpushq\t%rax

0000000000000010 <_Z14NativeStackLowv>:
      10:      \tpushq\t%rbp

0000000000000020 <_start>:
      20:      \tpushq\t%rbp
      29:      \tcallq\t0x2e <_start+0xe>
\t\t000000000000002a:  R_X86_64_PLT32\t_Z6EnterAi-0x4
      33:      \tcallq\t0x38 <_start+0x18>
\t\t0000000000000034:  R_X86_64_PLT32\t_Z6EnterBi-0x4
      3d:      \tcallq\t0x50 <_ZL4Onlyi>

0000000000000050 <_ZL4Onlyi>:
      50:      \tpushq\t%rbp
      54:      \tsubq\t$0x10, %rsp
      6b:      \tcallq\t0x50 <_ZL4Onlyi>
      73:      \tjmp\t0x82 <_ZL4Onlyi+0x32>
""",
    "d_sections.o": """
SYMBOL TABLE:
0000000000000000 l    df *ABS*\t0000000000000000 d.cpp
0000000000000000 l    d  .text._Z6EnterDi\t0000000000000000 .text._Z6EnterDi
0000000000000000 l     F .text._ZL4Pingi\t000000000000003b _ZL4Pingi
0000000000000000 l    d  .text._ZL4Pingi\t0000000000000000 .text._ZL4Pingi
0000000000000000 l     F .text._ZL4Pongi\t000000000000003e _ZL4Pongi
0000000000000000 l    d  .text._ZL4Pongi\t0000000000000000 .text._ZL4Pongi
0000000000000000 g     F .text._Z6EnterDi\t0000000000000019 _Z6EnterDi

Disassembly of section .text._Z6EnterDi:

0000000000000000 <_Z6EnterDi>:
       0:      \tpushq\t%rbp
       4:      \tsubq\t$0x10, %rsp
       e:      \tcallq\t0x13 <_Z6EnterDi+0x13>
\t\t000000000000000f:  R_X86_64_PLT32\t.text._ZL4Pingi-0x4

Disassembly of section .text._ZL4Pingi:

0000000000000000 <_ZL4Pingi>:
       0:      \tpushq\t%rbp
       4:      \tsubq\t$0x10, %rsp
      1b:      \tcallq\t0x20 <_ZL4Pingi+0x20>
\t\t000000000000001c:  R_X86_64_PLT32\t.text._ZL4Pongi-0x4
      23:      \tjmp\t0x32 <_ZL4Pingi+0x32>

Disassembly of section .text._ZL4Pongi:

0000000000000000 <_ZL4Pongi>:
       0:      \tpushq\t%rbp
       4:      \tsubq\t$0x10, %rsp
      1b:      \tcallq\t0x20 <_ZL4Pongi+0x20>
\t\t000000000000001c:  R_X86_64_PLT32\t.text._ZL4Pingi-0x4
      23:      \tjmp\t0x35 <_ZL4Pongi+0x35>
""",
    "linked.elf": """
SYMBOL TABLE:
0000000000000000 l    df *ABS*\t0000000000000000 a.cpp
0000000000201220 l     F .text\t000000000000005f _ZN12_GLOBAL__N_14WalkEi
0000000000000000 l    df *ABS*\t0000000000000000 b.cpp
00000000002012a0 l     F .text\t000000000000006e _ZN12_GLOBAL__N_14WalkEi
0000000000000000 l    df *ABS*\t0000000000000000 c.cpp
0000000000201360 l     F .text\t000000000000003b _ZL4Onlyi
0000000000201200 g     F .text\t0000000000000019 _Z6EnterAi
0000000000201310 g     F .text\t000000000000000f _Z4SinkPc
0000000000201280 g     F .text\t0000000000000019 _Z6EnterBi
0000000000201320 g     F .text\t000000000000000d _Z14NativeStackLowv
0000000000201330 g     F .text\t0000000000000024 _start

Disassembly of section .text:

0000000000201200 <_Z6EnterAi>:
  201200:      \tpushq\t%rbp
  201204:      \tsubq\t$0x10, %rsp
  20120e:      \tcallq\t0x201220 <_ZN12_GLOBAL__N_14WalkEi>

0000000000201220 <_ZN12_GLOBAL__N_14WalkEi>:
  201220:      \tpushq\t%rbp
  201224:      \tsubq\t$0x1020, %rsp
  201235:      \tcallq\t0x201310 <_Z4SinkPc>
  20124a:      \tcallq\t0x201220 <_ZN12_GLOBAL__N_14WalkEi>
  20125e:      \tjmp\t0x201270 <_ZN12_GLOBAL__N_14WalkEi+0x50>

0000000000201280 <_Z6EnterBi>:
  201280:      \tpushq\t%rbp
  201284:      \tsubq\t$0x10, %rsp
  20128e:      \tcallq\t0x2012a0 <_ZN12_GLOBAL__N_14WalkEi>

00000000002012a0 <_ZN12_GLOBAL__N_14WalkEi>:
  2012a0:      \tpushq\t%rbp
  2012a4:      \tsubq\t$0x60, %rsp
  2012af:      \tcallq\t0x201310 <_Z4SinkPc>
  2012b4:      \tcallq\t0x201320 <_Z14NativeStackLowv>
  2012c1:      \tjmp\t0x2012d2 <_ZN12_GLOBAL__N_14WalkEi+0x32>
  2012e2:      \tcallq\t0x2012a0 <_ZN12_GLOBAL__N_14WalkEi>
  2012f0:      \tjmp\t0x2012ff <_ZN12_GLOBAL__N_14WalkEi+0x5f>

0000000000201310 <_Z4SinkPc>:
  201310:      \tpushq\t%rbp
  201314:      \tpushq\t%rax

0000000000201320 <_Z14NativeStackLowv>:
  201320:      \tpushq\t%rbp

0000000000201330 <_start>:
  201330:      \tpushq\t%rbp
  201339:      \tcallq\t0x201200 <_Z6EnterAi>
  201343:      \tcallq\t0x201280 <_Z6EnterBi>
  20134d:      \tcallq\t0x201360 <_ZL4Onlyi>

0000000000201360 <_ZL4Onlyi>:
  201360:      \tpushq\t%rbp
  201364:      \tsubq\t$0x10, %rsp
  20137b:      \tcallq\t0x201360 <_ZL4Onlyi>
  201383:      \tjmp\t0x201392 <_ZL4Onlyi+0x32>
""",
}

# Hand-written in the same format: cases that the compiler does not produce on request.
SHARED_SMALL = """
SYMBOL TABLE:
0000000000000000 l    df *ABS*\t0000000000000000 one.cpp
0000000000000000  w    F .text\t0000000000000020 Shared

Disassembly of section .text:

0000000000000000 <Shared>:
       0:      \tpushq\t%rbp
       4:      \tsubq\t$0x40, %rsp
"""
SHARED_LARGE = SHARED_SMALL.replace("one.cpp", "two.cpp").replace("$0x40", "$0x400")
# A local Dup that recurses with a check, a global Dup that does not, and a caller of the global one.
LOCAL_DUP = """
SYMBOL TABLE:
0000000000000000 l    df *ABS*\t0000000000000000 x.cpp
0000000000000000 l     F .text\t0000000000000030 Dup

Disassembly of section .text:

0000000000000000 <Dup>:
       0:      \tpushq\t%rbp
       4:      \tsubq\t$0x800, %rsp
       b:      \tcallq\t0x10 <Dup+0x10>
\t\t000000000000000c:  R_X86_64_PLT32\tNativeStackLow-0x4
      10:      \tcallq\t0x0 <Dup>
"""
GLOBAL_DUP = """
SYMBOL TABLE:
0000000000000000 l    df *ABS*\t0000000000000000 y.cpp
0000000000000000 g     F .text\t0000000000000010 Dup
0000000000000010 g     F .text\t0000000000000010 Caller
0000000000000000         *UND*\t0000000000000000 Caller

Disassembly of section .text:

0000000000000000 <Dup>:
       0:      \tpushq\t%rbp

0000000000000010 <Caller>:
      10:      \tpushq\t%rbp
      11:      \tcallq\t0x0 <Dup>
      16:      \tcallq\t0x1b <Caller+0xb>
\t\t0000000000000017:  R_X86_64_PLT32\tCaller-0x4
"""

STAND_IN = '#!/bin/bash\nfor f; do :; done\nexec cat "$DUMP_DIR/$(basename "$f")"\n'
LIVE = [t for t in ("clang++-18", "ld.lld-18", "llvm-objdump-18") if not shutil.which(t)]


class Report(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="recursion-report-")
        self.dir = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)
        for name, body in (("objdump", STAND_IN), ("c++filt", "#!/bin/bash\nexec cat\n")):
            (self.dir / name).write_text(body, encoding="utf-8", newline="\n")
            (self.dir / name).chmod(0o755)

    def report(self, *args: str, dumps: dict[str, str] | None = None, objdump: str | None = None) -> str:
        done = self.run_tool(*args, dumps=dumps, objdump=objdump)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        return done.stdout

    def run_tool(self, *args: str, dumps: dict[str, str] | None = None,
                 objdump: str | None = None) -> subprocess.CompletedProcess:
        for name, text in (DUMPS if dumps is None else dumps).items():
            (self.dir / name).write_text(text.lstrip("\n"), encoding="utf-8", newline="\n")
        env = {**os.environ, "OBJDUMP": objdump or str(self.dir / "objdump"), "DUMP_DIR": str(self.dir),
               "PATH": f"{self.dir}{os.pathsep}{os.environ['PATH']}"}  # c++filt stand-in: names stay as they are
        return subprocess.run([sys.executable, str(TOOL), *args], cwd=self.dir, env=env, text=True,
                              capture_output=True, timeout=120, check=False)

    def check_two_walks(self, out: str, where_a: str, where_b: str) -> None:
        self.assertIn("functions=8 with-stack-check=1 cycles-without-check=2", out)
        # The unchecked recursion keeps its own 4 KiB frame ...
        self.assertIn(f"cycle: 1 function(s), 4144 bytes if each runs once\n    4144  {WALK} [{where_a}]\n", out)
        # ... and the check in the other Walk covers only that one.
        self.assertIn(f"     112  after the check in {WALK} [{where_b}]\n", out)
        self.assertNotIn("cycle: 1 function(s), 112 bytes", out)

    def test_same_name_in_two_objects(self) -> None:
        first = self.report("a.o", "b.o", "c.o", "--frames", "Walk")
        self.check_two_walks(first, "a.o: a.cpp at 0x20", "b.o: b.cpp at 0x20")
        self.assertIn(f"frames:\n    4144  {WALK} [a.o: a.cpp at 0x20]\n     112  {WALK} [b.o: b.cpp at 0x20]\n", first)
        for order in (("b.o", "a.o", "c.o"), ("c.o", "b.o", "a.o"), ("a.o", "c.o", "b.o", "a.o")):
            with self.subTest(order):
                self.assertEqual(self.report(*order, "--frames", "Walk"), first)

    def test_same_name_twice_in_a_linked_file(self) -> None:
        self.check_two_walks(self.report("linked.elf"), "linked.elf: a.cpp at 0x201220", "linked.elf: b.cpp at 0x2012a0")

    def test_a_name_that_is_defined_once_has_no_addition(self) -> None:
        for files in (("a.o", "b.o", "c.o"), ("linked.elf",), ("c.o",)):
            with self.subTest(files):
                self.assertIn("cycle: 1 function(s), 32 bytes if each runs once\n      32  _ZL4Onlyi\n", self.report(*files))
        self.assertIn(f"    4144  {WALK}\n", self.report("a.o"))

    def test_a_call_that_names_the_section_of_a_local_function(self) -> None:
        # With -ffunction-sections a call of a local function is a relocation against `.text.<name>`.
        out = self.report("d_sections.o")
        self.assertIn("functions=3 with-stack-check=0 cycles-without-check=1", out)
        self.assertIn("cycle: 2 function(s), 64 bytes if each runs once\n      32  _ZL4Pingi\n      32  _ZL4Pongi\n", out)

    def test_a_global_name_defined_twice_is_one_function_with_the_largest_frame(self) -> None:
        dumps = {"one.o": SHARED_SMALL, "two.o": SHARED_LARGE}
        for order in (("one.o", "two.o"), ("two.o", "one.o"), ("two.o", "two.o")):
            with self.subTest(order):
                out = self.report(*order, "--frames", ".", dumps=dumps)
                self.assertIn("functions=1 ", out)
                self.assertIn("frames:\n    1040  Shared\n", out)

    def test_a_local_and_a_global_function_of_one_name(self) -> None:
        for order in (("x.o", "y.o"), ("y.o", "x.o")):
            with self.subTest(order):
                out = self.report(*order, "--frames", ".", dumps={"x.o": LOCAL_DUP, "y.o": GLOBAL_DUP})
                # Caller calls the global Dup, which checks nothing; only the local one is checked.
                self.assertIn("functions=3 with-stack-check=1 cycles-without-check=1", out)
                self.assertIn("cycle: 1 function(s), 16 bytes if each runs once\n      16  Caller\n", out)
                self.assertIn("    2064  after the check in Dup [x.o: x.cpp at 0x0]\n", out)
                self.assertIn("frames:\n    2064  Dup [x.o: x.cpp at 0x0]\n      16  Caller\n      16  Dup\n", out)

    def test_no_code_is_an_error(self) -> None:
        done = self.run_tool("empty.o", dumps={"empty.o": "\nSYMBOL TABLE:\n"})
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertIn("nothing was checked", done.stderr)

    @unittest.skipIf(LIVE, f"not installed: {' '.join(LIVE)}")
    def test_with_the_real_compiler(self) -> None:
        flags = ["clang++-18", "-O0", "-ffreestanding", "-fno-stack-protector", "-mno-red-zone", "-c"]
        for name, text in SOURCES.items():
            (self.dir / name).write_text(text, encoding="utf-8", newline="\n")
            subprocess.run([*flags, name, "-o", name[0] + ".o"], cwd=self.dir, check=True, timeout=120)
        subprocess.run([*flags, "-ffunction-sections", "d.cpp", "-o", "d_sections.o"], cwd=self.dir, check=True, timeout=120)
        subprocess.run(["ld.lld-18", "-o", "linked.elf", "a.o", "b.o", "c.o"], cwd=self.dir, check=True, timeout=120)
        real = shutil.which("llvm-objdump-18")
        first = self.report("a.o", "b.o", "c.o", dumps={}, objdump=real)
        self.check_two_walks(first, "a.o: a.cpp at 0x20", "b.o: b.cpp at 0x20")
        self.assertEqual(self.report("c.o", "b.o", "a.o", dumps={}, objdump=real), first)
        linked = self.report("linked.elf", dumps={}, objdump=real)
        self.assertRegex(linked, rf"    4144  {WALK} \[linked\.elf: a\.cpp at 0x[0-9a-f]+\]\n")
        self.assertRegex(linked, rf"     112  after the check in {WALK} \[linked\.elf: b\.cpp at 0x[0-9a-f]+\]\n")
        self.assertIn("with-stack-check=1 cycles-without-check=2", linked)
        self.assertIn("cycle: 2 function(s), 64 bytes if each runs once\n", self.report("d_sections.o", dumps={}, objdump=real))


if __name__ == "__main__":
    unittest.main()
