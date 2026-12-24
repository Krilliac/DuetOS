#!/usr/bin/env python3
"""Contract: fuzz-campaign.sh never reports success for work it did not do.

WHY
    The script answers "does this harness reach its parser?". Its `min` and
    `cov` modes once exited 0 after a replay or merge that had failed, and
    `run` exited 0 with a crash artifact of an earlier run in its table.
    libFuzzer's merge survives a crash: it leaves the input out and exits 0,
    so `min` once deleted the only copy of a crashing input without a word.

HOW
    The real script runs in a throwaway tree. The harnesses there are shell
    scripts, and make, llvm-profdata and llvm-cov are stand-ins on PATH, so
    no build tool is needed. The merge cases run once more against the real
    libFuzzer where clang has it; the last line says whether they did.

    `cov` also runs once with nothing replaced: the real Makefile, compiler,
    rustc and llvm-cov build REAL_TARGET, whose parser is Rust, in a copy of
    tests/fuzz. The Rust side is built with AddressSanitizer, so flags that
    leave it out do not link, which no stand-in can notice. A machine without
    those tools says WITHOUT; in CI (CI=true) a missing tool is a failure.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

# Behaves like libFuzzer where the script looks. A corpus file called "bad"
# crashes it: it writes crash-bad to the artifact prefix and exits 77, but with
# -merge=1 it goes on without that file and exits 0. A file called "fatal" stands
# for a harness that cannot start at all. It writes a profile when asked to.
HARNESS = r"""#!/usr/bin/env bash
dirs=(); merge=0; prefix=./
for a in "$@"; do
    case "$a" in
        -merge=1) merge=1 ;;
        -artifact_prefix=*) prefix="${a#*=}" ;;
        -*) ;;
        *) dirs+=("$a") ;;
    esac
done
corpus="${dirs[${#dirs[@]} - 1]}"
[ ! -e "${corpus}/fatal" ] || exit 1
attempts=1
if [ -e "${corpus}/bad" ]; then
    echo "==1== ERROR: libFuzzer: deadly signal"
    cp "${corpus}/bad" "${prefix}crash-bad"
    [ "${merge}" = 1 ] || exit 77
    attempts=2
fi
[ -z "${LLVM_PROFILE_FILE:-}" ] || echo profile >"${LLVM_PROFILE_FILE}"
if [ "${merge}" = 1 ]; then
    for f in "${corpus}"/*; do
        case "${f##*/}" in bad | useless) ;; *) cp "$f" "${dirs[0]}/" ;; esac
    done
    echo "MERGE-OUTER: successful in ${attempts} attempt(s)"
fi
echo "#2 INITED cov: 5 ft: 9 corp: 1/1b"
exit 0
"""
# A harness built with the real libFuzzer (see TOY) goes in front of the stand-in.
MAKE = r"""#!/usr/bin/env bash
for a in "$@"; do
    src=harness.sh
    [ ! -e "${a##*/}.real" ] || src="${a##*/}.real"
    case "$a" in build*/fuzz_*) mkdir -p "${a%/*}" && cp "${src}" "$a" ;; esac
done
"""
# Refuses to move the merged corpus into place when told to, like a full disk.
MV = r"""#!/usr/bin/env bash
case "${FAIL_MV:-0}$1" in 1*/min-*) echo "mv: no space left" >&2; exit 1 ;; esac
PATH="${PATH#*:}" exec mv "$@"
"""
TOY = r"""#include <cstddef>
#include <cstdint>
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* d, size_t n)
{
    if (n == 3 && d[0] == 'B' && d[1] == 'A' && d[2] == 'D')
        __builtin_trap();
    return 0;
}
"""
# The smallest harness that links a Rust crate, and what `cov` must say of it.
REAL_TARGET = "bmp"
REAL_SOURCE = "util/bmp.cpp"
REAL_TOOLS = ("make", "rustc", "llvm-profdata", "llvm-cov", "c++filt")
PROFDATA = '#!/usr/bin/env bash\n[ -e "$3" ] && cp "$3" "$5"\n'
LLVM_COV = '#!/usr/bin/env bash\necho \'{"data":[{"files":[],"functions":[]}]}\'\n'


def make_tree(top: Path) -> None:
    (top / "tools/test").mkdir(parents=True)
    (top / "tests/fuzz/seeds").mkdir(parents=True)
    (top / "bin").mkdir()
    for name in ("fuzz-campaign.sh", "fuzz-all.sh"):
        shutil.copy(ROOT / "tools/test" / name, top / "tools/test" / name)
    for rel, text in (("tests/fuzz/harness.sh", HARNESS), ("bin/make", MAKE),
                      ("bin/llvm-profdata", PROFDATA), ("bin/llvm-cov", LLVM_COV), ("bin/mv", MV)):
        (top / rel).write_text(text, encoding="utf-8", newline="\n")
        (top / rel).chmod(0o755)


def build_toy(top: Path) -> bool:
    """Build TOY with the real libFuzzer; False where clang or its runtime is missing."""
    clang = shutil.which("clang++") or shutil.which("clang++-18")
    if clang is None:
        return False
    src = top / "toy.cpp"
    src.write_text(TOY, encoding="utf-8")
    p = subprocess.run([clang, "-fsanitize=fuzzer", str(src), "-o", str(top / "tests/fuzz/fuzz_toy.real")],
                       capture_output=True, text=True, timeout=120)
    return p.returncode == 0


def find_tool(name: str) -> str | None:
    return shutil.which(name) or shutil.which(name + "-18")


def real_cov(top: Path) -> tuple[list[str], str]:
    """`cov` of REAL_TARGET with the real tools: (failures, what was missing)."""
    clang = find_tool("clang++")
    missing = [t for t in REAL_TOOLS if find_tool(t) is None] + ([] if clang else ["clang++"])
    if missing:
        what = ", ".join(missing)
        return ([f"cov {REAL_TARGET}: this CI host has no {what}"] if os.environ.get("CI") == "true" else []), what
    (top / "tools/test").mkdir(parents=True)
    (top / "bin").mkdir()
    for name in ("fuzz-campaign.sh", "fuzz-all.sh"):
        shutil.copy(ROOT / "tools/test" / name, top / "tools/test" / name)
    # rustup picks the toolchain by the folder it is called in.
    shutil.copy(ROOT / "rust-toolchain.toml", top / "rust-toolchain.toml")
    shutil.copytree(ROOT / "tests/fuzz", top / "tests/fuzz",
                    ignore=shutil.ignore_patterns("build", "build-cov", "corpus", "__pycache__"))
    (top / "kernel").symlink_to(ROOT / "kernel")
    (top / "bin/clang++").symlink_to(clang)  # the Makefile calls it without a version
    corpus = top / "corpus"
    subprocess.run([sys.executable, "-B", str(top / f"tests/fuzz/seeds/gen_{REAL_TARGET}_seeds.py"),
                    str(corpus / REAL_TARGET)], check=True, capture_output=True, timeout=120)
    env = dict(os.environ, FUZZ_CORPUS_DIR=str(corpus), PATH=f"{top / 'bin'}{os.pathsep}{os.environ['PATH']}")
    p = subprocess.run(["bash", str(top / "tools/test/fuzz-campaign.sh"), "cov", REAL_TARGET], env=env,
                       capture_output=True, text=True, timeout=900)
    out = p.stdout + p.stderr
    reached = [ln for ln in p.stdout.splitlines() if ln.endswith(REAL_SOURCE) and " 0.0%" not in ln]
    if p.returncode != 0 or not reached:
        return [f"cov {REAL_TARGET} with the real tools: exit {p.returncode}, want 0 and lines reached in "
                f"{REAL_SOURCE}:\n{out}"], ""
    return [], ""


def files(folder: Path) -> dict[str, str]:
    return {p.name: p.read_text(encoding="utf-8") for p in sorted(folder.glob("*"))}


def main() -> int:
    failures: list[str] = []
    cases = 0
    with tempfile.TemporaryDirectory() as tmp:
        top = Path(tmp)
        make_tree(top)
        corpus = top / "corpus"

        def fill(name: str, *names: str, text: str = "x") -> None:
            shutil.rmtree(corpus / name, ignore_errors=True)
            (corpus / name).mkdir(parents=True)
            for f in names:
                (corpus / name / f).write_text(text, encoding="utf-8")

        fill("good", "one", "two")
        fill("dies", "one", "bad")
        fill("onlybad", "bad")
        fill("fatal", "one", "fatal")
        fill("useless", "useless")
        fill("empty")
        env = dict(os.environ, FUZZ_CORPUS_DIR=str(corpus), PATH=f"{top / 'bin'}{os.pathsep}{os.environ['PATH']}")

        def check(what: str, want: int, *args: str, says: str = "", **extra: str) -> None:
            nonlocal cases
            cases += 1
            p = subprocess.run(["bash", str(top / "tools/test/fuzz-campaign.sh"), *args], env=dict(env, **extra),
                               capture_output=True, text=True, timeout=120)
            out = p.stdout + p.stderr
            if p.returncode != want or says not in out:
                failures.append(f"{what}: exit {p.returncode}, want {want} and {says!r} in the output:\n{out}")

        for mode in ("cov", "min"):
            check(f"{mode}, all well", 0, mode, "good", says="good")
            check(f"{mode}, a harness that dies", 1, mode, "dies", "good", says="dies")
            check(f"{mode}, no corpus", 1, mode, "empty", says="empty")
            check(f"{mode}, no corpus folder", 1, mode, "missing", says="missing")

        def refuses(what: str, name: str, says: str = "corpus left as it is", **extra: str) -> None:
            before = files(corpus / name)
            check(what, 1, "min", name, says=says, **extra)
            if files(corpus / name) != before:
                failures.append(f"{what}: the corpus was {sorted(before)}, now {sorted(files(corpus / name))}")

        refuses("min, one input crashes", "dies")
        refuses("min, every input crashes", "onlybad")
        refuses("min, the harness cannot start", "fatal")
        refuses("min, nothing left after the merge", "useless")
        refuses("min, the merged corpus cannot be moved in", "good", says="could not be moved", FAIL_MV="1")
        check("min, after a failed move", 0, "min", "good")
        fill("good", "one", "two")
        # A min that was killed half way leaves the old corpus aside.
        aside = corpus / ".campaign/old-good"
        shutil.copytree(corpus / "good", aside)
        refuses("min, an old corpus is still aside", "good", says=str(aside))
        shutil.rmtree(aside)
        for name in ("dies", "onlybad"):
            if not (corpus / f".campaign/art/{name}/crash-bad").exists():
                failures.append(f"{name}: the crash file is not in .campaign/art")
        stray = [p.name for p in (top / "tests/fuzz").glob("crash-*")]
        if stray:
            failures.append(f"crash files outside .campaign/art: {stray}")

        real = build_toy(top)
        if real:
            fill("toy", "a", text="a")
            (corpus / "toy/crasher").write_text("BAD", encoding="utf-8")
            refuses("min, one input crashes the real libFuzzer", "toy")
            if not list((corpus / ".campaign/art/toy").glob("crash-*")):
                failures.append("toy: the real libFuzzer's crash file is not in .campaign/art")
            check("cov, one input crashes the real libFuzzer", 1, "cov", "toy")
            fill("toy", "a", text="a")
            check("min, the real libFuzzer without a crash", 0, "min", "toy", says="1 -> 1 files")

        # A profile left by an earlier replay must not stand in for a failed one.
        (corpus / "good/bad").write_text("x", encoding="utf-8")
        check("cov, stale profile", 1, "cov", "good")
        (corpus / "good/bad").unlink()
        (corpus / ".campaign/art/good/crash-bad").unlink()

        check("run, all well", 0, "run", "1", "good", says="5/9")
        check("run, a harness that dies", 1, "run", "1", "dies", says="77")
        (corpus / ".campaign/art/good").mkdir(parents=True, exist_ok=True)
        (corpus / ".campaign/art/good/crash-1").write_text("x", encoding="utf-8")
        check("run, artifact of an earlier run", 1, "run", "1", "good", says="crash-1")

    with tempfile.TemporaryDirectory() as tmp:
        bad, missing = real_cov(Path(tmp))
    failures += bad
    cases += not missing

    for f in failures:
        print("FAIL:", f)
    if not failures:
        print("PASS: fuzz-campaign.sh fails when a replay, a merge or a run did "
              f"({cases} cases, {'with' if real else 'WITHOUT'} the real libFuzzer, "
              f"{'WITHOUT a Rust-backed cov build: no ' + missing if missing else 'with a Rust-backed cov build'})")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
