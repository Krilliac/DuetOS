# Build System

> **Audience:** All contributors
>
> **Execution context:** Host (Linux dev machine)
>
> **Maturity:** CMake + Clang baseline

## Overview

DuetOS uses CMake (3.25+) with Clang 18+ as both the freestanding
kernel compiler and the cross-compiler for the userland Windows PE
toolchain. The build produces:

- `kernel/duetos-kernel.elf` — the kernel ELF
- `userland/libs/<dll>/<dll>.dll` — userland Win32 DLLs (PE32+)
- `kernel/smoke-pes/<app>/<app>.exe` — generated Win32 smoke fixtures (PE32+)
- `duetos.iso` — supported hybrid ISO: GRUB + Multiboot2 on SeaBIOS or UEFI firmware

## Supported build host

Builds, smoke and fuzz run on a Linux host (Ubuntu 24.04 baseline: clang-18 and gcc, the set CI installs; `tools/dev/doctor.sh --live` checks it) and in GitHub CI. WSL is no longer a supported host; Visual Studio is used only for `tools/vmm` and the MSVC host-test loop.

## Presets

```bash
cmake --preset x86_64-debug       # Kernel + userland, debug (UBSAN + ASAN-equiv on)
cmake --preset x86_64-release     # Kernel + userland, release
cmake --preset x86_64-debug-san   # Debug + full sanitizer suite (incl. integer family)
cmake --preset x86_64-kasan       # Debug + KASAN-equivalent + full audits
```

Presets live in `CMakePresets.json` at the repo root. All configure
presets inherit `CMAKE_EXPORT_COMPILE_COMMANDS=ON`, so each build tree
contains a `compile_commands.json` database for clangd, clang-tidy, and
other source-indexing tools after configuration.

### Sanitizers in the debug build

The default `x86_64-debug` preset is the **maximum-diagnostics** build:
every check that can be on without making the kernel unbootable or
drowning its own signal is on. Beyond the build-type defaults (KASSERT,
boot self-tests, lock-order audit, klog compiled down to Trace, KASLR,
GDB server) it adds:

- `DUETOS_CAP_AUDIT=Full` — a trace hook on **every** cap-gated
  syscall (not the default every-1024th sample).
- `DUETOS_SHELL_SELFTEST=ON` — bakes `/etc/selftest.sh` into ramfs
  and auto-sources it on boot, so a headless boot exercises the
  shell scripting surface and emits grep-able PASS/FAIL markers.
- `-fstack-protector-all` (debug-scoped, applied in
  `kernel/CMakeLists.txt`) — a stack cookie on **every** function,
  not just the `-fstack-protector-strong` heuristic set. Release
  keeps `-strong` (the every-function prologue/epilogue is real
  per-call overhead the steady-state kernel shouldn't pay).

…plus **both** sanitizer families, the same way:

- `DUETOS_ENABLE_UBSAN=ON` — every kernel TU is built with
  `-fsanitize=undefined,nullability,float-divide-by-zero`
  `-fno-sanitize=function -fno-sanitize-trap=all`. The emitted
  `__ubsan_handle_*` calls resolve to the in-tree runtime in
  `kernel/diag/ubsan.cpp` (one klog WARN + serial line per incident,
  then execution continues — visibility, not enforcement). The
  `x86_64-debug-ubsan-trap` preset (`DUETOS_UBSAN_TRAP=ON`) flips this
  to **fail-fast**: each check emits a `ud2` instead of a handler call,
  so the *first* UB faults into the `#UD` handler (→ ring-3 task-kill /
  ring-0 panic) and no log-and-continue runtime is consulted. Use trap
  mode as a CI / on-hardware gate where "stop at the first UB" beats
  "log them all"; use the default log mode to enumerate every site in
  one boot.
- `DUETOS_KASAN=ON` — the in-tree **ASAN-equivalent** diagnostics
  (heap trailer canaries, freed-payload / freed-page poison, plus the
  `+kasan` boot banner). Real `-fsanitize=address` /
  `-fsanitize=kernel-address` cannot run in this freestanding
  `x86_64-unknown-elf` kernel (no shadow memory, no host-style
  runtime; clang rejects the flag for the target), so the in-tree
  layer is the ASan stand-in. TSan / MSan are infeasible for the same
  reason and are not provided.

Dedicated single-axis presets mirror this:

| Preset | What it adds over `x86_64-debug` |
|--------|----------------------------------|
| `x86_64-debug-ubsan` | re-asserts `DUETOS_ENABLE_UBSAN` only (log-and-continue) |
| `x86_64-debug-ubsan-trap` | UBSan in **trap mode** (`DUETOS_UBSAN_TRAP`): first UB → `ud2` → `#UD`, no log runtime — fail-fast gate |
| `x86_64-debug-asan`  | re-asserts `DUETOS_KASAN` only |
| `x86_64-debug-san`   | the **full suite**: `-fsanitize=integer` family on (`DUETOS_ENABLE_UBSAN_INTEGER`), KASAN, lock-order audit, full cap audit |
| `x86_64-debug-conv`  | `DUETOS_ENABLE_CONVERSION_AUDIT=ON` — `-Wconversion`/`-Wsign-conversion` as **non-fatal** warnings (compile-time analogue of the integer sanitizer; see the conversion-audit note below) |
| `x86_64-debug-redteam` | `DUETOS_ATTACK_SIM=ON` — runs the AttackSim red-team suite at end of `kernel_main`. Escalates the security guard to Enforce and the block write-guard to Deny, which poisons every subsequent image-load / sensitive-LBA write for the session — **not a normal-boot build**. |

Every cache flag a preset sets is compiled by CI: `build-flavor-matrix` in
`.github/workflows/build.yml` builds and bringup-smokes `release-asserts`,
`release-audit`, `release-lto`, `debug-fast`, `debug-ubsan-trap`,
`debug-san`, `release-karl` and `release-lab`, and builds `debug-redteam`
and `debug-conv` without a boot, and
`tools/test/test-ci-preset-coverage-contract.py` fails `build-debug` if a new
preset adds a flag no CI-built preset compiles. Adding a preset? Add it to the
matrix in the same commit. CI pins `DUETOS_KARL_SEED` to the run id, so a red
KARL run is reproducible.

Knobs deliberately **not** in the default debug preset, because they
make the build unbootable or unusable rather than more-checked:

- The integer family (`unsigned-integer-overflow`,
  `implicit-conversion`, …). The kernel deliberately relies on
  unsigned wraparound; on the crypto paths (`blake2b`, `argon2id`,
  …) this is *thousands* of false-positive incidents per boot —
  enough to prevent the boot from completing inside the QEMU
  smoke window. Lives in `x86_64-debug-san` for targeted
  conversion/truncation hunts. The host test `ubsan_integer_kat`
  (clang only) runs the crypto self-tests and a few wrapping
  kernel functions under the same family with every report fatal.
- `-Wconversion` / `-Wsign-conversion` as a build-floor gate. Same
  reason as the integer sanitizer above: the kernel narrows
  deliberately and pervasively (network header fields are `u16`,
  lengths live in `u32`, ring indices wrap), so ~150 sites are
  intentional, not bugs. A permanent `-Werror` gate would impose
  explicit-cast friction on every future net/fs line for almost no
  steady-state signal. Instead they are an **opt-in compile-time
  audit** (`x86_64-debug-conv` / `DUETOS_ENABLE_CONVERSION_AUDIT`):
  the flags surface as non-fatal warnings so one build lists every
  narrowing at once, and you eyeball the list for the dangerous
  cases — an oversize length truncated to `u32`, a negative reaching
  an unsigned `size`. (The first audit found zero such bugs; the
  fallout was entirely intentional narrowing and bounds-checked
  decoder paths.)
- `DUETOS_KLOG_DEFAULT=0` (Trace **runtime** default). The
  compile floor is already Trace in debug, so `loglevel t` at
  runtime exposes every trace site on demand; making Trace the
  *boot* default emits ~80 k lines before steady state and the
  smoke never finishes. Verbosity is not a check.
- `DUETOS_PANIC_DEMO` / `CANARY_DEMO` / `TRAP_DEMO` /
  `GDB_DEMO` — deliberate-crash injectors that panic/halt at end
  of `kernel_main`; set per invocation, not by a preset.
  `PANIC_DEMO`: `tools/debug/test-panic.sh`. `TRAP_DEMO`:
  `tools/debug/test-trap.sh`. `GDB_DEMO`:
  `tools/debug/duetos-gdb-attach.sh --demo`. `CANARY_DEMO` has no script:
  configure with `-DDUETOS_CANARY_DEMO=ON`.
- `DUETOS_ATTACK_SIM` — see `x86_64-debug-redteam` above.

The `x86_64-kasan` preset is the heavier forensic variant (KASAN +
UBSAN + lock-order audit + **full** capability-gate audit);
`x86_64-debug-kasan` remains as a compatibility alias.

## Local Preflight Tools

Two repository-owned scripts cover the checks contributors most often
need before opening a PR:

```bash
# Read-only dependency check for the compiler, linker, PE fixture,
# ISO, and optional QEMU smoke-test toolchains.
tools/dev/doctor.sh --build
tools/dev/doctor.sh --live

# Local CI-style gate. Defaults to doctor + wiki checks +
# clang-format dry-run + Rust fmt/clippy/host tests (skip with --no-rust)
# + CMake configure. Expensive steps are opt-in.
tools/dev/check-local.sh
tools/dev/check-local.sh --build --ctest
tools/dev/check-local.sh --all
```

Use `--preset <name>` with `check-local.sh` to validate one of the
non-default presets from `CMakePresets.json`. `--all` includes the QEMU
smoke harness, so it needs the live-test packages listed below.

## Build

```bash
cmake --build build/x86_64-debug --parallel $(nproc)
cmake --build build/x86_64-release --parallel $(nproc)
```

Output trees:
- `build/x86_64-debug/`
- `build/x86_64-release/`

## Toolchain Baseline

- **Clang 18+** (compiler)
- **CMake 3.25+** (build system)
- **lld** (linker, preferred — `-fuse-ld=lld`)
- **GNU assembler** via clang for `.S` files (Intel syntax)
- **NASM 2.16+** if/when hand-written boot ASM lands; not required
  today
- **MinGW-w64 x86_64 GCC** (`x86_64-w64-mingw32-gcc`) — *optional*.
  Used by `userland/apps/build-smokes.sh` to compile the Win32 smoke
  PE fixtures that CMake embeds into the kernel image. If it isn't
  on the host, CMake detects this at configure time, prints a STATUS
  message naming the install command, and emits each smoke-PE header
  as a `_len = 0` stub via `tools/build/embed-blob.py --empty`. The
  kernel's `SpawnPeFile` checks `pe_len == 0` and skips zero-length
  blobs, so missing fixtures don't break the build or the boot path;
  the smoke PEs simply don't run. Install with
  `sudo apt-get install -y gcc-mingw-w64-x86-64` and re-run CMake
  configure (or `cmake --build --fresh`) to pick it up.
- **Rust** via rustup nightly pinned in `rust-toolchain.toml` (see
  [Roadmap > Rust subsystems](../reference/Roadmap.md#rust-subsystems))

### What a build compiles

The kernel is linked twice: stage 1 with an empty symbol table, stage 2 with
the table read from stage 1. Both links take the same objects.

- `duetos-kernel-objects` (OBJECT library) compiles every kernel source once.
- `duetos-kernel-config` (INTERFACE library) carries every include directory,
  definition and option. The object library and both executables use it. Put a
  new flag there, never on `duetos-kernel` or `duetos-kernel-stage1`: those
  compile only the two files of their own stage, so the kernel would be built
  without the flag and without an error. Configuring fails on such a line, and
  so does `tools/test/test-kernel-compile-once-contract.py`.
- `util/build_info.cpp` is the only source that sees the git strings, and
  `duetos-kernel-build-date` (`cmake/DuetOSBuildDate.cmake`) takes the build time
  when every other input of the link is ready. So a configure without a change
  leaves the kernel alone, a new commit compiles two small files once CMake
  configures again, and the build time is never older than the objects.
  `tools/test/test-build-info-contract.py` checks this; with `--build-dir` it
  configures and builds a finished tree again and expects no step (CI does that
  in the debug job). A KARL build is the exception: it draws a new seed whenever
  CMake configures, unless `DUETOS_KARL_SEED` is set, and every source gets it.
- On the link line the objects keep the order of the source list (KARL shuffles
  that list) and the files of a stage come last, which keeps the addresses of
  stage 1 valid in stage 2.

Each Win32 smoke program is a step of its own (`cmake/DuetOSSmokePes.cmake`).
CMake reads the `APPS` table with `build-smokes.sh --list` when it configures
and runs `build-smokes.sh --out-dir DIR --app NAME` for a program whose source
or included headers (from the compiler's depfile) changed. Any edit of
`build-smokes.sh`, one row included, configures again and compiles every
program again (about 150 steps). The programs are linked with a time stamp of
zero and written only if they differ, so an edit without effect ends there: no
kernel source is compiled and the kernel is not linked. One exception: the first
edit in a clean git tree adds the `+` to the commit hash, which links the kernel
once. A row
without a source, or an embedded program without a row, stops the configure
step with its name. A step that a program needs before it compiles belongs in
`build_app` in the script, for that program only: the steps run side by side.

The Rust/C boundary check (`tools/test/check-rust-ffi.py`) runs when CMake
configures and again in the Cargo step, right before Cargo. A file that appears
in a crate configures again. A build without a change runs no step at all.

### Kernel warning floor

The kernel image builds `-Werror` with a floor that goes well beyond
`-Wall -Wextra -Wpedantic -Wshadow` (defined in
`cmake/toolchains/x86_64-kernel.cmake`). The additions are the warnings
that catch *freestanding-kernel* mistakes the base set misses — where
the wrong cast / promotion / stack shape is a fault on real hardware,
not a lint nit:

- **FP tripwires** — `-Wdouble-promotion -Wfloat-equal`. The kernel
  builds `-mgeneral-regs-only -mno-sse`, so any float in codegen is a
  latent `#UD` / corrupted-FPU-state bug.
- **Memory / cast hygiene** — `-Wcast-qual` (const/volatile drop — a
  volatile-drop silently breaks MMIO ordering), `-Wold-style-cast`
  (C++ casts only, so the cast's intent is explicit),
  `-Wpointer-arith`, `-Wover-aligned`, `-Wnull-dereference`,
  `-Wzero-as-null-pointer-constant`.
- **Stack safety** — `-Wvla` (a runtime-sized stack array on our small
  fixed kernel / IRQ stacks is a stack-overflow → triple-fault).
- **Control-flow / init** — `-Wconditional-uninitialized`,
  `-Wimplicit-fallthrough` (force `[[fallthrough]]`), `-Wundef`
  (typo'd config macro evaluating to 0).
- **Surface / format** — `-Wmissing-declarations` (link-surface drift),
  `-Wformat=2`, `-Wcomma`, `-Wextra-semi`, `-Wnon-virtual-dtor`,
  `-Woverloaded-virtual`.
- **`-Wthread-safety`** — clang's lock-capability analysis. Inert until
  headers carry `GUARDED_BY` / `REQUIRES` annotations, but on now so
  the enforcement lands the moment they do.

Intentionally **omitted**: `-Walloca` and `-Wredundant-decls` (clang
no-ops for this target), `-Wcast-align` (never fires on x86_64 — legal
unaligned access; revisit for the aarch64 tier), and the conversion
family (opt-in audit, see [Presets](#presets) above).

`-Wconversion`/`-Wsign-conversion` already gate the **host** tests
(`tests/host`) and `tools/`, where the code is ordinary rather than
hardware-narrowing.

## Live-test Tooling — Install on Demand

The dev host does not ship with `qemu-system-x86_64`,
`grub-mkrescue`, `xorriso`, `mtools`, or `ovmf`. Build-clean is the
only signal available until they are installed.

If a task **legitimately requires** a live-boot smoke test, install
the packages before proceeding:

```bash
sudo apt-get update
sudo apt-get install -y \
    qemu-system-x86 grub-common grub-pc-bin grub-efi-amd64-bin \
    xorriso mtools ovmf
```

Counts as "legitimately requires":

- The commit introduces or changes an observable runtime behaviour
  (scheduler ordering, new syscall return codes, new boot-log line,
  new trap path, new sandbox-policy refusal).
- The commit claims end-to-end correctness for a path that a
  compile-time check cannot prove (address-space isolation, TLB
  shootdown, IRQ routing, timer drift, PE-image execution).
- A previous slice's runtime claim has never been verified on this
  host and the new slice depends on it.

Does **not** count:

- Pure refactors with no behavioural delta.
- Docs / CLAUDE.md / `wiki/` changes only.
- Code that compiles but is not yet wired into any live path.

## Run

```bash
DUETOS_TIMEOUT=30 tools/qemu/run.sh build/x86_64-debug/duetos.iso
```

`DUETOS_QMP=1` (default) exposes a QMP control socket at
`build/<preset>/qmp.sock` — orthogonal to the serial log and the GDB
transport. Inspect or nudge a running guest with
`tools/qemu/qmp.sh status | screenshot <out.ppm> | quit`. Set
`DUETOS_QMP=0` to omit it.

See [QEMU Smoke Tests](QEMU-Smoke.md) for the smoke harness (including
the boot-observability phase ladder, structured `[boot-report]`, and
hierarchical exit codes) and
[Getting Started](../getting-started/Getting-Started.md) for the
end-to-end build + boot flow.

## Hosted Tests

```bash
cmake -S tests/host -B build/host-tests -G Ninja -DCMAKE_C_COMPILER=clang-18 -DCMAKE_CXX_COMPILER=clang++-18
cmake --build build/host-tests && ctest --test-dir build/host-tests --output-on-failure
python3 tools/test/run-contract-tests.py
```

Hosted unit tests live under `tests/host/`, a standalone CMake project
(the same configure the CI `host-tests` job runs). A preset tree such
as `build/x86_64-debug` registers only the QEMU smokes
(`duetos-boot-smoke`, `duetos-uefi-smoke`, `duetos-diff-boot-smoke`),
so `ctest` there boots the kernel rather than running these tests. The
on-target self-tests run during the QEMU smoke boot.

`tests/host/CMakeLists.txt` also registers the compiler-free static
gates from `tools/test/` and `tools/build/` as ctest entries, so
`ctest` is the one entrypoint for both kinds of check. Among them
`include_tracked` (`tools/test/include-tracked-audit.py`) fails when a
tracked source `#include`s a file that exists in the working tree but
is missing from `git ls-files` — the shape a targeted-path commit
produces when it forgets a brand-new header. It compiles fine locally
and breaks every clean checkout, so it is worth catching before the
push, not in CI.

`host_test_exit_contract` (`tools/test/test-host-test-exit-contract.py`) fails when a host test uses the counting `EXPECT_*` macros from `host_test_helper.h` but its `main()` never returns `duetos_host_test::finish_main()` (or reads `failure_count()`). Only `main()`'s own body counts; a helper function that returns `finish_main` does not reach the exit code unless `main()` returns its result. Those macros only increment a counter. The exit code, which is the only thing CTest reads, comes from `finish_main`, so a `main()` that ends in `return 0;` passes with failed expectations. Every helper-using test ends with `return ::duetos_host_test::finish_main("<name>");`. That call also prints the `PASS: <name>` line, so do not print an unconditional PASS of your own. `host_test_helper_selftest` (registered `WILL_FAIL`) pins the helper's contract with one deliberately failing expectation.

The host-test project undefines `NDEBUG` for every target (`add_compile_options(-UNDEBUG)`, `/UNDEBUG` on MSVC). Several suites use bare `assert()` as their only check, and a `-DCMAKE_BUILD_TYPE=Release`/`RelWithDebInfo`/`MinSizeRel` configure would otherwise turn them into vacuous passes. `host_asserts_live` is built with `NDEBUG` explicitly defined and fails if the macro survives, so dropping or reordering the floor is caught in the default CI lane.

Every `thread_local` in a host test is trivially destructible: char arrays, integers, bools and plain pointers, never `std::string`, `std::vector`, `std::function` or another RAII type. Each test pins its own with `static_assert(std::is_trivially_destructible_v<decltype(t_x)>, ...)`. A thread_local with a destructor registers a thread-exit callback, and under mingw-w64 (emutls + winpthreads) that made `test_shell_pipe_w2s` abort with `STATUS_HEAP_CORRUPTION` (0xc0000374) in 46 of 50 runs. Its `TestThreadChurnReleasesSlots` case (256 short-lived tasks) keeps the shape covered and checks that every dispatch-chain and capture slot is free once its task exits.

`gap_scan_selftest` (`tools/build/test_gap_scan.py`), `gpt_image_lfn` (`tools/test/test-gpt-image-lfn.py`) and `vmm_parser_vectors` (`tools/test/vmm-parser-vectors.py`) are ctest-registered, so they run in both host-tests CI lanes.

`tool_test_wiring` (`tools/test/test-tool-test-wiring.py`) fails when a tracked `tools/build/test_*.py`, `tools/test/test-*.py`, `tools/test/*-vectors.py` or `tools/test/*-smoke.sh` is named by no `CMakeLists.txt`, workflow, or non-test `tools/` script. Contract tests that merely read a script, whole-line `#` comments (a sibling smoke's "see also" note, a commented-out step), workflow or shell `case` arm labels and `matrix.<key> == '...'` comparisons (they select a leg, they do not run it), and wiki pages do not count. `run-contract-tests.py` (below) is a local runner that no CI job calls, so each `tools/test/test-*.py` needs its own `add_test`. To register a new one, add an `add_test` here or a step in `build.yml`; a wiki mention is not enough. Only a smoke that needs physical hardware may go in the script's `MANUAL_ONLY` table, with a reason naming a wiki page; the table is empty and `MANUAL_ONLY_CEILING` pins its size at 0, so adding an entry fails the gate. QEMU/OVMF smokes belong in `tool-smokes`. A runnable smoke that fails on main for a reason tracked in the Roadmap may sit in `PENDING_FIX` (pinned by `PENDING_FIX_CEILING`, today 0); the gate fails once a runner names an entry, so the change that wires the smoke deletes it.

When a build tree is not available — low-memory host, missing Linux
toolchain, or a `fleet-preflight` STOP — the `tools/test/test-*.py`
contract gates still run standalone, because they are static source
checks rather than compiled tests:

```bash
python tools/test/run-contract-tests.py                # all gates
python tools/test/run-contract-tests.py --pattern arp  # one subsystem
python tools/test/run-contract-tests.py --jobs 1       # one after another
```

The tests run side by side, one per processor and at most 8. A test that does
not pass next to others runs again alone, and that verdict counts; a `NOTE`
line names it, because a test that needs to be alone should be fixed. A test
selected on its own, or run with `--jobs 1`, gets no second run. In the summary
`WALL` is the time of the run and `SUM` the time of all tests.

The runner defaults to a 420s per-test timeout on purpose:
`test-parallel-claim-safety.py` drives real git repositories through
subprocess and legitimately takes ~240s on a loaded host, so a short
timeout misreports a passing suite as a hang. Pass `--jsonl <path>` to
capture per-test timings.

## CI

CI is wired in `.github/workflows/`:

- `build.yml` runs format + debug/release builds and CI smoke checks. Its
  `publish-rolling` job is the **sole automatic publisher entered by a
  qualifying push to `main`** (documentation-only pushes are path-ignored).
  Publication waits for format, Rust, debug, release, aarch64, the build-flavor
  matrix, fuzz, QEMU smoke, the gfx clean-frame smoke, hosted tests,
  the CI guard jobs (`ci-guards`, `rust-host-tests`, `msvc-configure`,
  `pkg-host-tests`),
  and the pre-publish lifetime-download snapshot before replacing
  `latest-debug` and `latest-release`.
- `docs.yml` runs on every push and pull request with no path filter:
  `tools/check-wiki-nav.sh`, `tools/check-wiki-links.py` (every relative
  markdown link under `wiki/` must resolve), the link-checker fixture test and
  the STUB/GAP marker-scope contract. `tools/dev/invariant-check.sh` GATE 5
  runs the same link check locally.
- Build caches: every `build.yml` job that runs `cmake --build` uses
  `.github/actions/build-cache` (ccache through the
  `CMAKE_<LANG>_COMPILER_LAUNCHER` env vars, plus a rustup/cargo cache). A
  weekly `schedule` run sets `CCACHE_DISABLE=1` and skips both caches, so a
  cold build catches stale-object bugs. `release.yml` stays cache-free so
  release artifacts never consume cache entries.
  `tools/test/ccache-equivalence.sh` (run by hand, needs ccache) checks that a
  ccache-cold and a ccache-warm kernel are byte-identical to an uncached one
  (run on Node1, `x86_64-release`: identical sha256 for all three, 2026-12-19;
  it pins `SOURCE_DATE_EPOCH` because the build time in the image otherwise
  differs per build). The action takes `enabled` and `ccache` inputs; a job that
  uses it must install ccache or pass `ccache: 'false'`. Pinned by
  `tools/test/test-ci-build-cache-contract.py`.
- Packages: every apt step calls `tools/build/ci-apt-install.sh PACKAGE...`. It
  installs without recommendations, leaves alone what the runner image already
  has (when that is all, it does not even fetch the package lists), and tries
  four times when a mirror fails. Jobs had been killed at their time limit
  because the mirror delivered 80 to 160 kB/s. A job names what it needs of the
  recommended packages: `ovmf`, `libclang-rt-18-dev` for sanitizers and
  libFuzzer, `ipxe-qemu` next to `qemu-system-arm` (only the x86 package
  depends on the network card ROMs, and QEMU stops without them), and
  `gcc-mingw-w64-<arch>-win32` (the package without the suffix adds a second
  compiler that is never the default). `release.yml` calls the script before
  it checks out `source_ref`, which may name a commit from before the script.
  Download per job, before
  and after: kernel builds 234 to 135 MB, flavor matrix, domain-fault and
  installer 280 to 157 MB, tool smokes 49 to 24 MB, QEMU smokes 53 to 36 MB,
  aarch64 60 to 30 MB. Pinned by `tools/test/test-ci-apt-install-contract.py`,
  which fails on a step that runs apt itself. The `host-tests` job names
  `python3-yaml` and `llvm-18` too: contract tests in that suite need them.
  Before dropping a QEMU package, run `tools/test/qemu-without-packages.sh
  PACKAGE...` as root: it hides the package's files in a mount namespace and
  starts QEMU with every device, display and firmware the smokes use.
- `diff-boot-smoke` (differential boot matrix) is a blocking gate (owner
  decision 16). QEMU rows A-C must pass and produce the same canonical sentinel
  set; `filter_canonical` in `tools/test/diff-boot-smoke.sh` normalises the
  values that legitimately differ between configs (phase timing and units,
  heap/frame metrics, the canary entropy source, the legacy-only long-mode
  line, COM1 lines torn by another CPU, a line that stands behind a shell
  prompt). The Bochs row D is advisory inside the
  script: its failure, skip or divergence never changes the exit code (rc 0 pass,
  1 a QEMU row failed, 2 divergence, 3 skip, which CI treats as a failure). A
  step summary lists each row's rc. `DUETOS_DIFF_PROFILE_SCRIPT` and
  `DUETOS_DIFF_BOCHS_SCRIPT` replace the row runners so
  `tools/test/test-diff-boot-smoke-rc.py` can drive the rc contract with stubs.
  Pinned by `tools/test/test-diff-boot-gate-contract.py`.
- `workflow-lint.yml` runs `tools/test/check-workflow-contexts.py` (self-test,
  then every workflow: a job-level `env`/`if`/`runs-on`/`name` that uses a
  step-scoped context such as `runner.*` or `hashFiles()` makes GitHub reject
  the whole workflow as a 0-second `startup_failure`; bare job-level `if:`
  strings are scanned too). It is a separate workflow, triggered by changes
  under `.github/workflows/` and to the checker, because an error in
  `build.yml` (or in `lifetime-downloads.yml`, which `build.yml` calls as a
  reusable workflow) stops `build.yml` from starting, so a `build.yml` job
  could not report it. Needs PyYAML (`python3-yaml`).
- `build.yml`'s `ci-guards` job runs `tools/test/test-ci-guard-wiring-contract.py`,
  which fails if a guard job (or `workflow-lint.yml`) or a publish gate is
  dropped, if a `tools/test/*.py` is referenced by no workflow or CMake file and
  is not in its `MANUAL` table, or if a directly run script lacks mode 100755.
  The same job runs `check-native-syscall-idl.py` (drift gate for the generated
  syscall `.def`/`.h` files) and the previously unwired `vmm-parser-vectors.py`,
  `test-gpt-image-lfn.py` and `check-smoke-line-atomicity.py` (`--self-test`,
  and `--gate --max-verdict N` as a ratchet on split PASS/FAIL verdict writes in
  `userland/apps`; lower N as apps move to the single-write `OutVerdict`
  pattern).
- `build.yml`'s `rust-host-tests` job runs `tools/dev/cargo-host-test.sh`
  (`rustc --test` per crate in `HOST_TEST_CRATES`, standalone `cargo test` for
  crates with crates.io deps) with the toolchain pinned from
  `rust-toolchain.toml`. The script fails closed: a stale list entry or zero
  crates run is an error, and `--check-list` fails when a kernel crate with
  `#[test]`s is missing from the list.
- `build.yml`'s `msvc-configure` job (windows-2022) runs
  `tools/build/ci-msvc-configure.ps1`, which configures `tests/host` with cl +
  Ninja (configure only, no build). It fails on a cmake error, any CMake
  warning, a non-cl compiler, or fewer than 400 registered tests (621 today),
  so an unguarded reference to a Rust-parser or GNU-asm target under MSVC
  (CMP0046) can no longer break the MSVC configure unnoticed.
- `build.yml`'s `pkg-host-tests` job builds `tools/pkg` (duet-pkg) standalone
  with g++ and runs its ctest suite (at least 9 tests registered). The job
  fails on any skipped test not named in `ALLOWED_SKIPS` (empty), on any ctest
  `DISABLED` property, and on fewer than 9 registered tests; the apt step
  names `python3` and `tar` so no exit-77 skip is expected.
- The `fuzz` job also runs `tools/test/fuzz-rust-wifi80211.sh`: it builds the
  four `duetos_wifi80211` cargo-fuzz targets from a scratch copy (the repo-root
  `build-std` pin cannot be cleared by a nested cargo config), replays the
  checked-in corpus and fuzzes each target for 30 s.
- `build.yml`'s `tool-smokes` job runs the standalone smokes in its
  `smoke:` matrix (25 scripts in `tools/test/`, see `build.yml`;
  `bootslot-grubenv` builds the `test_w2k_boot_slot_accounting` host
  binary first) against the debug artifact, with QEMU, OVMF, GRUB-EFI, parted, mtools and
  musl installed. Each leg runs with `TMPDIR` under the runner temp dir and
  `DUETOS_KEEP_WORK=1` and uploads its serial logs and the pictures of a failure as `tool-smoke-logs-<n>`. The `installer-uefi-smoke` job
  builds the published `x86_64-release` kernel (it embeds the kernel to install) and runs
  `installer-uefi-boot-smoke.sh`. A skip (exit 2) fails either job; the tool-smokes run step sets `DUETOS_SMOKE_STRICT=1` so `env-powerbtn-smoke.sh` exits 2 on SKIP. Neither
  gates `publish-rolling`.
- `release.yml` is the intentional promotion path. It runs only for `v*` tag
  pushes or manual dispatch, builds and smoke-gates the release assets, and can
  refresh `latest-debug`, `latest-release`, and `latest-flavors`. Every image it
  publishes is configured with `-DDUETOS_BOOT_RUNNERS=OFF` (the `peexec=` /
  `elfexec=` test runners, on by default in Debug builds, spawn unauthenticated
  volume content); debug images are for debugging, not deployment. The rolling
  `latest-debug` from `build.yml` is built by `build-debug-publish` with the
  same flag (CI's own `build-debug` keeps the runners for `tool-smokes`). A push to
  `main` cannot enter this workflow, so it cannot race `build.yml`'s rolling
  publisher.
- `lifetime-downloads.yml` maintains a cumulative download tally on
  a `stats` branch that the README's "lifetime downloads" badge
  reads via shields.io's `endpoint` type. Without it, the badge
  resets to zero every time CI republishes a rolling channel,
  because `softprops/action-gh-release@v2 overwrite_files: true`
  deletes the old asset object and uploads a fresh one with
  `download_count = 0`. The workflow runs before each publish to
  fold accumulated downloads into the tally, plus on a 30-minute
  schedule for organic downloads.

Tag and manual promotions must identify an immutable source. A `v*` tag must
already be protected and treated as immutable; a manual `source_ref` must be a
full commit SHA or an equivalently protected immutable version tag, never a
moving branch such as `main`. `release.yml` currently accepts an arbitrary ref
string (and retains its legacy `main` UI default), so this is an operator rule,
not yet an enforced provenance gate.

See [Architecture Overview > CI topology](../getting-started/Architecture-Overview.md#14-ci-topology-and-artifact-channels).

## Optional Knobs

| CMake option | Default | What it does |
|--------------|---------|--------------|
| `DUETOS_INSTALLER_KERNEL_EMBED` | `OFF`; `ON` in every `x86_64-release*` preset | Embed the stage-1 `duetos-kernel.elf` bytes into stage 2 via `.incbin` so the disk-installer's `install` writes a real `/system/boot/duetos-kernel.elf` onto the freshly-formatted system partition. **Cost**: roughly doubles the kernel binary size and grows the ISO by the embedded stage-1 ELF payload. **Placement**: `kernel/arch/x86_64/linker.ld` floats `.kernel_elf_blob` at `max(32 MiB, post-.bss)` inside `boot.S`'s 1 GiB higher-half direct map and reserves `[_kernel_blob_start_phys, _kernel_blob_end_phys)` separately from `_kernel_start_phys.._kernel_end_phys` (see [Memory Management](../kernel/Memory-Management.md#memory-zones-and-zonedma-on-x86_64) for measured kernel sizes). **Measured** (x86_64-release-lab, 2026-12-21): the ISO grows from 36.4 MB to 60.9 MB. CI job `installer-uefi-smoke` boots this configuration, installs from it and boots the installed disk under OVMF.<br>Build with: `cmake -DDUETOS_INSTALLER_KERNEL_EMBED=ON --preset x86_64-debug`. |

## Build Optimisations

Effective speedups in current use:

- **`-DCMAKE_C_COMPILER_LAUNCHER=ccache`** + `-DCMAKE_CXX_COMPILER_LAUNCHER=ccache`
  for incremental rebuilds.
- **`-fuse-ld=lld`** as the linker; `lld` is ~2× `ld.bfd` on the
  full kernel link.
- **Parallel build** with `--parallel $(nproc)`.
- **clang-format**: `find kernel userland \(
  -name '*.h' -o -name '*.hpp' -o -name '*.c' -o -name '*.cpp' \) -print0
  | xargs -0 clang-format-18 -i` for the bulk format pass; CI runs
  `--dry-run --Werror` over the same set to enforce.

## Related Pages

- [Getting Started](../getting-started/Getting-Started.md)
- [QEMU Smoke Tests](QEMU-Smoke.md)
- [Coding Standards](Coding-Standards.md)
- [Git Workflow](Git-Workflow.md)
