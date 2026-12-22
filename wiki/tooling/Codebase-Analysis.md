# Codebase Analysis

> **Audience:** All contributors
>
> **Execution context:** Host (Linux dev machine)
>
> **Maturity:** Static gates wired; dynamic phase opt-in

## Overview

`tools/dev/analyze.sh` is the single entry point for static and
dynamic codebase analysis. It runs **our own** analyzer (DuetOS
architecture invariants that no off-the-shelf tool knows about)
alongside the **external** analyzers (cppcheck, clang-tidy, clippy),
and an opt-in dynamic sanitiser-boot phase.

```bash
tools/dev/analyze.sh            # own + cppcheck + clang-tidy(advisory) + clippy
tools/dev/analyze.sh --dynamic  # also: ubsan + kasan QEMU boot smoke
tools/dev/analyze.sh --help     # phase toggles
```

## Phases

| Phase | Tool | Gating? | Notes |
|-------|------|---------|-------|
| `own` | `tools/dev/invariant-check.sh` | **yes** | DuetOS architecture rules |
| `cppcheck` | cppcheck | **yes** (error severity) | whole-tree; suppressions for verified FPs |
| `tidy` | clang-tidy | no (advisory) | sampled; mirrors CI's advisory job |
| `clippy` | cargo clippy | **yes** | `--workspace -D warnings`, mirrors CI |
| `dynamic` | ubsan + kasan QEMU boot | **yes** when run | opt-in (`--dynamic`); needs qemu |

The dynamic phase grades each boot only with `ctest-boot-smoke.sh`,
which does not look for `[ubsan]` reports, and UBSan logs and continues:
a boot with UBSan reports is still shown as clean. Check the serial log
with `python3 tools/check-ubsan-reports.py <log>`. Clippy gates here and
in CI; clang-tidy on a freestanding kernel is
advisory because a full pass is dominated by false positives. Missing
optional tools (cppcheck, clang-tidy, qemu) downgrade their phase to a
skip with an `apt` hint — they never fake a pass and never hard-fail
on absence.

## Our own analyzer — `invariant-check.sh`

External analyzers enforce *language* rules; `invariant-check.sh`
enforces *DuetOS architecture* rules from `CLAUDE.md` that they
structurally cannot see. A check earns a place only if it is
high-signal and near-zero false-positive on the current tree, so a
non-zero exit is always a real regression.

Gating invariants:

1. **Userland is freestanding** — no `userland/**` TU includes a
   kernel header (subsystem-isolation rule 3).
2. **No `std::` in kernel code** — `std::` is userland-only.
3. **Native syscall IDL parity** — `abi/native_syscalls.json`, policy
   tables, and generated ABI headers agree without drift.
4. **No open-coded LAPIC ID shift** outside `lapic.cpp`.
5. **Wiki relative links resolve.**

Informational (never gating): the STUB/GAP marker inventory and the
anti-bloat threshold report.

Companion Python static ABI checkers (wired into hosted `ctest` under
`tests/host/CMakeLists.txt`):

- `tools/test/check-syscall-numbers.py` — verifies every annotated
  syscall literal and `#define SYS_*` in `userland/libs/` against
  `kernel/syscall/syscall.h`.
- `tools/test/check-syscall-arg-contracts.py` — verifies `userland/libs/`
  inline-asm `int $0x80` register constraints (no fixed-register `%N`
  aliasing, no dropped `"r"` inputs, no 64-bit `"b"`/`"c"` slots, no
  missing `r10`/`r8`/`r9` clobbers), trampoline parameter forwarding, and
  `SYS_VK_CALL` / `SYS_SOCKET_OP` sub-op register contracts against the
  kernel `TrapFrame` handlers (`tools/test/test-check-syscall-arg-contracts.py`
  meta-tests every failure class).

Deliberately *excluded* as too noisy to gate: a grep for naked
`new`/`delete` (matches the words in strings/identifiers) and a
cross-subsystem `#include` grep (flags documented, intentional shared
kernel-owned primitives such as the single pipe pool and the single
directory-enumeration helper, which both ABI front-ends correctly call
per the "one source of truth per resource" rule). Language-level
smells are clang-tidy/cppcheck's job.

## cppcheck suppressions

`tools/dev/cppcheck-suppressions.txt` holds **only** findings traced
to a confirmed cppcheck analysis blind spot. Two account for every
current entry:

1. **`comparePointers` on linker-script section symbols** —
   subtracting/comparing `_text_start`/`_text_end`,
   `__init_array_*`, `ap_trampoline_*`, `__duetos_hotpatch_pairs_*`.
   These are distinct objects to the C++ abstract machine but the
   linker script defines them to bracket one contiguous region; the
   arithmetic is the correct way to size a section.
2. **`arrayIndexOutOfBounds` on NUL-guarded bounded string copies** —
   `for (i=0; s[i] != '\0' && i < CAP; ++i)` reads `s[i]` only while
   non-NUL. cppcheck's ValueFlow ignores the guard, assumes `i`
   reaches `CAP`, then matches a short string-literal caller and
   reports an unreachable overrun.

Entries are line-pinned (`id:file:line`), not file-wide: if a line
drifts the suppression stops matching and the known FP re-appears
loudly — it can never silently mask a *new* real bug elsewhere in the
same file. When a new cppcheck `error` appears: **fix the bug**; add a
suppression *only* after proving it is one of the blind spots above,
with the reason in the file.

## Relationship to `check-local.sh` and CI

`tools/dev/check-local.sh --analyze` runs this harness as part of the
local preflight. CI runs clippy, the syscall IDL check and the wiki
link check. `cppcheck` and `tools/dev/invariant-check.sh`, including the
userland-include, no-`std::` and LAPIC gates, run only locally.
