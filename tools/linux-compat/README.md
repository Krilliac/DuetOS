# Linux compatibility tooling

Reference data + generator that expand the translator's "known
Linux syscall" table from a hand-curated ~80 entries to the full
x86_64 syscall ABI (0..462 as of Linux 6.10).

## Why this exists

`kernel/subsystems/translation/translate.cpp` looks up a Linux
syscall number in `kLinuxNames` whenever the primary dispatcher
bounces an unrecognised number to the translator. The logged
name is what lets us tell "musl called getrandom (318)" apart
from "musl called some garbage" — crucial for ABI bring-up.

Prior to this tooling the table was hand-written and covered
only what we'd seen in practice. Adding any new known-by-name
number required a code edit. The generator below consumes the
canonical kernel table (`arch/x86/entry/syscalls/syscall_64.tbl`)
and emits one C++ row per number, so every Linux binary we run
now logs with a real name even if the call itself is still
unimplemented.

## What's here

| File                                | Purpose                                                     |
| ----------------------------------- | ----------------------------------------------------------- |
| `linux-syscalls-x86_64.csv`         | Canonical x86_64 syscall table: `number,name,args`          |
| `gen-linux-syscall-table.py`        | Generator that emits `linux_syscall_table_generated.h`      |
| `check-syscall-ownership.py`        | Fails if translator owns numbers already implemented in primary |

## Provenance

`linux-syscalls-x86_64.csv` is a transcription of the upstream
Linux kernel `arch/x86/entry/syscalls/syscall_64.tbl` file
(GPL-2.0, Linus Torvalds et al.). Only the `common` / `64` ABI
rows are captured — x32 (512..547) is not a DuetOS target. Arg
counts come from `include/linux/syscalls.h` on the matching
kernel version. These are ABI facts: numbers and names are the
interoperability primitive. The same legal posture covers this
that covers j00ru's NT table (see `../win32-compat/README.md`).

## Regenerating

```sh
tools/build/regenerate-syscall-artifacts.sh
```

This runs the Linux table generator, the NT table generator, and
the unified ABI matrix generator so the docs stay in sync with
the generated headers.

Commit the updated CSV/header inputs and generated outputs. The
build does NOT invoke Python; generated artifacts are checked in.
CI runs `tools/test/test-syscall-matrix-fresh.py`, which fails when
`docs/syscall-abi-matrix.*` or the Linux table rows differ from a
fresh run.

## Scoreboard

The generator tallies how many syscalls have a `Do<Name>` body in a
`syscall*.cpp` peer of the dispatcher (`Implemented`, by name match)
and how many only have a `case kSys<Name>:` arm (`Dispatched`: an
inline body, or a handler in another `linux/*.cpp` TU). Both are
source-shape counts, not semantic verdicts. A boot-time log line
prints "linux ABI coverage: N/M" once the dispatcher pulls the new
table in. The real per-syscall status (`implemented` / `refused` /
`unimplemented`) and owner TU are in `docs/syscall-abi-matrix.*`,
which `tools/build/gen-syscall-matrix.py` derives from the dispatcher
arm and the handler body it reaches.

## Syscall ownership policy

Runtime ownership is intentionally single-path:

1. **Primary Linux dispatcher owns implemented handlers.**
2. **Translator owns miss-path gap fill only.**
3. **Any overlap is rejected unless explicitly allowlisted.**

Check ownership drift with:

```sh
python3 tools/linux-compat/check-syscall-ownership.py
```

The script compares:

- `HandlerState::Implemented` rows in
  `kernel/subsystems/linux/linux_syscall_table_generated.h`
- Linux `kSys*` ownership constants in
  `kernel/subsystems/translation/translate.cpp`

and exits non-zero if a non-allowlisted overlap appears.
