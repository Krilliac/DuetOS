# Troubleshooting

> **Audience:** All contributors
>
> **Execution context:** Host (build / debug) and on-target (boot panics)
>
> **Maturity:** Active — extended as new failure modes are seen

## Overview

Catalogue of failure modes seen often enough to deserve a documented
fix. For one-off failure shapes, the kernel shell's `inspect` and
`klog` commands are usually faster than grepping git history.

## Build Failures

### `clang-format mangled my .S file`

`.S` files are NOT C++. Never run `clang-format -i` on them. If your
find/xargs invocation accidentally caught a `.S` file, restore it
from git:

```bash
git checkout -- path/to/file.S
```

The canonical find pattern (kernel + drivers + subsystems +
userland) explicitly excludes `.S`. See
[Coding Standards](../tooling/Coding-Standards.md).

### `cmake --preset` fails: "no such preset"

The presets are in `CMakePresets.json` at the repo root. If the file
is missing, you're probably in a subdirectory — `cd` to the repo
root.

### `qemu-system-x86_64: command not found`

QEMU is not pre-installed. See
[Build System > Live-test Tooling](../tooling/Build-System.md#live-test-tooling--install-on-demand)
for the install line and the rules on when to install.

### "no module named X" / Rust toolchain missing

Rust subsystems are gated on `rust-toolchain.toml`. The host needs
`rustup` with the version pinned in that file. The kernel links Rust crates, so
the toolchain pinned in `rust-toolchain.toml` (with `rust-src`) is required to
build.

## Boot Failures

### `[boot] WARNING: unexpected boot magic.`

`boot.S` regression — some new code in the 32-bit boot path clobbered
`edi` or `esi`, which hold the Multiboot2 boot magic and info-struct
pointer respectively. Fix: use `ebx`, `ebp`, or `edx` for scratch in
boot.S.

### `[panic] mm/kheap: ...`

Kernel heap regression. Typical causes:

- `KFree pointer outside heap pool` — caller passed a stale or wild
  pointer; check the caller, not the allocator.
- `KFree on chunk with corrupt size` — almost always a double-free.
  `KernelHeapStatsRead()` reports `g_alloc_count` vs `g_free_count`.
- Heap self-test passes but a later subsystem panics inside `KMalloc` — the
  heap is SMP-safe (`g_kheap_lock`); look for a use-after-free or a corrupt
  chunk instead.

### `[mm] paging self-test FAIL`

Page-table walker regression. The most likely failure modes are:

- `WalkToPte hit a 2 MiB PS page` — caller asked to map an address
  inside the boot direct map.
- `MapPage: virtual address already mapped` — bump cursor desynced
  from actual mappings.

### Workers print exactly once, then kernel goes silent

Classic EOI-after-Schedule bug in the IRQ dispatcher. The order must
be: `handler() -> LapicEoi() -> Schedule()`. See
[Scheduler > EOI-then-Schedule Ordering](../kernel/Scheduler.md#eoi-then-schedule-ordering-critical).

### `[fs/vfs-selftest] FAIL ...` then panic "VfsSelfTest assertion failed"

The boot-time VFS self-test asserts that a sandbox root cannot
resolve `/etc/version`. If you see this, a path-walker change broke
the per-process root jail. See [Sandboxing](../security/Sandboxing.md).

### Live boot succeeds, but the screenshot is blank / wrong theme

Increase `DUETOS_SETTLE` (default 6 s) in
`tools/qemu/screenshot-theme.sh`. The framebuffer may not be flushed
yet when the snapshot fires.

## PE / Win32 Failures

### `[win32-miss]` lines, or a 32-bit program exits with `0xDEAD0042`

The PE called an import DuetOS does not export. In a 64-bit PE the call logs
`[win32-miss]` and returns 0; in a 32-bit PE it ends the process with
`0xDEAD0042`. A missing data import reads as zero.

Run `inspect arm` in the kernel shell, then spawn the PE; the report
will list every imported `(dll, func)` pair.

### `SyscallDispatch: capability gate denied`, or a file write fails with no log line

The process lacks a capability. The line from the central gate gives the
syscall number and the pid; `caplog` in the kernel shell (admin line) shows
the missing cap. For a file write that is `kCapFsWrite`: creating a file goes through
the central gate, but `SYS_FILE_WRITE` checks the cap itself, returns -1
and prints nothing. Either grant durable
authority (for trusted binaries), obtain a bounded broker lease, or
implement the read-only fallback (for sandboxed binaries).

## Network Failures

### DHCP doesn't acquire an address

- Check the netif came up: `ifconfig` in the kernel shell.
- Check the DHCP client started: log line `[dhcp] DISCOVER sent`
  should appear within 1s of net stack init. It comes again after about 4, 12,
  28 and 60 seconds as long as nobody answers.
- For QEMU, ensure `-netdev user,id=net0 -device e1000e,netdev=net0` is in the
  command line (`tools/qemu/run.sh` sets this).

## Wiki Tooling Failures

### `tools/check-wiki-nav.sh` reports orphan pages

A page exists in `wiki/<category>/` but isn't in `_Sidebar.md`. Add
a sidebar entry under the matching `### Category` block.

### `docs/sync-wiki.sh sync` reports a stale reference

A wiki page references a kernel/userland source path that no longer
exists. Either fix the path or remove the dead reference.

## Related Pages

- [Debugging](../tooling/Debugging.md)
- [QEMU Smoke Tests](../tooling/QEMU-Smoke.md)
- [Boot Path](../kernel/Boot.md)
- [Logging and Tracing](../kernel/Logging-And-Tracing.md)
- [Roadmap](../reference/Roadmap.md)
