# Portable Native Apps

> **Audience:** anyone adding a new DuetOS app, or migrating one
> of the in-kernel apps under `kernel/apps/` out into a separate
> ELF
>
> **Maturity:** pattern + libc + build helper land; four native
> apps ship and boot every smoke run (`hello_native`, `nat_calc`,
> `nat_sysinfo`, `duet-pkg`; test builds only, `core/boot_optins.h`); migration of the in-kernel apps is
> multi-slice future work — see "Migration roadmap" at the bottom

## Why this exists

Today the native DuetOS apps in `kernel/apps/` are statically
linked into the kernel image.
That's an architectural pile-up:

- Every app shares the kernel's address space, capability set,
  and crash domain. A bug in one app can panic the whole box.
- The kernel ABI between apps and the widget framework drifts
  every slice; the only safety net is the C++ link.
- App updates require kernel rebuilds + reboots.
- The kernel binary grows linearly with app count — every
  feature flag is paid by every install.

A daily-driver OS ships apps as **separate ELF binaries**
loaded on demand. DuetOS already has the spawn pipeline for
this (`core::SpawnElfFile`, `usershell.elf` proves it
end-to-end). What was missing was a generic build path so
adding a new portable app didn't mean writing a one-off shell
script. This page documents the path that's now in tree.

## What ships today

```
tools/build/build-native-app.sh        ← generic builder
kernel/CMakeLists.txt::duetos_native_app(<name>)  ← wraps the script
userland/libc/include/stdio.h          ← puts_str / print_int / print_hex / print_fmt
userland/libc/src/stdio.c
userland/libc/src/string.S             ← strlen rax-clobber fix
userland/native-apps/<name>/<name>.c   ← per-app source root
```

Plus four portable native apps that boot every smoke run. They are test
programs: a release boot does not start them (`svc start <name>` does).

| App | Source | Sentinel | Demonstrates |
|-----|--------|----------|--------------|
| `hello_native` | `userland/native-apps/hello_native/hello_native.c` | `[hello-native] portable native ELF spawned` | The pipeline works; libc `print_fmt` substitutes `%d` / `%x`. |
| `nat_calc` | `userland/native-apps/nat_calc/nat_calc.c` | `[nat-calc] all eval cases passed` | Real logic in a portable app — recursive-descent arithmetic eval with operator precedence + parens. |
| `nat_sysinfo` | `userland/native-apps/nat_sysinfo/nat_sysinfo.c` | `[nat-sysinfo] report complete` | Real syscalls (SYS_SYSTEM_INFO=49, SYS_MEM_STATUS=47, SYS_GETTIME_ST=40) reached from portable user code; reports arch + CPU count + memory + UTC time. Pure-CLI peer of the in-kernel `sysmon` widget app. |
| `duet-pkg` | `userland/native-apps/duet-pkg/{duet-pkg.c,duet_pkg_core.h}` | `[duet-pkg-selftest] PASS (sha256 vectors + streaming parity + pin verify + tamper reject + file verify + local install)` | On-target package manager (`v0.3.0-pinned`, `duetos_native_app(duet-pkg)`, started as the `duet-pkg` service, by name from the ring-3 shell, or by `pkg install` / `pkg verify-file`). Exercises FIPS 180-4 SHA-256 NIST KATs, strict 64-hex pin verification, tamper rejection, live `/bin/duet-pkg-fixture.toml` verification, and atomic `<dest>.<task id>.part` -> rename local install; subcommands `selftest`, `hash`, `verify`, `install`, `version`, `help` work. Remote HTTP/HTTPS fetch, Ed25519 detached signatures, and TOML manifest/dep resolution remain deferred to host `tools/pkg/`. |

All four are rows in `kManifest` in `kernel/core/service.cpp`, started
by the service manager. The smoke harness can grep
for any sentinel to detect a regression in the native-app pipeline.

Two more native apps are the terminal pair (service-manager rows in
`kernel/core/service.cpp`):

| App | Source | Sentinel | Demonstrates |
|-----|--------|----------|--------------|
| `pty_probe` | `userland/native-apps/pty_probe/pty_probe.c` | `[pty-probe] PASS (open+ioctl+spawn-stdio+shell+grandchild+hangup)` | Test-build autostart oneshot. Opens `/dev/ptmx` and its slave through `SYS_FILE_OPEN`, sets termios and window size with `SYS_PTY_IOCTL`, runs `/bin/usershell.elf` on the slave as stdio, and requires the banner, a builtin, a program started by that shell, and hangup + end of file when the shell exits. A `[pty-probe] FAIL (<step>)` line names the first step that did not hold. |
| `duet-term` | `userland/native-apps/duet-term/duet-term.c` (+ `vt.h`, `font8x8_data.h`) | `[duet-term] ready cols=80 rows=25 pts=<N>` | The windowed terminal emulator. See the next section. Not started at boot: `svc start duet-term`. |

## Terminal emulator (`duet-term`)

`duet-term` is a ring-3 window that hosts a shell on a pseudo-terminal:

```
keyboard -> WM_KEYDOWN / WM_CHAR -> key encoding -> PTY master
PTY master -> VT100/xterm interpreter (vt.h) -> cell grid
cell grid -> BGRA pixel buffer -> one SYS_GDI_BITBLT per changed frame
```

- **Start it:** `svc start duet-term` from the kernel shell, in an
  administrator session (`svc start` is admin-only; without one the shell
  prints `[shell] denied (non-admin): SVC`). On the boot console the
  keyboard first belongs to the console `usershell`, which has no `svc`
  command: `exit` ends it and hands the keyboard to the kernel shell,
  then `login admin <password>` and `svc start duet-term`. It opens an
  80x25 window (8x12-pixel cells, the kernel's 8x8 font from the
  generated `font8x8_data.h`), opens a PTY pair, and spawns
  `/bin/usershell.elf` with the slave as stdin, stdout and stderr.
  It exits when the shell exits or the window is closed.
- **The PTY route (native ABI):** `SYS_FILE_OPEN` of `/dev/ptmx` or
  `/dev/pts/<N>` returns an ordinary file handle of kind `DevPts`
  (`kernel/drivers/tty/devpts_native.{h,cpp}`, routed from
  `kernel/fs/file_route.cpp`). `SYS_FILE_READ` / `SYS_FILE_WRITE` on it
  never block: a read returns the bytes, `0` at end of file (every
  slave closed), or `u64(-1)` when nothing is waiting; a write returns
  the bytes taken, `0` when the peer's ring is full, or `u64(-1)` after
  hangup. `SYS_PTY_IOCTL` (244) carries the terminal requests (`TCGETS`,
  `TCSETS*`, `TIOCGWINSZ`, `TIOCSWINSZ`, `TIOCGPTN`, `TIOCSPTLCK`,
  `FIONREAD`) and the readiness query `0x80044450`. A `DevPts` handle
  passed as stdio to `SYS_PROCESS_SPAWN_EX` is inherited by the child
  like a pipe end. libc: `<duet/pty.h>` (`duet_pty_open_master`,
  `duet_pty_open_slave`, `duet_pty_ioctl`, `duet_pty_poll`,
  `duet_isatty`); `read()` / `write()` on inherited PTY stdio wait by
  polling, so an unmodified program blocks on its terminal as expected.
- **What the interpreter handles:** UTF-8; C0 controls; cursor movement,
  erase, insert/delete of characters and lines; scroll regions, origin /
  autowrap / insert modes; tab stops; SGR with 16, 256 and (mapped to the
  nearest 256-palette entry) 24-bit colours, in the `;` form and the `:`
  sub-parameter form (`38:2::r:g:b`, `4:0`); the alternate screen; cursor save/restore;
  DEC special graphics (mapped to ASCII); cursor-position and
  device-attribute replies; OSC 0/2 window title; bracketed paste; a
  1000-line scrollback. Unknown sequences are consumed whole.
- **Keys:** cursor / editing / function keys with xterm modifier
  parameters, Ctrl and Alt characters, application cursor mode.
  `Shift+PageUp` / `Shift+PageDown` scroll the scrollback, `Shift+Insert`
  pastes the clipboard, `Ctrl+Shift+C` copies the visible screen.
  `Ctrl+C` reaches the window like every other Ctrl chord (`WM_KEYDOWN`
  `'C'` and `WM_CHAR` `'c'`, with `VK_CONTROL` down in
  `SYS_WIN_GET_KEYSTATE`; serial marker `[ui] ^C -> ring-3 window`) and
  is sent to the PTY as `0x03`. The same holds for any focused ring-3
  window: the kernel shell is interrupted by `Ctrl+C` only while a
  kernel-owned window, or none, has the focus, while the quake shell is
  open, or in text mode. Under any other overlay the chord is dropped.
- **A paste never submits.** Any program that was in front once can have
  written the clipboard, so line breaks and tabs arrive as blanks and every
  other control byte, `0x7F` and `U+0080..U+009F` are dropped, and so is
  malformed UTF-8 (a raw `0x9B`, overlong forms, a cut-off character), which
  the kernel clipboard stores as given. A program that
  asked for bracketed paste gets line breaks (as `CR`) and tabs inside the
  `ESC[200~` / `ESC[201~` pair, still without other controls. Any
  text the clipboard can hold (32 KiB) is pasted whole; only when earlier
  input still fills the output queue is a paste not sent, never cut short.
- **Shell children & line editor (`userland/shell/shell.c`):** `usershell` passes
  the stdio it inherited on to the programs it starts, so their output appears in
  the same terminal. Interactive line editing uses a 255-byte input limit with a
  sticky overflow flag — lines that exceed 255 bytes are refused on Enter
  (`error: line too long (max 255 bytes); not run`) instead of executing a
  silently truncated prefix; `Backspace`, `Ctrl-U`, and `Ctrl-W` erase one RFC
  3629 UTF-8 codepoint (one display column) at a time; external commands support
  single- or double-quoted paths containing spaces (re-quoted in `argv[0]`) and
  report distinct `command line too long` / `syntax error: bad quoting` errors.
  Builtins (`echo`, `uname`, `help`, `pid`, `tty`, `pwd`, `whoami`, `clear`,
  `exit`) remain unquoted command names.
- **Tests:** `tests/host/test_duet_term_vt_lg.cpp` (the shipped `vt.h`,
  including a seeded random stream under the sanitizers),
  `tests/host/test_duet_term_paste.c` (the bytes `Shift+Insert` queues),
  `tests/host/test_duet_term_font_lg.cpp` (the generated glyph table
  equals `Font8x8Lookup` for all 256 codes),
  `tests/host/test_devpts_native_lg.cpp` (the handle route), and the boot
  smoke's `[pty-probe] PASS` signature.
- **Live proof (run by hand):** `tools/test/duet-term-live-smoke.sh
  [BUILD_DIR] [OUT_DIR]` boots the desktop with autologin and drives the
  emulated PS/2 keyboard over QMP: `exit`, `login admin <one-time> <new>`
  (the one-time password the boot printed on serial), `svc start
  duet-term`; then it requires `[duet-term] ready`, `first frame` and
  `shell prompt on screen`, types `echo duet-term-live`, saves a
  framebuffer capture, types `abc` with no Enter, presses `Ctrl+C`
  (requires `[ui] ^C -> ring-3 window`), and types `exit`, which ends the
  shell only if `Ctrl+C` cancelled the pending line (`[duet-term] exit
  (shell exited)`). It is not part of `ctest-boot-smoke.sh`: that smoke
  boots a profile with no keyboard input and no admin session, and this
  one needs an autologin debug kernel, QMP and about two minutes of
  typing. `tools/test/test-duet-term-live-smoke-contract.py` runs with
  the contract tests and pins the markers the harness waits for and the
  `Ctrl+C` chord's ring-3 path.

Limits:

- GAP: no blocking wait across "window message or PTY readable". The
  client polls on a 10 ms sleep; libc `read()` / `write()` on a PTY poll
  on a 1 ms sleep (two timer ticks in practice). Revisit when the kernel
  has a multi-object wait for native processes.
- GAP: no signals. Closing the window hangs up the PTY, so the shell
  reads end of file and exits, but a program that ignores its terminal
  keeps running. `Ctrl+C` is the byte `0x03` for the foreground program.
- GAP: only code points `0x20..0xFF` have glyphs; anything else draws the
  placeholder box. Double-width and combining characters are not laid out.
- GAP: no mouse reporting and no text selection (copy takes the whole
  visible screen). Resize clips and pads; it does not reflow wrapped lines.
- GAP: `F1`, `F3` and several Ctrl chords are taken by the desktop's
  global shortcut table before any window sees them.
- GAP: no Start-menu or taskbar entry, and one instance (it is a service
  row). Starting it takes an administrator kernel shell; the console
  `usershell` cannot start it, because there is no `/bin/duet-term` node
  and the programs it starts run with the least-privilege profile
  (`DUET_SPAWN_FLAG_LEAST_PRIV`). The kernel's built-in `Terminal` app is unchanged and remains the
  default terminal.
- It runs with the trusted service profile, as every legacy manifest row
  does. Modifier state and the clipboard do not need `kCapInput`: both are
  served to the program that owns the active window.
- GAP: a program that turned bracketed paste on and exited without turning it
  off leaves it on. `usershell` never resets it, so a pasted line break then
  reaches the shell as Enter. Revisit when the shell sets the mode at each
  prompt.

## Adding a new portable app

```bash
# 1. Create the source tree.
mkdir -p userland/native-apps/myapp
cat > userland/native-apps/myapp/myapp.c <<'EOF'
#include "stdio.h"
#include "unistd.h"

int main(void)
{
    println("[myapp] hi from a portable native ELF");
    return 0;
}
EOF

# 2. Wire it into the kernel ramfs build.
# Edit kernel/CMakeLists.txt and add one line near the existing
# duetos_native_app() calls:
#
#     duetos_native_app(myapp)
#
# That's it for the build — the helper compiles myapp.c +
# the libc, links against userland/libc/usershell.lds, embeds
# the bytes via embed-blob.py, and exposes
# `kBinMyappBytes` in `duetos::fs::generated`.

# 3. Optional: add a Ramfs<Pascal>Bytes() / Size() accessor in
# kernel/fs/ramfs.{h,cpp} if anything in the kernel needs to
# spawn the app at boot. See RamfsHelloNativeBytes for the
# template.

# 4. Optional: start at boot by adding a kManifest row in
# kernel/core/service.cpp.
```

## libc surface

The userland libc is intentionally tight (~10 functions today).
Every app links against it via the `duetos_native_app()` helper.

- `<unistd.h>` — `read`, `write`, `exit`, `getpid`, `STDIN_FILENO`, `STDOUT_FILENO`, `STDERR_FILENO`
- `<string.h>` — `strlen`, `strcmp`, `memcpy`, `memmove`, `memset`
- `<stdio.h>` — `puts_str`, `puts_char`, `println`, `print_int`, `print_hex`, `print_fmt`
- `<setjmp.h>` — `setjmp`, `longjmp`
- `<duet/syscall.h>` — raw `int 0x80` numbers, `errno` constants, `duet_vm_alloc_rw` / `duet_vm_free`, and native file/process/pipe/socket wrappers (`duet_file_open`, `duet_file_create`, `duet_file_unlink`, `duet_file_rename`, `duet_handle_*`, `duet_spawn_ex`, `duet_process_wait`, `duet_wait_handles`, `duet_park_forever`, `duet_socket_op`). `duet_process_wait` reads `SYS_PROCESS_QUERY_INFO` `ProcessTimes` once, blocks in `SYS_WAIT_MULTI` on the process handle while `ExitTime == 0`, then fetches `ProcessBasicInformation.ExitStatus`, so children exiting with `259` (`STILL_ACTIVE`) complete cleanly and nothing polls.
- `<duet/pty.h>` — pseudo-terminals: `duet_pty_open_master`, `duet_pty_open_slave`, `duet_pty_ioctl`, `duet_pty_poll`, `duet_isatty`, `duet_file_open`, the termios / winsize structs and request codes
- **Startup ABI (`userland/libc/src/crt0.S`):** `SpawnElfFile` (and `SYS_PROCESS_SPAWN_EX` via `TokenizeCmdlineForElf`, plus native `SYS_EXECVE`) builds a 16-byte-aligned SysV AMD64 initial stack `[argc, argv[0..argc-1], NULL, envp[0..envc-1], NULL, strings]` via `ElfBuildNativeInitialStack`. `_start` loads `argc` (`%rdi`), `argv` (`%rsi`), and `envp` (`%rdx`) and calls `main` with `%rsp % 16 == 8` (compatible with `int main(void)`, `int main(int, char**)`, and `int main(int, char**, char**)`), so `usershell --pts`/`--pty-fd`/`--no-echo`/`DUET_PTS` and `duet-pkg` CLI subcommands (`hash`, `verify`, `install`, `version`, `help`) receive their arguments live on target. Legacy `-8`-biased zeroed stacks synthesize `argc = 0, argv = {NULL}, envp = {NULL}`.

`print_fmt`'s spec subset: `%s`, `%c`, `%d`, `%ld` (signed decimal),
`%u` / `%lu` (unsigned decimal, full 64-bit range for `%lu`), `%x`, `%lx`,
`%p`, `%%`. No width specifiers, no precision, no floating point. The
format string + args are bounded by the SysV varargs ABI; `-mgeneral-regs-only`
is set on the build so no float varargs work even if you ask for them.

## Stay vs move — verdict (audit of `kernel/apps/`)

The table below is an older per-file scan of `kernel/apps/` (the
directory has grown since). It looked for widget-framework
references (`widget::`, `drivers::video::`, `Window()`,
`DrawText`, `FillRect`, `RegisterWindow`, `InvalidateRect`,
`BeginPaint`, `Framebuffer*`):

| Bucket | Count | Files | Status |
|--------|-------|-------|--------|
| **User-facing widget-bound GUI apps** | 31 | about, browser, calculator, calendar, charmap, clock, dbg, dbg_render, devicemgr, files, firewall, gfxdemo, gfxdemo_modes, help, hexview, imageview, magnifier, netstatus, notes, notify_center, screenshot, settings (×6), sysmon, taskman, theme, timezone, trash | **Stay in kernel.** Every one has 8+ widget call sites. Migration needs `libduet-widget` first — own multi-slice scope. |
| **TU-internal helpers (not user-facing)** | 2 | dbg_core, notes_persist | **Stay in kernel.** Both have 0 widget refs but they're parent-app implementation files; they move only when the parent app moves. |
| **Already-portable candidates** | 0 | — | None today. |

The audit's blunt answer: **no kernel app moves out as a 1:1
migration this session.** Every user-facing one touches widget
state through the kernel compositor's C++ classes; ripping any
of them out before `libduet-widget` lands would leave a stub
that can't actually draw.

What this commit DOES is the next-best thing — ship **CLI peers**
of selected GUI apps. Each peer is a portable native ELF
(`userland/native-apps/<name>/`) that exposes the same
functionality as a stdout-only command-line tool. The GUI app
keeps its window; the peer keeps the platform honest by proving
the same kernel state is reachable from portable user code.

### CLI peers shipped

| GUI app (stays in kernel) | Portable CLI peer | Status |
|---------------------------|-------------------|--------|
| `kernel/apps/sysmon.cpp` | `userland/native-apps/nat_sysinfo/` | **Shipped this commit.** Reports arch + CPU count + memory + UTC time. |
| `kernel/apps/calculator.cpp` | `userland/native-apps/nat_calc/` | Shipped last commit. Evaluates arithmetic expressions. |

### Migration order (when `libduet-widget` lands)

1. **Land `libduet-widget`** — userland C++ wrapping
   `SYS_WIN_*` / `SYS_GDI_*` into a Widget API mirroring the
   kernel one. Goal: a userland widget app should be a
   one-line s/`#include "drivers/video/widget.h"`/
   `#include "duet/widget.h"`/ and a relink.
2. **Pick a canary app** to migrate (probably `about` — small,
   read-only, single window, 369 lines / 16 widget refs).
   Verify the round-trip end-to-end.
3. **Mechanical sweep** of the remaining 30 user-facing apps
   using the canary as the template. Migrate the
   TU-internal helpers (`dbg_core`, `notes_persist`) alongside
   their parents.
4. **Remove `kernel/apps/`** sources once all apps are out;
   the kernel image drops their code.
5. **Wire duet-pkg** to ship native apps as packages — the
   app embeds today are temporary; once the installer is
   common, apps should be installed, not embedded.

### Why not just rip out the widgets today

Looked into it. The kernel widget classes (`widget::Widget`,
`widget::Window`) take direct pointers to compositor-side
state — `m_video_buf`, `m_dirty_rects`, the per-window paint
callback. There's no syscall surface today for "create a window
+ get a framebuffer pointer back to a user pointer". The
Win32 `SYS_WIN_*` + `SYS_GDI_BITBLT` set is half the path
(`windowed_hello` proves it works for PE apps); the rest is
`libduet-widget` doing the same translation from a native
C++ API the existing apps already speak. Worth doing — just
its own slice.

## Build path

`tools/build/build-native-app.sh <repo_root> <out_header> <name>`:

1. Compiles `userland/libc/src/{crt0,syscall,string,setjmp,stdio}.{S,c}`
   plus `userland/native-apps/<name>/<name>.c` with
   `clang --target=x86_64-unknown-none-elf -ffreestanding
   -nostdlib -fno-pic -fno-pie -mno-red-zone -fno-stack-protector
   -mgeneral-regs-only -O2 -Wall -Wextra -Wpedantic`.
2. Links via `lld` against `userland/libc/usershell.lds`
   (one PT_LOAD at 0x400000).
3. Runs `tools/build/embed-blob.py` to wrap the bytes into a
   `constexpr u8 array[]` C++ header in
   `${CMAKE_BINARY_DIR}/kernel/generated_<name>_native.h`.

Pascal-cased symbol convention: `<name>` → `<Name>` →
`kBin<Name>Bytes` + `kBin<Name>Bytes_len` in the
`duetos::fs::generated` namespace.

## Known limits

- No userland heap. `print_fmt` and friends use stack-bound
  buffers (`char buf[24]` etc.). A `malloc` lands when something
  needs it — defer. The stack is one 4 KiB page and the image is
  one R+X segment (no writable globals), so an app with real state
  maps it with `SYS_VM_ALLOCATE` (`netd`, `duet-term`).
- No SSE / FPU registers. `-mgeneral-regs-only` is enforced
  because the kernel's userland fpu init isn't on by default.
- The loader maps every PT_LOAD; native apps use one segment because
  `userland/libc/usershell.lds` collapses them.

## Related Pages

- [`Build-System`](Build-System.md)
- [`Duet-Pkg`](Duet-Pkg.md) — the eventual delivery mechanism
- [`Daily-Driver-Readiness`](../reference/Daily-Driver-Readiness.md)
