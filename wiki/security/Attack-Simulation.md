# Attack Simulation

> **Audience:** Security folks, kernel hackers
>
> **Execution context:** Kernel — on-demand shell commands; a boot run only in
> `DUETOS_ATTACK_SIM` builds
>
> **Maturity:** v1 — 20 active attacks; deferred catalogue tracked

## Overview

DuetOS has an in-kernel attacker simulation suite. Attacks are
**categorised adversarial probes**: each attack tries one specific
subversion (e.g. patch the IDT, clear CR0.WP, write to `.text`), and the
pass condition is that the matching detector counts it.

The suite is opt-in. Build with `DUETOS_ATTACK_SIM=ON` (preset
`x86_64-debug-redteam`) to run it at boot, or run the admin shell commands
`attacksim` or `purple`. CI compiles that preset but does not boot it.

## Files

- [`kernel/security/attack_sim.{cpp,h}`](../../kernel/security/attack_sim.cpp)
  — the in-kernel attack suite (`AttackSimRun`)
- [`kernel/security/purple_team.{cpp,h}`](../../kernel/security/purple_team.cpp)
  — purple-team coverage scorecard that wraps `AttackSimRun`
- [`kernel/security/auth_pentest.{cpp,h}`](../../kernel/security/auth_pentest.cpp)
  — boot-time auth brute-force probe
- [`kernel/security/pentest_gui.{cpp,h}`](../../kernel/security/pentest_gui.cpp)
  — self-driving GUI pentest runner (login gate + shell)
- [`kernel/security/gui_fuzz.{cpp,h}`](../../kernel/security/gui_fuzz.cpp)
  — seeded keyboard/mouse fuzz harness for the desktop dispatch
- [`kernel/security/ir_runbook.{cpp,h}`](../../kernel/security/ir_runbook.cpp)
  — blue-team incident-response runbook (see [Runtime Recovery](Runtime-Recovery.md))

## Active Attacks (v1)

20 attacks are wired up today:

1. **Bootkit-style boot-vector overwrite**
2. **IDT entry overwrite** (try to redirect a vector)
3. **GDT entry overwrite**
4. **LSTAR (syscall entry) overwrite**
5. **SYSENTER_CS overwrite**
6. **SYSENTER_EIP overwrite**
7. **CR0.WP clear** (re-enable kernel-write-to-RO)
8. **SMEP disable** (CR4.SMEP)
9. **SMAP disable** (CR4.SMAP)
10. **NXE disable** (EFER.NXE) — hands the detector a value with NXE clear;
    the live register is not changed
11. **`.text` patch** (write into `.text` segment)
12. **Ransom-burst** — 1-second FS-write byte cap, in place and as
    copy-then-delete (the copies alone must pass)
13. **Ransom low-and-slow** — 5-minute FS-write byte cap
14. **Canary-touch** — canary-path and suspicious-extension matchers
15. **Persistence drop** — autostart-path matcher
16. **Stack canary defang** — hands the detector a zero canary value; the
    live canary is not changed
17. **Function-branch NOP attack** — patch a `je` to `90 90`; only the
    full `.text` hash fires, because the spot hash covers just the first
    and last 4 KiB
18. **Function-pointer table overwrite** — replace dispatch entry
19. **Saved-RIP smash** — overwrite a frame's RIP slot
20. **PTE W^X flip** — flip page-table entry from RO to RW+X

Each attack is paired with a detector. A missed detection is printed as
`[attacksim] FAIL — detector did NOT fire` and counted in the scorecard.
It does not panic, and no CI job checks for it. For the `.text` and
stack-canary cases the suite suppresses the panic that the same finding
causes in normal operation.

Attacks 12 to 15 test only the byte accounting and the path matchers. No
file is written: the two ransom cases feed an isolated
`AuthorizationContext`, and the ransom and canary cases then raise the
detector counter themselves. They do not cover the hooks in the file
syscalls, so removing such a hook would still give PASS.

The attack suite is wrapped by the **purple-team coverage scorecard**
which snapshots the security event ring before the suite runs and
again after, computes coverage % and runbooks-emitted count, and
publishes a single summary entry. This replaces direct `AttackSimRun`
calls in the `DUETOS_ATTACK_SIM` path.

## Pentest Suite (Ring 3 Adversarial)

[`kernel/proc/ring3_smoke.cpp`](../../kernel/proc/ring3_smoke.cpp) spawns
ring-3 probes that try what a malicious user process might. They run by
themselves on every bare-metal boot; a boot under a hypervisor (QEMU, CI)
skips them. The admin shell command `spawn <kind>` runs one on demand:

- **`jail`** — write to its own R-X code page (page fault)
- **`nx`** — jump into its NX stack page (page fault)
- **`priv`** — execute the privileged instruction `cli` (#GP)
- **`badint`** — issue `int 0x81`, a vector with no gate
- **`kread`** — read a kernel address; the page has no user bit
- **`crosspid`** — call `SYS_PROCESS_OPEN` on pid 1 without `kCapDebug`

The first five end in a `[task-kill]`. `crosspid` is denied on every call
and is killed after 100 denials.

## Security Team Colours — DuetOS Map

| Team | Colour | Surface |
|------|--------|---------|
| **Red** | Adversarial | `kernel/security/attack_sim.cpp` + the ring-3 probes in `kernel/proc/ring3_smoke.cpp` |
| **Blue** | Detection | 256-entry security event ring (33 EventKinds) |
| **Yellow** | Builder | Capability-gated syscall surface |
| **Purple** | Coverage | Scorecard wrapping AttackSimRun with event-ring snapshot brackets |
| **Green** | Hardening | W^X / SMEP / SMAP / NX / KASLR (UEFI-loader path only) / mass-overwrite guard; CFI planned |
| **Orange** | Education | Boot self-tests + IR runbook |
| **White** | Policy | Default / Lab / Production / Forensic profiles compose Guard / Persistence / Blockguard modes with `policy show / set / diff`. `show` and `set` read the modes in force, not a stored copy: `show` prints `(modified)` when a subsystem was switched on its own, and `set` puts it back. `Default` has no modes of its own and changes none |

The IR runbook publishes per-EventKind follow-up guidance (summary +
steps + escalation, 22 entries): it prints the text on COM1 and records
`IrRunbookEmitted` in the event ring. A boot-time self-test enforces that
every EventKind has an entry or is on the opt-out list (mode changes and
bookkeeping kinds).

The runbook is emitted only for sandbox-denial and FS-write-rate kills,
canary touches, persistence drops and image-guard verdicts. The other
entries exist but have no emitter yet: an account lockout publishes its
event without runbook text. A tick-budget kill (`TickBudgetKill`) and the
runtime checker's findings (IDT, GDT, `.text`, boot sector, control bits)
publish neither.

## Purple-Team Scorecard

[`purple_team.cpp`](../../kernel/security/purple_team.cpp) brackets
`AttackSimRun()` with pre/post snapshots of the security event ring plus
per-attack wall-clock timing, then reports a coverage score: whether at
least one event fired in the run window, how long the window was, the
per-attack PASS/FAIL ratio carried over from `AttackSimRun`, and whether
any events were dropped (which would mean the ring is too small for the
workload). Per-attack EventKind expectation tables are deferred to v1
until `runtime_checker.cpp` publishes kind-labelled events.

## Self-Driving Adversarial Probes

Three probes drive the live system the way a real attacker would. The two
GUI probes arm only on a cmdline token; the auth probe is part of the boot
self-tests:

- **Auth brute-force** —
  [`auth_pentest.cpp`](../../kernel/security/auth_pentest.cpp) pounds
  `AuthVerify` with random wrong passwords against the seeded admin
  account, confirms lockout fires, confirms the correct password is
  rejected while locked, and confirms `AuthUnlockUser` restores access.
  Informational (never panics); publishes one block per phase to COM1
  plus the event-ring delta. Each attempt costs one run of the account KDF
  (Argon2id by default). It is called at boot in self-test builds and
  skips itself on an emulator or a debug build unless
  `authpentest=force` is on the cmdline.
- **GUI pentest runner** —
  [`pentest_gui.cpp`](../../kernel/security/pentest_gui.cpp) (armed by
  `pentest=gui`) waits for the login gate, then injects a scripted
  keystroke sequence into the same input ring the xHCI HID keyboard
  driver feeds, exercising the login gate + post-login shell without the
  QEMU monitor's flaky `sendkey`. Runs as a dedicated scheduler task so
  it can yield between keystrokes; each probe restores a boot-like state.
- **GUI fuzz harness** —
  [`gui_fuzz.cpp`](../../kernel/security/gui_fuzz.cpp) (armed by
  `gui-fuzz[=<seconds>]`, optional `gui-fuzz-seed=<n>` for reproducible
  runs) pumps a seeded randomised stream of keyboard + mouse events
  through the live desktop dispatch to shake out crashes in the window
  manager, widgets, menus, calendar, console and hotkey paths. Pair with
  `autologin=1` so events land on the desktop, not the login gate. Emits
  a `[gui-fuzz] complete iters=...` sentinel and exits QEMU
  deterministically; a panic/oops during the run is caught by the normal
  boot-log regression scan.

Host-side drivers live under [`tools/security/`](../../tools/security/):
`run_pentest_gui.py` boots the kernel with `pentest=gui` and scrapes the
serial transcript, and `attack_from_gui.py` drives the GUI attack flow.

## Mass-Overwrite Guard + Canary Wall

A v1 ransomware defence layered above `SYS_FILE_*`:

- **Mass-overwrite guard** (`RecordFsChange`, `kernel/proc/process.cpp`):
  three windows per process, 16 MiB / 1 s, 256 MiB / 5 min and 2 GiB / 1 h.
  A window trips when the bytes written over old content pass its cap, or
  when all bytes written pass it and more than 8 existing files were
  destroyed in the same window: deleted, replaced by a rename, cut, or
  opened to be written in place. The process is killed with
  `KillReason::FsWriteRateExceeded`. New files alone never trip it, at any
  speed: a copy, an unpack or a download costs nobody any data. A file
  counts as new when it was empty at open, whoever made it (`CreateFileW`
  makes a file through one handle and gives the program a second one), or
  when the handle cut it to nothing. An existing file counts once per handle,
  however often that handle cuts and writes it: a Win32 handle at its first
  write or cut, a Linux descriptor when it is opened for writing. Limits: up
  to 8 files per window, and what the
  [Roadmap](../reference/Roadmap.md) lists under the same name.
- **Canary path / suspicious-extension wall**: creating, writing, renaming
  or deleting a sentinel name (`/canary/...`, `DUETOS_CANARY.DAT`,
  `DUETOS_HONEY`, `DO_NOT_DELETE.TXT`, the per-boot random names) or a file
  with a ransomware-only extension (`.locked`, `.encrypted`, `.encrypt`,
  `.crypt`, `.crypted`, `.ransom`, `.wcry`, `.wncry`, `.cerber`, `.thor`,
  `.paymrts`, `.doxxed`) fails the call and ends the program. Names and
  extensions ordinary programs use (`Cargo.lock`, `index.lock`, `id_rsa`,
  `out.enc`, `important.docx`) are not on the list. Ransomware that keeps
  the file names or uses an unlisted extension is left to the rate tiers.
- **Persistence-drop detector**: creating, truncating, renaming, deleting,
  linking or changing the mode of a file on an autostart or
  system-reserved path fires `EventKind::PersistenceDrop`. The default
  mode is Advisory: it logs and refuses nothing. The Production and
  Forensic policies set Deny, which refuses the call and kills the caller.
  Opening an existing file on such a path and overwriting it in place is
  not detected. Neither are registry Run keys.
- **Handle-stamped `is_canary`**: Win32 + Linux fd handles carry the
  flag so a process can't reopen a canary by handle to bypass the
  path check.

Wired into Win32 `SYS_FILE_{WRITE,CREATE,TRUNCATE,UNLINK,RENAME}` on
FAT32, NTFS, DuetFS and RamVol, and Linux
`write / copy_file_range / unlink / rename / truncate / open`. Host tests:
`test_authorization_context` (the rule), `test_dp_file_route_security`,
`test_w2j_rename_fswatch`, `test_linux_file_io_w3ubc` and
`test_w3u_bd_ramvol_wiring` (the hooks).

## Related Pages

- [W^X / NX Enforcement](WX-Enforcement.md)
- [Sandboxing](Sandboxing.md)
- [Capabilities](Capabilities.md)
- [Runtime Recovery Strategy](Runtime-Recovery.md)
- [Malware Hard-Stop Plan](Malware-Hard-Stop-Plan.md)
