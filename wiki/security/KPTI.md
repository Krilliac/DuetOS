# KPTI (Kernel Page Table Isolation)

> **Audience:** Kernel hackers, security folks
>
> **Execution context:** Kernel — every ring-3 entry and exit
>
> **Maturity:** v0 (x86_64)

## Overview

On a Meltdown-affected CPU (CVE-2017-5754) ring-3 code can speculatively
read any kernel page the current page tables map. KPTI removes the kernel
from the page tables that are live while ring-3 code runs: every address
space owns a **kernel root** (the full PML4) and a **user root** that maps
the user half plus only the small *entry set* the CPU and the entry stubs
need. Every kernel entry switches CR3 to the kernel root before touching
kernel data; every return to ring 3 switches back.

Code: `kernel/arch/x86_64/kpti.{h,cpp}`, `kernel/arch/x86_64/kpti_entry.S`,
`kernel/mm/kpti_roots.h` (pure root-pair logic, host-tested by
`tests/host/test_dp21_kpti_roots.cpp`).

## Decision

`KptiInitBsp` (end of `cpu::PerCpuInitBsp`, before any address space and
before `SmpStartAps`) decides once:

| `kpti=` | Result |
|---|---|
| `auto` (default) | on iff `arch::CpuMeltdownAffected` — AMD/Hygon never; other vendors unless `IA32_ARCH_CAPABILITIES.RDCL_NO` |
| `on` | on (debug / test override) |
| `off` | off (debug override) |

The boot log line `[kpti] mode=<m> meltdown=<affected|not-affected> -> on|off pcid=yes|no`
records it. KPTI stays off while CET supervisor shadow stacks are live
(their SSP pages are not in the entry set; `// GAP` in `kpti.cpp`). With
KPTI off every path behaves as before: the stubs test `g_kpti_active` and
fall through to the old code.

## Root pair and the entry set

- The kernel root and user root are an **8 KiB-aligned frame pair**; CR3
  bit 12 set means "user root live". The boot PML4 is 8 KiB aligned too, so
  bit 12 is never set on a kernel root.
- The user root mirrors `PML4[0..255]`; `kpti::SetUserHalfPml4e` is the only
  writer of a user-half PML4 entry (`WalkToPteIn`, the prune path,
  `FreeUserHalfTables`), so both roots always agree on the user half.
- `PML4[256..510]` of the user root are empty, the map of RAM above 1 GiB
  (`PML4[273]`) included; the self-test looks a high address up in a live
  user root and prints `high-map=kernel-only`. `PML4[511]` points at one
  shared trampoline PDPT holding 4 KiB supervisor PTEs for:
  - `.entry.text` (RO + X): `exceptions.S`, `kpti_entry.S`, the native,
    Linux and NT syscall stubs, `usermode.S`;
  - `.kpti_entry_data` (RW + NX): IDT, BSP GDT/TSS, BSP IST stacks, the
    KPTI flags;
  - per CPU: the entry area, and on APs the GDT/TSS page and IST stacks.

## Per-CPU entry area

`kKptiEntryAreaBytes` (8 KiB) directly **below** each CPU's `PerCpu`,
reached with negative GS offsets while the kernel GS base is live (the
Linux `cpu_entry_area` pattern; Design-Decisions "KPTI per-CPU entry
area"). It holds the trampoline stack (`TSS.rsp0`) and eight slots:
real RSP0, user-PCID flush pending, SYSCALL user-RSP scratch, the
trampoline top, and four round-trip counters (`kpti.h` has the table).
Only this area is mapped, never the `PerCpu` itself.

## Entry and exit

| Path | Entry | Exit |
|---|---|---|
| IDT from ring 3 (`isr_common`, `nt_syscall_entry`) | `kpti_idt_entry`: CR3 to kernel root, move the 10-qword frame from the trampoline stack to the task kernel stack (IST vectors 2/8/18 stay on their IST stack) | `kpti_return_to_user` |
| `SYSCALL` (native, Linux) | park RSP in `gs:-48`, CR3 switch with RSP as scratch, rejoin the old path | `kpti_return_to_user` |
| `EnterUserMode*` | n/a | `swapgs; jmp kpti_return_to_user` |
| CPL0 interrupt with a user root live (NMI, #MC, #DB, a fault in an entry/exit window) | paranoid: CR3 bit 12 set → switch, `r14 = 1` | restore the user root (with a user-PCID flush) before `iretq` |
| #NP/#SS/#GP raised by the exit `iretq` (bad iret) | re-delivered as a ring-3 fault: the user iret frame is moved to the task kernel stack and `isr_common` takes the ring-3 path | `kpti_return_to_user`, or the task is killed |

`kpti_return_to_user` copies the iret frame to the trampoline stack, loads
the user root, `swapgs`, `iretq`. The 34fbca44 non-canonical-RIP gate runs
before it on every path, unchanged. The ring-3 RFLAGS allow-list applied to
the returning frame lives in `arch/x86_64/user_rflags.h`.

**Which GS is live at a CPL0 entry** is still decided by the GS base's sign
(`isr_common`), not by CR3 bit 12: the two disagree inside the SYSCALL entry
(`swapgs` comes before the CR3 switch, because the switch needs `gs:-48`)
and inside `kpti_return_to_user` (CR3 is loaded before `swapgs`). The sign
test is sound because a user GS base can never be negative: CR4.FSGSBASE is
never enabled, `arch_prctl(ARCH_SET_GS)` is refused, and every kernel writer
of a user GS base enforces the 2^47 ceiling (`arch/x86_64/user_gs_base.h`):
`sched::SchedSetUserGsOverride` refuses a kernel-half override (returns
false, stores nothing); the context restore in `sched.cpp` loads
IA32_KERNEL_GS_BASE through `ResolveResumeUserGsBase`, which forces a
kernel-half override or `Process::user_gs_base` to 0; and every
`EnterUserMode*` stub passes its GS base through `SchedSanitizeEntryGsBase`
and keeps an inline clamp as a backstop. Each refusal fires the
`kUserGsBaseRefused` probe and logs one WARN per boot.
`tests/host/test_dp21_user_gs_base.cpp` covers the ceiling.

**Spectre-v1 swapgs** (CVE-2019-1125): the conditional `swapgs` legs of
`isr_common` and `nt_syscall_entry` merge before an `lfence`, and
`kpti_return_to_user` starts with one, so a mispredicted leg cannot run
GS-relative loads with the wrong base (KPTI on or off). The `SYSCALL`
entries swap unconditionally and need none.

## PCID and TLB invalidation

With `CPUID.01H:ECX.PCID`, CR4.PCIDE is set on every CPU: kernel PCID 0
(every existing CR3 write stays valid), user PCID 0x800, NOFLUSH (bit 63)
on entry and exit switches. `invlpg` and a plain CR3 write reach only the
current PCID, so `arch::KptiNoteUserTlbFlush()` marks the CPU's entry area
at every user-VA `invlpg` (`address_space.cpp`, the shootdown IPI handler),
at the AP bring-up CR3 reload and at every `AddressSpaceActivate`; the next
`kpti_return_to_user` then loads the user root without NOFLUSH. Every
whole-TLB CR3 reload marks too: `ConfirmedUserTlbFlushAll`'s `ReloadCr3`
(fork's COW write-protect, the dirty-bit clear) and `smp.cpp`'s
`FlushLocalCr3Callback` and low-identity remaps; `tests/host/test_dp21_kpti_tlb.cpp`
compiles those sites from the kernel sources against a PCID-tagged TLB model,
and scans `smp.cpp` / `address_space.cpp` so every CR3 reload and `invlpg`
there (including the reloads inside `LockDownBootLowIdentityMap`, the AP
bring-up and the AP-trampoline map) is followed by the mark.
Kernel-VA `invlpg` (`paging.cpp`, which walks only the boot PML4) needs no
mark: the user PCID caches only the user half and the entry set, and
entry-set pages are never unmapped (an AP that fails bring-up has its area
quarantined, not freed). Without PCID every CR3 write flushes, so nothing
extra is needed. PCID alone is enough: user-PCID invalidation is a CR3 load
without NOFLUSH, so INVPCID is neither required nor used.

## Self-test

`KptiSelfTestOnRoot` runs at the first address-space teardown after ring-3
code has round-tripped: it walks the user root (`kpti::ValidateUserRoot`:
identical user half, empty kernel half, every trampoline leaf a supervisor
4 KiB page inside the entry set), probes that kernel `.text` and the
current kernel stack are absent and `.entry.text` present, checks the IDT's
IST assignment matches the stub (exactly 2/8/18), and reports the per-CPU
counters: `[kpti-selftest] PASS user-root-leaves=… idt=… syscall=… exc=… exit=… paranoid=… bad-iret=… pcid=…`.
A failure prints `[kpti-selftest] FAIL code=…` and fires `kBootSelftestFail`.

The bad-iret conversion has an opt-in fault injection: with
`kpti_probe=bad-iret` on the command line, the self-test PASS spawns a
no-cap native process (`kpti_bad_iret_probe.cpp`) whose return to ring 3
goes through `kpti_return_to_user` with a null SS. The `iretq` #GPs at CPL0,
`kpti_idt_entry` re-delivers it as a ring-3 #GP, `TrapDispatch`'s ring-3
leg logs `[task-kill]` and exits the task (it never re-returns the frame),
and the teardown hook prints `[kpti-selftest] bad-iret probe PASS
conversions=1`, or `[kpti-selftest] FAIL bad-iret-probe code=...` (a re-delivery
loop would never reach teardown). It is opt-in because the deliberate kill
line is a failure under the default boot verdicts.
On a `DUETOS_EXTRA_CMDLINE=kpti=on` row, `tools/test/profile-boot-smoke.sh`
requires `[kpti] active:` and, except in the bringup profile,
`[kpti-selftest] PASS`. It forbids `[kpti-selftest] FAIL` everywhere. It
does not check the bad-iret line: that probe is manual.

## Non-canonical user RSP

A ring-3 task may load any value into RSP. The return `iretq` was probed
with KPTI off (the bare `iretq` path) and RSP set to 2^47 and to
`0xdead000000000000`, through `int 0x80`, `syscall` and timer interrupts:
under KVM on an AMD Zen host the task kept running and the kernel took no
fault, so the exit path has no RSP check. Only a non-canonical RIP needs the
gate. Intel hardware was not probed.

## Known limits

- Entry-set mapping failures are graceful after boot: the trampoline range
  table (8 + 5 x 32 slots) or a table allocation running out refuses the AP
  (`KptiPrepareCpu`/`KptiAllocEntryPages` return failure) instead of
  panicking. In every build (debug included, no `DebugPanicOrWarn`) the
  refusal is one WARN plus the `kSmpApRefused` probe, and the AP stays
  offline; the BSP's entry set must map completely. A failed AP attempt's
  pages stay mapped and recorded (quarantined), so repeated AP retries can
  exhaust the table, which then refuses further APs.
- A ring-3 entry that finds no published RSP0 (a scheduler bug) panics via
  `ud2` on a dedicated kernel-only stack, not on the trampoline stack; a
  second CPU reaching it concurrently halts.

- **GAP:** no per-address-space PCID retention — every AS shares PCIDs
  0/0x800, so an AS switch flushes both. INVPCID single-address flushes are
  not used (the flush-pending mark covers it).
- **GAP:** CET supervisor shadow stacks and KPTI exclude each other in
  either boot order: `KptiInitBsp` stays off when SS is live, `CetEnable`
  refuses SS when KPTI is live.
- **What the entry set still exposes to a Meltdown reader** (the same class
  as Linux's `cpu_entry_area`): the IDT (handler addresses, so kernel-text
  KASLR offset), the GDT/TSS (trampoline and IST stack addresses), the IST
  stacks, the entry-area slots (the current task's kernel-stack top in the
  RSP0 slot, the parked user RSP, counters), `.entry.text` (stub code and
  addresses), and the KPTI flags. No runqueue, task, lock, heap or
  direct-map content is mapped.
- The kernel root's user-half PML4 entries are not NX-hardened (Linux sets
  NX on the kernel copy); SMEP already blocks kernel execution of user
  pages, and the two roots share those entries bit for bit.
- S3 resume with KPTI + PCID is not exercised by any smoke.

## Related Pages

- [W^X / NX Enforcement](WX-Enforcement.md)
- [Sandboxing](Sandboxing.md)
- [Memory Management](../kernel/Memory-Management.md)
