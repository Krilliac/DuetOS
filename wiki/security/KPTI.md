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
- `PML4[256..510]` of the user root are empty; `PML4[511]` points at one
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

`kpti_return_to_user` copies the iret frame to the trampoline stack, loads
the user root, `swapgs`, `iretq`. The 34fbca44 non-canonical-RIP gate runs
before it on every path, unchanged.

## PCID and TLB invalidation

With `CPUID.01H:ECX.PCID`, CR4.PCIDE is set on every CPU: kernel PCID 0
(every existing CR3 write stays valid), user PCID 0x800, NOFLUSH (bit 63)
on entry and exit switches. `invlpg` and a plain CR3 write reach only the
current PCID, so `arch::KptiNoteUserTlbFlush()` marks the CPU's entry area
at every user-VA `invlpg` (`address_space.cpp`, the shootdown IPI handler),
at the AP bring-up CR3 reload and at every `AddressSpaceActivate`; the next
`kpti_return_to_user` then loads the user root without NOFLUSH. Kernel-VA
`invlpg` (`paging.cpp`) needs no mark: the user PCID only ever caches the
user half and the never-removed entry set. Without PCID every CR3 write
flushes, so nothing extra is needed.

## Self-test

`KptiSelfTestOnRoot` runs at the first address-space teardown after ring-3
code has round-tripped: it walks the user root (`kpti::ValidateUserRoot`:
identical user half, empty kernel half, every trampoline leaf a supervisor
4 KiB page inside the entry set), probes that kernel `.text` and the
current kernel stack are absent and `.entry.text` present, checks the IDT's
IST assignment matches the stub (exactly 2/8/18), and reports the per-CPU
counters: `[kpti-selftest] PASS user-root-leaves=… idt=… syscall=… exc=… exit=… paranoid=… pcid=…`.
A failure prints `[kpti-selftest] FAIL code=…` and fires `kBootSelftestFail`.
`tools/test/profile-boot-smoke.sh` requires both lines on a
`DUETOS_EXTRA_CMDLINE=kpti=on` row and forbids the FAIL line everywhere.

## Known limits

- **GAP:** no per-address-space PCID retention — every AS shares PCIDs
  0/0x800, so an AS switch flushes both. INVPCID single-address flushes are
  not used (the flush-pending mark covers it).
- **GAP:** CET supervisor shadow stacks block KPTI (see Decision).
- S3 resume with KPTI + PCID is not exercised by any smoke.

## Related Pages

- [W^X / NX Enforcement](WX-Enforcement.md)
- [Sandboxing](Sandboxing.md)
- [Memory Management](../kernel/Memory-Management.md)
