# W^X / NX Enforcement

> **Audience:** Kernel hackers, security folks
>
> **Execution context:** Kernel — checked at every page-map call
>
> **Maturity:** v0 stable

## Overview

DuetOS enforces **W^X (write XOR execute)** at the page-map choke
points. `mm::MapPage` and the user mapping APIs never create a mapping
with `kPageWritable` and without `kPageNoExecute`. This eliminates the
canonical shellcode-injection substrate.

## Files

- `kernel/mm/paging.{h,cpp}` — kernel-half mappings (`mm::MapPage`)
- `kernel/mm/address_space.{h,cpp}` — user mappings
  (`AddressSpaceMapUserPage`)
- EFER.NXE is enabled in `PagingInit` so PTE bit 63
  (`kPageNoExecute`) is honoured by the CPU.

## Map-time Gate

Both `mm::MapPage` and `AddressSpaceMapUserPage` panic on
write+execute combinations. No flag lets a caller of these two functions
opt out.

Exception: software breakpoints and boot-time hot patches briefly make one
`.text` page writable through `SetPteFlags4K`, which has no W^X check.
Both do so only while a single CPU is online.

During boot, `ProtectKernelImage` splits the kernel image to 4 KiB pages:
`.text` becomes R+X, `.rodata` R+NX, `.data` and `.bss` RW+NX. It also sets
NX on the rest of the kernel page directory (heap, frame aliases, DMA
buffers).

```cpp
if (Writable(flags) && !NoExecute(flags)) {
    PANIC("mm: W^X violation: writable mapping must be NX");
}
```

## Protect-time and aliasing gates

The map-time panic is necessary but not sufficient: a guest can reach
write+execute *without* a single W+X map by (a) creating two views of
the same frames — one writable, one executable (Win32 section aliasing)
— or (b) flipping a mapped page's protection from RW to RX afterwards
via `NtProtectVirtualMemory`. Both are now closed:

- **Section views** — `Section` tracks sticky `has_writable_view` /
  `has_executable_view` flags; `SectionMap`
  (`subsystems/win32/section.cpp`) refuses an executable view of a
  section that has (or had) a writable view, and vice-versa. (SEC-004,
  CWE-693.)
- **NT protect path** — `NtProtectVirtualMemory` (`SYS_VM_PROTECT`) on a
  `VirtualAlloc` region runs the region tracker's protect core
  (`Win32VmapProtectTracked`), the same one `VirtualProtect` uses, so it
  inherits the tracker's exec/JIT policy instead of bypassing it. Outside
  tracked regions it probes every page before changing any, refuses
  `PAGE_GUARD`, ranges over 1 GiB and ranges that straddle a tracked
  region, and reports the first page's real previous protection. An
  untracked page (an `NtAllocateVirtualMemory` allocation) that is or ever
  was writable cannot become executable, directly or through a read-only
  hop: `AddressSpaceProtectUserPage` refuses it on the sticky
  ever-writable PTE bit. Proven by `tests/host/test_fuvm_nt_vm_syscalls.cpp`
  and at boot by the `[nt-vm]` invariant in `hello_winapi`. What remains
  is a policy asymmetry, not a W^X hole: `SYS_VM_ALLOCATE` and the
  untracked `SYS_VM_PROTECT` grant `PAGE_EXECUTE(_READ)` without
  `kCapJitCode` on a page that was never writable (so it can only hold
  zeros), while the tracker refuses every executable protection without it.
  A zero length is `STATUS_INVALID_PARAMETER` on both paths (an unaligned
  base with size 0 no longer re-protects the page holding it).
- **Foreign JIT regions** — `SYS_VM_PROTECT` on another process (gated on
  `kCapDebug`) reaches that process's JIT regions only if the *caller*
  also holds `kCapJitCode`; the target's `jit=1` + `kCapJitCode` say what
  the target may do to itself and never lend that authority to a
  debugger. Without it the whole call is refused, in either direction
  (RW to RX and RX to RW). `kCapDebug` alone still re-protects, decommits
  and releases a target's non-JIT regions, as it already allowed foreign
  unmap.
- **Foreign writes** — `SYS_PROCESS_VM_WRITE` (`NtWriteVirtualMemory`,
  `kCapDebug`) cannot fill an executable page of another process, so the
  "never-writable RX page without `kCapJitCode`" asymmetry above does not
  become "write code, then run it" for a debugger. `CrossAsTransfer`
  writes through `AddressSpaceWriteUserMemory`, which refuses any PTE
  without the hardware W bit unless it carries `kPageUserCow`, and the COW
  state machine never puts `kPageUserCow` on an executable PTE (fork shares
  never-writable pages read-only; a protection change to a non-writable
  value clears it, and only a writable, hence NX, request sets it). A JIT page in its RX state is refused the same way. Proven by
  `tests/host/test_clsec_vm_write_rx.cpp` (verbatim `CrossAsTransfer` and
  user-copy transaction).
- **Image code pages** — `VirtualProtect` outside a tracked region reports
  an image code page's old protection as `PAGE_EXECUTE_READ`, and refuses
  every executable new protection. A protect-patch-restore sequence on
  `.text` therefore fails on the restore (it used to "succeed" by silently
  dropping X); either way the page ends up non-executable. Re-arming X on
  an image page would be a JIT-style W→X grant and is deliberately not
  offered.
- **mprotect transitions** — `AddressSpaceProtectUserPage`
  (`mm/address_space.cpp`) refuses to add EXECUTE to a currently-writable
  user page (the W→X transition), keeping the invariant at protect time
  as well as map time. (SEC-004.)
- **ELF loader** — a `PT_LOAD` segment declaring both `PF_W` and `PF_X`
  is rejected as a load error *before* any page reaches the map-time
  gate, so a hostile image fails gracefully instead of tripping the
  panic (DoS). (SEC-006, CWE-272. The PE/DLL loaders already funnel
  through the map-time gate.) The refusal is `ElfAdmit`
  (`kernel/loader/elf_loader.cpp`): format, then W+X for the image and its
  `PT_INTERP` linker, then the layout (`PlanElfLayout`: segment span up to
  256 MiB, nothing over the stack or its guard page, entry points in user
  space, linker not over the program), then the size against the frame budget
  ([Loader](../kernel/Loader.md)), then the security guard, asked under
  the program's path instead of `(elf)`. `ElfLoadEx` runs it unless the caller did
  (`ElfLoadOptions::admitted`). Linux `execve` and native `SYS_EXECVE` do,
  before the VM transaction and the point of no return: a W+X image or one
  without a layout is `-ENOEXEC`, one above the frame budget `-ENOMEM`, a guard
  refusal `-EACCES` (native: `-1`), and the caller keeps running. Before, both tore the old image down first and the caller was
  terminated; the guard's prompt was held inside the VM transaction. The
  segment mapper keeps its own W+X check. Running out of memory during the load still ends
  the caller. Host tests: `test_elf_admission` (the answers) and
  `execve_admission_order_contract` (both paths ask before the teardown).

## kPageGlobal Refused on User Pages

`kPageGlobal` (PTE bit 8) keeps a mapping in the TLB across CR3
flushes. On a kernel page that's a perf optimisation; on a **user**
page it would be a cross-process TLB leak — every process would see
the previous user's translation in the TLB until an `invlpg` cleared
it. `AddressSpaceMapUserPage` refuses `kPageGlobal` outright.

## Live Probes

On bare metal every boot spawns two ring-3 probes from
[`ring3_smoke.cpp`](../../kernel/proc/ring3_smoke.cpp): one writes to its
own R-X code page, the other jumps into its NX stack page. Each must end
in a task kill, not a kernel panic. A boot under a hypervisor (QEMU, CI)
skips both.

The kernel-side attacks are opt-in. The attack simulation clears CR0.WP,
hands the NXE detector a value with EFER.NXE clear, patches `.text` and
flips a `.rodata` PTE to W+X, and checks that the runtime checker
notices. See [Attack Simulation](Attack-Simulation.md).

## Related Defences

| Defence | Status | Where |
|---------|--------|-------|
| W^X | On, enforced at map | `mm::MapPage`, `AddressSpaceMapUserPage` |
| NX | On (EFER.NXE) | `PagingInit` |
| SMEP | On | CR4 setup |
| SMAP | On | CR4 setup; `stac/clac` around copy_to_user |
| KASLR | Partial | 2 MiB physical slide applied only on the direct UEFI `BOOTX64.EFI` handoff (`boot_bringup.cpp` `KaslrSetAppliedSlide`); the supported GRUB/Multiboot2 ISO boots with slide 0 (`KaslrInit` computes a candidate that is not applied) |
| ASLR | On (per-process) | `AddressSpace` image-load offset |
| Stack canary | On | Compiler-emitted; `__stack_chk_fail` panic |
| Retpoline | On | `-mretpoline` (`cmake/toolchains/x86_64-kernel.cmake`) |
| CFI (CET-IBT / KCFI) | Off | `-fcf-protection=none`; CET groundwork only, see Roadmap 'Intel CET enable' |
| KPTI | On when Meltdown-affected | `kpti=auto` (default) enables it iff `arch::CpuMeltdownAffected` (AMD/Hygon never affected, other vendors unless `ARCH_CAPABILITIES.RDCL_NO`); `kpti=on` / `kpti=off` override. See [KPTI](KPTI.md). |

## Known Limits / GAPs

- **KPTI** maps `.entry.text` RO+X and `.kpti_entry_data` RW+NX into
  every user root with 4 KiB PTEs, independent of the kernel image's own
  mappings. See [KPTI](KPTI.md).
- **CFI is off.** The kernel compiles with `-fcf-protection=none`: no
  `endbr64` landing pads, no shadow stack, no compiler KCFI. `CetProbe` /
  `CetEnable` and `#CP` decoding in `arch/x86_64/cet.{h,cpp}` are
  groundwork. See [Roadmap -> Intel CET enable](../reference/Roadmap.md#intel-cet-enable).
- **KASLR covers only the UEFI direct-loader path.** The kernel image is
  slid only when the experimental `BOOTX64.EFI` loader hands off with
  `kDuetosUefiBootMagic`. The supported GRUB/Multiboot2 ISO boots with
  `KaslrGetKernelSlide() == 0`; the per-boot pointer-obfuscation mask is
  live on both paths. See [Roadmap -> KASLR on the supported GRUB/Multiboot2 boot path](../reference/Roadmap.md#kaslr-on-the-supported-grubmultiboot2-boot-path).

## Related Pages

- [Sandboxing](Sandboxing.md)
- [Memory Management](../kernel/Memory-Management.md)
- [Attack Simulation](Attack-Simulation.md)
- [Capabilities](Capabilities.md)
