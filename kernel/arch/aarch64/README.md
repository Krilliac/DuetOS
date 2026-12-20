# DuetOS aarch64 port: QEMU `virt` kernel tier

Build and boot:

```sh
cmake --preset aarch64-debug && cmake --build --preset aarch64-debug
qemu-system-aarch64 -M virt -cpu cortex-a72 -smp 4 -m 512M -nographic \
    -kernel build/aarch64-debug/kernel/duetos-kernel-aarch64.img
tools/test/qemu-aarch64-smoke.sh      # build + boot + grep the markers
```

The smoke script also attaches a virtio-blk disk (sector 0 carries a known
pattern), a virtio-net device with a fixed MAC on `-netdev user`, and a
modern `virtio-rng-pci` behind the PCIe ECAM host bridge, and runs with
`-smp 4`. After the main boot it does a second short boot with
`-append duetos.panic_test` and checks the stop-the-world panic lines.
Configurations exercised: default (GICv2, EL1 entry),
`DUETOS_MACHINE=virt,gic-version=3`, `DUETOS_MACHINE=virt,virtualization=on`
(EL2 entry, secondaries also start at EL2). `DUETOS_VIRTIO_MODERN=1`
switches the virtio-mmio transports from legacy (v1) to modern (v2).
Each boot prints one verdict line (`main run PASS|FAIL: <reasons>`,
`panic run PASS|FAIL: <reasons>`); any missing marker, `[panic]` line in
the main boot, `FAIL` line, QEMU timeout or success line in the panic
boot fails the run. CI runs all of these plus the release image in the
`build-aarch64` job of `.github/workflows/build.yml`.

Toolchain: clang + lld (`cmake/toolchains/aarch64-kernel.cmake`,
`--target=aarch64-none-elf -mgeneral-regs-only`, freestanding). The output
`.img` is a flat binary that starts with a Linux arm64 Image header, so QEMU
loads it 2 MiB-aligned (0x40200000) and passes the DTB in x0. The `.elf` has
the symbols for gdb and objdump.

## Layout

| Path | Role |
|---|---|
| `boot.S` | Image header, EL3/EL2 to EL1 drop, early identity + higher-half tables (1G/2M blocks), MMU on, jump high |
| `exceptions.S` | VBAR_EL1 vector table and the 288-byte trap frame (shared with the contract layer) |
| `context_switch.S` | `AArch64ContextSwitch`: x19-x30 + SP (the scheduler's switch) |
| `linker.ld` | Linked at VA 0xFFFFFF8000000000 (TTBR1 L0[511]), loaded at PA 0x40200000 |
| `hw/console.*` | PL011 console, SMP-safe (recursive per-CPU ticket lock); implements the arch-neutral serial API |
| `hw/fdt.*` | Bounds-checked DTB parser: memory, reserved ranges, UART, GIC (+ v2m frame, ITS frame + phandle), timer, PSCI, `/cpus`, `virtio,mmio`, `pci-host-ecam-generic` (+ `interrupt-map`, first `msi-map` entry), `/chosen/bootargs` |
| `hw/pmm.*` | Per-region bitmap frame allocator over every DTB range; implements the `mm::AllocateFrame` family |
| `hw/mmu.*`, `hw/mmu_switch.S` | Final 4K W^X tables, direct map at 0xFFFF000000000000 (kernel text/rodata alias RO+XN), TTBR0 walks for EL0 |
| `hw/spinlock.h` | Ticket `SpinLock`, `IrqSpinLock` (IRQ mask save/restore through `hw.h`: ICC_PMR_EL1 on GICv3, DAIF on GICv2), `IrqSpinGuard` |
| `hw/kheap.*` | Size-class slab heap (16..2048 B, one lock per class) + large blocks over the PMM; implements `mm::KMalloc` / `mm::KFree` |
| `hw/kstack.*` | Kernel stacks in a vmalloc window: 16 KiB stack over a 16 KiB unmapped guard per 32 KiB slot |
| `hw/percpu.*` | `CpuLocal` per CPU, reached through TPIDR_EL1 |
| `hw/sched.*`, `hw/sched_entry.S` | Preemptive round-robin scheduler, per-CPU run queues, idle-time work stealing, sleep/yield/block(+timeout)/wake/join |
| `hw/fpsimd.*` | Lazy FP/SIMD for EL0: CPACR trap on first use, Q0-Q31/FPCR/FPSR saved at switch-out |
| `hw/smp.*`, `hw/secondary.S` | PSCI CPU_ON bring-up, secondary entry (EL drop, MMU on, per-CPU GIC/timer), reschedule SGI |
| `hw/user.*`, `hw/user_entry.S`, `hw/user/*.S` | EL0 processes: per-process TTBR0, ASID generations with rollover, ELF64 loader, up to 8 threads per process (own kernel stack + trap frame each), fork (eager copy) / execve / wait4, per-process fd table, SVC syscalls, fault kill; embedded asm test programs |
| `hw/vfs.*` | Minimal VFS for EL0 fds: an 8-node ramfs (`/etc/motd` read-only, files created with `O_CREAT`), the console, 64 refcounted open-file descriptions shared by `dup` / fork / exec |
| `hw/user/lib/ulib.h` | Shared freestanding EL0 support (syscall stubs, string and line-output helpers) |
| `hw/user/init/`, `hw/user/proctest/` | Freestanding C `/init`, `/bin/proctest` and `/bin/child` (own linker script, `duetos_el0_program()` targets), embedded into the kernel with `.incbin` |
| `hw/virtio.*` | virtio-mmio (legacy + modern): IRQ-driven virtio-blk read/write (up to 8 sectors per request, 10 requests in flight), virtio-net RX/TX with ARP, DHCP (IPv4/UDP) and ICMP echo |
| `hw/pci.*` | PCIe ECAM enumeration of bus 0; modern virtio-pci capability walk, BAR assignment, common-config access; virtio-rng virtqueue with MSI-X (GICv3 ITS LPI or GICv2m SPI) or INTx (DTB interrupt-map) completions |
| `hw/gic.*` | GICv2 (native MMIO) and GICv3 (through `GicV3State`), per-CPU interface/redistributor, SGIs, NMI-priority sources, LPI handler slots |
| `hw/its.*` | GICv3 ITS: LPI configuration + per-CPU pending tables, device / collection tables, command queue, MAPC per CPU; `ItsMapMsi` = MAPD + MAPTI + INV + SYNC |
| `hw/nmi.*` | Pseudo-NMI self-test (SGI 3 at priority 0x20 delivered inside an `IrqSpinLock` section) |
| `hw/timer.*` | EL1 virtual generic timer at 100 Hz on every CPU; implements `time::TickCount`, `arch::TimerTicks` |
| `hw/psci.*` | SMCCC/PSCI over hvc or smc (conduit from the DTB): VERSION, CPU_ON, SYSTEM_OFF |
| `hw/traps.*` | C exception handlers: ESR/FAR/ELR decode, IRQ-exit preemption, self-test (brk, unmapped load, RO store) |
| `hw/panic.*` | `core::Panic`: first CPU wins, SGI 2 stops the others, optional PSCI SYSTEM_OFF |
| `hw/klog.cpp`, `hw/runtime.*` | The klog emit backend, mem* functions, stack canary, init_array |
| `cache.h` | D-cache maintenance by line size (CTR_EL0); used by `mm/dma.cpp`, SMP and virtio |
| `gicv3, mmu_arm64, timer_arm64, pl011_uart, psci_virt, exc_dispatch` | Portable contract TUs, also built into x86_64 and the host tests |
| `tools/switch-arch-seams.py` | Mechanical switch of arch-neutral x86 call sites to the arch seams (dry run by default) |

New hardware-layer TUs go in `hw/`. `kernel/CMakeLists.txt` excludes all
aarch64 `.S` files and `arch/aarch64/hw/` from the x86_64 source glob; the
top-level `.S` files are still assembled there by `duetos-aarch64-asm-verify`.
That target only assembles, so it cannot tell a linked file from a dead one:
every top-level `*.S` here must also be in `DUETOS_AARCH64_HW_SOURCES`
(`kernel/arch/aarch64/CMakeLists.txt`), which
`tools/test/test-aarch64-asm-wired.sh` enforces.

## Boot order (hw/main.cpp)

Console, per-CPU slot 0, contract self-tests, DTB, final MMU tables, PMM
(+ self-test), trap self-check (includes a store to the RO text alias),
PSCI, GIC, timer, IRQs on, spinlock and heap self-tests, 50 ticks, TTBR0
walks on, scheduler (boot context becomes thread `main`), SMP bring-up
(with `duetos.panic_test`: a thread on CPU 2 panics here), self-tests
(scheduler, guard-page overflow, SMP, work stealing, per-class heap locks,
EL0, lazy FP, ELF `/init`, ASID rollover, `/bin/proctest` threads +
fork/exec/wait, pseudo-NMI), GICv3 ITS bring-up, virtio-mmio probe, PCIe
probe, PSCI SYSTEM_OFF.

## Design notes

- **Locking.** Every shared structure is guarded by an `IrqSpinLock`
  (IRQs masked on the local CPU, then a ticket lock). Lock order: a CPU's
  `rq_lock` before the heap / PMM / GIC-config locks; a CPU never holds two
  `rq_lock`s. The console lock is recursive per CPU and is bypassed after a
  panic.
- **Scheduler.** A thread starts on the CPU chosen at creation; an idle
  CPU steals the first migratable ready thread from a busy queue (one
  lock at a time, `Thread::cpu` updated atomically; Wake/Join re-check the
  home CPU after locking it). The switching CPU holds its `rq_lock` from picking the
  next thread until that thread runs `FinishSwitch`, so a remote waker
  always sees a fully switched-out thread. Preemption: the timer tick
  marks `need_resched` when the 2-tick slice expires and the run queue is
  not empty; every IRQ exit (EL1 and EL0) is a preemption point. Remote
  wakeups send SGI 1.
- **FP/SIMD.** Lazy, EL0 only (the kernel is `-mgeneral-regs-only`).
  FPEN = 0 by default; the first EL0 FP access traps (EC 0x07), allocates
  the thread's 528-byte state, enables FP and restores it. Switch-out
  saves live state and disables FP again.
- **EL0.** TTBR0 = root | ASID << 48 (8-bit ASIDs, Linux-style generation
  allocator: rollover bumps the generation, keeps the running ASIDs
  reserved and flushes each CPU's TLB once). User pages are nG and PXN;
  ELF PT_LOAD segments must be W^X. Syscalls: `x8` = number (0 write,
  1 yield, 2 exit, 3 getpid, 4 open, 5 read, 6 close, 7 mmap, 8 brk,
  9 nanosleep, 10 exit_group, 11 clock_gettime, 12 dup, 13 fork,
  14 execve, 15 wait4, 16 thread_create, 17 thread_join, 18 gettid,
  19 getcpu, 20 getppid), args in `x0..x5`, user pointers checked page
  by page.
- **Processes and threads.** A `Process` owns the address space, the fd
  table (16 slots over `hw/vfs` open-file descriptions) and up to 8
  `UThread`s, each a scheduler `Thread` with its own kernel stack and trap
  frame. `exit` ends the calling thread; `exit_group` and fatal faults set
  a group-exit flag that every thread checks at syscall exit, IRQ return
  to EL0 and first entry. A thread leaving (`ExitThread`) switches its
  CPU to the kernel TTBR0 (empty root, ASID 0) + ISB before it publishes
  the drop of the live-thread count, with IRQs masked until its last
  switch-out, so whoever then frees the tables (execve, the reaper) knows
  that CPU no longer walks them. fork copies every user page eagerly
  (4-level walk, descriptor bits kept) and the FP state, opening an
  interrupt window every 16 pages (restarting on a fresh root if a
  sibling's mmap/brk changed the mappings meanwhile, the last of 4
  attempts without windows); execve (-EBUSY while another thread is
  live) waits until exited siblings are off their CPUs, builds the new
  address space first and swaps it in only on success (new TTBR0, then
  TLBI ASIDE1IS of the old ASID, then the old frames are freed). wait4
  returns Linux-encoded status (code << 8, 9 for a killed child); the
  reaper joins the threads, reparents nothing (children are reaped with
  the parent) and releases fds and frames.
- **IRQ masking and pseudo-NMI (GICv3).** IRQs are masked by writing
  ICC_PMR_EL1 = 0x80 with PSTATE.I clear (unmasked: 0xF0); the saved
  flags word carries DAIF plus the previous PMR. Normal sources run at
  priority 0xA0, the NMI class (SGI 2 panic stop, SGI 3 test) at 0x20, so
  it is delivered inside masked sections. IRQ handler bodies, IRQ-exit
  preemption and syscalls run with the PMR masked and PSTATE.I clear, so
  an NMI can nest there; an NMI taken from a masked context returns
  without preemption. A secondary CPU switches to PMR masking as soon as
  its CPU interface is up, so it never spins on a lock with PSTATE.I set.
  GICv2 keeps PSTATE.I masking and runs SGIs 2/3 at the normal priority.
- **ITS.** QEMU `virt` maps PCI requester IDs 1:1 onto ITS DeviceIDs
  (`msi-map`). The kernel maps one collection per online CPU (MAPC +
  SYNC) and gives each MSI the next LPI from 8192 on the chosen CPU's
  collection; the MSI-X table entry gets GITS_TRANSLATER as address and
  the EventID as data. Tables are flat (one 4 KiB page each), cleaned to
  PoC after every CPU write.
- **Stacks.** 16 KiB per thread in the kstack window (0xFFFFFF0000000000),
  each over a 16 KiB unmapped guard. The EL1 sync entry checks the
  interrupted SP; a fault in a guard switches to the CPU's overflow stack
  and kills the thread. The canary check stays as a second line.
- **Interrupt routing.** SPIs are steered with GICD_ITARGETSR (v2) or
  GICD_IROUTER (v3): virtio-blk to the last CPU, virtio-net to the one
  before it.
- **Panic.** The first CPU to panic owns the console, sends SGI 2 (NMI
  class on GICv3) to every other online CPU (each parks with DAIF
  masked), waits up to 200 ms and reports how many stopped.

## Arch-neutral wiring

The aarch64 target takes an explicit list, `DUETOS_AARCH64_NEUTRAL_SOURCES`:
debug/probes, time/timezone, util/{adler32, base64, crc32, datetime,
deflate, gzip, soft_float, unicode} and 18 crypto/ TUs. At boot,
`NeutralCodeKnownAnswers()` checks SHA-256("abc") and the CRC-32 check value.

Why most arch-neutral TUs do not build yet (survey of 2026-12-09: 627 of
793 compile, 160 link-closed):

- **x86 inline helpers** from `arch/x86_64/cpu.h` / `timer.h` (`"a"`
  constraints, `rdtsc`, `pushfq`). `tools/switch-arch-seams.py --dry-run`
  reports what it would switch to `arch/arch_cpu.h` / `arch/arch_serial.h`
  and what still needs a seam (`--propose` prints the header code:
  `arch::TimerTicks`, `TrapUnreachable` for `DEBUG_UNREACHABLE`,
  `InterruptsSave`, `IdleForever`). It is meant to run once at a quiet
  checkpoint, followed by clang-format and both builds.
- **Generated headers that the aarch64 target does not produce** (Rust
  parsers `*_rust.h`, `generated_*_dll.h`, the service-package data,
  `duetos_tls.h`).
- **x86-only instructions** in drivers, diag and shell (port I/O, MSRs,
  cpuid).

Not ported on purpose. Each of these has an aarch64 replacement in `hw/`:
core/panic.cpp (GDT, LBR, NMI watchdog, minidump), log/klog.cpp (HPET/RTC
timestamps), mm/frame_allocator.cpp (Multiboot2, ACPI), mm/kheap.cpp
(replaced by hw/kheap.cpp for `KMalloc`/`KFree`), util/string.cpp (ERMS asm),
security/stack_canary.cpp (cpuid, rdrand).

## Known gaps

- Work stealing only from the idle loop (no periodic push balancing);
  only threads marked migratable move.
- The heap has per-class locks, not per-CPU magazines.
- EL0: no signals; fork copies eagerly (no copy-on-write); execve only
  loads the images embedded in the kernel (`/init`, `/bin/proctest`,
  `/bin/child`); children are not reparented to `/init`, they are reaped
  with their parent; at most 8 threads and 16 fds per process; the VFS is
  an 8-node in-memory ramfs (4 KiB per file, no directories) until the
  arch-neutral `fs/` builds for aarch64; kernel FP/SIMD is not supported;
  no EL0 TLS (TPIDR_EL0 is not part of the per-thread context, see
  Roadmap) and no SVE/SME state handling.
- Pseudo-NMI: only SGIs 2 and 3 are NMI class (no PMU / watchdog NMI
  source yet). On GICv2 a CPU spinning with IRQs masked still cannot take
  the panic stop SGI; the panic reports it as not answering.
- ITS: flat one-page device table (DeviceIDs < 512 with 8-byte entries,
  and below 2^GITS_TYPER.Devbits) and one-page ITTs (up to 256 events);
  collections exist only for the CPUs online at ItsInit (no CPU comes
  online later today; ItsMapMsi refuses a CPU without one); LPIs are never unmapped (no
  DISCARD / MAPD V=0), at most 64 LPIs have handler slots; no GICv4
  vLPIs; a command error marks the ITS down (no GITS_CWRITER.Retry).
- virtio: net sends one TX frame at a time and has no socket layer (the
  ARP / DHCP / ICMP exchanges run in the probe); virtio-pci drives only
  virtio-rng, one request in flight; bus 0 only.
- Canary entropy is CNTPCT, mixed with RNDR when FEAT_RNG is present.

## Next steps

1. Run `tools/switch-arch-seams.py --apply` at a quiet checkpoint, add the
   proposed `arch_timer.h` / `arch_cpu.h` seams, then grow
   `DUETOS_AARCH64_NEUTRAL_SOURCES` (sync, log, time, then sched/mm
   against the hw/ backends). Evaluated 2026-12-10 on a copy of HEAD: the
   x86_64-debug build, the bringup-4cpu smoke row, the host tests that
   compile rewritten code and the fuzz harnesses stay green, but six
   structural contract tests in `tools/test/` pin the old tokens
   (`arch::Cli()`, `arch::ReadRflags`) and must be updated in the same
   change: test-tlb-shootdown, test-user-tlb-reclaim,
   test-cancellable-wait, test-service-process-endpoint-teardown,
   test-virtio-net-restart and test-service-runtime-reaper.
2. EL0: copy-on-write fork (read-only user PTEs in both address spaces,
   a permission-fault path that copies the frame and a per-frame
   refcount in the PMM), reparenting to `/init`, signals, and fds backed
   by the arch-neutral VFS once `fs/` builds for aarch64 (seam step 1);
   exec from that VFS instead of the embedded image table.
3. ITS: two-level device tables (GITS_BASER.Indirect) for large DeviceID
   spaces, LPI teardown (DISCARD, MAPD V=0, ITT free), and MSI-X for
   virtio-blk / net over PCI; bridges / buses > 0.
4. Pseudo-NMI: a PMU-overflow or watchdog NMI source (a hard-lockup
   detector), and backtraces from the NMI-stopped CPUs at panic.
