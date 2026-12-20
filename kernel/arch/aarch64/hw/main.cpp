#include "arch/aarch64/cache.h"
#include "arch/aarch64/exc_dispatch.h"
#include "arch/aarch64/hw/console.h"
#include "arch/aarch64/hw/fdt.h"
#include "arch/aarch64/hw/fpsimd.h"
#include "arch/aarch64/hw/gic.h"
#include "arch/aarch64/hw/hw.h"
#include "arch/aarch64/hw/kheap.h"
#include "arch/aarch64/hw/mmu.h"
#include "arch/aarch64/hw/its.h"
#include "arch/aarch64/hw/nmi.h"
#include "arch/aarch64/hw/panic.h"
#include "arch/aarch64/hw/pci.h"
#include "arch/aarch64/hw/percpu.h"
#include "arch/aarch64/hw/pmm.h"
#include "arch/aarch64/hw/psci.h"
#include "arch/aarch64/hw/runtime.h"
#include "arch/aarch64/hw/sched.h"
#include "arch/aarch64/hw/smp.h"
#include "arch/aarch64/hw/timer.h"
#include "arch/aarch64/hw/traps.h"
#include "arch/aarch64/hw/user.h"
#include "arch/aarch64/hw/virtio.h"
#include "arch/aarch64/pl011_uart.h"
#include "arch/aarch64/timer_arm64.h"
#include "arch/arch_serial.h"
#include "core/panic.h"
#include "crypto/sha256.h"
#include "mm/frame_allocator.h"
#include "time/tick.h"
#include "util/build_config.h"
#include "util/crc32.h"

/*
 * DuetOS - AArch64 kernel main (QEMU `virt` kernel tier).
 *
 * Called once by boot.S on the primary CPU, at EL1, MMU on (early
 * tables), running at the linked high VA, .bss zeroed, IRQs masked.
 * Brings up, in order: console, per-CPU slot 0, DTB, final 4 KiB W^X
 * tables (identity dropped), PMM (+ self-test), exception self-check,
 * PSCI, GIC, generic timer, spinlock/heap self-tests, the scheduler (this
 * context becomes thread "main" on CPU 0), the secondary CPUs (PSCI
 * CPU_ON), scheduler/SMP/EL0 self-tests and virtio-mmio devices; prints
 * the smoke markers the QEMU harness (tools/test/qemu-aarch64-smoke.sh)
 * greps for, and powers off through PSCI SYSTEM_OFF.
 */

extern "C"
{
    extern char _kernel_start[];
    extern char _kernel_end[];

    [[noreturn]] void KernelMainAArch64(duetos::u64 dtb_pa, duetos::u64 entry_el, duetos::u64 kernel_pa);
}

namespace duetos::arch::aarch64::hw
{

namespace
{

constexpr u32 kTickHz = static_cast<u32>(time::kTickHz); // time::TickCount() rate
constexpr u64 kSmokeTicks = 50;                          // 0.5 s of ticks, reported every 10
constexpr u64 kTickTimeoutSeconds = 5;                   // no tick in this long == failure

void Line(const char* a, u64 hex_value)
{
    ConsoleWrite(a);
    ConsoleWriteHex(hex_value);
    ConsoleWrite("\n");
}

void ReportEl(u64 entry_el)
{
    const u64 now = CurrentEl();
    ConsoleWrite("[boot] entered at EL");
    ConsoleWriteDec(entry_el);
    if (entry_el > 1)
    {
        ConsoleWrite(", dropped to EL");
        ConsoleWriteDec(now);
        ConsoleWrite(entry_el == 3 ? " (SCR_EL3/HCR_EL2 configured)\n"
                                   : " (HCR_EL2.RW, CNTHCTL_EL2, CPTR_EL2 configured)\n");
    }
    else
    {
        ConsoleWrite(", already EL1 (no drop needed)\n");
    }
    if (now != 1)
    {
        core::PanicWithValue("boot/aarch64", "not running at EL1 after the boot.S drop", now);
    }
    Line("[boot] MIDR_EL1=", DUETOS_A64_READ_SYSREG(midr_el1));
    Line("[boot] MPIDR_EL1=", DUETOS_A64_READ_SYSREG(mpidr_el1));
}

u64 LocateDtb(u64 dtb_pa)
{
    if (FdtProbe(dtb_pa))
    {
        ConsoleWrite("[dtb] blob from x0 (Linux Image protocol) at ");
        ConsoleWriteHex(dtb_pa);
        ConsoleWrite("\n");
        return dtb_pa;
    }
    if (FdtProbe(kQemuVirtRamBase))
    {
        ConsoleWrite("[dtb] x0 empty; using the bare-metal blob at RAM base ");
        ConsoleWriteHex(kQemuVirtRamBase);
        ConsoleWrite("\n");
        return kQemuVirtRamBase;
    }
    core::PanicWithValue("boot/aarch64", "no flattened device tree (x0 and RAM base both lack FDT magic)", dtb_pa);
}

void ReportPlatform(const PlatformInfo& info)
{
    ConsoleWrite("[dtb] model: ");
    ConsoleWrite(info.model[0] != '\0' ? info.model : "(none)");
    ConsoleWrite("\n");
    u64 total = 0;
    for (u32 i = 0; i < info.mem_count; ++i)
    {
        ConsoleWrite("[dtb] memory: base=");
        ConsoleWriteHex(info.mem[i].base);
        ConsoleWrite(" size=");
        ConsoleWriteHex(info.mem[i].size);
        ConsoleWrite("\n");
        total += info.mem[i].size;
    }
    ConsoleWrite("[dtb] memory size: ");
    ConsoleWriteDec(total >> 20);
    ConsoleWrite(" MiB in ");
    ConsoleWriteDec(info.mem_count);
    ConsoleWrite(" range(s); reserved ranges: ");
    ConsoleWriteDec(info.reserved_count);
    ConsoleWrite(info.reserved_overflow ? " (TABLE FULL, some dropped; boot will stop in PmmInit)\n" : "\n");
    ConsoleWrite("[dtb] gic: ");
    ConsoleWrite(info.gic_version == GicVersion::kV3 ? "v3" : (info.gic_version == GicVersion::kV2 ? "v2" : "none"));
    ConsoleWrite(" dist=");
    ConsoleWriteHex(info.gicd_pa);
    ConsoleWrite(info.gic_version == GicVersion::kV3 ? " redist=" : " cpuif=");
    ConsoleWriteHex(info.gic_cpu_pa);
    ConsoleWrite("\n[dtb] timer: phys intid=");
    ConsoleWriteDec(info.timer_phys_intid);
    ConsoleWrite(" virt intid=");
    ConsoleWriteDec(info.timer_virt_intid);
    ConsoleWrite(info.timer_found ? "\n" : " (defaults; no timer node)\n");
    ConsoleWrite("[dtb] cpus: ");
    ConsoleWriteDec(info.cpu_count);
    ConsoleWrite(info.cpus_all_psci ? " (enable-method psci)" : " (not all psci)");
    ConsoleWrite(", virtio-mmio transports: ");
    ConsoleWriteDec(info.virtio_count);
    ConsoleWrite("\n");
    ConsoleWrite("[dtb] psci: ");
    ConsoleWrite(info.psci_found ? (info.psci_use_hvc ? "hvc" : "smc") : "absent");
    ConsoleWrite("\n[dtb] pcie: ");
    ConsoleWrite(info.pci_found ? "pci-host-ecam-generic ECAM=" : "none");
    if (info.pci_found)
    {
        ConsoleWriteHex(info.pci_ecam_pa);
    }
    ConsoleWrite("; bootargs: \"");
    ConsoleWrite(info.bootargs);
    ConsoleWrite("\"\n");
}

void FrameAllocatorSmoke()
{
    const PmmStats st = PmmGetStats();
    ConsoleWrite("[pmm] regions=");
    ConsoleWriteDec(st.region_count);
    ConsoleWrite(" span ");
    ConsoleWriteHex(st.lowest_pa);
    ConsoleWrite("..");
    ConsoleWriteHex(st.highest_pa_end);
    ConsoleWrite(" frames: ram=");
    ConsoleWriteDec(st.ram_frames);
    ConsoleWrite(" free=");
    ConsoleWriteDec(st.free_frames);
    ConsoleWrite(" reserved=");
    ConsoleWriteDec(st.reserved_frames);
    ConsoleWrite(" (");
    ConsoleWriteDec(st.reserved_ranges);
    ConsoleWrite(" ranges) bitmap=");
    ConsoleWriteHex(st.bitmap_pa);
    ConsoleWrite("+");
    ConsoleWriteDec(st.bitmap_bytes);
    ConsoleWrite(" bytes\n");

    mm::PhysAddr pages[4] = {};
    for (auto& p : pages)
    {
        auto r = mm::AllocateFrame();
        if (!r.has_value())
        {
            core::Panic("mm/pmm-a64", "smoke: AllocateFrame failed on a fresh allocator");
        }
        p = r.value();
        auto* v = static_cast<volatile u64*>(PhysToVirt(p));
        v[0] = p ^ 0xA5A5A5A5A5A5A5A5ULL;
        v[511] = ~p;
    }
    for (const auto p : pages)
    {
        auto* v = static_cast<volatile u64*>(PhysToVirt(p));
        if (v[0] != (p ^ 0xA5A5A5A5A5A5A5A5ULL) || v[511] != ~p)
        {
            core::PanicWithValue("mm/pmm-a64", "smoke: page pattern did not read back", p);
        }
    }
    ConsoleWrite("[pmm] handed out pages: ");
    for (u32 i = 0; i < 4; ++i)
    {
        ConsoleWriteHex(pages[i]);
        ConsoleWrite(i == 3 ? "\n" : " ");
    }
    auto run = mm::AllocateContiguousFrames(16);
    if (!run.has_value())
    {
        core::Panic("mm/pmm-a64", "smoke: 16-frame contiguous run failed");
    }
    ConsoleWrite("[pmm] contiguous 16-frame run at ");
    ConsoleWriteHex(run.value());
    ConsoleWrite("\n");

    // Exercise the DMA cache-maintenance helpers on a real normal-memory
    // mapping: clean after CPU writes, invalidate before CPU reads. QEMU TCG
    // does not model caches, so this proves the instructions are legal at
    // EL1 on this mapping and the data survives, not device coherence.
    auto* buf = static_cast<volatile u8*>(PhysToVirt(run.value()));
    for (u32 i = 0; i < 4096; ++i)
    {
        buf[i] = static_cast<u8>(i * 7u);
    }
    DcacheCleanRange(buf + 3, 4000);
    DcacheInvalidateRange(buf + 5, 3000);
    DcacheCleanInvalidateRange(buf, 4096);
    for (u32 i = 0; i < 4096; ++i)
    {
        if (buf[i] != static_cast<u8>(i * 7u))
        {
            core::PanicWithValue("mm/dma-a64", "cache maintenance corrupted data at offset", i);
        }
    }
    ConsoleWrite("[dma] dcache line=");
    ConsoleWriteDec(DcacheMinLineSize());
    ConsoleWrite(" bytes; DC CVAC/IVAC/CIVAC + DSB SY over a 16 KiB run: data intact\n");

    mm::FreeContiguousFrames(run.value(), 16);
    for (const auto p : pages)
    {
        mm::FreeFrame(p);
    }
    if (mm::FreeFramesCount() != st.free_frames)
    {
        core::PanicWithValue("mm/pmm-a64", "smoke: free count did not return to baseline", mm::FreeFramesCount());
    }
    ConsoleWrite("[pmm] freed 20 frames; free count back to ");
    ConsoleWriteDec(mm::FreeFramesCount());
    ConsoleWrite("\n");
}

// Arch-neutral kernel code (crypto/, util/) executing on AArch64: fixed
// known answers, so a codegen or endianness slip shows up as a panic.
void NeutralCodeKnownAnswers()
{
    static constexpr u8 kAbc[3] = {'a', 'b', 'c'};
    static constexpr u8 kSha256Abc[crypto::kSha256DigestBytes] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad};
    u8 digest[crypto::kSha256DigestBytes] = {};
    crypto::Sha256Hash(kAbc, sizeof(kAbc), digest);
    for (u32 i = 0; i < crypto::kSha256DigestBytes; ++i)
    {
        if (digest[i] != kSha256Abc[i])
        {
            core::PanicWithValue("arch/aarch64/neutral", "SHA-256(\"abc\") known answer mismatch at byte", i);
        }
    }
    static constexpr u8 kCheck[9] = {'1', '2', '3', '4', '5', '6', '7', '8', '9'};
    const u32 crc = util::Crc32(kCheck, sizeof(kCheck));
    if (crc != 0xCBF43926u)
    {
        core::PanicWithValue("arch/aarch64/neutral", "CRC-32(\"123456789\") known answer mismatch", crc);
    }
    ConsoleWrite("[neutral] arch-neutral crypto/util on aarch64: SHA-256(abc) and CRC-32 check value OK\n");
}

bool BootargsHas(const char* args, const char* word)
{
    for (const char* p = args; *p != '\0'; ++p)
    {
        if (p != args && p[-1] != ' ')
        {
            continue;
        }
        u32 i = 0;
        while (word[i] != '\0' && p[i] == word[i])
        {
            ++i;
        }
        if (word[i] == '\0' && (p[i] == '\0' || p[i] == ' '))
        {
            return true;
        }
    }
    return false;
}

// duetos.panic_test: a thread on CPU 2 (or the last CPU) panics while the
// others are up; the panic path must stop them all and power off.
void PanicTestMain(void* /*arg*/)
{
    {
        arch::SerialLineGuard line;
        ConsoleWrite("[panic-test] duetos.panic_test: panicking on CPU ");
        ConsoleWriteDec(ThisCpu()->index);
        ConsoleWrite(" with ");
        ConsoleWriteDec(CpuCountOnline() - 1);
        ConsoleWrite(" other CPU(s) online\n");
    }
    core::Panic("panic-test", "deliberate panic (duetos.panic_test)");
}

[[noreturn]] void Finish(bool pass)
{
    ConsoleWrite(pass ? "DUETOS-AARCH64-SMOKE: PASS\n" : "DUETOS-AARCH64-SMOKE: FAIL\n");
    if (PsciAvailable())
    {
        ConsoleWrite("[boot] PSCI SYSTEM_OFF\n");
        PsciSystemOff();
        ConsoleWrite("[boot] SYSTEM_OFF returned; halting\n");
    }
    Halt();
}

} // namespace

} // namespace duetos::arch::aarch64::hw

extern "C" [[noreturn]] __attribute__((no_stack_protector)) void KernelMainAArch64(duetos::u64 dtb_pa,
                                                                                   duetos::u64 entry_el,
                                                                                   duetos::u64 kernel_pa)
{
    using namespace duetos;
    using namespace duetos::arch::aarch64;
    using namespace duetos::arch::aarch64::hw;

    RandomizeStackCanary();
    SetKernelPhysBase(kernel_pa);
    (void)ConsoleInit(kQemuVirtPl011Base);

    ConsoleWrite("\n");
    ConsoleWrite("DuetOS aarch64 kernel - QEMU virt bring-up tier\n");
    ConsoleWrite("[boot] build ");
    ConsoleWrite(core::BuildGitHash());
    ConsoleWrite(" (");
    ConsoleWrite(core::BuildFlavorName());
    ConsoleWrite(")\n");
    RunInitArray();
    PerCpuInitBoot(); // TPIDR_EL1 -> CpuLocal[0] before anything that asks ThisCpu()

    ReportEl(entry_el);

    // The portable contract layer (gicv3/mmu_arm64/timer_arm64 and
    // pl011_uart/psci_virt/exc_dispatch) against its synthetic register
    // models, now compiled for and executed on AArch64 itself.
    Aarch64CoreSelfTest();
    Aarch64PlatformSelfTest();
    NeutralCodeKnownAnswers();
    Line("[boot] kernel image phys base=", kernel_pa);
    Line("[boot] kernel image virt base=", reinterpret_cast<u64>(_kernel_start));
    Line("[mmu] early tables live: TTBR0 (identity) + TTBR1 (higher half), SCTLR_EL1=",
         DUETOS_A64_READ_SYSREG(sctlr_el1));

    PlatformInfo info{};
    const u64 dtb = LocateDtb(dtb_pa);
    if (!FdtParse(dtb, &info))
    {
        core::PanicWithValue("boot/aarch64", "device tree parse failed or had no /memory", dtb);
    }
    ReportPlatform(info);
    if (info.uart_found && info.uart_pa != ConsolePhysBase())
    {
        // Early direct map covers PA [0, 1 GiB) as device memory.
        if (info.uart_pa < 0x40000000ULL && ConsoleInit(info.uart_pa))
        {
            Line("[console] switched to DTB PL011 at ", info.uart_pa);
        }
    }

    const MmuSummary mmu = MmuInitFinal(info, kernel_pa);
    ConsoleWrite("[mmu] final 4K-granule tables live: TTBR1=");
    ConsoleWriteHex(mmu.ttbr1_pa);
    ConsoleWrite(" table pages=");
    ConsoleWriteDec(mmu.table_pages_used);
    ConsoleWrite(" kernel pages RX/RO/RW=");
    ConsoleWriteDec(mmu.kernel_pages_rx);
    ConsoleWrite("/");
    ConsoleWriteDec(mmu.kernel_pages_ro);
    ConsoleWrite("/");
    ConsoleWriteDec(mmu.kernel_pages_rw);
    ConsoleWrite(" direct map=");
    ConsoleWriteDec(mmu.direct_map_bytes >> 20);
    ConsoleWrite(" MiB; identity map (TTBR0) disabled\n");

    // Every DTB RAM range is in the direct map now; the frame bitmaps are
    // placed in RAM and reached through it.
    const u64 image_bytes = static_cast<u64>(_kernel_end - _kernel_start);
    PmmInit(info, kernel_pa, image_bytes);
    if (!PmmSelfTest(kernel_pa, info.dtb_pa))
    {
        core::Panic("mm/pmm-a64", "PMM self-test failed");
    }

    // After the final tables: every DTB RAM range is in the direct map, so
    // frames above the early 1 GiB window are reachable too.
    FrameAllocatorSmoke();

    // The kernel's own physical address is now an unmapped low VA: a load
    // from it must take a level-0 translation fault through the vectors.
    // ... and the direct-map alias of kernel text is read-only: a store to
    // it must take a permission fault.
    const u64 text_alias = reinterpret_cast<u64>(PhysToVirt(kernel_pa));
    if (!TrapSelfTest(kernel_pa, text_alias))
    {
        core::Panic("arch/aarch64/trap",
                    "exception vector self-check failed (a trap was not observed, or TPIDRRO_EL0 was left set)");
    }
    ConsoleWrite("[trap] vector table self-check PASS (BRK + data abort caught and resumed)\n");
    ConsoleWrite("[mmu] direct-map alias of kernel text/rodata is RO+XN (");
    ConsoleWriteDec(mmu.kernel_alias_ro_bytes >> 10);
    ConsoleWrite(" KiB): store to ");
    ConsoleWriteHex(text_alias);
    ConsoleWrite(" took a write permission fault\n");

    if (info.psci_found)
    {
        PsciInit(info.psci_use_hvc);
        const u32 v = PsciVersion();
        ConsoleWrite("[psci] version ");
        ConsoleWriteDec(v >> 16);
        ConsoleWrite(".");
        ConsoleWriteDec(v & 0xFFFFu);
        ConsoleWrite("\n");
    }

    if (!GicInit(info))
    {
        ConsoleWrite("[gic] init FAILED; interrupts stay masked\n");
        Finish(false);
    }
    ConsoleWrite(GicActiveVersion() == GicVersion::kV3 ? "[gic] GICv3 up" : "[gic] GICv2 up");
    ConsoleWrite(", max INTID ");
    ConsoleWriteDec(GicMaxIntId());
    ConsoleWrite("\n");

    if (!TimerInit(info.timer_virt_intid, kTickHz))
    {
        ConsoleWrite("[timer] init FAILED\n");
        Finish(false);
    }
    ConsoleWrite("[timer] generic timer (EL1 virtual) CNTFRQ=");
    ConsoleWriteDec(TimerFrequencyHz());
    ConsoleWrite(" Hz, tick ");
    ConsoleWriteDec(kTickHz);
    ConsoleWrite(" Hz on INTID ");
    ConsoleWriteDec(info.timer_virt_intid);
    ConsoleWrite("\n");

    IrqEnable();
    ConsoleWrite("[boot] IRQs enabled; waiting for timer ticks\n");

    if (!SpinLockSelfTest() || !HeapSelfTest())
    {
        Finish(false);
    }

    const u64 freq = TimerFrequencyHz();
    u64 deadline = DUETOS_A64_READ_SYSREG(cntvct_el0) + kTickTimeoutSeconds * freq;
    u64 reported = 0;
    while (reported < kSmokeTicks)
    {
        // Poll until the first tick proves the IRQ path is live (a WFI with
        // no interrupt source would never return to the timeout check);
        // after that, idle in WFI between ticks.
        if (TimerTicks() == 0)
        {
            asm volatile("yield" ::: "memory");
        }
        else
        {
            Wfi();
        }
        const u64 ticks = TimerTicks();
        if (ticks >= reported + 10)
        {
            reported = ticks - (ticks % 10);
            ConsoleWrite("[timer] timer ticks: ");
            ConsoleWriteDec(reported);
            ConsoleWrite(" (uptime ");
            ConsoleWriteDec(TimerNowNs() / 1000000ULL);
            ConsoleWrite(" ms)\n");
            deadline = DUETOS_A64_READ_SYSREG(cntvct_el0) + kTickTimeoutSeconds * freq;
        }
        if (DUETOS_A64_READ_SYSREG(cntvct_el0) > deadline)
        {
            ConsoleWrite("[timer] FAIL: no timer IRQ progress (ticks=");
            ConsoleWriteDec(ticks);
            ConsoleWrite(")\n");
            Finish(false);
        }
    }

    // The boot context becomes thread "main" on CPU 0; from here on every
    // timer tick is a scheduler tick and every IRQ exit a preemption point.
    MmuEnableTtbr0Walks(); // per-process TTBR0 roots from here; secondaries inherit the TCR
    SchedInitBoot();
    TimerSetTickHook(&SchedTick);
    if (!SmpInstallReschedSgi())
    {
        ConsoleWrite("[smp] reschedule SGI could not be enabled\n");
        Finish(false);
    }
    (void)SmpBootSecondaries(info);
    if (BootargsHas(info.bootargs, "duetos.panic_test") || BootargsHas(info.bootargs, "duetos.panic_poweroff"))
    {
        PanicSetPowerOff(true);
    }
    if (BootargsHas(info.bootargs, "duetos.panic_test"))
    {
        const u32 ncpu = CpuCountOnline();
        Thread* pt = ThreadCreate("panic-test", &PanicTestMain, nullptr, ncpu > 2 ? 2u : ncpu - 1);
        if (pt == nullptr)
        {
            Finish(false);
        }
        ThreadStart(pt);
        (void)Join(pt); // never returns: the panic stops this CPU
        ConsoleWrite("[panic-test] FAIL: the panicking thread returned\n");
        Finish(false);
    }
    if (!SchedSelfTest() || !KstackSelfTest() || !SmpSelfTest() || !SchedBalanceSelfTest() || !HeapSmpSelfTest() ||
        !UserSelfTest() || !FpSelfTest() || !UserElfSelfTest() || !UserAsidRolloverSelfTest() || !UserProcSelfTest() ||
        !UserExecRaceSelfTest() || !NmiSelfTest())
    {
        Finish(false);
    }
    // GICv3 ITS + LPIs (after SMP: one collection per online CPU), before
    // PCI so MSI-X can be translated to LPIs.
    if (GicActiveVersion() == GicVersion::kV3 && info.gic_its_found && !ItsInit(info))
    {
        Finish(false);
    }
    const VirtioReport vio = VirtioProbeAll(info);
    if ((vio.blk_found != 0 && !vio.blk_ok) || (vio.net_found != 0 && !vio.net_ok))
    {
        Finish(false);
    }
    const PciReport pci = PciProbe(info, (vio.blk_ok ? 1u : 0u) + (vio.net_ok ? 1u : 0u));
    if (pci.host_found && !pci.virtio_ok)
    {
        Finish(false);
    }

    ConsoleWrite("[boot] aarch64 bring-up complete: EL1, MMU, vectors, GIC, timer IRQs, DTB, PMM (");
    ConsoleWriteDec(mm::FreeFramesCount());
    ConsoleWrite(" free frames, ");
    ConsoleWriteDec(GicUnhandledCount());
    ConsoleWrite(" unhandled IRQs)\n");
    Finish(true);
}
