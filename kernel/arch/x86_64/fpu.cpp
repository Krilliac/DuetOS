/*
 * DuetOS — FPU / SSE / AVX init.
 *
 * Probes CPUID, enables OSFXSR / OSXMMEXCPT, optionally enables
 * OSXSAVE + writes XCR0, and caches the save-area size + feature
 * mask for the scheduler to consume. The actual save / restore
 * instructions live in fpu_context.S; this file only owns the
 * init-time CR4 / XCR0 dance and the cached metadata, plus the
 * kernel vector sections built on those primitives.
 */

#include "arch/x86_64/fpu.h"

#include "acpi/acpi.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/traps.h"
#include "core/panic.h"
#include "cpu/critical.h"
#include "cpu/percpu.h"

namespace duetos::arch
{

namespace
{

constexpr u64 kCr4Osfxsr = 1u << 9;      // SSE save/restore via FXSAVE/FXRSTOR
constexpr u64 kCr4OsXmmExcpt = 1u << 10; // SSE-derived #XF dispatch
constexpr u64 kCr4OsXsave = 1u << 18;    // XSAVE / XGETBV / XSETBV legal

constexpr u64 kXFeatureFp = 1u << 0;  // x87 (always set on XSAVE-capable CPUs)
constexpr u64 kXFeatureSse = 1u << 1; // XMM
constexpr u64 kXFeatureAvx = 1u << 2; // YMM (depends on SSE)

bool g_init_done = false;
bool g_xsave_enabled = false;
u32 g_save_area_size = 512; // legacy FXSAVE fallback
u64 g_feature_mask = 0;

// Best level every CPU brought up so far supports. Written while a CPU comes
// up, before it runs tasks; only ever lowered after the BSP set it.
u8 g_simd_level = 0; // a KernelSimdLevel; the atomics need an integer

// Owned by the task that opened a section on this CPU. Preemption is off and
// interrupt handlers are refused, so no lock is needed. The zeroed header
// tail (XCOMP_BV and the reserved bytes) is what XRSTOR requires; XSAVE does
// not write it.
struct alignas(64) KernelSimdCpu
{
    u8 saved[kKernelSimdSaveAreaBytes];
    bool active;
};

constinit KernelSimdCpu g_simd_cpu[acpi::kMaxCpus] = {};

struct CpuidRegs
{
    u32 eax, ebx, ecx, edx;
};

CpuidRegs DoCpuid(u32 leaf, u32 subleaf = 0)
{
    CpuidRegs r;
    asm volatile("cpuid" : "=a"(r.eax), "=b"(r.ebx), "=c"(r.ecx), "=d"(r.edx) : "a"(leaf), "c"(subleaf));
    return r;
}

u64 ReadCr4()
{
    u64 v;
    asm volatile("mov %%cr4, %0" : "=r"(v));
    return v;
}

void WriteCr4(u64 v)
{
    asm volatile("mov %0, %%cr4" : : "r"(v));
}

void WriteXcr0(u64 v)
{
    const u32 lo = static_cast<u32>(v);
    const u32 hi = static_cast<u32>(v >> 32);
    /* xsetbv: XCR# selected by ECX. XCR0 is index 0. */
    asm volatile("xsetbv" : : "c"(0u), "a"(lo), "d"(hi));
}

// Level of the executing CPU, after its CR4 and XCR0 are programmed.
KernelSimdLevel ProbeSimdLevel(u64 xfeature_mask)
{
    const u32 leaf7_ebx = (DoCpuid(0).eax >= 7u) ? DoCpuid(7u, 0u).ebx : 0u;
    // CPUID(0Dh,0).EBX: size for the components enabled in XCR0 right now.
    const u32 xsave_bytes = (xfeature_mask != 0) ? DoCpuid(0xDu, 0u).ebx : 512u;
    return KernelSimdPickLevel(DoCpuid(1u).edx, leaf7_ebx, xfeature_mask, xsave_bytes);
}

} // namespace

void FpuInit()
{
    if (g_init_done)
    {
        return;
    }
    g_init_done = true;

    const CpuidRegs leaf1 = DoCpuid(1);
    const bool has_fxsr = (leaf1.edx & (1u << 24)) != 0;
    const bool has_sse = (leaf1.edx & (1u << 25)) != 0;
    const bool has_xsave = (leaf1.ecx & (1u << 26)) != 0;
    const bool has_avx = (leaf1.ecx & (1u << 28)) != 0;

    /* OSFXSR + OSXMMEXCPT are required to use FXSAVE / FXRSTOR and
     * to receive #XF for SSE-numerical exceptions. Both are safe
     * to set unconditionally on any long-mode CPU — long mode
     * implies FXSR. */
    u64 cr4 = ReadCr4();
    if (has_fxsr)
    {
        cr4 |= kCr4Osfxsr;
    }
    if (has_sse)
    {
        cr4 |= kCr4OsXmmExcpt;
    }

    if (has_xsave)
    {
        cr4 |= kCr4OsXsave;
        WriteCr4(cr4);

        /* Select the components we want user-mode to be able to
         * use. x87 + SSE always; AVX if the silicon supports it.
         * Future slices add AVX-512 (bits 5..7) behind the same
         * probe + XCR0 bit. */
        u64 mask = kXFeatureFp | kXFeatureSse;
        if (has_avx)
        {
            mask |= kXFeatureAvx;
        }
        WriteXcr0(mask);
        g_feature_mask = mask;

        /* CPUID(0Dh,0).ECX = max size of the XSAVE area for ALL
         * components the CPU supports. We bound the per-task
         * allocation to that number; a future slice that disables
         * AVX at runtime would shrink the live mask but would still
         * size the area at the architectural max so XRSTOR can
         * tolerate a re-enable. */
        const CpuidRegs xs = DoCpuid(0xDu, 0u);
        g_save_area_size = xs.ecx ? xs.ecx : 512u;
        g_xsave_enabled = true;
    }
    else
    {
        WriteCr4(cr4);
        g_feature_mask = 0;
        g_save_area_size = 512;
        g_xsave_enabled = false;
    }
    const KernelSimdLevel simd_level = ProbeSimdLevel(g_feature_mask);
    g_simd_level = static_cast<u8>(simd_level);

    SerialWrite("[cpu] fpu: fxsr=");
    SerialWrite(has_fxsr ? "y" : "n");
    SerialWrite(" sse=");
    SerialWrite(has_sse ? "y" : "n");
    SerialWrite(" xsave=");
    SerialWrite(g_xsave_enabled ? "y" : "n");
    SerialWrite(" avx=");
    SerialWrite((g_xsave_enabled && has_avx) ? "y" : "n");
    SerialWrite(" kernel-simd=");
    SerialWrite(simd_level == KernelSimdLevel::Avx2 ? "avx2" : (simd_level == KernelSimdLevel::Sse2 ? "sse2" : "no"));
    SerialWrite("\n");
}

void FpuInitAp()
{
    if (!g_init_done)
    {
        return;
    }
    const CpuidRegs leaf1 = DoCpuid(1);
    u64 cr4 = ReadCr4();
    if ((leaf1.edx & (1u << 24)) != 0)
    {
        cr4 |= kCr4Osfxsr;
    }
    if ((leaf1.edx & (1u << 25)) != 0)
    {
        cr4 |= kCr4OsXmmExcpt;
    }
    if (g_xsave_enabled && (leaf1.ecx & (1u << 26)) != 0)
    {
        cr4 |= kCr4OsXsave;
        WriteCr4(cr4);
        WriteXcr0(g_feature_mask);
    }
    else
    {
        WriteCr4(cr4);
    }
    const u8 level = static_cast<u8>(ProbeSimdLevel(g_feature_mask));
    if (level < __atomic_load_n(&g_simd_level, __ATOMIC_RELAXED))
    {
        __atomic_store_n(&g_simd_level, level, __ATOMIC_RELEASE);
    }
}

void FpuInitTaskArea(void* save_area)
{
    if (save_area == nullptr)
    {
        return;
    }
    auto* bytes = static_cast<u8*>(save_area);
    for (u32 i = 0; i < g_save_area_size; ++i)
    {
        bytes[i] = 0;
    }
    // x87 architectural reset control word (0x037F) + MXCSR (0x1F80)
    // work identically for both XRSTOR (when XSTATE_BV==0 falls back or
    // initializes) and FXRSTOR when XSAVE is absent.
    bytes[0x00] = 0x7Fu;
    bytes[0x01] = 0x03u;
    bytes[0x18] = 0x80u;
    bytes[0x19] = 0x1Fu;
}

u32 FpuSaveAreaSize()
{
    return g_save_area_size;
}

u64 FpuXFeatureMask()
{
    return g_feature_mask;
}

bool FpuHasXsave()
{
    return g_xsave_enabled;
}

KernelSimdLevel KernelSimdBegin()
{
    // With IF=1 a depth can be that of a CPU this task just left, which at
    // worst refuses one section. In a handler the task cannot move, so the
    // answer that matters is exact.
    if (!cpu::BspInstalled() || HardIrqNestDepthRaw() != 0 || NmiIstNestDepth() != 0)
    {
        return KernelSimdLevel::None;
    }
    cpu::CriticalEnter();
    KernelSimdCpu& slot = g_simd_cpu[cpu::CurrentCpu()->cpu_id];
    const auto level = static_cast<KernelSimdLevel>(__atomic_load_n(&g_simd_level, __ATOMIC_ACQUIRE));
    if (level == KernelSimdLevel::None || slot.active)
    {
        cpu::CriticalExit();
        return KernelSimdLevel::None;
    }
    slot.active = true;
    ::FpuSaveXState(slot.saved, g_feature_mask);
    if ((g_feature_mask & kXFeatureAvx) != 0)
    {
        // Dirty upper halves would make every SSE instruction of the section
        // merge into them. They are saved, so drop them.
        asm volatile("vzeroupper" ::: "memory");
    }
    return level;
}

void KernelSimdEnd()
{
    KernelSimdCpu& slot = g_simd_cpu[cpu::CurrentCpu()->cpu_id];
    KASSERT(slot.active, "arch/fpu", "KernelSimdEnd without an open section on this CPU");
    ::FpuRestoreXState(slot.saved, g_feature_mask);
    slot.active = false;
    cpu::CriticalExit();
}

} // namespace duetos::arch
