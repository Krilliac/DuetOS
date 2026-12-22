#pragma once

#include "util/types.h"

/*
 * DuetOS — FPU / SSE / AVX state management.
 *
 * The kernel is built with -mno-sse -mno-mmx -mno-80387, so compiled
 * kernel code never touches the FPU. Userland may, and the assembly in
 * kernel_simd.S does inside a KernelSimdBegin / KernelSimdEnd section.
 * The five pieces here:
 *
 *   1. CPUID probe — what state components does the CPU support, and
 *      how big is the XSAVE area for the components we plan to use?
 *   2. CR4 / XCR0 enable — turn on OSFXSR + OSXMMEXCPT, plus OSXSAVE
 *      and the relevant XCR0 bits if XSAVE is supported.
 *   3. Per-task save area — owned by the scheduler, sized to
 *      `FpuSaveAreaSize()`, alignment 64.
 *   4. Save / restore primitives — implemented in fpu_context.S.
 *   5. Kernel vector sections — KernelSimdBegin / KernelSimdEnd.
 *
 * The save and restore symbols are issued from the scheduler's
 * context-switch path. The init function planes a freshly-prepared
 * area for a new task so the first restore lands on architectural
 * init state instead of garbage MXCSR.
 *
 * Context: kernel. Safe at any IRQ level — the asm primitives
 * neither read nor write IRQ-affected state.
 */

namespace duetos::arch
{

/// One-shot. Probes CPUID for SSE / XSAVE / AVX support, sets
/// CR4.OSFXSR + CR4.OSXMMEXCPT, and (if XSAVE is supported) sets
/// CR4.OSXSAVE plus writes XCR0 with the components the kernel will
/// allow user-mode to use. Logs a one-line boot summary
/// `[cpu] fpu: fxsr=<y/n> xsave=<y/n> avx=<y/n> area=<bytes>`.
void FpuInit();

/// Mirror the BSP's FPU / SSE / XSAVE CR4 + XCR0 setup onto the
/// current Application Processor. Safe to call after `FpuInit()`.
void FpuInitAp();

/// Zero and seed a `FpuSaveAreaSize()`-byte aligned XSAVE/FXSAVE buffer
/// with architectural reset state (`FCW=0x037F`, `MXCSR=0x1F80`, zeroed
/// XSTATE_BV/XCOMP_BV header) without disturbing live CPU FPU state.
void FpuInitTaskArea(void* save_area);

/// Bytes required for the per-task save area, aligned to 64.
/// Returns 512 (legacy FXSAVE) when XSAVE is unavailable. Stable
/// once `FpuInit` has run.
u32 FpuSaveAreaSize();

/// Mask handed to xsave64 / xrstor64. Zero when XSAVE is
/// unavailable, in which case the asm primitives fall back to
/// FXSAVE / FXRSTOR. Stable once `FpuInit` has run.
u64 FpuXFeatureMask();

/// True iff the CPU advertises XSAVE and the kernel enabled it.
bool FpuHasXsave();

/// What a kernel vector section may use. `None`: no vector register at all.
enum class KernelSimdLevel : u8
{
    None = 0,
    Sse2 = 1,
    Avx2 = 2,
};

/// Bytes of the per-CPU buffer that holds the interrupted register state
/// during a section: x87 + SSE + AVX in the standard XSAVE format need 832.
inline constexpr u32 kKernelSimdSaveAreaBytes = 1024;

/// Level for one CPU. Leaf arguments are raw CPUID outputs, `xfeature_mask`
/// is the live XCR0 (0 without XSAVE) and `xsave_bytes` the size CPUID
/// reports for it. AVX2 needs the YMM halves in XCR0, because otherwise they
/// would neither be usable nor saved.
constexpr KernelSimdLevel KernelSimdPickLevel(u32 leaf1_edx, u32 leaf7_ebx, u64 xfeature_mask, u32 xsave_bytes)
{
    constexpr u32 kFxsrSseSse2 = (1u << 24) | (1u << 25) | (1u << 26);
    constexpr u32 kLeaf7Avx2 = 1u << 5;
    constexpr u64 kSseState = 1u << 1;
    constexpr u64 kSseAvxState = (1u << 1) | (1u << 2);
    if ((leaf1_edx & kFxsrSseSse2) != kFxsrSseSse2)
    {
        return KernelSimdLevel::None;
    }
    if (xfeature_mask != 0 && ((xfeature_mask & kSseState) == 0 || xsave_bytes > kKernelSimdSaveAreaBytes))
    {
        return KernelSimdLevel::None;
    }
    if ((xfeature_mask & kSseAvxState) == kSseAvxState && (leaf7_ebx & kLeaf7Avx2) != 0)
    {
        return KernelSimdLevel::Avx2;
    }
    return KernelSimdLevel::Sse2;
}

/// Open a section in which this CPU's vector registers belong to the kernel.
///
/// Saves the live register state (normally that of the user program this task
/// runs for) into a per-CPU buffer and turns preemption off until
/// `KernelSimdEnd`, so no other task can see the kernel's values and no
/// context switch can store them in a Task. Interrupts stay on: no handler
/// uses vector registers, because Begin refuses there.
///
/// Returns `None`, changes nothing and must not be paired with End when a
/// section is not possible: hard-IRQ, NMI or #MC context, a section already
/// open on this CPU (no nesting), before the per-CPU areas exist, or no
/// usable vector unit. The caller then runs its scalar loop.
///
/// Inside: do not sleep, do not return to user mode, only integer
/// instructions of kernel_simd.S up to the returned level (no x87, no MXCSR
/// change). Keep it short, preemption waits: 32K pixels at most.
/// Cost: one XSAVE + XRSTOR pair and a few RDMSR, about 0.6 us measured in a
/// KVM guest. Not worth it for a handful of pixels.
[[nodiscard]] KernelSimdLevel KernelSimdBegin();

/// Close the section: put the saved state back, which also wipes the kernel's
/// values from the registers, then allow preemption again.
void KernelSimdEnd();

/// Section for one scope. `Level()` is `None` when it was refused.
class KernelSimdSection
{
  public:
    KernelSimdSection() : m_level(KernelSimdBegin()) {}
    ~KernelSimdSection()
    {
        if (m_level != KernelSimdLevel::None)
        {
            KernelSimdEnd();
        }
    }
    KernelSimdSection(const KernelSimdSection&) = delete;
    KernelSimdSection& operator=(const KernelSimdSection&) = delete;
    KernelSimdSection(KernelSimdSection&&) = delete;
    KernelSimdSection& operator=(KernelSimdSection&&) = delete;

    KernelSimdLevel Level() const { return m_level; }

  private:
    KernelSimdLevel m_level;
};

/// Touch the assembly-entry anchor table so `--gc-sections` keeps
/// every .S symbol this slice introduces. Logs a one-line boot
/// summary `[asm] entry stubs retained: <n, hex> symbols`. Implemented
/// in arch/x86_64/asm_entry_table.cpp.
void AsmEntryAnchorReport();

} // namespace duetos::arch

extern "C"
{

    /// Save FPU / SSE / AVX state to `save_area`. Pass the value
    /// returned by `FpuXFeatureMask()` as `mask`. Caller must ensure
    /// `save_area` is 64-byte aligned and at least `FpuSaveAreaSize()`
    /// bytes.
    void FpuSaveXState(void* save_area, duetos::u64 mask);

    /// Mirror of `FpuSaveXState`.
    void FpuRestoreXState(const void* save_area, duetos::u64 mask);

    /// Initialise `save_area` so the first restore lands on
    /// architectural init state. Required once per fresh task.
    void FpuInitState(void* save_area);

} // extern "C"
