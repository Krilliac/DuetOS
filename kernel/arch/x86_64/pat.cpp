#include "arch/x86_64/pat.h"

#include "arch/x86_64/msr_safe.h"
#include "arch/x86_64/serial.h"
#include "cpu/ipi_call.h"
#include "debug/probes.h"
#include "log/klog.h"
#include "util/types.h"

namespace duetos::arch
{

namespace
{

constexpr u32 kMsrPat = 0x277U;

// 0 = nobody changed the PAT. A real value is never 0: that would make every
// page uncached. One value for the whole machine, atomic access only.
constinit u64 g_published_pat = 0;

// The TLB caches the memory type of each entry, global entries included, and
// only a CR4.PGE toggle drops those. No cache flush: the slots that change were
// uncached before.
void FlushThisCpuTlb()
{
    constexpr u64 kCr4Pge = 1ULL << 7;
    u64 cr4 = 0;
    u64 flags = 0;
    asm volatile("pushfq; popq %0; cli" : "=r"(flags) : : "memory", "cc");
    asm volatile("mov %%cr4, %0" : "=r"(cr4));
    asm volatile("mov %0, %%cr4" : : "r"(cr4 ^ kCr4Pge) : "memory");
    asm volatile("mov %0, %%cr4" : : "r"(cr4) : "memory");
    asm volatile("pushq %0; popfq" : : "r"(flags) : "memory", "cc");
}

struct PatCompareCtx
{
    u64 expected;
    u32 mismatched; // atomic: every CPU adds to it
};

void ComparePatOnThisCpu(void* opaque)
{
    auto* ctx = static_cast<PatCompareCtx*>(opaque);
    u64 value = 0;
    if (!ReadMsrSafe(kMsrPat, &value) || value != ctx->expected)
        __atomic_fetch_add(&ctx->mismatched, 1U, __ATOMIC_RELAXED);
}

} // namespace

void PatPublishFromThisCpu()
{
    u64 value = 0;
    if (ReadMsrSafe(kMsrPat, &value))
        __atomic_store_n(&g_published_pat, value, __ATOMIC_RELEASE);
}

void PatApplyToThisCpu()
{
    const u64 wanted = __atomic_load_n(&g_published_pat, __ATOMIC_ACQUIRE);
    if (wanted == 0)
        return;
    u64 current = 0;
    if (ReadMsrSafe(kMsrPat, &current) && current == wanted)
        return;
    if (!WriteMsrSafe(kMsrPat, wanted))
    {
        KLOG_WARN("arch/pat", "IA32_PAT write failed: this CPU maps the framebuffer uncached");
        return;
    }
    FlushThisCpuTlb();
}

void PatSelfTest()
{
    PatCompareCtx ctx{0, 0};
    if (!ReadMsrSafe(kMsrPat, &ctx.expected))
    {
        SerialWrite("[pat-selftest] SKIP (no IA32_PAT)\n");
        return;
    }
    if (const u64 published = __atomic_load_n(&g_published_pat, __ATOMIC_ACQUIRE); published != 0)
        ctx.expected = published;
    const u32 cpus = cpu::IpiCallEach(&ComparePatOnThisCpu, &ctx, /*wait=*/true);
    const u32 mismatched = __atomic_load_n(&ctx.mismatched, __ATOMIC_ACQUIRE);
    if (mismatched != 0)
        KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, mismatched);

    SerialLineGuard guard;
    SerialWrite(mismatched == 0 ? "[pat-selftest] PASS cpus=" : "[pat-selftest] FAIL cpus=");
    SerialWriteHex(cpus);
    SerialWrite(" mismatched=");
    SerialWriteHex(mismatched);
    SerialWrite(" pat=");
    SerialWriteHex(ctx.expected);
    SerialWrite("\n");
}

} // namespace duetos::arch
