#include "arch/x86_64/pat.h"

#include "arch/x86_64/msr_safe.h"
#include "arch/x86_64/serial.h"
#include "cpu/ipi_call.h"
#include "debug/probes.h"
#include "util/types.h"

namespace duetos::arch
{

namespace
{

constexpr u32 kMsrPat = 0x277U;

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

void PatSelfTest()
{
    PatCompareCtx ctx{0, 0};
    if (!ReadMsrSafe(kMsrPat, &ctx.expected))
    {
        SerialWrite("[pat-selftest] SKIP (no IA32_PAT)\n");
        return;
    }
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
