#include "arch/aarch64/hw/psci.h"

#include "arch/aarch64/psci_virt.h"

/*
 * DuetOS - AArch64 PSCI client (see psci.h). SMC Calling Convention
 * (ARM DEN 0028): function ID in w0/x0, arguments in x1..x3, result in x0;
 * x0..x17 may be clobbered by the callee.
 */

namespace duetos::arch::aarch64::hw
{

namespace
{

bool g_available = false;
bool g_use_hvc = true;

u64 Call(u64 fid, u64 a1, u64 a2, u64 a3)
{
    register u64 x0 asm("x0") = fid;
    register u64 x1 asm("x1") = a1;
    register u64 x2 asm("x2") = a2;
    register u64 x3 asm("x3") = a3;
    if (g_use_hvc)
    {
        asm volatile("hvc #0"
                     : "+r"(x0), "+r"(x1), "+r"(x2), "+r"(x3)
                     :
                     : "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17",
                       "memory");
    }
    else
    {
        asm volatile("smc #0"
                     : "+r"(x0), "+r"(x1), "+r"(x2), "+r"(x3)
                     :
                     : "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17",
                       "memory");
    }
    return x0;
}

} // namespace

void PsciInit(bool use_hvc)
{
    g_use_hvc = use_hvc;
    g_available = true;
}

bool PsciAvailable()
{
    return g_available;
}

u32 PsciVersion()
{
    if (!g_available)
    {
        return 0;
    }
    return static_cast<u32>(Call(psci::kPsciVersion, 0, 0, 0));
}

i64 PsciCpuOn(u64 target_mpidr, u64 entry_pa, u64 context_id)
{
    if (!g_available)
    {
        return -1; // NOT_SUPPORTED
    }
    return static_cast<i64>(Call(psci::kCpuOn, target_mpidr, entry_pa, context_id));
}

void PsciSystemOff()
{
    if (!g_available)
    {
        return;
    }
    (void)Call(psci::kSystemOff, 0, 0, 0);
}

} // namespace duetos::arch::aarch64::hw
