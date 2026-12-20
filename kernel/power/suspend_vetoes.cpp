/*
 * DuetOS -- S3 vetoes for controllers whose driver has no restore path.
 *
 * The suspend gate (power/suspend.h) only knows about drivers that
 * opted in. xHCI, HDA, the display adapter, virtio-blk, SDHCI, USB4, the
 * IOMMU and the TPM never did, so before this scan an S3 attempt treated
 * their silence as consent and the machine woke deaf, blank, without DMA
 * isolation, or with its PCRs reset. This TU classifies every enumerated
 * PCI function with the pure ClassifyUnmanagedSuspendDevice (a denylist,
 * see suspend.h) and registers one S3-only veto per device kind. S0ix is
 * unaffected (devices stay in D0, the TPM keeps its state).
 *
 * Kernel only (PCI + IOMMU accessors); the classifier and the veto
 * scope semantics are host-tested through suspend.h / suspend.cpp.
 *
 * Context: boot, process context, single-threaded bring-up.
 */

#include "power/suspend.h"

#include "arch/x86_64/serial.h"
#include "drivers/iommu/iommu.h"
#include "drivers/pci/pci.h"
#include "drivers/tpm/tpm.h"
#include "log/klog.h"

namespace duetos::power
{

namespace
{

// One raw-serial line per veto, written with ONE call so peer CPUs'
// klog cannot split it (the S3 smokes grep it).
void VetoSentinel(const char* name)
{
    char line[64];
    constexpr u32 kTextCap = sizeof(line) - 1u; // one byte kept for '\n'
    const char prefix[] = "[suspend] S3 veto: ";
    u32 len = 0;
    for (u32 i = 0; prefix[i] != '\0' && len + 1u < kTextCap; ++i)
        line[len++] = prefix[i];
    for (u32 i = 0; name[i] != '\0' && len + 1u < kTextCap; ++i)
        line[len++] = name[i];
    line[len++] = '\n';
    line[len] = '\0';
    arch::SerialWrite(line);
}

} // namespace

u32 PowerSuspendVetoUnmanagedDevices()
{
    u32 seen = 0u;
    u32 added = 0u;
    const u64 count = drivers::pci::PciDeviceCount();
    for (u64 i = 0; i < count; ++i)
    {
        const drivers::pci::Device& d = drivers::pci::PciDevice(i);
        const UnmanagedSuspendDevice u =
            ClassifyUnmanagedSuspendDevice(d.vendor_id, d.device_id, d.class_code, d.subclass, d.prog_if);
        if (u.name == nullptr || (seen & (1u << u.id)) != 0u)
            continue;
        seen |= 1u << u.id;
        if (!PowerSuspendVeto(u.name, u.reason, VetoScope::S3Only))
            continue; // table full: PowerSuspendVeto latched the overflow, so S3 still refuses
        ++added;
        VetoSentinel(u.name);
    }

    // VT-d / AMD-Vi root + context pointers, TE, IRTA / IRE are reset by S3
    // and no resume path reprograms them: DMA would run untranslated (or
    // fault) and remappable-format IOAPIC RTEs would be misread after wake.
    // GAP: no IOMMU register save/restore across S3 -- revisit with the IOMMU resume slice (Roadmap).
    if (drivers::iommu::IommuDetectedVendor() != drivers::iommu::IommuVendor::None &&
        PowerSuspendVeto("iommu", "no S3 restore: DMA and interrupt remapping registers reset", VetoScope::S3Only))
    {
        ++added;
        VetoSentinel("iommu");
    }

    // Nothing sends TPM2_Shutdown(STATE) before S3, so firmware answers the
    // wake with TPM2_Startup(CLEAR): every PCR resets while the OS keeps
    // running, and PCR-sealed secrets (the FDE key, the TPM baseline) can be
    // unsealed again by replaying the boot measurements (CVE-2018-6622 class).
    // GAP: no TPM S3 participant sending TPM2_Shutdown(STATE) -- revisit with the TPM resume slice (Roadmap).
    if (drivers::tpm::TpmPresent() &&
        PowerSuspendVeto("tpm", "no TPM2_Shutdown(STATE): wake runs Startup(CLEAR) and resets the sealing PCRs",
                         VetoScope::S3Only))
    {
        ++added;
        VetoSentinel("tpm");
    }

    KLOG_INFO_V("power/suspend", "S3-only vetoes for unmanaged controllers", added);
    return added;
}

void PowerSuspendVetoSelfTest()
{
    const SuspendOutcome o = PowerSuspendToRam();
    const char* refuser = PowerSuspendLastRefuser();
    char line[96];
    constexpr u32 kTextCap = sizeof(line) - 1u; // one byte kept for '\n'
    u32 len = 0;
    auto put = [&](const char* s)
    {
        for (u32 i = 0; s[i] != '\0' && len + 1u < kTextCap; ++i)
            line[len++] = s[i];
    };
    put("[suspend-selftest] post-veto outcome=");
    put(SuspendOutcomeName(o));
    put(" refuser=");
    put(refuser != nullptr ? refuser : "none");
    line[len++] = '\n';
    line[len] = '\0';
    arch::SerialWrite(line);
}

} // namespace duetos::power
