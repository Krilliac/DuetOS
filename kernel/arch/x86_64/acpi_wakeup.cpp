#include "arch/x86_64/acpi_wakeup.h"

#include "acpi/acpi.h"
#include "acpi/acpi_fadt_resolve.h"
#include "arch/x86_64/gdt.h"
#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "mm/paging.h"

namespace duetos::arch
{

// Linker-emitted bounds of the trampoline image in acpi_wakeup.S.
extern "C" const u8 acpi_wake_tramp_start[];
extern "C" const u8 acpi_wake_tramp_end[];

// Referenced by name (RIP-relative) from AcpiWakeResume64, which runs
// before any argument register can be trusted. `extern "C"` so the
// assembler's `g_acpi_wake_ctx` resolves without mangling; not `static`
// for the same reason.
extern "C" AcpiWakeContext g_acpi_wake_ctx;
constinit AcpiWakeContext g_acpi_wake_ctx{};
constinit u32 g_last_s3_parked_aps = 0;
constinit u32 g_last_s3_resumed_aps = 0;
constinit bool g_boot_facs_hw_sig_valid = false;
constinit u32 g_boot_facs_hw_sig = 0;
constinit FacsWakePolicyStatus g_last_arm_status = FacsWakePolicyStatus::NullTable;
constinit u32 g_wake_arm_attempts = 0;
constinit u32 g_wake_arm_successes = 0;
constinit u32 g_wake_arm_rollbacks = 0;

extern "C" void AcpiWakeResume64();

namespace
{

// Parameter-block offsets inside the copied blob. Mirrored from the
// `.set OFF_*` lines in acpi_wakeup.S — a drift here resumes the
// machine into garbage, so the self-test re-derives them from the
// blob's own GDT pointer rather than trusting the constants blindly.
constexpr u64 kOffPml4 = 0x0F00;
constexpr u64 kOffResume = 0x0F08;
constexpr u64 kTrampolineMaxLen = 0x1000;
constexpr u32 kFacsMaxMappedLen = 4096u;

bool MapFacsValidated(u64 facs_phys, u8** out_facs, u32* out_len)
{
    if (out_facs == nullptr || out_len == nullptr || facs_phys == 0ULL ||
        !acpi::AcpiPhysRangeValid(facs_phys, kFacsMinLength))
    {
        return false;
    }
    const auto* hdr = static_cast<const u8*>(acpi::AcpiMapTable(facs_phys, kFacsMinLength));
    if (hdr == nullptr)
    {
        return false;
    }
    const volatile u8* vh = hdr;
    if (vh[0] != static_cast<u8>('F') || vh[1] != static_cast<u8>('A') || vh[2] != static_cast<u8>('C') ||
        vh[3] != static_cast<u8>('S'))
    {
        return false;
    }
    const u32 facs_len = detail::FacsReadVolatileLe32(vh + kFacsOffLength);
    if (facs_len < kFacsMinLength || facs_len > kFacsMaxMappedLen || !acpi::AcpiPhysRangeValid(facs_phys, facs_len))
    {
        return false;
    }
    const u8* full =
        (facs_len > kFacsMinLength) ? static_cast<const u8*>(acpi::AcpiMapTable(facs_phys, facs_len)) : hdr;
    if (full == nullptr)
    {
        return false;
    }
    *out_facs = const_cast<u8*>(full);
    *out_len = facs_len;
    return true;
}

struct RollbackSelftestCtx
{
    u8* facs = nullptr;
    bool inject_vec32_fault = false;
};

u32 RollbackSelftestRead32(u32 off, void* ctx)
{
    auto* c = static_cast<RollbackSelftestCtx*>(ctx);
    return detail::FacsReadVolatileLe32(c->facs + off);
}

void RollbackSelftestWrite32(u32 off, u32 val, void* ctx)
{
    auto* c = static_cast<RollbackSelftestCtx*>(ctx);
    // Simulate a write-protected / non-sticky FIRMWARE_WAKING_VECTOR on arm.
    if (c->inject_vec32_fault && off == kFacsOffFirmwareWakingVector && val == static_cast<u32>(kAcpiWakePhys))
    {
        return;
    }
    detail::FacsWriteVolatileLe32(c->facs + off, val);
}

u64 RollbackSelftestRead64(u32 off, void* ctx)
{
    auto* c = static_cast<RollbackSelftestCtx*>(ctx);
    return detail::FacsReadVolatileLe64(c->facs + off);
}

void RollbackSelftestWrite64(u32 off, u64 val, void* ctx)
{
    auto* c = static_cast<RollbackSelftestCtx*>(ctx);
    detail::FacsWriteVolatileLe64(c->facs + off, val);
}

// The AcpiWakeContext layout is shared with acpi_wakeup.S by raw byte
// offset. These are the contract; the .S file's CTX_* constants must
// match one-for-one.
static_assert(__builtin_offsetof(AcpiWakeContext, rsp) == 0, "CTX_RSP");
static_assert(__builtin_offsetof(AcpiWakeContext, cr0) == 8, "CTX_CR0");
static_assert(__builtin_offsetof(AcpiWakeContext, cr3) == 16, "CTX_CR3");
static_assert(__builtin_offsetof(AcpiWakeContext, cr4) == 24, "CTX_CR4");
static_assert(__builtin_offsetof(AcpiWakeContext, efer) == 32, "CTX_EFER");
static_assert(__builtin_offsetof(AcpiWakeContext, star) == 40, "CTX_STAR");
static_assert(__builtin_offsetof(AcpiWakeContext, lstar) == 48, "CTX_LSTAR");
static_assert(__builtin_offsetof(AcpiWakeContext, sfmask) == 56, "CTX_SFMASK");
static_assert(__builtin_offsetof(AcpiWakeContext, fs_base) == 64, "CTX_FS_BASE");
static_assert(__builtin_offsetof(AcpiWakeContext, gs_base) == 72, "CTX_GS_BASE");
static_assert(__builtin_offsetof(AcpiWakeContext, kernel_gs_base) == 80, "CTX_KGS_BASE");
static_assert(__builtin_offsetof(AcpiWakeContext, tss_rsp0) == 88, "CTX_TSS_RSP0");
static_assert(__builtin_offsetof(AcpiWakeContext, gdtr) == 96, "CTX_GDTR");
static_assert(__builtin_offsetof(AcpiWakeContext, idtr) == 106, "CTX_IDTR");
static_assert(__builtin_offsetof(AcpiWakeContext, tr) == 116, "CTX_TR");
static_assert(__builtin_offsetof(AcpiWakeContext, cs) == 118, "CTX_CS");
static_assert(__builtin_offsetof(AcpiWakeContext, ss) == 120, "CTX_SS");
static_assert(__builtin_offsetof(AcpiWakeContext, ds) == 122, "CTX_DS");
static_assert(__builtin_offsetof(AcpiWakeContext, resume_count) == 124, "CTX_RESUME_COUNT");
static_assert(__builtin_offsetof(AcpiWakeContext, cstar) == 128, "CTX_CSTAR");
static_assert(sizeof(AcpiWakeContext) == 136, "AcpiWakeContext is 136 bytes");

} // namespace

AcpiWakeContext& AcpiWakeContextGet()
{
    return g_acpi_wake_ctx;
}

bool AcpiWakeArm()
{
    ++g_wake_arm_attempts;

    const u64 start = reinterpret_cast<u64>(acpi_wake_tramp_start);
    const u64 end = reinterpret_cast<u64>(acpi_wake_tramp_end);
    const u64 len = end >= start ? end - start : 0;
    if (!AcpiWakePhysPageValid(kAcpiWakePhys, len))
    {
        g_last_arm_status = FacsWakePolicyStatus::InvalidVector;
        KLOG_WARN_2V("arch/acpi-wake", "wake trampoline page/size invalid — S3 unavailable", "phys", kAcpiWakePhys,
                     "len", len);
        return false;
    }

    // Physical 0x9000 sits inside the low 1 MiB the frame allocator
    // keeps permanently reserved (same guarantee the AP trampoline at
    // 0x8000 relies on), so this write cannot land on someone's page.
    // Defensively confirm it is also never registered as a kernel PT frame.
    if (mm::FrameAllocatorIsRegisteredKernelPt(kAcpiWakePhys))
    {
        g_last_arm_status = FacsWakePolicyStatus::InvalidVector;
        KLOG_WARN_V("arch/acpi-wake", "wake page unexpectedly registered as kernel PT — S3 unavailable", kAcpiWakePhys);
        return false;
    }
    auto* dst = static_cast<u8*>(mm::PhysToVirt(kAcpiWakePhys));
    if (dst == nullptr)
    {
        g_last_arm_status = FacsWakePolicyStatus::InvalidVector;
        KLOG_WARN("arch/acpi-wake", "low-memory wake page is not mapped — S3 unavailable");
        return false;
    }

    // CR3 must be below 4 GiB: the trampoline loads it with a 32-bit
    // `mov cr3, eax` while still in protected mode. Every x86_64 board
    // we target allocates page tables low, but a truncated CR3 would
    // resume into a wild page hierarchy, so verify rather than assume.
    const u64 pml4 = mm::BootPml4Phys() & ~0xFFFULL;
    if ((pml4 >> 32) != 0)
    {
        g_last_arm_status = FacsWakePolicyStatus::InvalidVector;
        KLOG_WARN("arch/acpi-wake", "kernel PML4 is above 4 GiB — wake trampoline cannot load it, S3 unavailable");
        return false;
    }

    // Validate FACS signature, length, and HardwareSignature BEFORE writing
    // anything to FACS or copying the trampoline blob (ACPI 6.5 §5.2.10).
    const u64 facs_phys = acpi::FacsAddress();
    u8* facs = nullptr;
    u32 facs_len = 0u;
    if (!MapFacsValidated(facs_phys, &facs, &facs_len))
    {
        g_last_arm_status = (facs_phys == 0ULL) ? FacsWakePolicyStatus::NullTable : FacsWakePolicyStatus::BadSignature;
        KLOG_WARN("arch/acpi-wake", "FACS table unavailable or invalid — S3 unavailable");
        return false;
    }

    AcpiWakePlanRequest plan_req{};
    if (!FacsParseHeaderMetadata(facs, facs_len, &plan_req))
    {
        g_last_arm_status = FacsWakePolicyStatus::BadSignature;
        KLOG_WARN("arch/acpi-wake", "FACS header invalid during waking-vector planning — S3 unavailable");
        return false;
    }
    if (!g_boot_facs_hw_sig_valid)
    {
        g_boot_facs_hw_sig = plan_req.facs_hardware_signature;
        g_boot_facs_hw_sig_valid = true;
    }
    plan_req.firmware_mode = AcpiWakeFirmwareMode::Uefi;
    plan_req.prefer_64bit_wake = false;
    plan_req.verify_hardware_signature = true;
    plan_req.expected_hardware_signature = g_boot_facs_hw_sig;
    plan_req.real_mode_wake_phys = kAcpiWakePhys;
    plan_req.trampoline_blob_bytes = len;

    const AcpiWakeVectorPlan plan = PlanAcpiWakeVector(plan_req);
    if (plan.status != AcpiWakePlanStatus::Ok)
    {
        g_last_arm_status = FacsWakePolicyStatus::InvalidVector;
        KLOG_WARN_V("arch/acpi-wake", "FACS waking-vector planner rejected S3 arm", static_cast<u64>(plan.status));
        return false;
    }

    // Copy the trampoline blob to physical 0x9000 and seed its parameter block.
    // Always pass BootPml4Phys() (which retains the isolated 0x9000 identity
    // page after LockDownBootLowIdentityMap); AcpiWakeResume64 restores the
    // caller's saved CTX_CR3 once executing in the higher half.
    for (u64 i = 0; i < len; ++i)
        dst[i] = acpi_wake_tramp_start[i];

    const u64 resume_va = reinterpret_cast<u64>(&AcpiWakeResume64);
    __builtin_memcpy(dst + kOffPml4, &pml4, sizeof(pml4));
    __builtin_memcpy(dst + kOffResume, &resume_va, sizeof(resume_va));

    // Publish the waking vector last with volatile read-back verification and
    // automatic rollback if any programmed FACS field fails to stick.
    const FacsWakeArmResult arm = WriteAcpiWakeVectorChecked(facs, facs_len, plan);
    g_last_arm_status = arm.status;
    if (arm.rolled_back)
    {
        ++g_wake_arm_rollbacks;
    }
    if (arm.status != FacsWakePolicyStatus::Ok)
    {
        KLOG_WARN_2V("arch/acpi-wake", "FACS waking-vector checked write failed", "status",
                     static_cast<u64>(arm.status), "rolled_back", arm.rolled_back ? 1ULL : 0ULL);
        return false;
    }

    ++g_wake_arm_successes;
    return true;
}

void AcpiWakeSelfTest()
{
    using core::PanicWithValue;

    const u64 start = reinterpret_cast<u64>(acpi_wake_tramp_start);
    const u64 end = reinterpret_cast<u64>(acpi_wake_tramp_end);
    const u64 len = end >= start ? end - start : 0;
    if (len != kTrampolineMaxLen)
        PanicWithValue("arch/acpi-wake", "wake trampoline blob is not exactly one page", len);

    // The waking vector is handed to firmware as a real-mode CS:IP, so
    // the landing address must be below 1 MiB, page-aligned, and past 0x8000.
    if (!AcpiWakePhysPageValid(kAcpiWakePhys, len))
        PanicWithValue("arch/acpi-wake", "wake page is not a valid low-1MiB real-mode vector", kAcpiWakePhys);

    // Exercise the UEFI FACS real-mode waking-vector policy on a synthetic
    // 64-byte FACS containing a stale 64-bit X_FIRMWARE_WAKING_VECTOR and
    // OSPM 64BIT_WAKE_F; both must be cleared while 0x9000 sticks.
    u8 synth_facs[kFacsMinLength]{};
    synth_facs[0] = static_cast<u8>('F');
    synth_facs[1] = static_cast<u8>('A');
    synth_facs[2] = static_cast<u8>('C');
    synth_facs[3] = static_cast<u8>('S');
    detail::FacsWriteVolatileLe32(synth_facs + kFacsOffLength, kFacsMinLength);
    detail::FacsWriteVolatileLe32(synth_facs + kFacsOffHardwareSignature, 0x5A5A1234u);
    detail::FacsWriteVolatileLe64(synth_facs + kFacsOffXFirmwareWakingVector, 0x00000001CAFE0000ULL);
    detail::FacsWriteVolatileLe32(synth_facs + kFacsOffOspmFlags, kFacsOspmFlag64BitWake);
    AcpiWakePlanRequest synth_req{};
    if (!FacsParseHeaderMetadata(synth_facs, sizeof(synth_facs), &synth_req))
        PanicWithValue("arch/acpi-wake", "FACS header parse selftest failed", 0);
    synth_req.firmware_mode = AcpiWakeFirmwareMode::Uefi;
    synth_req.verify_hardware_signature = true;
    synth_req.expected_hardware_signature = 0x5A5A1234u;
    synth_req.real_mode_wake_phys = kAcpiWakePhys;
    synth_req.trampoline_blob_bytes = len;
    const AcpiWakeVectorPlan synth_plan = PlanAcpiWakeVector(synth_req);
    if (synth_plan.status != AcpiWakePlanStatus::Ok || synth_plan.kind != AcpiWakeVectorKind::RealMode32 ||
        !synth_plan.clear_x_firmware_waking_vector)
    {
        PanicWithValue("arch/acpi-wake", "FACS waking-vector planner selftest failed",
                       static_cast<u64>(synth_plan.status));
    }

    // Exercise read-back failure rollback first: inject a non-sticky 32-bit
    // vector write and verify X_FIRMWARE_WAKING_VECTOR & OspmFlags restore cleanly.
    RollbackSelftestCtx rb_ctx{synth_facs, true};
    const FacsIoOps rb_io{&RollbackSelftestRead32, &RollbackSelftestWrite32, &RollbackSelftestRead64,
                          &RollbackSelftestWrite64, &rb_ctx};
    const FacsWakeArmResult rb_res = WriteAcpiWakeVectorChecked(synth_facs, sizeof(synth_facs), synth_plan, &rb_io);
    if (rb_res.status != FacsWakePolicyStatus::WriteDidNotStick || !rb_res.rolled_back ||
        detail::FacsReadVolatileLe64(synth_facs + kFacsOffXFirmwareWakingVector) != 0x00000001CAFE0000ULL ||
        (detail::FacsReadVolatileLe32(synth_facs + kFacsOffOspmFlags) & kFacsOspmFlag64BitWake) == 0u)
    {
        PanicWithValue("arch/acpi-wake", "FACS waking-vector rollback selftest failed",
                       static_cast<u64>(rb_res.status));
    }

    const FacsWakeArmResult synth_res = WriteAcpiWakeVectorChecked(synth_facs, sizeof(synth_facs), synth_plan);
    if (synth_res.status != FacsWakePolicyStatus::Ok || synth_res.rolled_back ||
        synth_res.written_vector32 != static_cast<u32>(kAcpiWakePhys) || synth_res.written_x_vector64 != 0ULL ||
        !synth_res.cleared_x_vector || !synth_res.cleared_64bit_ospm_flag)
    {
        PanicWithValue("arch/acpi-wake", "FACS UEFI waking-vector policy selftest failed",
                       static_cast<u64>(synth_res.status));
    }

    // Re-derive the GDT-pointer offset from the blob itself: the
    // 6-byte GDTR image at OFF_GDT_PTR must carry limit 0x27 and base
    // WAKE_BASE + OFF_GDT. If the .S offsets drift out of step with
    // the constants above, this catches it at boot rather than at the
    // one moment we can least afford a fault.
    constexpr u64 kOffGdtPtr = 0x0118;
    constexpr u64 kOffGdt = 0x00F0;
    u16 limit = 0;
    u64 base = 0;
    __builtin_memcpy(&limit, acpi_wake_tramp_start + kOffGdtPtr, sizeof(limit));
    __builtin_memcpy(&base, acpi_wake_tramp_start + kOffGdtPtr + 2, sizeof(base));
    if (limit != 0x27)
        PanicWithValue("arch/acpi-wake", "wake trampoline GDT limit wrong", limit);
    if (base != kAcpiWakePhys + kOffGdt)
        PanicWithValue("arch/acpi-wake", "wake trampoline GDT base wrong", base);

    // A fresh boot has never resumed. If this is non-zero the context
    // is aliasing something else's memory.
    if (g_acpi_wake_ctx.resume_count != 0)
        PanicWithValue("arch/acpi-wake", "wake context resume_count non-zero at boot", g_acpi_wake_ctx.resume_count);

    SerialWrite("[acpi-wake-selftest] PASS (blob one page, real-mode vector, GDT ptr, context layout)\n");
}

void AcpiWakeRecordSmpCycle(u32 parked_aps, u32 resumed_aps)
{
    g_last_s3_parked_aps = parked_aps;
    g_last_s3_resumed_aps = resumed_aps;
}

u32 AcpiWakeLastParkedAps()
{
    return g_last_s3_parked_aps;
}

u32 AcpiWakeLastResumedAps()
{
    return g_last_s3_resumed_aps;
}

bool AcpiWakeBootFacsHardwareSignature(u32* out_sig)
{
    if (!g_boot_facs_hw_sig_valid || out_sig == nullptr)
    {
        return false;
    }
    *out_sig = g_boot_facs_hw_sig;
    return true;
}

void AcpiWakeQueryReadiness(AcpiWakeReadinessSnapshot* out)
{
    if (out == nullptr)
    {
        return;
    }
    *out = AcpiWakeReadinessSnapshot{};

    const u64 start = reinterpret_cast<u64>(acpi_wake_tramp_start);
    const u64 end = reinterpret_cast<u64>(acpi_wake_tramp_end);
    const u64 len = end >= start ? end - start : 0ULL;
    out->wake_page_phys = kAcpiWakePhys;
    out->wake_page_valid =
        AcpiWakePhysPageValid(kAcpiWakePhys, len) && !mm::FrameAllocatorIsRegisteredKernelPt(kAcpiWakePhys);
    out->boot_hw_sig_valid = g_boot_facs_hw_sig_valid;
    out->boot_hw_sig = g_boot_facs_hw_sig;
    out->last_arm_status = g_last_arm_status;
    out->resume_count = g_acpi_wake_ctx.resume_count;
    out->last_parked_aps = g_last_s3_parked_aps;
    out->last_resumed_aps = g_last_s3_resumed_aps;
    out->arm_attempts = g_wake_arm_attempts;
    out->arm_successes = g_wake_arm_successes;
    out->arm_rollbacks = g_wake_arm_rollbacks;

    const u64 facs_phys = acpi::FacsAddress();
    out->facs_phys = facs_phys;
    out->facs_present = (facs_phys != 0ULL);

    u8* facs = nullptr;
    u32 facs_len = 0u;
    if (!MapFacsValidated(facs_phys, &facs, &facs_len))
    {
        return;
    }

    AcpiWakePlanRequest req{};
    if (!FacsParseHeaderMetadata(facs, facs_len, &req))
    {
        return;
    }
    out->facs_valid = true;
    out->facs_version = req.facs_version;
    out->facs_length = req.facs_length;
    out->facs_flags = req.facs_flags;
    out->facs_hw_sig = req.facs_hardware_signature;
    out->supports_64bit_wake = (req.facs_version >= 1u) && ((req.facs_flags & kFacsFlag64BitWakeSupported) != 0u);

    req.firmware_mode = AcpiWakeFirmwareMode::Uefi;
    req.prefer_64bit_wake = false;
    req.verify_hardware_signature = g_boot_facs_hw_sig_valid;
    req.expected_hardware_signature = g_boot_facs_hw_sig;
    req.real_mode_wake_phys = kAcpiWakePhys;
    req.trampoline_blob_bytes = len;
    const AcpiWakeVectorPlan plan = PlanAcpiWakeVector(req);
    out->plan_status = plan.status;
    out->planned_kind = plan.kind;
}

} // namespace duetos::arch
