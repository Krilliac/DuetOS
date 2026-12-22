/*
 * DuetOS — Intel iGPU driver scaffold: implementation.
 *
 * See `intel_gpu.h` for v0 scope. The probe pulls a couple of
 * dwords from BAR0 to confirm the controller is decoded; the
 * Bringup() ring scaffold is feature-flagged off in v0.
 */

#include "drivers/gpu/intel_gpu.h"

#include "arch/x86_64/serial.h"
#include "core/boot_cmdline.h"
#include "debug/probes.h"
#include "drivers/gpu/intel_display.h"
#include "drivers/gpu/intel_forcewake.h"
#include "drivers/gpu/intel_ggtt.h"
#include "drivers/gpu/intel_gpu_cmds.h"
#include "drivers/gpu/intel_gsc_fw.h"
#include "drivers/gpu/intel_guc.h"
#include "loader/firmware_loader.h"
#include "log/klog.h"
#include "mm/dma.h"
#include "mm/zone.h"
#include "time/timekeeper.h"

#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#endif

namespace duetos::drivers::gpu::intel
{

namespace
{

// This flag and the next one are read and written without a common lock, only
// through FlagIsSet / SetFlag: a fill can time out on one CPU while a restart
// runs Bringup on another.
bool g_brought_up = false;
// Set when the ring is given up. Bringup runs again on every drivers/gpu
// restart, and a ring that failed once must not be armed again.
bool g_ring_retired = false;
// Set by the BLT probe once the CPU read-back matches the submitted
// colour; cleared for good when the ring is given up.
bool g_blt_color_fill_verified = false;

// What the engine is told to write by the probes that verify a new ring, and
// what the CPU read back. IntelRcsRingSelfTest reports it.
constexpr u32 kStoreImmCookie = 0xC0DEFACEu;
constexpr u32 kBatchCookie = 0xBA7C0DE5u;
constexpr u32 kBltProbeColor = 0xFF00FF00u;
struct RingCheck
{
    bool ran;
    u32 store;
    u32 batch;
    u32 fill;
};
RingCheck g_ring_check = {};

// The RCS ring buffer is owned for the lifetime of the boot on
// success — we retain the DmaBuffer here so the controller's
// programmed RCS_START stays valid. On failure the buffer is
// freed before this slot is touched and `.virt == nullptr`
// remains the live state.
mm::DmaBuffer g_rcs_ring = {};

// Scratch dword the MI_STORE_DWORD_IMM probe writes into. One
// DMA-coherent page owned by the driver for the lifetime of the
// boot. Lazily allocated by IntelRcsStoreImmProbe on first call.
// The probe's success signal is the scratch dword reading back
// the value the engine was told to store.
mm::DmaBuffer g_rcs_scratch = {};
// Where the engine finds that page; 0 until it is mapped.
u64 g_rcs_scratch_ggtt = 0;

// Driver-owned snapshot of the GpuInfo Bringup ran against, and the
// pointer the ring consumers dereference. Bringup's argument is a
// caller-owned object (GpuInit probes a stack-local record before
// copying it into its table), so retaining `&g` left every later ring
// submission reading a dead stack frame for `mmio_virt`. The copy lives
// for the boot, like the RCS ring it describes; the MMIO mapping it
// names is never unmapped (GpuShutdown retains mappings). Written once
// by Bringup during single-threaded GpuInit; read-only afterwards.
GpuInfo g_intel_info_storage = {};
const GpuInfo* g_intel_info = nullptr;

// One cached GGTT mapping is enough for the first consumer: the
// compositor's compose shadow remains physically contiguous and stable for
// the lifetime of the framebuffer mode. Mapping is intentionally owned by
// this TU; callers never submit a raw GPU address or touch the ring.
struct BltSurfaceMapping
{
    u64 phys;
    u64 bytes;
    u64 gpu_va;
};

constinit BltSurfaceMapping g_blt_surface_mapping{};
// A spinlock cannot span GGTT mapping or the hardware completion wait: the
// former is a potentially long page loop and the latter may consume 100 ms.
// Keep whole-operation serialization with a nonblocking ownership word so a
// concurrent compositor caller falls straight back to its CPU implementation.
volatile u32 g_blt_submission_busy = 0;

// Timed-out DMA buffers whose GPU work or GGTT mapping could not be
// proven idle are retained here for the boot instead of returning their
// frames to the allocator (prevents late GPU DMA fetch/write UAF).
constexpr u32 kMaxQuarantinedDma = 16u;
mm::DmaBuffer g_quarantined_dma[kMaxQuarantinedDma] = {};
u32 g_quarantined_dma_count = 0u;

void QuarantineDma(const mm::DmaBuffer& buf)
{
    if (buf.virt == nullptr && buf.phys == 0u)
        return;
    if (g_quarantined_dma_count < kMaxQuarantinedDma)
        g_quarantined_dma[g_quarantined_dma_count] = buf;
    ++g_quarantined_dma_count;
}

// Live read-only GuC runtime status populated by `intel::Probe` and monotonic
// H2G plan fence sequence used by `IntelPrepareGucBatchPlan`.
IntelGucRuntimeState g_guc_runtime_state{};
u16 g_guc_plan_fence_seq = 1u;

u16 NextGucPlanFence()
{
    const u16 fence = (g_guc_plan_fence_seq == 0u) ? static_cast<u16>(1u) : g_guc_plan_fence_seq;
    g_guc_plan_fence_seq = (fence == 0xFFFFu) ? static_cast<u16>(1u) : static_cast<u16>(fence + 1u);
    return fence;
}

inline void CpuPause()
{
#if defined(_MSC_VER) && !defined(__clang__)
    _mm_pause();
#else
    asm volatile("pause" ::: "memory");
#endif
}

// Whoever sees a flag set by SetFlag also sees everything written before it.
bool FlagIsSet(const bool& flag)
{
#if defined(_MSC_VER) && !defined(__clang__)
    const bool value = *static_cast<const volatile bool*>(&flag);
    _ReadWriteBarrier(); // x86 orders the loads itself
    return value;
#else
    return __atomic_load_n(&flag, __ATOMIC_ACQUIRE);
#endif
}

void SetFlag(bool& flag, bool value)
{
#if defined(_MSC_VER) && !defined(__clang__)
    _ReadWriteBarrier(); // x86 orders the stores itself
    *static_cast<volatile bool*>(&flag) = value;
#else
    __atomic_store_n(&flag, value, __ATOMIC_RELEASE);
#endif
}

bool TryClaimBltSubmission()
{
#if defined(_MSC_VER) && !defined(__clang__)
    return _InterlockedCompareExchange(reinterpret_cast<volatile long*>(&g_blt_submission_busy), 1L, 0L) == 0L;
#else
    u32 expected = 0;
    return __atomic_compare_exchange_n(&g_blt_submission_busy, &expected, 1u, false, __ATOMIC_ACQUIRE,
                                       __ATOMIC_RELAXED);
#endif
}

void ReleaseBltSubmission()
{
#if defined(_MSC_VER) && !defined(__clang__)
    _InterlockedExchange(reinterpret_cast<volatile long*>(&g_blt_submission_busy), 0L);
#else
    __atomic_store_n(&g_blt_submission_busy, 0u, __ATOMIC_RELEASE);
#endif
}

struct BltSubmissionLease
{
    BltSubmissionLease() : held(TryClaimBltSubmission()) {}
    ~BltSubmissionLease()
    {
        if (held)
            ReleaseBltSubmission();
    }

    BltSubmissionLease(const BltSubmissionLease&) = delete;
    BltSubmissionLease& operator=(const BltSubmissionLease&) = delete;
    BltSubmissionLease(BltSubmissionLease&&) = delete;
    BltSubmissionLease& operator=(BltSubmissionLease&&) = delete;

    bool held;
};

u32 Mmio32(const GpuInfo& g, u64 offset)
{
    return IntelReg32(g, offset);
}

void Mmio32Write(const GpuInfo& g, u64 offset, u32 value)
{
    IntelReg32Write(g, offset, value);
}

// True when the engine has executed everything up to byte offset `tail`.
// RING_HEAD counts its wraps above the offset, so the raw values stop matching
// after the first trip around the ring. All ones is a GPU that is gone.
bool RingHeadReached(u32 head, u32 tail)
{
    return head != 0xFFFFFFFFu && (head & kIntelRingHeadAddrMask) == tail;
}

// Request STOP_RING via masked RING_MI_MODE, wait for MODE_IDLE, then clear
// RCS_CTL and confirm readback. Returns true ONLY when the engine explicitly
// confirmed MODE_IDLE and RCS_CTL.ENABLE == 0 (rejecting 0xFFFFFFFF dead decode).
bool StopAndQuiesceRcsRing(const GpuInfo& g)
{
    Mmio32Write(g, kIntelRcsMiMode, (kIntelStopRing << 16u) | kIntelStopRing);
    constexpr u64 kStopTimeoutNs = 5ull * 1000ull * 1000ull;
    constexpr u32 kStopIterCap = 16384u;
    const u64 start_ns = ::duetos::time::MonotonicNs();
    bool mode_idle = false;
    for (u32 iter = 0u; iter < kStopIterCap; ++iter)
    {
        const u32 mi_mode = Mmio32(g, kIntelRcsMiMode);
        if (mi_mode != 0xFFFFFFFFu && (mi_mode & kIntelModeIdle) != 0u)
        {
            mode_idle = true;
            break;
        }
        CpuPause();
        if (start_ns != 0u)
        {
            const u64 now_ns = ::duetos::time::MonotonicNs();
            if (now_ns > start_ns && (now_ns - start_ns) > kStopTimeoutNs)
                break;
        }
    }
    Mmio32Write(g, kIntelRcsCtl, 0u);
    const u32 ctl_rb = Mmio32(g, kIntelRcsCtl);
    const u32 mi_rb = Mmio32(g, kIntelRcsMiMode);
    if (!mode_idle || ctl_rb == 0xFFFFFFFFu || (ctl_rb & kIntelRingEnable) != 0u || mi_rb == 0xFFFFFFFFu ||
        (mi_rb & kIntelModeIdle) == 0u)
    {
        return false;
    }
    Mmio32Write(g, kIntelRcsStart, 0u);
    Mmio32Write(g, kIntelRcsHead, 0u);
    Mmio32Write(g, kIntelRcsTail, 0u);
    return true;
}

// Give the live ring up for the boot: stop it, let the GT sleep again, and
// refuse every later submission. The ring pages stay allocated.
void RetireRcsRing(const GpuInfo& g)
{
    // First: a fill can time out while a restart runs Bringup, which must never
    // see the ring gone but not retired.
    SetFlag(g_ring_retired, true);
    (void)StopAndQuiesceRcsRing(g);
    ForcewakePutForRing(g);
    SetFlag(g_brought_up, false);
    g_blt_color_fill_verified = false;
}

// Prove the ring Bringup just started: a store, a batch, a 2D fill. A fill is
// the only thing the kernel uses the ring for, so without a verified one the
// ring is given up instead of holding the GT awake for nobody.
bool VerifyRcsRing(const GpuInfo& g)
{
    g_ring_check = {true, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu};
    g_ring_check.store = IntelRcsStoreImmProbe(kStoreImmCookie);
    if (g_ring_check.store == kStoreImmCookie)
    {
        g_ring_check.batch = IntelBatchExecProbe(kBatchCookie);
        g_ring_check.fill = IntelBltColorFillProbe(kBltProbeColor);
    }
    if (g_blt_color_fill_verified)
        return true;
    if (FlagIsSet(g_brought_up)) // a probe that timed out has retired it already
        RetireRcsRing(g);
    KLOG_WARN("drivers/gpu/intel", "RCS ring: no verified 2D fill; ring stopped, fills stay on the CPU");
    KLOG_DEBUG_V("drivers/gpu/intel", "RCS verify store readback", g_ring_check.store);
    KLOG_DEBUG_V("drivers/gpu/intel", "RCS verify batch readback", g_ring_check.batch);
    KLOG_DEBUG_V("drivers/gpu/intel", "RCS verify fill readback", g_ring_check.fill);
    return false;
}

// Allocate the scratch page and map it for the engine, once per boot.
bool EnsureRcsScratch(const GpuInfo& g)
{
    if (g_rcs_scratch_ggtt != 0)
        return true;
    auto r = mm::AllocDmaCoherent(0x1000u, mm::Zone::Dma32);
    if (!r.has_value())
        return false;
    const u64 va = GgttMapPage(g, r.value().phys);
    if (va == 0)
    {
        mm::FreeDmaCoherent(r.value());
        return false;
    }
    g_rcs_scratch = r.value();
    g_rcs_scratch_ggtt = va;
    return true;
}

// Map the FUSE_STRAP DISPLAY_FUSE field (bits 0..3) to a coarse
// display-version tag. Real i915 reads many more fuse bits; this
// is just a boot-log breadcrumb so the operator sees that the
// driver knows what flavour of GT it's looking at.
const char* FuseDisplayTag(u32 fuse)
{
    const u32 disp = fuse & 0xF;
    switch (disp)
    {
    case 0x0:
        return "disp-disabled";
    case 0x1:
        return "disp-1pipe";
    case 0x2:
        return "disp-2pipe";
    case 0x3:
        return "disp-3pipe";
    default:
        return "disp-unknown";
    }
}

bool BltSurfacePhysicalRangeValid(const BltSurfaceDescriptor& surface)
{
    if (surface.phys == 0 || (surface.phys & 0xFFFu) != 0 || surface.cpu_virt == nullptr)
        return false;
    if (surface.geometry.bytes == 0)
        return false;
    return surface.geometry.bytes - 1u <= ~0ull - surface.phys;
}

u64 MapBltSurface(const BltSurfaceDescriptor& surface)
{
    const u64 bytes = surface.geometry.bytes;
    if (g_blt_surface_mapping.phys == surface.phys && g_blt_surface_mapping.bytes >= bytes)
        return g_blt_surface_mapping.gpu_va;
    if (bytes > ~0ull - (mm::kPageSize - 1u))
        return 0;

    const u64 pages = (bytes + (mm::kPageSize - 1u)) >> mm::kPageSizeLog2;
    u64 first_va = 0;
    for (u64 page = 0; page < pages; ++page)
    {
        const u64 page_offset = page << mm::kPageSizeLog2;
        if (page_offset > ~0ull - surface.phys)
            return 0;
        const u64 gpu_va = GgttMapPage(*g_intel_info, surface.phys + page_offset);
        if (gpu_va == 0)
            return 0;
        if (page == 0)
            first_va = gpu_va;
        else if (gpu_va != first_va + page_offset)
            return 0;
    }

    g_blt_surface_mapping = {surface.phys, bytes, first_va};
    return first_va;
}

bool CmdlineHasBareToken(const char* cmdline, const char* token)
{
    if (cmdline == nullptr || token == nullptr || token[0] == '\0')
        return false;
    u64 tok_len = 0;
    while (token[tok_len] != '\0')
        ++tok_len;
    const char* p = cmdline;
    while (*p != '\0')
    {
        while (*p == ' ' || *p == '\t')
            ++p;
        if (*p == '\0')
            break;
        const char* start = p;
        while (*p != '\0' && *p != ' ' && *p != '\t')
            ++p;
        const u64 span = static_cast<u64>(p - start);
        if (span == tok_len)
        {
            bool eq = true;
            for (u64 i = 0; i < tok_len; ++i)
            {
                if (start[i] != token[i])
                {
                    eq = false;
                    break;
                }
            }
            if (eq)
                return true;
        }
    }
    return false;
}

bool QueueColorBlt(const GpuInfo& g, u64 dst_va, const BltSurfaceDescriptor& surface, u32 x, u32 y, u32 width,
                   u32 height, u32 argb, u32* new_tail_out)
{
    if (new_tail_out == nullptr)
        return false;

    const u32 cur_head = Mmio32(g, kIntelRcsHead);
    const u32 cur_tail = Mmio32(g, kIntelRcsTail);
    if (!RingHeadReached(cur_head, cur_tail) || cur_tail >= kIntelRingBytes || (cur_tail & 3u) != 0)
        return false;

    const IntelBltKind blt_kind = IntelSelectBltKind(g.device_id);
    const bool use_fast_blt = (blt_kind == IntelBltKind::FastColorBlt);
    // Legacy XY_COLOR_BLT: 7 + 3 (MI_FLUSH_DW) = 10 dwords (qword-even).
    // Gen12+ XY_FAST_COLOR_BLT: 16 + 3 (MI_FLUSH_DW) + 1 (MI_NOOP) = 20 dwords (qword-even).
    const u32 submit_dwords = use_fast_blt ? (kXyFastColorBltDwords + 4u) : (7u + 3u);

    u32* ring = static_cast<u32*>(g_rcs_ring.virt);
    const u64 ring_dwords = kIntelRingBytes / sizeof(u32);
    u64 ofs = cur_tail / sizeof(u32);
    if (ofs + submit_dwords > ring_dwords)
    {
        while (ofs < ring_dwords)
            ring[ofs++] = kIntelMiNoop;
        ofs = 0;
    }

    if (use_fast_blt)
    {
        const bool target_sysmem = IntelForcewakeProfile(g.device_id).is_discrete;
        const FastColorBltPacket fblt =
            EncodeFastColorBlt(dst_va, surface.geometry.pitch_bytes, x, y, x + width, y + height, argb, target_sysmem);
        for (u32 i = 0; i < kXyFastColorBltDwords; ++i)
            ring[ofs + i] = fblt.dw[i];
        ring[ofs + kXyFastColorBltDwords] = kMiFlushDw;
        ring[ofs + kXyFastColorBltDwords + 1u] = 0;
        ring[ofs + kXyFastColorBltDwords + 2u] = 0;
        ring[ofs + kXyFastColorBltDwords + 3u] = kIntelMiNoop;
    }
    else
    {
        const ColorBltPacket blt =
            EncodeColorBlt(dst_va, surface.geometry.pitch_bytes, x, y, x + width, y + height, argb);
        for (u32 i = 0; i < 7u; ++i)
            ring[ofs + i] = blt.dw[i];
        ring[ofs + 7u] = kMiFlushDw;
        ring[ofs + 8u] = 0;
        ring[ofs + 9u] = 0;
    }

    const u32 new_tail = static_cast<u32>(((ofs + submit_dwords) * sizeof(u32)) % kIntelRingBytes);
    mm::DmaSyncForDevice(g_rcs_ring, 0, kIntelRingBytes);
    Mmio32Write(g, kIntelRcsTail, new_tail);
    *new_tail_out = new_tail;
    return true;
}

bool PollColorBlt(const GpuInfo& g, u32 new_tail)
{
    constexpr u64 kTimeoutNs = 100ull * 1000ull * 1000ull;
    constexpr u32 kIterCap = 1u << 20;

    const u64 start_ns = ::duetos::time::MonotonicNs();
    for (u32 iter = 0; iter < kIterCap; ++iter)
    {
        if (RingHeadReached(Mmio32(g, kIntelRcsHead), new_tail))
            return true;
        CpuPause();
        if (start_ns != 0)
        {
            const u64 now_ns = ::duetos::time::MonotonicNs();
            if (now_ns > start_ns && (now_ns - start_ns) > kTimeoutNs)
                break;
        }
    }
    return false;
}

} // namespace

bool IntelSafeModeEnabled()
{
    const char* cmdline = ::duetos::core::FindBootCmdline(0);
    if (cmdline == nullptr)
        return false;
    return ::duetos::core::CmdlineMatches(cmdline, "intel_safe", "1") || CmdlineHasBareToken(cmdline, "intel_safe") ||
           ::duetos::core::CmdlineMatches(cmdline, "hw-safe", "1") || CmdlineHasBareToken(cmdline, "nomodeset") ||
           ::duetos::core::CmdlineMatches(cmdline, "nomodeset", "1");
}

bool IntelQueryGucCaps(const GpuInfo& g, GucArchProfile* out_profile, GucAdsLayout* out_ads)
{
    if (g.vendor_id != kVendorIntel)
        return false;
    const GucArchProfile prof = GucProfileForDevice(g.device_id);
    if (!prof.guc_submission_supported)
        return false;
    GucAdsLayout ads{};
    if (!GucAdsBuildLayout(g.device_id, &ads))
        return false;
    if (out_profile != nullptr)
        *out_profile = prof;
    if (out_ads != nullptr)
        *out_ads = ads;
    return true;
}

const IntelGucRuntimeState& IntelGetGucRuntimeState()
{
    return g_guc_runtime_state;
}

::duetos::core::Result<void> IntelPrepareGucBatchPlan(const GpuInfo& g, u64 bb_ggtt_addr, u32 lrc_id,
                                                      GucSubmissionPlan* out)
{
    if (out == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    *out = GucSubmissionPlan{};

    // Fail-closed gate: safe mode, non-Intel, unverified silicon, or pre-Gen12
    // GPUs return Unsupported with zero MMIO reads or writes.
    if (IntelSafeModeEnabled())
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
    if (g.vendor_id != kVendorIntel)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
    if (!IntelForcewakeProfile(g.device_id).verified_gen)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};

    GucArchProfile prof{};
    GucAdsLayout ads{};
    if (!IntelQueryGucCaps(g, &prof, &ads))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};

    // Validate GGTT batch buffer address (non-zero, qword-aligned, < 4 GiB) and context ID.
    if (bb_ggtt_addr == 0ull || (bb_ggtt_addr & 7ull) != 0ull || (bb_ggtt_addr >> 32u) != 0ull)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (lrc_id >= kGucMaxContextId)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    GucLrcDescriptor lrc{};
    u64 lrc_desc64 = 0ull;
    if (!GucBuildLrcTemplate(g.device_id, lrc_id, GucEngineClass::Render, 0u, /*privileged=*/true, &lrc, &lrc_desc64))
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    // 3-dword MI_BATCH_BUFFER_START (GGTT) + 1-dword MI_NOOP = 16 bytes (qword-aligned).
    constexpr u32 kBatchRingTailBytes = 16u;
    const u16 sched_fence = NextGucPlanFence();
    const u16 submit_fence = NextGucPlanFence();

    GucCtbHeader sched_hdr{};
    u32 sched_payload[kGucSchedContextModePayloadDwords]{};
    const GucSchedContextModeArgs sched_args{lrc_id, /*enable=*/true, /*immediate=*/true};
    if (GucBuildSchedContextModeSet(sched_args, sched_fence, &sched_hdr, sched_payload) != GucCtbStatus::Ok)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    GucCtbHeader submit_hdr{};
    u32 submit_payload[kGucContextSubmitPayloadDwords]{};
    const GucContextSubmitArgs submit_args{lrc_id, kBatchRingTailBytes, static_cast<u32>(submit_fence)};
    if (GucBuildContextSubmit(submit_args, submit_fence, &submit_hdr, submit_payload) != GucCtbStatus::Ok)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    out->valid = true;
    out->doorbell_mmio_written = false; // strictly fail-closed: zero MMIO writes
    out->device_id = g.device_id;
    out->profile = prof;
    out->ads = ads;
    out->lrc = lrc;
    out->lrc_desc64 = lrc_desc64;
    out->batch_buffer_ggtt = bb_ggtt_addr;
    out->batch_start = EncodeBatchBufferStart(bb_ggtt_addr, /*ggtt=*/true);
    out->ring_tail_bytes = kBatchRingTailBytes;

    out->sched_mode_hdr = sched_hdr;
    out->sched_mode_transport_dw = GucEncodeTransportWord(sched_hdr);
    out->sched_mode_hxg_dw = GucEncodeHxgWord(sched_hdr);
    for (u32 i = 0u; i < kGucSchedContextModePayloadDwords; ++i)
        out->sched_mode_payload[i] = sched_payload[i];

    out->submit_hdr = submit_hdr;
    out->submit_transport_dw = GucEncodeTransportWord(submit_hdr);
    out->submit_hxg_dw = GucEncodeHxgWord(submit_hdr);
    for (u32 i = 0u; i < kGucContextSubmitPayloadDwords; ++i)
        out->submit_payload[i] = submit_payload[i];

    ++g_guc_runtime_state.prepared_plans;
    return {};
}

::duetos::core::Result<void> IntelRingGucDoorbell(const GpuInfo& g, const GucSubmissionPlan& plan)
{
    if (!plan.valid || plan.device_id != g.device_id)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (IntelSafeModeEnabled() || g.vendor_id != kVendorIntel || !IntelForcewakeProfile(g.device_id).verified_gen)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
    // Real-silicon GuC firmware upload & doorbell MMIO writes remain strictly
    // fail-closed until validated on real hardware.
    return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
}

void Probe(GpuInfo& g)
{
    const bool safe_mode = IntelSafeModeEnabled();
    g_guc_runtime_state = IntelGucRuntimeState{};
    g_guc_runtime_state.probed = true;
    g_guc_runtime_state.safe_mode = safe_mode;
    g_guc_runtime_state.device_id = g.device_id;
    g_guc_runtime_state.doorbell_armed = false;

    if (g.mmio_virt == nullptr)
    {
        arch::SerialWrite("[gpu/intel] BAR0 not mapped — probe skipped\n");
        return;
    }

    const u32 dword0 = Mmio32(g, kIntelRegGenInfo);
    g.probe_reg = dword0;
    g.mmio_live = (dword0 != 0xFFFFFFFFu);
    g_guc_runtime_state.mmio_live = g.mmio_live;
    if (!g.mmio_live)
    {
        // Same dead-chip shape as iwlwifi/mt76: a register reads
        // back all-ones, meaning BAR is unmapped or the device is
        // wedged before bring-up could touch it. Route through
        // klog so the ring buffer captures the GPU absence cause.
        KLOG_ERROR("drivers/gpu/intel", "BAR0[0]=0xFFFFFFFF — MMIO decode failed");
        return;
    }

    const u32 fuse = Mmio32(g, kIntelRegFuseStrap);
    const u32 gfx_mode = Mmio32(g, kIntelRegGfxMode);
    const u32 pwr = Mmio32(g, kIntelRegPwrWellCtl2);

    arch::SerialWrite("[gpu/intel] gen_info=");
    arch::SerialWriteHex(dword0);
    arch::SerialWrite(" fuse_strap=");
    arch::SerialWriteHex(fuse);
    arch::SerialWrite(" (");
    arch::SerialWrite(FuseDisplayTag(fuse));
    arch::SerialWrite(") gfx_mode=");
    arch::SerialWriteHex(gfx_mode);
    arch::SerialWrite(" pwr_well_ctl2=");
    arch::SerialWriteHex(pwr);
    arch::SerialWrite("\n");

    // Optional: if the operator has installed an Intel GSC firmware
    // image at /lib/firmware/duetos/open/intel-gsc/gsc.bin (or under
    // the vendor namespace), parse it and log the partition summary.
    // We don't yet push the image to the GSC over MEI, so the parse
    // is purely advisory — it tells the operator that a firmware
    // they're carrying around is structurally valid and which
    // partitions it claims. A future MEI-driver slice will turn
    // this into the actual update path.
    {
        ::duetos::core::FwLoadRequest req{};
        req.vendor = "intel-gsc";
        req.basename = "gsc.bin";
        req.min_bytes = kIntelGscFptHeaderBytes + kIntelGscFptEntryBytes;
        req.max_bytes = 0; // accept any size up to u32 max
        auto fw = ::duetos::core::FwLoad(req);
        if (fw.has_value())
        {
            IntelGscFwParsed parsed{};
            auto pr = IntelGscFwParse(fw.value().data, fw.value().size, &parsed);
            if (pr.has_value())
                IntelGscFwLog(parsed);
            else
                KLOG_WARN("drivers/gpu/intel", "GSC firmware image present but parse failed");
            ::duetos::core::FwRelease(fw.value());
        }
    }

    // Probe for the GuC (Graphics microController) and HuC (HEVC
    // microController) firmware blobs. Intel ships these for every
    // Gen9+ GPU; the GuC owns command-submission scheduling and
    // power management, the HuC accelerates HEVC encode. The Linux
    // i915 / Xe drivers lazy-load both during ring bring-up.
    //
    // We use the shared `gpu::ProbeFirmwareBlob` helper so the
    // three tier-1 drivers stay consistent on which firmware was
    // found and how it gets reported. Loads are advisory — the
    // lookup names which firmware files an operator has dropped
    // under /lib/firmware/duetos/open/intel-gpu/ , and the boot
    // log records each hit so a follow-up bring-up slice knows
    // what's available. Misses are silent (the firmware loader's
    // own trace ring records every attempt).
    ProbeFirmwareBlob("intel-gpu", "[gpu/intel]", "guc.bin");
    ProbeFirmwareBlob("intel-gpu", "[gpu/intel]", "huc.bin");

    // Read-only GuC capability, ADS layout, CTB sizing & LRC template summary (zero MMIO writes).
    {
        GucArchProfile guc_prof{};
        GucAdsLayout guc_ads{};
        if (IntelQueryGucCaps(g, &guc_prof, &guc_ads))
        {
            g_guc_runtime_state.supported = true;
            g_guc_runtime_state.profile = guc_prof;
            g_guc_runtime_state.ads = guc_ads;
            g_guc_runtime_state.ctb_desc_bytes = static_cast<u32>(sizeof(GucCtbDesc));
            g_guc_runtime_state.h2g_ring_dwords = kGucDefaultH2gRingDwords;
            g_guc_runtime_state.g2h_ring_dwords = kGucDefaultG2hRingDwords;
            (void)GucBuildLrcTemplate(g.device_id, 0u, GucEngineClass::Render, 0u, /*privileged=*/true,
                                      &g_guc_runtime_state.lrc_template, &g_guc_runtime_state.lrc_desc64_template);
            arch::SerialWrite("[gpu/intel/guc] caps abi=");
            arch::SerialWriteHex(guc_prof.abi_major);
            arch::SerialWrite(" ads_bytes=");
            arch::SerialWriteHex(guc_ads.total_bytes);
            arch::SerialWrite(" ccs=");
            arch::SerialWrite(guc_prof.supports_compute_class ? "yes\n" : "no\n");
        }
    }

    // Slice 5: detect connected panels by reading their EDID over GMBUS + DP-AUX.
    // Real-HW only — gated on !intel_safe and verified Intel generation.
    if (!safe_mode && IntelForcewakeProfile(g.device_id).verified_gen)
    {
        IntelDisplayProbe(g);
    }
}

::duetos::core::Result<void> Bringup(GpuInfo& g)
{
    KLOG_TRACE_SCOPE("drivers/gpu/intel", "Bringup");
    if (FlagIsSet(g_brought_up))
        return ::duetos::core::Err{::duetos::core::ErrorCode::AlreadyExists};
    if (FlagIsSet(g_ring_retired))
    {
        KLOG_INFO("drivers/gpu/intel", "RCS ring was given up earlier this boot; left alone");
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
    }
    if (g.vendor_id != kVendorIntel || g.mmio_virt == nullptr || !g.mmio_live)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};
    if (IntelSafeModeEnabled())
    {
        arch::SerialWrite("[gpu/intel] intel_safe mode active — ring bring-up skipped\n");
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
    }
    const ForcewakeProfile fw_prof = IntelForcewakeProfile(g.device_id);
    if (!fw_prof.verified_gen)
    {
        arch::SerialWrite("[gpu/intel] unverified Intel device_id — ring bring-up skipped\n");
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
    }

    // Allocate the RCS ring backing and map it into the GGTT. RCS_START is
    // always a GGTT address: the engine has no physical mode, so a physical
    // address there makes it fetch commands from whatever page the firmware
    // mapped at that offset.
    // The frame allocator zeroes the buffer, so the ring already
    // holds 1024 `MI_NOOP` (= 0x00000000) entries on return.
    auto r = mm::AllocDmaCoherent(kIntelRingBytes, mm::Zone::Dma32);
    if (!r.has_value())
        return ::duetos::core::Err{r.error()};
    const u64 ring_va = (GgttInit(g) != 0) ? GgttMapPage(g, r.value().phys) : 0;
    if (ring_va == 0)
    {
        mm::FreeDmaCoherent(r.value());
        KLOG_WARN("drivers/gpu/intel", "no GGTT mapping for the RCS ring; ring left alone");
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
    }
    g_rcs_ring = r.value();

    arch::SerialWrite("[gpu/intel] rcs_ring_phys=");
    arch::SerialWriteHex(g_rcs_ring.phys);
    arch::SerialWrite(" bytes=");
    arch::SerialWriteHex(kIntelRingBytes);
    arch::SerialWrite("\n");

    // Program the ring. Sequence matches i915
    // `intel_ring_submission.c::__ring_context_init` minus the
    // GuC / context-state bits we don't have:
    //   1) Drain any prior ring state — CTL=0 first.
    //   2) Reset head + tail to the start of the buffer.
    //   3) Point RCS_START at the ring's GGTT address (4 KiB aligned).
    //   4) Re-enable with the length encoded in the high bits:
    //      `length` is (#pages - 1) << 12 — for a 1-page ring
    //      that's 0, AND the enable bit.
    //
    // Slice 1 precondition: real silicon power-gates the GT register
    // block, so hold forcewake on RENDER+GT (the two domains the RCS
    // 0x2000 block straddles) and un-stop the ring before programming
    // it — otherwise the writes below are dropped on metal. Held while the
    // ring lives; every path that gives it up releases both. Reached only on
    // a live Intel BAR0 (QEMU never gets here), and on a forcewake-ack miss
    // the HEAD poll below still reports the failure uniformly, so we don't
    // early-return.
    ForcewakeGetForRing(g);
    IntelRingUnstop(g);

    Mmio32Write(g, kIntelRcsCtl, 0);
    Mmio32Write(g, kIntelRcsTail, 0);
    Mmio32Write(g, kIntelRcsHead, 0);
    Mmio32Write(g, kIntelRcsStart, static_cast<u32>(ring_va));
    const u32 ctl = (static_cast<u32>(kIntelRingBytes - 0x1000u) & kIntelRingLengthMask) | kIntelRingEnable;
    Mmio32Write(g, kIntelRcsCtl, ctl);

    // Submit: bump TAIL past the first kNoopBatch entries. The ring
    // was zero-filled by the frame allocator, so the buffer already
    // contains MI_NOOPs (opcode 0x00000000) at every dword from
    // offset 0 onward. We still call DmaSyncForDevice to flush any
    // speculative write the CPU may have queued through the cached
    // alias — on x86 this is a compiler barrier; on a future ARM64
    // port it's the cache maintenance op that makes the buffer
    // device-visible.
    constexpr u32 kNoopBatch = 64;
    constexpr u32 kSubmitBytes = kNoopBatch * 4;
    static_assert(kSubmitBytes < kIntelRingBytes, "noop submission must fit inside the ring");

    mm::DmaSyncForDevice(g_rcs_ring, 0, kSubmitBytes);
    Mmio32Write(g, kIntelRcsTail, kSubmitBytes);

    // Poll HEAD until it reaches TAIL or 100 ms elapses, whichever
    // comes first. Each pause + load is ~50-100 ns on a modern
    // Intel core, so the iteration cap (~1M) is roughly the same
    // wall-clock bound — we keep both because MonotonicNs() returns
    // 0 if Timekeeper hasn't selected a source yet, in which case
    // the iteration cap is the only thing standing between us and
    // an infinite loop.
    constexpr u64 kTimeoutNs = 100ull * 1000ull * 1000ull;
    constexpr u32 kIterCap = 1u << 20;
    const u64 start_ns = ::duetos::time::MonotonicNs();
    u32 head = 0;
    bool ring_live = false;
    for (u32 iter = 0; iter < kIterCap; ++iter)
    {
        head = Mmio32(g, kIntelRcsHead);
        if (RingHeadReached(head, kSubmitBytes))
        {
            ring_live = true;
            break;
        }
        CpuPause();
        if (start_ns != 0)
        {
            const u64 now_ns = ::duetos::time::MonotonicNs();
            if (now_ns > start_ns && (now_ns - start_ns) > kTimeoutNs)
                break;
        }
    }

    if (!ring_live)
    {
        // Bring-up did not converge. The ring is given up like one that fails
        // later: a restart must not arm it again. Stop the RCS ring and confirm MODE_IDLE +
        // CTL==0 before freeing the DMA ring; if the engine does not confirm
        // quiescence, quarantine the ring pages for the boot to prevent DMA UAF.
        SetFlag(g_ring_retired, true);
        const bool quiesced = StopAndQuiesceRcsRing(g);
        const u32 final_head = Mmio32(g, kIntelRcsHead);
        const u32 final_tail = Mmio32(g, kIntelRcsTail);
        const u32 final_ctl = Mmio32(g, kIntelRcsCtl);
        ForcewakePutForRing(g);
        KBP_PROBE_V(::duetos::debug::ProbeId::kGpuRingBringupFail, final_head);
        KLOG_WARN_V("drivers/gpu/intel", "RCS ring head never caught tail (head)", final_head);
        KLOG_DEBUG_V("drivers/gpu/intel", "RCS final tail", final_tail);
        KLOG_DEBUG_V("drivers/gpu/intel", "RCS final ctl", final_ctl);
        KLOG_DEBUG_V("drivers/gpu/intel", "RCS ring phys", g_rcs_ring.phys);
        if (quiesced)
        {
            mm::FreeDmaCoherent(g_rcs_ring);
        }
        else
        {
            KLOG_WARN("drivers/gpu/intel", "RCS ring failed to quiesce on timeout; quarantining DMA ring pages");
            QuarantineDma(g_rcs_ring);
        }
        g_rcs_ring = {};
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
    }

    g_intel_info_storage = g;
    g_intel_info = &g_intel_info_storage;
    SetFlag(g_brought_up, true); // after what its readers use
    arch::SerialWrite("[gpu/intel/rcs] ring online head=tail=");
    arch::SerialWriteHex(head);
    arch::SerialWrite(" ctl=");
    arch::SerialWriteHex(ctl);
    arch::SerialWrite(" ggtt=");
    arch::SerialWriteHex(ring_va);
    arch::SerialWrite("\n");
    if (!VerifyRcsRing(g_intel_info_storage))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
    return {};
}

u32 IntelRcsStoreImmProbe(u32 value)
{
    if (!FlagIsSet(g_brought_up) || g_intel_info == nullptr || g_rcs_ring.virt == nullptr)
        return 0xFFFFFFFFu;

    if (!EnsureRcsScratch(*g_intel_info))
    {
        KLOG_WARN("drivers/gpu/intel", "RCS store-imm: no scratch page");
        return 0xFFFFFFFFu;
    }

    // MI_STORE_DWORD_IMM, 4 dwords: opcode, address bits 31:0, address bits
    // 63:32, data.
    u32* ring = static_cast<u32*>(g_rcs_ring.virt);
    const u64 ring_dwords = kIntelRingBytes / 4u;

    // Write the packet starting at the position one after the
    // previous TAIL. The bring-up advanced TAIL to kSubmitBytes
    // (= 64 dwords). We append after that, wrapping if needed.
    const u32 cur_tail = Mmio32(*g_intel_info, kIntelRcsTail);
    u64 ofs_dw = (cur_tail / 4u) % ring_dwords;
    if (ofs_dw + 4 > ring_dwords)
    {
        // Not enough room before wrap — pad with NOOPs to the end
        // and start fresh at offset 0. This keeps the engine
        // executing the right opcodes regardless of where we land
        // in the ring.
        while (ofs_dw < ring_dwords)
            ring[ofs_dw++] = kIntelMiNoop;
        ofs_dw = 0;
    }
    ring[ofs_dw + 0] = kIntelMiStoreDwordImm;
    ring[ofs_dw + 1] = static_cast<u32>(g_rcs_scratch_ggtt & 0xFFFFFFFFu);
    ring[ofs_dw + 2] = static_cast<u32>(g_rcs_scratch_ggtt >> 32);
    ring[ofs_dw + 3] = value;
    const u32 new_tail = static_cast<u32>(((ofs_dw + 4u) * 4u) % kIntelRingBytes);

    // Zero the scratch dword so a read-back of the old value
    // doesn't mask a failed store.
    auto* scratch = static_cast<volatile u32*>(g_rcs_scratch.virt);
    *scratch = 0xDEADBEEFu;

    mm::DmaSyncForDevice(g_rcs_ring, 0, kIntelRingBytes);
    Mmio32Write(*g_intel_info, kIntelRcsTail, new_tail);

    // Poll HEAD until it catches the new TAIL or 100 ms elapses.
    constexpr u64 kTimeoutNs = 100ull * 1000ull * 1000ull;
    constexpr u32 kIterCap = 1u << 20;
    const u64 start_ns = ::duetos::time::MonotonicNs();
    bool engine_advanced = false;
    for (u32 iter = 0; iter < kIterCap; ++iter)
    {
        if (RingHeadReached(Mmio32(*g_intel_info, kIntelRcsHead), new_tail))
        {
            engine_advanced = true;
            break;
        }
        CpuPause();
        if (start_ns != 0)
        {
            const u64 now = ::duetos::time::MonotonicNs();
            if (now > start_ns && (now - start_ns) > kTimeoutNs)
                break;
        }
    }
    if (!engine_advanced)
    {
        KLOG_WARN("drivers/gpu/intel", "RCS store-imm: HEAD did not catch TAIL");
        return 0xFFFFFFFFu;
    }

    // Sync the scratch back to the CPU and read it. If MI_STORE_DWORD_IMM
    // executed correctly, the scratch holds `value`.
    mm::DmaSyncForCpu(g_rcs_scratch, 0, 4u);
    return *scratch;
}

u32 IntelBatchExecProbe(u32 cookie)
{
    // Escalation rung 3: prove GGTT translation + batch dispatch +
    // execution together. We map a batch page into the GGTT, fill it
    // with [MI_STORE_DWORD_IMM(scratch, cookie) ; MI_BATCH_BUFFER_END],
    // and dispatch it from the ring via MI_BATCH_BUFFER_START(GGTT).
    // If the engine fetched the batch through the GGTT and ran it, the
    // scratch dword reads back `cookie`.
    if (!FlagIsSet(g_brought_up) || g_intel_info == nullptr || g_rcs_ring.virt == nullptr || !GgttReady())
        return 0xFFFFFFFFu;
    const GpuInfo& g = *g_intel_info;

    if (!EnsureRcsScratch(g))
        return 0xFFFFFFFFu;
    auto* scratch = static_cast<volatile u32*>(g_rcs_scratch.virt);
    *scratch = 0xDEADBEEFu;

    auto br = mm::AllocDmaCoherent(0x1000u, mm::Zone::Normal);
    if (!br.has_value())
        return 0xFFFFFFFFu;
    mm::DmaBuffer batch = br.value();
    const u64 batch_va = GgttMapPage(g, batch.phys);
    if (batch_va == 0)
    {
        mm::FreeDmaCoherent(batch);
        return 0xFFFFFFFFu;
    }

    // Build the batch: store the cookie to the scratch dword, then end.
    u32* b = static_cast<u32*>(batch.virt);
    b[0] = kIntelMiStoreDwordImm;
    b[1] = static_cast<u32>(g_rcs_scratch_ggtt & 0xFFFFFFFFu);
    b[2] = static_cast<u32>(g_rcs_scratch_ggtt >> 32);
    b[3] = cookie;
    b[4] = kMiBatchBufferEnd;
    mm::DmaSyncForDevice(batch, 0, 0x1000u);

    // Append MI_BATCH_BUFFER_START to the ring (pad to a qword-even
    // 4-dword slot with one MI_NOOP), then ring the TAIL doorbell.
    const BatchStartPacket pkt = EncodeBatchBufferStart(batch_va, /*ggtt=*/true);
    u32* ring = static_cast<u32*>(g_rcs_ring.virt);
    const u64 ring_dwords = kIntelRingBytes / 4u;
    const u32 cur_tail = Mmio32(g, kIntelRcsTail);
    u64 ofs = (cur_tail / 4u) % ring_dwords;
    if (ofs + 4 > ring_dwords)
    {
        while (ofs < ring_dwords)
            ring[ofs++] = kIntelMiNoop;
        ofs = 0;
    }
    ring[ofs + 0] = pkt.dw[0];
    ring[ofs + 1] = pkt.dw[1];
    ring[ofs + 2] = pkt.dw[2];
    ring[ofs + 3] = kIntelMiNoop;
    const u32 new_tail = static_cast<u32>(((ofs + 4u) * 4u) % kIntelRingBytes);
    mm::DmaSyncForDevice(g_rcs_ring, 0, kIntelRingBytes);
    Mmio32Write(g, kIntelRcsTail, new_tail);

    constexpr u64 kTimeoutNs = 100ull * 1000ull * 1000ull;
    constexpr u32 kIterCap = 1u << 20;
    const u64 start_ns = ::duetos::time::MonotonicNs();
    bool advanced = false;
    for (u32 iter = 0; iter < kIterCap; ++iter)
    {
        if (RingHeadReached(Mmio32(g, kIntelRcsHead), new_tail))
        {
            advanced = true;
            break;
        }
        CpuPause();
        if (start_ns != 0)
        {
            const u64 now = ::duetos::time::MonotonicNs();
            if (now > start_ns && (now - start_ns) > kTimeoutNs)
                break;
        }
    }
    if (!advanced)
    {
        // Timeout: halt/disarm the RCS ring and quarantine the GGTT-mapped batch
        // page instead of freeing it while delayed GPU fetches may still target it.
        RetireRcsRing(g);
        QuarantineDma(batch);
        KLOG_WARN("drivers/gpu/intel",
                  "RCS batch-exec: HEAD did not catch TAIL; ring halted and batch DMA page quarantined");
        return 0xFFFFFFFFu;
    }
    mm::DmaSyncForCpu(g_rcs_scratch, 0, 4u);
    const u32 readback = *scratch;
    // HEAD at TAIL is no proof that the batch ran when its cookie is not there:
    // the engine may still fetch from the page (see IntelBltColorFillProbe).
    if (readback != cookie)
    {
        QuarantineDma(batch);
        return readback;
    }
    // The batch's GGTT slot leaks (one high-window entry) — acceptable
    // for a one-shot boot probe; the page itself is freed.
    mm::FreeDmaCoherent(batch);
    return readback;
}

u32 IntelBltColorFillProbe(u32 argb)
{
    // Escalation rung 4: the first ACCELERATED workload. GGTT-map an
    // OFFSCREEN 32-bpp page, XY_COLOR_BLT a solid colour into it, flush,
    // and read pixel[0] back over the CPU mapping. Never touches the
    // live framebuffer (the safe pre-scanout proof).
    // GAP: 2D commands belong on the blitter ring; the render ring may refuse
    // them, and fills then stay on the CPU - revisit with the BCS ring
    // (Roadmap, Intel iGPU command submission, slice 4). 0xFFFFFFFF on
    // not-ready / failure. Gated; real-HW only.
    if (!FlagIsSet(g_brought_up) || g_intel_info == nullptr || g_rcs_ring.virt == nullptr || !GgttReady())
        return 0xFFFFFFFFu;
    const GpuInfo& g = *g_intel_info;

    auto sr = mm::AllocDmaCoherent(0x1000u, mm::Zone::Normal);
    if (!sr.has_value())
        return 0xFFFFFFFFu;
    mm::DmaBuffer surf = sr.value();
    const u64 surf_va = GgttMapPage(g, surf.phys);
    if (surf_va == 0)
    {
        mm::FreeDmaCoherent(surf);
        return 0xFFFFFFFFu;
    }
    // Pre-clear to a known non-fill value so a stale read can't pass.
    auto* px = static_cast<volatile u32*>(surf.virt);
    for (u32 i = 0; i < 0x1000u / 4u; ++i)
        px[i] = 0xDEADBEEFu;
    mm::DmaSyncForDevice(surf, 0, 0x1000u);

    // Fill an 8x1 rect at (0,0) of a one-page (4096-byte-pitch) surface,
    // selecting XY_FAST_COLOR_BLT on Gen12+/Xe/Arc/Xe2 or legacy XY_COLOR_BLT
    // on Gen9–Gen11.
    const bool use_fast_blt = (IntelSelectBltKind(g.device_id) == IntelBltKind::FastColorBlt);
    const u64 need = use_fast_blt ? (kXyFastColorBltDwords + 4u) : (7u + 3u);
    u32* ring = static_cast<u32*>(g_rcs_ring.virt);
    const u64 ring_dwords = kIntelRingBytes / 4u;
    const u32 cur_tail = Mmio32(g, kIntelRcsTail);
    u64 ofs = (cur_tail / 4u) % ring_dwords;
    if (ofs + need > ring_dwords)
    {
        while (ofs < ring_dwords)
            ring[ofs++] = kIntelMiNoop;
        ofs = 0;
    }
    if (use_fast_blt)
    {
        const bool target_sysmem = IntelForcewakeProfile(g.device_id).is_discrete;
        const FastColorBltPacket fblt = EncodeFastColorBlt(surf_va, /*pitch=*/0x1000u, 0, 0, 8, 1, argb, target_sysmem);
        for (u32 i = 0; i < kXyFastColorBltDwords; ++i)
            ring[ofs + i] = fblt.dw[i];
        ring[ofs + kXyFastColorBltDwords] = kMiFlushDw; // MI_FLUSH_DW (len 1 -> 3 dwords)
        ring[ofs + kXyFastColorBltDwords + 1u] = 0;     // post-sync address = none
        ring[ofs + kXyFastColorBltDwords + 2u] = 0;     // post-sync data = none
        ring[ofs + kXyFastColorBltDwords + 3u] = kIntelMiNoop;
    }
    else
    {
        const ColorBltPacket blt = EncodeColorBlt(surf_va, /*pitch=*/0x1000u, 0, 0, 8, 1, argb);
        for (u32 i = 0; i < 7u; ++i)
            ring[ofs + i] = blt.dw[i];
        ring[ofs + 7u] = kMiFlushDw; // MI_FLUSH_DW (len 1 -> 3 dwords)
        ring[ofs + 8u] = 0;          // post-sync address = none
        ring[ofs + 9u] = 0;          // post-sync data = none
    }
    const u32 new_tail = static_cast<u32>(((ofs + need) * 4u) % kIntelRingBytes);
    mm::DmaSyncForDevice(g_rcs_ring, 0, kIntelRingBytes);
    Mmio32Write(g, kIntelRcsTail, new_tail);

    constexpr u64 kTimeoutNs = 100ull * 1000ull * 1000ull;
    constexpr u32 kIterCap = 1u << 20;
    const u64 start_ns = ::duetos::time::MonotonicNs();
    bool advanced = false;
    for (u32 iter = 0; iter < kIterCap; ++iter)
    {
        if (RingHeadReached(Mmio32(g, kIntelRcsHead), new_tail))
        {
            advanced = true;
            break;
        }
        CpuPause();
        if (start_ns != 0)
        {
            const u64 now = ::duetos::time::MonotonicNs();
            if (now > start_ns && (now - start_ns) > kTimeoutNs)
                break;
        }
    }
    if (!advanced)
    {
        // Timeout: halt/disarm the RCS ring and quarantine the GGTT-mapped surface
        // page instead of freeing it while a delayed BLT write may still land.
        RetireRcsRing(g);
        QuarantineDma(surf);
        KLOG_WARN("drivers/gpu/intel",
                  "RCS blt-fill: HEAD did not catch TAIL; ring halted and surface DMA page quarantined");
        return 0xFFFFFFFFu;
    }
    mm::DmaSyncForCpu(surf, 0, 4u);
    const u32 readback = px[0];
    // HEAD at TAIL is no proof that the fill is over when its colour is not
    // there: it may still land, so the page must not be handed out again.
    if (readback != argb)
    {
        QuarantineDma(surf);
        return readback;
    }
    g_blt_color_fill_verified = true;
    mm::FreeDmaCoherent(surf); // GGTT slot leaks (one high-window entry) — fine for a one-shot probe
    return readback;
}

bool IntelBltColorFillVerified()
{
    return g_blt_color_fill_verified;
}

bool IntelBltColorFill(const BltSurfaceDescriptor& surface, u32 x, u32 y, u32 width, u32 height, u32 argb)
{
    if (!g_blt_color_fill_verified || !FlagIsSet(g_brought_up) || g_intel_info == nullptr ||
        g_rcs_ring.virt == nullptr || !GgttReady() || !IsBltSurfaceGeometryValid(surface.geometry) ||
        !IsBltRectValid(surface.geometry, x, y, width, height) || !BltSurfacePhysicalRangeValid(surface))
    {
        return false;
    }

    // Do not block a compositor or interrupt-context caller behind a
    // hardware poll. A concurrent BLT gets the existing CPU fallback and
    // the next compose can retry after the serialized owner leaves.
    BltSubmissionLease lease{};
    if (!lease.held)
        return false;

    const u64 dst_va = MapBltSurface(surface);
    if (dst_va == 0)
        return false;

    const mm::DmaBuffer cpu_view{static_cast<mm::PhysAddr>(surface.phys), surface.cpu_virt, surface.geometry.bytes,
                                 mm::Zone::Normal};
    mm::DmaSyncForDevice(cpu_view, 0, surface.geometry.bytes);
    u32 new_tail = 0;
    if (!QueueColorBlt(*g_intel_info, dst_va, surface, x, y, width, height, argb, &new_tail))
        return false;
    if (!PollColorBlt(*g_intel_info, new_tail))
    {
        // A timeout means the ring can no longer be trusted for this boot.
        // Halt the ring and disarm accelerated fills; callers continue with
        // their existing CPU implementation and no later operation is submitted.
        RetireRcsRing(*g_intel_info);
        KLOG_WARN("drivers/gpu/intel", "RCS blt-fill: serialized compose submission timed out; CPU fallback armed");
        return false;
    }
    mm::DmaSyncForCpu(cpu_view, 0, surface.geometry.bytes);
    return true;
}

bool IsBroughtUp()
{
    return FlagIsSet(g_brought_up);
}

void IntelRcsRingSelfTest()
{
    // Walk the GPU records and find an Intel display controller.
    // Self-tests run after `GpuInit` populates the cache, so by
    // this point every PCI display controller has been classified.
    const u64 n = GpuCount();
    bool found = false;
    for (u64 i = 0; i < n; ++i)
    {
        // Snapshot, not Gpu(i): a driver-domain restart may drop the table mid-walk.
        GpuInfo info{};
        if (!GpuSnapshot(i, &info))
            break;
        if (info.vendor_id == kVendorIntel)
        {
            found = true;
            break;
        }
    }
    if (!found)
    {
        // Typical QEMU `-vga std` / `-vga virtio` boot. Not a
        // failure — the structural sentinel CI greps for says so
        // explicitly so a regression that loses the Intel record
        // is distinguishable from a host that never had one.
        arch::SerialWrite("[gpu/intel/rcs] no Intel device — skipped\n");
        return;
    }

    // Bringup ran the probes, because a build without self-tests needs their
    // verdict too. This only reports what they found.
    if (g_ring_check.ran)
    {
        if (g_ring_check.store != kStoreImmCookie)
        {
            // The engine accepts MI_NOOP but refuses or drops the store: a
            // regression worth flagging on real Intel hardware.
            KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, g_ring_check.store);
            arch::SerialWrite("[gpu/intel/rcs] selftest FAIL (ring online but MI_STORE_DWORD_IMM readback=");
            arch::SerialWriteHex(g_ring_check.store);
            arch::SerialWrite(")\n");
            return;
        }
        arch::SerialWrite("[gpu/intel/rcs] selftest PASS (ring online, MI_STORE_DWORD_IMM verified, "
                          "scratch=0xC0DEFACE)\n");
        // Batch dispatch and the BLT have never been proven on silicon, so a
        // miss there is "not yet working", not a failed boot.
        if (g_ring_check.batch == kBatchCookie)
            arch::SerialWrite("[gpu/intel/cmds] batch-exec PASS (GGTT MI_BATCH_BUFFER_START + store, "
                              "scratch=0xBA7C0DE5)\n");
        else
        {
            arch::SerialWrite("[gpu/intel/cmds] batch-exec readback=");
            arch::SerialWriteHex(g_ring_check.batch);
            arch::SerialWrite(" (GGTT batch dispatch unverified on this part)\n");
        }
        if (g_ring_check.fill == kBltProbeColor)
            arch::SerialWrite("[gpu/intel/cmds] blt-fill PASS (XY_COLOR_BLT offscreen, pixel=0xFF00FF00)\n");
        else
        {
            arch::SerialWrite("[gpu/intel/cmds] blt-fill readback=");
            arch::SerialWriteHex(g_ring_check.fill);
            arch::SerialWrite(" (2D BLT unverified on this part; ring stopped)\n");
        }
        return;
    }

    // Intel device present but the bring-up didn't reach the live
    // state. This is the regression case — the bring-up itself
    // will have already fired `kGpuRingBringupFail` and dropped a
    // WARN, so we don't duplicate that here. We still fire
    // `kBootSelftestFail` so the canonical "boot self-test
    // regressed" GDB break catches it.
    KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, /*sub-check tag*/ 0xC51u);
    arch::SerialWrite("[gpu/intel/rcs] selftest FAIL (Intel device present, ring not online)\n");
}

#if defined(DUETOS_HOST_TEST)
void ResetStateForTest()
{
    g_brought_up = false;
    g_ring_retired = false;
    g_ring_check = {};
    g_blt_color_fill_verified = false;
    g_rcs_ring = {};
    g_rcs_scratch = {};
    g_rcs_scratch_ggtt = 0;
    g_intel_info_storage = {};
    g_intel_info = nullptr;
    g_blt_surface_mapping = {};
    g_blt_submission_busy = 0u;
    g_guc_runtime_state = {};
    g_guc_plan_fence_seq = 1u;
    for (u32 i = 0u; i < kMaxQuarantinedDma; ++i)
        g_quarantined_dma[i] = {};
    g_quarantined_dma_count = 0u;
}

u32 QuarantinedDmaCountForTest()
{
    return g_quarantined_dma_count;
}
#endif

} // namespace duetos::drivers::gpu::intel
