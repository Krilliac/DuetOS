// Hosted ASan+UBSan & MSVC /W4 /WX unit tests for Wave 25 Track 04:
//   1. Live `intel::Probe` -> `IntelGetGucRuntimeState()` & `IntelPrepareGucBatchPlan()`
//      wiring across Gen12/Xe-LP, Arc Alchemist (DG2), and Xe2 Battlemage:
//      ADS layout, CTB descriptor sizing, LRC descriptor encoding, H2G
//      SCHED_CONTEXT_MODE_SET + H2G_SUBMIT CTB packet formatting & ring
//      round-trip, and fail-closed `IntelRingGucDoorbell` (0 MMIO writes).
//   2. Fail-closed refusal (`ErrorCode::Unsupported`, 0 MMIO writes) for Gen9,
//      Gen11, unverified Intel silicon, non-Intel GPUs, and `intel_safe` /
//      `nomodeset` safe mode (also suppressing `IntelDisplayProbe`).
//   3. Live `modeset` + `display_connector` + `intel_display` multi-connector
//      coordination: `DisplayRegisterPhysicalConnector`,
//      `DisplayHandleHotplugEvent`, `DisplayGetConnectorSignalPlan`, EDID
//      preferred timing adoption + CVT fallback, DPCD CR+EQ link-training
//      parameters (HBR x2 / HBR x4 / HBR2 x4), HDMI TMDS + CTA-861 AVI
//      InfoFrame checksum/VIC/aspect encoding, and deterministic primary
//      failover (eDP -> DP -> HDMI -> Virtual -> headless).
//   4. Virtio-gpu `DisplaySetMode` live regression check (scanout reset,
//      framebuffer rebind, compose-buffer drop, and primary signal-plan sync).
//
// Linked production kernel TUs (with DUETOS_HOST_TEST=1):
//   - kernel/drivers/gpu/intel_gpu.cpp
//   - kernel/drivers/gpu/intel_guc.cpp
//   - kernel/drivers/gpu/display_connector.cpp
//   - kernel/drivers/gpu/modeset.cpp

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "core/boot_cmdline.h"
#include "drivers/gpu/display_connector.h"
#include "drivers/gpu/dpms.h"
#include "drivers/gpu/gpu.h"
#include "drivers/gpu/intel_display.h"
#include "drivers/gpu/intel_forcewake.h"
#include "drivers/gpu/intel_ggtt.h"
#include "drivers/gpu/intel_gpu.h"
#include "drivers/gpu/intel_gsc_fw.h"
#include "drivers/gpu/intel_guc.h"
#include "drivers/gpu/modeset.h"
#include "drivers/gpu/virtio_gpu.h"
#include "drivers/video/framebuffer.h"
#include "loader/firmware_loader.h"
#include "log/klog.h"
#include "mm/dma.h"
#include "time/timekeeper.h"

#include <array>
#include <cstring>
#include <vector>

using namespace duetos_host_test;
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;
using duetos::usize;

// ---------------------------------------------------------------------------
// Host stubs for kernel services referenced by intel_gpu.cpp & modeset.cpp
// ---------------------------------------------------------------------------

namespace
{

const char* g_mock_cmdline = "";
u32 g_display_probe_calls = 0u;
std::vector<duetos::drivers::gpu::GpuInfo> g_mock_gpus;

duetos::drivers::gpu::VirtioScanoutInfo g_mock_scanout{};
duetos::drivers::video::FramebufferInfo g_mock_fb{};
bool g_mock_reset_should_succeed = true;
bool g_mock_reset_degraded_mirrors = false;
duetos::u32 g_dpms_reapply_calls = 0u;
u32 g_fb_rebind_calls = 0u;
u32 g_fb_drop_compose_calls = 0u;
u32 g_mock_backing_pixels[4]{};

void StoreLe32(u8* dst, u32 v)
{
    dst[0] = static_cast<u8>(v & 0xFFu);
    dst[1] = static_cast<u8>((v >> 8u) & 0xFFu);
    dst[2] = static_cast<u8>((v >> 16u) & 0xFFu);
    dst[3] = static_cast<u8>((v >> 24u) & 0xFFu);
}

void FinalizeEdidChecksum(std::array<u8, 128>& edid)
{
    u32 sum = 0u;
    for (u32 i = 0u; i < 127u; ++i)
        sum += edid[i];
    edid[127] = static_cast<u8>((256u - (sum & 0xFFu)) & 0xFFu);
}

std::array<u8, 128> MakeEdidWithDtd(u32 pclk_khz, u16 h_act, u16 h_blk, u16 h_so, u16 h_sp, u16 v_act, u16 v_blk,
                                    u16 v_so, u16 v_sp)
{
    std::array<u8, 128> edid{};
    edid[0] = 0x00u;
    for (u32 i = 1u; i <= 6u; ++i)
        edid[i] = 0xFFu;
    edid[7] = 0x00u;
    edid[18] = 1u;
    edid[19] = 4u;
    for (u32 s = 0u; s < 8u; ++s)
    {
        edid[38u + s * 2u] = 0x01u;
        edid[38u + s * 2u + 1u] = 0x01u;
    }

    const u32 pclk10 = pclk_khz / 10u;
    const u32 ha = static_cast<u32>(h_act);
    const u32 hb = static_cast<u32>(h_blk);
    const u32 va = static_cast<u32>(v_act);
    const u32 vb = static_cast<u32>(v_blk);
    const u32 hso = static_cast<u32>(h_so);
    const u32 hsp = static_cast<u32>(h_sp);
    const u32 vso = static_cast<u32>(v_so);
    const u32 vsp = static_cast<u32>(v_sp);
    u8* d = edid.data() + 54u;
    d[0] = static_cast<u8>(pclk10 & 0xFFu);
    d[1] = static_cast<u8>((pclk10 >> 8u) & 0xFFu);
    d[2] = static_cast<u8>(ha & 0xFFu);
    d[3] = static_cast<u8>(hb & 0xFFu);
    d[4] = static_cast<u8>((((ha >> 8u) & 0x0Fu) << 4u) | ((hb >> 8u) & 0x0Fu));
    d[5] = static_cast<u8>(va & 0xFFu);
    d[6] = static_cast<u8>(vb & 0xFFu);
    d[7] = static_cast<u8>((((va >> 8u) & 0x0Fu) << 4u) | ((vb >> 8u) & 0x0Fu));
    d[8] = static_cast<u8>(hso & 0xFFu);
    d[9] = static_cast<u8>(hsp & 0xFFu);
    d[10] = static_cast<u8>(((vso & 0x0Fu) << 4u) | (vsp & 0x0Fu));
    d[11] = static_cast<u8>((((hso >> 8u) & 0x03u) << 6u) | (((hsp >> 8u) & 0x03u) << 4u) |
                            (((vso >> 4u) & 0x03u) << 2u) | ((vsp >> 4u) & 0x03u));
    d[17] = 0x1Eu; // digital separate +H +V
    FinalizeEdidChecksum(edid);
    return edid;
}

std::vector<u8> MakeMockIntelBar0()
{
    std::vector<u8> bar0(512u * 1024u, 0x5Au);
    StoreLe32(bar0.data() + duetos::drivers::gpu::intel::kIntelRegGenInfo, 0x00123456u);
    StoreLe32(bar0.data() + duetos::drivers::gpu::intel::kIntelRegGfxMode, 0x00000200u);
    StoreLe32(bar0.data() + duetos::drivers::gpu::intel::kIntelRegFuseStrap, 0x00000003u);
    StoreLe32(bar0.data() + duetos::drivers::gpu::intel::kIntelRegPwrWellCtl2, 0xC0000000u);
    return bar0;
}

duetos::drivers::gpu::GpuInfo MakeIntelGpu(u16 device_id, std::vector<u8>& bar0)
{
    duetos::drivers::gpu::GpuInfo g{};
    g.vendor_id = duetos::drivers::gpu::kVendorIntel;
    g.device_id = device_id;
    g.mmio_phys = 0xF0000000ull;
    g.mmio_size = static_cast<u64>(bar0.size());
    g.mmio_virt = bar0.data();
    return g;
}

} // namespace

namespace duetos::core
{

const char* FindBootCmdline(uptr)
{
    return g_mock_cmdline;
}

bool CmdlineMatches(const char* cmdline, const char* key, const char* want)
{
    if (cmdline == nullptr || key == nullptr || want == nullptr)
        return false;
    const usize key_len = std::strlen(key);
    const usize want_len = std::strlen(want);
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
        const usize span = static_cast<usize>(p - start);
        if (span == key_len + 1u + want_len && std::memcmp(start, key, key_len) == 0 && start[key_len] == '=' &&
            std::memcmp(start + key_len + 1u, want, want_len) == 0)
        {
            return true;
        }
    }
    return false;
}

void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}

Result<FwBlob> FwLoad(const FwLoadRequest&)
{
    return Err{ErrorCode::NotFound};
}

void FwRelease(const FwBlob&) {}

} // namespace duetos::core

namespace duetos::mm
{

::duetos::core::Result<DmaBuffer> AllocDmaCoherent(u64, Zone)
{
    return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
}

void FreeDmaCoherent(const DmaBuffer&) {}
void DmaSyncForDevice(const DmaBuffer&, u64, u64) {}
void DmaSyncForCpu(const DmaBuffer&, u64, u64) {}

} // namespace duetos::mm

namespace duetos::time
{

u64 MonotonicNs()
{
    return 0ull;
}

} // namespace duetos::time

namespace duetos::drivers::gpu
{

u64 GpuCount()
{
    return static_cast<u64>(g_mock_gpus.size());
}

const GpuInfo& Gpu(u64 index)
{
    return g_mock_gpus[static_cast<usize>(index)];
}

// GpuSnapshot is the lock-checked reader the kernel uses outside GpuInit;
// here it reads the same fake table.
bool GpuSnapshot(u64 index, GpuInfo* out, u64* count_out)
{
    if (count_out != nullptr)
        *count_out = GpuCount();
    if (out == nullptr || index >= GpuCount())
        return false;
    *out = Gpu(index);
    return true;
}

void ProbeFirmwareBlob(const char*, const char*, const char*) {}

const VirtioScanoutInfo& VirtioGpuScanoutInfo()
{
    return g_mock_scanout;
}

bool VirtioGpuScanoutSnapshot(VirtioScanoutInfo* out)
{
    if (out == nullptr)
        return false;
    *out = g_mock_scanout;
    return true;
}

bool VirtioGpuResetScanout(u32 width, u32 height)
{
    if (!g_mock_scanout.ready)
        return false;
    if (g_mock_reset_degraded_mirrors)
    {
        // Primary scanout committed at the requested geometry, then secondary
        // mirror rebind hit a transport failure (controlq faulted -> returns false).
        g_mock_scanout.width = width;
        g_mock_scanout.height = height;
        g_mock_scanout.pitch = width * 4u;
        g_mock_scanout.backing_phys = 0x20000000ull;
        g_mock_scanout.backing_bytes = static_cast<u64>(g_mock_scanout.pitch) * static_cast<u64>(height);
        g_mock_scanout.backing_va = g_mock_backing_pixels;
        return false;
    }
    if (!g_mock_reset_should_succeed)
        return false;
    g_mock_scanout.width = width;
    g_mock_scanout.height = height;
    g_mock_scanout.pitch = width * 4u;
    g_mock_scanout.backing_phys = 0x20000000ull;
    g_mock_scanout.backing_bytes = static_cast<u64>(g_mock_scanout.pitch) * static_cast<u64>(height);
    g_mock_scanout.backing_va = g_mock_backing_pixels;
    return true;
}

// modeset.cpp replays the DPMS state after it re-creates the scanout
// (the real bookkeeper is covered by test_display_power_veto).
bool DpmsReapply()
{
    ++g_dpms_reapply_calls;
    return true;
}

namespace intel
{

void IntelDisplayProbe(const GpuInfo&)
{
    ++g_display_probe_calls;
}

bool ForcewakeGetForRing(const GpuInfo&)
{
    return false;
}

void ForcewakePutForRing(const GpuInfo&) {}
void IntelRingUnstop(const GpuInfo&) {}

u64 GgttInit(const GpuInfo&)
{
    return 0ull;
}

bool GgttReady()
{
    return false;
}

u64 GgttMapPage(const GpuInfo&, u64)
{
    return 0ull;
}

::duetos::core::Result<void> IntelGscFwParse(const u8*, u32, IntelGscFwParsed*)
{
    return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
}

void IntelGscFwLog(const IntelGscFwParsed&) {}

} // namespace intel
} // namespace duetos::drivers::gpu

namespace duetos::drivers::video
{

FramebufferInfo FramebufferGet()
{
    return g_mock_fb;
}

bool FramebufferRebindExternal(void* virt, u64 phys, u32 width, u32 height, u32 pitch, u8 bpp)
{
    if (virt == nullptr || width == 0u || height == 0u || bpp != 32u)
        return false;
    g_mock_fb.virt = virt;
    g_mock_fb.phys = phys;
    g_mock_fb.width = width;
    g_mock_fb.height = height;
    g_mock_fb.pitch = pitch;
    g_mock_fb.bpp = bpp;
    ++g_fb_rebind_calls;
    return true;
}

void FramebufferDropComposeBuffers()
{
    ++g_fb_drop_compose_calls;
}

} // namespace duetos::drivers::video

// ---------------------------------------------------------------------------
// 1. Live GuC runtime state & H2G submission plan (Gen12 / Arc / Xe2)
// ---------------------------------------------------------------------------

namespace
{

void VerifyPlanCtbRoundTrip(const duetos::drivers::gpu::intel::GucSubmissionPlan& plan, u32 expected_lrc_id)
{
    using namespace duetos::drivers::gpu::intel;

    GucCtbHeader decoded_sched{};
    EXPECT_TRUE(GucDecodeHeaderWords(plan.sched_mode_transport_dw, plan.sched_mode_hxg_dw, &decoded_sched));
    EXPECT_EQ(decoded_sched.action, kGucActionSchedContextModeSet);
    EXPECT_EQ(static_cast<int>(decoded_sched.origin), static_cast<int>(GucCtbDirection::H2G));
    EXPECT_EQ(static_cast<int>(decoded_sched.type), static_cast<int>(GucHxgType::Request));
    EXPECT_EQ(decoded_sched.payload_dwords, static_cast<u16>(kGucSchedContextModePayloadDwords));
    EXPECT_NE(decoded_sched.fence, u16(0u));
    EXPECT_EQ(plan.sched_mode_payload[0], expected_lrc_id);
    EXPECT_EQ(plan.sched_mode_payload[1], 0x3u); // enable | immediate

    GucCtbHeader decoded_submit{};
    EXPECT_TRUE(GucDecodeHeaderWords(plan.submit_transport_dw, plan.submit_hxg_dw, &decoded_submit));
    EXPECT_EQ(decoded_submit.action, kGucActionContextSubmit);
    EXPECT_EQ(static_cast<int>(decoded_submit.origin), static_cast<int>(GucCtbDirection::H2G));
    EXPECT_EQ(static_cast<int>(decoded_submit.type), static_cast<int>(GucHxgType::FastRequest));
    EXPECT_EQ(decoded_submit.payload_dwords, static_cast<u16>(kGucContextSubmitPayloadDwords));
    EXPECT_NE(decoded_submit.fence, u16(0u));
    EXPECT_NE(decoded_submit.fence, decoded_sched.fence);
    EXPECT_EQ(plan.submit_payload[0], expected_lrc_id);
    EXPECT_EQ(plan.submit_payload[1], plan.ring_tail_bytes);
    EXPECT_EQ(plan.submit_payload[2], static_cast<u32>(decoded_submit.fence));

    // Enqueue both formatted H2G packets into a live CTB ring and verify dequeue fidelity.
    GucCtbDesc desc{};
    u32 ring[32]{};
    GucCtbChannel h2g{};
    EXPECT_EQ(static_cast<int>(GucCtbInit(&h2g, &desc, ring, 32u, GucCtbDirection::H2G)),
              static_cast<int>(GucCtbStatus::Ok));
    EXPECT_EQ(static_cast<int>(
                  GucCtbEnqueue(h2g, plan.sched_mode_hdr, plan.sched_mode_payload, kGucSchedContextModePayloadDwords)),
              static_cast<int>(GucCtbStatus::Ok));
    EXPECT_EQ(
        static_cast<int>(GucCtbEnqueue(h2g, plan.submit_hdr, plan.submit_payload, kGucContextSubmitPayloadDwords)),
        static_cast<int>(GucCtbStatus::Ok));

    GucCtbHeader rx_hdr{};
    u32 rx_pl[8]{};
    u32 rx_dw = 0u;
    EXPECT_EQ(static_cast<int>(GucCtbDequeue(h2g, &rx_hdr, rx_pl, 8u, &rx_dw)), static_cast<int>(GucCtbStatus::Ok));
    EXPECT_EQ(rx_hdr.action, kGucActionSchedContextModeSet);
    EXPECT_EQ(rx_dw, kGucSchedContextModePayloadDwords);
    EXPECT_EQ(rx_pl[0], expected_lrc_id);

    EXPECT_EQ(static_cast<int>(GucCtbDequeue(h2g, &rx_hdr, rx_pl, 8u, &rx_dw)), static_cast<int>(GucCtbStatus::Ok));
    EXPECT_EQ(rx_hdr.action, kGucActionContextSubmit);
    EXPECT_EQ(rx_dw, kGucContextSubmitPayloadDwords);
    EXPECT_EQ(rx_pl[0], expected_lrc_id);
    EXPECT_EQ(rx_pl[1], 16u);
}

void TestGucRuntimeProbeAndBatchPlanAcrossGens()
{
    using namespace duetos::drivers::gpu;
    using namespace duetos::drivers::gpu::intel;

    g_mock_cmdline = "";
    g_display_probe_calls = 0u;

    std::vector<u8> bar0 = MakeMockIntelBar0();
    const std::vector<u8> bar0_snapshot = bar0;

    // 1a. Gen12 / Xe-LP (Tiger Lake 0x9A49).
    GpuInfo tgl = MakeIntelGpu(0x9A49u, bar0);
    Probe(tgl);
    EXPECT_TRUE(tgl.mmio_live);
    EXPECT_TRUE(bar0 == bar0_snapshot); // zero MMIO writes during Probe

    const IntelGucRuntimeState& st_tgl = IntelGetGucRuntimeState();
    EXPECT_TRUE(st_tgl.probed);
    EXPECT_TRUE(st_tgl.supported);
    EXPECT_FALSE(st_tgl.safe_mode);
    EXPECT_TRUE(st_tgl.mmio_live);
    EXPECT_FALSE(st_tgl.doorbell_armed);
    EXPECT_EQ(st_tgl.device_id, u16(0x9A49u));
    EXPECT_EQ(static_cast<int>(st_tgl.profile.gen), static_cast<int>(IntelGpuGen::Gen12XeLp));
    EXPECT_FALSE(st_tgl.profile.supports_compute_class);
    EXPECT_FALSE(st_tgl.profile.xe2_lrc_format);
    EXPECT_TRUE(GucAdsValidateLayout(0x9A49u, st_tgl.ads));
    EXPECT_EQ(st_tgl.ctb_desc_bytes, 64u);
    EXPECT_EQ(st_tgl.h2g_ring_dwords, kGucDefaultH2gRingDwords);
    EXPECT_EQ(st_tgl.g2h_ring_dwords, kGucDefaultG2hRingDwords);
    EXPECT_TRUE(GucLrcValidate(0x9A49u, st_tgl.lrc_template));
    EXPECT_TRUE((st_tgl.lrc_desc64_template & kGucLrcDescValid) != 0ull);
    EXPECT_TRUE((st_tgl.lrc_desc64_template & kGucLrcDescXe2Format) == 0ull);

    GucSubmissionPlan plan_tgl{};
    auto r_tgl = IntelPrepareGucBatchPlan(tgl, 0x00400000ull, 5u, &plan_tgl);
    EXPECT_TRUE(r_tgl.has_value());
    EXPECT_TRUE(plan_tgl.valid);
    EXPECT_FALSE(plan_tgl.doorbell_mmio_written);
    EXPECT_EQ(plan_tgl.lrc.context_id, 5u);
    EXPECT_EQ(plan_tgl.lrc.lrc_size_bytes, 14u * kGucPageBytes);
    EXPECT_TRUE(GucLrcValidate(0x9A49u, plan_tgl.lrc));
    EXPECT_TRUE((plan_tgl.lrc_desc64 & kGucLrcDescXe2Format) == 0ull);
    EXPECT_EQ(plan_tgl.batch_buffer_ggtt, 0x00400000ull);
    EXPECT_EQ(plan_tgl.batch_start.dw[0], kMiBatchBufferStart);
    EXPECT_EQ(plan_tgl.batch_start.dw[1], 0x00400000u);
    EXPECT_EQ(plan_tgl.batch_start.dw[2], 0u);
    EXPECT_EQ(plan_tgl.ring_tail_bytes, 16u);
    VerifyPlanCtbRoundTrip(plan_tgl, 5u);
    EXPECT_TRUE(bar0 == bar0_snapshot);

    // Doorbell gate stays strictly fail-closed with zero MMIO writes.
    auto r_db_tgl = IntelRingGucDoorbell(tgl, plan_tgl);
    EXPECT_FALSE(r_db_tgl.has_value());
    EXPECT_EQ(static_cast<int>(r_db_tgl.error()), static_cast<int>(duetos::core::ErrorCode::Unsupported));
    EXPECT_TRUE(bar0 == bar0_snapshot);

    // 1b. Arc Alchemist (DG2 0x56A0).
    GpuInfo dg2 = MakeIntelGpu(0x56A0u, bar0);
    Probe(dg2);
    const IntelGucRuntimeState& st_dg2 = IntelGetGucRuntimeState();
    EXPECT_TRUE(st_dg2.supported);
    EXPECT_EQ(static_cast<int>(st_dg2.profile.gen), static_cast<int>(IntelGpuGen::XeHpgAlchemist));
    EXPECT_TRUE(st_dg2.profile.supports_compute_class);
    EXPECT_FALSE(st_dg2.profile.xe2_lrc_format);
    EXPECT_TRUE(GucAdsValidateLayout(0x56A0u, st_dg2.ads));
    EXPECT_EQ(st_dg2.lrc_template.lrc_size_bytes, 14u * kGucPageBytes);

    GucSubmissionPlan plan_dg2{};
    auto r_dg2 = IntelPrepareGucBatchPlan(dg2, 0x00800040ull, 12u, &plan_dg2);
    EXPECT_TRUE(r_dg2.has_value());
    EXPECT_TRUE(plan_dg2.valid);
    EXPECT_FALSE(plan_dg2.doorbell_mmio_written);
    EXPECT_TRUE((plan_dg2.lrc_desc64 & kGucLrcDescXe2Format) == 0ull);
    VerifyPlanCtbRoundTrip(plan_dg2, 12u);
    EXPECT_TRUE(bar0 == bar0_snapshot);

    // 1c. Xe2 Battlemage (0xE20B).
    GpuInfo bmg = MakeIntelGpu(0xE20Bu, bar0);
    Probe(bmg);
    const IntelGucRuntimeState& st_bmg = IntelGetGucRuntimeState();
    EXPECT_TRUE(st_bmg.supported);
    EXPECT_EQ(static_cast<int>(st_bmg.profile.gen), static_cast<int>(IntelGpuGen::Xe2Battlemage));
    EXPECT_TRUE(st_bmg.profile.supports_compute_class);
    EXPECT_TRUE(st_bmg.profile.has_media_gt);
    EXPECT_TRUE(st_bmg.profile.xe2_lrc_format);
    EXPECT_TRUE(GucAdsValidateLayout(0xE20Bu, st_bmg.ads));
    EXPECT_EQ(st_bmg.lrc_template.lrc_size_bytes, 16u * kGucPageBytes);
    EXPECT_TRUE((st_bmg.lrc_desc64_template & kGucLrcDescXe2Format) != 0ull);

    GucSubmissionPlan plan_bmg{};
    auto r_bmg = IntelPrepareGucBatchPlan(bmg, 0x00C00000ull, 27u, &plan_bmg);
    EXPECT_TRUE(r_bmg.has_value());
    EXPECT_TRUE(plan_bmg.valid);
    EXPECT_FALSE(plan_bmg.doorbell_mmio_written);
    EXPECT_EQ(plan_bmg.lrc.lrc_size_bytes, 16u * kGucPageBytes);
    EXPECT_TRUE((plan_bmg.lrc_desc64 & kGucLrcDescXe2Format) != 0ull);
    EXPECT_EQ(IntelGetGucRuntimeState().prepared_plans, 1u);
    VerifyPlanCtbRoundTrip(plan_bmg, 27u);
    EXPECT_TRUE(bar0 == bar0_snapshot);

    // Hostile/invalid argument rejections on Xe2 (still 0 MMIO writes).
    EXPECT_EQ(static_cast<int>(IntelPrepareGucBatchPlan(bmg, 0x00C00000ull, 1u, nullptr).error()),
              static_cast<int>(duetos::core::ErrorCode::InvalidArgument));
    EXPECT_EQ(static_cast<int>(IntelPrepareGucBatchPlan(bmg, 0ull, 1u, &plan_bmg).error()),
              static_cast<int>(duetos::core::ErrorCode::InvalidArgument));
    EXPECT_FALSE(plan_bmg.valid);
    EXPECT_EQ(static_cast<int>(IntelPrepareGucBatchPlan(bmg, 0x00C00004ull, 1u, &plan_bmg).error()),
              static_cast<int>(duetos::core::ErrorCode::InvalidArgument)); // non-qword aligned
    EXPECT_EQ(static_cast<int>(IntelPrepareGucBatchPlan(bmg, 0x100000000ull, 1u, &plan_bmg).error()),
              static_cast<int>(duetos::core::ErrorCode::InvalidArgument)); // >= 4 GiB GGTT
    EXPECT_EQ(static_cast<int>(IntelPrepareGucBatchPlan(bmg, 0x00C00000ull, kGucMaxContextId, &plan_bmg).error()),
              static_cast<int>(duetos::core::ErrorCode::InvalidArgument));
    EXPECT_TRUE(bar0 == bar0_snapshot);
}

// ---------------------------------------------------------------------------
// 2. Fail-closed refusal on Gen9, Gen11, unverified silicon & SafeMode
// ---------------------------------------------------------------------------

void TestGucFailClosedGen9UnverifiedAndSafeMode()
{
    using namespace duetos::drivers::gpu;
    using namespace duetos::drivers::gpu::intel;

    std::vector<u8> bar0 = MakeMockIntelBar0();
    const std::vector<u8> bar0_snapshot = bar0;

    // 2a. Gen9 Skylake (0x1916): Probe succeeds read-only, GuC runtime unsupported.
    g_mock_cmdline = "";
    GpuInfo skl = MakeIntelGpu(0x1916u, bar0);
    Probe(skl);
    const IntelGucRuntimeState& st_skl = IntelGetGucRuntimeState();
    EXPECT_TRUE(st_skl.probed);
    EXPECT_TRUE(st_skl.mmio_live);
    EXPECT_FALSE(st_skl.supported);
    EXPECT_FALSE(st_skl.doorbell_armed);
    EXPECT_EQ(st_skl.h2g_ring_dwords, 0u);
    EXPECT_EQ(st_skl.lrc_desc64_template, 0ull);
    EXPECT_TRUE(bar0 == bar0_snapshot);

    GucSubmissionPlan plan{};
    auto r_skl = IntelPrepareGucBatchPlan(skl, 0x00400000ull, 1u, &plan);
    EXPECT_FALSE(r_skl.has_value());
    EXPECT_EQ(static_cast<int>(r_skl.error()), static_cast<int>(duetos::core::ErrorCode::Unsupported));
    EXPECT_FALSE(plan.valid);
    EXPECT_FALSE(plan.doorbell_mmio_written);
    EXPECT_TRUE(bar0 == bar0_snapshot);

    // 2b. Gen11 Ice Lake (0x8A52), unverified Intel ID (0x1234), and non-Intel GPU.
    GpuInfo icl = MakeIntelGpu(0x8A52u, bar0);
    auto r_icl = IntelPrepareGucBatchPlan(icl, 0x00400000ull, 1u, &plan);
    EXPECT_FALSE(r_icl.has_value());
    EXPECT_EQ(static_cast<int>(r_icl.error()), static_cast<int>(duetos::core::ErrorCode::Unsupported));

    GpuInfo unverified = MakeIntelGpu(0x1234u, bar0);
    auto r_unv = IntelPrepareGucBatchPlan(unverified, 0x00400000ull, 1u, &plan);
    EXPECT_FALSE(r_unv.has_value());
    EXPECT_EQ(static_cast<int>(r_unv.error()), static_cast<int>(duetos::core::ErrorCode::Unsupported));

    GpuInfo non_intel = MakeIntelGpu(0xE20Bu, bar0);
    non_intel.vendor_id = kVendorNvidia;
    auto r_nv = IntelPrepareGucBatchPlan(non_intel, 0x00400000ull, 1u, &plan);
    EXPECT_FALSE(r_nv.has_value());
    EXPECT_EQ(static_cast<int>(r_nv.error()), static_cast<int>(duetos::core::ErrorCode::Unsupported));
    EXPECT_TRUE(bar0 == bar0_snapshot);

    // 2c. Safe mode (`intel_safe=1` and `nomodeset`) on verified Xe2 Battlemage (0xE20B).
    const char* safe_cmdlines[] = {"quiet intel_safe=1", "intel_safe", "nomodeset", "hw-safe=1"};
    for (const char* cmd : safe_cmdlines)
    {
        g_mock_cmdline = cmd;
        g_display_probe_calls = 0u;
        EXPECT_TRUE(IntelSafeModeEnabled());

        GpuInfo bmg = MakeIntelGpu(0xE20Bu, bar0);
        Probe(bmg);
        EXPECT_EQ(g_display_probe_calls, 0u); // display MMIO probe suppressed in safe mode
        EXPECT_TRUE(IntelGetGucRuntimeState().safe_mode);
        EXPECT_FALSE(IntelGetGucRuntimeState().doorbell_armed);
        EXPECT_TRUE(bar0 == bar0_snapshot);

        auto r_safe = IntelPrepareGucBatchPlan(bmg, 0x00400000ull, 2u, &plan);
        EXPECT_FALSE(r_safe.has_value());
        EXPECT_EQ(static_cast<int>(r_safe.error()), static_cast<int>(duetos::core::ErrorCode::Unsupported));
        EXPECT_FALSE(plan.valid);
        EXPECT_FALSE(plan.doorbell_mmio_written);
        EXPECT_TRUE(bar0 == bar0_snapshot);
    }

    g_mock_cmdline = "";
}

// ---------------------------------------------------------------------------
// 3. Multi-connector HPD failover, EDID adoption, DPCD CR+EQ & HDMI AVI
// ---------------------------------------------------------------------------

void TestMultiConnectorHotplugEdidFailoverAndSignals()
{
    using namespace duetos::drivers::gpu;
    using namespace duetos::drivers::gpu::intel;

    g_mock_scanout = VirtioScanoutInfo{};
    g_mock_fb = duetos::drivers::video::FramebufferInfo{};
    DisplayResetTopology(50u);

    const u32 c_edp = DisplayRegisterPhysicalConnector(DisplayConnectorKind::Edp, 0u, "eDP-1");
    const u32 c_dp = DisplayRegisterPhysicalConnector(DisplayConnectorKind::DisplayPort, 1u, "DP-1");
    const u32 c_hdmi = DisplayRegisterPhysicalConnector(DisplayConnectorKind::Hdmi, 2u, "HDMI-1");
    const u32 c_virt = DisplayRegisterPhysicalConnector(DisplayConnectorKind::Virtual, 3u, "Virtual-1");
    EXPECT_EQ(c_edp, 0u);
    EXPECT_EQ(c_dp, 1u);
    EXPECT_EQ(c_hdmi, 2u);
    EXPECT_EQ(c_virt, 3u);
    EXPECT_EQ(DisplayRegisterPhysicalConnector(DisplayConnectorKind::Hdmi, 4u, "HDMI-2"), kDisplayInvalidConnector);
    EXPECT_EQ(DisplayRegisterPhysicalConnector(DisplayConnectorKind::None, 0u, "bad"), kDisplayInvalidConnector);

    // Disconnected connectors have no active signal plan.
    DisplayConnectorSignalPlan plan{};
    EXPECT_FALSE(DisplayGetConnectorSignalPlan(c_edp, &plan));
    EXPECT_FALSE(plan.valid);
    EXPECT_FALSE(DisplayGetConnectorSignalPlan(c_edp, nullptr));
    EXPECT_FALSE(DisplayHandleHotplugEvent(99u, true, nullptr, 0u, 10ull));

    // Standard EDID fixtures.
    const auto edid_1080p60 = MakeEdidWithDtd(148500u, 1920u, 280u, 88u, 44u, 1080u, 45u, 4u, 5u);
    const auto edid_1440p60 = MakeEdidWithDtd(241500u, 2560u, 160u, 48u, 32u, 1440u, 41u, 3u, 5u);
    const auto edid_4k60 = MakeEdidWithDtd(594000u, 3840u, 560u, 176u, 88u, 2160u, 90u, 8u, 10u);
    const auto edid_480p60 = MakeEdidWithDtd(25180u, 640u, 160u, 16u, 96u, 480u, 45u, 10u, 2u);

    // Plug all 4 heads via live DisplayHandleHotplugEvent.
    EXPECT_TRUE(
        DisplayHandleHotplugEvent(c_edp, true, edid_1080p60.data(), static_cast<u32>(edid_1080p60.size()), 100ull));
    EXPECT_TRUE(
        DisplayHandleHotplugEvent(c_dp, true, edid_1440p60.data(), static_cast<u32>(edid_1440p60.size()), 200ull));
    EXPECT_TRUE(DisplayHandleHotplugEvent(c_hdmi, true, edid_4k60.data(), static_cast<u32>(edid_4k60.size()), 300ull));
    EXPECT_TRUE(DisplayHandleHotplugEvent(c_virt, true, nullptr, 0u, 400ull));

    DisplayTopologySnapshot snap = DisplayGetTopologySnapshot();
    EXPECT_EQ(snap.registered_count, 4u);
    EXPECT_EQ(snap.connected_count, 4u);
    EXPECT_EQ(snap.primary_index, c_edp);
    EXPECT_EQ(snap.failover_count, 0u);
    EXPECT_EQ(snap.virtual_width, 1920u + 2560u + 3840u + kDisplayFallbackWidth);
    EXPECT_EQ(snap.virtual_height, 2160u);

    // 3a. Verify eDP 1080p60 signal plan (HBR x2, TPS2, CR+EQ state machine).
    DisplayConnectorSignalPlan edp_plan{};
    EXPECT_TRUE(DisplayGetConnectorSignalPlan(c_edp, &edp_plan));
    EXPECT_TRUE(edp_plan.valid);
    EXPECT_EQ(static_cast<int>(edp_plan.signal_kind), static_cast<int>(DisplaySignalKind::DisplayPort));
    EXPECT_TRUE(edp_plan.edid_valid);
    EXPECT_EQ(edp_plan.last_hpd_ms, 100ull);
    EXPECT_EQ(edp_plan.timing.width, u16(1920u));
    EXPECT_EQ(edp_plan.timing.height, u16(1080u));
    EXPECT_EQ(static_cast<int>(edp_plan.timing.source), static_cast<int>(DisplayModeSource::EdidPreferredDtd));
    EXPECT_TRUE(edp_plan.dp_plan.valid);
    EXPECT_EQ(static_cast<int>(edp_plan.dp_plan.link_rate), static_cast<int>(DpLinkRate::Hbr));
    EXPECT_EQ(edp_plan.dp_plan.lane_count, u8(2u));
    EXPECT_EQ(static_cast<int>(edp_plan.dp_plan.eq_pattern), static_cast<int>(DpTrainingPattern::Tps2));
    EXPECT_TRUE(edp_plan.dp_plan.link_mn.valid);
    EXPECT_EQ(static_cast<int>(edp_plan.dp_plan.initial_training_state.phase),
              static_cast<int>(DpTrainingPhase::ClockRecovery));
    EXPECT_EQ(static_cast<int>(edp_plan.dp_plan.initial_training_state.active_pattern),
              static_cast<int>(DpTrainingPattern::Tps1));

    // Drive DPCD CR+EQ state machine directly from the live connector's planned config/state.
    DpLinkTrainingState edp_lt = edp_plan.dp_plan.initial_training_state;
    EXPECT_EQ(
        static_cast<int>(DpLinkTrainingStep(edp_plan.dp_plan.training_cfg, &edp_lt, {0x11u, 0x00u, 0u, 0u, 0u, true})),
        static_cast<int>(DpTrainingPhase::ChannelEqualization));
    EXPECT_EQ(static_cast<int>(edp_lt.active_pattern), static_cast<int>(DpTrainingPattern::Tps2));
    EXPECT_EQ(static_cast<int>(DpLinkTrainingStep(edp_plan.dp_plan.training_cfg, &edp_lt,
                                                  {0x77u, 0x00u, kDpInterlaneAlignDone, 0u, 0u, true})),
              static_cast<int>(DpTrainingPhase::Trained));

    // 3b. Verify DP 1440p60 (lowest-bandwidth valid config under HBR3 max: HBR3 x1 = 6.48 Gbps > 5.796 Gbps;
    // and HBR x4 when capped to HBR2 max) and live EDID swap to 4K60 (HBR2 x4, TPS3).
    DisplayConnectorSignalPlan dp_plan{};
    EXPECT_TRUE(DisplayGetConnectorSignalPlan(c_dp, &dp_plan));
    EXPECT_TRUE(dp_plan.valid);
    EXPECT_EQ(static_cast<int>(dp_plan.dp_plan.link_rate), static_cast<int>(DpLinkRate::Hbr3));
    EXPECT_EQ(dp_plan.dp_plan.lane_count, u8(1u));
    {
        const IntelDpLinkPlan hbr2_capped = PlanIntelDpLinkForTiming(dp_plan.timing.dtd, 8u, DpLinkRate::Hbr2, 4u);
        EXPECT_TRUE(hbr2_capped.valid);
        EXPECT_EQ(static_cast<int>(hbr2_capped.link_rate), static_cast<int>(DpLinkRate::Hbr));
        EXPECT_EQ(hbr2_capped.lane_count, u8(4u));
    }

    EXPECT_TRUE(DisplayHandleHotplugEvent(c_dp, true, edid_4k60.data(), static_cast<u32>(edid_4k60.size()), 450ull));
    EXPECT_TRUE(DisplayGetConnectorSignalPlan(c_dp, &dp_plan));
    EXPECT_EQ(dp_plan.timing.width, u16(3840u));
    EXPECT_EQ(dp_plan.timing.height, u16(2160u));
    EXPECT_EQ(static_cast<int>(dp_plan.dp_plan.link_rate), static_cast<int>(DpLinkRate::Hbr2));
    EXPECT_EQ(dp_plan.dp_plan.lane_count, u8(4u));
    EXPECT_EQ(static_cast<int>(dp_plan.dp_plan.eq_pattern), static_cast<int>(DpTrainingPattern::Tps3));
    DpLinkTrainingState dp_lt = dp_plan.dp_plan.initial_training_state;
    EXPECT_EQ(
        static_cast<int>(DpLinkTrainingStep(dp_plan.dp_plan.training_cfg, &dp_lt, {0x11u, 0x11u, 0u, 0u, 0u, true})),
        static_cast<int>(DpTrainingPhase::ChannelEqualization));
    EXPECT_EQ(static_cast<int>(dp_lt.active_pattern), static_cast<int>(DpTrainingPattern::Tps3));
    EXPECT_EQ(static_cast<int>(DpLinkTrainingStep(dp_plan.dp_plan.training_cfg, &dp_lt,
                                                  {0x77u, 0x77u, kDpInterlaneAlignDone, 0u, 0u, true})),
              static_cast<int>(DpTrainingPhase::Trained));

    // Restore DP to 1440p60.
    EXPECT_TRUE(
        DisplayHandleHotplugEvent(c_dp, true, edid_1440p60.data(), static_cast<u32>(edid_1440p60.size()), 460ull));

    // 3c. Verify HDMI AVI InfoFrame checksum, VIC, aspect & TMDS scrambling across modes.
    DisplayConnectorSignalPlan hdmi_plan{};
    EXPECT_TRUE(DisplayGetConnectorSignalPlan(c_hdmi, &hdmi_plan));
    EXPECT_TRUE(hdmi_plan.valid);
    EXPECT_EQ(static_cast<int>(hdmi_plan.signal_kind), static_cast<int>(DisplaySignalKind::Hdmi));
    EXPECT_TRUE(hdmi_plan.edid_valid);
    EXPECT_TRUE(hdmi_plan.hdmi_tmds.valid);
    EXPECT_EQ(hdmi_plan.hdmi_tmds.tmds_clock_khz, 594000u);
    EXPECT_TRUE(hdmi_plan.hdmi_tmds.scrambling_required);
    EXPECT_EQ(hdmi_plan.hdmi_avi_cfg.vic, u8(97u));           // CTA-861 VIC 97 = 3840x2160@60
    EXPECT_EQ(hdmi_plan.hdmi_avi_cfg.picture_aspect, u8(2u)); // 16:9
    EXPECT_EQ(hdmi_plan.hdmi_avi_cfg.colorimetry, u8(2u));    // BT.709
    EXPECT_EQ(hdmi_plan.hdmi_avi.bytes[7], u8(97u));
    EXPECT_TRUE(VerifyHdmiAviInfoFrameChecksum(hdmi_plan.hdmi_avi));

    // Re-plug HDMI with 1080p60 -> VIC 16, 16:9, no scrambling.
    EXPECT_TRUE(
        DisplayHandleHotplugEvent(c_hdmi, true, edid_1080p60.data(), static_cast<u32>(edid_1080p60.size()), 470ull));
    EXPECT_TRUE(DisplayGetConnectorSignalPlan(c_hdmi, &hdmi_plan));
    EXPECT_EQ(hdmi_plan.hdmi_tmds.tmds_clock_khz, 148500u);
    EXPECT_FALSE(hdmi_plan.hdmi_tmds.scrambling_required);
    EXPECT_EQ(hdmi_plan.hdmi_avi_cfg.vic, u8(16u));
    EXPECT_EQ(hdmi_plan.hdmi_avi_cfg.picture_aspect, u8(2u));
    EXPECT_EQ(hdmi_plan.hdmi_avi.bytes[7], u8(16u));
    EXPECT_TRUE(VerifyHdmiAviInfoFrameChecksum(hdmi_plan.hdmi_avi));

    // Re-plug HDMI with 640x480@60 -> VIC 1, 4:3, SMPTE 170M.
    EXPECT_TRUE(
        DisplayHandleHotplugEvent(c_hdmi, true, edid_480p60.data(), static_cast<u32>(edid_480p60.size()), 480ull));
    EXPECT_TRUE(DisplayGetConnectorSignalPlan(c_hdmi, &hdmi_plan));
    EXPECT_EQ(hdmi_plan.hdmi_avi_cfg.vic, u8(1u));
    EXPECT_EQ(hdmi_plan.hdmi_avi_cfg.picture_aspect, u8(1u)); // 4:3
    EXPECT_EQ(hdmi_plan.hdmi_avi_cfg.colorimetry, u8(1u));    // SMPTE 170M
    EXPECT_TRUE(VerifyHdmiAviInfoFrameChecksum(hdmi_plan.hdmi_avi));

    // Corrupt EDID on HDMI -> deterministic CVT-RBv1 1024x768@60 fallback, VIC 0, 4:3, valid checksum.
    auto corrupt_edid = edid_1080p60;
    corrupt_edid[127] = static_cast<u8>(static_cast<u32>(corrupt_edid[127]) ^ 0xFFu);
    EXPECT_TRUE(
        DisplayHandleHotplugEvent(c_hdmi, true, corrupt_edid.data(), static_cast<u32>(corrupt_edid.size()), 490ull));
    EXPECT_TRUE(DisplayGetConnectorSignalPlan(c_hdmi, &hdmi_plan));
    EXPECT_FALSE(hdmi_plan.edid_valid);
    EXPECT_EQ(static_cast<int>(hdmi_plan.timing.source), static_cast<int>(DisplayModeSource::FallbackCvt));
    EXPECT_EQ(hdmi_plan.timing.width, kDisplayFallbackWidth);
    EXPECT_EQ(hdmi_plan.timing.height, kDisplayFallbackHeight);
    EXPECT_EQ(hdmi_plan.hdmi_avi_cfg.vic, u8(0u));
    EXPECT_EQ(hdmi_plan.hdmi_avi_cfg.picture_aspect, u8(1u)); // 4:3
    EXPECT_TRUE(VerifyHdmiAviInfoFrameChecksum(hdmi_plan.hdmi_avi));

    // 3d. Deterministic primary failover chain on unplug: eDP -> DP -> HDMI -> Virtual -> headless.
    EXPECT_TRUE(DisplayHandleHotplugEvent(c_edp, false, nullptr, 0u, 500ull));
    EXPECT_FALSE(DisplayGetConnectorSignalPlan(c_edp, &edp_plan));
    snap = DisplayGetTopologySnapshot();
    EXPECT_EQ(snap.connected_count, 3u);
    EXPECT_EQ(snap.primary_index, c_dp);
    EXPECT_EQ(snap.failover_count, 1u);
    EXPECT_TRUE(DisplayGetConnectorSignalPlan(c_dp, &dp_plan));

    EXPECT_TRUE(DisplayHandleHotplugEvent(c_dp, false, nullptr, 0u, 600ull));
    EXPECT_FALSE(DisplayGetConnectorSignalPlan(c_dp, &dp_plan));
    snap = DisplayGetTopologySnapshot();
    EXPECT_EQ(snap.connected_count, 2u);
    EXPECT_EQ(snap.primary_index, c_hdmi);
    EXPECT_EQ(snap.failover_count, 2u);
    EXPECT_TRUE(DisplayGetConnectorSignalPlan(c_hdmi, &hdmi_plan));

    EXPECT_TRUE(DisplayHandleHotplugEvent(c_hdmi, false, nullptr, 0u, 700ull));
    EXPECT_FALSE(DisplayGetConnectorSignalPlan(c_hdmi, &hdmi_plan));
    snap = DisplayGetTopologySnapshot();
    EXPECT_EQ(snap.connected_count, 1u);
    EXPECT_EQ(snap.primary_index, c_virt);
    EXPECT_EQ(snap.failover_count, 3u);

    DisplayConnectorSignalPlan virt_plan{};
    EXPECT_TRUE(DisplayGetConnectorSignalPlan(c_virt, &virt_plan));
    EXPECT_EQ(static_cast<int>(virt_plan.signal_kind), static_cast<int>(DisplaySignalKind::Virtual));

    EXPECT_TRUE(DisplayHandleHotplugEvent(c_virt, false, nullptr, 0u, 800ull));
    snap = DisplayGetTopologySnapshot();
    EXPECT_FALSE(snap.has_primary);
    EXPECT_EQ(snap.connected_count, 0u);
    EXPECT_EQ(snap.virtual_width, 0u);
}

// ---------------------------------------------------------------------------
// 4. Virtio-gpu DisplaySetMode zero-regression check + signal-plan update
// ---------------------------------------------------------------------------

void TestVirtioGpuDisplaySetModeRegression()
{
    using namespace duetos::drivers::gpu;

    DisplayResetTopology(50u);
    g_dpms_reapply_calls = 0u;
    g_fb_rebind_calls = 0u;
    g_fb_drop_compose_calls = 0u;
    g_mock_reset_should_succeed = true;

    g_mock_scanout = VirtioScanoutInfo{};
    g_mock_scanout.ready = true;
    g_mock_scanout.scanout_id = 0u;
    g_mock_scanout.resource_id = 1u;
    g_mock_scanout.width = 1024u;
    g_mock_scanout.height = 768u;
    g_mock_scanout.pitch = 1024u * 4u;
    g_mock_scanout.backing_phys = 0x10000000ull;
    g_mock_scanout.backing_bytes = 1024ull * 768ull * 4ull;
    g_mock_scanout.backing_va = g_mock_backing_pixels;

    g_mock_fb = duetos::drivers::video::FramebufferInfo{};
    g_mock_fb.virt = g_mock_backing_pixels;
    g_mock_fb.phys = 0x10000000ull;
    g_mock_fb.width = 1024u;
    g_mock_fb.height = 768u;
    g_mock_fb.pitch = 1024u * 4u;
    g_mock_fb.bpp = 32u;

    EXPECT_TRUE(DisplayModesetAvailable());
    EXPECT_EQ(DisplayCurrentModeIndex(), 1u); // 1024 x 768

    EXPECT_TRUE(DisplaySetMode(1280u, 720u));
    EXPECT_EQ(g_fb_rebind_calls, 1u);
    EXPECT_EQ(g_fb_drop_compose_calls, 1u);
    EXPECT_EQ(g_mock_fb.width, 1280u);
    EXPECT_EQ(g_mock_fb.height, 720u);
    EXPECT_EQ(DisplayCurrentModeIndex(), 2u); // 1280 x 720
    // The reset re-created the scanout enabled: the DPMS state is replayed.
    EXPECT_EQ(g_dpms_reapply_calls, 1u);

    EXPECT_EQ(DisplayPrimaryConnectorIndex(), 0u);
    DisplayConnectorSignalPlan vplan{};
    EXPECT_TRUE(DisplayGetConnectorSignalPlan(0u, &vplan));
    EXPECT_TRUE(vplan.valid);
    EXPECT_EQ(static_cast<int>(vplan.signal_kind), static_cast<int>(DisplaySignalKind::Virtual));
    EXPECT_EQ(vplan.timing.width, u16(1280u));
    EXPECT_EQ(vplan.timing.height, u16(720u));

    // Re-requesting the active mode is an idempotent no-op.
    EXPECT_TRUE(DisplaySetMode(1280u, 720u));
    EXPECT_EQ(g_fb_rebind_calls, 1u);
    EXPECT_EQ(g_fb_drop_compose_calls, 1u);
    EXPECT_EQ(g_dpms_reapply_calls, 1u); // nothing re-created, nothing replayed

    // Non-virtio backend returns false cleanly.
    g_mock_scanout.ready = false;
    EXPECT_FALSE(DisplayModesetAvailable());
    EXPECT_FALSE(DisplaySetMode(800u, 600u));

    // L17 r4 (I1): Primary geometry committed with degraded secondary mirrors
    // (VirtioGpuResetScanout leaves new geometry live and returns false) MUST
    // return kAppliedDegradedMirrors, update topology + signal plan, and return
    // true from DisplaySetMode so callers (Settings) arm the revert timer.
    // A true prior-geometry recovery MUST return kRecoveredPrior and keep topology.
    DisplayResetTopology(50u);
    g_mock_scanout.ready = true;
    g_mock_scanout.width = 1024u;
    g_mock_scanout.height = 768u;
    g_mock_scanout.pitch = 1024u * 4u;
    g_mock_scanout.backing_va = g_mock_backing_pixels;
    g_mock_fb.width = 1024u;
    g_mock_fb.height = 768u;
    g_mock_fb.pitch = 1024u * 4u;
    g_mock_reset_should_succeed = true;
    g_mock_reset_degraded_mirrors = true;

    EXPECT_TRUE(DisplaySetModeDetailed(1280u, 720u) == DisplaySetModeResult::kAppliedDegradedMirrors);
    EXPECT_EQ(g_mock_fb.width, 1280u);
    EXPECT_EQ(g_mock_fb.height, 720u);
    DisplayConnectorSignalPlan degraded_plan{};
    EXPECT_TRUE(DisplayGetConnectorSignalPlan(0u, &degraded_plan));
    EXPECT_EQ(degraded_plan.timing.width, u16(1280u));
    EXPECT_EQ(degraded_plan.timing.height, u16(720u));
    EXPECT_TRUE(DisplaySetMode(800u, 600u));
    EXPECT_EQ(g_mock_fb.width, 800u);
    EXPECT_EQ(g_mock_fb.height, 600u);

    g_mock_reset_degraded_mirrors = false;
    g_mock_reset_should_succeed = false;
    EXPECT_TRUE(DisplaySetModeDetailed(1280u, 720u) == DisplaySetModeResult::kRecoveredPrior);
    EXPECT_EQ(g_mock_fb.width, 800u);
    EXPECT_EQ(g_mock_fb.height, 600u);
    DisplayConnectorSignalPlan recovered_plan{};
    EXPECT_TRUE(DisplayGetConnectorSignalPlan(0u, &recovered_plan));
    EXPECT_EQ(recovered_plan.timing.width, u16(800u));
    EXPECT_EQ(recovered_plan.timing.height, u16(600u));
    g_mock_reset_should_succeed = true;
}

} // namespace

int main()
{
    TestGucRuntimeProbeAndBatchPlanAcrossGens();
    TestGucFailClosedGen9UnverifiedAndSafeMode();
    TestMultiConnectorHotplugEdidFailoverAndSignals();
    TestVirtioGpuDisplaySetModeRegression();
    return finish_main("intel_guc_modeset_live_wave25");
}
