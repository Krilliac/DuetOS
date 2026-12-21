// tests/host/test_gpu_fw_telemetry_wave23.cpp
//
// Wave 23 Track 10 host unit tests covering:
//   1. NVIDIA Blackwell (PMC_BOOT_42 arch 0x1B/0x18, GB20x) discovery,
//      BAR1 64-bit aperture + PFB_PRI_MMU_LOCAL_MEMORY_RANGE VRAM decode,
//      GspComputeWprLayout real-VRAM placement, read-only Bringup contract
//      (`kernel/drivers/gpu/nvidia_gpu.{h,cpp}`).
//   2. NVIDIA `nvfw_hs_header_v2` (9 dwords) and inner ELF64 RISC-V GSP
//      section headers (`.fwimage`, `.fwsignature_*`)
//      (`kernel/drivers/gpu/nvidia_gsp_fw.{h,cpp}`).
//   3. AMD PSP TOC v1/v2, PSP firmware header v1/v2, DMCUB v1, SDMA v4-v7
//      (v1/v2/v3), GFX12 RS64 v2 header parsers, and GFX12 (RDNA 4 /
//      RX 9060 XT) `kPspMediated` CP ucode gate
//      (`kernel/drivers/gpu/amd_gfx_fw.{h,cpp}`,
//       `kernel/drivers/gpu/amd_cp_ucode.{h,cpp}`).
//   4. Intel GSC `$FPT` + `$CPD` + `$MN2` manifest metadata extraction
//      (Meteor/Arrow/Lunar/Battlemage)
//      (`kernel/drivers/gpu/intel_gsc_fw.{h,cpp}`).
//   5. Multi-vendor read-only GPU telemetry: Intel Gen9/Gen12/Xe2 CAGF
//      multipliers (`50/3` vs `25` MHz), NVIDIA `NV_THERM_TEMP` (0x20400)
//      + BAR1 size fields, and QEMU `temp_valid=false` honesty contract
//      (`kernel/drivers/gpu/gpu_telemetry.{h,cpp}`).

#include "host_test_helper.h"

#undef ASSERT_TRUE
#define ASSERT_TRUE(cond)                                                                                              \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            std::fprintf(stderr, "%s:%d: FATAL: ASSERT_TRUE(%s)\n", __FILE__, __LINE__, #cond);                        \
            ++::duetos_host_test::failure_count();                                                                     \
            return;                                                                                                    \
        }                                                                                                              \
    } while (0)

#include "crypto_host_shims.h"
#include "drivers/gpu/amd_cp_ucode.h"
#include "drivers/gpu/amd_gfx_fw.h"
#include "drivers/gpu/gpu.h"
#include "drivers/gpu/gpu_telemetry.h"
#include "drivers/gpu/intel_gsc_fw.h"
#include "drivers/gpu/nvidia_gpu.h"
#include "drivers/gpu/nvidia_gsp_fw.h"
#include "drivers/pci/pci.h"
#include "loader/firmware_loader.h"
#include "log/klog.h"
#include "mm/dma.h"
#include "security/guard.h"

#include <cstring>
#include <string>
#include <vector>

// ---------------------------------------------------------------------------
// Controlled host stubs for kernel runtime services used by the 6 GPU TUs.
// ---------------------------------------------------------------------------

namespace
{

struct MockFwEntry
{
    std::string vendor;
    std::string basename;
    std::vector<duetos::u8> bytes;
};

std::vector<MockFwEntry> g_mock_fw_store;
std::vector<std::string> g_probed_blobs;
std::vector<duetos::drivers::gpu::GpuInfo> g_mock_gpus;
duetos::drivers::pci::Bar g_mock_bar1{};
duetos::u64 g_dma_alloc_count = 0;
duetos::u64 g_dma_free_count = 0;
duetos::u64 g_next_dma_phys = 0x10000000ull;

void ClearMockState()
{
    g_mock_fw_store.clear();
    g_probed_blobs.clear();
    g_mock_gpus.clear();
    g_mock_bar1 = {};
    g_dma_alloc_count = 0;
    g_dma_free_count = 0;
}

void StoreLe16(duetos::u8* p, duetos::u16 v)
{
    p[0] = static_cast<duetos::u8>(v & 0xFFu);
    p[1] = static_cast<duetos::u8>((v >> 8u) & 0xFFu);
}

void StoreLe32(duetos::u8* p, duetos::u32 v)
{
    p[0] = static_cast<duetos::u8>(v & 0xFFu);
    p[1] = static_cast<duetos::u8>((v >> 8u) & 0xFFu);
    p[2] = static_cast<duetos::u8>((v >> 16u) & 0xFFu);
    p[3] = static_cast<duetos::u8>((v >> 24u) & 0xFFu);
}

void StoreLe64(duetos::u8* p, duetos::u64 v)
{
    StoreLe32(p, static_cast<duetos::u32>(v & 0xFFFFFFFFull));
    StoreLe32(p + 4u, static_cast<duetos::u32>(v >> 32u));
}

bool WasBlobProbed(const char* name)
{
    for (const auto& s : g_probed_blobs)
    {
        if (s == name)
            return true;
    }
    return false;
}

} // namespace

namespace duetos::core
{

void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}

Result<FwBlob> FwLoad(const FwLoadRequest& req)
{
    if (req.vendor == nullptr || req.basename == nullptr)
        return Err{ErrorCode::InvalidArgument};
    for (const auto& e : g_mock_fw_store)
    {
        if (e.vendor == req.vendor && e.basename == req.basename)
        {
            const u32 sz = static_cast<u32>(e.bytes.size());
            if ((req.min_bytes != 0u && sz < req.min_bytes) || (req.max_bytes != 0u && sz > req.max_bytes))
                return Err{ErrorCode::Corrupt};
            FwBlob b{};
            b.data = e.bytes.data();
            b.size = sz;
            b.verified = true;
            return b;
        }
    }
    return Err{ErrorCode::NotFound};
}

void FwRelease(const FwBlob&) {}

} // namespace duetos::core

namespace duetos::mm
{

::duetos::core::Result<DmaBuffer> AllocDmaCoherent(u64 bytes, Zone zone)
{
    if (bytes == 0u)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    const u64 alloc_bytes = (bytes + kPageSize - 1u) & ~(kPageSize - 1u);
    auto* mem = new u8[static_cast<usize>(alloc_bytes)]();
    DmaBuffer buf{};
    buf.phys = g_next_dma_phys;
    g_next_dma_phys += alloc_bytes;
    buf.virt = mem;
    buf.bytes = alloc_bytes;
    buf.zone = zone;
    ++g_dma_alloc_count;
    return buf;
}

void FreeDmaCoherent(const DmaBuffer& buf)
{
    if (buf.virt != nullptr)
    {
        delete[] static_cast<u8*>(buf.virt);
        ++g_dma_free_count;
    }
}

void DmaSyncForDevice(const DmaBuffer&, u64, u64) {}
void DmaSyncForCpu(const DmaBuffer&, u64, u64) {}

} // namespace duetos::mm

namespace duetos::drivers::pci
{

Bar PciReadBar(DeviceAddress, u8 index)
{
    if (index == 1u)
        return g_mock_bar1;
    return Bar{};
}

} // namespace duetos::drivers::pci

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

void ProbeFirmwareBlob(const char*, const char*, const char* basename)
{
    if (basename != nullptr)
        g_probed_blobs.emplace_back(basename);
}

} // namespace duetos::drivers::gpu

namespace duetos::security
{

Mode GuardMode()
{
    return Mode::Advisory;
}

bool Gate(const ImageDescriptor&)
{
    return true;
}

} // namespace duetos::security

// ---------------------------------------------------------------------------
// Synthetic fixture builders
// ---------------------------------------------------------------------------

namespace
{

using namespace duetos;
namespace nv = duetos::drivers::gpu::nvidia;
namespace amd = duetos::drivers::gpu::amd;
namespace intel = duetos::drivers::gpu::intel;
namespace gpu = duetos::drivers::gpu;

std::vector<u8> BuildGspRiscvElf(u32 fwimage_len, bool include_gb20x_sig, bool include_ad10x_sig)
{
    // Layout:
    //   0x000..0x040: Elf64_Ehdr
    //   0x040..0x0A0: .shstrtab (96 B)
    //   0x0A0..0x0A0+fwimage_len: .fwimage
    //   +0x00..+0x40: .fwsignature_gb20x (64 B)
    //   +0x40..+0x80: .fwsignature_ad10x (64 B)
    //   shdrs (5 * 64 = 320 B)
    const u32 shstr_off = 0x040u;
    const u32 shstr_size = 0x060u;
    const u32 fwimg_off = shstr_off + shstr_size;
    const u32 sig1_off = fwimg_off + fwimage_len;
    const u32 sig1_size = 64u;
    const u32 sig2_off = sig1_off + sig1_size;
    const u32 sig2_size = 64u;
    const u32 shoff = sig2_off + sig2_size;

    u16 shnum = 3u; // null + .shstrtab + .fwimage
    if (include_gb20x_sig)
        ++shnum;
    if (include_ad10x_sig)
        ++shnum;

    std::vector<u8> elf(shoff + static_cast<u32>(shnum) * 64u, 0u);
    elf[0] = 0x7Fu;
    elf[1] = 'E';
    elf[2] = 'L';
    elf[3] = 'F';
    elf[4] = 2u; // ELFCLASS64
    elf[5] = 1u; // ELFDATA2LSB
    elf[6] = 1u; // EV_CURRENT
    StoreLe16(&elf[16], 1u);
    StoreLe16(&elf[18], nv::kNvidiaElfMachineRiscv);
    StoreLe32(&elf[20], 1u);
    StoreLe64(&elf[40], shoff);
    StoreLe16(&elf[52], static_cast<u16>(nv::kNvidiaElf64EhdrBytes));
    StoreLe16(&elf[58], static_cast<u16>(nv::kNvidiaElf64ShdrBytes));
    StoreLe16(&elf[60], shnum);
    StoreLe16(&elf[62], 1u);

    static constexpr char kStrs[] = "\0.shstrtab\0.fwimage\0.fwsignature_gb20x\0.fwsignature_ad10x\0";
    std::memcpy(&elf[shstr_off], kStrs, sizeof(kStrs));

    for (u32 i = 0u; i < fwimage_len; ++i)
        elf[fwimg_off + i] = static_cast<u8>(0x50u + (i & 0x0Fu));
    for (u32 i = 0u; i < sig1_size; ++i)
        elf[sig1_off + i] = static_cast<u8>(0xB0u + (i & 0x0Fu));
    for (u32 i = 0u; i < sig2_size; ++i)
        elf[sig2_off + i] = static_cast<u8>(0xD0u + (i & 0x0Fu));

    // shdr[1]: .shstrtab
    StoreLe32(&elf[shoff + 64u + 0u], 1u);
    StoreLe32(&elf[shoff + 64u + 4u], 3u);
    StoreLe64(&elf[shoff + 64u + 24u], shstr_off);
    StoreLe64(&elf[shoff + 64u + 32u], shstr_size);

    // shdr[2]: .fwimage
    StoreLe32(&elf[shoff + 128u + 0u], 11u);
    StoreLe32(&elf[shoff + 128u + 4u], 1u);
    StoreLe64(&elf[shoff + 128u + 24u], fwimg_off);
    StoreLe64(&elf[shoff + 128u + 32u], fwimage_len);

    u32 idx = 3u;
    if (include_gb20x_sig)
    {
        StoreLe32(&elf[shoff + idx * 64u + 0u], 20u);
        StoreLe32(&elf[shoff + idx * 64u + 4u], 1u);
        StoreLe64(&elf[shoff + idx * 64u + 24u], sig1_off);
        StoreLe64(&elf[shoff + idx * 64u + 32u], sig1_size);
        ++idx;
    }
    if (include_ad10x_sig)
    {
        StoreLe32(&elf[shoff + idx * 64u + 0u], 39u);
        StoreLe32(&elf[shoff + idx * 64u + 4u], 1u);
        StoreLe64(&elf[shoff + idx * 64u + 24u], sig2_off);
        StoreLe64(&elf[shoff + idx * 64u + 32u], sig2_size);
        ++idx;
    }
    return elf;
}

std::vector<u8> WrapNvidiaContainer(u32 desc_size, const std::vector<u8>& payload)
{
    const u32 hdr_off = nv::kNvidiaBinHdrBytes;
    const u32 data_off = hdr_off + desc_size;
    const u32 total = data_off + static_cast<u32>(payload.size());
    std::vector<u8> buf(total, 0u);
    StoreLe32(&buf[0x00], nv::kNvidiaBinHdrMagic);
    StoreLe32(&buf[0x04], nv::kNvidiaBinHdrVerExpected);
    StoreLe32(&buf[0x08], total);
    StoreLe32(&buf[0x0C], hdr_off);
    StoreLe32(&buf[0x10], data_off);
    StoreLe32(&buf[0x14], static_cast<u32>(payload.size()));
    if (!payload.empty())
        std::memcpy(&buf[data_off], payload.data(), payload.size());
    return buf;
}

// ===========================================================================
// 1. NVIDIA Blackwell PMC_BOOT_42, BAR1/VRAM decode, WPR math & Bringup safety
// ===========================================================================

void TestNvidiaBlackwellAndWpr()
{
    // Blackwell GB203 (RTX 5070 Ti / 5080): arch=0x1B, impl=0x3, rev A1 (1.1)
    const nv::NvidiaBootId gb203 = nv::NvidiaDecodeBootId(0u, 0x1B311000u);
    EXPECT_TRUE(gb203.valid);
    EXPECT_TRUE(gb203.from_boot42);
    EXPECT_EQ(gb203.arch, static_cast<u8>(0x1Bu));
    EXPECT_EQ(gb203.impl, static_cast<u8>(0x3u));
    EXPECT_EQ(gb203.major_rev, static_cast<u8>(0x1u));
    EXPECT_EQ(gb203.minor_rev, static_cast<u8>(0x1u));
    EXPECT_EQ(gb203.family, nv::NvidiaArchFamily::Blackwell);
    EXPECT_STREQ(gb203.arch_name, "GB203-blackwell");
    EXPECT_STREQ(gb203.gsp_fw_basename, "gsp_gb20x.bin");

    // Blackwell GB202 (0x1B, impl 2) and Blackwell 0x18 (GB10x/GB20x)
    const nv::NvidiaBootId gb202 = nv::NvidiaDecodeBootId(0u, 0x1B200000u);
    EXPECT_EQ(gb202.family, nv::NvidiaArchFamily::Blackwell);
    EXPECT_STREQ(gb202.arch_name, "GB202-blackwell");
    EXPECT_STREQ(gb202.gsp_fw_basename, "gsp_gb20x.bin");

    const nv::NvidiaBootId gb18 = nv::NvidiaDecodeBootId(0u, 0x18000000u);
    EXPECT_TRUE(gb18.valid);
    EXPECT_EQ(gb18.family, nv::NvidiaArchFamily::Blackwell);
    EXPECT_STREQ(gb18.gsp_fw_basename, "gsp_gb20x.bin");

    // Ada (0x19), Ampere (0x17), Turing (0x16), and PMC_BOOT_0 fallback
    const nv::NvidiaBootId ada = nv::NvidiaDecodeBootId(0u, 0x19200000u);
    EXPECT_EQ(ada.family, nv::NvidiaArchFamily::Ada);
    EXPECT_STREQ(ada.gsp_fw_basename, "gsp_ad10x.bin");

    const nv::NvidiaBootId ampere = nv::NvidiaDecodeBootId(0u, 0x17200000u);
    EXPECT_EQ(ampere.family, nv::NvidiaArchFamily::Ampere);
    EXPECT_STREQ(ampere.gsp_fw_basename, "gsp_ga10x.bin");

    const nv::NvidiaBootId turing_fallback = nv::NvidiaDecodeBootId(0x162000A1u, 0u);
    EXPECT_TRUE(turing_fallback.valid);
    EXPECT_FALSE(turing_fallback.from_boot42);
    EXPECT_EQ(turing_fallback.family, nv::NvidiaArchFamily::Turing);
    EXPECT_STREQ(turing_fallback.gsp_fw_basename, "gsp_tu10x.bin");

    // Dead MMIO reads fail closed
    const nv::NvidiaBootId dead = nv::NvidiaDecodeBootId(0xFFFFFFFFu, 0xFFFFFFFFu);
    EXPECT_FALSE(dead.valid);
    EXPECT_EQ(dead.family, nv::NvidiaArchFamily::Unknown);

    // Zero-arch PMC_BOOT_42 falls back cleanly to PMC_BOOT_0 (and matches (reg >> 24) & 0x1F)
    const nv::NvidiaBootId boot0_ampere = nv::NvidiaDecodeBootId(0x172000A1u, 0x00000001u);
    EXPECT_TRUE(boot0_ampere.valid);
    EXPECT_FALSE(boot0_ampere.from_boot42);
    EXPECT_EQ(boot0_ampere.arch, static_cast<u8>(0x17u));
    EXPECT_EQ(boot0_ampere.family, nv::NvidiaArchFamily::Ampere);
    EXPECT_STREQ(boot0_ampere.arch_name, "GA10x-ampere");

    // Pre-Turing GM10x (0x11) / GP10x (0x13) decode consistently
    const nv::NvidiaBootId gm10x = nv::NvidiaDecodeBootId(0x117000A2u, 0u);
    EXPECT_TRUE(gm10x.valid);
    EXPECT_EQ(gm10x.family, nv::NvidiaArchFamily::PreTuring);
    EXPECT_STREQ(gm10x.arch_name, "GM10x-maxwell");

    // PFB_PRI_MMU_LOCAL_MEMORY_RANGE VRAM decode:
    // 16 GiB = mag 16 (0x10 << 4) | scale 10 (0x0A) = 0x10A -> 16384 MiB
    EXPECT_EQ(nv::NvidiaDecodeLocalMemoryRangeMb(0x0000010Au), 16384ull);
    EXPECT_EQ(nv::NvidiaDecodeLocalMemoryRangeBytes(0x0000010Au), 16ull * 1024ull * 1024ull * 1024ull);
    // 16 GiB with ECC mode (bit 30) reserves 1/16th -> 15360 MiB
    EXPECT_EQ(nv::NvidiaDecodeLocalMemoryRangeMb(0x4000010Au), 15360ull);
    // 24 GiB = mag 24 (0x18 << 4) | scale 10 = 0x18A
    EXPECT_EQ(nv::NvidiaDecodeLocalMemoryRangeMb(0x0000018Au), 24576ull);
    // 32 GiB = mag 32 (0x20 << 4) | scale 10 = 0x20A
    EXPECT_EQ(nv::NvidiaDecodeLocalMemoryRangeMb(0x0000020Au), 32768ull);
    // Invalid encodings return 0
    EXPECT_EQ(nv::NvidiaDecodeLocalMemoryRangeBytes(0u), 0ull);
    EXPECT_EQ(nv::NvidiaDecodeLocalMemoryRangeBytes(0xFFFFFFFFu), 0ull);
    EXPECT_EQ(nv::NvidiaDecodeLocalMemoryRangeBytes(0x0000000Au), 0ull); // mag == 0

    // Real VRAM selection: prefer PFB local VRAM when ReBAR is off (256 MiB BAR1 vs 16 GiB FB)
    const u64 k16GiB = 16ull * 1024ull * 1024ull * 1024ull;
    const u64 k256MiB = 256ull * 1024ull * 1024ull;
    EXPECT_EQ(nv::NvidiaSelectVramEndBytes(k16GiB, k256MiB), k16GiB);
    EXPECT_EQ(nv::NvidiaSelectVramEndBytes(0ull, k256MiB), k256MiB);
    EXPECT_EQ(nv::NvidiaSelectVramEndBytes(0ull, 0ull), 0ull);

    // Exact 16 GiB real-VRAM WPR placement math
    auto wpr = nv::GspComputeWprLayout(k16GiB, 0x03200000ull /* 50 MiB */, 0x00080000ull /* 512 KiB */);
    ASSERT_TRUE(wpr.has_value());
    EXPECT_EQ(wpr.value().vram_end, k16GiB);
    EXPECT_EQ(wpr.value().heap_off + wpr.value().heap_size, k16GiB);
    EXPECT_EQ(wpr.value().boot_args_off + nv::kGspBootArgsBytes, wpr.value().heap_off);
    EXPECT_EQ(wpr.value().wpr_base, wpr.value().fw_image_off);
    EXPECT_EQ(wpr.value().wpr_base % nv::kGspWprAlign, 0ull);

    // Overflow & undersize WPR inputs rejected cleanly
    EXPECT_FALSE(nv::GspComputeWprLayout(k16GiB, ~u64{0} - 16u, 4096u).has_value());
    EXPECT_FALSE(nv::GspComputeWprLayout(k16GiB, 4096u, ~u64{0} - 16u).has_value());
    EXPECT_FALSE(nv::GspComputeWprLayout(nv::kGspDefaultHeapBytes, 4096u, 4096u).has_value());

    // Live read-only Probe + Bringup against a synthetic Blackwell GB203 MMIO window
    ClearMockState();
    std::vector<u8> mmio(0x110000u, 0u);
    StoreLe32(&mmio[static_cast<usize>(nv::kNvidiaRegPmcBoot0)], 0x1B3000A1u);
    StoreLe32(&mmio[static_cast<usize>(nv::kNvidiaRegPmcBoot42)], 0x1B310000u);
    StoreLe32(&mmio[static_cast<usize>(nv::kNvidiaRegPmcBoot8)], 0x00000001u);
    StoreLe32(&mmio[static_cast<usize>(nv::kNvidiaRegPfbMmuLocalMemoryRange)], 0x0000010Au); // 16 GiB
    StoreLe32(&mmio[static_cast<usize>(nv::kNvidiaRegThermTemp)], 0x00003A80u);              // 58.5 C
    const std::vector<u8> mmio_snapshot = mmio;

    g_mock_bar1.address = 0x4000000000ull;
    g_mock_bar1.size = k16GiB;
    g_mock_bar1.is_io = false;
    g_mock_bar1.is_64bit = true;
    g_mock_bar1.is_prefetchable = true;

    // Stage a valid gsp_gb20x.bin container wrapping an inner ELF64 RISC-V image
    const std::vector<u8> inner_elf = BuildGspRiscvElf(2048u, true, false);
    const std::vector<u8> wrapped_gb20x = WrapNvidiaContainer(nv::kNvidiaDescBytesGa102Plus, inner_elf);
    g_mock_fw_store.push_back(MockFwEntry{"nvidia-gpu", "gsp_gb20x.bin", wrapped_gb20x});

    gpu::GpuInfo g{};
    g.vendor_id = gpu::kVendorNvidia;
    g.device_id = 0x2C05u; // RTX 5070 Ti (GB203)
    g.vendor = "NVIDIA";
    g.family = "blackwell-rtx-5000";
    g.mmio_virt = mmio.data();
    g.mmio_size = static_cast<u64>(mmio.size());

    nv::Probe(g);
    EXPECT_TRUE(g.mmio_live);
    EXPECT_STREQ(g.arch, "GB203-blackwell");
    EXPECT_EQ(nv::Bar1SizeBytes(), k16GiB);
    EXPECT_EQ(nv::Bar1PhysAddr(), 0x4000000000ull);
    EXPECT_EQ(nv::VramSizeBytes(), k16GiB);
    EXPECT_TRUE(WasBlobProbed("gsp_gb20x.bin"));
    EXPECT_TRUE(WasBlobProbed("gsp_ad10x.bin"));
    EXPECT_TRUE(WasBlobProbed("gsp_ga10x.bin"));
    EXPECT_TRUE(WasBlobProbed("gsp_rm.bin"));

    // Bringup must reach RingsAllocated, free DMA rings, return Unsupported,
    // and NEVER modify a single byte of MMIO (hardware-safety contract).
    auto br = nv::Bringup(g);
    EXPECT_FALSE(br.has_value());
    EXPECT_EQ(br.error(), duetos::core::ErrorCode::Unsupported);
    EXPECT_FALSE(nv::IsBroughtUp());
    EXPECT_EQ(g_dma_alloc_count, 2ull);
    EXPECT_EQ(g_dma_free_count, 2ull);
    EXPECT_EQ(std::memcmp(mmio.data(), mmio_snapshot.data(), mmio.size()), 0);
}

// ===========================================================================
// 2. NVIDIA nvfw_hs_header_v2 & ELF64 RISC-V .fwimage / .fwsignature_* spans
// ===========================================================================

void TestNvidiaHsV2AndElf64()
{
    // nvfw_hs_header_v2 happy path (9 dwords at offset 24 inside a 512 B blob)
    std::vector<u8> hs_blob(512u, 0u);
    const u32 hs_off = 24u;
    StoreLe32(&hs_blob[hs_off + 0x00u], 128u); // sig_dbg_offset
    StoreLe32(&hs_blob[hs_off + 0x04u], 32u);  // sig_dbg_size
    StoreLe32(&hs_blob[hs_off + 0x08u], 160u); // sig_prod_offset
    StoreLe32(&hs_blob[hs_off + 0x0Cu], 64u);  // sig_prod_size
    StoreLe32(&hs_blob[hs_off + 0x10u], 224u); // patch_loc (3 * 4 = 12 B)
    StoreLe32(&hs_blob[hs_off + 0x14u], 240u); // patch_sig (3 * 4 = 12 B)
    StoreLe32(&hs_blob[hs_off + 0x18u], 256u); // meta_data_offset
    StoreLe32(&hs_blob[hs_off + 0x1Cu], 48u);  // meta_data_size
    StoreLe32(&hs_blob[hs_off + 0x20u], 3u);   // num_sig
    hs_blob[160u] = 0xAAu;
    hs_blob[256u] = 0xBBu;

    nv::NvidiaHsHeaderV2Parsed hs{};
    auto hr = nv::NvidiaHsHeaderV2Parse(hs_blob.data(), static_cast<u32>(hs_blob.size()), hs_off, &hs);
    ASSERT_TRUE(hr.has_value());
    EXPECT_TRUE(hs.valid);
    EXPECT_EQ(hs.sig_dbg_size, 32u);
    EXPECT_EQ(hs.sig_prod_size, 64u);
    EXPECT_EQ(hs.meta_data_size, 48u);
    EXPECT_EQ(hs.num_sig, 3u);
    ASSERT_TRUE(hs.sig_prod != nullptr && hs.meta_data != nullptr);
    EXPECT_EQ(hs.sig_prod[0], static_cast<u8>(0xAAu));
    EXPECT_EQ(hs.meta_data[0], static_cast<u8>(0xBBu));

    // HS v2 reject: u32 wrap overflow on sig_prod_offset + sig_prod_size
    {
        auto bad = hs_blob;
        StoreLe32(&bad[hs_off + 0x08u], 0xFFFFFFF0u);
        StoreLe32(&bad[hs_off + 0x0Cu], 0x40u);
        nv::NvidiaHsHeaderV2Parsed p{};
        auto r = nv::NvidiaHsHeaderV2Parse(bad.data(), static_cast<u32>(bad.size()), hs_off, &p);
        EXPECT_FALSE(r.has_value());
        EXPECT_TRUE((p.reject_reason & nv::kNvHsRejectSigProdBounds) != 0u);
    }

    // HS v2 reject: patch_loc / patch_sig OOB
    {
        auto bad = hs_blob;
        StoreLe32(&bad[hs_off + 0x10u], 508u); // 508 + 12 > 512
        nv::NvidiaHsHeaderV2Parsed p{};
        auto r = nv::NvidiaHsHeaderV2Parse(bad.data(), static_cast<u32>(bad.size()), hs_off, &p);
        EXPECT_FALSE(r.has_value());
        EXPECT_TRUE((p.reject_reason & nv::kNvHsRejectPatchBounds) != 0u);
    }

    // HS v2 reject: num_sig > max
    {
        auto bad = hs_blob;
        StoreLe32(&bad[hs_off + 0x20u], nv::kNvidiaHsMaxSignatures + 1u);
        nv::NvidiaHsHeaderV2Parsed p{};
        auto r = nv::NvidiaHsHeaderV2Parse(bad.data(), static_cast<u32>(bad.size()), hs_off, &p);
        EXPECT_FALSE(r.has_value());
        EXPECT_TRUE((p.reject_reason & nv::kNvHsRejectNumSigInvalid) != 0u);
    }

    // HS v2 reject: both sig_dbg_size and sig_prod_size == 0
    {
        auto bad = hs_blob;
        StoreLe32(&bad[hs_off + 0x04u], 0u);
        StoreLe32(&bad[hs_off + 0x0Cu], 0u);
        nv::NvidiaHsHeaderV2Parsed p{};
        auto r = nv::NvidiaHsHeaderV2Parse(bad.data(), static_cast<u32>(bad.size()), hs_off, &p);
        EXPECT_FALSE(r.has_value());
        EXPECT_TRUE((p.reject_reason & nv::kNvHsRejectNoSignature) != 0u);
    }

    // ELF64 RISC-V GSP section parser: happy path with .fwimage + gb20x + ad10x sigs
    std::vector<u8> elf = BuildGspRiscvElf(256u, true, true);
    nv::NvidiaGspElfParsed ep{};
    auto er = nv::NvidiaGspElfParse(elf.data(), static_cast<u32>(elf.size()), &ep);
    ASSERT_TRUE(er.has_value());
    EXPECT_TRUE(ep.valid);
    EXPECT_EQ(ep.elf_machine, nv::kNvidiaElfMachineRiscv);
    EXPECT_TRUE(ep.fwimage.present);
    EXPECT_EQ(ep.fwimage.size, 256ull);
    EXPECT_EQ(ep.fwimage.data[0], static_cast<u8>(0x50u));
    EXPECT_EQ(ep.signature_count, 2u);

    const nv::NvidiaGspElfSectionSpan* gb_sig = nv::NvidiaGspElfFindSignature(ep, "gb20x");
    const nv::NvidiaGspElfSectionSpan* ad_sig = nv::NvidiaGspElfFindSignature(ep, ".fwsignature_ad10x");
    ASSERT_TRUE(gb_sig != nullptr && ad_sig != nullptr);
    EXPECT_EQ(gb_sig->size, 64ull);
    EXPECT_EQ(gb_sig->data[0], static_cast<u8>(0xB0u));
    EXPECT_EQ(ad_sig->data[0], static_cast<u8>(0xD0u));
    EXPECT_TRUE(nv::NvidiaGspElfFindSignature(ep, "ga10x") == nullptr);

    // ELF64 reject: wrong e_machine (x86_64 instead of EM_RISCV)
    {
        auto bad = elf;
        StoreLe16(&bad[18], 62u); // EM_X86_64
        nv::NvidiaGspElfParsed p{};
        EXPECT_FALSE(nv::NvidiaGspElfParse(bad.data(), static_cast<u32>(bad.size()), &p).has_value());
        EXPECT_TRUE((p.reject_reason & nv::kNvElfRejectBadMachine) != 0u);
    }

    // ELF64 reject: .fwimage offset + size overflows u64
    {
        auto bad = elf;
        const u32 shoff = 0x0A0u + 256u + 128u;
        StoreLe64(&bad[shoff + 128u + 24u], ~u64{0} - 16u);
        StoreLe64(&bad[shoff + 128u + 32u], 64u);
        nv::NvidiaGspElfParsed p{};
        EXPECT_FALSE(nv::NvidiaGspElfParse(bad.data(), static_cast<u32>(bad.size()), &p).has_value());
        EXPECT_TRUE((p.reject_reason & nv::kNvElfRejectSectionBounds) != 0u);
    }

    // ELF64 reject: unterminated .shstrtab
    {
        auto bad = elf;
        for (u32 i = 0x040u; i < 0x0A0u; ++i)
            bad[i] = 'X';
        nv::NvidiaGspElfParsed p{};
        EXPECT_FALSE(nv::NvidiaGspElfParse(bad.data(), static_cast<u32>(bad.size()), &p).has_value());
        EXPECT_TRUE((p.reject_reason & nv::kNvElfRejectBadStrtab) != 0u);
    }

    // Existing outer container parse compatibility check (GA102+ 84B descriptor + ELF payload)
    const std::vector<u8> container = WrapNvidiaContainer(nv::kNvidiaDescBytesGa102Plus, elf);
    nv::NvidiaGspFwParsed outer{};
    ASSERT_TRUE(nv::NvidiaGspFwParse(container.data(), static_cast<u32>(container.size()), &outer).has_value());
    EXPECT_TRUE(outer.valid);
    EXPECT_TRUE(outer.payload_looks_elf);
    EXPECT_EQ(outer.arch_class, nv::NvidiaGspArchClass::Ga102OrNewer);
}

// ===========================================================================
// 3. AMD PSP TOC v1/v2, PSP Header v1/v2, DMCUB, SDMA v4-v7, GFX12 & CP gate
// ===========================================================================

void TestAmdPspDmcubSdmaGfx12()
{
    // --- Legacy GFX v1 misaligned ucode_array_offset must be rejected (no UB u32* cast) ---
    {
        std::vector<u8> unaligned(128u, 0u);
        StoreLe32(&unaligned[0x00], 128u);                        // size_bytes
        StoreLe32(&unaligned[0x04], amd::kAmdGfxFwHeaderV1Bytes); // 44 B
        StoreLe16(&unaligned[0x08], 1u);
        StoreLe16(&unaligned[0x0C], 9u);
        StoreLe32(&unaligned[0x10], 0x01020304u);
        StoreLe32(&unaligned[0x14], 64u); // 4-byte aligned ucode_size_bytes
        for (u32 mis = 1u; mis <= 3u; ++mis)
        {
            StoreLe32(&unaligned[0x18], amd::kAmdGfxFwHeaderV1Bytes + mis); // misaligned offset
            amd::AmdGfxFwParsed bad{};
            auto r = amd::AmdGfxFwParse(unaligned.data(), static_cast<u32>(unaligned.size()), &bad);
            EXPECT_FALSE(r.has_value());
            EXPECT_EQ(r.error(), duetos::core::ErrorCode::Corrupt);
            EXPECT_FALSE(bad.valid);
            EXPECT_TRUE(bad.ucode == nullptr);
            EXPECT_TRUE((bad.reject_reason & amd::kAmdFwRejectUcodeOverflow) != 0u);
        }
    }

    // --- PSP TOC v1 (16-byte entries) ---
    {
        std::vector<u8> toc(128u, 0u);
        StoreLe32(&toc[0x00], amd::kAmdPspTocMagic);
        StoreLe32(&toc[0x04], 1u); // v1
        StoreLe32(&toc[0x08], 2u); // 2 entries -> table_end = 16 + 32 = 48
        StoreLe32(&toc[0x0C], 128u);
        // Entry 0: SOS [48..80)
        StoreLe32(&toc[16u + 0u], amd::kAmdPspFwTypeSos);
        StoreLe32(&toc[16u + 4u], 0x00100001u);
        StoreLe32(&toc[16u + 8u], 48u);
        StoreLe32(&toc[16u + 12u], 32u);
        // Entry 1: KDB [80..128)
        StoreLe32(&toc[32u + 0u], amd::kAmdPspFwTypeKdb);
        StoreLe32(&toc[32u + 4u], 0x00100002u);
        StoreLe32(&toc[32u + 8u], 80u);
        StoreLe32(&toc[32u + 12u], 48u);
        toc[48u] = 0x5Au;

        amd::AmdPspTocParsed parsed{};
        ASSERT_TRUE(amd::AmdPspTocParse(toc.data(), static_cast<u32>(toc.size()), &parsed).has_value());
        EXPECT_TRUE(parsed.valid);
        EXPECT_EQ(parsed.version, 1u);
        EXPECT_EQ(parsed.entry_count, 2u);
        EXPECT_EQ(parsed.entries[0].data[0], static_cast<u8>(0x5Au));
        EXPECT_EQ(parsed.entries[1].size_bytes, 48u);

        // Reject entry aliasing header/table (offset < table_end)
        StoreLe32(&toc[16u + 8u], 8u);
        amd::AmdPspTocParsed bad{};
        EXPECT_FALSE(amd::AmdPspTocParse(toc.data(), static_cast<u32>(toc.size()), &bad).has_value());
        EXPECT_TRUE((bad.reject_reason & amd::kAmdFwRejectEntryBounds) != 0u);
    }

    // --- PSP Firmware Header v2_0 (GFX12 multi-desc) ---
    {
        // 32 common + 4 bin_count + 2 * 16 = 68 B header + 96 B payload = 164 B
        std::vector<u8> psp(164u, 0u);
        StoreLe32(&psp[0x00], 164u);
        StoreLe32(&psp[0x04], 68u);
        StoreLe16(&psp[0x08], 2u); // v2_0
        StoreLe16(&psp[0x0A], 0u);
        StoreLe16(&psp[0x0C], 14u); // PSP 14 (GFX12)
        StoreLe16(&psp[0x0E], 0u);
        StoreLe32(&psp[0x10], 0x00140020u);
        StoreLe32(&psp[0x14], 96u);
        StoreLe32(&psp[0x18], 68u); // ucode_array_offset
        StoreLe32(&psp[0x20], 2u);  // bin_count
        // desc 0: SOS at +0, 64 B
        StoreLe32(&psp[0x24 + 0x00], amd::kAmdPspFwTypeSos);
        StoreLe32(&psp[0x24 + 0x04], 0x101u);
        StoreLe32(&psp[0x24 + 0x08], 0u);
        StoreLe32(&psp[0x24 + 0x0C], 64u);
        // desc 1: SPL at +64, 32 B
        StoreLe32(&psp[0x34 + 0x00], amd::kAmdPspFwTypeSpl);
        StoreLe32(&psp[0x34 + 0x04], 0x202u);
        StoreLe32(&psp[0x34 + 0x08], 64u);
        StoreLe32(&psp[0x34 + 0x0C], 32u);
        psp[68u + 64u] = 0xE1u;

        amd::AmdPspFwParsed parsed{};
        ASSERT_TRUE(amd::AmdPspFwHeaderParse(psp.data(), static_cast<u32>(psp.size()), &parsed).has_value());
        EXPECT_TRUE(parsed.valid);
        EXPECT_EQ(parsed.desc_count, 2u);
        EXPECT_EQ(parsed.descs[0].fw_type, amd::kAmdPspFwTypeSos);
        EXPECT_EQ(parsed.descs[1].fw_type, amd::kAmdPspFwTypeSpl);
        EXPECT_EQ(parsed.descs[1].data[0], static_cast<u8>(0xE1u));

        // Reject OOB sub-binary wrap
        StoreLe32(&psp[0x34 + 0x08], 0xFFFFFFF0u);
        amd::AmdPspFwParsed bad{};
        EXPECT_FALSE(amd::AmdPspFwHeaderParse(psp.data(), static_cast<u32>(psp.size()), &bad).has_value());
        EXPECT_TRUE((bad.reject_reason & amd::kAmdFwRejectEntryBounds) != 0u);
    }

    // --- DMCUB v1_0 ---
    {
        std::vector<u8> dmcub(56u + 160u, 0u);
        StoreLe32(&dmcub[0x00], static_cast<u32>(dmcub.size()));
        StoreLe32(&dmcub[0x04], 56u);
        StoreLe16(&dmcub[0x08], 1u);
        StoreLe16(&dmcub[0x0C], 4u); // DCN 4.0 (GFX12)
        StoreLe32(&dmcub[0x10], 0x04001001u);
        StoreLe32(&dmcub[0x14], 160u);
        StoreLe32(&dmcub[0x18], 56u);
        StoreLe32(&dmcub[0x20], 128u); // inst_const_bytes
        StoreLe32(&dmcub[0x24], 32u);  // bss_data_bytes
        dmcub[56u] = 0x11u;
        dmcub[56u + 128u] = 0x22u;

        amd::AmdDmcubFwParsed parsed{};
        ASSERT_TRUE(amd::AmdDmcubFwParse(dmcub.data(), static_cast<u32>(dmcub.size()), &parsed).has_value());
        EXPECT_TRUE(parsed.valid);
        EXPECT_EQ(parsed.inst_const_bytes, 128u);
        EXPECT_EQ(parsed.bss_data_bytes, 32u);
        EXPECT_EQ(parsed.inst_const_data[0], static_cast<u8>(0x11u));
        EXPECT_EQ(parsed.bss_data[0], static_cast<u8>(0x22u));

        // Reject inst_const + bss > ucode_size (and u32 wrap)
        StoreLe32(&dmcub[0x24], 0xFFFFFF90u);
        amd::AmdDmcubFwParsed bad{};
        EXPECT_FALSE(amd::AmdDmcubFwParse(dmcub.data(), static_cast<u32>(dmcub.size()), &bad).has_value());
        EXPECT_TRUE((bad.reject_reason & amd::kAmdFwRejectEntryBounds) != 0u);
    }

    // --- SDMA v2_0 (SDMA 5.2 / 6.0: ctx + ctl) and v3_0 (SDMA 7.0 / GFX12) ---
    {
        std::vector<u8> sdma2(64u + 64u + 32u, 0u);
        StoreLe32(&sdma2[0x00], static_cast<u32>(sdma2.size()));
        StoreLe32(&sdma2[0x04], amd::kAmdSdmaFwHeaderV2Bytes);
        StoreLe16(&sdma2[0x08], 2u);
        StoreLe16(&sdma2[0x0C], 6u); // SDMA 6.0 (GFX11)
        StoreLe32(&sdma2[0x14], 96u);
        StoreLe32(&sdma2[0x18], 64u);  // ctx offset
        StoreLe32(&sdma2[0x20], 7u);   // feature ver
        StoreLe32(&sdma2[0x24], 64u);  // ctx_ucode_size_bytes
        StoreLe32(&sdma2[0x28], 2u);   // ctx_jt_offset (dw)
        StoreLe32(&sdma2[0x2C], 4u);   // ctx_jt_size (dw)
        StoreLe32(&sdma2[0x30], 128u); // ctl_ucode_offset
        StoreLe32(&sdma2[0x34], 32u);  // ctl_ucode_size_bytes
        StoreLe32(&sdma2[0x38], 1u);   // ctl_jt_offset (dw)
        StoreLe32(&sdma2[0x3C], 2u);   // ctl_jt_size (dw)
        sdma2[64u] = 0x33u;
        sdma2[128u] = 0x44u;

        amd::AmdSdmaFwParsed parsed{};
        ASSERT_TRUE(amd::AmdSdmaFwParse(sdma2.data(), static_cast<u32>(sdma2.size()), &parsed).has_value());
        EXPECT_TRUE(parsed.valid);
        EXPECT_EQ(parsed.ctx_ucode_bytes, 64u);
        EXPECT_EQ(parsed.ctl_ucode_bytes, 32u);
        EXPECT_EQ(parsed.ctx_ucode[0], static_cast<u8>(0x33u));
        EXPECT_EQ(parsed.ctl_ucode[0], static_cast<u8>(0x44u));
    }

    // --- GFX12 RS64 unified header v2_0 ---
    {
        std::vector<u8> gfx2(60u + 128u + 64u, 0u);
        StoreLe32(&gfx2[0x00], static_cast<u32>(gfx2.size()));
        StoreLe32(&gfx2[0x04], amd::kAmdGfxFwHeaderV2Bytes);
        StoreLe16(&gfx2[0x08], 2u);
        StoreLe16(&gfx2[0x0C], 12u); // GFX12
        StoreLe32(&gfx2[0x10], 0x0C000015u);
        StoreLe32(&gfx2[0x20], 3u);
        StoreLe32(&gfx2[0x24], 128u); // ucode_size_bytes
        StoreLe32(&gfx2[0x28], 60u);  // ucode_offset_bytes
        StoreLe32(&gfx2[0x2C], 64u);  // data_size_bytes
        StoreLe32(&gfx2[0x30], 188u); // data_offset_bytes
        StoreLe32(&gfx2[0x34], 0x00002000u);
        StoreLe32(&gfx2[0x38], 0x00000001u);
        gfx2[60u] = 0x77u;
        gfx2[188u] = 0x88u;

        amd::AmdGfxFwV2Parsed parsed{};
        ASSERT_TRUE(amd::AmdGfxFwV2Parse(gfx2.data(), static_cast<u32>(gfx2.size()), &parsed).has_value());
        EXPECT_TRUE(parsed.valid);
        EXPECT_EQ(parsed.ip_version_major, static_cast<u16>(12u));
        EXPECT_EQ(parsed.ucode_start_addr, 0x0000000100002000ull);
        EXPECT_EQ(parsed.ucode_data[0], static_cast<u8>(0x77u));
        EXPECT_EQ(parsed.data_section[0], static_cast<u8>(0x88u));
    }

    // --- AMD CP ucode generation gate (GFX12 RDNA 4 / RX 9060 XT) ---
    EXPECT_EQ(amd::AmdCpFirmwarePathForFamily("gfx9-vega"), amd::AmdCpFirmwarePath::kDirectHostUpload);
    EXPECT_EQ(amd::AmdCpFirmwarePathForFamily("gfx10-navi1x"), amd::AmdCpFirmwarePath::kDirectHostUpload);
    EXPECT_EQ(amd::AmdCpFirmwarePathForFamily("gfx10.3-navi2x"), amd::AmdCpFirmwarePath::kDirectHostUpload);
    EXPECT_EQ(amd::AmdCpFirmwarePathForFamily("gfx11-navi3x"), amd::AmdCpFirmwarePath::kPspMediated);
    EXPECT_EQ(amd::AmdCpFirmwarePathForFamily("gfx11-navi3x"), amd::AmdCpFirmwarePath::kPspRequired);
    EXPECT_EQ(amd::AmdCpFirmwarePathForFamily("gfx12-navi4x"), amd::AmdCpFirmwarePath::kPspMediated);
    EXPECT_EQ(amd::AmdCpFirmwarePathForFamily("gfx12-rdna4"), amd::AmdCpFirmwarePath::kPspMediated);
    EXPECT_EQ(amd::AmdCpFirmwarePathForFamily("gfx1200"), amd::AmdCpFirmwarePath::kPspMediated);
    EXPECT_EQ(amd::AmdCpFirmwarePathForFamily("gfx1201"), amd::AmdCpFirmwarePath::kPspMediated);
    EXPECT_STREQ(amd::AmdCpFirmwarePathName(amd::AmdCpFirmwarePath::kPspMediated), "psp-mediated");
    EXPECT_EQ(amd::AmdCpFirmwarePathForFamily("gfx13-future"), amd::AmdCpFirmwarePath::kUnsupported);
}

// ===========================================================================
// 4. Intel GSC $FPT + $CPD + $MN2 manifest metadata extraction
// ===========================================================================

void TestIntelGscCpdManifest()
{
    // Build an $FPT image whose RBEP partition embeds a $CPD + $MN2 manifest
    // (Meteor/Arrow/Lunar/Battlemage layout).
    constexpr u32 kFptEntries = 2u;
    constexpr u32 kRbepOff = intel::kIntelGscFptHeaderBytes + kFptEntries * intel::kIntelGscFptEntryBytes; // 96
    constexpr u32 kCpdEntries = 2u;
    constexpr u32 kManRelOff = intel::kIntelGscCpdHeaderBytes + kCpdEntries * intel::kIntelGscCpdEntryBytes; // 68
    constexpr u32 kManLen = 128u;
    constexpr u32 kBinRelOff = kManRelOff + kManLen; // 196
    constexpr u32 kBinLen = 48u;
    constexpr u32 kRbepSize = kBinRelOff + kBinLen; // 244
    constexpr u32 kOproOff = kRbepOff + kRbepSize;
    constexpr u32 kOproSize = 32u;

    std::vector<u8> img(kOproOff + kOproSize, 0u);
    StoreLe32(&img[0x00], intel::kIntelGscFptMarker);
    StoreLe32(&img[0x04], kFptEntries);
    img[0x08] = 0x20u;
    img[0x09] = 0x10u;
    img[0x0A] = 0x20u;
    StoreLe32(&img[0x18], 0x01020304u);

    // Entry 0: RBEP
    std::memcpy(&img[32u], "RBEP", 4u);
    StoreLe32(&img[32u + 8u], kRbepOff);
    StoreLe32(&img[32u + 12u], kRbepSize);
    // Entry 1: OPRO
    std::memcpy(&img[64u], "OPRO", 4u);
    StoreLe32(&img[64u + 8u], kOproOff);
    StoreLe32(&img[64u + 12u], kOproSize);

    // Embedded $CPD inside RBEP
    u8* cpd = &img[kRbepOff];
    StoreLe32(cpd + 0x00u, intel::kIntelGscCpdMarker);
    StoreLe32(cpd + 0x04u, kCpdEntries);
    cpd[0x08u] = 2u;
    cpd[0x09u] = 1u;
    cpd[0x0Au] = static_cast<u8>(intel::kIntelGscCpdHeaderBytes);
    std::memcpy(cpd + 0x0Cu, "RBEP", 4u);

    std::memcpy(cpd + 20u, "RBEP.man", 8u);
    StoreLe32(cpd + 20u + 0x0Cu, kManRelOff);
    StoreLe32(cpd + 20u + 0x10u, kManLen);

    std::memcpy(cpd + 44u, "RBEP.bin", 8u);
    StoreLe32(cpd + 44u + 0x0Cu, kBinRelOff | intel::kIntelGscCpdEntryHuffmanFlag);
    StoreLe32(cpd + 44u + 0x10u, kBinLen);

    // $MN2 manifest header at cpd + kManRelOff
    u8* man = cpd + kManRelOff;
    StoreLe32(man + 0x00u, 4u);
    StoreLe32(man + 0x04u, 32u); // 128 B
    StoreLe32(man + 0x08u, 0x00030000u);
    StoreLe32(man + 0x10u, intel::kIntelGscVendorIntel);
    StoreLe32(man + 0x14u, 0x20260501u);
    StoreLe32(man + 0x18u, 32u);
    StoreLe32(man + 0x1Cu, intel::kIntelGscManifestMagic);
    StoreLe16(man + 0x24u, 104u); // Battlemage / Lunar Lake version
    StoreLe16(man + 0x26u, 2u);
    StoreLe16(man + 0x28u, 7u);
    StoreLe16(man + 0x2Au, 2048u);
    StoreLe32(man + 0x2Cu, 9u);
    StoreLe16(man + 0x30u, 1u);
    StoreLe16(man + 0x32u, 4u);

    intel::IntelGscFwParsed fpt{};
    ASSERT_TRUE(intel::IntelGscFwParse(img.data(), static_cast<u32>(img.size()), &fpt).has_value());
    EXPECT_TRUE(fpt.valid);
    EXPECT_EQ(fpt.rbep.size, kRbepSize);
    EXPECT_TRUE(fpt.cpd_present);
    EXPECT_EQ(fpt.cpd_header_version, static_cast<u8>(2u));
    EXPECT_EQ(fpt.cpd_entry_count, 2u);
    EXPECT_EQ(fpt.cpd_image_offset, kRbepOff);
    EXPECT_TRUE(fpt.manifest.valid);
    EXPECT_EQ(fpt.manifest.cpd_relative_offset, kManRelOff);
    EXPECT_EQ(fpt.manifest.image_offset, kRbepOff + kManRelOff);
    EXPECT_EQ(fpt.manifest.fw_version.major, static_cast<u16>(104u));
    EXPECT_EQ(fpt.manifest.fw_version.build, static_cast<u16>(2048u));
    EXPECT_EQ(fpt.manifest.security_version, 9u);

    // Reject $MN2 with wrong vendor
    StoreLe32(man + 0x10u, 0x10DEu);
    intel::IntelGscManifestMeta bad_man{};
    EXPECT_FALSE(intel::IntelGscManifestParse(man, kManLen, kManRelOff, kRbepOff + kManRelOff, &bad_man).has_value());
}

// ===========================================================================
// 5. Multi-vendor read-only telemetry (Intel Gen9/12/Xe2 + NVIDIA + QEMU)
// ===========================================================================

void TestMultiVendorTelemetry()
{
    // Intel GT freq generation classification
    EXPECT_EQ(gpu::GpuIntelClassifyFreqGen(0x1912u, "gen9-skylake/kabylake"), gpu::IntelGtFreqGen::Gen9To11);
    EXPECT_EQ(gpu::GpuIntelClassifyFreqGen(0x8A52u, "gen11-12-icelake/tigerlake"), gpu::IntelGtFreqGen::Gen9To11);
    EXPECT_EQ(gpu::GpuIntelClassifyFreqGen(0x9A49u, "gen11-12-icelake/tigerlake"), gpu::IntelGtFreqGen::Gen12XeLp);
    EXPECT_EQ(gpu::GpuIntelClassifyFreqGen(0x4680u, "gen13-alderlake"), gpu::IntelGtFreqGen::Gen12XeLp);
    EXPECT_EQ(gpu::GpuIntelClassifyFreqGen(0x56A0u, "gen12.7-dg2-arc"), gpu::IntelGtFreqGen::Gen12XeLp);
    EXPECT_EQ(gpu::GpuIntelClassifyFreqGen(0x7D55u, "meteorlake"), gpu::IntelGtFreqGen::Xe2Battlemage);
    EXPECT_EQ(gpu::GpuIntelClassifyFreqGen(0x64A0u, "lunarlake-xe2"), gpu::IntelGtFreqGen::Xe2Battlemage);
    EXPECT_EQ(gpu::GpuIntelClassifyFreqGen(0xE20Bu, "battlemage-xe2"), gpu::IntelGtFreqGen::Xe2Battlemage);

    EXPECT_EQ(gpu::GpuIntelRpstatRegOffset(gpu::IntelGtFreqGen::Gen9To11), gpu::kIntelRegGen6Rpstat1);
    EXPECT_EQ(gpu::GpuIntelRpstatRegOffset(gpu::IntelGtFreqGen::Gen12XeLp), gpu::kIntelRegGen12Rpstat1);
    EXPECT_EQ(gpu::GpuIntelRpstatRegOffset(gpu::IntelGtFreqGen::Xe2Battlemage), gpu::kIntelRegGen12Rpstat1);

    // Multiplier verification: 50/3 MHz vs 25 MHz
    EXPECT_EQ(gpu::GpuIntelDecodeFreqMhz(gpu::IntelGtFreqGen::Gen9To11, 0x3Cu << 23u), 1000u);      // 60 * 50/3
    EXPECT_EQ(gpu::GpuIntelDecodeFreqMhz(gpu::IntelGtFreqGen::Gen12XeLp, 0x3Cu << 11u), 1000u);     // 60 * 50/3
    EXPECT_EQ(gpu::GpuIntelDecodeFreqMhz(gpu::IntelGtFreqGen::Xe2Battlemage, 0x3Cu << 11u), 1500u); // 60 * 25

    // NVIDIA NV_THERM_TEMP (0x00020400) decode + rejection of bogus values
    u32 temp_c = 999u;
    EXPECT_TRUE(gpu::GpuNvidiaDecodeThermTempC(0x00002D00u, &temp_c)); // 45.0 C
    EXPECT_EQ(temp_c, 45u);
    EXPECT_TRUE(gpu::GpuNvidiaDecodeThermTempC(0x00004880u, &temp_c)); // 72.5 C
    EXPECT_EQ(temp_c, 72u);
    EXPECT_FALSE(gpu::GpuNvidiaDecodeThermTempC(0u, &temp_c));
    EXPECT_EQ(temp_c, 0u);
    EXPECT_FALSE(gpu::GpuNvidiaDecodeThermTempC(0xFFFFFFFFu, &temp_c));
    EXPECT_FALSE(gpu::GpuNvidiaDecodeThermTempC(0x40004100u, &temp_c)); // invalid bit 30
    EXPECT_FALSE(gpu::GpuNvidiaDecodeThermTempC(0x0001FF00u, &temp_c)); // negative bit 16
    EXPECT_FALSE(gpu::GpuNvidiaDecodeThermTempC(0x0000E000u, &temp_c)); // 224 C > 130 C

    // Live GpuTelemetryRead across Intel Battlemage, NVIDIA Blackwell, and QEMU Bochs-VGA
    ClearMockState();
    std::vector<u8> intel_mmio(0x140000u, 0u);
    StoreLe32(&intel_mmio[static_cast<usize>(gpu::kIntelRegGen12Rpstat1)], 0x64u << 11u); // 100 * 25 = 2500 MHz
    const std::vector<u8> intel_snap = intel_mmio;

    std::vector<u8> nv_mmio(0x110000u, 0u);
    StoreLe32(&nv_mmio[static_cast<usize>(nv::kNvidiaRegPmcBoot0)], 0x1B3000A1u);
    StoreLe32(&nv_mmio[static_cast<usize>(nv::kNvidiaRegPmcBoot42)], 0x1B310000u);
    StoreLe32(&nv_mmio[static_cast<usize>(nv::kNvidiaRegPfbMmuLocalMemoryRange)], 0x0000010Au);
    StoreLe32(&nv_mmio[static_cast<usize>(nv::kNvidiaRegThermTemp)], 0x00003E40u); // 62.25 C
    const std::vector<u8> nv_snap = nv_mmio;

    const u64 k16GiB = 16ull * 1024ull * 1024ull * 1024ull;
    g_mock_bar1.address = 0x4000000000ull;
    g_mock_bar1.size = k16GiB;
    g_mock_bar1.is_io = false;
    g_mock_bar1.is_64bit = true;

    gpu::GpuInfo g_intel{};
    g_intel.vendor_id = gpu::kVendorIntel;
    g_intel.device_id = 0xE20Bu;
    g_intel.vendor = "Intel";
    g_intel.family = "battlemage-xe2";
    g_intel.mmio_virt = intel_mmio.data();
    g_intel.mmio_size = static_cast<u64>(intel_mmio.size());
    g_intel.mmio_live = true;

    gpu::GpuInfo g_nv{};
    g_nv.vendor_id = gpu::kVendorNvidia;
    g_nv.device_id = 0x2C05u;
    g_nv.vendor = "NVIDIA";
    g_nv.family = "blackwell-rtx-5000";
    g_nv.mmio_virt = nv_mmio.data();
    g_nv.mmio_size = static_cast<u64>(nv_mmio.size());
    nv::Probe(g_nv);

    gpu::GpuInfo g_qemu{};
    g_qemu.vendor_id = gpu::kVendorQemuBochs;
    g_qemu.device_id = 0x1111u;
    g_qemu.vendor = "QEMU-Bochs";
    g_qemu.family = "qemu-bochs-vga";
    g_qemu.mmio_live = true;

    g_mock_gpus.push_back(g_intel);
    g_mock_gpus.push_back(g_nv);
    g_mock_gpus.push_back(g_qemu);

    // Slot 0: Intel Battlemage Xe2
    const gpu::GpuTelemetryReading r0 = gpu::GpuTelemetryRead(0u);
    EXPECT_TRUE(r0.valid && r0.is_intel && r0.rpstat_valid);
    EXPECT_EQ(r0.intel_freq_gen, gpu::IntelGtFreqGen::Xe2Battlemage);
    EXPECT_EQ(r0.freq_mhz_est, 2500u);
    EXPECT_FALSE(r0.temp_valid);

    // Slot 1: NVIDIA Blackwell GB203
    const gpu::GpuTelemetryReading r1 = gpu::GpuTelemetryRead(1u);
    EXPECT_TRUE(r1.valid && r1.is_nvidia && !r1.rpstat_valid);
    EXPECT_TRUE(r1.temp_valid);
    EXPECT_EQ(r1.temp_c, 62u);
    EXPECT_EQ(r1.bar1_size_bytes, k16GiB);
    EXPECT_EQ(r1.vram_size_bytes, k16GiB);

    // Slot 2: QEMU Bochs-VGA honesty contract (temp_valid=false, freq unavailable)
    const gpu::GpuTelemetryReading r2 = gpu::GpuTelemetryRead(2u);
    EXPECT_TRUE(r2.valid && !r2.is_intel && !r2.is_nvidia);
    EXPECT_FALSE(r2.rpstat_valid);
    EXPECT_FALSE(r2.temp_valid);
    EXPECT_EQ(r2.temp_c, 0u);
    EXPECT_EQ(r2.bar1_size_bytes, 0ull);

    // Out-of-range index returns valid=false
    EXPECT_FALSE(gpu::GpuTelemetryRead(3u).valid);

    // Verify strictly read-only telemetry: zero MMIO bytes mutated
    EXPECT_EQ(std::memcmp(intel_mmio.data(), intel_snap.data(), intel_mmio.size()), 0);
    EXPECT_EQ(std::memcmp(nv_mmio.data(), nv_snap.data(), nv_mmio.size()), 0);

    gpu::GpuTelemetryProbe();
}

// ===========================================================================
// 6. Kernel boot self-tests run cleanly under host ASan/UBSan + MSVC
// ===========================================================================

void TestBootSelfTests()
{
    ClearMockState();
    g_crypto_serial.clear();
    nv::NvidiaGspFwSelfTest();
    EXPECT_TRUE(g_crypto_serial.find("[gpu/nvidia-fw] selftest PASS") != std::string::npos);

    g_crypto_serial.clear();
    amd::AmdGfxFwSelfTest();
    EXPECT_TRUE(g_crypto_serial.find("[gpu/amd-fw] selftest PASS") != std::string::npos);

    g_crypto_serial.clear();
    amd::AmdCpUcodeSelfTest();
    EXPECT_TRUE(g_crypto_serial.find("[gpu/amd/ucode] selftest PASS") != std::string::npos);

    g_crypto_serial.clear();
    intel::IntelGscFwSelfTest();
    EXPECT_TRUE(g_crypto_serial.find("[intel-gsc-fw] selftest pass") != std::string::npos);

    g_crypto_serial.clear();
    gpu::GpuTelemetrySelfTest();
    EXPECT_TRUE(g_crypto_serial.find("[gpu-telemetry-selftest] PASS") != std::string::npos);

    g_crypto_serial.clear();
    nv::NvidiaGspSelfTest();
    EXPECT_TRUE(g_crypto_serial.find("[nvidia-gsp-selftest] PASS") != std::string::npos);
}

} // namespace

int main()
{
    TestNvidiaBlackwellAndWpr();
    TestNvidiaHsV2AndElf64();
    TestAmdPspDmcubSdmaGfx12();
    TestIntelGscCpdManifest();
    TestMultiVendorTelemetry();
    TestBootSelfTests();
    return ::duetos_host_test::finish_main("gpu_fw_telemetry_wave23");
}
