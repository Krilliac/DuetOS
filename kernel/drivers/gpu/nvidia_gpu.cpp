/*
 * DuetOS — NVIDIA GeForce (Turing+ through Blackwell GB20x) driver
 * scaffold: implementation.
 *
 * See `nvidia_gpu.h` for scope and the strict read-only / display-safe
 * hardware contract.
 */

#include "drivers/gpu/nvidia_gpu.h"

#include "arch/x86_64/serial.h"
#include "drivers/gpu/nvidia_gsp_fw.h"
#include "drivers/pci/pci.h"
#include "loader/firmware_loader.h"
#include "log/klog.h"
#include "mm/dma.h"
#include "mm/zone.h"

namespace duetos::drivers::gpu::nvidia
{

namespace
{

bool g_brought_up = false;
u64 g_bar1_phys = 0;
u64 g_bar1_size = 0;
u64 g_vram_bytes = 0;
NvidiaBootId g_boot_id = {};
bool g_wpr2_valid = false;
GspWpr2Meta g_wpr2_summary = {};

u32 Mmio32(const GpuInfo& g, u64 offset)
{
    if (g.mmio_virt == nullptr || offset + 4u > g.mmio_size)
        return 0xFFFFFFFFu;
    auto* p = reinterpret_cast<volatile u32*>(static_cast<u8*>(g.mmio_virt) + offset);
    return *p;
}

const char* PfifoIntrTag(u32 intr)
{
    if (intr == 0xFFFFFFFFu)
        return "decode-failed";
    if (intr == 0u)
        return "idle";
    return "pending";
}

bool StrEq(const char* a, const char* b)
{
    if (a == nullptr || b == nullptr)
        return false;
    while (*a != '\0' && *b != '\0')
    {
        if (*a != *b)
            return false;
        ++a;
        ++b;
    }
    return *a == *b;
}

const char* BlackwellGb20xArchName(u8 impl)
{
    switch (impl)
    {
    case 0x2u:
        return "GB202-blackwell";
    case 0x3u:
        return "GB203-blackwell"; // RTX 5080 / RTX 5070 Ti
    case 0x5u:
        return "GB205-blackwell";
    case 0x6u:
        return "GB206-blackwell";
    case 0x7u:
        return "GB207-blackwell";
    default:
        return "GB20x-blackwell";
    }
}

void ClassifyArchFields(NvidiaBootId* out)
{
    switch (out->arch)
    {
    case 0x16u:
        out->family = NvidiaArchFamily::Turing;
        out->arch_name = "TU10x-turing";
        out->gsp_fw_basename = "gsp_tu10x.bin";
        break;
    case 0x17u:
        out->family = NvidiaArchFamily::Ampere;
        out->arch_name = "GA10x-ampere";
        out->gsp_fw_basename = "gsp_ga10x.bin";
        break;
    case 0x18u:
        // PMC_BOOT_42 arch 0x18 is used by GB10x/Blackwell (and legacy
        // cross-vendor mapping in gpu.cpp); treat as Blackwell with
        // GB20x-compatible GSP probe readiness.
        out->family = NvidiaArchFamily::Blackwell;
        out->arch_name = "GB10x-blackwell";
        out->gsp_fw_basename = "gsp_gb20x.bin";
        break;
    case 0x19u:
        out->family = NvidiaArchFamily::Ada;
        out->arch_name = "AD10x-ada";
        out->gsp_fw_basename = "gsp_ad10x.bin";
        break;
    case 0x1Au:
        out->family = NvidiaArchFamily::Blackwell;
        out->arch_name = "GB10x-blackwell";
        out->gsp_fw_basename = "gsp_gb20x.bin";
        break;
    case 0x1Bu:
        out->family = NvidiaArchFamily::Blackwell;
        out->arch_name = BlackwellGb20xArchName(out->impl);
        out->gsp_fw_basename = "gsp_gb20x.bin";
        break;
    case 0x11u:
        out->family = NvidiaArchFamily::PreTuring;
        out->arch_name = "GM10x-maxwell";
        out->gsp_fw_basename = nullptr;
        break;
    case 0x12u:
        out->family = NvidiaArchFamily::PreTuring;
        out->arch_name = "GM20x-maxwell";
        out->gsp_fw_basename = nullptr;
        break;
    case 0x13u:
        out->family = NvidiaArchFamily::PreTuring;
        out->arch_name = "GP10x-pascal";
        out->gsp_fw_basename = nullptr;
        break;
    case 0x14u:
        out->family = NvidiaArchFamily::PreTuring;
        out->arch_name = "GV10x-volta";
        out->gsp_fw_basename = nullptr;
        break;
    default:
        out->family = NvidiaArchFamily::Unknown;
        out->arch_name = nullptr;
        out->gsp_fw_basename = nullptr;
        break;
    }
}

// Probe + parse the nvfw_bin_hdr container (and optional inner ELF64
// RISC-V section spans) on each blob the loader returns.
void ProbeAndParseNvidiaBlob(const char* basename)
{
    ProbeFirmwareBlob("nvidia-gpu", "[gpu/nvidia]", basename);

    ::duetos::core::FwLoadRequest req{};
    req.vendor = "nvidia-gpu";
    req.basename = basename;
    req.min_bytes = kNvidiaBinHdrBytes;
    req.max_bytes = kNvidiaMaxGspImageBytes;
    auto fw = ::duetos::core::FwLoad(req);
    if (!fw.has_value())
        return;
    NvidiaGspFwParsed parsed{};
    auto r = NvidiaGspFwParse(fw.value().data, fw.value().size, &parsed);
    if (r.has_value())
    {
        NvidiaGspFwLog(basename, parsed);
        if (parsed.payload_looks_elf && parsed.payload != nullptr)
        {
            NvidiaGspElfParsed elf{};
            if (NvidiaGspElfParse(parsed.payload, parsed.payload_size, &elf).has_value() && elf.valid)
            {
                arch::SerialWrite("[gpu/nvidia-fw] ");
                arch::SerialWrite(basename);
                arch::SerialWrite(" elf64 fwimage_bytes=");
                arch::SerialWriteHex(elf.fwimage.size);
                arch::SerialWrite(" sigs=");
                arch::SerialWriteHex(elf.signature_count);
                arch::SerialWrite("\n");
            }
        }
    }
    else
    {
        // Some NVIDIA firmware distributions drop the raw ELF64 RISC-V
        // image directly (without an outer nvfw_bin_hdr wrapper). Try
        // the inner ELF64 section parser before declaring rejection.
        NvidiaGspElfParsed elf{};
        if (NvidiaGspElfParse(fw.value().data, fw.value().size, &elf).has_value() && elf.valid)
        {
            arch::SerialWrite("[gpu/nvidia-fw] ");
            arch::SerialWrite(basename);
            arch::SerialWrite(" raw-elf64 fwimage_bytes=");
            arch::SerialWriteHex(elf.fwimage.size);
            arch::SerialWrite(" sigs=");
            arch::SerialWriteHex(elf.signature_count);
            arch::SerialWrite("\n");
        }
        else
        {
            arch::SerialWrite("[gpu/nvidia-fw] ");
            arch::SerialWrite(basename);
            arch::SerialWrite(" rejected (reason=");
            arch::SerialWriteHex(parsed.reject_reason);
            arch::SerialWrite(")\n");
        }
    }
    ::duetos::core::FwRelease(fw.value());
}

void ProbeFirmwareBlobs(const NvidiaBootId& boot_id)
{
    // Probe the detected architecture's exact GSP blob first, then the
    // standard per-arch (Blackwell / Ada / Ampere) and generic names
    // without probing the same basename twice.
    static constexpr const char* kStandardBlobs[] = {
        "gsp_gb20x.bin", "gsp_ad10x.bin", "gsp_ga10x.bin", "gsp_rm.bin", "gsp_log.bin", "bootloader.bin",
    };

    const char* primary = boot_id.gsp_fw_basename;
    if (primary != nullptr)
        ProbeAndParseNvidiaBlob(primary);

    for (const char* name : kStandardBlobs)
    {
        if (primary != nullptr && StrEq(name, primary))
            continue;
        ProbeAndParseNvidiaBlob(name);
    }
}

// Little-endian store/load — the GSP RPC ring is LE on the wire.
void StoreLe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16u) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24u) & 0xFFu);
}

u32 LoadLe32(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8u) | (static_cast<u32>(p[2]) << 16u) |
           (static_cast<u32>(p[3]) << 24u);
}

// Additive checksum over `len` payload bytes. Cheap corruption
// guard — matches the open-gpu-kernel-modules RPC checksum, not a
// security primitive.
u32 PayloadChecksum(const u8* payload, u32 len)
{
    u32 sum = 0;
    for (u32 i = 0; i < len; ++i)
        sum += payload[i];
    return sum;
}

bool IsPowerOfTwo(u32 v)
{
    return v != 0 && (v & (v - 1u)) == 0;
}

bool AlignUpChecked(u64 v, u64 align, u64* out)
{
    if (align == 0u || (align & (align - 1u)) != 0u)
        return false;
    const u64 mask = align - 1u;
    if (v > (~u64{0} - mask))
        return false;
    *out = (v + mask) & ~mask;
    return true;
}

bool AddCheckedU64(u64 a, u64 b, u64* out)
{
    if (a > (~u64{0} - b))
        return false;
    *out = a + b;
    return true;
}

} // namespace

NvidiaBootId NvidiaDecodeBootId(u32 pmc_boot_0, u32 pmc_boot_42)
{
    NvidiaBootId out{};
    const bool boot42_valid = (pmc_boot_42 != 0u && pmc_boot_42 != 0xFFFFFFFFu && ((pmc_boot_42 >> 24u) & 0x1Fu) != 0u);
    const bool boot0_valid = (pmc_boot_0 != 0u && pmc_boot_0 != 0xFFFFFFFFu);

    if (boot42_valid)
    {
        out.valid = true;
        out.from_boot42 = true;
        out.arch = static_cast<u8>((pmc_boot_42 >> 24u) & 0x1Fu);
        out.impl = static_cast<u8>((pmc_boot_42 >> 20u) & 0x0Fu);
        out.major_rev = static_cast<u8>((pmc_boot_42 >> 16u) & 0x0Fu);
        out.minor_rev = static_cast<u8>((pmc_boot_42 >> 12u) & 0x0Fu);
        ClassifyArchFields(&out);
        return out;
    }

    if (boot0_valid)
    {
        out.valid = true;
        out.from_boot42 = false;
        out.arch = static_cast<u8>((pmc_boot_0 >> 24u) & 0x1Fu);
        out.impl = static_cast<u8>((pmc_boot_0 >> 20u) & 0x0Fu);
        out.major_rev = static_cast<u8>((pmc_boot_0 >> 4u) & 0x0Fu);
        out.minor_rev = static_cast<u8>(pmc_boot_0 & 0x0Fu);
        ClassifyArchFields(&out);
        return out;
    }

    return out;
}

u64 NvidiaDecodeLocalMemoryRangeBytes(u32 pfb_local_mem_range)
{
    if (pfb_local_mem_range == 0u || pfb_local_mem_range == 0xFFFFFFFFu)
        return 0u;

    const u32 lower_scale = pfb_local_mem_range & 0x0Fu;
    const u32 lower_mag = (pfb_local_mem_range >> 4u) & 0x3Fu;
    const bool ecc_mode = (pfb_local_mem_range & (1u << 30u)) != 0u;

    if (lower_mag == 0u)
        return 0u;

    // Max shift is 15 + 20 = 35; 63 << 35 (~2 TiB) never overflows u64.
    u64 bytes = static_cast<u64>(lower_mag) << (lower_scale + 20u);
    if (ecc_mode)
        bytes -= (bytes >> 4u); // ECC reserves 1/16th of local VRAM
    return bytes;
}

u64 NvidiaDecodeLocalMemoryRangeMb(u32 pfb_local_mem_range)
{
    return NvidiaDecodeLocalMemoryRangeBytes(pfb_local_mem_range) >> 20u;
}

u64 NvidiaSelectVramEndBytes(u64 local_mem_bytes, u64 bar1_size_bytes)
{
    if (local_mem_bytes != 0u)
        return local_mem_bytes;
    return bar1_size_bytes;
}

u64 Bar1PhysAddr()
{
    return g_bar1_phys;
}

u64 Bar1SizeBytes()
{
    return g_bar1_size;
}

u64 VramSizeBytes()
{
    return g_vram_bytes;
}

NvidiaBootId LastBootId()
{
    return g_boot_id;
}

bool HasWpr2Summary()
{
    return g_wpr2_valid;
}

GspWpr2Meta LastWpr2Summary()
{
    return g_wpr2_summary;
}

bool LogWpr2HwProbeSummary(const NvidiaBootId& boot_id, u64 vram_bytes, GspWpr2Meta* out_meta)
{
    if (!boot_id.valid || vram_bytes == 0u)
        return false;

    const GspWpr2Arch wpr_arch = GspWpr2ArchFromFamily(boot_id.family);
    if (wpr_arch == GspWpr2Arch::Unknown)
        return false;

    GspWpr2Config cfg{};
    cfg.arch = wpr_arch;
    cfg.fb_size = vram_bytes;
    cfg.gsp_fw_size = kGspWpr2DefaultFwEstimateBytes;

    GspWpr2Meta meta{};
    if (!GspComputeWpr2Meta(cfg, &meta).has_value())
        return false;

    if (out_meta != nullptr)
        *out_meta = meta;

    arch::SerialWrite("[hw-probe] nvidia_wpr2 arch=");
    arch::SerialWrite(boot_id.arch_name != nullptr ? boot_id.arch_name : "nvidia-gsp");
    arch::SerialWrite(" rev=");
    arch::SerialWriteHex(meta.revision);
    arch::SerialWrite(" vram=");
    arch::SerialWriteHex(meta.fb_size);
    arch::SerialWrite(" wpr2_start=");
    arch::SerialWriteHex(meta.gsp_fw_wpr_start);
    arch::SerialWrite(" wpr2_end=");
    arch::SerialWriteHex(meta.gsp_fw_wpr_end);
    arch::SerialWrite(" frts=");
    arch::SerialWriteHex(meta.frts_offset);
    arch::SerialWrite(" elf=");
    arch::SerialWriteHex(meta.gsp_fw_offset);
    arch::SerialWrite(" heap=");
    arch::SerialWriteHex(meta.gsp_fw_heap_offset);
    arch::SerialWrite(" non_wpr=");
    arch::SerialWriteHex(meta.non_wpr_heap_offset);
    arch::SerialWrite("\n");
    return true;
}

::duetos::core::Result<void> GspRpcEncode(u8* slot, u32 slot_bytes, u32 function, const u8* payload, u32 payload_len,
                                          u32 sequence)
{
    if (slot == nullptr || (payload == nullptr && payload_len != 0))
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (slot_bytes < kGspRpcHeaderBytes || payload_len > slot_bytes - kGspRpcHeaderBytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BufferTooSmall};

    const u32 total = kGspRpcHeaderBytes + payload_len;
    StoreLe32(slot + 0, function);
    StoreLe32(slot + 4, total);
    StoreLe32(slot + 8, sequence);
    StoreLe32(slot + 12, PayloadChecksum(payload, payload_len));
    for (u32 i = 0; i < payload_len; ++i)
        slot[kGspRpcHeaderBytes + i] = payload[i];
    return {};
}

::duetos::core::Result<void> GspRpcDecode(const u8* slot, u32 slot_bytes, GspRpcHeader* out)
{
    if (slot == nullptr || out == nullptr || slot_bytes < kGspRpcHeaderBytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    GspRpcHeader h{};
    h.function = LoadLe32(slot + 0);
    h.length = LoadLe32(slot + 4);
    h.sequence = LoadLe32(slot + 8);
    h.checksum = LoadLe32(slot + 12);
    *out = h;

    if (h.length < kGspRpcHeaderBytes || h.length > slot_bytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    const u32 payload_len = h.length - kGspRpcHeaderBytes;
    if (PayloadChecksum(slot + kGspRpcHeaderBytes, payload_len) != h.checksum)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    return {};
}

::duetos::core::Result<u32> GspRingAdvance(u32 index, u32 slot_count)
{
    if (!IsPowerOfTwo(slot_count) || index >= slot_count)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    return (index + 1u) & (slot_count - 1u);
}

namespace
{

::duetos::core::ErrorCode ValidateRingConfig(const GspRpcRing* ring, u64& required_bytes)
{
    if (ring == nullptr || ring->dma.virt == nullptr || ring->slot_count < 2 || !IsPowerOfTwo(ring->slot_count) ||
        ring->slot_bytes < kGspRpcHeaderBytes)
        return ::duetos::core::ErrorCode::InvalidArgument;

    required_bytes = static_cast<u64>(ring->slot_count) * ring->slot_bytes;
    if (ring->dma.bytes < required_bytes)
        return ::duetos::core::ErrorCode::BufferTooSmall;
    return ::duetos::core::ErrorCode::Ok;
}

bool RingIndicesValid(const GspRpcRing& ring)
{
    return ring.tx < ring.slot_count && ring.rx < ring.slot_count;
}

u8* RingSlot(GspRpcRing& ring, u32 index)
{
    const u64 offset = static_cast<u64>(index) * ring.slot_bytes;
    return static_cast<u8*>(ring.dma.virt) + offset;
}

} // namespace

::duetos::core::Result<void> GspRpcRingReset(GspRpcRing* ring)
{
    u64 required_bytes = 0;
    const auto config = ValidateRingConfig(ring, required_bytes);
    if (config != ::duetos::core::ErrorCode::Ok)
        return ::duetos::core::Err{config};

    ring->tx = 0;
    ring->rx = 0;
    auto* storage = static_cast<u8*>(ring->dma.virt);
    for (u64 i = 0; i < required_bytes; ++i)
        storage[i] = 0;
    mm::DmaSyncForDevice(ring->dma, 0, required_bytes);
    return {};
}

::duetos::core::Result<void> GspRpcRingEnqueue(GspRpcRing* ring, u32 function, const u8* payload, u32 payload_len,
                                               u32 sequence)
{
    u64 required_bytes = 0;
    const auto config = ValidateRingConfig(ring, required_bytes);
    (void)required_bytes;
    if (config != ::duetos::core::ErrorCode::Ok)
        return ::duetos::core::Err{config};
    if (!RingIndicesValid(*ring))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    const auto next = GspRingAdvance(ring->tx, ring->slot_count);
    if (!next.has_value())
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    if (next.value() == ring->rx)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Busy};

    auto* slot = RingSlot(*ring, ring->tx);
    auto encoded = GspRpcEncode(slot, ring->slot_bytes, function, payload, payload_len, sequence);
    if (!encoded.has_value())
        return ::duetos::core::Err{encoded.error()};

    const u64 offset = static_cast<u64>(ring->tx) * ring->slot_bytes;
    mm::DmaSyncForDevice(ring->dma, offset, ring->slot_bytes);
    ring->tx = next.value();
    return {};
}

::duetos::core::Result<void> GspRpcRingDequeue(GspRpcRing* ring, GspRpcHeader* out, u8* payload, u32 payload_capacity,
                                               u32* payload_len)
{
    if (out == nullptr || payload_len == nullptr || (payload == nullptr && payload_capacity != 0))
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    u64 required_bytes = 0;
    const auto config = ValidateRingConfig(ring, required_bytes);
    (void)required_bytes;
    if (config != ::duetos::core::ErrorCode::Ok)
        return ::duetos::core::Err{config};
    if (!RingIndicesValid(*ring))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    if (ring->rx == ring->tx)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};

    const u64 offset = static_cast<u64>(ring->rx) * ring->slot_bytes;
    mm::DmaSyncForCpu(ring->dma, offset, ring->slot_bytes);
    GspRpcHeader decoded{};
    auto decode = GspRpcDecode(RingSlot(*ring, ring->rx), ring->slot_bytes, &decoded);
    if (!decode.has_value())
        return ::duetos::core::Err{decode.error()};

    const u32 decoded_payload_len = decoded.length - kGspRpcHeaderBytes;
    *payload_len = decoded_payload_len;
    if (decoded_payload_len > payload_capacity || (decoded_payload_len != 0 && payload == nullptr))
        return ::duetos::core::Err{::duetos::core::ErrorCode::BufferTooSmall};
    const auto next = GspRingAdvance(ring->rx, ring->slot_count);
    if (!next.has_value())
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    const auto* slot_payload = RingSlot(*ring, ring->rx) + kGspRpcHeaderBytes;
    for (u32 i = 0; i < decoded_payload_len; ++i)
        payload[i] = slot_payload[i];
    *out = decoded;

    ring->rx = next.value();
    return {};
}

::duetos::core::Result<GspWprLayout> GspComputeWprLayout(u64 vram_end, u64 fw_image_size, u64 radix3_size)
{
    if (vram_end == 0 || fw_image_size == 0 || radix3_size == 0)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    u64 fw_aligned = 0;
    u64 radix3_aligned = 0;
    u64 boot_args_aligned = 0;
    u64 heap_aligned = 0;
    if (!AlignUpChecked(fw_image_size, kGspWprAlign, &fw_aligned) ||
        !AlignUpChecked(radix3_size, kGspWprAlign, &radix3_aligned) ||
        !AlignUpChecked(kGspBootArgsBytes, kGspWprAlign, &boot_args_aligned) ||
        !AlignUpChecked(kGspDefaultHeapBytes, kGspWprAlign, &heap_aligned))
    {
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }

    u64 total = 0;
    if (!AddCheckedU64(fw_aligned, radix3_aligned, &total) || !AddCheckedU64(total, boot_args_aligned, &total) ||
        !AddCheckedU64(total, heap_aligned, &total) || total >= vram_end)
    {
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }

    // Align vram_end down to a page boundary if a caller supplied an
    // unaligned ceiling so every sub-region stays 4 KiB-aligned.
    const u64 aligned_vram_end = vram_end & ~(kGspWprAlign - 1u);
    if (total >= aligned_vram_end)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    GspWprLayout out{};
    out.vram_end = aligned_vram_end;
    out.wpr_base = aligned_vram_end - total;
    out.fw_image_off = out.wpr_base;
    out.fw_image_size = fw_image_size;
    out.radix3_off = out.fw_image_off + fw_aligned;
    out.radix3_size = radix3_size;
    out.boot_args_off = out.radix3_off + radix3_aligned;
    out.heap_off = out.boot_args_off + boot_args_aligned;
    out.heap_size = kGspDefaultHeapBytes;
    return out;
}

void Probe(GpuInfo& g)
{
    if (g.mmio_virt == nullptr)
    {
        arch::SerialWrite("[gpu/nvidia] BAR0 not mapped — probe skipped\n");
        return;
    }

    const u32 boot0 = Mmio32(g, kNvidiaRegPmcBoot0);
    const u32 boot42 = Mmio32(g, kNvidiaRegPmcBoot42);
    const u32 boot8 = Mmio32(g, kNvidiaRegPmcBoot8);
    const u32 intren = Mmio32(g, kNvidiaRegPmcIntrEn0);
    const u32 pfifo_intr = Mmio32(g, kNvidiaRegPfifoIntr);
    const u32 pfb = Mmio32(g, kNvidiaRegPfbPriRd);
    const u32 pbus_intr = Mmio32(g, kNvidiaRegPbusIntr0);
    const u32 local_mem_range = Mmio32(g, kNvidiaRegPfbMmuLocalMemoryRange);

    g_boot_id = NvidiaDecodeBootId(boot0, boot42);
    g_vram_bytes = NvidiaDecodeLocalMemoryRangeBytes(local_mem_range);

    // Non-destructive PCI BAR1 64-bit VRAM aperture sizing (same
    // pattern as gpu.cpp::LogBarLayout; zero GPU MMIO writes).
    pci::DeviceAddress addr{};
    addr.bus = g.bus;
    addr.device = g.device;
    addr.function = g.function;
    const pci::Bar bar1 = pci::PciReadBar(addr, 1u);
    if (!bar1.is_io && bar1.size != 0u)
    {
        g_bar1_phys = bar1.address;
        g_bar1_size = bar1.size;
    }
    else
    {
        g_bar1_phys = 0u;
        g_bar1_size = 0u;
    }

    arch::SerialWrite("[gpu/nvidia] PMC_BOOT_0=");
    arch::SerialWriteHex(boot0);
    arch::SerialWrite(" PMC_BOOT_42=");
    arch::SerialWriteHex(boot42);
    arch::SerialWrite(" PMC_BOOT_8=");
    arch::SerialWriteHex(boot8);
    if (g_boot_id.arch_name != nullptr)
    {
        arch::SerialWrite(" arch=");
        arch::SerialWrite(g_boot_id.arch_name);
    }
    arch::SerialWrite("\n");
    arch::SerialWrite("[gpu/nvidia] PMC_INTR_EN_0=");
    arch::SerialWriteHex(intren);
    arch::SerialWrite(" PFIFO_INTR=");
    arch::SerialWriteHex(pfifo_intr);
    arch::SerialWrite(" (");
    arch::SerialWrite(PfifoIntrTag(pfifo_intr));
    arch::SerialWrite(") PBUS_INTR_0=");
    arch::SerialWriteHex(pbus_intr);
    arch::SerialWrite(" PFB[0]=");
    arch::SerialWriteHex(pfb);
    arch::SerialWrite(" BAR1_SIZE=");
    arch::SerialWriteHex(g_bar1_size);
    arch::SerialWrite(" VRAM_MB=");
    arch::SerialWriteHex(g_vram_bytes >> 20u);
    arch::SerialWrite("\n");

    g.probe_reg = boot0;
    g.mmio_live = (boot0 != 0xFFFFFFFFu);
    g.arch = g_boot_id.arch_name;

    // Pure read-only WPR2 layout summary in `[hw-probe]` (zero MMIO writes).
    g_wpr2_valid = false;
    g_wpr2_summary = {};
    const u64 probe_vram = NvidiaSelectVramEndBytes(g_vram_bytes, g_bar1_size);
    g_wpr2_valid = LogWpr2HwProbeSummary(g_boot_id, probe_vram, &g_wpr2_summary);

    // Firmware probes are advisory. Run them unconditionally so an
    // operator sees whether per-arch GSP firmware is staged.
    ProbeFirmwareBlobs(g_boot_id);
}

::duetos::core::Result<void> Bringup(GpuInfo& g)
{
    KLOG_TRACE_SCOPE("drivers/gpu/nvidia", "Bringup");
    if (g_brought_up)
        return ::duetos::core::Err{::duetos::core::ErrorCode::AlreadyExists};
    if (g.mmio_virt == nullptr || !g.mmio_live)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};

    // Drive the GSP bring-up state machine as far as it can go
    // strictly read-only / display-safe on real silicon. Stops cleanly
    // at RingsAllocated and NEVER writes SEC2/GSP/PFIFO/clock/voltage
    // registers until a signed GSP booter lands.
    GspBringupPhase phase = GspBringupPhase::Idle;

    // Phase 1 — firmware validation (REAL). Prefer the detected chip's
    // per-arch blob (`gsp_gb20x.bin` / `gsp_ad10x.bin` / `gsp_ga10x.bin`
    // / `gsp_tu10x.bin`), falling back to generic `gsp_rm.bin`.
    const char* selected_basename = "gsp_rm.bin";
    ::duetos::core::FwLoadRequest req{};
    req.vendor = "nvidia-gpu";
    req.min_bytes = kNvidiaBinHdrBytes;
    req.max_bytes = kNvidiaMaxGspImageBytes;

    ::duetos::core::Result<::duetos::core::FwBlob> fw = ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
    if (g_boot_id.gsp_fw_basename != nullptr)
    {
        req.basename = g_boot_id.gsp_fw_basename;
        fw = ::duetos::core::FwLoad(req);
        if (fw.has_value())
            selected_basename = g_boot_id.gsp_fw_basename;
    }
    if (!fw.has_value())
    {
        req.basename = "gsp_rm.bin";
        fw = ::duetos::core::FwLoad(req);
        selected_basename = "gsp_rm.bin";
    }
    if (!fw.has_value())
    {
        arch::SerialWrite("[gpu/nvidia] GSP bring-up: GSP firmware absent — no firmware to boot the GSP\n");
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
    }

    u64 fw_image_size = 0;
    NvidiaGspFwParsed parsed{};
    auto pr = NvidiaGspFwParse(fw.value().data, fw.value().size, &parsed);
    if (pr.has_value())
    {
        fw_image_size = parsed.payload_size;
        if (parsed.payload_looks_elf && parsed.payload != nullptr)
        {
            NvidiaGspElfParsed elf{};
            if (NvidiaGspElfParse(parsed.payload, parsed.payload_size, &elf).has_value() && elf.valid)
                fw_image_size = elf.fwimage.size;
        }
    }
    else
    {
        // Accept raw ELF64 RISC-V GSP blobs directly too.
        NvidiaGspElfParsed elf{};
        auto er = NvidiaGspElfParse(fw.value().data, fw.value().size, &elf);
        if (!er.has_value() || !elf.valid)
        {
            arch::SerialWrite("[gpu/nvidia] GSP bring-up: ");
            arch::SerialWrite(selected_basename);
            arch::SerialWrite(" failed container/ELF64 validation\n");
            ::duetos::core::FwRelease(fw.value());
            return ::duetos::core::Err{pr.error()};
        }
        fw_image_size = elf.fwimage.size;
    }
    phase = GspBringupPhase::FirmwareValidated;

    // Phase 2 — WPR layout (REAL math against real hardware VRAM/BAR1
    // when probed, falling back to a representative synthetic ceiling
    // only when neither PFB_PRI_MMU_LOCAL_MEMORY_RANGE nor BAR1 is live).
    const u64 radix3_size = (fw_image_size / 64u) + kGspWprAlign;
    const u64 hw_vram_end = NvidiaSelectVramEndBytes(g_vram_bytes, g_bar1_size);
    const u64 vram_end =
        (hw_vram_end != 0u)
            ? hw_vram_end
            : (fw_image_size + radix3_size + kGspBootArgsBytes + kGspDefaultHeapBytes + (16ull * 1024ull * 1024ull));
    auto wpr = GspComputeWprLayout(vram_end, fw_image_size, radix3_size);
    ::duetos::core::FwRelease(fw.value());
    if (!wpr.has_value())
        return ::duetos::core::Err{wpr.error()};
    phase = GspBringupPhase::WprLaidOut;

    arch::SerialWrite("[gpu/nvidia] GSP WPR layout (");
    arch::SerialWrite(selected_basename);
    arch::SerialWrite(hw_vram_end != 0u ? ", hw-vram" : ", synthetic-vram");
    arch::SerialWrite("): vram_end=");
    arch::SerialWriteHex(wpr.value().vram_end);
    arch::SerialWrite(" base=");
    arch::SerialWriteHex(wpr.value().wpr_base);
    arch::SerialWrite(" fw_off=");
    arch::SerialWriteHex(wpr.value().fw_image_off);
    arch::SerialWrite(" heap_off=");
    arch::SerialWriteHex(wpr.value().heap_off);
    arch::SerialWrite("\n");

    // Phase 3 — RPC ring allocation (REAL).
    GspRpcRing cmd_ring{};
    GspRpcRing msg_ring{};
    auto cr = mm::AllocDmaCoherent(kGspRpcRingBytes, mm::Zone::Dma32);
    if (!cr.has_value())
        return ::duetos::core::Err{cr.error()};
    cmd_ring.dma = cr.value();
    cmd_ring.slot_count = kGspRpcSlotCount;
    cmd_ring.slot_bytes = kGspRpcSlotBytes;

    auto mr = mm::AllocDmaCoherent(kGspRpcRingBytes, mm::Zone::Dma32);
    if (!mr.has_value())
    {
        mm::FreeDmaCoherent(cmd_ring.dma);
        return ::duetos::core::Err{mr.error()};
    }
    msg_ring.dma = mr.value();
    msg_ring.slot_count = kGspRpcSlotCount;
    msg_ring.slot_bytes = kGspRpcSlotBytes;

    auto cmd_reset = GspRpcRingReset(&cmd_ring);
    auto msg_reset = GspRpcRingReset(&msg_ring);
    if (!cmd_reset.has_value() || !msg_reset.has_value())
    {
        mm::FreeDmaCoherent(msg_ring.dma);
        mm::FreeDmaCoherent(cmd_ring.dma);
        return ::duetos::core::Err{!cmd_reset.has_value() ? cmd_reset.error() : msg_reset.error()};
    }
    phase = GspBringupPhase::RingsAllocated;

    arch::SerialWrite("[gpu/nvidia] GSP RPC rings: cmd_phys=");
    arch::SerialWriteHex(cmd_ring.dma.phys);
    arch::SerialWrite(" msg_phys=");
    arch::SerialWriteHex(msg_ring.dma.phys);
    arch::SerialWrite("\n");

    // Phase 4 — boot the GSP (NEEDS SIGNED SEC2/FWSEC BOOTER).
    // STUB: no GSP boot — returns Unsupported after staging; NVIDIA stays discovery + staging only.
    // Hardware-safety stop: never write SEC2/GSP/clock/voltage regs on
    // real silicon until the signed GSP booter lands.
    arch::SerialWrite("[gpu/nvidia] GSP bring-up reached phase=RingsAllocated; "
                      "GSP boot needs real hardware + signed firmware — stopping\n");
    (void)phase;
    mm::FreeDmaCoherent(msg_ring.dma);
    mm::FreeDmaCoherent(cmd_ring.dma);

    return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
}

bool IsBroughtUp()
{
    return g_brought_up;
}

bool GspStructuralSelfTest()
{
    // 1. RPC encode/decode round-trip with a small payload.
    u8 slot[kGspRpcSlotBytes] = {};
    const u8 payload[] = {0x11, 0x22, 0x33, 0x44, 0x55};
    auto enc = GspRpcEncode(slot, static_cast<u32>(sizeof(slot)), kGspRpcFnAllocChannel, payload,
                            static_cast<u32>(sizeof(payload)), 7);
    if (!enc.has_value())
    {
        arch::SerialWrite("[nvidia-gsp-selftest] FAIL (encode)\n");
        return false;
    }
    GspRpcHeader hdr{};
    auto dec = GspRpcDecode(slot, static_cast<u32>(sizeof(slot)), &hdr);
    if (!dec.has_value() || hdr.function != kGspRpcFnAllocChannel ||
        hdr.length != kGspRpcHeaderBytes + static_cast<u32>(sizeof(payload)) || hdr.sequence != 7)
    {
        arch::SerialWrite("[nvidia-gsp-selftest] FAIL (decode round-trip)\n");
        return false;
    }

    // 2. Corruption is caught: flip a payload byte, decode must reject.
    slot[kGspRpcHeaderBytes] ^= 0xFFu;
    if (GspRpcDecode(slot, static_cast<u32>(sizeof(slot)), &hdr).has_value())
    {
        arch::SerialWrite("[nvidia-gsp-selftest] FAIL (corruption not caught)\n");
        return false;
    }

    // 3. Oversize payload is refused.
    if (GspRpcEncode(slot, static_cast<u32>(sizeof(slot)), kGspRpcFnNop, payload, kGspRpcSlotBytes, 0).has_value())
    {
        arch::SerialWrite("[nvidia-gsp-selftest] FAIL (oversize accepted)\n");
        return false;
    }

    // 4. Ring index wraps at slot_count and rejects non-power-of-two.
    auto adv = GspRingAdvance(kGspRpcSlotCount - 1, kGspRpcSlotCount);
    if (!adv.has_value() || adv.value() != 0 || GspRingAdvance(0, 17).has_value() ||
        GspRingAdvance(kGspRpcSlotCount, kGspRpcSlotCount).has_value())
    {
        arch::SerialWrite("[nvidia-gsp-selftest] FAIL (ring wrap)\n");
        return false;
    }

    // 5. Host-side bounded ring model.
    static u8 ring_storage[kGspRpcRingBytes] = {};
    GspRpcRing ring{};
    ring.dma.virt = ring_storage;
    ring.dma.bytes = sizeof(ring_storage);
    ring.slot_count = kGspRpcSlotCount;
    ring.slot_bytes = kGspRpcSlotBytes;
    if (!GspRpcRingReset(&ring).has_value())
    {
        arch::SerialWrite("[nvidia-gsp-selftest] FAIL (ring reset)\n");
        return false;
    }

    const u8 first_payload[] = {0xA1, 0xB2, 0xC3};
    if (!GspRpcRingEnqueue(&ring, kGspRpcFnAllocChannel, first_payload, static_cast<u32>(sizeof(first_payload)), 11)
             .has_value())
    {
        arch::SerialWrite("[nvidia-gsp-selftest] FAIL (ring enqueue)\n");
        return false;
    }
    GspRpcHeader first_header{};
    u8 short_payload[2] = {};
    u32 first_length = 0;
    auto short_dequeue =
        GspRpcRingDequeue(&ring, &first_header, short_payload, static_cast<u32>(sizeof(short_payload)), &first_length);
    if (short_dequeue.has_value() || short_dequeue.error() != ::duetos::core::ErrorCode::BufferTooSmall ||
        first_length != static_cast<u32>(sizeof(first_payload)) || ring.rx != 0)
    {
        arch::SerialWrite("[nvidia-gsp-selftest] FAIL (short dequeue consumed)\n");
        return false;
    }

    u8 first_output[sizeof(first_payload)] = {};
    auto first_dequeue =
        GspRpcRingDequeue(&ring, &first_header, first_output, static_cast<u32>(sizeof(first_output)), &first_length);
    if (!first_dequeue.has_value() || first_header.sequence != 11 ||
        first_length != static_cast<u32>(sizeof(first_payload)) || first_output[0] != first_payload[0] ||
        first_output[2] != first_payload[2])
    {
        arch::SerialWrite("[nvidia-gsp-selftest] FAIL (ring dequeue)\n");
        return false;
    }

    for (u32 i = 0; i < kGspRpcSlotCount - 1; ++i)
    {
        const u8 value = static_cast<u8>(i);
        if (!GspRpcRingEnqueue(&ring, kGspRpcFnNop, &value, 1, 100 + i).has_value())
        {
            arch::SerialWrite("[nvidia-gsp-selftest] FAIL (ring fifo fill)\n");
            return false;
        }
    }
    const u8 overflow_value = 0xFF;
    auto full = GspRpcRingEnqueue(&ring, kGspRpcFnNop, &overflow_value, 1, 999);
    if (full.has_value() || full.error() != ::duetos::core::ErrorCode::Busy)
    {
        arch::SerialWrite("[nvidia-gsp-selftest] FAIL (ring full accepted)\n");
        return false;
    }
    for (u32 i = 0; i < kGspRpcSlotCount - 1; ++i)
    {
        GspRpcHeader header{};
        u8 value = 0;
        u32 length = 0;
        if (!GspRpcRingDequeue(&ring, &header, &value, static_cast<u32>(sizeof(value)), &length).has_value() ||
            header.sequence != 100 + i || length != 1 || value != static_cast<u8>(i))
        {
            arch::SerialWrite("[nvidia-gsp-selftest] FAIL (ring fifo order)\n");
            return false;
        }
    }
    GspRpcHeader empty_header{};
    u8 empty_payload = 0;
    u32 empty_length = 0;
    auto empty =
        GspRpcRingDequeue(&ring, &empty_header, &empty_payload, static_cast<u32>(sizeof(empty_payload)), &empty_length);
    if (empty.has_value() || empty.error() != ::duetos::core::ErrorCode::NotReady)
    {
        arch::SerialWrite("[nvidia-gsp-selftest] FAIL (ring empty accepted)\n");
        return false;
    }

    const u8 corrupt_payload = 0x5A;
    if (!GspRpcRingEnqueue(&ring, kGspRpcFnNop, &corrupt_payload, 1, 1000).has_value())
    {
        arch::SerialWrite("[nvidia-gsp-selftest] FAIL (ring corruption setup)\n");
        return false;
    }
    ring_storage[ring.rx * ring.slot_bytes + kGspRpcHeaderBytes] ^= 0x01;
    auto corrupt =
        GspRpcRingDequeue(&ring, &empty_header, &empty_payload, static_cast<u32>(sizeof(empty_payload)), &empty_length);
    if (corrupt.has_value() || corrupt.error() != ::duetos::core::ErrorCode::Corrupt || ring.rx != 0)
    {
        arch::SerialWrite("[nvidia-gsp-selftest] FAIL (ring corruption consumed)\n");
        return false;
    }

    // 6. WPR layout math + Blackwell PMC_BOOT_42 + VRAM range decode.
    const u64 vram_end = 16ull * 1024ull * 1024ull * 1024ull; // 16 GiB (RTX 5070 Ti class)
    auto wpr = GspComputeWprLayout(vram_end, 0x400000, 0x10000);
    if (!wpr.has_value())
    {
        arch::SerialWrite("[nvidia-gsp-selftest] FAIL (wpr layout)\n");
        return false;
    }
    const GspWprLayout& w = wpr.value();
    const bool aligned = (w.wpr_base % kGspWprAlign) == 0 && (w.radix3_off % kGspWprAlign) == 0 &&
                         (w.boot_args_off % kGspWprAlign) == 0 && (w.heap_off % kGspWprAlign) == 0;
    const bool ordered = w.fw_image_off < w.radix3_off && w.radix3_off < w.boot_args_off &&
                         w.boot_args_off < w.heap_off && (w.heap_off + w.heap_size) <= vram_end;
    if (!aligned || !ordered || w.wpr_base != w.fw_image_off)
    {
        arch::SerialWrite("[nvidia-gsp-selftest] FAIL (wpr layout bounds)\n");
        return false;
    }
    if (GspComputeWprLayout(4096, 0x400000, 0x10000).has_value())
    {
        arch::SerialWrite("[nvidia-gsp-selftest] FAIL (undersize vram accepted)\n");
        return false;
    }

    // 7. Blackwell PMC_BOOT_42 (GB203 = arch 0x1B, impl 0x3) + 16 GiB VRAM decode.
    const NvidiaBootId gb203 = NvidiaDecodeBootId(0u, 0x1B310000u);
    if (!gb203.valid || gb203.family != NvidiaArchFamily::Blackwell || gb203.arch != 0x1Bu || gb203.impl != 0x3u ||
        gb203.gsp_fw_basename == nullptr || !StrEq(gb203.gsp_fw_basename, "gsp_gb20x.bin"))
    {
        arch::SerialWrite("[nvidia-gsp-selftest] FAIL (blackwell boot42 decode)\n");
        return false;
    }
    // 16 GiB = mag 16 (0x10 << 4 = 0x100) | scale 10 (0xA) => 0x10A => 16384 MiB.
    if (NvidiaDecodeLocalMemoryRangeMb(0x0000010Au) != 16384ull)
    {
        arch::SerialWrite("[nvidia-gsp-selftest] FAIL (vram range decode)\n");
        return false;
    }

    arch::SerialWrite(
        "[nvidia-gsp-selftest] PASS (rpc encode/decode, bounded ring, ring wrap, wpr layout, blackwell)\n");
    return true;
}

void NvidiaGspSelfTest()
{
    if (!GspStructuralSelfTest())
        return;
    if (!GspRpcSelfTest())
        return;

    const u64 n = GpuCount();
    bool found = false;
    bool live = false;
    for (u64 i = 0; i < n; ++i)
    {
        // Snapshot, not Gpu(i): a driver-domain restart may drop the table mid-walk.
        GpuInfo info{};
        if (!GpuSnapshot(i, &info))
            break;
        if (info.vendor_id == kVendorNvidia)
        {
            found = true;
            live = info.mmio_live;
            break;
        }
    }
    if (!found)
    {
        arch::SerialWrite("[gpu/nvidia/gsp] no NVIDIA device — skipped\n");
        return;
    }

    if (live)
    {
        arch::SerialWrite("[gpu/nvidia/gsp] selftest PASS (device present, GSP RPC gated)\n");
        return;
    }

    arch::SerialWrite("[gpu/nvidia/gsp] selftest FAIL (NVIDIA device present, BAR0 decode failed)\n");
}

} // namespace duetos::drivers::gpu::nvidia
