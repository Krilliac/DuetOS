// DuetOS — LibFuzzer harness for the SDHCI v3/v4 Host Controller State Machine,
// CSD v1/v2 Decoder, 32/64-bit ADMA2 Descriptor Engine, and Block-Device Adapter:
//   - kernel/drivers/storage/sdhci.cpp     (DecodeCapabilities, ProbeController,
//                                           SendCommand, DecodeCsdCapacity, InitCard,
//                                           BuildAdma2Descriptors32/64, BuildAdma2Table32/64)
//   - kernel/drivers/storage/sdhci_blk.cpp (MountBlockDevice, PrepareAdma2Transfer,
//                                           PollMediaPresence, HotReattach, ReadSectors,
//                                           WriteSectors, FlushDevice, BlockOps)
//
// Byte 0 selects the fuzz mode (`data[0] & 0x07u`). Heavy state (`SdhciBlockDevice`,
// `SdhciSyntheticCard`, backing/bounce/IO buffers) lives in static storage.

#include "drivers/storage/sdhci.h"
#include "drivers/storage/sdhci_blk.h"

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace
{

using namespace duetos;
using namespace duetos::drivers::storage;
using namespace duetos::drivers::storage::sdhci;

constexpr usize kFuzzMaxInputBytes = 8192u;
constexpr u32 kFuzzBackingSectors = 32u;
constexpr u32 kFuzzIoSectors = 8u;

// Keep large structs and sector buffers off the stack.
SdhciController g_ctrl{};
SdhciBlockDevice g_blk{};
SdhciSyntheticCard g_card{};
alignas(8) u8 g_backing[kFuzzBackingSectors * kSdhciSectorSize]{};
alignas(8) u8 g_bounce[kFuzzIoSectors * kSdhciSectorSize]{};
alignas(8) u8 g_io_buf[kFuzzIoSectors * kSdhciSectorSize]{};
Adma2Desc32 g_adma32[kSdhciMaxAdma2Descs]{};
Adma2Desc64 g_adma64[kSdhciMaxAdma2Descs]{};

u16 ReadLe16(const u8* p) noexcept
{
    return static_cast<u16>(static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8u));
}

u32 ReadLe32(const u8* p) noexcept
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8u) | (static_cast<u32>(p[2]) << 16u) |
           (static_cast<u32>(p[3]) << 24u);
}

u64 ReadLe64(const u8* p) noexcept
{
    return static_cast<u64>(ReadLe32(p)) | (static_cast<u64>(ReadLe32(p + 4u)) << 32u);
}

// Byte-stream-backed SDHCI register ops. Returns all-ones once exhausted so
// polling loops terminate immediately via the driver's fail-closed 0xFFFFFFFF guard.
struct FuzzRegStream
{
    const u8* data = nullptr;
    usize len = 0u;
    usize pos = 0u;
    u32 read_budget = 512u;

    static u8 Read8(void* ctx, u32) noexcept
    {
        auto* s = static_cast<FuzzRegStream*>(ctx);
        if (s == nullptr || s->read_budget == 0u || s->pos >= s->len)
        {
            return 0xFFu;
        }
        --s->read_budget;
        return s->data[s->pos++];
    }

    static u16 Read16(void* ctx, u32) noexcept
    {
        auto* s = static_cast<FuzzRegStream*>(ctx);
        if (s == nullptr || s->read_budget == 0u || (s->len - s->pos) < 2u)
        {
            return 0xFFFFu;
        }
        --s->read_budget;
        const u16 v = ReadLe16(s->data + s->pos);
        s->pos += 2u;
        return v;
    }

    static u32 Read32(void* ctx, u32) noexcept
    {
        auto* s = static_cast<FuzzRegStream*>(ctx);
        if (s == nullptr || s->read_budget == 0u || (s->len - s->pos) < 4u)
        {
            return 0xFFFFFFFFu;
        }
        --s->read_budget;
        const u32 v = ReadLe32(s->data + s->pos);
        s->pos += 4u;
        return v;
    }

    static void Write8(void*, u32, u8) noexcept {}
    static void Write16(void*, u32, u16) noexcept {}
    static void Write32(void*, u32, u32) noexcept {}

    SdhciRegOps MakeOps() noexcept { return SdhciRegOps{this, &Read8, &Read16, &Read32, &Write8, &Write16, &Write32}; }
};

void FuzzModeRawRegStream(const u8* buf, usize len) noexcept
{
    FuzzRegStream stream{buf, len, 0u, 512u};
    const SdhciRegOps ops = stream.MakeOps();

    ResetController(&g_ctrl);
    if (ProbeController(&g_ctrl, &ops) == SdhciStatus::Ok)
    {
        (void)InitCard(&g_ctrl);
        if (len >= 7u)
        {
            const u8 cmd_idx = static_cast<u8>(buf[0] & 0x3Fu);
            const u32 arg = ReadLe32(buf + 1u);
            const u16 flags = ReadLe16(buf + 5u);
            u32 resp[4] = {};
            (void)SendCommand(&g_ctrl, cmd_idx, arg, flags, resp);
        }
    }
}

void FuzzModeCapsAndCsd(const u8* buf, usize len) noexcept
{
    if (len >= 10u)
    {
        const u32 raw_cap0 = ReadLe32(buf + 0u);
        const u32 raw_cap1 = ReadLe32(buf + 4u);
        const u16 raw_ver = ReadLe16(buf + 8u);
        Capabilities caps{};
        (void)DecodeCapabilities(raw_cap0, raw_cap1, raw_ver, &caps);
    }

    if (len >= 16u)
    {
        u32 resp[4] = {
            ReadLe32(buf + 0u),
            ReadLe32(buf + 4u),
            ReadLe32(buf + 8u),
            ReadLe32(buf + 12u),
        };
        SdhciCsdInfo csd{};
        (void)DecodeCsdCapacity(resp, &csd);
    }

    if (len >= 26u)
    {
        u32 resp2[4] = {
            ReadLe32(buf + 10u),
            ReadLe32(buf + 14u),
            ReadLe32(buf + 18u),
            ReadLe32(buf + 22u),
        };
        SdhciCsdInfo csd2{};
        (void)DecodeCsdCapacity(resp2, &csd2);
    }
}

void FuzzModeAdma2Builders(const u8* buf, usize len) noexcept
{
    Adma2ScatterSegment segs[16] = {};
    u32 seg_count = 0u;
    usize off = 0u;
    while (seg_count < 16u && (off + 12u) <= len)
    {
        segs[seg_count].phys_addr = ReadLe64(buf + off);
        segs[seg_count].length = ReadLe32(buf + off + 8u);
        ++seg_count;
        off += 12u;
    }

    const bool irq_end = (len > 0u) ? ((buf[0] & 1u) != 0u) : true;
    const u32 max_descs = (len > 1u) ? static_cast<u32>((buf[1] % kSdhciMaxAdma2Descs) + 1u) : kSdhciMaxAdma2Descs;

    u32 out_cnt32 = 0u;
    if (BuildAdma2Descriptors32(segs, seg_count, g_adma32, max_descs, &out_cnt32, irq_end) == SdhciStatus::Ok)
    {
        (void)Adma2TotalBytes32(g_adma32, out_cnt32);
    }

    u32 out_cnt64 = 0u;
    if (BuildAdma2Descriptors64(segs, seg_count, g_adma64, max_descs, &out_cnt64, irq_end) == SdhciStatus::Ok)
    {
        (void)Adma2TotalBytes64(g_adma64, out_cnt64);
    }

    if (len >= 16u)
    {
        const u64 phys = ReadLe64(buf + 0u);
        const u64 total = ReadLe64(buf + 8u);
        u32 cnt32 = 0u;
        if (BuildAdma2Table32(phys, total, g_adma32, kSdhciMaxAdma2Descs, &cnt32, irq_end) == SdhciStatus::Ok)
        {
            (void)Adma2TotalBytes32(g_adma32, cnt32);
        }
        u32 cnt64 = 0u;
        if (BuildAdma2Table64(phys, total, g_adma64, kSdhciMaxAdma2Descs, &cnt64, irq_end) == SdhciStatus::Ok)
        {
            (void)Adma2TotalBytes64(g_adma64, cnt64);
        }

        // Also exercise PrepareAdma2Transfer on both v3 (32-bit) and v4 (64-bit) modes.
        ResetBlockDevice(&g_blk);
        g_blk.mounted = true;
        g_blk.ctrl.addr64_enabled = (len > 16u) && ((buf[16] & 1u) != 0u);
        g_blk.ctrl.host_caps.supports_64bit_adma = g_blk.ctrl.addr64_enabled;
        u32 prep_cnt = 0u;
        bool prep_64 = false;
        (void)PrepareAdma2Transfer(&g_blk, phys, total, &prep_cnt, &prep_64);
    }
}

void FuzzModeBlockDevFuzzRegs(const u8* buf, usize len) noexcept
{
    if (len < 2u)
    {
        return;
    }
    const bool force_ro = (buf[0] & 1u) != 0u;
    FuzzRegStream stream{buf + 1u, len - 1u, 0u, 512u};
    const SdhciRegOps ops = stream.MakeOps();

    ResetBlockDevice(&g_blk);
    const SdhciBlkStatus mst = MountBlockDevice(&g_blk, &ops, nullptr, force_ro);
    (void)PollMediaPresence(&g_blk);
    if (mst == SdhciBlkStatus::Ok)
    {
        (void)ReadSectors(&g_blk, 0ULL, 1u, g_io_buf);
        (void)WriteSectors(&g_blk, 0ULL, 1u, g_io_buf);
        (void)FlushDevice(&g_blk);
        (void)HotReattach(&g_blk, "sd-fuzz");
    }
}

void FuzzModeSyntheticIoBounds(const u8* buf, usize len) noexcept
{
    if (len < 4u)
    {
        return;
    }
    const bool is_sdhc = (buf[0] & 0x01u) != 0u;
    const bool v4_64bit = (buf[0] & 0x02u) != 0u;
    const bool force_ro = (buf[0] & 0x04u) != 0u;
    const bool enable_bounce = (buf[0] & 0x08u) != 0u;
    const bool use_phys_ovr = (buf[0] & 0x10u) != 0u;

    SdhciSyntheticCardInit(&g_card, g_backing, kFuzzBackingSectors, is_sdhc, v4_64bit);
    g_card.write_protected = (buf[1] & 0x01u) != 0u;
    g_card.card_inserted = (buf[1] & 0x02u) == 0u;
    g_card.device_absent = (buf[1] & 0x04u) != 0u;
    g_card.inject_data_error = (buf[1] & 0x08u) != 0u;
    g_card.vanish_on_dma = (buf[1] & 0x10u) != 0u;
    if (enable_bounce)
    {
        g_card.bounce_storage = g_bounce;
        g_card.bounce_capacity_bytes = static_cast<u32>(sizeof(g_bounce));
    }
    if (use_phys_ovr && len >= 20u)
    {
        g_card.use_phys_override = true;
        g_card.data_phys_override = ReadLe64(buf + 4u);
        g_card.table_phys_override = ReadLe64(buf + 12u);
    }

    const SdhciRegOps reg_ops = SdhciSyntheticMakeRegOps(&g_card);
    const SdhciDmaOps dma_ops = SdhciSyntheticMakeDmaOps(&g_card);

    ResetBlockDevice(&g_blk);
    if (MountBlockDevice(&g_blk, &reg_ops, &dma_ops, force_ro) != SdhciBlkStatus::Ok)
    {
        return;
    }
    (void)RegisterBlockDevice(&g_blk, "sd0");
    BlockDesc desc{};
    const bool has_desc = SdhciMakeBlockDesc(&g_blk, "sd0", &desc);

    usize off = use_phys_ovr ? 20u : 4u;
    for (u32 step = 0u; step < 16u && (off + 12u) <= len; ++step)
    {
        const u8 op = static_cast<u8>(buf[off + 0u] & 0x07u);
        const u8 align_off = static_cast<u8>(buf[off + 1u] & 0x03u);
        const u16 raw_cnt = ReadLe16(buf + off + 2u);
        const u64 raw_lba = ReadLe64(buf + off + 4u);
        off += 12u;

        // Safe caller-buffer contract: out-of-range/zero-count calls hit driver
        // bounds rejection before touching `g_io_buf`; in-bounds transfers stay
        // within `kFuzzIoSectors - 1` sectors so even unaligned `g_io_buf + align_off`
        // never exceeds `sizeof(g_io_buf)`.
        const bool oob = (raw_cnt == 0u) || (raw_lba > g_blk.sector_count) ||
                         (static_cast<u64>(raw_cnt) > (g_blk.sector_count - raw_lba));
        const u32 safe_cnt = oob ? static_cast<u32>(raw_cnt) : static_cast<u32>((raw_cnt % (kFuzzIoSectors - 1u)) + 1u);
        u8* io_ptr = g_io_buf + align_off;

        switch (op)
        {
        case 0u:
            (void)ReadSectors(&g_blk, raw_lba, safe_cnt, io_ptr);
            break;
        case 1u:
            std::memset(io_ptr, static_cast<int>(step),
                        static_cast<usize>((safe_cnt <= (kFuzzIoSectors - 1u)) ? (safe_cnt * kSdhciSectorSize)
                                                                               : kSdhciSectorSize));
            (void)WriteSectors(&g_blk, raw_lba, safe_cnt, io_ptr);
            break;
        case 2u:
            (void)FlushDevice(&g_blk);
            break;
        case 3u:
            if (has_desc && desc.ops != nullptr)
            {
                (void)desc.ops->read(desc.cookie, raw_lba, safe_cnt, io_ptr);
                (void)desc.ops->write(desc.cookie, raw_lba, safe_cnt, io_ptr);
                (void)desc.ops->flush(desc.cookie);
            }
            break;
        case 4u:
            g_card.write_protected = !g_card.write_protected;
            (void)PollMediaPresence(&g_blk);
            break;
        case 5u:
            g_card.card_inserted = !g_card.card_inserted;
            (void)PollMediaPresence(&g_blk);
            break;
        case 6u:
            g_card.card_inserted = true;
            g_card.device_absent = false;
            (void)HotReattach(&g_blk, "sd0");
            break;
        default:
            g_card.inject_data_error = !g_card.inject_data_error;
            break;
        }
    }

    (void)UnregisterBlockDevice(&g_blk);
}

void FuzzModeLifecycleAndBounce(const u8* buf, usize len) noexcept
{
    const bool v4_64bit = (len > 0u) && ((buf[0] & 1u) != 0u);
    const bool is_sdhc = (len > 0u) && ((buf[0] & 2u) != 0u);
    SdhciSyntheticCardInit(&g_card, g_backing, kFuzzBackingSectors, is_sdhc, v4_64bit);
    g_card.bounce_storage = g_bounce;
    g_card.bounce_capacity_bytes = static_cast<u32>(sizeof(g_bounce));

    const SdhciRegOps reg_ops = SdhciSyntheticMakeRegOps(&g_card);
    const SdhciDmaOps dma_ops = SdhciSyntheticMakeDmaOps(&g_card);
    ResetBlockDevice(&g_blk);
    if (MountBlockDevice(&g_blk, &reg_ops, &dma_ops, false) != SdhciBlkStatus::Ok)
    {
        return;
    }

    // Exercise unaligned write + read through bounce buffer, then >4 GiB 32-bit override.
    const usize misalign = (len > 1u) ? static_cast<usize>((buf[1] & 0x03u) | 1u) : 1u;
    (void)WriteSectors(&g_blk, 0ULL, 2u, g_io_buf + misalign);
    (void)ReadSectors(&g_blk, 0ULL, 2u, g_io_buf + misalign);

    g_card.use_phys_override = true;
    g_card.data_phys_override = 0x0000000180000000ULL;
    (void)WriteSectors(&g_blk, 2ULL, 1u, g_io_buf);
    (void)ReadSectors(&g_blk, 2ULL, 1u, g_io_buf);

    // Surprise eject -> faulted -> hot-reattach.
    g_card.card_inserted = false;
    (void)PollMediaPresence(&g_blk);
    (void)ReadSectors(&g_blk, 0ULL, 1u, g_io_buf);
    g_card.card_inserted = true;
    (void)HotReattach(&g_blk, "sd0");
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (data == nullptr || size == 0u || size > kFuzzMaxInputBytes)
    {
        return 0;
    }

    const u8 mode = static_cast<u8>(data[0] & 0x07u);
    const u8* const buf = reinterpret_cast<const u8*>(data + 1u);
    const usize len = static_cast<usize>(size - 1u);

    switch (mode)
    {
    case 0u:
        FuzzModeRawRegStream(buf, len);
        break;
    case 1u:
        FuzzModeCapsAndCsd(buf, len);
        break;
    case 2u:
        FuzzModeAdma2Builders(buf, len);
        break;
    case 3u:
        FuzzModeBlockDevFuzzRegs(buf, len);
        break;
    case 4u:
        FuzzModeSyntheticIoBounds(buf, len);
        break;
    case 5u:
        FuzzModeLifecycleAndBounce(buf, len);
        break;
    case 6u:
        FuzzModeCapsAndCsd(buf, len);
        FuzzModeAdma2Builders(buf, len);
        break;
    default:
        FuzzModeRawRegStream(buf, len);
        FuzzModeCapsAndCsd(buf, len);
        FuzzModeAdma2Builders(buf, len);
        break;
    }

    return 0;
}
