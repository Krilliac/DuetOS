#include "drivers/net/ath1xk_dma.h"

namespace duetos::drivers::net::ath1xk
{

namespace
{

constexpr u64 kU64Max = ~0ull;
constexpr u32 kMhiErTypeValid = 1u;
constexpr u32 kElfPtLoad = 1u;
constexpr u16 kElfTypeExec = 2u;
constexpr u16 kElfTypeDyn = 3u;
constexpr u16 kElf32PhdrSize = 32u;
constexpr u16 kElf64PhdrSize = 56u;
constexpr u32 kElf32HeaderSize = 52u;
constexpr u32 kElf64HeaderSize = 64u;
constexpr u32 kMaxDataLen = 0x3FFFu;

bool IsPowerOfTwoU32(u32 v)
{
    return v != 0u && (v & (v - 1u)) == 0u;
}

bool IsPowerOfTwoU64(u64 v)
{
    return v != 0ull && (v & (v - 1ull)) == 0ull;
}

bool AddOverflowsU64(u64 a, u64 b)
{
    return b > kU64Max - a;
}

bool RangesOverlap(u64 s1, u64 e1, u64 s2, u64 e2)
{
    return s1 < e2 && s2 < e1;
}

u16 ReadLe16(const u8* p)
{
    return static_cast<u16>(static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8u));
}

u32 ReadLe32(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8u) | (static_cast<u32>(p[2]) << 16u) |
           (static_cast<u32>(p[3]) << 24u);
}

u64 ReadLe64(const u8* p)
{
    return static_cast<u64>(ReadLe32(p)) | (static_cast<u64>(ReadLe32(p + 4u)) << 32u);
}

void ZeroDwords(u32* dst, u32 count)
{
    for (u32 i = 0u; i < count; ++i)
        dst[i] = 0u;
}

bool MhiStateValid(u8 s)
{
    return s <= static_cast<u8>(MhiChannelState::Error);
}

bool MhiBurstModeValid(u8 m)
{
    return m == static_cast<u8>(MhiBurstMode::Disable) || m == static_cast<u8>(MhiBurstMode::Enable);
}

bool MhiChannelTypeValid(u8 t)
{
    return t == static_cast<u8>(MhiChannelType::Outbound) || t == static_cast<u8>(MhiChannelType::Inbound);
}

bool MhiTreTypeValid(u8 t)
{
    return t == static_cast<u8>(MhiTreType::Noop) || t == static_cast<u8>(MhiTreType::Transfer) ||
           t == static_cast<u8>(MhiTreType::ResetChannel) || t == static_cast<u8>(MhiTreType::StopChannel) ||
           t == static_cast<u8>(MhiTreType::StartChannel);
}

Ath1xkStatus ValidateMhiRingWindow(u64 rbase, u64 rlen, u64 rp, u64 wp)
{
    if (rbase == 0ull || (rbase & (kMhiRingAlignBytes - 1ull)) != 0ull)
        return Ath1xkStatus::AlignmentInvalid;
    if ((rlen % kMhiTreBytes) != 0ull)
        return Ath1xkStatus::MhiContextInvalid;

    const u64 entries = rlen / kMhiTreBytes;
    if (entries < kMhiMinRingEntries || entries > kMhiMaxRingEntries || !IsPowerOfTwoU64(entries))
        return Ath1xkStatus::MhiContextInvalid;
    if (AddOverflowsU64(rbase, rlen))
        return Ath1xkStatus::AddressOverflow;

    const u64 rend = rbase + rlen;
    if (rp < rbase || rp >= rend || wp < rbase || wp >= rend)
        return Ath1xkStatus::MhiContextInvalid;
    if (((rp - rbase) & (kMhiRingAlignBytes - 1ull)) != 0ull || ((wp - rbase) & (kMhiRingAlignBytes - 1ull)) != 0ull)
        return Ath1xkStatus::AlignmentInvalid;
    return Ath1xkStatus::Ok;
}

Ath1xkStatus ValidateSrngGeometry(Ath1xkSrngType type, u64 dma_base, u32 entry_count, u64* out_ring_bytes)
{
    if (out_ring_bytes != nullptr)
        *out_ring_bytes = 0ull;
    if (static_cast<u8>(type) >= static_cast<u8>(Ath1xkSrngType::Count))
        return Ath1xkStatus::SrngConfigInvalid;
    if (!IsPowerOfTwoU32(entry_count) || entry_count < kSrngMinEntries || entry_count > kSrngMaxEntries)
        return Ath1xkStatus::SrngConfigInvalid;
    if (dma_base == 0ull || (dma_base & (kSrngBaseAlignBytes - 1ull)) != 0ull)
        return Ath1xkStatus::AlignmentInvalid;

    const u64 ring_bytes = static_cast<u64>(entry_count) * static_cast<u64>(kSrngDescBytes);
    if (AddOverflowsU64(dma_base, ring_bytes) || dma_base + ring_bytes > kHalMaxDmaAddr40Bit + 1ull)
        return Ath1xkStatus::AddressOverflow;

    if (out_ring_bytes != nullptr)
        *out_ring_bytes = ring_bytes;
    return Ath1xkStatus::Ok;
}

u8 NextLoopCount(u8 current)
{
    const u8 next = static_cast<u8>((current + 1u) & 0x0Fu);
    return next == 0u ? 1u : next;
}

Ath1xkStatus LatchFailure(Ath1xkPreflightContract* contract, Ath1xkStatus status)
{
    if (contract != nullptr)
    {
        contract->phase = Ath1xkPreflightPhase::Failed;
        contract->last_status = status;
        contract->hw_mmio_allowed = false;
    }
    return status;
}

} // namespace

const char* Ath1xkStatusName(Ath1xkStatus status)
{
    constexpr const char* kNames[] = {
        "ok",
        "invalid-argument",
        "unsupported-device",
        "wrong-pci-class",
        "wrong-bar",
        "bar-too-small",
        "address-overflow",
        "alignment-invalid",
        "mhi-context-invalid",
        "mhi-tre-invalid",
        "bhi-image-too-small",
        "bhi-image-too-large",
        "bhi-elf-invalid",
        "bhi-segment-count-invalid",
        "bhi-segment-out-of-bounds",
        "bhi-segment-overlap",
        "bhi-staging-exhausted",
        "srng-config-invalid",
        "srng-full",
        "srng-empty",
        "srng-descriptor-invalid",
        "srng-ring-set-incomplete",
        "invalid-state-transition",
        "hw-gated",
    };
    static_assert(sizeof(kNames) / sizeof(kNames[0]) == static_cast<u32>(Ath1xkStatus::HwGated) + 1u,
                  "Ath1xkStatusName table mismatch");
    const u32 idx = static_cast<u32>(status);
    if (idx >= sizeof(kNames) / sizeof(kNames[0]))
        return "unknown";
    return kNames[idx];
}

Ath1xkStatus Ath1xkChipFromPciId(u16 vendor_id, u16 device_id, Ath1xkChipInfo* out_info)
{
    if (out_info != nullptr)
        *out_info = {};
    if (out_info == nullptr)
        return Ath1xkStatus::InvalidArgument;
    if (vendor_id != kPciVendorQualcomm)
        return Ath1xkStatus::UnsupportedDevice;

    switch (device_id)
    {
    case kPciDeviceQca6390:
        *out_info = {kPciVendorQualcomm,
                     device_id,
                     Ath1xkGeneration::Ath11kWifi6,
                     kRequiredBarIndex,
                     kMinBarBytesAth11kClient,
                     false,
                     false,
                     "QCA6390",
                     "ath11k/QCA6390/hw2.0/amss.bin",
                     "ath11k/QCA6390/hw2.0/m3.bin",
                     "ath11k/QCA6390/hw2.0/board-2.bin"};
        return Ath1xkStatus::Ok;
    case kPciDeviceWcn6855:
        *out_info = {kPciVendorQualcomm,
                     device_id,
                     Ath1xkGeneration::Ath11kWifi6E,
                     kRequiredBarIndex,
                     kMinBarBytesAth11kClient,
                     true,
                     false,
                     "WCN6855",
                     "ath11k/WCN6855/hw2.0/amss.bin",
                     "ath11k/WCN6855/hw2.0/m3.bin",
                     "ath11k/WCN6855/hw2.0/board-2.bin"};
        return Ath1xkStatus::Ok;
    case kPciDeviceQcn9074:
        *out_info = {kPciVendorQualcomm,
                     device_id,
                     Ath1xkGeneration::Ath11kWifi6E,
                     kRequiredBarIndex,
                     kMinBarBytesHighEnd,
                     true,
                     false,
                     "QCN9074",
                     "ath11k/QCN9074/hw1.0/amss.bin",
                     "ath11k/QCN9074/hw1.0/m3.bin",
                     "ath11k/QCN9074/hw1.0/board-2.bin"};
        return Ath1xkStatus::Ok;
    case kPciDeviceWcn7850:
        *out_info = {kPciVendorQualcomm,
                     device_id,
                     Ath1xkGeneration::Ath12kWifi7,
                     kRequiredBarIndex,
                     kMinBarBytesHighEnd,
                     true,
                     true,
                     "WCN7850",
                     "ath12k/WCN7850/hw2.0/amss.bin",
                     "ath12k/WCN7850/hw2.0/m3.bin",
                     "ath12k/WCN7850/hw2.0/board-2.bin"};
        return Ath1xkStatus::Ok;
    default:
        return Ath1xkStatus::UnsupportedDevice;
    }
}

Ath1xkStatus Ath1xkMhiChannelContextEncode(const Ath1xkMhiChannelConfig& cfg, Ath1xkMhiChannelContext* out_ctx)
{
    if (out_ctx != nullptr)
        *out_ctx = {};
    if (out_ctx == nullptr)
        return Ath1xkStatus::InvalidArgument;

    if (!MhiStateValid(static_cast<u8>(cfg.state)) || !MhiBurstModeValid(static_cast<u8>(cfg.burst_mode)) ||
        !MhiChannelTypeValid(static_cast<u8>(cfg.type)) || cfg.poll_cfg > 0x3Fu || cfg.er_index >= kMhiMaxEventRings)
    {
        return Ath1xkStatus::MhiContextInvalid;
    }

    const Ath1xkStatus win_st =
        ValidateMhiRingWindow(cfg.ring_base_dma, cfg.ring_len_bytes, cfg.read_ptr_dma, cfg.write_ptr_dma);
    if (win_st != Ath1xkStatus::Ok)
        return win_st;

    u32 chcfg = static_cast<u32>(cfg.state) & 0xFu;
    chcfg |= (static_cast<u32>(cfg.burst_mode) & 0x3u) << 4u;
    chcfg |= (static_cast<u32>(cfg.poll_cfg) & 0x3Fu) << 6u;

    out_ctx->chcfg = chcfg;
    out_ctx->chtype = static_cast<u32>(cfg.type);
    out_ctx->erindex = cfg.er_index;
    out_ctx->reserved0 = 0u;
    out_ctx->rbase = cfg.ring_base_dma;
    out_ctx->rlen = cfg.ring_len_bytes;
    out_ctx->rp = cfg.read_ptr_dma;
    out_ctx->wp = cfg.write_ptr_dma;
    out_ctx->reserved1[0] = 0ull;
    out_ctx->reserved1[1] = 0ull;
    return Ath1xkStatus::Ok;
}

Ath1xkStatus Ath1xkMhiChannelContextDecode(const Ath1xkMhiChannelContext& ctx, Ath1xkMhiChannelConfig* out_cfg)
{
    if (out_cfg != nullptr)
        *out_cfg = {};
    if (out_cfg == nullptr)
        return Ath1xkStatus::InvalidArgument;

    if ((ctx.chcfg & 0xFFFFF000u) != 0u || ctx.reserved0 != 0u || ctx.reserved1[0] != 0ull || ctx.reserved1[1] != 0ull)
        return Ath1xkStatus::MhiContextInvalid;

    const u8 state_raw = static_cast<u8>(ctx.chcfg & 0xFu);
    const u8 burst_raw = static_cast<u8>((ctx.chcfg >> 4u) & 0x3u);
    const u8 poll_cfg = static_cast<u8>((ctx.chcfg >> 6u) & 0x3Fu);
    if (!MhiStateValid(state_raw) || !MhiBurstModeValid(burst_raw) || ctx.chtype > 0xFFu ||
        !MhiChannelTypeValid(static_cast<u8>(ctx.chtype)) || ctx.erindex >= kMhiMaxEventRings)
    {
        return Ath1xkStatus::MhiContextInvalid;
    }

    const Ath1xkStatus win_st = ValidateMhiRingWindow(ctx.rbase, ctx.rlen, ctx.rp, ctx.wp);
    if (win_st != Ath1xkStatus::Ok)
        return win_st;

    out_cfg->state = static_cast<MhiChannelState>(state_raw);
    out_cfg->burst_mode = static_cast<MhiBurstMode>(burst_raw);
    out_cfg->poll_cfg = poll_cfg;
    out_cfg->type = static_cast<MhiChannelType>(ctx.chtype);
    out_cfg->er_index = ctx.erindex;
    out_cfg->ring_base_dma = ctx.rbase;
    out_cfg->ring_len_bytes = ctx.rlen;
    out_cfg->read_ptr_dma = ctx.rp;
    out_cfg->write_ptr_dma = ctx.wp;
    return Ath1xkStatus::Ok;
}

Ath1xkStatus Ath1xkMhiEventContextEncode(const Ath1xkMhiEventConfig& cfg, Ath1xkMhiEventContext* out_ctx)
{
    if (out_ctx != nullptr)
        *out_ctx = {};
    if (out_ctx == nullptr)
        return Ath1xkStatus::InvalidArgument;

    if (cfg.msi_vector >= kMhiMaxMsiVectors)
        return Ath1xkStatus::MhiContextInvalid;

    const Ath1xkStatus win_st =
        ValidateMhiRingWindow(cfg.ring_base_dma, cfg.ring_len_bytes, cfg.read_ptr_dma, cfg.write_ptr_dma);
    if (win_st != Ath1xkStatus::Ok)
        return win_st;

    out_ctx->intmod = static_cast<u32>(cfg.intmod_count) | (static_cast<u32>(cfg.intmod_time_ms) << 16u);
    out_ctx->ertype = kMhiErTypeValid;
    out_ctx->msivec = cfg.msi_vector;
    out_ctx->reserved0 = 0u;
    out_ctx->rbase = cfg.ring_base_dma;
    out_ctx->rlen = cfg.ring_len_bytes;
    out_ctx->rp = cfg.read_ptr_dma;
    out_ctx->wp = cfg.write_ptr_dma;
    out_ctx->reserved1[0] = 0ull;
    out_ctx->reserved1[1] = 0ull;
    return Ath1xkStatus::Ok;
}

Ath1xkStatus Ath1xkMhiEventContextDecode(const Ath1xkMhiEventContext& ctx, Ath1xkMhiEventConfig* out_cfg)
{
    if (out_cfg != nullptr)
        *out_cfg = {};
    if (out_cfg == nullptr)
        return Ath1xkStatus::InvalidArgument;

    if (ctx.ertype != kMhiErTypeValid || ctx.msivec >= kMhiMaxMsiVectors || ctx.reserved0 != 0u ||
        ctx.reserved1[0] != 0ull || ctx.reserved1[1] != 0ull)
    {
        return Ath1xkStatus::MhiContextInvalid;
    }

    const Ath1xkStatus win_st = ValidateMhiRingWindow(ctx.rbase, ctx.rlen, ctx.rp, ctx.wp);
    if (win_st != Ath1xkStatus::Ok)
        return win_st;

    out_cfg->intmod_count = static_cast<u16>(ctx.intmod & 0xFFFFu);
    out_cfg->intmod_time_ms = static_cast<u16>((ctx.intmod >> 16u) & 0xFFFFu);
    out_cfg->msi_vector = ctx.msivec;
    out_cfg->ring_base_dma = ctx.rbase;
    out_cfg->ring_len_bytes = ctx.rlen;
    out_cfg->read_ptr_dma = ctx.rp;
    out_cfg->write_ptr_dma = ctx.wp;
    return Ath1xkStatus::Ok;
}

Ath1xkStatus Ath1xkMhiTreEncode(const Ath1xkMhiTreParams& params, Ath1xkMhiTre* out_tre)
{
    if (out_tre != nullptr)
        *out_tre = {};
    if (out_tre == nullptr)
        return Ath1xkStatus::InvalidArgument;

    if (!MhiTreTypeValid(static_cast<u8>(params.type)))
        return Ath1xkStatus::MhiTreInvalid;

    if (params.type == MhiTreType::Transfer)
    {
        if (params.buffer_dma == 0ull || params.length == 0u || params.length > kMhiMaxTreLen)
            return Ath1xkStatus::MhiTreInvalid;
        if (AddOverflowsU64(params.buffer_dma, static_cast<u64>(params.length)))
            return Ath1xkStatus::AddressOverflow;
    }
    else
    {
        if (params.buffer_dma != 0ull || params.length != 0u || params.chain)
            return Ath1xkStatus::MhiTreInvalid;
    }

    u32 w1 = 0u;
    if (params.chain)
        w1 |= 1u << 0u;
    if (params.ieob)
        w1 |= 1u << 8u;
    if (params.ieot)
        w1 |= 1u << 9u;
    if (params.bei)
        w1 |= 1u << 10u;
    w1 |= static_cast<u32>(params.type) << 16u;
    w1 |= static_cast<u32>(params.channel_id) << 24u;

    out_tre->ptr = params.buffer_dma;
    out_tre->dword0 = static_cast<u32>(params.length);
    out_tre->dword1 = w1;
    return Ath1xkStatus::Ok;
}

Ath1xkStatus Ath1xkMhiTreDecode(const Ath1xkMhiTre& tre, Ath1xkMhiTreParams* out_params)
{
    if (out_params != nullptr)
        *out_params = {};
    if (out_params == nullptr)
        return Ath1xkStatus::InvalidArgument;

    if ((tre.dword0 & 0xFFFF0000u) != 0u || (tre.dword1 & 0x0000F8FEu) != 0u)
        return Ath1xkStatus::MhiTreInvalid;

    const u8 type_raw = static_cast<u8>((tre.dword1 >> 16u) & 0xFFu);
    if (!MhiTreTypeValid(type_raw))
        return Ath1xkStatus::MhiTreInvalid;

    const auto type = static_cast<MhiTreType>(type_raw);
    const u16 length = static_cast<u16>(tre.dword0 & 0xFFFFu);
    const bool chain = (tre.dword1 & 1u) != 0u;

    if (type == MhiTreType::Transfer)
    {
        if (tre.ptr == 0ull || length == 0u)
            return Ath1xkStatus::MhiTreInvalid;
        if (AddOverflowsU64(tre.ptr, static_cast<u64>(length)))
            return Ath1xkStatus::AddressOverflow;
    }
    else
    {
        if (tre.ptr != 0ull || length != 0u || chain)
            return Ath1xkStatus::MhiTreInvalid;
    }

    out_params->type = type;
    out_params->channel_id = static_cast<u8>((tre.dword1 >> 24u) & 0xFFu);
    out_params->buffer_dma = tre.ptr;
    out_params->length = length;
    out_params->chain = chain;
    out_params->ieob = (tre.dword1 & (1u << 8u)) != 0u;
    out_params->ieot = (tre.dword1 & (1u << 9u)) != 0u;
    out_params->bei = (tre.dword1 & (1u << 10u)) != 0u;
    return Ath1xkStatus::Ok;
}

Ath1xkStatus Ath1xkBuildBhiStagingPlan(const u8* image, u64 image_bytes, u64 staging_dma_base, u64 staging_dma_bytes,
                                       u32 max_chunk_bytes, Ath1xkBhiPlan* out_plan)
{
    if (out_plan != nullptr)
        *out_plan = {};
    if (image == nullptr || out_plan == nullptr)
        return Ath1xkStatus::InvalidArgument;
    if (image_bytes < kElf32HeaderSize)
        return Ath1xkStatus::BhiImageTooSmall;
    if (image_bytes > kBhiMaxImageBytes)
        return Ath1xkStatus::BhiImageTooLarge;
    if (staging_dma_base == 0ull || (staging_dma_base & (kBhiStagingAlignBytes - 1ull)) != 0ull)
        return Ath1xkStatus::AlignmentInvalid;
    if (staging_dma_bytes == 0ull || (staging_dma_bytes & (kBhiStagingAlignBytes - 1ull)) != 0ull)
        return Ath1xkStatus::AlignmentInvalid;
    if (AddOverflowsU64(staging_dma_base, staging_dma_bytes))
        return Ath1xkStatus::AddressOverflow;
    if (!IsPowerOfTwoU32(max_chunk_bytes) || max_chunk_bytes < kBhiMinChunkBytes || max_chunk_bytes > kBhiMaxChunkBytes)
        return Ath1xkStatus::InvalidArgument;

    // Validate ELF identification header.
    if (image[0] != 0x7Fu || image[1] != 'E' || image[2] != 'L' || image[3] != 'F')
        return Ath1xkStatus::BhiElfInvalid;
    const u8 elf_class = image[4];
    const u8 elf_data = image[5];
    const u8 elf_version = image[6];
    if ((elf_class != 1u && elf_class != 2u) || elf_data != 1u || elf_version != 1u)
        return Ath1xkStatus::BhiElfInvalid;

    const bool is_elf64 = (elf_class == 2u);
    if (is_elf64 && image_bytes < kElf64HeaderSize)
        return Ath1xkStatus::BhiImageTooSmall;

    const u16 elf_type = ReadLe16(image + 16u);
    const u16 elf_machine = ReadLe16(image + 18u);
    const u32 hdr_version = ReadLe32(image + 20u);
    if ((elf_type != kElfTypeExec && elf_type != kElfTypeDyn) || hdr_version != 1u)
        return Ath1xkStatus::BhiElfInvalid;

    const u64 entry_point = is_elf64 ? ReadLe64(image + 24u) : static_cast<u64>(ReadLe32(image + 24u));
    const u64 phoff = is_elf64 ? ReadLe64(image + 32u) : static_cast<u64>(ReadLe32(image + 28u));
    const u16 phentsize = is_elf64 ? ReadLe16(image + 54u) : ReadLe16(image + 42u);
    const u16 phnum = is_elf64 ? ReadLe16(image + 56u) : ReadLe16(image + 44u);

    const u16 expected_phentsize = is_elf64 ? kElf64PhdrSize : kElf32PhdrSize;
    if (phentsize != expected_phentsize)
        return Ath1xkStatus::BhiElfInvalid;
    if (phnum == 0u || phnum > kBhiMaxProgramHeaders)
        return Ath1xkStatus::BhiSegmentCountInvalid;

    const u64 ph_table_bytes = static_cast<u64>(phnum) * static_cast<u64>(phentsize);
    const u64 min_hdr_size = is_elf64 ? kElf64HeaderSize : kElf32HeaderSize;
    if (phoff < min_hdr_size || AddOverflowsU64(phoff, ph_table_bytes) || phoff + ph_table_bytes > image_bytes)
        return Ath1xkStatus::BhiSegmentOutOfBounds;

    u64 seen_file_starts[kBhiMaxProgramHeaders] = {};
    u64 seen_file_ends[kBhiMaxProgramHeaders] = {};
    u32 seen_load_count = 0u;

    Ath1xkBhiPlan staged{};
    staged.is_elf64 = is_elf64;
    staged.elf_machine = elf_machine;
    staged.entry_point = entry_point;

    u64 dma_cursor = 0ull;
    for (u16 idx = 0u; idx < phnum; ++idx)
    {
        const u8* ph = image + phoff + static_cast<u64>(idx) * static_cast<u64>(phentsize);
        const u32 p_type = ReadLe32(ph + 0u);
        if (p_type != kElfPtLoad)
            continue;

        u64 p_offset = 0ull;
        u64 p_paddr = 0ull;
        u64 p_filesz = 0ull;
        u64 p_memsz = 0ull;
        if (is_elf64)
        {
            p_offset = ReadLe64(ph + 8u);
            p_paddr = ReadLe64(ph + 24u);
            p_filesz = ReadLe64(ph + 32u);
            p_memsz = ReadLe64(ph + 40u);
        }
        else
        {
            p_offset = static_cast<u64>(ReadLe32(ph + 4u));
            p_paddr = static_cast<u64>(ReadLe32(ph + 12u));
            p_filesz = static_cast<u64>(ReadLe32(ph + 16u));
            p_memsz = static_cast<u64>(ReadLe32(ph + 20u));
        }

        if (p_memsz == 0ull || p_filesz > p_memsz)
            return Ath1xkStatus::BhiElfInvalid;
        if (AddOverflowsU64(p_paddr, p_memsz))
            return Ath1xkStatus::AddressOverflow;
        if (p_filesz > 0ull)
        {
            if (p_offset < phoff + ph_table_bytes || AddOverflowsU64(p_offset, p_filesz) ||
                p_offset + p_filesz > image_bytes)
            {
                return Ath1xkStatus::BhiSegmentOutOfBounds;
            }
            const u64 f_end = p_offset + p_filesz;
            for (u32 prior = 0u; prior < seen_load_count; ++prior)
            {
                if (RangesOverlap(p_offset, f_end, seen_file_starts[prior], seen_file_ends[prior]))
                    return Ath1xkStatus::BhiSegmentOverlap;
            }
            seen_file_starts[seen_load_count] = p_offset;
            seen_file_ends[seen_load_count] = f_end;
        }
        else
        {
            seen_file_starts[seen_load_count] = 0ull;
            seen_file_ends[seen_load_count] = 0ull;
        }
        if (AddOverflowsU64(staged.total_mem_bytes, p_memsz))
            return Ath1xkStatus::BhiSegmentOutOfBounds;
        ++seen_load_count;
        ++staged.load_segment_count;
        staged.total_file_bytes += p_filesz;
        staged.total_mem_bytes += p_memsz;

        // Slice non-empty PT_LOAD file payload into BHI scatter-gather DMA chunks.
        u64 remaining = p_filesz;
        u64 seg_off = 0ull;
        while (remaining > 0ull)
        {
            if (staged.scatter_entry_count >= kBhiMaxScatterEntries)
                return Ath1xkStatus::BhiStagingExhausted;
            const u32 chunk =
                remaining > static_cast<u64>(max_chunk_bytes) ? max_chunk_bytes : static_cast<u32>(remaining);
            const u64 aligned_span =
                (static_cast<u64>(chunk) + (kBhiStagingAlignBytes - 1ull)) & ~(kBhiStagingAlignBytes - 1ull);
            if (AddOverflowsU64(dma_cursor, aligned_span) || dma_cursor + aligned_span > staging_dma_bytes)
                return Ath1xkStatus::BhiStagingExhausted;

            Ath1xkBhiScatterEntry& entry = staged.entries[staged.scatter_entry_count];
            entry.host_dma_addr = staging_dma_base + dma_cursor;
            entry.device_paddr = p_paddr + seg_off;
            entry.file_offset = static_cast<u32>(p_offset + seg_off);
            entry.byte_length = chunk;
            entry.phdr_index = idx;
            entry.last_chunk_of_segment = (remaining == static_cast<u64>(chunk));

            ++staged.scatter_entry_count;
            dma_cursor += aligned_span;
            seg_off += static_cast<u64>(chunk);
            remaining -= static_cast<u64>(chunk);
        }
    }

    if (staged.load_segment_count == 0u || staged.scatter_entry_count == 0u)
        return Ath1xkStatus::BhiSegmentCountInvalid;

    staged.staging_dma_used = dma_cursor;
    *out_plan = staged;
    return Ath1xkStatus::Ok;
}

Ath1xkSrngDir Ath1xkSrngDirectionForType(Ath1xkSrngType type)
{
    switch (type)
    {
    case Ath1xkSrngType::Wbm2SwRelease:
    case Ath1xkSrngType::Reo2SwDst:
        return Ath1xkSrngDir::Dst;
    case Ath1xkSrngType::TclData:
    case Ath1xkSrngType::TclCmd:
    case Ath1xkSrngType::Sw2ReoCmd:
    case Ath1xkSrngType::Count:
    default:
        return Ath1xkSrngDir::Src;
    }
}

Ath1xkStatus Ath1xkSrngInit(Ath1xkSrngRing* ring, Ath1xkSrngType type, u64 dma_base, u32* ring_virt, u32 entry_count)
{
    if (ring != nullptr)
        *ring = {};
    if (ring == nullptr || ring_virt == nullptr)
        return Ath1xkStatus::InvalidArgument;

    u64 ring_bytes = 0ull;
    const Ath1xkStatus st = ValidateSrngGeometry(type, dma_base, entry_count, &ring_bytes);
    if (st != Ath1xkStatus::Ok)
        return st;

    const u32 ring_dwords = entry_count * kSrngDescDwords;
    ZeroDwords(ring_virt, ring_dwords);

    ring->type = type;
    ring->dir = Ath1xkSrngDirectionForType(type);
    ring->dma_base = dma_base;
    ring->ring_virt = ring_virt;
    ring->entry_dwords = kSrngDescDwords;
    ring->entry_count = entry_count;
    ring->ring_dwords = ring_dwords;
    ring->hp = 0u;
    ring->tp = 0u;
    ring->pending_entries = 0u;
    ring->loop_cnt = 1u;
    ring->produced_count = 0u;
    ring->consumed_count = 0u;
    ring->wrap_count = 0u;
    ring->initialized = true;
    return Ath1xkStatus::Ok;
}

Ath1xkStatus Ath1xkSrngEnqueueTclData(Ath1xkSrngRing* ring, const Ath1xkTclDataParams& params, u32* out_entry_index)
{
    if (out_entry_index != nullptr)
        *out_entry_index = 0u;
    if (ring == nullptr || !ring->initialized || ring->ring_virt == nullptr)
        return Ath1xkStatus::InvalidArgument;
    if (ring->dir != Ath1xkSrngDir::Src ||
        (ring->type != Ath1xkSrngType::TclData && ring->type != Ath1xkSrngType::TclCmd))
    {
        return Ath1xkStatus::SrngConfigInvalid;
    }
    if (ring->pending_entries >= ring->entry_count - 1u)
        return Ath1xkStatus::SrngFull;

    if (params.buf_dma_addr == 0ull || params.buf_dma_addr > kHalMaxDmaAddr40Bit || params.data_len == 0u ||
        params.data_len > kMaxDataLen ||
        params.buf_dma_addr + static_cast<u64>(params.data_len) > kHalMaxDmaAddr40Bit + 1ull ||
        params.rbm > kHalMaxRbm || params.sw_cookie > kHalMaxSwCookie || params.encap_type > 3u || params.tid > 15u ||
        params.vdev_id > 31u || params.search_type > 3u || params.lm_id > 3u || params.search_index > 0xFFFFFu ||
        params.ring_seq > 0xFFFFFu)
    {
        return Ath1xkStatus::SrngDescriptorInvalid;
    }

    const u32 entry_idx = ring->hp / ring->entry_dwords;
    u32* slot = ring->ring_virt + ring->hp;

    slot[0] = static_cast<u32>(params.buf_dma_addr & 0xFFFFFFFFull);
    slot[1] = static_cast<u32>((params.buf_dma_addr >> 32u) & 0xFFull) | (static_cast<u32>(params.rbm) << 8u) |
              (params.sw_cookie << 12u);
    slot[2] = static_cast<u32>(params.encap_type) | (static_cast<u32>(params.data_len) << 16u);
    slot[3] = static_cast<u32>(params.tid) | (static_cast<u32>(params.vdev_id) << 8u) |
              (static_cast<u32>(params.search_type) << 16u) | (static_cast<u32>(params.lm_id) << 20u) |
              (static_cast<u32>(params.flags) << 24u);
    slot[4] = static_cast<u32>(params.pkt_offset) | (static_cast<u32>(params.tid) << 16u);
    slot[5] = params.search_index & 0xFFFFFu;
    slot[6] = params.metadata;
    slot[7] = (params.ring_seq & 0xFFFFFu) | (static_cast<u32>(ring->loop_cnt) << 24u);

    ring->hp += ring->entry_dwords;
    if (ring->hp >= ring->ring_dwords)
    {
        ring->hp = 0u;
        ring->loop_cnt = NextLoopCount(ring->loop_cnt);
        ++ring->wrap_count;
    }
    ++ring->pending_entries;
    ++ring->produced_count;

    if (out_entry_index != nullptr)
        *out_entry_index = entry_idx;
    return Ath1xkStatus::Ok;
}

Ath1xkStatus Ath1xkSrngDecodeTclData(const Ath1xkTclDataDesc& desc, Ath1xkTclDataParams* out_params, u8* out_loop_cnt)
{
    if (out_params != nullptr)
        *out_params = {};
    if (out_loop_cnt != nullptr)
        *out_loop_cnt = 0u;
    if (out_params == nullptr)
        return Ath1xkStatus::InvalidArgument;

    if ((desc.info0 & 0x0000FFFCu) != 0u || (desc.info3 & 0xFFF00000u) != 0u || (desc.info5 & 0x00F00000u) != 0u)
        return Ath1xkStatus::SrngDescriptorInvalid;

    const u64 addr = static_cast<u64>(desc.buf_addr_lo) | (static_cast<u64>(desc.buf_addr_hi_info & 0xFFu) << 32u);
    const u16 data_len = static_cast<u16>((desc.info0 >> 16u) & 0xFFFFu);
    if (addr == 0ull || data_len == 0u || data_len > kMaxDataLen ||
        addr + static_cast<u64>(data_len) > kHalMaxDmaAddr40Bit + 1ull)
    {
        return Ath1xkStatus::SrngDescriptorInvalid;
    }

    const u8 tid = static_cast<u8>(desc.info1 & 0xFFu);
    const u8 vdev_id = static_cast<u8>((desc.info1 >> 8u) & 0xFFu);
    const u8 search_type = static_cast<u8>((desc.info1 >> 16u) & 0xFu);
    const u8 lm_id = static_cast<u8>((desc.info1 >> 20u) & 0xFu);
    if (tid > 15u || vdev_id > 31u || search_type > 3u || lm_id > 3u)
        return Ath1xkStatus::SrngDescriptorInvalid;

    out_params->buf_dma_addr = addr;
    out_params->rbm = static_cast<u8>((desc.buf_addr_hi_info >> 8u) & 0xFu);
    out_params->sw_cookie = (desc.buf_addr_hi_info >> 12u) & kHalMaxSwCookie;
    out_params->encap_type = static_cast<u8>(desc.info0 & 0x3u);
    out_params->data_len = data_len;
    out_params->tid = tid;
    out_params->vdev_id = vdev_id;
    out_params->search_type = search_type;
    out_params->lm_id = lm_id;
    out_params->flags = static_cast<u8>((desc.info1 >> 24u) & 0xFFu);
    out_params->pkt_offset = static_cast<u16>(desc.info2 & 0xFFFFu);
    out_params->search_index = desc.info3 & 0xFFFFFu;
    out_params->metadata = desc.info4;
    out_params->ring_seq = desc.info5 & 0xFFFFFu;
    if (out_loop_cnt != nullptr)
        *out_loop_cnt = static_cast<u8>((desc.info5 >> 24u) & 0xFFu);
    return Ath1xkStatus::Ok;
}

Ath1xkStatus Ath1xkSrngAdvanceSrcTail(Ath1xkSrngRing* ring, u32 new_tp_dwords, u32* out_reclaimed)
{
    if (out_reclaimed != nullptr)
        *out_reclaimed = 0u;
    if (ring == nullptr || !ring->initialized)
        return Ath1xkStatus::InvalidArgument;
    if (ring->dir != Ath1xkSrngDir::Src)
        return Ath1xkStatus::SrngConfigInvalid;
    if (new_tp_dwords >= ring->ring_dwords || (new_tp_dwords % ring->entry_dwords) != 0u)
        return Ath1xkStatus::AlignmentInvalid;

    const u32 old_entry = ring->tp / ring->entry_dwords;
    const u32 new_entry = new_tp_dwords / ring->entry_dwords;
    const u32 delta = (new_entry - old_entry) & (ring->entry_count - 1u);
    if (delta > ring->pending_entries)
        return Ath1xkStatus::SrngDescriptorInvalid;

    ring->tp = new_tp_dwords;
    ring->pending_entries -= delta;
    ring->consumed_count += delta;
    if (out_reclaimed != nullptr)
        *out_reclaimed = delta;
    return Ath1xkStatus::Ok;
}

Ath1xkStatus Ath1xkSrngPublishDstEntry(Ath1xkSrngRing* ring, const Ath1xkWbmReoCompParams& params, u32* out_entry_index)
{
    if (out_entry_index != nullptr)
        *out_entry_index = 0u;
    if (ring == nullptr || !ring->initialized || ring->ring_virt == nullptr)
        return Ath1xkStatus::InvalidArgument;
    if (ring->dir != Ath1xkSrngDir::Dst)
        return Ath1xkStatus::SrngConfigInvalid;
    if (ring->pending_entries >= ring->entry_count - 1u)
        return Ath1xkStatus::SrngFull;
    if (params.buf_dma_addr == 0ull || params.buf_dma_addr > kHalMaxDmaAddr40Bit || params.rbm > kHalMaxRbm ||
        params.sw_cookie > kHalMaxSwCookie || params.rel_src > 15u || params.push_reason > 15u ||
        params.msdu_len > kMaxDataLen || params.tid > 15u ||
        (params.flags & static_cast<u8>(~kCompFlagKnownMask)) != 0u)
    {
        return Ath1xkStatus::SrngDescriptorInvalid;
    }

    const u32 entry_idx = ring->hp / ring->entry_dwords;
    u32* slot = ring->ring_virt + ring->hp;
    const u8 loop_tag = params.loop_cnt == 0u ? ring->loop_cnt : params.loop_cnt;

    slot[0] = static_cast<u32>(params.buf_dma_addr & 0xFFFFFFFFull);
    slot[1] = static_cast<u32>((params.buf_dma_addr >> 32u) & 0xFFull) | (static_cast<u32>(params.rbm) << 8u) |
              (params.sw_cookie << 12u);
    slot[2] = static_cast<u32>(params.rel_src) | (static_cast<u32>(params.push_reason) << 4u) |
              (static_cast<u32>(params.status) << 8u) | (static_cast<u32>(params.msdu_len) << 16u);
    slot[3] = static_cast<u32>(params.peer_id) | (static_cast<u32>(params.tid) << 16u) |
              (static_cast<u32>(params.flags) << 24u);
    slot[4] = static_cast<u32>(params.seq_num) | (static_cast<u32>(params.retry_count) << 16u);
    slot[5] = static_cast<u32>(params.rssi_comb) | (static_cast<u32>(params.phy_rate) << 16u);
    slot[6] = params.timestamp;
    slot[7] = static_cast<u32>(loop_tag) << 24u;

    ring->hp += ring->entry_dwords;
    if (ring->hp >= ring->ring_dwords)
    {
        ring->hp = 0u;
        ring->loop_cnt = NextLoopCount(ring->loop_cnt);
        ++ring->wrap_count;
    }
    ++ring->pending_entries;
    ++ring->produced_count;

    if (out_entry_index != nullptr)
        *out_entry_index = entry_idx;
    return Ath1xkStatus::Ok;
}

Ath1xkStatus Ath1xkSrngDrainDst(Ath1xkSrngRing* ring, Ath1xkWbmReoCompParams* out_items, u32 max_items,
                                u32* out_drained)
{
    if (out_drained != nullptr)
        *out_drained = 0u;
    if (ring == nullptr || !ring->initialized || ring->ring_virt == nullptr)
        return Ath1xkStatus::InvalidArgument;
    if (ring->dir != Ath1xkSrngDir::Dst)
        return Ath1xkStatus::SrngConfigInvalid;
    if (max_items > 0u && out_items == nullptr)
        return Ath1xkStatus::InvalidArgument;
    if (ring->pending_entries == 0u)
        return Ath1xkStatus::SrngEmpty;

    const u32 to_drain = (max_items == 0u || ring->pending_entries < max_items) ? ring->pending_entries : max_items;

    // Validate the full batch before mutating ring pointers so failures are atomic.
    u32 check_tp = ring->tp;
    for (u32 n = 0u; n < to_drain; ++n)
    {
        const u32* slot = ring->ring_virt + check_tp;
        const u64 addr = static_cast<u64>(slot[0]) | (static_cast<u64>(slot[1] & 0xFFu) << 32u);
        const u16 msdu_len = static_cast<u16>((slot[2] >> 16u) & 0xFFFFu);
        const u8 tid = static_cast<u8>((slot[3] >> 16u) & 0xFFu);
        const u8 flags = static_cast<u8>((slot[3] >> 24u) & 0xFFu);
        if (addr == 0ull || msdu_len > kMaxDataLen || tid > 15u || (flags & static_cast<u8>(~kCompFlagKnownMask)) != 0u)
        {
            return Ath1xkStatus::SrngDescriptorInvalid;
        }
        check_tp += ring->entry_dwords;
        if (check_tp >= ring->ring_dwords)
            check_tp = 0u;
    }

    u32 drained = 0u;
    for (u32 n = 0u; n < to_drain; ++n)
    {
        const u32* slot = ring->ring_virt + ring->tp;
        const u64 addr = static_cast<u64>(slot[0]) | (static_cast<u64>(slot[1] & 0xFFu) << 32u);
        const u16 msdu_len = static_cast<u16>((slot[2] >> 16u) & 0xFFFFu);
        const u8 tid = static_cast<u8>((slot[3] >> 16u) & 0xFFu);
        const u8 flags = static_cast<u8>((slot[3] >> 24u) & 0xFFu);

        if (out_items != nullptr && drained < max_items)
        {
            Ath1xkWbmReoCompParams& dst = out_items[drained];
            dst.buf_dma_addr = addr;
            dst.rbm = static_cast<u8>((slot[1] >> 8u) & 0xFu);
            dst.sw_cookie = (slot[1] >> 12u) & kHalMaxSwCookie;
            dst.rel_src = static_cast<u8>(slot[2] & 0xFu);
            dst.push_reason = static_cast<u8>((slot[2] >> 4u) & 0xFu);
            dst.status = static_cast<u8>((slot[2] >> 8u) & 0xFFu);
            dst.msdu_len = msdu_len;
            dst.peer_id = static_cast<u16>(slot[3] & 0xFFFFu);
            dst.tid = tid;
            dst.flags = flags;
            dst.seq_num = static_cast<u16>(slot[4] & 0xFFFFu);
            dst.retry_count = static_cast<u8>((slot[4] >> 16u) & 0xFFu);
            dst.rssi_comb = static_cast<u16>(slot[5] & 0xFFFFu);
            dst.phy_rate = static_cast<u16>((slot[5] >> 16u) & 0xFFFFu);
            dst.timestamp = slot[6];
            dst.loop_cnt = static_cast<u8>((slot[7] >> 24u) & 0xFFu);
            ++drained;
        }

        ring->tp += ring->entry_dwords;
        if (ring->tp >= ring->ring_dwords)
            ring->tp = 0u;
        --ring->pending_entries;
        ++ring->consumed_count;
    }

    if (out_drained != nullptr)
        *out_drained = drained;
    return Ath1xkStatus::Ok;
}

void Ath1xkPreflightInit(Ath1xkPreflightContract* contract)
{
    if (contract == nullptr)
        return;
    *contract = {};
    contract->phase = Ath1xkPreflightPhase::Cold;
    contract->last_status = Ath1xkStatus::Ok;
    contract->hw_mmio_allowed = false;
}

Ath1xkStatus Ath1xkPreflightAcceptIdentity(Ath1xkPreflightContract* contract, const Ath1xkPciIdentity& identity)
{
    if (contract == nullptr)
        return Ath1xkStatus::InvalidArgument;
    if (contract->phase != Ath1xkPreflightPhase::Cold)
        return LatchFailure(contract, Ath1xkStatus::InvalidStateTransition);

    Ath1xkChipInfo info{};
    const Ath1xkStatus chip_st = Ath1xkChipFromPciId(identity.vendor_id, identity.device_id, &info);
    if (chip_st != Ath1xkStatus::Ok)
        return LatchFailure(contract, chip_st);
    if (identity.base_class != kPciBaseClassNetwork || identity.subclass != kPciSubclassOther ||
        identity.programming_interface != kPciProgIfZero)
    {
        return LatchFailure(contract, Ath1xkStatus::WrongPciClass);
    }
    if (identity.revision_id == 0xFFu)
        return LatchFailure(contract, Ath1xkStatus::UnsupportedDevice);
    if (identity.subsystem_known && (identity.subsystem_vendor_id == 0xFFFFu ||
                                     identity.subsystem_device_id == 0xFFFFu || identity.subsystem_vendor_id == 0u))
    {
        return LatchFailure(contract, Ath1xkStatus::UnsupportedDevice);
    }

    if (contract->generation == 0ull)
        contract->generation = 1ull;
    contract->device_id = info.device_id;
    contract->chip_gen = info.generation;
    contract->required_bar_bytes = info.min_bar_bytes;
    contract->phase = Ath1xkPreflightPhase::IdentityAccepted;
    contract->last_status = Ath1xkStatus::Ok;
    contract->hw_mmio_allowed = false;
    return Ath1xkStatus::Ok;
}

Ath1xkStatus Ath1xkPreflightAcceptBar(Ath1xkPreflightContract* contract, const Ath1xkBarResource& bar)
{
    if (contract == nullptr)
        return Ath1xkStatus::InvalidArgument;
    if (contract->phase != Ath1xkPreflightPhase::IdentityAccepted || contract->generation == 0ull)
        return LatchFailure(contract, Ath1xkStatus::InvalidStateTransition);

    if (!bar.present || !bar.memory_space || !bar.is_64_bit || !bar.mapped_uncached || bar.index != kRequiredBarIndex ||
        bar.physical_base == 0ull)
    {
        return LatchFailure(contract, Ath1xkStatus::WrongBar);
    }
    if (bar.extent_bytes < contract->required_bar_bytes || bar.mapped_bytes < contract->required_bar_bytes)
        return LatchFailure(contract, Ath1xkStatus::BarTooSmall);
    if (bar.mapped_bytes > bar.extent_bytes || !IsPowerOfTwoU64(bar.extent_bytes))
        return LatchFailure(contract, Ath1xkStatus::WrongBar);
    if (AddOverflowsU64(bar.physical_base, bar.extent_bytes - 1ull))
        return LatchFailure(contract, Ath1xkStatus::AddressOverflow);
    if ((bar.physical_base & (bar.extent_bytes - 1ull)) != 0ull)
        return LatchFailure(contract, Ath1xkStatus::AlignmentInvalid);

    contract->phase = Ath1xkPreflightPhase::BarAccepted;
    contract->last_status = Ath1xkStatus::Ok;
    contract->hw_mmio_allowed = false;
    return Ath1xkStatus::Ok;
}

Ath1xkStatus Ath1xkPreflightAcceptMhi(Ath1xkPreflightContract* contract, const Ath1xkMhiChannelConfig& ul_channel,
                                      const Ath1xkMhiChannelConfig& dl_channel, const Ath1xkMhiEventConfig& event_ring)
{
    if (contract == nullptr)
        return Ath1xkStatus::InvalidArgument;
    if (contract->phase != Ath1xkPreflightPhase::BarAccepted || contract->generation == 0ull)
        return LatchFailure(contract, Ath1xkStatus::InvalidStateTransition);

    if (ul_channel.type != MhiChannelType::Outbound || dl_channel.type != MhiChannelType::Inbound)
        return LatchFailure(contract, Ath1xkStatus::MhiContextInvalid);

    Ath1xkMhiChannelContext ul_ctx{};
    Ath1xkMhiChannelContext dl_ctx{};
    Ath1xkMhiEventContext ev_ctx{};
    Ath1xkStatus st = Ath1xkMhiChannelContextEncode(ul_channel, &ul_ctx);
    if (st == Ath1xkStatus::Ok)
        st = Ath1xkMhiChannelContextEncode(dl_channel, &dl_ctx);
    if (st == Ath1xkStatus::Ok)
        st = Ath1xkMhiEventContextEncode(event_ring, &ev_ctx);
    if (st != Ath1xkStatus::Ok)
        return LatchFailure(contract, st);

    // Ensure all three MHI DMA rings are pairwise disjoint.
    const u64 s[3] = {ul_channel.ring_base_dma, dl_channel.ring_base_dma, event_ring.ring_base_dma};
    const u64 e[3] = {
        ul_channel.ring_base_dma + ul_channel.ring_len_bytes,
        dl_channel.ring_base_dma + dl_channel.ring_len_bytes,
        event_ring.ring_base_dma + event_ring.ring_len_bytes,
    };
    if (RangesOverlap(s[0], e[0], s[1], e[1]) || RangesOverlap(s[0], e[0], s[2], e[2]) ||
        RangesOverlap(s[1], e[1], s[2], e[2]))
    {
        return LatchFailure(contract, Ath1xkStatus::MhiContextInvalid);
    }

    contract->phase = Ath1xkPreflightPhase::MhiConfigured;
    contract->last_status = Ath1xkStatus::Ok;
    contract->hw_mmio_allowed = false;
    return Ath1xkStatus::Ok;
}

Ath1xkStatus Ath1xkPreflightAcceptBhi(Ath1xkPreflightContract* contract, const u8* image, u64 image_bytes,
                                      u64 staging_dma_base, u64 staging_dma_bytes, u32 max_chunk_bytes,
                                      Ath1xkBhiPlan* out_plan)
{
    if (out_plan != nullptr)
        *out_plan = {};
    if (contract == nullptr)
        return Ath1xkStatus::InvalidArgument;
    if (contract->phase != Ath1xkPreflightPhase::MhiConfigured || contract->generation == 0ull)
        return LatchFailure(contract, Ath1xkStatus::InvalidStateTransition);

    Ath1xkBhiPlan plan{};
    const Ath1xkStatus st =
        Ath1xkBuildBhiStagingPlan(image, image_bytes, staging_dma_base, staging_dma_bytes, max_chunk_bytes, &plan);
    if (st != Ath1xkStatus::Ok)
        return LatchFailure(contract, st);

    contract->bhi_scatter_count = plan.scatter_entry_count;
    contract->bhi_total_bytes = plan.total_file_bytes;
    contract->phase = Ath1xkPreflightPhase::BhiStaged;
    contract->last_status = Ath1xkStatus::Ok;
    contract->hw_mmio_allowed = false;
    if (out_plan != nullptr)
        *out_plan = plan;
    return Ath1xkStatus::Ok;
}

Ath1xkStatus Ath1xkPreflightAcceptSrngSet(Ath1xkPreflightContract* contract, const Ath1xkSrngSpec* specs,
                                          u32 spec_count)
{
    if (contract == nullptr)
        return Ath1xkStatus::InvalidArgument;
    if (contract->phase != Ath1xkPreflightPhase::BhiStaged || contract->generation == 0ull)
        return LatchFailure(contract, Ath1xkStatus::InvalidStateTransition);
    if (specs == nullptr || spec_count != static_cast<u32>(Ath1xkSrngType::Count))
        return LatchFailure(contract, Ath1xkStatus::SrngRingSetIncomplete);

    constexpr u32 kRingCount = static_cast<u32>(Ath1xkSrngType::Count);
    u64 starts[kRingCount] = {};
    u64 ends[kRingCount] = {};
    u32 seen = 0u;

    for (u32 i = 0u; i < spec_count; ++i)
    {
        const u32 kind_idx = static_cast<u32>(specs[i].type);
        if (kind_idx >= kRingCount || (seen & (1u << kind_idx)) != 0u)
            return LatchFailure(contract, Ath1xkStatus::SrngRingSetIncomplete);

        u64 ring_bytes = 0ull;
        const Ath1xkStatus st =
            ValidateSrngGeometry(specs[i].type, specs[i].dma_base, specs[i].entry_count, &ring_bytes);
        if (st != Ath1xkStatus::Ok)
            return LatchFailure(contract, st);

        const u64 s = specs[i].dma_base;
        const u64 e = s + ring_bytes;
        for (u32 p = 0u; p < i; ++p)
        {
            if (RangesOverlap(s, e, starts[p], ends[p]))
                return LatchFailure(contract, Ath1xkStatus::SrngConfigInvalid);
        }
        starts[i] = s;
        ends[i] = e;
        seen |= 1u << kind_idx;
    }

    constexpr u32 kCompleteMask = (1u << kRingCount) - 1u;
    if (seen != kCompleteMask)
        return LatchFailure(contract, Ath1xkStatus::SrngRingSetIncomplete);

    contract->phase = Ath1xkPreflightPhase::HwGatedReady;
    contract->last_status = Ath1xkStatus::Ok;
    contract->hw_mmio_allowed = false; // Strictly [HW-GATED]
    return Ath1xkStatus::Ok;
}

bool Ath1xkPreflightMayTouchMmio(const Ath1xkPreflightContract& contract)
{
    (void)contract;
    return false; // Live MMIO is strictly [HW-GATED] until real hardware bring-up is audited.
}

Ath1xkStatus Ath1xkPreflightRequestMmioAccess(const Ath1xkPreflightContract* contract)
{
    if (contract == nullptr)
        return Ath1xkStatus::InvalidArgument;
    return Ath1xkStatus::HwGated;
}

Ath1xkStatus Ath1xkPreflightBeginTeardown(Ath1xkPreflightContract* contract)
{
    if (contract == nullptr)
        return Ath1xkStatus::InvalidArgument;
    if (contract->phase == Ath1xkPreflightPhase::Cold || contract->phase == Ath1xkPreflightPhase::TeardownPending)
        return LatchFailure(contract, Ath1xkStatus::InvalidStateTransition);

    contract->phase = Ath1xkPreflightPhase::TeardownPending;
    contract->last_status = Ath1xkStatus::Ok;
    contract->hw_mmio_allowed = false;
    return Ath1xkStatus::Ok;
}

Ath1xkStatus Ath1xkPreflightFinishTeardown(Ath1xkPreflightContract* contract)
{
    if (contract == nullptr)
        return Ath1xkStatus::InvalidArgument;
    if (contract->phase != Ath1xkPreflightPhase::TeardownPending)
        return LatchFailure(contract, Ath1xkStatus::InvalidStateTransition);
    if (contract->generation == kU64Max)
        return LatchFailure(contract, Ath1xkStatus::AddressOverflow);

    ++contract->generation;
    contract->device_id = 0u;
    contract->chip_gen = Ath1xkGeneration::None;
    contract->required_bar_bytes = 0ull;
    contract->bhi_scatter_count = 0u;
    contract->bhi_total_bytes = 0ull;
    contract->phase = Ath1xkPreflightPhase::Cold;
    contract->last_status = Ath1xkStatus::Ok;
    contract->hw_mmio_allowed = false;
    return Ath1xkStatus::Ok;
}

} // namespace duetos::drivers::net::ath1xk
