#include "drivers/gpu/amd_gfx_fw.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "log/klog.h"

#if !defined(DUETOS_HOST_TEST) || __has_include("duetos_amd_gfx_fw.h")
#define DUETOS_AMD_GFX_FW_USE_RUST 1
#include "duetos_amd_gfx_fw.h"
#else
#define DUETOS_AMD_GFX_FW_USE_RUST 0
#endif

/*
 * DuetOS — AMD GFX9–GFX12 microcode, PSP TOC / firmware header,
 * DMCUB, and SDMA v4–v7 binary header parser implementations.
 *
 * In kernel and fuzz builds, `AmdGfxFwParse` delegates to the
 * `duetos_amd_gfx_fw` Rust crate; in portable host CTests without the
 * Rust include path, a 1:1 checked-arithmetic C++ mirror runs. The
 * Wave 23 PSP TOC / PSP header / DMCUB / SDMA / GFX v2 parsers are
 * freestanding checked-arithmetic C++ across all build configurations.
 */

namespace duetos::drivers::gpu::amd
{

namespace
{

u16 ReadLe16(const u8* p, u32 off)
{
    return static_cast<u16>(static_cast<u32>(p[off]) | (static_cast<u32>(p[off + 1u]) << 8u));
}

u32 ReadLe32(const u8* p, u32 off)
{
    return static_cast<u32>(p[off]) | (static_cast<u32>(p[off + 1u]) << 8u) | (static_cast<u32>(p[off + 2u]) << 16u) |
           (static_cast<u32>(p[off + 3u]) << 24u);
}

bool SpanFitsU32(u32 offset, u32 size, u32 total_size)
{
    if (offset > total_size)
        return false;
    return size <= (total_size - offset);
}

bool SpanFitsU64(u64 offset, u64 size, u64 total_size)
{
    if (offset > total_size)
        return false;
    return size <= (total_size - offset);
}

struct CommonFwHeader
{
    u32 size_bytes;
    u32 header_size_bytes;
    u16 header_version_major;
    u16 header_version_minor;
    u16 ip_version_major;
    u16 ip_version_minor;
    u32 ucode_version;
    u32 ucode_size_bytes;
    u32 ucode_array_offset;
    u32 crc32;
};

// Parse and validate the 32-byte `common_firmware_header` prefix shared
// by AMD GFX, PSP, DMCUB, and SDMA containers.
::duetos::core::Result<void> ParseCommonHeader(const u8* blob, u32 blob_size, u32 min_header_bytes, CommonFwHeader* out,
                                               u32* reject_reason)
{
    if (blob == nullptr || blob_size < kAmdCommonFwHeaderBytes)
    {
        *reject_reason |= kAmdFwRejectBlobTooShort;
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }

    out->size_bytes = ReadLe32(blob, 0x00u);
    out->header_size_bytes = ReadLe32(blob, 0x04u);
    out->header_version_major = ReadLe16(blob, 0x08u);
    out->header_version_minor = ReadLe16(blob, 0x0Au);
    out->ip_version_major = ReadLe16(blob, 0x0Cu);
    out->ip_version_minor = ReadLe16(blob, 0x0Eu);
    out->ucode_version = ReadLe32(blob, 0x10u);
    out->ucode_size_bytes = ReadLe32(blob, 0x14u);
    out->ucode_array_offset = ReadLe32(blob, 0x18u);
    out->crc32 = ReadLe32(blob, 0x1Cu);

    if (out->size_bytes > kAmdMaxFwSizeBytes || out->ucode_size_bytes > kAmdMaxFwSizeBytes)
    {
        *reject_reason |= kAmdFwRejectOversize;
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }
    if (out->header_size_bytes < min_header_bytes || out->header_size_bytes > blob_size)
    {
        *reject_reason |= kAmdFwRejectHeaderShort;
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }
    if (out->size_bytes < out->header_size_bytes || out->size_bytes > blob_size)
    {
        *reject_reason |= kAmdFwRejectHeaderInconsistent;
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }
    return {};
}

bool AppendPspLegacyDesc(const u8* blob, u32 blob_size, u32 ucode_array_offset, u32 fw_type, u32 hdr_field_off,
                         AmdPspFwParsed* parsed)
{
    const u32 fw_ver = ReadLe32(blob, hdr_field_off + 0u);
    const u32 rel_off = ReadLe32(blob, hdr_field_off + 4u);
    const u32 sz = ReadLe32(blob, hdr_field_off + 8u);
    if (sz == 0u)
        return true; // optional sub-binary absent

    const u64 abs_off = static_cast<u64>(ucode_array_offset) + static_cast<u64>(rel_off);
    if (!SpanFitsU64(abs_off, static_cast<u64>(sz), static_cast<u64>(blob_size)))
    {
        parsed->reject_reason |= kAmdFwRejectEntryBounds;
        return false;
    }
    if (parsed->desc_count >= kAmdPspMaxBinDescs)
    {
        parsed->reject_reason |= kAmdFwRejectBadEntryCount;
        return false;
    }

    AmdPspBinDesc& d = parsed->descs[parsed->desc_count++];
    d.fw_type = fw_type;
    d.fw_version = fw_ver;
    d.offset_bytes = rel_off;
    d.size_bytes = sz;
    d.data = blob + abs_off;
    return true;
}

} // namespace

::duetos::core::Result<void> AmdGfxFwParse(const u8* blob, u32 blob_size, AmdGfxFwParsed* parsed)
{
    if (parsed == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

#if DUETOS_AMD_GFX_FW_USE_RUST
    // Byte parsing delegated to the `duetos_amd_gfx_fw` Rust crate
    // (kernel/drivers/gpu/amd_gfx_fw_rust/).
    DuetosAmdGfxFwParsed rs{};
    const i32 rc = duetos_amd_gfx_fw_parse(blob, blob_size, &rs);

    *parsed = AmdGfxFwParsed{};
    parsed->valid = rs.valid;
    parsed->is_v1_gfx_header = rs.is_v1_gfx_header;
    parsed->size_bytes = rs.size_bytes;
    parsed->header_size_bytes = rs.header_size_bytes;
    parsed->header_version_major = rs.header_version_major;
    parsed->header_version_minor = rs.header_version_minor;
    parsed->ip_version_major = rs.ip_version_major;
    parsed->ip_version_minor = rs.ip_version_minor;
    parsed->ucode_version = rs.ucode_version;
    parsed->ucode_size_bytes = rs.ucode_size_bytes;
    parsed->ucode_array_offset = rs.ucode_array_offset;
    parsed->crc32 = rs.crc32;
    parsed->ucode_feature_version = rs.ucode_feature_version;
    parsed->jt_offset_dwords = rs.jt_offset_dwords;
    parsed->jt_size_dwords = rs.jt_size_dwords;
    parsed->ucode = rs.ucode;
    parsed->ucode_dword_count = rs.ucode_dword_count;
    parsed->reject_reason = rs.reject_reason;

    if (rc == 0)
    {
        // Defense-in-depth: reject misaligned payload offsets before any
        // caller dereferences `parsed->ucode` as `const u32*`.
        if ((parsed->ucode_array_offset & 0x3u) != 0u)
        {
            parsed->valid = false;
            parsed->ucode = nullptr;
            parsed->ucode_dword_count = 0u;
            parsed->reject_reason |= kAmdFwRejectUcodeOverflow;
            return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
        }
        return {};
    }
    if (rc == 1)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
#else
    *parsed = AmdGfxFwParsed{};
    if (blob == nullptr || blob_size < kAmdCommonFwHeaderBytes)
    {
        parsed->reject_reason |= kAmdFwRejectBlobTooShort;
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }

    parsed->size_bytes = ReadLe32(blob, 0x00u);
    parsed->header_size_bytes = ReadLe32(blob, 0x04u);
    parsed->header_version_major = ReadLe16(blob, 0x08u);
    parsed->header_version_minor = ReadLe16(blob, 0x0Au);
    parsed->ip_version_major = ReadLe16(blob, 0x0Cu);
    parsed->ip_version_minor = ReadLe16(blob, 0x0Eu);
    parsed->ucode_version = ReadLe32(blob, 0x10u);
    parsed->ucode_size_bytes = ReadLe32(blob, 0x14u);
    parsed->ucode_array_offset = ReadLe32(blob, 0x18u);
    parsed->crc32 = ReadLe32(blob, 0x1Cu);

    if (parsed->size_bytes > kAmdMaxFwSizeBytes || parsed->ucode_size_bytes > kAmdMaxFwSizeBytes)
    {
        parsed->reject_reason |= kAmdFwRejectOversize;
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }
    if (parsed->header_size_bytes < kAmdCommonFwHeaderBytes || parsed->header_size_bytes > blob_size)
    {
        parsed->reject_reason |= kAmdFwRejectHeaderShort;
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }
    if (parsed->size_bytes < parsed->header_size_bytes)
    {
        parsed->reject_reason |= kAmdFwRejectHeaderInconsistent;
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }
    if (parsed->ucode_array_offset >= blob_size || parsed->ucode_size_bytes == 0u ||
        (parsed->ucode_array_offset & 0x3u) != 0u || (parsed->ucode_size_bytes & 0x3u) != 0u ||
        !SpanFitsU32(parsed->ucode_array_offset, parsed->ucode_size_bytes, blob_size))
    {
        parsed->reject_reason |= kAmdFwRejectUcodeOverflow;
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }

    parsed->ucode = reinterpret_cast<const u32*>(blob + parsed->ucode_array_offset);
    parsed->ucode_dword_count = parsed->ucode_size_bytes / 4u;

    if (parsed->header_size_bytes >= kAmdGfxFwHeaderV1Bytes)
    {
        parsed->is_v1_gfx_header = true;
        parsed->ucode_feature_version = ReadLe32(blob, 0x20u);
        parsed->jt_offset_dwords = ReadLe32(blob, 0x24u);
        parsed->jt_size_dwords = ReadLe32(blob, 0x28u);

        const u64 jt_end = static_cast<u64>(parsed->jt_offset_dwords) + static_cast<u64>(parsed->jt_size_dwords);
        if (jt_end > static_cast<u64>(parsed->ucode_dword_count))
        {
            parsed->reject_reason |= kAmdFwRejectJtOverflow;
            parsed->ucode = nullptr;
            parsed->ucode_dword_count = 0u;
            return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
        }
    }

    parsed->valid = true;
    return {};
#endif
}

::duetos::core::Result<void> AmdPspTocParse(const u8* blob, u32 blob_size, AmdPspTocParsed* parsed)
{
    if (parsed == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    *parsed = AmdPspTocParsed{};

    if (blob == nullptr || blob_size < kAmdPspTocHeaderBytes)
    {
        parsed->reject_reason |= kAmdFwRejectBlobTooShort;
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }

    const u32 magic = ReadLe32(blob, 0x00u);
    const u32 version = ReadLe32(blob, 0x04u);
    const u32 entry_count = ReadLe32(blob, 0x08u);
    const u32 total_bytes = ReadLe32(blob, 0x0Cu);

    parsed->version = version;
    parsed->entry_count = entry_count;
    parsed->total_bytes = total_bytes;

    if (magic != kAmdPspTocMagic)
    {
        parsed->reject_reason |= kAmdFwRejectBadMagic;
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }
    if (version != 1u && version != 2u)
    {
        parsed->reject_reason |= kAmdFwRejectBadVersion;
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }
    if (entry_count == 0u || entry_count > kAmdPspTocMaxEntries)
    {
        parsed->reject_reason |= kAmdFwRejectBadEntryCount;
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }
    if (total_bytes > kAmdMaxFwSizeBytes)
    {
        parsed->reject_reason |= kAmdFwRejectOversize;
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }

    const u32 entry_stride = (version == 1u) ? kAmdPspTocEntryV1Bytes : kAmdPspTocEntryV2Bytes;
    const u64 table_end = static_cast<u64>(kAmdPspTocHeaderBytes) + static_cast<u64>(entry_count) * entry_stride;
    if (total_bytes > blob_size || static_cast<u64>(total_bytes) < table_end)
    {
        parsed->reject_reason |= kAmdFwRejectHeaderInconsistent;
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }

    for (u32 i = 0u; i < entry_count; ++i)
    {
        const u32 off = kAmdPspTocHeaderBytes + i * entry_stride;
        AmdPspTocEntry& e = parsed->entries[i];
        e.fw_type = ReadLe32(blob, off + 0x00u);
        e.fw_version = ReadLe32(blob, off + 0x04u);
        e.offset_bytes = ReadLe32(blob, off + 0x08u);
        e.size_bytes = ReadLe32(blob, off + 0x0Cu);
        if (version == 2u)
        {
            e.flags = ReadLe32(blob, off + 0x10u);
            e.sub_id = ReadLe32(blob, off + 0x14u);
        }

        if (e.size_bytes == 0u || static_cast<u64>(e.offset_bytes) < table_end ||
            !SpanFitsU32(e.offset_bytes, e.size_bytes, total_bytes))
        {
            parsed->reject_reason |= kAmdFwRejectEntryBounds;
            return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
        }
        e.data = blob + e.offset_bytes;
    }

    parsed->valid = true;
    return {};
}

::duetos::core::Result<void> AmdPspFwHeaderParse(const u8* blob, u32 blob_size, AmdPspFwParsed* parsed)
{
    if (parsed == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    *parsed = AmdPspFwParsed{};

    CommonFwHeader common{};
    auto cr = ParseCommonHeader(blob, blob_size, kAmdCommonFwHeaderBytes, &common, &parsed->reject_reason);
    if (!cr.has_value())
        return cr;

    parsed->header_version_major = common.header_version_major;
    parsed->header_version_minor = common.header_version_minor;
    parsed->ip_version_major = common.ip_version_major;
    parsed->ip_version_minor = common.ip_version_minor;
    parsed->ucode_version = common.ucode_version;
    parsed->ucode_array_offset = common.ucode_array_offset;

    if (common.ucode_array_offset > blob_size)
    {
        parsed->reject_reason |= kAmdFwRejectUcodeOverflow;
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }

    if (common.header_version_major == 1u)
    {
        if (common.header_size_bytes < kAmdPspFwHeaderV1Bytes)
        {
            parsed->reject_reason |= kAmdFwRejectHeaderShort;
            return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
        }
        if (!AppendPspLegacyDesc(blob, blob_size, common.ucode_array_offset, kAmdPspFwTypeSos, 0x20u, parsed))
            return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

        if (common.header_version_minor >= 1u && common.header_size_bytes >= kAmdPspFwHeaderV1_1Bytes)
        {
            if (!AppendPspLegacyDesc(blob, blob_size, common.ucode_array_offset, kAmdPspFwTypeToc, 0x2Cu, parsed) ||
                !AppendPspLegacyDesc(blob, blob_size, common.ucode_array_offset, kAmdPspFwTypeKdb, 0x38u, parsed))
            {
                return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
            }
        }
        if (common.header_version_minor >= 3u && common.header_size_bytes >= kAmdPspFwHeaderV1_3Bytes)
        {
            if (!AppendPspLegacyDesc(blob, blob_size, common.ucode_array_offset, kAmdPspFwTypeSpl, 0x44u, parsed) ||
                !AppendPspLegacyDesc(blob, blob_size, common.ucode_array_offset, kAmdPspFwTypeRl, 0x50u, parsed))
            {
                return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
            }
        }
    }
    else if (common.header_version_major == 2u)
    {
        if (common.header_size_bytes < kAmdPspFwHeaderV2MinBytes)
        {
            parsed->reject_reason |= kAmdFwRejectHeaderShort;
            return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
        }
        const u32 bin_count = ReadLe32(blob, 0x20u);
        if (bin_count == 0u || bin_count > kAmdPspMaxBinDescs)
        {
            parsed->reject_reason |= kAmdFwRejectBadEntryCount;
            return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
        }
        const u64 required_hdr =
            static_cast<u64>(kAmdPspFwHeaderV2MinBytes) + static_cast<u64>(bin_count) * kAmdPspFwBinDescBytes;
        if (required_hdr > static_cast<u64>(common.header_size_bytes))
        {
            parsed->reject_reason |= kAmdFwRejectHeaderShort;
            return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
        }

        for (u32 i = 0u; i < bin_count; ++i)
        {
            const u32 off = kAmdPspFwHeaderV2MinBytes + i * kAmdPspFwBinDescBytes;
            const u32 fw_type = ReadLe32(blob, off + 0x00u);
            const u32 fw_ver = ReadLe32(blob, off + 0x04u);
            const u32 rel_off = ReadLe32(blob, off + 0x08u);
            const u32 sz = ReadLe32(blob, off + 0x0Cu);

            const u64 abs_off = static_cast<u64>(common.ucode_array_offset) + static_cast<u64>(rel_off);
            if (sz == 0u || !SpanFitsU64(abs_off, static_cast<u64>(sz), static_cast<u64>(blob_size)))
            {
                parsed->reject_reason |= kAmdFwRejectEntryBounds;
                return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
            }
            AmdPspBinDesc& d = parsed->descs[parsed->desc_count++];
            d.fw_type = fw_type;
            d.fw_version = fw_ver;
            d.offset_bytes = rel_off;
            d.size_bytes = sz;
            d.data = blob + abs_off;
        }
    }
    else
    {
        parsed->reject_reason |= kAmdFwRejectBadVersion;
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }

    if (parsed->desc_count == 0u)
    {
        parsed->reject_reason |= kAmdFwRejectBadEntryCount;
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }

    parsed->valid = true;
    return {};
}

::duetos::core::Result<void> AmdDmcubFwParse(const u8* blob, u32 blob_size, AmdDmcubFwParsed* parsed)
{
    if (parsed == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    *parsed = AmdDmcubFwParsed{};

    CommonFwHeader common{};
    auto cr = ParseCommonHeader(blob, blob_size, kAmdDmcubFwHeaderV1MinBytes, &common, &parsed->reject_reason);
    if (!cr.has_value())
        return cr;

    parsed->header_version_major = common.header_version_major;
    parsed->header_version_minor = common.header_version_minor;
    parsed->ip_version_major = common.ip_version_major;
    parsed->ip_version_minor = common.ip_version_minor;
    parsed->ucode_version = common.ucode_version;
    parsed->ucode_array_offset = common.ucode_array_offset;
    parsed->ucode_size_bytes = common.ucode_size_bytes;

    if (common.header_version_major != 1u)
    {
        parsed->reject_reason |= kAmdFwRejectBadVersion;
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }

    parsed->inst_const_bytes = ReadLe32(blob, 0x20u);
    parsed->bss_data_bytes = ReadLe32(blob, 0x24u);

    if (common.ucode_size_bytes == 0u || !SpanFitsU32(common.ucode_array_offset, common.ucode_size_bytes, blob_size))
    {
        parsed->reject_reason |= kAmdFwRejectUcodeOverflow;
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }

    const u64 sections_sum = static_cast<u64>(parsed->inst_const_bytes) + static_cast<u64>(parsed->bss_data_bytes);
    if (parsed->inst_const_bytes == 0u || sections_sum > static_cast<u64>(common.ucode_size_bytes))
    {
        parsed->reject_reason |= kAmdFwRejectEntryBounds;
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }

    parsed->inst_const_data = blob + common.ucode_array_offset;
    if (parsed->bss_data_bytes != 0u)
        parsed->bss_data = blob + common.ucode_array_offset + parsed->inst_const_bytes;
    parsed->valid = true;
    return {};
}

::duetos::core::Result<void> AmdSdmaFwParse(const u8* blob, u32 blob_size, AmdSdmaFwParsed* parsed)
{
    if (parsed == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    *parsed = AmdSdmaFwParsed{};

    CommonFwHeader common{};
    auto cr = ParseCommonHeader(blob, blob_size, kAmdCommonFwHeaderBytes, &common, &parsed->reject_reason);
    if (!cr.has_value())
        return cr;

    parsed->header_version_major = common.header_version_major;
    parsed->header_version_minor = common.header_version_minor;
    parsed->ip_version_major = common.ip_version_major;
    parsed->ip_version_minor = common.ip_version_minor;
    parsed->ucode_version = common.ucode_version;

    if (common.header_version_major == 1u)
    {
        // SDMA v4 / v5 (sdma_firmware_header_v1_0, 48 bytes).
        if (common.header_size_bytes < kAmdSdmaFwHeaderV1Bytes)
        {
            parsed->reject_reason |= kAmdFwRejectHeaderShort;
            return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
        }
        parsed->ucode_feature_version = ReadLe32(blob, 0x20u);
        parsed->ucode_change_version = ReadLe32(blob, 0x24u);
        parsed->ctx_jt_offset_dwords = ReadLe32(blob, 0x28u);
        parsed->ctx_jt_size_dwords = ReadLe32(blob, 0x2Cu);

        if (common.ucode_size_bytes == 0u || (common.ucode_size_bytes & 0x3u) != 0u ||
            !SpanFitsU32(common.ucode_array_offset, common.ucode_size_bytes, blob_size))
        {
            parsed->reject_reason |= kAmdFwRejectUcodeOverflow;
            return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
        }
        const u64 jt_end =
            static_cast<u64>(parsed->ctx_jt_offset_dwords) + static_cast<u64>(parsed->ctx_jt_size_dwords);
        if (jt_end > static_cast<u64>(common.ucode_size_bytes / 4u))
        {
            parsed->reject_reason |= kAmdFwRejectJtOverflow;
            return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
        }
        parsed->ctx_ucode = blob + common.ucode_array_offset;
        parsed->ctx_ucode_bytes = common.ucode_size_bytes;
    }
    else if (common.header_version_major == 2u)
    {
        // SDMA v5.2 / v6.0 (sdma_firmware_header_v2_0, 64 bytes: ctx + ctl).
        if (common.header_size_bytes < kAmdSdmaFwHeaderV2Bytes)
        {
            parsed->reject_reason |= kAmdFwRejectHeaderShort;
            return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
        }
        parsed->ucode_feature_version = ReadLe32(blob, 0x20u);
        const u32 ctx_bytes = ReadLe32(blob, 0x24u);
        parsed->ctx_jt_offset_dwords = ReadLe32(blob, 0x28u);
        parsed->ctx_jt_size_dwords = ReadLe32(blob, 0x2Cu);
        const u32 ctl_off = ReadLe32(blob, 0x30u);
        const u32 ctl_bytes = ReadLe32(blob, 0x34u);
        parsed->ctl_jt_offset_dwords = ReadLe32(blob, 0x38u);
        parsed->ctl_jt_size_dwords = ReadLe32(blob, 0x3Cu);

        if (ctx_bytes == 0u || (ctx_bytes & 0x3u) != 0u ||
            !SpanFitsU32(common.ucode_array_offset, ctx_bytes, blob_size))
        {
            parsed->reject_reason |= kAmdFwRejectUcodeOverflow;
            return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
        }
        const u64 ctx_jt_end =
            static_cast<u64>(parsed->ctx_jt_offset_dwords) + static_cast<u64>(parsed->ctx_jt_size_dwords);
        if (ctx_jt_end > static_cast<u64>(ctx_bytes / 4u))
        {
            parsed->reject_reason |= kAmdFwRejectJtOverflow;
            return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
        }

        if (ctl_bytes != 0u)
        {
            if ((ctl_bytes & 0x3u) != 0u || !SpanFitsU32(ctl_off, ctl_bytes, blob_size))
            {
                parsed->reject_reason |= kAmdFwRejectEntryBounds;
                return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
            }
            const u64 ctl_jt_end =
                static_cast<u64>(parsed->ctl_jt_offset_dwords) + static_cast<u64>(parsed->ctl_jt_size_dwords);
            if (ctl_jt_end > static_cast<u64>(ctl_bytes / 4u))
            {
                parsed->reject_reason |= kAmdFwRejectJtOverflow;
                return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
            }
            parsed->ctl_ucode = blob + ctl_off;
            parsed->ctl_ucode_bytes = ctl_bytes;
        }

        parsed->ctx_ucode = blob + common.ucode_array_offset;
        parsed->ctx_ucode_bytes = ctx_bytes;
    }
    else if (common.header_version_major == 3u)
    {
        // SDMA v6.x / v7.0 (sdma_firmware_header_v3_0, 44 bytes, GFX11.5/GFX12).
        if (common.header_size_bytes < kAmdSdmaFwHeaderV3Bytes)
        {
            parsed->reject_reason |= kAmdFwRejectHeaderShort;
            return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
        }
        parsed->ucode_feature_version = ReadLe32(blob, 0x20u);
        const u32 ucode_off = ReadLe32(blob, 0x24u);
        const u32 ucode_bytes = ReadLe32(blob, 0x28u);

        if (ucode_bytes == 0u || (ucode_bytes & 0x3u) != 0u || !SpanFitsU32(ucode_off, ucode_bytes, blob_size))
        {
            parsed->reject_reason |= kAmdFwRejectUcodeOverflow;
            return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
        }
        parsed->ctx_ucode = blob + ucode_off;
        parsed->ctx_ucode_bytes = ucode_bytes;
    }
    else
    {
        parsed->reject_reason |= kAmdFwRejectBadVersion;
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }

    parsed->valid = true;
    return {};
}

::duetos::core::Result<void> AmdGfxFwV2Parse(const u8* blob, u32 blob_size, AmdGfxFwV2Parsed* parsed)
{
    if (parsed == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    *parsed = AmdGfxFwV2Parsed{};

    CommonFwHeader common{};
    auto cr = ParseCommonHeader(blob, blob_size, kAmdGfxFwHeaderV2Bytes, &common, &parsed->reject_reason);
    if (!cr.has_value())
        return cr;

    parsed->header_version_major = common.header_version_major;
    parsed->header_version_minor = common.header_version_minor;
    parsed->ip_version_major = common.ip_version_major;
    parsed->ip_version_minor = common.ip_version_minor;
    parsed->ucode_version = common.ucode_version;

    if (common.header_version_major != 2u)
    {
        parsed->reject_reason |= kAmdFwRejectBadVersion;
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }

    parsed->ucode_feature_version = ReadLe32(blob, 0x20u);
    parsed->ucode_size_bytes = ReadLe32(blob, 0x24u);
    parsed->ucode_offset_bytes = ReadLe32(blob, 0x28u);
    parsed->data_size_bytes = ReadLe32(blob, 0x2Cu);
    parsed->data_offset_bytes = ReadLe32(blob, 0x30u);
    const u32 start_lo = ReadLe32(blob, 0x34u);
    const u32 start_hi = ReadLe32(blob, 0x38u);
    parsed->ucode_start_addr = static_cast<u64>(start_lo) | (static_cast<u64>(start_hi) << 32u);

    if (parsed->ucode_size_bytes == 0u || (parsed->ucode_size_bytes & 0x3u) != 0u ||
        !SpanFitsU32(parsed->ucode_offset_bytes, parsed->ucode_size_bytes, blob_size))
    {
        parsed->reject_reason |= kAmdFwRejectUcodeOverflow;
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }
    if (parsed->data_size_bytes != 0u && !SpanFitsU32(parsed->data_offset_bytes, parsed->data_size_bytes, blob_size))
    {
        parsed->reject_reason |= kAmdFwRejectEntryBounds;
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }

    parsed->ucode_data = blob + parsed->ucode_offset_bytes;
    if (parsed->data_size_bytes != 0u)
        parsed->data_section = blob + parsed->data_offset_bytes;
    parsed->valid = true;
    return {};
}

void AmdGfxFwLog(const char* basename, const AmdGfxFwParsed& parsed)
{
    if (!parsed.valid)
        return;
    arch::SerialWrite("[gpu/amd-fw] ");
    arch::SerialWrite(basename);
    arch::SerialWrite(" hv=");
    arch::SerialWriteHex(parsed.header_version_major);
    arch::SerialWrite(".");
    arch::SerialWriteHex(parsed.header_version_minor);
    arch::SerialWrite(" ip=");
    arch::SerialWriteHex(parsed.ip_version_major);
    arch::SerialWrite(".");
    arch::SerialWriteHex(parsed.ip_version_minor);
    arch::SerialWrite(" ucode_ver=");
    arch::SerialWriteHex(parsed.ucode_version);
    arch::SerialWrite(" ucode_bytes=");
    arch::SerialWriteHex(parsed.ucode_size_bytes);
    if (parsed.is_v1_gfx_header)
    {
        arch::SerialWrite(" feat=");
        arch::SerialWriteHex(parsed.ucode_feature_version);
        arch::SerialWrite(" jt=");
        arch::SerialWriteHex(parsed.jt_offset_dwords);
        arch::SerialWrite("+");
        arch::SerialWriteHex(parsed.jt_size_dwords);
    }
    arch::SerialWrite("\n");
}

namespace
{

void PutU16(u8* p, u16 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
}

void PutU32(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16u) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24u) & 0xFFu);
}

u32 BuildSyntheticImage(u8* buf, u32 ucode_size_bytes, u32 jt_offset_dwords, u32 jt_size_dwords)
{
    const u32 header_size = kAmdGfxFwHeaderV1Bytes;
    const u32 total = header_size + ucode_size_bytes;
    PutU32(buf + 0x00, total);
    PutU32(buf + 0x04, header_size);
    PutU16(buf + 0x08, 1);           // header_version_major
    PutU16(buf + 0x0A, 0);           // header_version_minor
    PutU16(buf + 0x0C, 9);           // ip_version_major (GFX9)
    PutU16(buf + 0x0E, 0);           // ip_version_minor
    PutU32(buf + 0x10, 0xCAFEC0DEu); // ucode_version
    PutU32(buf + 0x14, ucode_size_bytes);
    PutU32(buf + 0x18, header_size); // ucode_array_offset
    PutU32(buf + 0x1C, 0xDEADBEEFu); // crc32
    PutU32(buf + 0x20, 0x42u);       // ucode_feature_version
    PutU32(buf + 0x24, jt_offset_dwords);
    PutU32(buf + 0x28, jt_size_dwords);
    for (u32 i = 0; i < ucode_size_bytes / 4u; ++i)
        PutU32(buf + header_size + i * 4u, 0x10000000u | i);
    return total;
}

void Fail(const char* tag, u32 detail)
{
    KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, detail);
    KLOG_WARN_V("drivers/gpu/amd-fw", tag, detail);
}

} // namespace

void AmdGfxFwSelfTest()
{
    static u8 buf[1024];
    const u32 ucode_bytes = 256;
    const u32 total = BuildSyntheticImage(buf, ucode_bytes, /*jt_offset_dwords=*/8, /*jt_size_dwords=*/16);

    // Happy path (GFX v1).
    AmdGfxFwParsed p{};
    auto r = AmdGfxFwParse(buf, total, &p);
    if (!r.has_value() || !p.valid)
    {
        Fail("happy-path parse rejected", p.reject_reason);
        return;
    }
    if (!p.is_v1_gfx_header)
    {
        Fail("happy-path missed v1 header", 0);
        return;
    }
    if (p.ucode_dword_count != ucode_bytes / 4u)
    {
        Fail("happy-path ucode_dword_count mismatch", p.ucode_dword_count);
        return;
    }
    if (p.ucode == nullptr || p.ucode[0] != 0x10000000u || p.ucode[1] != 0x10000001u)
    {
        Fail("happy-path ucode payload offset wrong", 0);
        return;
    }
    if (p.ucode_version != 0xCAFEC0DEu || p.ucode_feature_version != 0x42u)
    {
        Fail("happy-path version fields wrong", p.ucode_version);
        return;
    }
    if (p.jt_offset_dwords != 8u || p.jt_size_dwords != 16u)
    {
        Fail("happy-path jt fields wrong", (p.jt_offset_dwords << 16) | p.jt_size_dwords);
        return;
    }

    // Reject path: blob shorter than the common header.
    p = AmdGfxFwParsed{};
    r = AmdGfxFwParse(buf, kAmdCommonFwHeaderBytes - 1u, &p);
    if (r.has_value() || (p.reject_reason & kAmdFwRejectBlobTooShort) == 0)
    {
        Fail("short-blob check did not trip", p.reject_reason);
        return;
    }

    // Reject path: ucode declared past the blob end.
    BuildSyntheticImage(buf, ucode_bytes, 0, 0);
    PutU32(buf + 0x14, ucode_bytes + 0x10000u);
    p = AmdGfxFwParsed{};
    r = AmdGfxFwParse(buf, total, &p);
    if (r.has_value() || (p.reject_reason & kAmdFwRejectUcodeOverflow) == 0)
    {
        Fail("ucode-overflow check did not trip", p.reject_reason);
        return;
    }

    // Reject path: jump-table extends past the payload.
    BuildSyntheticImage(buf, ucode_bytes, /*jt_offset=*/(ucode_bytes / 4u), /*jt_size=*/1u);
    p = AmdGfxFwParsed{};
    r = AmdGfxFwParse(buf, total, &p);
    if (r.has_value() || (p.reject_reason & kAmdFwRejectJtOverflow) == 0)
    {
        Fail("jt-overflow check did not trip", p.reject_reason);
        return;
    }

    // Reject path: header smaller than the common-header floor.
    BuildSyntheticImage(buf, ucode_bytes, 0, 0);
    PutU32(buf + 0x04, kAmdCommonFwHeaderBytes - 1u);
    p = AmdGfxFwParsed{};
    r = AmdGfxFwParse(buf, total, &p);
    if (r.has_value() || (p.reject_reason & kAmdFwRejectHeaderShort) == 0)
    {
        Fail("header-short check did not trip", p.reject_reason);
        return;
    }

    // Reject path: size_bytes smaller than header_size_bytes.
    BuildSyntheticImage(buf, ucode_bytes, 0, 0);
    PutU32(buf + 0x00, kAmdGfxFwHeaderV1Bytes - 1u);
    p = AmdGfxFwParsed{};
    r = AmdGfxFwParse(buf, total, &p);
    if (r.has_value() || (p.reject_reason & kAmdFwRejectHeaderInconsistent) == 0)
    {
        Fail("header-inconsistent check did not trip", p.reject_reason);
        return;
    }

    // Reject path: oversized size_bytes triggers the sanity cap.
    BuildSyntheticImage(buf, ucode_bytes, 0, 0);
    PutU32(buf + 0x00, kAmdMaxFwSizeBytes + 1u);
    p = AmdGfxFwParsed{};
    r = AmdGfxFwParse(buf, total, &p);
    if (r.has_value() || (p.reject_reason & kAmdFwRejectOversize) == 0)
    {
        Fail("oversize check did not trip", p.reject_reason);
        return;
    }

    // Wave 23: PSP TOC v2 + SDMA v3 (GFX12) smoke checks.
    {
        for (u32 i = 0u; i < 128u; ++i)
            buf[i] = 0u;
        PutU32(buf + 0x00u, kAmdPspTocMagic);
        PutU32(buf + 0x04u, 2u); // v2
        PutU32(buf + 0x08u, 1u); // 1 entry
        PutU32(buf + 0x0Cu, 72u);
        // Entry 0 at +16 (24 bytes -> table_end = 40): payload [40..72)
        PutU32(buf + 16u + 0x00u, kAmdPspFwTypeSos);
        PutU32(buf + 16u + 0x04u, 0x00120001u);
        PutU32(buf + 16u + 0x08u, 40u);
        PutU32(buf + 16u + 0x0Cu, 32u);
        PutU32(buf + 16u + 0x10u, 0x1u);
        PutU32(buf + 16u + 0x14u, 0x1200u);
        AmdPspTocParsed toc{};
        auto tr = AmdPspTocParse(buf, 72u, &toc);
        if (!tr.has_value() || !toc.valid || toc.entry_count != 1u || toc.entries[0].sub_id != 0x1200u)
        {
            Fail("psp_toc v2 parse failed", toc.reject_reason);
            return;
        }
    }
    {
        for (u32 i = 0u; i < 128u; ++i)
            buf[i] = 0u;
        PutU32(buf + 0x00u, 108u);                    // total size
        PutU32(buf + 0x04u, kAmdSdmaFwHeaderV3Bytes); // 44 B
        PutU16(buf + 0x08u, 3u);                      // sdma v3_0
        PutU16(buf + 0x0Au, 0u);
        PutU16(buf + 0x0Cu, 12u); // GFX12
        PutU16(buf + 0x0Eu, 0u);
        PutU32(buf + 0x10u, 0x07000010u);
        PutU32(buf + 0x14u, 64u);
        PutU32(buf + 0x18u, 44u);
        PutU32(buf + 0x20u, 1u);  // feature_ver
        PutU32(buf + 0x24u, 44u); // ucode_offset_bytes
        PutU32(buf + 0x28u, 64u); // ucode_size_bytes
        AmdSdmaFwParsed sdma{};
        auto sr = AmdSdmaFwParse(buf, 108u, &sdma);
        if (!sr.has_value() || !sdma.valid || sdma.ctx_ucode_bytes != 64u || sdma.ip_version_major != 12u)
        {
            Fail("sdma v3 gfx12 parse failed", sdma.reject_reason);
            return;
        }
    }

    arch::SerialWrite("[gpu/amd-fw] selftest PASS (parse + 6 reject paths + psp_toc + sdma_v3)\n");
}

} // namespace duetos::drivers::gpu::amd
