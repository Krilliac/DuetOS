#include "drivers/gpu/intel_gsc_fw.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "log/klog.h"
#include "security/guard.h"

namespace duetos::drivers::gpu::intel
{

namespace
{

u16 ReadLe16(const u8* buf, u32 off)
{
    return static_cast<u16>(static_cast<u32>(buf[off]) | (static_cast<u32>(buf[off + 1u]) << 8u));
}

// Little-endian dword read at byte offset `off` of `buf`. The image
// is treated as raw bytes — Intel GSC images are LE regardless of
// host endianness, and the parser MUST not assume alignment beyond
// byte.
u32 ReadLe32(const u8* buf, u32 off)
{
    return static_cast<u32>(buf[off]) | (static_cast<u32>(buf[off + 1u]) << 8u) |
           (static_cast<u32>(buf[off + 2u]) << 16u) | (static_cast<u32>(buf[off + 3u]) << 24u);
}

bool NameEq(const u8* p, const char* tag)
{
    return p[0] == static_cast<u8>(tag[0]) && p[1] == static_cast<u8>(tag[1]) && p[2] == static_cast<u8>(tag[2]) &&
           p[3] == static_cast<u8>(tag[3]);
}

void NameCopy(char* dst, const u8* src)
{
    for (u32 i = 0; i < kIntelGscPartitionNameBytes; ++i)
    {
        const u8 c = src[i];
        dst[i] = (c >= 0x20 && c < 0x7F) ? static_cast<char>(c) : '?';
    }
    dst[kIntelGscPartitionNameBytes] = '\0';
}

void CopyCpdName(char* dst, const u8* src)
{
    u32 out_len = 0u;
    for (u32 i = 0u; i < kIntelGscCpdEntryNameBytes; ++i)
    {
        const u8 c = src[i];
        if (c == 0u)
            break;
        dst[out_len++] = (c >= 0x20u && c < 0x7Fu) ? static_cast<char>(c) : '?';
    }
    dst[out_len] = '\0';
}

bool EndsWithDotMan(const char* name)
{
    u32 len = 0u;
    while (name[len] != '\0')
        ++len;
    if (len < 4u)
        return false;
    return name[len - 4u] == '.' && name[len - 3u] == 'm' && name[len - 2u] == 'a' && name[len - 1u] == 'n';
}

// Locate the `$FPT` marker. Modern GSC images place it at byte 0;
// older Intel ME images prepend a 16-byte "ROM-bypass" vector and
// the marker sits at byte 16. We accept either.
bool FindFptHeader(const u8* blob, u32 blob_size, u32* hdr_off, bool* rom_bypass_present)
{
    if (blob_size >= 4 && ReadLe32(blob, 0) == kIntelGscFptMarker)
    {
        *hdr_off = 0;
        *rom_bypass_present = false;
        return true;
    }
    if (blob_size >= kIntelGscRomBypassBytes + 4 && ReadLe32(blob, kIntelGscRomBypassBytes) == kIntelGscFptMarker)
    {
        *hdr_off = kIntelGscRomBypassBytes;
        *rom_bypass_present = true;
        return true;
    }
    return false;
}

void TryExtractEmbeddedCpd(const IntelGscFwSection& section, IntelGscFwParsed* parsed)
{
    if (parsed->cpd_present || section.data == nullptr || section.size < kIntelGscCpdHeaderBytes)
        return;
    if (ReadLe32(section.data, 0u) != kIntelGscCpdMarker)
        return;

    IntelGscCpdParsed cpd{};
    auto cr = IntelGscCpdParse(section.data, section.size, &cpd);
    if (!cr.has_value() || !cpd.valid)
        return;

    parsed->cpd_present = true;
    parsed->cpd_header_version = cpd.header_version;
    parsed->cpd_entry_count = cpd.num_entries_walked;
    parsed->cpd_image_offset = section.image_offset;
    if (cpd.manifest.valid)
    {
        parsed->manifest = cpd.manifest;
        const u64 abs_off = static_cast<u64>(section.image_offset) + static_cast<u64>(cpd.manifest.cpd_relative_offset);
        parsed->manifest.image_offset = (abs_off <= 0xFFFFFFFFull) ? static_cast<u32>(abs_off) : 0u;
    }
}

} // namespace

IntelGscPartitionKind IntelGscClassifyName(const char* four_bytes)
{
    if (four_bytes == nullptr)
        return IntelGscPartitionKind::Unknown;
    const u8* p = reinterpret_cast<const u8*>(four_bytes);
    if (NameEq(p, "FTPR"))
        return IntelGscPartitionKind::Ftpr;
    if (NameEq(p, "OPRO"))
        return IntelGscPartitionKind::Oprom;
    if (NameEq(p, "OPRC"))
        return IntelGscPartitionKind::OpromC;
    if (NameEq(p, "IAFW"))
        return IntelGscPartitionKind::IaFw;
    if (NameEq(p, "MDMV"))
        return IntelGscPartitionKind::Mdmv;
    if (NameEq(p, "GLUT"))
        return IntelGscPartitionKind::Glut;
    if (NameEq(p, "MFTP"))
        return IntelGscPartitionKind::Mftp;
    if (NameEq(p, "DLMP"))
        return IntelGscPartitionKind::Dlmp;
    if (NameEq(p, "FPFS"))
        return IntelGscPartitionKind::Fpfs;
    if (NameEq(p, "PMCP"))
        return IntelGscPartitionKind::Pmcp;
    if (NameEq(p, "RBEP"))
        return IntelGscPartitionKind::Rbep;
    if (NameEq(p, "NFTP"))
        return IntelGscPartitionKind::Nftp;
    return IntelGscPartitionKind::Unknown;
}

::duetos::core::Result<void> IntelGscManifestParse(const u8* data, u32 size, u32 cpd_rel_offset, u32 image_offset,
                                                   IntelGscManifestMeta* out)
{
    if (data == nullptr || out == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    *out = IntelGscManifestMeta{};

    if (size < kIntelGscManifestMinBytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    const u32 header_type = ReadLe32(data, 0x00u);
    const u32 header_len_dw = ReadLe32(data, 0x04u);
    const u32 header_ver = ReadLe32(data, 0x08u);
    const u32 vendor = ReadLe32(data, 0x10u);
    const u32 date_bcd = ReadLe32(data, 0x14u);
    const u32 size_dw = ReadLe32(data, 0x18u);
    const u32 header_id = ReadLe32(data, 0x1Cu);

    if (header_id != kIntelGscManifestMagic)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    if (vendor != kIntelGscVendorIntel)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    const u64 hdr_bytes = static_cast<u64>(header_len_dw) * 4ull;
    const u64 total_bytes = static_cast<u64>(size_dw) * 4ull;
    if (hdr_bytes < kIntelGscManifestMinBytes || hdr_bytes > static_cast<u64>(size))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    if (total_bytes != 0u && (total_bytes < hdr_bytes || total_bytes > static_cast<u64>(size)))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    out->valid = true;
    out->cpd_relative_offset = cpd_rel_offset;
    out->image_offset = image_offset;
    out->length = size;
    out->header_type = header_type;
    out->header_length_dwords = header_len_dw;
    out->header_version = header_ver;
    out->vendor = vendor;
    out->date_bcd = date_bcd;
    out->size_dwords = size_dw;

    out->fw_version.major = ReadLe16(data, 0x24u);
    out->fw_version.minor = ReadLe16(data, 0x26u);
    out->fw_version.hotfix = ReadLe16(data, 0x28u);
    out->fw_version.build = ReadLe16(data, 0x2Au);
    out->security_version = ReadLe32(data, 0x2Cu);
    out->compat_version.major = ReadLe16(data, 0x30u);
    out->compat_version.minor = ReadLe16(data, 0x32u);
    out->compat_version.hotfix = ReadLe16(data, 0x34u);
    out->compat_version.build = ReadLe16(data, 0x36u);
    return {};
}

::duetos::core::Result<void> IntelGscCpdParse(const u8* blob, u32 blob_size, IntelGscCpdParsed* parsed)
{
    if (blob == nullptr || parsed == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    *parsed = IntelGscCpdParsed{};

    if (blob_size < kIntelGscCpdHeaderBytes + kIntelGscCpdEntryBytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    if (ReadLe32(blob, 0x00u) != kIntelGscCpdMarker)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    // `$CPD` header (20 bytes minimum):
    //   [+0x00..+0x04)  marker = "$CPD"
    //   [+0x04..+0x08)  num_of_entries
    //   [+0x08]         header_version (2 on MTL/ARL/LNL/BMG)
    //   [+0x09]         entry_version (1)
    //   [+0x0A]         header_length (>= 20)
    //   [+0x0B]         flags / checksum
    //   [+0x0C..+0x10)  partition_name (4 ASCII bytes)
    //   [+0x10..+0x14)  crc32
    parsed->num_entries_declared = ReadLe32(blob, 0x04u);
    parsed->header_version = blob[0x08u];
    parsed->entry_version = blob[0x09u];
    parsed->header_length = blob[0x0Au];
    parsed->flags = blob[0x0Bu];
    NameCopy(parsed->partition_name, blob + 0x0Cu);
    parsed->crc32 = ReadLe32(blob, 0x10u);

    if (parsed->header_length < kIntelGscCpdHeaderBytes || parsed->header_length > blob_size)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    if (parsed->num_entries_declared == 0u || parsed->num_entries_declared > kIntelGscCpdMaxEntries)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    const u64 entries_off = static_cast<u64>(parsed->header_length);
    const u64 entries_end =
        entries_off + static_cast<u64>(parsed->num_entries_declared) * static_cast<u64>(kIntelGscCpdEntryBytes);
    if (entries_end > static_cast<u64>(blob_size))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    for (u32 i = 0u; i < parsed->num_entries_declared; ++i)
    {
        const u32 e_off = static_cast<u32>(entries_off) + i * kIntelGscCpdEntryBytes;
        const u8* e = blob + e_off;
        IntelGscCpdEntry& slot = parsed->entries[i];

        CopyCpdName(slot.name, e);
        const u32 raw_off = ReadLe32(e, 0x0Cu);
        slot.offset = raw_off & kIntelGscCpdEntryOffsetMask;
        slot.huffman_compressed = (raw_off & kIntelGscCpdEntryHuffmanFlag) != 0u;
        slot.length = ReadLe32(e, 0x10u);
        slot.is_manifest = EndsWithDotMan(slot.name);

        const u64 end_pos = static_cast<u64>(slot.offset) + static_cast<u64>(slot.length);
        const bool span_ok = (slot.length == 0u) || (slot.offset < blob_size && end_pos <= static_cast<u64>(blob_size));
        if (!span_ok)
        {
            ++parsed->invalid_entries;
            continue;
        }

        slot.data = (slot.length > 0u) ? (blob + slot.offset) : nullptr;
        ++parsed->num_entries_walked;

        // Extract `$MN2` manifest metadata from the first valid `.man`
        // entry (or any uncompressed entry carrying `$MN2` magic).
        if (!parsed->manifest.valid && !slot.huffman_compressed && slot.data != nullptr &&
            slot.length >= kIntelGscManifestMinBytes)
        {
            const bool looks_mn2 = (ReadLe32(slot.data, 0x1Cu) == kIntelGscManifestMagic);
            if (slot.is_manifest || looks_mn2)
            {
                IntelGscManifestMeta meta{};
                if (IntelGscManifestParse(slot.data, slot.length, slot.offset, slot.offset, &meta).has_value() &&
                    meta.valid)
                {
                    slot.is_manifest = true;
                    parsed->manifest = meta;
                }
            }
        }
    }

    parsed->walked_bytes = static_cast<u32>(entries_end);
    parsed->valid = (parsed->num_entries_walked > 0u);
    return {};
}

::duetos::core::Result<void> IntelGscFwParse(const u8* blob, u32 blob_size, IntelGscFwParsed* parsed)
{
    if (blob == nullptr || parsed == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    *parsed = {};

    if (blob_size < kIntelGscFptHeaderBytes + kIntelGscFptEntryBytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    u32 hdr_off = 0;
    if (!FindFptHeader(blob, blob_size, &hdr_off, &parsed->rom_bypass_present))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    if (hdr_off + kIntelGscFptHeaderBytes > blob_size)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    parsed->num_entries_declared = ReadLe32(blob, hdr_off + 4);
    parsed->header_version = blob[hdr_off + 8];
    parsed->entry_version = blob[hdr_off + 9];
    parsed->header_length = blob[hdr_off + 10];
    parsed->header_checksum = blob[hdr_off + 11];
    parsed->fitc_version_packed = ReadLe32(blob, hdr_off + 24);

    if (parsed->num_entries_declared == 0 || parsed->num_entries_declared > kIntelGscMaxEntries)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    const u64 entries_off = static_cast<u64>(hdr_off) + kIntelGscFptHeaderBytes;
    const u64 entries_end =
        entries_off + static_cast<u64>(parsed->num_entries_declared) * static_cast<u64>(kIntelGscFptEntryBytes);
    if (entries_end > blob_size)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    for (u32 i = 0; i < parsed->num_entries_declared; ++i)
    {
        const u32 e_off = static_cast<u32>(entries_off) + i * kIntelGscFptEntryBytes;
        const u8* e = blob + e_off;
        IntelGscFwEntry& slot = parsed->entries[i];
        NameCopy(slot.name, e);
        slot.kind = IntelGscClassifyName(slot.name);
        slot.offset = ReadLe32(e, 8);
        slot.length = ReadLe32(e, 12);
        slot.partition_flags = ReadLe32(e, 28);

        const u64 part_end = static_cast<u64>(slot.offset) + static_cast<u64>(slot.length);
        const bool span_ok = (slot.length == 0) || (slot.offset < blob_size && part_end <= blob_size);

        if (!span_ok)
        {
            ++parsed->invalid_entries;
            continue;
        }

        IntelGscFwSection sec{};
        sec.data = (slot.length > 0) ? (blob + slot.offset) : nullptr;
        sec.size = slot.length;
        sec.image_offset = slot.offset;

        switch (slot.kind)
        {
        case IntelGscPartitionKind::Ftpr:
            parsed->ftpr = sec;
            break;
        case IntelGscPartitionKind::Rbep:
            parsed->rbep = sec;
            break;
        case IntelGscPartitionKind::Oprom:
            parsed->oprom = sec;
            break;
        case IntelGscPartitionKind::OpromC:
            parsed->oprom_code = sec;
            break;
        case IntelGscPartitionKind::IaFw:
            parsed->ia_fw = sec;
            break;
        case IntelGscPartitionKind::Mftp:
            parsed->manufacturing_flags |= 0x1u;
            break;
        case IntelGscPartitionKind::Dlmp:
            parsed->manufacturing_flags |= 0x2u;
            break;
        case IntelGscPartitionKind::Unknown:
            ++parsed->unknown_entries;
            break;
        default:
            break;
        }

        ++parsed->num_entries_walked;
    }

    parsed->walked_bytes = static_cast<u32>(entries_end);
    parsed->valid = (parsed->num_entries_walked > 0);

    // Opportunistically extract `$CPD` + `$MN2` manifest metadata from
    // FTPR (or RBEP on Meteor/Arrow/Lunar/Battlemage) when present.
    if (parsed->valid)
    {
        TryExtractEmbeddedCpd(parsed->ftpr, parsed);
        TryExtractEmbeddedCpd(parsed->rbep, parsed);
    }

    return ::duetos::core::Result<void>{};
}

void IntelGscFwLog(const IntelGscFwParsed& parsed)
{
    arch::SerialWrite("[intel-gsc-fw] entries=");
    arch::SerialWriteHex(parsed.num_entries_walked);
    arch::SerialWrite("/");
    arch::SerialWriteHex(parsed.num_entries_declared);
    arch::SerialWrite(" rom_bypass=");
    arch::SerialWrite(parsed.rom_bypass_present ? "yes" : "no");
    arch::SerialWrite(" fitc=");
    arch::SerialWriteHex(parsed.fitc_version_packed);
    arch::SerialWrite(" ftpr=");
    arch::SerialWriteHex(parsed.ftpr.size);
    arch::SerialWrite(" oprom=");
    arch::SerialWriteHex(parsed.oprom.size);
    arch::SerialWrite(" oprom_code=");
    arch::SerialWriteHex(parsed.oprom_code.size);
    arch::SerialWrite(" ia_fw=");
    arch::SerialWriteHex(parsed.ia_fw.size);
    if (parsed.cpd_present)
    {
        arch::SerialWrite(" cpd_ver=");
        arch::SerialWriteHex(parsed.cpd_header_version);
        if (parsed.manifest.valid)
        {
            arch::SerialWrite(" man_off=");
            arch::SerialWriteHex(parsed.manifest.image_offset);
            arch::SerialWrite(" fw_ver=");
            arch::SerialWriteHex(parsed.manifest.fw_version.major);
            arch::SerialWrite(".");
            arch::SerialWriteHex(parsed.manifest.fw_version.minor);
        }
    }
    arch::SerialWrite(" unknown=");
    arch::SerialWriteHex(parsed.unknown_entries);
    arch::SerialWrite(" invalid=");
    arch::SerialWriteHex(parsed.invalid_entries);
    arch::SerialWrite(" mfg=");
    arch::SerialWriteHex(parsed.manufacturing_flags);
    arch::SerialWrite("\n");

    if (parsed.manufacturing_flags != 0)
    {
        KLOG_DEBUG_V("drivers/gpu/intel-gsc-fw", "manufacturing_flags set", parsed.manufacturing_flags);
        if (parsed.manufacturing_flags & 0x1u)
            KLOG_DEBUG("drivers/gpu/intel-gsc-fw", "MFTP (manufacturing test partition) present in image");
        if (parsed.manufacturing_flags & 0x2u)
            KLOG_DEBUG("drivers/gpu/intel-gsc-fw", "DLMP (debug-logger manufacturing partition) present in image");

        KLOG_WARN("drivers/gpu/intel-gsc-fw", "GSC image carries manufacturing partition(s) — production load refused");

        ::duetos::security::ImageDescriptor desc{};
        desc.kind = ::duetos::security::ImageKind::KernelThread;
        desc.name = "intel-gsc-fw:manufacturing-partition";
        desc.bytes = nullptr;
        desc.size = 0;

        const bool allowed = ::duetos::security::Gate(desc);
        if (!allowed)
        {
            // A guard deny is a refused firmware load, not a kernel bug:
            // nothing here loads the image, so log and carry on. (This
            // used to KASSERT, which panicked debug boots once the guard
            // booted in Enforce; deep-pass A-S8.)
            KLOG_WARN("drivers/gpu/intel-gsc-fw", "Image-Guard denied GSC manufacturing firmware — image not used");
        }
    }
}

namespace
{

void WriteLe16(u8* buf, u32 off, u16 v)
{
    buf[off] = static_cast<u8>(v & 0xFFu);
    buf[off + 1u] = static_cast<u8>((v >> 8u) & 0xFFu);
}

void WriteLe32(u8* buf, u32 off, u32 v)
{
    buf[off] = static_cast<u8>(v & 0xFFu);
    buf[off + 1u] = static_cast<u8>((v >> 8u) & 0xFFu);
    buf[off + 2u] = static_cast<u8>((v >> 16u) & 0xFFu);
    buf[off + 3u] = static_cast<u8>((v >> 24u) & 0xFFu);
}

void WriteName(u8* buf, u32 off, const char* tag)
{
    for (u32 i = 0; i < kIntelGscPartitionNameBytes; ++i)
        buf[off + i] = static_cast<u8>(tag[i]);
}

u32 BuildSyntheticImage(u8* buf, u32 cap, u32 fitc_packed, bool with_rom_bypass)
{
    for (u32 i = 0; i < cap; ++i)
        buf[i] = 0;

    const u32 hdr_off = with_rom_bypass ? kIntelGscRomBypassBytes : 0;
    if (with_rom_bypass)
    {
        for (u32 i = 0; i < kIntelGscRomBypassBytes; ++i)
            buf[i] = 0xFFu;
    }

    constexpr u32 kEntries = 3;
    WriteLe32(buf, hdr_off + 0, kIntelGscFptMarker);
    WriteLe32(buf, hdr_off + 4, kEntries);
    buf[hdr_off + 8] = 0x20;
    buf[hdr_off + 9] = 0x10;
    buf[hdr_off + 10] = 0x20;
    buf[hdr_off + 11] = 0xAB;
    WriteLe32(buf, hdr_off + 24, fitc_packed);

    const u32 entries_off = hdr_off + kIntelGscFptHeaderBytes;
    const u32 ftpr_off = entries_off + kEntries * kIntelGscFptEntryBytes;
    const u32 ftpr_size = 64;
    const u32 oprom_off = ftpr_off + ftpr_size;
    const u32 oprom_size = 32;
    const u32 unk_off = oprom_off + oprom_size;
    const u32 unk_size = 16;

    auto write_entry = [&](u32 idx, const char* tag, u32 part_off, u32 part_size, u32 flags)
    {
        const u32 e_off = entries_off + idx * kIntelGscFptEntryBytes;
        WriteName(buf, e_off + 0, tag);
        WriteLe32(buf, e_off + 8, part_off);
        WriteLe32(buf, e_off + 12, part_size);
        WriteLe32(buf, e_off + 28, flags);
    };
    write_entry(0, "FTPR", ftpr_off, ftpr_size, 0x1);
    write_entry(1, "OPRO", oprom_off, oprom_size, 0x2);
    write_entry(2, "ZZZZ", unk_off, unk_size, 0x0);

    for (u32 i = 0; i < ftpr_size; ++i)
        buf[ftpr_off + i] = static_cast<u8>(0xA0 | (i & 0xF));
    for (u32 i = 0; i < oprom_size; ++i)
        buf[oprom_off + i] = static_cast<u8>(0xB0 | (i & 0xF));
    for (u32 i = 0; i < unk_size; ++i)
        buf[unk_off + i] = static_cast<u8>(0xC0 | (i & 0xF));

    return unk_off + unk_size;
}

u32 BuildSyntheticCpdWithManifest(u8* buf, u32 cap)
{
    for (u32 i = 0u; i < cap; ++i)
        buf[i] = 0u;

    constexpr u32 kEntries = 2u;
    constexpr u32 kManOff = kIntelGscCpdHeaderBytes + kEntries * kIntelGscCpdEntryBytes; // 20 + 48 = 68
    constexpr u32 kManLen = 128u;
    constexpr u32 kCodeOff = kManOff + kManLen; // 196
    constexpr u32 kCodeLen = 32u;
    constexpr u32 kTotal = kCodeOff + kCodeLen; // 228
    if (cap < kTotal)
        return 0u;

    WriteLe32(buf, 0x00u, kIntelGscCpdMarker);
    WriteLe32(buf, 0x04u, kEntries);
    buf[0x08u] = 2u;                                       // header_version
    buf[0x09u] = 1u;                                       // entry_version
    buf[0x0Au] = static_cast<u8>(kIntelGscCpdHeaderBytes); // 20
    buf[0x0Bu] = 0u;
    WriteName(buf, 0x0Cu, "FTPR");
    WriteLe32(buf, 0x10u, 0x12345678u);

    // Entry 0: "GSC_FW.man"
    const u32 e0 = kIntelGscCpdHeaderBytes;
    const char* man_name = "GSC_FW.man";
    for (u32 i = 0u; man_name[i] != '\0'; ++i)
        buf[e0 + i] = static_cast<u8>(man_name[i]);
    WriteLe32(buf, e0 + 0x0Cu, kManOff);
    WriteLe32(buf, e0 + 0x10u, kManLen);

    // Entry 1: "GSC_FW.bin" (with Huffman flag bit 25 set)
    const u32 e1 = kIntelGscCpdHeaderBytes + kIntelGscCpdEntryBytes;
    const char* bin_name = "GSC_FW.bin";
    for (u32 i = 0u; bin_name[i] != '\0'; ++i)
        buf[e1 + i] = static_cast<u8>(bin_name[i]);
    WriteLe32(buf, e1 + 0x0Cu, kCodeOff | kIntelGscCpdEntryHuffmanFlag);
    WriteLe32(buf, e1 + 0x10u, kCodeLen);

    // `$MN2` manifest at kManOff
    WriteLe32(buf, kManOff + 0x00u, 4u);          // header_type
    WriteLe32(buf, kManOff + 0x04u, 32u);         // header_length_dwords (128 B)
    WriteLe32(buf, kManOff + 0x08u, 0x00020000u); // header_version
    WriteLe32(buf, kManOff + 0x10u, kIntelGscVendorIntel);
    WriteLe32(buf, kManOff + 0x14u, 0x20260415u); // date_bcd
    WriteLe32(buf, kManOff + 0x18u, 32u);         // size_dwords
    WriteLe32(buf, kManOff + 0x1Cu, kIntelGscManifestMagic);
    WriteLe16(buf, kManOff + 0x24u, 102u);  // fw_version.major (BMG/LNL)
    WriteLe16(buf, kManOff + 0x26u, 0u);    // fw_version.minor
    WriteLe16(buf, kManOff + 0x28u, 10u);   // fw_version.hotfix
    WriteLe16(buf, kManOff + 0x2Au, 1878u); // fw_version.build
    WriteLe32(buf, kManOff + 0x2Cu, 5u);    // security_version
    WriteLe16(buf, kManOff + 0x30u, 1u);    // compat.major
    WriteLe16(buf, kManOff + 0x32u, 2u);    // compat.minor

    return kTotal;
}

} // namespace

void IntelGscFwSelfTest()
{
    constexpr u32 kBufBytes = 384;
    static u8 buf[kBufBytes] = {};
    const u32 used = BuildSyntheticImage(buf, kBufBytes, 0x04030201u, /*with_rom_bypass=*/false);
    KASSERT(used <= kBufBytes, "drivers/gpu/intel-gsc-fw", "selftest buffer overflow");

    IntelGscFwParsed parsed{};
    auto r = IntelGscFwParse(buf, used, &parsed);
    KASSERT(r.has_value(), "drivers/gpu/intel-gsc-fw", "selftest parse returned error");
    KASSERT(parsed.valid, "drivers/gpu/intel-gsc-fw", "selftest parsed.valid=false");
    KASSERT(parsed.num_entries_declared == 3u, "drivers/gpu/intel-gsc-fw", "selftest declared count mismatch");
    KASSERT(parsed.num_entries_walked == 3u, "drivers/gpu/intel-gsc-fw", "selftest walked count mismatch");
    KASSERT(parsed.fitc_version_packed == 0x04030201u, "drivers/gpu/intel-gsc-fw", "selftest fitc version mismatch");
    KASSERT(parsed.ftpr.size == 64u && parsed.ftpr.data != nullptr, "drivers/gpu/intel-gsc-fw",
            "selftest FTPR section missing");
    KASSERT(parsed.ftpr.data[0] == 0xA0u, "drivers/gpu/intel-gsc-fw", "selftest FTPR payload mismatch");
    KASSERT(parsed.oprom.size == 32u, "drivers/gpu/intel-gsc-fw", "selftest OPRO size mismatch");
    KASSERT(parsed.oprom.data[0] == 0xB0u, "drivers/gpu/intel-gsc-fw", "selftest OPRO payload mismatch");
    KASSERT(parsed.unknown_entries == 1u, "drivers/gpu/intel-gsc-fw", "selftest unknown count != 1");
    KASSERT(parsed.invalid_entries == 0u, "drivers/gpu/intel-gsc-fw", "selftest invalid count != 0");
    KASSERT(parsed.manufacturing_flags == 0u, "drivers/gpu/intel-gsc-fw", "selftest mfg flags should be 0");
    KASSERT(parsed.entries[0].kind == IntelGscPartitionKind::Ftpr, "drivers/gpu/intel-gsc-fw", "entry[0] kind != FTPR");
    KASSERT(parsed.entries[2].kind == IntelGscPartitionKind::Unknown, "drivers/gpu/intel-gsc-fw",
            "entry[2] kind != Unknown");

    // ROM-bypass-prefixed variant must round-trip identically.
    {
        static u8 b2[kBufBytes] = {};
        const u32 used2 = BuildSyntheticImage(b2, kBufBytes, 0x10203040u, /*with_rom_bypass=*/true);
        IntelGscFwParsed p2{};
        auto r2 = IntelGscFwParse(b2, used2, &p2);
        KASSERT(r2.has_value(), "drivers/gpu/intel-gsc-fw", "selftest rom-bypass parse failed");
        KASSERT(p2.rom_bypass_present, "drivers/gpu/intel-gsc-fw", "selftest rom-bypass flag should be set");
        KASSERT(p2.fitc_version_packed == 0x10203040u, "drivers/gpu/intel-gsc-fw", "selftest rom-bypass fitc mismatch");
        KASSERT(p2.ftpr.size == 64u, "drivers/gpu/intel-gsc-fw", "selftest rom-bypass FTPR size mismatch");
    }

    // Negative case: missing marker.
    {
        u8 bad[kIntelGscFptHeaderBytes + kIntelGscFptEntryBytes] = {};
        WriteLe32(bad, 0, 0xDEADBEEFu);
        IntelGscFwParsed p{};
        auto rr = IntelGscFwParse(bad, static_cast<u32>(sizeof(bad)), &p);
        KASSERT(!rr.has_value() && rr.error() == ::duetos::core::ErrorCode::Corrupt, "drivers/gpu/intel-gsc-fw",
                "selftest bad-marker should return Corrupt");
    }

    // Negative case: header present, num_entries way too large.
    {
        u8 oversize[kIntelGscFptHeaderBytes + kIntelGscFptEntryBytes] = {};
        WriteLe32(oversize, 0, kIntelGscFptMarker);
        WriteLe32(oversize, 4, 0x80000000u);
        IntelGscFwParsed p{};
        auto rr = IntelGscFwParse(oversize, static_cast<u32>(sizeof(oversize)), &p);
        KASSERT(!rr.has_value() && rr.error() == ::duetos::core::ErrorCode::Corrupt, "drivers/gpu/intel-gsc-fw",
                "selftest oversize-num-entries should return Corrupt");
    }

    // Negative case: entry array overflows declared blob size.
    {
        u8 ov[kIntelGscFptHeaderBytes + kIntelGscFptEntryBytes] = {};
        WriteLe32(ov, 0, kIntelGscFptMarker);
        WriteLe32(ov, 4, 4);
        IntelGscFwParsed p{};
        auto rr = IntelGscFwParse(ov, static_cast<u32>(sizeof(ov)), &p);
        KASSERT(!rr.has_value() && rr.error() == ::duetos::core::ErrorCode::Corrupt, "drivers/gpu/intel-gsc-fw",
                "selftest entry-array-overflow should return Corrupt");
    }

    // Negative case: short input.
    {
        u8 small[8] = {};
        IntelGscFwParsed p{};
        auto rr = IntelGscFwParse(small, static_cast<u32>(sizeof(small)), &p);
        KASSERT(!rr.has_value() && rr.error() == ::duetos::core::ErrorCode::InvalidArgument, "drivers/gpu/intel-gsc-fw",
                "selftest short-input should return InvalidArgument");
    }

    // Negative case: bogus entry span.
    {
        constexpr u32 kImg = kIntelGscFptHeaderBytes + kIntelGscFptEntryBytes;
        u8 bogus[kImg] = {};
        WriteLe32(bogus, 0, kIntelGscFptMarker);
        WriteLe32(bogus, 4, 1);
        WriteName(bogus, kIntelGscFptHeaderBytes + 0, "FTPR");
        WriteLe32(bogus, kIntelGscFptHeaderBytes + 8, 0xFFFF0000u);
        WriteLe32(bogus, kIntelGscFptHeaderBytes + 12, 0x10);
        IntelGscFwParsed p{};
        auto rr = IntelGscFwParse(bogus, kImg, &p);
        KASSERT(rr.has_value(), "drivers/gpu/intel-gsc-fw", "selftest bogus-span parse should succeed");
        KASSERT(p.invalid_entries == 1u, "drivers/gpu/intel-gsc-fw", "selftest bogus-span invalid != 1");
        KASSERT(p.ftpr.data == nullptr && p.ftpr.size == 0u, "drivers/gpu/intel-gsc-fw",
                "selftest bogus-span FTPR slot should be empty");
    }

    // Manufacturing-flag detection.
    {
        constexpr u32 kImg = kIntelGscFptHeaderBytes + kIntelGscFptEntryBytes + 16;
        u8 mfg[kImg] = {};
        WriteLe32(mfg, 0, kIntelGscFptMarker);
        WriteLe32(mfg, 4, 1);
        WriteName(mfg, kIntelGscFptHeaderBytes + 0, "MFTP");
        WriteLe32(mfg, kIntelGscFptHeaderBytes + 8, kIntelGscFptHeaderBytes + kIntelGscFptEntryBytes);
        WriteLe32(mfg, kIntelGscFptHeaderBytes + 12, 16);
        IntelGscFwParsed p{};
        auto rr = IntelGscFwParse(mfg, kImg, &p);
        KASSERT(rr.has_value(), "drivers/gpu/intel-gsc-fw", "selftest mfg-detect parse should succeed");
        KASSERT((p.manufacturing_flags & 0x1u) != 0u, "drivers/gpu/intel-gsc-fw",
                "selftest mfg-detect bit 0 should be set");

        // Safe in every guard mode: a deny on the manufacturing-partition
        // path is logged, never fatal. (The old precondition here asserted
        // the guard booted in Advisory, the default deep-pass A-S8 removed.)
        IntelGscFwLog(p);
    }

    // Wave 23: `$CPD` + `$MN2` manifest metadata extraction.
    {
        static u8 cpd_buf[384] = {};
        const u32 cpd_len = BuildSyntheticCpdWithManifest(cpd_buf, static_cast<u32>(sizeof(cpd_buf)));
        KASSERT(cpd_len > 0u, "drivers/gpu/intel-gsc-fw", "selftest cpd build failed");
        IntelGscCpdParsed cpd{};
        auto cr = IntelGscCpdParse(cpd_buf, cpd_len, &cpd);
        KASSERT(cr.has_value() && cpd.valid, "drivers/gpu/intel-gsc-fw", "selftest cpd parse failed");
        KASSERT(cpd.header_version == 2u && cpd.num_entries_walked == 2u, "drivers/gpu/intel-gsc-fw",
                "selftest cpd header mismatch");
        KASSERT(cpd.entries[1].huffman_compressed && cpd.entries[1].offset == 196u, "drivers/gpu/intel-gsc-fw",
                "selftest cpd huffman flag/offset mismatch");
        KASSERT(cpd.manifest.valid && cpd.manifest.fw_version.major == 102u && cpd.manifest.fw_version.build == 1878u,
                "drivers/gpu/intel-gsc-fw", "selftest cpd manifest version mismatch");
    }

    arch::SerialWrite("[intel-gsc-fw] selftest pass\n");
}

} // namespace duetos::drivers::gpu::intel
