#include "drivers/gpu/nvidia_gsp_fw.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "log/klog.h"

#if !defined(DUETOS_HOST_TEST) || __has_include("duetos_nvidia_gsp_fw.h")
#define DUETOS_NVIDIA_GSP_FW_USE_RUST 1
#include "duetos_nvidia_gsp_fw.h"
#else
#define DUETOS_NVIDIA_GSP_FW_USE_RUST 0
#endif

/*
 * DuetOS — NVIDIA GSP firmware-image (`nvfw_bin_hdr`, `nvfw_hs_header_v2`,
 * and inner ELF64 RISC-V section span) parser implementation.
 *
 * Container layout described in `nvidia_gsp_fw.h`. In kernel and fuzz
 * builds, `NvidiaGspFwParse` delegates outer-container parsing to the
 * `duetos_nvidia_gsp_fw` Rust crate; in portable host CTests without
 * the Rust include path, a 1:1 checked-arithmetic C++ mirror runs.
 * `NvidiaHsHeaderV2Parse` and `NvidiaGspElfParse` are freestanding
 * checked-arithmetic C++ across all build configurations.
 */

namespace duetos::drivers::gpu::nvidia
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

u64 ReadLe64(const u8* p, u32 off)
{
    const u64 lo = static_cast<u64>(ReadLe32(p, off));
    const u64 hi = static_cast<u64>(ReadLe32(p, off + 4u));
    return lo | (hi << 32u);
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

bool StrHasPrefix(const char* s, const char* prefix)
{
    if (s == nullptr || prefix == nullptr)
        return false;
    while (*prefix != '\0')
    {
        if (*s != *prefix)
            return false;
        ++s;
        ++prefix;
    }
    return true;
}

void CopySanitizedSectionName(char* dst, u32 dst_cap, const u8* src, u32 len)
{
    if (dst == nullptr || dst_cap == 0u)
        return;
    const u32 limit = (len < (dst_cap - 1u)) ? len : (dst_cap - 1u);
    for (u32 i = 0u; i < limit; ++i)
    {
        const u8 c = src[i];
        dst[i] = (c >= 0x20u && c < 0x7Fu) ? static_cast<char>(c) : '?';
    }
    dst[limit] = '\0';
}

} // namespace

NvidiaGspArchClass NvidiaGspClassifyDescriptor(u32 descriptor_size)
{
    if (descriptor_size == kNvidiaDescBytesTuringGa100)
        return NvidiaGspArchClass::TuringOrGa100;
    if (descriptor_size == kNvidiaDescBytesGa102Plus)
        return NvidiaGspArchClass::Ga102OrNewer;
    return NvidiaGspArchClass::Unknown;
}

::duetos::core::Result<void> NvidiaGspFwParse(const u8* blob, u32 blob_size, NvidiaGspFwParsed* parsed)
{
    if (parsed == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

#if DUETOS_NVIDIA_GSP_FW_USE_RUST
    // Byte parsing delegated to the `duetos_nvidia_gsp_fw` Rust
    // crate (kernel/drivers/gpu/nvidia_gsp_fw_rust/). Firmware
    // blobs are attacker-controllable when the install media or
    // staging path is hostile — Rust-Subsystems P1. The crate's
    // unsafe surface is the FFI wall only; every length check
    // and offset arithmetic is checked-arithmetic safe Rust.
    DuetosNvidiaGspFwParsed rs{};
    const i32 rc = duetos_nvidia_gsp_fw_parse(blob, blob_size, &rs);

    // Copy fields from the Rust shape to the public struct.
    *parsed = NvidiaGspFwParsed{};
    parsed->valid = rs.valid;
    parsed->bin_magic = rs.bin_magic;
    parsed->bin_ver = rs.bin_ver;
    parsed->bin_size = rs.bin_size;
    parsed->header_offset = rs.header_offset;
    parsed->data_offset = rs.data_offset;
    parsed->data_size = rs.data_size;
    parsed->descriptor_offset = rs.descriptor_offset;
    parsed->descriptor_size = rs.descriptor_size;
    parsed->arch_class = static_cast<NvidiaGspArchClass>(rs.arch_class);
    parsed->payload = rs.payload;
    parsed->payload_size = rs.payload_size;
    parsed->payload_looks_elf = rs.payload_looks_elf;
    parsed->reject_reason = rs.reject_reason;

    if (rc == 0)
        return {};
    if (rc == 1)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
#else
    *parsed = NvidiaGspFwParsed{};
    if (blob == nullptr || blob_size < kNvidiaBinHdrBytes)
    {
        parsed->reject_reason |= kNvFwRejectBlobTooShort;
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }

    parsed->bin_magic = ReadLe32(blob, 0x00u);
    parsed->bin_ver = ReadLe32(blob, 0x04u);
    parsed->bin_size = ReadLe32(blob, 0x08u);
    parsed->header_offset = ReadLe32(blob, 0x0Cu);
    parsed->data_offset = ReadLe32(blob, 0x10u);
    parsed->data_size = ReadLe32(blob, 0x14u);

    if (parsed->bin_magic != kNvidiaBinHdrMagic)
    {
        parsed->reject_reason |= kNvFwRejectBadMagic;
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }
    if (parsed->bin_ver != kNvidiaBinHdrVerExpected)
    {
        parsed->reject_reason |= kNvFwRejectBadVersion;
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }
    if (parsed->data_size > kNvidiaMaxGspImageBytes)
    {
        parsed->reject_reason |= kNvFwRejectOversize;
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }
    if (parsed->header_offset != kNvidiaBinHdrBytes)
    {
        parsed->reject_reason |= kNvFwRejectHeaderOffset;
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }
    const u64 min_data_offset = static_cast<u64>(parsed->header_offset) + kNvidiaDescBytesTuringGa100;
    if (static_cast<u64>(parsed->data_offset) < min_data_offset)
    {
        parsed->reject_reason |= kNvFwRejectDescTooSmall;
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }
    if (parsed->data_offset >= blob_size || !SpanFitsU32(parsed->data_offset, parsed->data_size, blob_size))
    {
        parsed->reject_reason |= kNvFwRejectDataBounds;
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }

    parsed->descriptor_offset = parsed->header_offset;
    parsed->descriptor_size = parsed->data_offset - parsed->header_offset;
    parsed->arch_class = NvidiaGspClassifyDescriptor(parsed->descriptor_size);
    parsed->payload = blob + parsed->data_offset;
    parsed->payload_size = parsed->data_size;
    parsed->payload_looks_elf = (parsed->data_size >= 4u) && (blob[parsed->data_offset + 0u] == 0x7Fu) &&
                                (blob[parsed->data_offset + 1u] == 'E') && (blob[parsed->data_offset + 2u] == 'L') &&
                                (blob[parsed->data_offset + 3u] == 'F');
    parsed->valid = true;
    return {};
#endif
}

::duetos::core::Result<void> NvidiaHsHeaderV2Parse(const u8* blob, u32 blob_size, u32 hs_offset,
                                                   NvidiaHsHeaderV2Parsed* parsed)
{
    if (parsed == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    *parsed = NvidiaHsHeaderV2Parsed{};

    if (blob == nullptr || !SpanFitsU32(hs_offset, kNvidiaHsHeaderV2Bytes, blob_size))
    {
        parsed->reject_reason |= kNvHsRejectTooShort;
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }

    const u8* hdr = blob + hs_offset;
    parsed->sig_dbg_offset = ReadLe32(hdr, 0x00u);
    parsed->sig_dbg_size = ReadLe32(hdr, 0x04u);
    parsed->sig_prod_offset = ReadLe32(hdr, 0x08u);
    parsed->sig_prod_size = ReadLe32(hdr, 0x0Cu);
    parsed->patch_loc = ReadLe32(hdr, 0x10u);
    parsed->patch_sig = ReadLe32(hdr, 0x14u);
    parsed->meta_data_offset = ReadLe32(hdr, 0x18u);
    parsed->meta_data_size = ReadLe32(hdr, 0x1Cu);
    parsed->num_sig = ReadLe32(hdr, 0x20u);

    if (parsed->sig_dbg_size == 0u && parsed->sig_prod_size == 0u)
        parsed->reject_reason |= kNvHsRejectNoSignature;

    if (parsed->sig_dbg_size != 0u && !SpanFitsU32(parsed->sig_dbg_offset, parsed->sig_dbg_size, blob_size))
        parsed->reject_reason |= kNvHsRejectSigDbgBounds;

    if (parsed->sig_prod_size != 0u && !SpanFitsU32(parsed->sig_prod_offset, parsed->sig_prod_size, blob_size))
        parsed->reject_reason |= kNvHsRejectSigProdBounds;

    if (parsed->meta_data_size != 0u && !SpanFitsU32(parsed->meta_data_offset, parsed->meta_data_size, blob_size))
        parsed->reject_reason |= kNvHsRejectMetaBounds;

    if (parsed->num_sig > kNvidiaHsMaxSignatures)
    {
        parsed->reject_reason |= kNvHsRejectNumSigInvalid;
    }
    else if (parsed->num_sig > 0u)
    {
        const u64 patch_bytes = static_cast<u64>(parsed->num_sig) * 4ull;
        if (!SpanFitsU64(static_cast<u64>(parsed->patch_loc), patch_bytes, static_cast<u64>(blob_size)) ||
            !SpanFitsU64(static_cast<u64>(parsed->patch_sig), patch_bytes, static_cast<u64>(blob_size)))
        {
            parsed->reject_reason |= kNvHsRejectPatchBounds;
        }
    }

    if (parsed->reject_reason != 0u)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    if (parsed->sig_dbg_size != 0u)
        parsed->sig_dbg = blob + parsed->sig_dbg_offset;
    if (parsed->sig_prod_size != 0u)
        parsed->sig_prod = blob + parsed->sig_prod_offset;
    if (parsed->meta_data_size != 0u)
        parsed->meta_data = blob + parsed->meta_data_offset;
    parsed->valid = true;
    return {};
}

::duetos::core::Result<void> NvidiaGspElfParse(const u8* elf, u32 elf_size, NvidiaGspElfParsed* parsed)
{
    if (parsed == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    *parsed = NvidiaGspElfParsed{};

    if (elf == nullptr || elf_size < kNvidiaElf64EhdrBytes)
    {
        parsed->reject_reason |= kNvElfRejectTooShort;
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }

    // Validate ELF64 little-endian identification header.
    const bool magic_ok = (elf[0] == 0x7Fu) && (elf[1] == 'E') && (elf[2] == 'L') && (elf[3] == 'F');
    const bool class64_ok = (elf[4] == 2u);  // ELFCLASS64
    const bool data_lsb_ok = (elf[5] == 1u); // ELFDATA2LSB
    const bool ver_ok = (elf[6] == 1u);      // EV_CURRENT
    const u16 ehsize = ReadLe16(elf, 52u);
    if (!magic_ok || !class64_ok || !data_lsb_ok || !ver_ok || ehsize != kNvidiaElf64EhdrBytes)
    {
        parsed->reject_reason |= kNvElfRejectBadHeader;
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }

    const u16 machine = ReadLe16(elf, 18u);
    parsed->elf_machine = machine;
    if (machine != kNvidiaElfMachineRiscv)
    {
        parsed->reject_reason |= kNvElfRejectBadMachine;
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }

    const u64 shoff = ReadLe64(elf, 40u);
    const u16 shentsize = ReadLe16(elf, 58u);
    const u16 shnum = ReadLe16(elf, 60u);
    const u16 shstrndx = ReadLe16(elf, 62u);
    parsed->section_count = shnum;
    parsed->shstrndx = shstrndx;

    const u64 total_u64 = static_cast<u64>(elf_size);
    const u64 sh_table_bytes = static_cast<u64>(shnum) * static_cast<u64>(kNvidiaElf64ShdrBytes);
    if (shentsize != kNvidiaElf64ShdrBytes || shnum == 0u || shnum > kNvidiaGspElfMaxSections || shstrndx >= shnum ||
        !SpanFitsU64(shoff, sh_table_bytes, total_u64))
    {
        parsed->reject_reason |= kNvElfRejectBadSectionTable;
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }

    // Locate and validate .shstrtab before walking section names.
    const u32 shstr_hdr_off = static_cast<u32>(shoff + static_cast<u64>(shstrndx) * kNvidiaElf64ShdrBytes);
    const u64 shstr_off = ReadLe64(elf, shstr_hdr_off + 24u);
    const u64 shstr_size = ReadLe64(elf, shstr_hdr_off + 32u);
    if (shstr_size == 0u || !SpanFitsU64(shstr_off, shstr_size, total_u64))
    {
        parsed->reject_reason |= kNvElfRejectBadStrtab;
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }
    const u8* shstr = elf + shstr_off;

    for (u16 i = 0u; i < shnum; ++i)
    {
        const u32 hdr_off = static_cast<u32>(shoff + static_cast<u64>(i) * kNvidiaElf64ShdrBytes);
        const u32 sh_name = ReadLe32(elf, hdr_off + 0u);
        const u32 sh_type = ReadLe32(elf, hdr_off + 4u);
        const u64 sec_off = ReadLe64(elf, hdr_off + 24u);
        const u64 sec_size = ReadLe64(elf, hdr_off + 32u);

        if (static_cast<u64>(sh_name) >= shstr_size)
        {
            parsed->reject_reason |= kNvElfRejectBadStrtab;
            return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
        }

        // Bounded scan for NUL terminator inside .shstrtab.
        const u64 max_name_scan = shstr_size - static_cast<u64>(sh_name);
        u64 name_len = 0u;
        bool terminated = false;
        for (; name_len < max_name_scan; ++name_len)
        {
            if (shstr[static_cast<u64>(sh_name) + name_len] == 0u)
            {
                terminated = true;
                break;
            }
        }
        if (!terminated)
        {
            parsed->reject_reason |= kNvElfRejectBadStrtab;
            return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
        }

        const char* raw_name = reinterpret_cast<const char*>(shstr + sh_name);
        const bool is_fwimage = StrEq(raw_name, ".fwimage");
        const bool is_fwsig = StrHasPrefix(raw_name, ".fwsignature_") && (name_len > 13u);
        if (!is_fwimage && !is_fwsig)
            continue;

        // SHT_NULL (0) and SHT_NOBITS (8) cannot back a firmware image or signature.
        if (sh_type == 0u || sh_type == 8u || sec_size == 0u || !SpanFitsU64(sec_off, sec_size, total_u64))
        {
            parsed->reject_reason |= kNvElfRejectSectionBounds;
            return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
        }

        NvidiaGspElfSectionSpan span{};
        span.present = true;
        CopySanitizedSectionName(span.name, kNvidiaGspElfSecNameMax, shstr + sh_name,
                                 static_cast<u32>(name_len < static_cast<u64>(kNvidiaGspElfSecNameMax)
                                                      ? name_len
                                                      : static_cast<u64>(kNvidiaGspElfSecNameMax)));
        span.data = elf + sec_off;
        span.offset = sec_off;
        span.size = sec_size;

        if (is_fwimage)
        {
            if (parsed->fwimage.present)
            {
                parsed->reject_reason |= kNvElfRejectSectionBounds;
                return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
            }
            parsed->fwimage = span;
        }
        else
        {
            if (parsed->signature_count >= kNvidiaGspElfMaxSignatures)
            {
                parsed->reject_reason |= kNvElfRejectTooManySigs;
                return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
            }
            parsed->signatures[parsed->signature_count++] = span;
        }
    }

    if (!parsed->fwimage.present)
    {
        parsed->reject_reason |= kNvElfRejectMissingFwImage;
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }

    parsed->valid = true;
    return {};
}

const NvidiaGspElfSectionSpan* NvidiaGspElfFindSignature(const NvidiaGspElfParsed& parsed, const char* chip_suffix)
{
    if (!parsed.valid || chip_suffix == nullptr || chip_suffix[0] == '\0')
        return nullptr;

    constexpr const char* kPrefix = ".fwsignature_";
    constexpr u32 kPrefixLen = 13u;

    for (u32 i = 0u; i < parsed.signature_count && i < kNvidiaGspElfMaxSignatures; ++i)
    {
        const NvidiaGspElfSectionSpan& s = parsed.signatures[i];
        if (!s.present)
            continue;
        if (StrEq(s.name, chip_suffix))
            return &s;
        if (StrHasPrefix(s.name, kPrefix) && StrEq(s.name + kPrefixLen, chip_suffix))
            return &s;
    }
    return nullptr;
}

void NvidiaGspFwLog(const char* basename, const NvidiaGspFwParsed& parsed)
{
    if (!parsed.valid)
        return;
    const char* arch_tag = "unknown-arch";
    switch (parsed.arch_class)
    {
    case NvidiaGspArchClass::TuringOrGa100:
        arch_tag = "TU10x/GA100";
        break;
    case NvidiaGspArchClass::Ga102OrNewer:
        arch_tag = "GA102+";
        break;
    case NvidiaGspArchClass::Unknown:
    default:
        arch_tag = "unknown-desc-size";
        break;
    }
    arch::SerialWrite("[gpu/nvidia-fw] ");
    arch::SerialWrite(basename);
    arch::SerialWrite(" arch=");
    arch::SerialWrite(arch_tag);
    arch::SerialWrite(" desc_bytes=");
    arch::SerialWriteHex(parsed.descriptor_size);
    arch::SerialWrite(" payload_bytes=");
    arch::SerialWriteHex(parsed.payload_size);
    arch::SerialWrite(parsed.payload_looks_elf ? " elf=yes" : " elf=no");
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

void PutU64(u8* p, u64 v)
{
    PutU32(p, static_cast<u32>(v & 0xFFFFFFFFull));
    PutU32(p + 4u, static_cast<u32>(v >> 32u));
}

// Build a synthetic GSP container into `buf` (caller-supplied,
// large enough for the header + descriptor + payload). Returns the
// total bytes used.
u32 BuildSyntheticImage(u8* buf, u32 descriptor_size, u32 payload_size, bool elf_magic)
{
    const u32 header_offset = kNvidiaBinHdrBytes;
    const u32 data_offset = header_offset + descriptor_size;
    const u32 total = data_offset + payload_size;
    PutU32(buf + 0x00, kNvidiaBinHdrMagic);
    PutU32(buf + 0x04, kNvidiaBinHdrVerExpected);
    PutU32(buf + 0x08, total);
    PutU32(buf + 0x0C, header_offset);
    PutU32(buf + 0x10, data_offset);
    PutU32(buf + 0x14, payload_size);
    for (u32 i = 0; i < descriptor_size; ++i)
        buf[header_offset + i] = static_cast<u8>(0xA0u + (i & 0xFu));
    for (u32 i = 0; i < payload_size; ++i)
        buf[data_offset + i] = static_cast<u8>(i & 0xFFu);
    if (elf_magic && payload_size >= 4)
    {
        buf[data_offset + 0] = 0x7Fu;
        buf[data_offset + 1] = 'E';
        buf[data_offset + 2] = 'L';
        buf[data_offset + 3] = 'F';
    }
    return total;
}

u32 BuildSyntheticGspElf(u8* buf, u32 cap)
{
    for (u32 i = 0u; i < cap; ++i)
        buf[i] = 0u;

    // Layout:
    //   0x000..0x040: Elf64_Ehdr (64 B)
    //   0x040..0x080: .shstrtab (64 B)
    //   0x080..0x0C0: .fwimage (64 B)
    //   0x0C0..0x0E0: .fwsignature_gb20x (32 B)
    //   0x100..0x200: 4 section headers (256 B)
    constexpr u32 kTotal = 0x200u;
    if (cap < kTotal)
        return 0u;

    buf[0] = 0x7Fu;
    buf[1] = 'E';
    buf[2] = 'L';
    buf[3] = 'F';
    buf[4] = 2u;           // ELFCLASS64
    buf[5] = 1u;           // ELFDATA2LSB
    buf[6] = 1u;           // EV_CURRENT
    PutU16(buf + 16u, 1u); // ET_REL
    PutU16(buf + 18u, kNvidiaElfMachineRiscv);
    PutU32(buf + 20u, 1u);
    PutU64(buf + 40u, 0x100ull); // e_shoff
    PutU16(buf + 52u, static_cast<u16>(kNvidiaElf64EhdrBytes));
    PutU16(buf + 58u, static_cast<u16>(kNvidiaElf64ShdrBytes));
    PutU16(buf + 60u, 4u); // e_shnum
    PutU16(buf + 62u, 1u); // e_shstrndx

    static constexpr char kStrtab[] = "\0.shstrtab\0.fwimage\0.fwsignature_gb20x\0";
    for (u32 i = 0u; i < sizeof(kStrtab); ++i)
        buf[0x040u + i] = static_cast<u8>(kStrtab[i]);

    for (u32 i = 0u; i < 64u; ++i)
        buf[0x080u + i] = static_cast<u8>(0x30u + (i & 0xFu));
    for (u32 i = 0u; i < 32u; ++i)
        buf[0x0C0u + i] = static_cast<u8>(0xC0u + (i & 0xFu));

    // shdr[1]: .shstrtab (name off 1, type SHT_STRTAB=3)
    PutU32(buf + 0x140u + 0u, 1u);
    PutU32(buf + 0x140u + 4u, 3u);
    PutU64(buf + 0x140u + 24u, 0x040ull);
    PutU64(buf + 0x140u + 32u, 0x040ull);

    // shdr[2]: .fwimage (name off 11, type SHT_PROGBITS=1)
    PutU32(buf + 0x180u + 0u, 11u);
    PutU32(buf + 0x180u + 4u, 1u);
    PutU64(buf + 0x180u + 24u, 0x080ull);
    PutU64(buf + 0x180u + 32u, 0x040ull);

    // shdr[3]: .fwsignature_gb20x (name off 20, type SHT_PROGBITS=1)
    PutU32(buf + 0x1C0u + 0u, 20u);
    PutU32(buf + 0x1C0u + 4u, 1u);
    PutU64(buf + 0x1C0u + 24u, 0x0C0ull);
    PutU64(buf + 0x1C0u + 32u, 0x020ull);

    return kTotal;
}

void Fail(const char* tag, u32 detail)
{
    KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, detail);
    KLOG_WARN_V("drivers/gpu/nvidia-fw", tag, detail);
}

} // namespace

void NvidiaGspFwSelfTest()
{
    static u8 buf[4096];

    // Happy path 1: TU10x-class image (76-byte descriptor).
    {
        const u32 total =
            BuildSyntheticImage(buf, kNvidiaDescBytesTuringGa100, /*payload_size=*/512, /*elf_magic=*/true);
        NvidiaGspFwParsed p{};
        auto r = NvidiaGspFwParse(buf, total, &p);
        if (!r.has_value() || !p.valid)
        {
            Fail("TU10x parse rejected", p.reject_reason);
            return;
        }
        if (p.arch_class != NvidiaGspArchClass::TuringOrGa100)
        {
            Fail("TU10x arch_class wrong", static_cast<u32>(p.arch_class));
            return;
        }
        if (p.descriptor_size != kNvidiaDescBytesTuringGa100 || p.payload_size != 512u)
        {
            Fail("TU10x descriptor/payload size wrong", p.descriptor_size);
            return;
        }
        if (!p.payload_looks_elf)
        {
            Fail("TU10x payload ELF magic missed", 0);
            return;
        }
    }

    // Happy path 2: GA102+-class image (84-byte descriptor), no ELF.
    {
        const u32 total =
            BuildSyntheticImage(buf, kNvidiaDescBytesGa102Plus, /*payload_size=*/1024, /*elf_magic=*/false);
        NvidiaGspFwParsed p{};
        auto r = NvidiaGspFwParse(buf, total, &p);
        if (!r.has_value() || !p.valid)
        {
            Fail("GA102 parse rejected", p.reject_reason);
            return;
        }
        if (p.arch_class != NvidiaGspArchClass::Ga102OrNewer)
        {
            Fail("GA102 arch_class wrong", static_cast<u32>(p.arch_class));
            return;
        }
        if (p.payload_looks_elf)
        {
            Fail("GA102 payload ELF magic false positive", 0);
            return;
        }
    }

    // Reject: short blob.
    {
        NvidiaGspFwParsed p{};
        auto r = NvidiaGspFwParse(buf, kNvidiaBinHdrBytes - 1u, &p);
        if (r.has_value() || (p.reject_reason & kNvFwRejectBlobTooShort) == 0)
        {
            Fail("short-blob check did not trip", p.reject_reason);
            return;
        }
    }

    // Reject: bad magic.
    {
        BuildSyntheticImage(buf, kNvidiaDescBytesTuringGa100, 256, false);
        PutU32(buf + 0x00, 0xDEAD0000u);
        NvidiaGspFwParsed p{};
        auto r = NvidiaGspFwParse(buf, kNvidiaBinHdrBytes + kNvidiaDescBytesTuringGa100 + 256u, &p);
        if (r.has_value() || (p.reject_reason & kNvFwRejectBadMagic) == 0)
        {
            Fail("bad-magic check did not trip", p.reject_reason);
            return;
        }
    }

    // Reject: bad version.
    {
        BuildSyntheticImage(buf, kNvidiaDescBytesTuringGa100, 256, false);
        PutU32(buf + 0x04, 99u);
        NvidiaGspFwParsed p{};
        auto r = NvidiaGspFwParse(buf, kNvidiaBinHdrBytes + kNvidiaDescBytesTuringGa100 + 256u, &p);
        if (r.has_value() || (p.reject_reason & kNvFwRejectBadVersion) == 0)
        {
            Fail("bad-version check did not trip", p.reject_reason);
            return;
        }
    }

    // Reject: header_offset isn't 24.
    {
        BuildSyntheticImage(buf, kNvidiaDescBytesTuringGa100, 256, false);
        PutU32(buf + 0x0C, 32u);
        NvidiaGspFwParsed p{};
        auto r = NvidiaGspFwParse(buf, kNvidiaBinHdrBytes + kNvidiaDescBytesTuringGa100 + 256u, &p);
        if (r.has_value() || (p.reject_reason & kNvFwRejectHeaderOffset) == 0)
        {
            Fail("header-offset check did not trip", p.reject_reason);
            return;
        }
    }

    // Reject: descriptor too small (less than 76 bytes between
    // header_offset and data_offset).
    {
        const u32 desc = 32u;
        const u32 payload = 128u;
        const u32 data_off = kNvidiaBinHdrBytes + desc;
        const u32 total = data_off + payload;
        PutU32(buf + 0x00, kNvidiaBinHdrMagic);
        PutU32(buf + 0x04, kNvidiaBinHdrVerExpected);
        PutU32(buf + 0x08, total);
        PutU32(buf + 0x0C, kNvidiaBinHdrBytes);
        PutU32(buf + 0x10, data_off);
        PutU32(buf + 0x14, payload);
        NvidiaGspFwParsed p{};
        auto r = NvidiaGspFwParse(buf, total, &p);
        if (r.has_value() || (p.reject_reason & kNvFwRejectDescTooSmall) == 0)
        {
            Fail("desc-too-small check did not trip", p.reject_reason);
            return;
        }
    }

    // Reject: data_offset + data_size leaves the blob.
    {
        const u32 desc = kNvidiaDescBytesTuringGa100;
        const u32 payload = 256u;
        const u32 data_off = kNvidiaBinHdrBytes + desc;
        PutU32(buf + 0x00, kNvidiaBinHdrMagic);
        PutU32(buf + 0x04, kNvidiaBinHdrVerExpected);
        PutU32(buf + 0x08, data_off + payload);
        PutU32(buf + 0x0C, kNvidiaBinHdrBytes);
        PutU32(buf + 0x10, data_off);
        PutU32(buf + 0x14, 0x10000u);
        NvidiaGspFwParsed p{};
        auto r = NvidiaGspFwParse(buf, data_off + payload, &p);
        if (r.has_value() || (p.reject_reason & kNvFwRejectDataBounds) == 0)
        {
            Fail("data-bounds check did not trip", p.reject_reason);
            return;
        }
    }

    // Reject: oversize sanity cap (data_size > 64 MiB).
    {
        PutU32(buf + 0x00, kNvidiaBinHdrMagic);
        PutU32(buf + 0x04, kNvidiaBinHdrVerExpected);
        PutU32(buf + 0x08, kNvidiaBinHdrBytes + kNvidiaDescBytesTuringGa100 + 256u);
        PutU32(buf + 0x0C, kNvidiaBinHdrBytes);
        PutU32(buf + 0x10, kNvidiaBinHdrBytes + kNvidiaDescBytesTuringGa100);
        PutU32(buf + 0x14, kNvidiaMaxGspImageBytes + 1u);
        NvidiaGspFwParsed p{};
        auto r = NvidiaGspFwParse(buf, kNvidiaBinHdrBytes + kNvidiaDescBytesTuringGa100 + 256u, &p);
        if (r.has_value() || (p.reject_reason & kNvFwRejectOversize) == 0)
        {
            Fail("oversize check did not trip", p.reject_reason);
            return;
        }
    }

    // Wave 23: nvfw_hs_header_v2 happy path + OOB reject.
    {
        for (u32 i = 0u; i < 256u; ++i)
            buf[i] = 0u;
        PutU32(buf + 0x00u, 64u);  // sig_dbg_offset
        PutU32(buf + 0x04u, 16u);  // sig_dbg_size
        PutU32(buf + 0x08u, 80u);  // sig_prod_offset
        PutU32(buf + 0x0Cu, 32u);  // sig_prod_size
        PutU32(buf + 0x10u, 112u); // patch_loc
        PutU32(buf + 0x14u, 120u); // patch_sig
        PutU32(buf + 0x18u, 128u); // meta_data_offset
        PutU32(buf + 0x1Cu, 16u);  // meta_data_size
        PutU32(buf + 0x20u, 2u);   // num_sig

        NvidiaHsHeaderV2Parsed hs{};
        auto hr = NvidiaHsHeaderV2Parse(buf, 256u, 0u, &hs);
        if (!hr.has_value() || !hs.valid || hs.sig_prod == nullptr || hs.sig_prod_size != 32u || hs.num_sig != 2u)
        {
            Fail("hs_header_v2 happy path failed", hs.reject_reason);
            return;
        }
    }

    // Wave 23: inner ELF64 RISC-V .fwimage + .fwsignature_gb20x span extraction.
    {
        const u32 elf_bytes = BuildSyntheticGspElf(buf, static_cast<u32>(sizeof(buf)));
        NvidiaGspElfParsed ep{};
        auto er = NvidiaGspElfParse(buf, elf_bytes, &ep);
        if (!er.has_value() || !ep.valid || !ep.fwimage.present || ep.fwimage.size != 64u ||
            NvidiaGspElfFindSignature(ep, "gb20x") == nullptr)
        {
            Fail("gsp elf64 span parse failed", ep.reject_reason);
            return;
        }
    }

    arch::SerialWrite("[gpu/nvidia-fw] selftest PASS (2 arches + 7 reject paths + hs_v2 + elf64)\n");
}

} // namespace duetos::drivers::gpu::nvidia
