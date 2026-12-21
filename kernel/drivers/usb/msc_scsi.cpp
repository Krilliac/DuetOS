#include "drivers/usb/msc_scsi.h"

#include "core/boot_safety_policy.h"

#if !defined(DUETOS_HOST_TEST)
#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "log/klog.h"
#include "msc_scsi_rust.h"
#endif

namespace duetos::drivers::usb::msc
{

namespace
{

void ByteZero(void* dst, u64 n)
{
    auto* d = static_cast<volatile u8*>(dst);
    for (u64 i = 0; i < n; ++i)
        d[i] = 0;
}

void WriteLeU32(u8* dst, u32 v)
{
    dst[0] = u8(v);
    dst[1] = u8(v >> 8);
    dst[2] = u8(v >> 16);
    dst[3] = u8(v >> 24);
}

// SCSI CDBs store multi-byte fields BIG-endian, not little — the
// opposite convention from the CBW header. Keep them in separate
// helpers so the distinction is obvious at call sites.
void WriteBeU16(u8* dst, u16 v)
{
    dst[0] = u8(v >> 8);
    dst[1] = u8(v);
}
void WriteBeU32(u8* dst, u32 v)
{
    dst[0] = u8(v >> 24);
    dst[1] = u8(v >> 16);
    dst[2] = u8(v >> 8);
    dst[3] = u8(v);
}

void WriteBeU64(u8* dst, u64 v)
{
    dst[0] = static_cast<u8>((v >> 56u) & 0xFFu);
    dst[1] = static_cast<u8>((v >> 48u) & 0xFFu);
    dst[2] = static_cast<u8>((v >> 40u) & 0xFFu);
    dst[3] = static_cast<u8>((v >> 32u) & 0xFFu);
    dst[4] = static_cast<u8>((v >> 24u) & 0xFFu);
    dst[5] = static_cast<u8>((v >> 16u) & 0xFFu);
    dst[6] = static_cast<u8>((v >> 8u) & 0xFFu);
    dst[7] = static_cast<u8>(v & 0xFFu);
}

u16 ReadLeU16(const u8* p)
{
    return static_cast<u16>(static_cast<u16>(p[0]) | (static_cast<u16>(p[1]) << 8u));
}
u32 ReadLeU32(const u8* p)
{
    return u32(p[0]) | (u32(p[1]) << 8) | (u32(p[2]) << 16) | (u32(p[3]) << 24);
}
u32 ReadBeU32(const u8* p)
{
    return u32(p[3]) | (u32(p[2]) << 8) | (u32(p[1]) << 16) | (u32(p[0]) << 24);
}
u16 ReadBeU16(const u8* p)
{
    return static_cast<u16>((static_cast<u16>(p[0]) << 8u) | static_cast<u16>(p[1]));
}
u64 ReadBeU64(const u8* p)
{
    return (static_cast<u64>(ReadBeU32(p)) << 32u) | static_cast<u64>(ReadBeU32(p + 4u));
}

#if defined(DUETOS_HOST_TEST)
void TrimCopyAscii(const u8* src, usize src_len, char* dst, usize dst_cap)
{
    if (dst_cap == 0u)
    {
        return;
    }
    usize end = src_len;
    while (end > 0u && (src[end - 1u] == ' ' || src[end - 1u] == 0u))
    {
        --end;
    }
    const usize copy_len = (end < (dst_cap - 1u)) ? end : (dst_cap - 1u);
    for (usize i = 0u; i < copy_len; ++i)
    {
        dst[i] = static_cast<char>(src[i]);
    }
    dst[copy_len] = '\0';
}
#endif

// Fill the CBW header bytes 0..14; caller fills bytes 15..30 with
// the CDB.
void CbwHeader(u8* out, u32 tag, u32 data_len, u8 flags, u8 lun, u8 cb_length)
{
    ByteZero(out, kCbwSize);
    WriteLeU32(out + 0, kCbwSignature);
    WriteLeU32(out + 4, tag);
    WriteLeU32(out + 8, data_len);
    out[12] = flags;
    out[13] = lun & 0x0F;
    out[14] = cb_length & 0x1F;
}

} // namespace

bool MscBuildCbwTestUnitReady(u8* out, u32 out_size, u32 tag, u8 lun)
{
    if (out == nullptr || out_size < kCbwSize)
        return false;
    CbwHeader(out, tag, /*data_len=*/0, /*flags=*/kCbwFlagIn, lun, /*cb_length=*/6);
    out[15] = kScsiTestUnitReady;
    // TUR 6-byte CDB: opcode, LUN (legacy, 0), 0, 0, 0, control.
    // All remaining bytes already zero from CbwHeader.
    return true;
}

bool MscBuildCbwInquiry(u8* out, u32 out_size, u32 tag, u8 lun, u8 alloc_len)
{
    if (out == nullptr || out_size < kCbwSize)
        return false;
    CbwHeader(out, tag, /*data_len=*/alloc_len, kCbwFlagIn, lun, /*cb_length=*/6);
    // INQUIRY 6-byte CDB:
    //   0: opcode 0x12
    //   1: EVPD (bit 0), reserved
    //   2: page code (0 for standard inquiry)
    //   3: reserved (upper), allocation length high (only for CDB16)
    //   4: allocation length
    //   5: control
    out[15] = kScsiInquiry;
    out[16] = 0;
    out[17] = 0;
    out[18] = 0;
    out[19] = alloc_len;
    out[20] = 0;
    return true;
}

bool MscBuildCbwReadCapacity10(u8* out, u32 out_size, u32 tag, u8 lun)
{
    if (out == nullptr || out_size < kCbwSize)
        return false;
    CbwHeader(out, tag, /*data_len=*/8, kCbwFlagIn, lun, /*cb_length=*/10);
    // READ CAPACITY(10) 10-byte CDB:
    //   0: opcode 0x25
    //   1..8: zero (LBA ignored when PMI=0)
    //   9: control
    out[15] = kScsiReadCapacity10;
    return true;
}

bool MscBuildCbwRead10(u8* out, u32 out_size, u32 tag, u8 lun, u32 lba, u16 num_blocks, u32 block_size)
{
    if (out == nullptr || out_size < kCbwSize)
        return false;
    if (num_blocks == 0)
        return false;
    const u64 data_len_u64 = u64(num_blocks) * u64(block_size);
    if (data_len_u64 > 0xFFFFFFFFu)
        return false;
    CbwHeader(out, tag, /*data_len=*/u32(data_len_u64), kCbwFlagIn, lun, /*cb_length=*/10);
    // READ(10) 10-byte CDB:
    //   0: opcode 0x28
    //   1: RDPROTECT/DPO/FUA/RARC/Obsolete/Obsolete (all zero for v0)
    //   2..5: BE u32 LBA
    //   6: group number (0)
    //   7..8: BE u16 transfer length (num_blocks)
    //   9: control
    out[15] = kScsiRead10;
    out[16] = 0;
    WriteBeU32(out + 17, lba);
    out[21] = 0;
    WriteBeU16(out + 22, num_blocks);
    out[24] = 0;
    return true;
}

bool MscBuildCbwRead12(u8* out, u32 out_size, u32 tag, u8 lun, u32 lba, u32 num_blocks, u32 block_size)
{
    if (out == nullptr || out_size < kCbwSize)
        return false;
    if (num_blocks == 0 || block_size == 0)
        return false;
    const u64 data_len_u64 = u64(num_blocks) * u64(block_size);
    if (data_len_u64 > 0xFFFFFFFFu)
        return false;
    CbwHeader(out, tag, /*data_len=*/u32(data_len_u64), kCbwFlagIn, lun, /*cb_length=*/12);
    // READ(12) 12-byte CDB:
    //   0:    opcode 0xA8
    //   1:    RDPROTECT/DPO/FUA/RARC (zero v0)
    //   2..5: BE u32 LBA
    //   6..9: BE u32 transfer length (num_blocks)
    //   10:   group number / streaming
    //   11:   control
    out[15] = kScsiRead12;
    out[16] = 0;
    WriteBeU32(out + 17, lba);
    WriteBeU32(out + 21, num_blocks);
    out[25] = 0;
    out[26] = 0;
    return true;
}

bool MscBuildCbwRead16(u8* out, u32 out_size, u32 tag, u8 lun, u64 lba, u32 num_blocks, u32 block_size)
{
    if (out == nullptr || out_size < kCbwSize)
        return false;
    if (num_blocks == 0u || block_size == 0u)
        return false;
    const u64 data_len_u64 = static_cast<u64>(num_blocks) * static_cast<u64>(block_size);
    if (data_len_u64 > 0xFFFFFFFFULL)
        return false;
    CbwHeader(out, tag, static_cast<u32>(data_len_u64), kCbwFlagIn, lun, /*cb_length=*/16u);
    // READ(16) 16-byte CDB (SBC-3 §5.18):
    //   0:     opcode 0x88
    //   1:     RDPROTECT/DPO/FUA/RARC (0)
    //   2..9:  BE u64 LBA
    //   10..13: BE u32 transfer length (num_blocks)
    //   14:    group number (0)
    //   15:    control (0)
    out[15] = kScsiRead16;
    out[16] = 0u;
    WriteBeU64(out + 17u, lba);
    WriteBeU32(out + 25u, num_blocks);
    out[29] = 0u;
    out[30] = 0u;
    return true;
}

bool MscBuildCbwWrite16(u8* out, u32 out_size, u32 tag, u8 lun, u64 lba, u32 num_blocks, u32 block_size)
{
    if (out == nullptr || out_size < kCbwSize)
        return false;
    if (num_blocks == 0u || block_size == 0u)
        return false;
    const u64 data_len_u64 = static_cast<u64>(num_blocks) * static_cast<u64>(block_size);
    if (data_len_u64 > 0xFFFFFFFFULL)
        return false;
    CbwHeader(out, tag, static_cast<u32>(data_len_u64), kCbwFlagOut, lun, /*cb_length=*/16u);
    // WRITE(16) 16-byte CDB (SBC-3 §5.34):
    //   0:     opcode 0x8A
    //   1:     WRPROTECT/DPO/FUA (0)
    //   2..9:  BE u64 LBA
    //   10..13: BE u32 transfer length (num_blocks)
    //   14:    group number (0)
    //   15:    control (0)
    out[15] = kScsiWrite16;
    out[16] = 0u;
    WriteBeU64(out + 17u, lba);
    WriteBeU32(out + 25u, num_blocks);
    out[29] = 0u;
    out[30] = 0u;
    return true;
}

bool MscBuildCbwWrite10(u8* out, u32 out_size, u32 tag, u8 lun, u32 lba, u16 num_blocks, u32 block_size)
{
    if (out == nullptr || out_size < kCbwSize || num_blocks == 0u || block_size == 0u)
        return false;
    if (::duetos::core::BootNoDiskWrite())
        return false;
    const u64 data_len_u64 = static_cast<u64>(num_blocks) * static_cast<u64>(block_size);
    if (data_len_u64 > 0xFFFFFFFFULL)
        return false;
    CbwHeader(out, tag, static_cast<u32>(data_len_u64), kCbwFlagOut, lun, /*cb_length=*/10u);
    // WRITE(10) 10-byte CDB (SBC-3 §5.31), mirrors READ(10):
    //   0:    opcode 0x2A
    //   1:    WRPROTECT/DPO/FUA (0)
    //   2..5: BE u32 LBA
    //   6:    group number (0)
    //   7..8: BE u16 transfer length (num_blocks)
    //   9:    control (0)
    out[15] = kScsiWrite10;
    out[16] = 0u;
    WriteBeU32(out + 17, lba);
    out[21] = 0u;
    WriteBeU16(out + 22, num_blocks);
    out[24] = 0u;
    return true;
}

bool MscBuildCbwReadCapacity16(u8* out, u32 out_size, u32 tag, u8 lun, u32 alloc_len)
{
    if (out == nullptr || out_size < kCbwSize || alloc_len < 12u)
        return false;
    CbwHeader(out, tag, alloc_len, kCbwFlagIn, lun, /*cb_length=*/16u);
    // READ CAPACITY(16) 16-byte CDB (SBC-3 §5.16):
    //   0:     opcode 0x9E (SERVICE ACTION IN(16))
    //   1:     service action 0x10 (bits 4:0)
    //   2..9:  LBA (0 when PMI=0)
    //   10..13: BE u32 allocation length
    //   14:    PMI (0)
    //   15:    control (0)
    out[15] = kScsiServiceActionIn16;
    out[16] = kSaiReadCapacity16;
    WriteBeU32(out + 25u, alloc_len);
    return true;
}

bool MscBuildCbwRequestSense(u8* out, u32 out_size, u32 tag, u8 lun, u8 alloc_len, bool descriptor_format)
{
    if (out == nullptr || out_size < kCbwSize || alloc_len < 8u)
        return false;
    CbwHeader(out, tag, static_cast<u32>(alloc_len), kCbwFlagIn, lun, /*cb_length=*/6u);
    // REQUEST SENSE 6-byte CDB (SPC-4 §6.39):
    //   0: opcode 0x03
    //   1: bit 0 = DESC (0 = fixed format, 1 = descriptor format)
    //   2..3: reserved
    //   4: allocation length
    //   5: control
    out[15] = kScsiRequestSense;
    out[16] = descriptor_format ? 0x01u : 0x00u;
    out[19] = alloc_len;
    return true;
}

bool MscBuildCbwGetConfiguration(u8* out, u32 out_size, u32 tag, u8 lun, u8 request_type, u16 feature_code,
                                 u16 alloc_len)
{
    if (out == nullptr || out_size < kCbwSize)
        return false;
    if (request_type > kGetCfgRtOne)
        return false;
    CbwHeader(out, tag, /*data_len=*/alloc_len, kCbwFlagIn, lun, /*cb_length=*/10);
    // GET CONFIGURATION 10-byte CDB (MMC-6 §6.6):
    //   0:    opcode 0x46
    //   1:    RT[1:0] in low bits — request type
    //   2..3: BE u16 starting feature
    //   4..6: reserved
    //   7..8: BE u16 allocation length
    //   9:    control
    out[15] = kScsiGetConfiguration;
    out[16] = u8(request_type & 0x03);
    WriteBeU16(out + 17, feature_code);
    out[19] = 0;
    out[20] = 0;
    out[21] = 0;
    WriteBeU16(out + 22, alloc_len);
    out[24] = 0;
    return true;
}

bool MscBuildCbwReadTocPmaAtip(u8* out, u32 out_size, u32 tag, u8 lun, u8 format, bool msf, u8 starting_track,
                               u16 alloc_len)
{
    if (out == nullptr || out_size < kCbwSize)
        return false;
    if (format > 0x05)
        return false;
    CbwHeader(out, tag, /*data_len=*/alloc_len, kCbwFlagIn, lun, /*cb_length=*/10);
    // READ TOC/PMA/ATIP 10-byte CDB (MMC-6 §6.27):
    //   0:    opcode 0x43
    //   1:    bit 1 = MSF (else LBA addressing)
    //   2:    format (low 4 bits)
    //   3..5: reserved
    //   6:    starting track / session number
    //   7..8: BE u16 allocation length
    //   9:    control
    out[15] = kScsiReadTocPmaAtip;
    out[16] = msf ? u8(1u << 1) : 0;
    out[17] = u8(format & 0x0F);
    out[18] = 0;
    out[19] = 0;
    out[20] = 0;
    out[21] = starting_track;
    WriteBeU16(out + 22, alloc_len);
    out[24] = 0;
    return true;
}

bool MscBuildCbwReadDiscInformation(u8* out, u32 out_size, u32 tag, u8 lun, u8 data_type, u16 alloc_len)
{
    if (out == nullptr || out_size < kCbwSize)
        return false;
    if (data_type > 0x02)
        return false;
    CbwHeader(out, tag, /*data_len=*/alloc_len, kCbwFlagIn, lun, /*cb_length=*/10);
    // READ DISC INFORMATION 10-byte CDB (MMC-6 §6.22):
    //   0:    opcode 0x51
    //   1:    data type (low 3 bits)
    //   2..6: reserved
    //   7..8: BE u16 allocation length
    //   9:    control
    out[15] = kScsiReadDiscInformation;
    out[16] = u8(data_type & 0x07);
    out[17] = 0;
    out[18] = 0;
    out[19] = 0;
    out[20] = 0;
    out[21] = 0;
    WriteBeU16(out + 22, alloc_len);
    out[24] = 0;
    return true;
}

bool MscBuildCbwSynchronizeCache10(u8* out, u32 out_size, u32 tag, u8 lun, u32 lba, u16 num_blocks)
{
    if (out == nullptr || out_size < kCbwSize)
        return false;
    CbwHeader(out, tag, /*data_len=*/0, kCbwFlagOut, lun, /*cb_length=*/10);
    // SYNCHRONIZE CACHE(10) 10-byte CDB (SBC-3 §5.21):
    //   0:    opcode 0x35
    //   1:    IMMED/SYNC_NV (zero v0)
    //   2..5: BE u32 LBA
    //   6:    group number (zero)
    //   7..8: BE u16 num blocks (0 = "all blocks past LBA")
    //   9:    control
    out[15] = kScsiSynchronizeCache10;
    out[16] = 0;
    WriteBeU32(out + 17, lba);
    out[21] = 0;
    WriteBeU16(out + 22, num_blocks);
    out[24] = 0;
    return true;
}

bool MscParseCsw(const u8* buf, u32 len, Csw* out)
{
    if (out == nullptr)
        return false;
    ByteZero(out, sizeof(*out));
    if (buf == nullptr || len < kCswSize)
        return false;
    const u32 sig = ReadLeU32(buf + 0);
    out->signature_valid = (sig == kCswSignature);
    out->tag = ReadLeU32(buf + 4);
    out->data_residue = ReadLeU32(buf + 8);
    out->status = buf[12];
    return out->signature_valid;
}

// Parsers below delegate to the Rust crate `duetos_usb_msc_scsi` —
// bounds-checked slice traversal of attacker-supplied bytes from a
// USB device's SCSI replies. Each C++ wrapper does field-by-field
// copy out of the Rust struct so layout drift between the two
// halves can't silently break callers.

bool MscParseInquiryData(const u8* buf, u32 len, InquiryData* out)
{
    if (out == nullptr)
        return false;
#if !defined(DUETOS_HOST_TEST)
    rust::DuetosMscInquiryData r{};
    if (!rust::duetos_msc_parse_inquiry(buf, static_cast<usize>(len), &r))
    {
        ByteZero(out, sizeof(*out));
        return false;
    }
    ByteZero(out, sizeof(*out));
    out->peripheral_type = r.peripheral_type;
    out->removable = r.removable;
    out->version = r.version;
    for (u32 i = 0; i < 9; ++i)
        out->vendor_id[i] = static_cast<char>(r.vendor_id[i]);
    for (u32 i = 0; i < 17; ++i)
        out->product_id[i] = static_cast<char>(r.product_id[i]);
    for (u32 i = 0; i < 5; ++i)
        out->product_rev[i] = static_cast<char>(r.product_rev[i]);
    return true;
#else
    ByteZero(out, sizeof(*out));
    if (buf == nullptr || len < 36u)
        return false;
    out->peripheral_type = static_cast<u8>(buf[0] & 0x1Fu);
    out->removable = static_cast<u8>((buf[1] >> 7u) & 0x01u);
    out->version = static_cast<u8>(buf[2] & 0x07u);
    TrimCopyAscii(buf + 8u, 8u, out->vendor_id, sizeof(out->vendor_id));
    TrimCopyAscii(buf + 16u, 16u, out->product_id, sizeof(out->product_id));
    TrimCopyAscii(buf + 32u, 4u, out->product_rev, sizeof(out->product_rev));
    return true;
#endif
}

bool MscParseReadCapacity10(const u8* buf, u32 len, ReadCapacity10* out)
{
    if (out == nullptr)
        return false;
#if !defined(DUETOS_HOST_TEST)
    rust::DuetosMscReadCapacity10 r{};
    if (!rust::duetos_msc_parse_read_capacity_10(buf, static_cast<usize>(len), &r))
        return false;
    out->last_lba = r.last_lba;
    out->block_size = r.block_size;
    return true;
#else
    ByteZero(out, sizeof(*out));
    if (buf == nullptr || len < 8u)
        return false;
    out->last_lba = ReadBeU32(buf + 0u);
    out->block_size = ReadBeU32(buf + 4u);
    return true;
#endif
}

bool MscParseReadCapacity16(const u8* buf, u32 len, ReadCapacity16* out)
{
    if (out == nullptr)
        return false;
    ByteZero(out, sizeof(*out));
    if (buf == nullptr || len < 12u)
        return false;
    out->last_lba = ReadBeU64(buf + 0u);
    out->block_size = ReadBeU32(buf + 8u);
    if (len >= 16u)
    {
        out->prot_en = static_cast<u8>(buf[12] & 0x01u);
        out->p_type = static_cast<u8>((buf[12] >> 1u) & 0x07u);
        out->lbppbe = static_cast<u8>(buf[13] & 0x0Fu);
        out->lbpme = (buf[14] & 0x80u) != 0u;
        out->lbprz = (buf[14] & 0x40u) != 0u;
        out->lowest_aligned_lba =
            static_cast<u16>((static_cast<u16>(buf[14] & 0x3Fu) << 8u) | static_cast<u16>(buf[15]));
    }
    return true;
}

bool MscParseRequestSense(const u8* buf, u32 len, SenseData* out)
{
    if (out == nullptr)
        return false;
    ByteZero(out, sizeof(*out));
    if (buf == nullptr || len < 8u)
        return false;

    const u8 code = static_cast<u8>(buf[0] & 0x7Fu);
    if (code == kSenseRespFixedCurrent || code == kSenseRespFixedDeferred)
    {
        if (len < 14u)
            return false;
        out->format = SenseFormat::Fixed;
        out->response_code = code;
        out->deferred = (code == kSenseRespFixedDeferred);
        out->valid = (buf[0] & 0x80u) != 0u;
        out->filemark = (buf[2] & 0x80u) != 0u;
        out->eom = (buf[2] & 0x40u) != 0u;
        out->ili = (buf[2] & 0x20u) != 0u;
        out->sense_key = static_cast<u8>(buf[2] & 0x0Fu);
        out->information = ReadBeU32(buf + 3u);
        out->additional_len = buf[7];
        out->asc = buf[12];
        out->ascq = buf[13];
        return true;
    }

    if (code == kSenseRespDescCurrent || code == kSenseRespDescDeferred)
    {
        out->format = SenseFormat::Descriptor;
        out->response_code = code;
        out->deferred = (code == kSenseRespDescDeferred);
        out->valid = false;
        out->sense_key = static_cast<u8>(buf[1] & 0x0Fu);
        out->asc = buf[2];
        out->ascq = buf[3];
        out->additional_len = buf[7];
        return true;
    }

    return false;
}

const char* MscSenseKeyName(u8 sense_key)
{
    switch (sense_key & 0x0Fu)
    {
    case kSenseKeyNoSense:
        return "no-sense";
    case kSenseKeyRecoveredError:
        return "recovered-error";
    case kSenseKeyNotReady:
        return "not-ready";
    case kSenseKeyMediumError:
        return "medium-error";
    case kSenseKeyHardwareError:
        return "hardware-error";
    case kSenseKeyIllegalRequest:
        return "illegal-request";
    case kSenseKeyUnitAttention:
        return "unit-attention";
    case kSenseKeyDataProtect:
        return "data-protect";
    case kSenseKeyBlankCheck:
        return "blank-check";
    case kSenseKeyAbortedCommand:
        return "aborted-command";
    default:
        return "unknown";
    }
}

void MscBbbRecoveryInit(BbbStallRecovery* state, u8 bulk_in_ep, u8 bulk_out_ep, u32 expected_tag, u8 max_retries)
{
    if (state == nullptr)
        return;
    ByteZero(state, sizeof(*state));
    state->step = BbbRecoveryStep::Idle;
    state->expected_tag = expected_tag;
    state->bulk_in_ep = bulk_in_ep;
    state->bulk_out_ep = bulk_out_ep;
    state->max_retries = (max_retries == 0u) ? 1u : max_retries;
}

BbbRecoveryStep MscBbbRecoveryOnEvent(BbbStallRecovery* state, BbbRecoveryEvent ev)
{
    if (state == nullptr)
        return BbbRecoveryStep::Failed;

    switch (ev)
    {
    case BbbRecoveryEvent::CswOk:
        state->step = BbbRecoveryStep::Recovered;
        state->needs_reset = false;
        state->needs_sense = false;
        return state->step;

    case BbbRecoveryEvent::CswCheckCondition:
        state->needs_sense = true;
        state->step = BbbRecoveryStep::RequestSense;
        return state->step;

    case BbbRecoveryEvent::CswPhaseError:
    case BbbRecoveryEvent::CswInvalidSignatureOrTag:
        state->needs_reset = true;
        state->step = BbbRecoveryStep::BulkOnlyMassStorageReset;
        return state->step;

    case BbbRecoveryEvent::BulkInStall:
        if (state->step == BbbRecoveryStep::RetryCsw || state->retry_count >= state->max_retries)
        {
            // USB MSC BBB §5.3.3.1: second CSW stall requires Reset Recovery.
            state->needs_reset = true;
            state->step = BbbRecoveryStep::BulkOnlyMassStorageReset;
        }
        else
        {
            ++state->retry_count;
            state->step = BbbRecoveryStep::ClearFeatureBulkIn;
        }
        return state->step;

    case BbbRecoveryEvent::BulkOutStall:
        state->needs_reset = true;
        state->step = BbbRecoveryStep::BulkOnlyMassStorageReset;
        return state->step;

    case BbbRecoveryEvent::ClearFeatureOk:
        ++state->stall_clears;
        if (state->step == BbbRecoveryStep::ClearFeatureBulkIn)
        {
            state->step = BbbRecoveryStep::RetryCsw;
        }
        else if (state->step == BbbRecoveryStep::ClearFeatureBulkInAfterReset)
        {
            state->step = BbbRecoveryStep::ClearFeatureBulkOutAfterReset;
        }
        else if (state->step == BbbRecoveryStep::ClearFeatureBulkOutAfterReset)
        {
            state->needs_reset = false;
            state->step = BbbRecoveryStep::Recovered;
        }
        else
        {
            state->step = BbbRecoveryStep::Failed;
        }
        return state->step;

    case BbbRecoveryEvent::ClearFeatureFail:
        if (state->step == BbbRecoveryStep::ClearFeatureBulkIn)
        {
            state->needs_reset = true;
            state->step = BbbRecoveryStep::BulkOnlyMassStorageReset;
        }
        else
        {
            state->step = BbbRecoveryStep::Failed;
        }
        return state->step;

    case BbbRecoveryEvent::ResetOk:
        if (state->step == BbbRecoveryStep::BulkOnlyMassStorageReset)
        {
            ++state->reset_count;
            state->step = BbbRecoveryStep::ClearFeatureBulkInAfterReset;
        }
        else
        {
            state->step = BbbRecoveryStep::Failed;
        }
        return state->step;

    case BbbRecoveryEvent::ResetFail:
        state->step = BbbRecoveryStep::Failed;
        return state->step;

    case BbbRecoveryEvent::SenseOk:
        if (state->step == BbbRecoveryStep::RequestSense)
        {
            state->needs_sense = false;
            state->step = BbbRecoveryStep::Recovered;
        }
        else
        {
            state->step = BbbRecoveryStep::Failed;
        }
        return state->step;

    case BbbRecoveryEvent::SenseFail:
        state->needs_reset = true;
        state->step = BbbRecoveryStep::BulkOnlyMassStorageReset;
        return state->step;
    }

    state->step = BbbRecoveryStep::Failed;
    return state->step;
}

BbbRecoveryStep MscBbbRecoveryEvaluateCsw(BbbStallRecovery* state, const Csw& csw)
{
    if (state == nullptr)
        return BbbRecoveryStep::Failed;
    if (!csw.signature_valid || csw.tag != state->expected_tag)
    {
        return MscBbbRecoveryOnEvent(state, BbbRecoveryEvent::CswInvalidSignatureOrTag);
    }
    if (csw.status == kCswStatusPass)
    {
        return MscBbbRecoveryOnEvent(state, BbbRecoveryEvent::CswOk);
    }
    if (csw.status == kCswStatusFail)
    {
        return MscBbbRecoveryOnEvent(state, BbbRecoveryEvent::CswCheckCondition);
    }
    if (csw.status == kCswStatusPhaseError)
    {
        return MscBbbRecoveryOnEvent(state, BbbRecoveryEvent::CswPhaseError);
    }
    return MscBbbRecoveryOnEvent(state, BbbRecoveryEvent::CswInvalidSignatureOrTag);
}

bool MscParseGetConfigHeader(const u8* buf, u32 len, GetConfigHeader* out)
{
    if (out == nullptr)
        return false;
#if !defined(DUETOS_HOST_TEST)
    rust::DuetosMscGetConfigHeader r{};
    if (!rust::duetos_msc_parse_get_config_header(buf, static_cast<usize>(len), &r))
    {
        ByteZero(out, sizeof(*out));
        return false;
    }
    out->data_length = r.data_length;
    out->current_profile = r.current_profile;
    return true;
#else
    ByteZero(out, sizeof(*out));
    if (buf == nullptr || len < 8u)
        return false;
    out->data_length = ReadBeU32(buf + 0u);
    out->current_profile = ReadBeU16(buf + 6u);
    return true;
#endif
}

bool MscParseReadTocHeader(const u8* buf, u32 len, ReadTocHeader* out)
{
    if (out == nullptr)
        return false;
#if !defined(DUETOS_HOST_TEST)
    rust::DuetosMscReadTocHeader r{};
    if (!rust::duetos_msc_parse_read_toc_header(buf, static_cast<usize>(len), &r))
    {
        ByteZero(out, sizeof(*out));
        return false;
    }
    out->toc_data_length = r.toc_data_length;
    out->first_track = r.first_track;
    out->last_track = r.last_track;
    return true;
#else
    ByteZero(out, sizeof(*out));
    if (buf == nullptr || len < 4u)
        return false;
    out->toc_data_length = ReadBeU16(buf + 0u);
    out->first_track = buf[2];
    out->last_track = buf[3];
    return true;
#endif
}

bool MscParseDiscInformation(const u8* buf, u32 len, DiscInformation* out)
{
    if (out == nullptr)
        return false;
#if !defined(DUETOS_HOST_TEST)
    rust::DuetosMscDiscInformation r{};
    if (!rust::duetos_msc_parse_disc_information(buf, static_cast<usize>(len), &r))
    {
        ByteZero(out, sizeof(*out));
        return false;
    }
    out->length = r.length;
    out->disc_status = r.disc_status;
    out->state_of_last_sess = r.state_of_last_sess;
    out->erasable = r.erasable;
    out->first_track_on_disc = r.first_track_on_disc;
    out->num_sessions_lsb = r.num_sessions_lsb;
    out->first_track_in_last_session_lsb = r.first_track_in_last_session_lsb;
    out->last_track_in_last_session_lsb = r.last_track_in_last_session_lsb;
    out->disc_type = r.disc_type;
    return true;
#else
    ByteZero(out, sizeof(*out));
    if (buf == nullptr || len < 12u)
        return false;
    out->length = ReadBeU16(buf + 0u);
    out->disc_status = static_cast<u8>(buf[2] & 0x03u);
    out->state_of_last_sess = static_cast<u8>((buf[2] >> 2u) & 0x03u);
    out->erasable = static_cast<u8>((buf[2] >> 4u) & 0x01u);
    out->first_track_on_disc = buf[3];
    out->num_sessions_lsb = buf[4];
    out->first_track_in_last_session_lsb = buf[5];
    out->last_track_in_last_session_lsb = buf[6];
    out->disc_type = buf[8];
    return true;
#endif
}

const char* MscProfileTag(u16 profile)
{
    switch (profile)
    {
    case kProfileNone:
        return "none";
    case kProfileCdRom:
        return "cd-rom";
    case kProfileCdR:
        return "cd-r";
    case kProfileCdRw:
        return "cd-rw";
    case kProfileDvdRom:
        return "dvd-rom";
    case kProfileDvdR:
        return "dvd-r";
    case kProfileDvdRw:
        return "dvd-rw";
    case kProfileBdRom:
        return "bd-rom";
    case kProfileBdR:
        return "bd-r";
    case kProfileBdRe:
        return "bd-re";
    default:
        return "?";
    }
}

bool MscParseBbbConfig(const u8* cfg_buf, usize cfg_len, BbbPipeMap* out)
{
    if (out == nullptr)
    {
        return false;
    }
    ByteZero(out, sizeof(*out));
    if (cfg_buf == nullptr || cfg_len < 9u)
    {
        return false;
    }

    const u8 desc_len = cfg_buf[0];
    if (desc_len < 9u || cfg_buf[1] != uas::kDescTypeConfig)
    {
        return false;
    }
    const u16 w_total = ReadLeU16(cfg_buf + 2u);
    if (static_cast<usize>(w_total) < static_cast<usize>(desc_len) || static_cast<usize>(w_total) > cfg_len)
    {
        return false;
    }

    const usize total = static_cast<usize>(w_total);
    usize off = static_cast<usize>(desc_len);
    bool in_bbb_iface = false;
    BbbPipeMap cur{};

    auto commit_if_complete = [&]() -> bool
    {
        if (in_bbb_iface && cur.bulk_in_ep != 0u && cur.bulk_in_mps != 0u && cur.bulk_out_ep != 0u &&
            cur.bulk_out_mps != 0u)
        {
            *out = cur;
            out->valid = true;
            return true;
        }
        return false;
    };

    while (off < total)
    {
        if (off + 2u > total)
        {
            ByteZero(out, sizeof(*out));
            return false;
        }
        const u8 b_len = cfg_buf[off];
        const u8 b_type = cfg_buf[off + 1u];
        if (b_len < 2u || off + static_cast<usize>(b_len) > total)
        {
            ByteZero(out, sizeof(*out));
            return false;
        }
        const u8* d = cfg_buf + off;

        if (b_type == uas::kDescTypeInterface)
        {
            if (b_len < 9u)
            {
                ByteZero(out, sizeof(*out));
                return false;
            }
            if (commit_if_complete())
            {
                return true;
            }
            if (d[5] == uas::kUsbClassMsc && d[6] == uas::kUsbSubClassScsi && d[7] == uas::kUsbProtoBbb)
            {
                ByteZero(&cur, sizeof(cur));
                cur.config_value = cfg_buf[5];
                cur.interface_num = d[2];
                cur.alt_setting = d[3];
                in_bbb_iface = true;
            }
            else
            {
                in_bbb_iface = false;
            }
        }
        else if (b_type == uas::kDescTypeEndpoint)
        {
            if (b_len < 7u)
            {
                ByteZero(out, sizeof(*out));
                return false;
            }
            if (in_bbb_iface && (d[3] & 0x03u) == 0x02u)
            {
                const u8 ep_addr = d[2];
                const u16 mps = ReadLeU16(d + 4u);
                if ((ep_addr & 0x80u) != 0u)
                {
                    if (cur.bulk_in_ep == 0u)
                    {
                        cur.bulk_in_ep = ep_addr;
                        cur.bulk_in_mps = mps;
                    }
                }
                else
                {
                    if (cur.bulk_out_ep == 0u)
                    {
                        cur.bulk_out_ep = ep_addr;
                        cur.bulk_out_mps = mps;
                    }
                }
            }
        }

        off += static_cast<usize>(b_len);
    }

    if (commit_if_complete())
    {
        return true;
    }

    ByteZero(out, sizeof(*out));
    return false;
}

bool MscSelectTransportProtocol(const u8* cfg_buf, usize cfg_len, MscUsbSpeed speed, MscProtocolSelection* out,
                                bool allow_uas, u16 host_max_streams)
{
    if (out == nullptr)
    {
        return false;
    }
    ByteZero(out, sizeof(*out));
    if (cfg_buf == nullptr || cfg_len < 9u)
    {
        return false;
    }

    const bool has_uas = uas::ParsePipeUsageConfig(cfg_buf, cfg_len, &out->uas_pipes);
    const bool has_bbb = MscParseBbbConfig(cfg_buf, cfg_len, &out->bbb_pipes);

    const bool speed_supports_uas =
        (speed == MscUsbSpeed::HighSpeed || speed == MscUsbSpeed::SuperSpeed || speed == MscUsbSpeed::SuperSpeedPlus);
    const bool uas_mps_ok = has_uas && out->uas_pipes.HasAllPipes() && out->uas_pipes.cmd_mps > 0u &&
                            out->uas_pipes.status_mps > 0u && out->uas_pipes.data_in_mps > 0u &&
                            out->uas_pipes.data_out_mps > 0u;

    if (allow_uas && speed_supports_uas && uas_mps_ok)
    {
        out->protocol = MscTransportProtocol::Uas;
        out->negotiated_streams = (speed == MscUsbSpeed::HighSpeed)
                                      ? static_cast<u16>(1u)
                                      : uas::UasNegotiateStreamCount(out->uas_pipes, host_max_streams);
        out->fell_back_to_bbb = false;
        return true;
    }

    if (has_bbb)
    {
        out->protocol = MscTransportProtocol::Bbb;
        out->negotiated_streams = 0u;
        out->fell_back_to_bbb = true;
        return true;
    }

    out->protocol = MscTransportProtocol::None;
    return false;
}

bool MscUasSessionInit(uas::UasTransportQueue* queue, const MscProtocolSelection& sel)
{
    if (queue == nullptr || sel.protocol != MscTransportProtocol::Uas || !sel.uas_pipes.valid ||
        sel.negotiated_streams == 0u)
    {
        return false;
    }
    queue->Init(sel.negotiated_streams);
    return true;
}

bool MscUasBuildInquiry(uas::UasTransportQueue* queue, u8 lun, u8 alloc_len, u8* out_wire, usize out_cap,
                        usize* out_wire_len, u16* out_tag)
{
    if (queue == nullptr || alloc_len == 0u)
    {
        return false;
    }
    u8 cdb[6] = {};
    cdb[0] = kScsiInquiry;
    cdb[4] = alloc_len;
    return queue->EnqueueCommand(uas::UasEncodeSimpleLun(lun), cdb, 6u, uas::UasDataDir::DataIn,
                                 static_cast<u32>(alloc_len), out_wire, out_cap, out_wire_len,
                                 out_tag) == uas::UasEnqueueStatus::Ok;
}

bool MscUasBuildReadCapacity16(uas::UasTransportQueue* queue, u8 lun, u32 alloc_len, u8* out_wire, usize out_cap,
                               usize* out_wire_len, u16* out_tag)
{
    if (queue == nullptr || alloc_len < 12u)
    {
        return false;
    }
    u8 cdb[16] = {};
    cdb[0] = kScsiServiceActionIn16;
    cdb[1] = kSaiReadCapacity16;
    WriteBeU32(cdb + 10u, alloc_len);
    return queue->EnqueueCommand(uas::UasEncodeSimpleLun(lun), cdb, 16u, uas::UasDataDir::DataIn, alloc_len, out_wire,
                                 out_cap, out_wire_len, out_tag) == uas::UasEnqueueStatus::Ok;
}

bool MscUasBuildRead16(uas::UasTransportQueue* queue, u8 lun, u64 lba, u32 num_blocks, u32 block_size, u8* out_wire,
                       usize out_cap, usize* out_wire_len, u16* out_tag)
{
    if (queue == nullptr || num_blocks == 0u || block_size == 0u)
    {
        return false;
    }
    const u64 data_len = static_cast<u64>(num_blocks) * static_cast<u64>(block_size);
    if (data_len == 0u || data_len > 0xFFFFFFFFULL)
    {
        return false;
    }
    u8 cdb[16] = {};
    cdb[0] = kScsiRead16;
    WriteBeU64(cdb + 2u, lba);
    WriteBeU32(cdb + 10u, num_blocks);
    return queue->EnqueueCommand(uas::UasEncodeSimpleLun(lun), cdb, 16u, uas::UasDataDir::DataIn,
                                 static_cast<u32>(data_len), out_wire, out_cap, out_wire_len,
                                 out_tag) == uas::UasEnqueueStatus::Ok;
}

bool MscUasBuildWrite16(uas::UasTransportQueue* queue, u8 lun, u64 lba, u32 num_blocks, u32 block_size,
                        bool no_disk_write, u8* out_wire, usize out_cap, usize* out_wire_len, u16* out_tag)
{
    if (out_wire_len != nullptr)
    {
        *out_wire_len = 0u;
    }
    if (out_tag != nullptr)
    {
        *out_tag = 0u;
    }
    // The boot-wide no-disk-write policy is consulted here, not delegated to the
    // caller: a caller passing `no_disk_write = false` can only add a refusal,
    // never lift the boot policy (fail closed).
    if (no_disk_write || ::duetos::core::BootNoDiskWrite() || queue == nullptr || num_blocks == 0u || block_size == 0u)
    {
        return false;
    }
    const u64 data_len = static_cast<u64>(num_blocks) * static_cast<u64>(block_size);
    if (data_len == 0u || data_len > 0xFFFFFFFFULL)
    {
        return false;
    }
    u8 cdb[16] = {};
    cdb[0] = kScsiWrite16;
    WriteBeU64(cdb + 2u, lba);
    WriteBeU32(cdb + 10u, num_blocks);
    return queue->EnqueueCommand(uas::UasEncodeSimpleLun(lun), cdb, 16u, uas::UasDataDir::DataOut,
                                 static_cast<u32>(data_len), out_wire, out_cap, out_wire_len,
                                 out_tag) == uas::UasEnqueueStatus::Ok;
}

// ---------------------------------------------------------------
// Self-test.
// ---------------------------------------------------------------

#if !defined(DUETOS_HOST_TEST)

namespace
{

void ExpectEq(u64 actual, u64 expected, const char* what)
{
    if (actual == expected)
        return;
    arch::SerialWrite("[msc-selftest] MISMATCH ");
    arch::SerialWrite(what);
    arch::SerialWrite(" actual=");
    arch::SerialWriteHex(actual);
    arch::SerialWrite(" expected=");
    arch::SerialWriteHex(expected);
    arch::SerialWrite("\n");
    core::PanicWithValue("drivers/usb/msc", "MSC/SCSI parser self-test mismatch", actual);
}

void ExpectStr(const char* actual, const char* expected, const char* what)
{
    for (u32 i = 0; actual[i] != '\0' || expected[i] != '\0'; ++i)
    {
        if (actual[i] == expected[i])
            continue;
        arch::SerialWrite("[msc-selftest] STRING MISMATCH ");
        arch::SerialWrite(what);
        arch::SerialWrite("  actual=\"");
        arch::SerialWrite(actual);
        arch::SerialWrite("\" expected=\"");
        arch::SerialWrite(expected);
        arch::SerialWrite("\"\n");
        core::PanicWithValue("drivers/usb/msc", "MSC/SCSI string self-test mismatch", 0);
    }
}

} // namespace

void MscSelfTest()
{
    KLOG_TRACE_SCOPE("drivers/usb/msc", "MscSelfTest");

    // CBW TEST UNIT READY.
    {
        u8 cbw[kCbwSize] = {};
        const bool ok = MscBuildCbwTestUnitReady(cbw, sizeof(cbw), 0xDEADBEEF, /*lun=*/0);
        ExpectEq(u64(ok), 1, "TUR build ok");
        ExpectEq(ReadLeU32(cbw + 0), kCbwSignature, "TUR signature");
        ExpectEq(ReadLeU32(cbw + 4), 0xDEADBEEF, "TUR tag");
        ExpectEq(ReadLeU32(cbw + 8), 0, "TUR data_len");
        ExpectEq(cbw[12], kCbwFlagIn, "TUR flags");
        ExpectEq(cbw[13], 0, "TUR lun");
        ExpectEq(cbw[14], 6, "TUR cb_length");
        ExpectEq(cbw[15], kScsiTestUnitReady, "TUR opcode");
    }

    // CBW INQUIRY.
    {
        u8 cbw[kCbwSize] = {};
        const bool ok = MscBuildCbwInquiry(cbw, sizeof(cbw), 0x12345678, /*lun=*/0, /*alloc=*/36);
        ExpectEq(u64(ok), 1, "INQUIRY build ok");
        ExpectEq(ReadLeU32(cbw + 8), 36, "INQUIRY data_len");
        ExpectEq(cbw[12], kCbwFlagIn, "INQUIRY flags");
        ExpectEq(cbw[14], 6, "INQUIRY cb_length");
        ExpectEq(cbw[15], kScsiInquiry, "INQUIRY opcode");
        ExpectEq(cbw[19], 36, "INQUIRY alloc length");
    }

    // CBW READ CAPACITY(10).
    {
        u8 cbw[kCbwSize] = {};
        const bool ok = MscBuildCbwReadCapacity10(cbw, sizeof(cbw), 0xAABBCCDD, /*lun=*/0);
        ExpectEq(u64(ok), 1, "RC10 build ok");
        ExpectEq(ReadLeU32(cbw + 8), 8, "RC10 data_len");
        ExpectEq(cbw[14], 10, "RC10 cb_length");
        ExpectEq(cbw[15], kScsiReadCapacity10, "RC10 opcode");
    }

    // CBW READ(10) — 4 blocks × 512 bytes starting at LBA 0x42.
    {
        u8 cbw[kCbwSize] = {};
        const bool ok = MscBuildCbwRead10(cbw, sizeof(cbw), /*tag=*/7,
                                          /*lun=*/0, /*lba=*/0x42,
                                          /*num_blocks=*/4, /*block_size=*/512);
        ExpectEq(u64(ok), 1, "R10 build ok");
        ExpectEq(ReadLeU32(cbw + 8), 4 * 512, "R10 data_len");
        ExpectEq(cbw[14], 10, "R10 cb_length");
        ExpectEq(cbw[15], kScsiRead10, "R10 opcode");
        // LBA is big-endian at bytes 17..20.
        ExpectEq(ReadBeU32(cbw + 17), 0x42, "R10 LBA");
        ExpectEq(u32(cbw[22]) << 8 | cbw[23], 4u, "R10 num_blocks");
    }

    // CSW parse.
    {
        const u8 csw_bytes[] = {
            0x55, 0x53, 0x42, 0x53, // signature "USBS"
            0x78, 0x56, 0x34, 0x12, // tag = 0x12345678
            0x00, 0x02, 0x00, 0x00, // residue = 0x200
            0x00,                   // status = PASS
        };
        Csw csw;
        const bool ok = MscParseCsw(csw_bytes, sizeof(csw_bytes), &csw);
        ExpectEq(u64(ok), 1, "CSW parse ok");
        ExpectEq(csw.tag, 0x12345678, "CSW tag");
        ExpectEq(csw.data_residue, 0x200, "CSW residue");
        ExpectEq(csw.status, kCswStatusPass, "CSW status");
        ExpectEq(u64(csw.signature_valid), 1, "CSW signature_valid");
    }

    // INQUIRY data parse — synthetic "QEMU USB-DISK 0.01" reply.
    {
        u8 data[36] = {};
        data[0] = 0x00; // direct-access peripheral device type
        data[1] = 0x80; // removable bit
        data[2] = 0x04; // SPC-2
        // Vendor "QEMU    ", product "USB-DISK        ", rev "0.01".
        const char vid[] = "QEMU    ";
        const char pid[] = "USB-DISK        ";
        const char rev[] = "0.01";
        for (u32 i = 0; i < 8; ++i)
            data[8 + i] = u8(vid[i]);
        for (u32 i = 0; i < 16; ++i)
            data[16 + i] = u8(pid[i]);
        for (u32 i = 0; i < 4; ++i)
            data[32 + i] = u8(rev[i]);

        InquiryData inq;
        const bool ok = MscParseInquiryData(data, sizeof(data), &inq);
        ExpectEq(u64(ok), 1, "INQUIRY parse ok");
        ExpectEq(inq.peripheral_type, 0, "INQUIRY peripheral_type=disk");
        ExpectEq(inq.removable, 1, "INQUIRY removable");
        ExpectStr(inq.vendor_id, "QEMU", "INQUIRY vendor");
        ExpectStr(inq.product_id, "USB-DISK", "INQUIRY product");
        ExpectStr(inq.product_rev, "0.01", "INQUIRY rev");
    }

    // READ CAPACITY(10) — 512-byte blocks, 4 KiB total (8 blocks, last LBA 7).
    {
        const u8 rc[8] = {0, 0, 0, 7, 0, 0, 2, 0};
        ReadCapacity10 out;
        const bool ok = MscParseReadCapacity10(rc, sizeof(rc), &out);
        ExpectEq(u64(ok), 1, "RC10 parse ok");
        ExpectEq(out.last_lba, 7, "RC10 last_lba");
        ExpectEq(out.block_size, 512, "RC10 block_size");
    }

    // CBW READ(12) — 4 GiB read at LBA 0x10000000, 512-byte blocks.
    {
        u8 cbw[kCbwSize] = {};
        const bool ok = MscBuildCbwRead12(cbw, sizeof(cbw), /*tag=*/0x99, /*lun=*/0, /*lba=*/0x10000000u, /*nb=*/0x800u,
                                          /*block_size=*/512);
        ExpectEq(u64(ok), 1, "READ(12) build ok");
        ExpectEq(cbw[14], 12, "READ(12) cb_length");
        ExpectEq(cbw[15], kScsiRead12, "READ(12) opcode");
        ExpectEq(ReadBeU32(cbw + 17), 0x10000000u, "READ(12) lba");
        ExpectEq(ReadBeU32(cbw + 21), 0x800u, "READ(12) nb");
        // Data length is num_blocks * block_size = 0x800 * 0x200 = 0x100000.
        ExpectEq(ReadLeU32(cbw + 8), 0x100000u, "READ(12) data_len");
    }

    // CBW READ(12) — overflow rejection (num_blocks * block_size > 4 GiB).
    {
        u8 cbw[kCbwSize] = {};
        const bool ok = MscBuildCbwRead12(cbw, sizeof(cbw), /*tag=*/1, 0, 0, /*nb=*/0x80000000u, /*block_size=*/256);
        ExpectEq(u64(ok), 0, "READ(12) overflow rejected");
    }

    // CBW GET CONFIGURATION — request-type=current, 64-byte alloc.
    {
        u8 cbw[kCbwSize] = {};
        const bool ok =
            MscBuildCbwGetConfiguration(cbw, sizeof(cbw), /*tag=*/0xC0FE, /*lun=*/0, kGetCfgRtCurrent, /*feat=*/0, 64);
        ExpectEq(u64(ok), 1, "GET CONFIG build ok");
        ExpectEq(cbw[14], 10, "GET CONFIG cb_length");
        ExpectEq(cbw[15], kScsiGetConfiguration, "GET CONFIG opcode");
        ExpectEq(cbw[16], kGetCfgRtCurrent, "GET CONFIG RT");
        ExpectEq(ReadLeU32(cbw + 8), 64, "GET CONFIG alloc length");
    }

    // GET CONFIGURATION header parse — synthesize "DVD-ROM loaded".
    {
        const u8 hdr[8] = {0, 0, 0, 0x10 /* data_length=16 */, 0, 0, 0x00, 0x10 /* profile = DVD-ROM */};
        GetConfigHeader gh;
        const bool ok = MscParseGetConfigHeader(hdr, sizeof(hdr), &gh);
        ExpectEq(u64(ok), 1, "GET CONFIG parse ok");
        ExpectEq(gh.data_length, 16, "GET CONFIG data_length");
        ExpectEq(gh.current_profile, kProfileDvdRom, "GET CONFIG profile=DVD-ROM");
    }

    // CBW READ TOC/PMA/ATIP — format=0 (TOC), MSF, starting=1, alloc=12.
    {
        u8 cbw[kCbwSize] = {};
        const bool ok = MscBuildCbwReadTocPmaAtip(cbw, sizeof(cbw), /*tag=*/2, /*lun=*/0, /*format=*/0, /*msf=*/true,
                                                  /*starting=*/1, /*alloc=*/12);
        ExpectEq(u64(ok), 1, "READ TOC build ok");
        ExpectEq(cbw[15], kScsiReadTocPmaAtip, "READ TOC opcode");
        ExpectEq(cbw[16], 0x02, "READ TOC MSF bit");
        ExpectEq(cbw[17], 0x00, "READ TOC format=0");
        ExpectEq(cbw[21], 1, "READ TOC starting track");
        ExpectEq(ReadBeU16(cbw + 22), 12, "READ TOC alloc length");
    }

    // READ TOC header parse — first track 1, last track 14.
    {
        const u8 hdr[4] = {0x00, 0x72 /* len=0x72 */, 0x01, 0x0E};
        ReadTocHeader th;
        const bool ok = MscParseReadTocHeader(hdr, sizeof(hdr), &th);
        ExpectEq(u64(ok), 1, "READ TOC parse ok");
        ExpectEq(th.toc_data_length, 0x72, "READ TOC length");
        ExpectEq(th.first_track, 1, "READ TOC first_track");
        ExpectEq(th.last_track, 14, "READ TOC last_track");
    }

    // CBW READ DISC INFORMATION.
    {
        u8 cbw[kCbwSize] = {};
        const bool ok = MscBuildCbwReadDiscInformation(cbw, sizeof(cbw), /*tag=*/3, /*lun=*/0, /*data_type=*/0,
                                                       /*alloc=*/32);
        ExpectEq(u64(ok), 1, "READ DISC INFO build ok");
        ExpectEq(cbw[15], kScsiReadDiscInformation, "READ DISC INFO opcode");
        ExpectEq(cbw[16], 0, "READ DISC INFO data_type");
        ExpectEq(ReadBeU16(cbw + 22), 32, "READ DISC INFO alloc");
    }

    // READ DISC INFORMATION parse — finalised pressed CD-ROM.
    //   length=32, byte2=0x0E (status=2 finalised, last_sess=3 complete, erasable=0)
    //   first_track_on_disc=1, num_sessions_lsb=1, first/last track in last session=1/N,
    //   disc_type=0x00 (CD-DA / CD-ROM).
    {
        u8 di[12] = {};
        di[0] = 0;
        di[1] = 32;
        di[2] = 0x0E;
        di[3] = 0x01;
        di[4] = 0x01;
        di[5] = 0x01;
        di[6] = 0x0E;
        di[8] = 0x00;
        DiscInformation d;
        const bool ok = MscParseDiscInformation(di, sizeof(di), &d);
        ExpectEq(u64(ok), 1, "DISC INFO parse ok");
        ExpectEq(d.length, 32, "DISC INFO length");
        ExpectEq(d.disc_status, 2, "DISC INFO status=finalised");
        ExpectEq(d.state_of_last_sess, 3, "DISC INFO last sess=complete");
        ExpectEq(d.erasable, 0, "DISC INFO erasable=no");
        ExpectEq(d.first_track_on_disc, 1, "DISC INFO first track");
        ExpectEq(d.num_sessions_lsb, 1, "DISC INFO sessions");
        ExpectEq(d.last_track_in_last_session_lsb, 0x0E, "DISC INFO last track in last sess");
    }

    // CBW SYNCHRONIZE CACHE(10) — flush-all (lba=0, num_blocks=0).
    {
        u8 cbw[kCbwSize] = {};
        const bool ok =
            MscBuildCbwSynchronizeCache10(cbw, sizeof(cbw), /*tag=*/4, /*lun=*/0, /*lba=*/0, /*num_blocks=*/0);
        ExpectEq(u64(ok), 1, "SYNC CACHE build ok");
        ExpectEq(cbw[12], kCbwFlagOut, "SYNC CACHE flags=OUT");
        ExpectEq(cbw[15], kScsiSynchronizeCache10, "SYNC CACHE opcode");
        ExpectEq(ReadLeU32(cbw + 8), 0, "SYNC CACHE data_len");
    }

    // Profile-tag round-trip.
    ExpectStr(MscProfileTag(kProfileCdRom), "cd-rom", "tag CD-ROM");
    ExpectStr(MscProfileTag(kProfileDvdRom), "dvd-rom", "tag DVD-ROM");
    ExpectStr(MscProfileTag(kProfileBdRom), "bd-rom", "tag BD-ROM");
    ExpectStr(MscProfileTag(0xFFFFu), "?", "tag unknown");

    // Wave 23: READ(16) / WRITE(16) / READ CAPACITY(16) / REQUEST SENSE / BBB recovery.
    {
        u8 cbw[kCbwSize] = {};
        const u64 big_lba = 0x0000000180001234ULL;
        ExpectEq(u64(MscBuildCbwRead16(cbw, sizeof(cbw), 0x11u, 0u, big_lba, 8u, 512u)), 1u, "R16 build");
        ExpectEq(cbw[15], kScsiRead16, "R16 opcode");
        ExpectEq(ReadBeU64(cbw + 17u), big_lba, "R16 LBA");
        ExpectEq(ReadBeU32(cbw + 25u), 8u, "R16 blocks");

        ExpectEq(u64(MscBuildCbwWrite16(cbw, sizeof(cbw), 0x12u, 0u, big_lba, 4u, 512u)), 1u, "W16 build");
        ExpectEq(cbw[12], kCbwFlagOut, "W16 dir OUT");
        ExpectEq(cbw[15], kScsiWrite16, "W16 opcode");

        // WRITE(10) refuses under no-disk-write by design; check the bytes
        // only when writes are allowed on this boot.
        if (!::duetos::core::BootNoDiskWrite())
        {
            ExpectEq(u64(MscBuildCbwWrite10(cbw, sizeof(cbw), 0x14u, 0u, 0x01020304u, 2u, 512u)), 1u, "W10 build");
            ExpectEq(cbw[12], kCbwFlagOut, "W10 dir OUT");
            ExpectEq(ReadLeU32(cbw + 8u), 1024u, "W10 data length");
            ExpectEq(cbw[14], 10u, "W10 CDB length");
            ExpectEq(cbw[15], kScsiWrite10, "W10 opcode");
            ExpectEq(ReadBeU32(cbw + 17u), 0x01020304u, "W10 LBA");
            ExpectEq(ReadBeU16(cbw + 22u), 2u, "W10 blocks");
        }

        ExpectEq(u64(MscBuildCbwReadCapacity16(cbw, sizeof(cbw), 0x13u, 0u, 32u)), 1u, "RC16 build");
        ExpectEq(cbw[15], kScsiServiceActionIn16, "RC16 opcode");
        ExpectEq(cbw[16], kSaiReadCapacity16, "RC16 SA");

        u8 rc16_raw[32] = {};
        WriteBeU64(rc16_raw, 0x00000003FFFFFFFFULL);
        WriteBeU32(rc16_raw + 8u, 4096u);
        ReadCapacity16 rc16{};
        ExpectEq(u64(MscParseReadCapacity16(rc16_raw, sizeof(rc16_raw), &rc16)), 1u, "RC16 parse");
        ExpectEq(rc16.last_lba, 0x00000003FFFFFFFFULL, "RC16 last_lba");
        ExpectEq(rc16.block_size, 4096u, "RC16 block_size");

        u8 sense_raw[18] = {};
        sense_raw[0] = 0xF0u; // valid + fixed current (0x70)
        sense_raw[2] = kSenseKeyUnitAttention;
        sense_raw[7] = 10u;
        sense_raw[12] = 0x28u; // Not ready to ready change
        sense_raw[13] = 0x00u;
        SenseData sd{};
        ExpectEq(u64(MscParseRequestSense(sense_raw, sizeof(sense_raw), &sd)), 1u, "REQUEST SENSE parse");
        ExpectEq(sd.sense_key, kSenseKeyUnitAttention, "sense key UA");
        ExpectEq(sd.asc, 0x28u, "sense ASC");

        BbbStallRecovery rec{};
        MscBbbRecoveryInit(&rec, 0x81u, 0x02u, 0x55u, 2u);
        ExpectEq(static_cast<u64>(MscBbbRecoveryOnEvent(&rec, BbbRecoveryEvent::BulkInStall)),
                 static_cast<u64>(BbbRecoveryStep::ClearFeatureBulkIn), "BBB stall -> ClearFeature");
    }

    arch::SerialWrite("[msc-selftest] PASS (CBW build + CSW parse + INQUIRY + RC10/16 + R/W16 + W10 + SENSE + MMC)\n");
}

#else

void MscSelfTest() {}

#endif

} // namespace duetos::drivers::usb::msc
