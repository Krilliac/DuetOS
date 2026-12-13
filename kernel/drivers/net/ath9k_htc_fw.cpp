#include "drivers/net/ath9k_htc_fw.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"

namespace duetos::drivers::net
{

namespace
{

// Open-source ath9k_htc firmware sizes observed in `linux-firmware`
// over the AR9271 / AR7010 lifetime. The bands are wider than the
// canonical builds to absorb minor packaging differences (debug
// builds add a few KiB; stripped builds shave a few hundred bytes).
// They overlap on [56, 96] KiB, so a size alone cannot name the chip:
// AthHtcFirmwareParse takes the VID/PID-matched target and only checks
// the size is plausible for it.
constexpr u32 kAr9271SizeLo = 24u * 1024;
constexpr u32 kAr9271SizeHi = 96u * 1024;
constexpr u32 kAr7010SizeLo = 56u * 1024;
constexpr u32 kAr7010SizeHi = 160u * 1024;

// Fletcher-32 over the payload, interpreting the bytes as a stream
// of little-endian u16 words (padding the tail byte with 0). Used
// for stable boot-log fingerprinting — NOT a cryptographic check;
// the SHA-256 digest in the DuetOS package envelope is the actual
// integrity gate.
u32 Fletcher32(const u8* data, u32 size)
{
    u32 sum1 = 0xFFFFu;
    u32 sum2 = 0xFFFFu;
    u32 i = 0;
    while (i + 1 < size)
    {
        const u16 word = static_cast<u16>(static_cast<u32>(data[i]) | (static_cast<u32>(data[i + 1]) << 8));
        sum1 = (sum1 + word) % 0xFFFFu;
        sum2 = (sum2 + sum1) % 0xFFFFu;
        i += 2;
    }
    if (i < size)
    {
        const u16 word = static_cast<u16>(data[i]);
        sum1 = (sum1 + word) % 0xFFFFu;
        sum2 = (sum2 + sum1) % 0xFFFFu;
    }
    return (sum2 << 16) | sum1;
}

} // namespace

const char* AthHtcTargetName(AthHtcTarget target)
{
    switch (target)
    {
    case AthHtcTarget::Ar9271:
        return "ar9271";
    case AthHtcTarget::Ar7010:
        return "ar7010";
    case AthHtcTarget::Unknown:
    default:
        return "unknown";
    }
}

bool AthHtcSizeFitsTarget(AthHtcTarget target, u32 blob_size)
{
    switch (target)
    {
    case AthHtcTarget::Ar9271:
        return blob_size >= kAr9271SizeLo && blob_size <= kAr9271SizeHi;
    case AthHtcTarget::Ar7010:
        return blob_size >= kAr7010SizeLo && blob_size <= kAr7010SizeHi;
    case AthHtcTarget::Unknown:
    default:
        return false;
    }
}

u32 AthHtcEntryAddressForTarget(AthHtcTarget target)
{
    switch (target)
    {
    case AthHtcTarget::Ar9271:
        return kAthHtcEntryAddrAr9271;
    case AthHtcTarget::Ar7010:
        return kAthHtcEntryAddrAr7010;
    case AthHtcTarget::Unknown:
    default:
        return 0u;
    }
}

::duetos::core::Result<void> AthHtcFirmwareParse(const u8* blob, u32 blob_size, AthHtcTarget expected,
                                                 AthHtcFirmwareParsed* parsed)
{
    if (blob == nullptr || parsed == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    *parsed = {};
    if (expected != AthHtcTarget::Ar9271 && expected != AthHtcTarget::Ar7010)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (blob_size < kAthHtcMinBytes || blob_size > kAthHtcMaxBytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    // A blob built for the other chip would be started at the wrong entry
    // address (and is the wrong code for this chip anyway).
    if (!AthHtcSizeFitsTarget(expected, blob_size))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    parsed->declared_size = blob_size;
    parsed->target = expected;
    // Both chips download to the same base; only the entry address that
    // FIRMWARE_DOWNLOAD_COMP names is per-target (Linux hif_usb.c).
    parsed->load_address = kAthHtcDownloadBase;
    parsed->entry_address = AthHtcEntryAddressForTarget(expected);
    parsed->fletcher32 = Fletcher32(blob, blob_size);
    parsed->chunk_count = (blob_size + kAthHtcDownloadChunkBytes - 1) / kAthHtcDownloadChunkBytes;
    const u32 remainder = blob_size % kAthHtcDownloadChunkBytes;
    parsed->tail_chunk_bytes = (remainder == 0) ? kAthHtcDownloadChunkBytes : remainder;
    parsed->valid = true;
    return ::duetos::core::Result<void>{};
}

void AthHtcFirmwareLog(const AthHtcFirmwareParsed& parsed)
{
    arch::SerialWrite("[ath9k-htc-fw] target=");
    arch::SerialWrite(AthHtcTargetName(parsed.target));
    arch::SerialWrite(" size=");
    arch::SerialWriteHex(parsed.declared_size);
    arch::SerialWrite(" load_addr=");
    arch::SerialWriteHex(parsed.load_address);
    arch::SerialWrite(" entry=");
    arch::SerialWriteHex(parsed.entry_address);
    arch::SerialWrite(" chunks=");
    arch::SerialWriteHex(parsed.chunk_count);
    arch::SerialWrite(" tail=");
    arch::SerialWriteHex(parsed.tail_chunk_bytes);
    arch::SerialWrite(" fletcher32=");
    arch::SerialWriteHex(parsed.fletcher32);
    arch::SerialWrite("\n");
}

void AthHtcFirmwareSelfTest()
{
    // Synthetic AR9271-sized blob: 51 KiB filled with a counting
    // byte pattern so Fletcher-32 isn't trivially zero.
    constexpr u32 kSize = 51u * 1024;
    static u8 buf[kSize];
    for (u32 i = 0; i < kSize; ++i)
        buf[i] = static_cast<u8>((i * 31u + 7u) & 0xFFu);
    // Zeroed scratch for the size-only cases (over-cap, wrong-chip size).
    static u8 huge[kAthHtcMaxBytes + 16] = {};

    AthHtcFirmwareParsed parsed{};
    auto r = AthHtcFirmwareParse(buf, kSize, AthHtcTarget::Ar9271, &parsed);
    KASSERT(r.has_value(), "drivers/net/ath9k_htc_fw", "synthetic AR9271 blob should parse");
    KASSERT(parsed.valid, "drivers/net/ath9k_htc_fw", "synthetic blob valid flag");
    KASSERT(parsed.target == AthHtcTarget::Ar9271, "drivers/net/ath9k_htc_fw", "synthetic size should map to AR9271");
    KASSERT(parsed.load_address == kAthHtcDownloadBase, "drivers/net/ath9k_htc_fw", "AR9271 download base mismatch");
    KASSERT(parsed.entry_address == kAthHtcEntryAddrAr9271, "drivers/net/ath9k_htc_fw", "AR9271 entry addr mismatch");
    KASSERT(parsed.declared_size == kSize, "drivers/net/ath9k_htc_fw", "declared size mismatch");
    // 51 KiB / 4 KiB chunks = 12.75 -> 13 chunks, tail = 3 KiB.
    KASSERT(parsed.chunk_count == 13u, "drivers/net/ath9k_htc_fw", "chunk_count mismatch");
    KASSERT(parsed.tail_chunk_bytes == 3u * 1024, "drivers/net/ath9k_htc_fw", "tail_chunk_bytes mismatch");

    // AR7010 blob of 72 KiB: inside BOTH size bands (AR9271 [24..96],
    // AR7010 [56..160] KiB). The VID/PID-matched target decides the entry
    // address; a size-first classifier would start this image at the
    // AR9271 entry (triage S18). The download base is shared.
    constexpr u32 kSize7010 = 72u * 1024;
    static u8 buf7010[kSize7010];
    for (u32 i = 0; i < kSize7010; ++i)
        buf7010[i] = static_cast<u8>((i * 13u + 11u) & 0xFFu);
    AthHtcFirmwareParsed p7010{};
    auto r7010 = AthHtcFirmwareParse(buf7010, kSize7010, AthHtcTarget::Ar7010, &p7010);
    KASSERT(r7010.has_value(), "drivers/net/ath9k_htc_fw", "AR7010 synthetic should parse");
    KASSERT(p7010.target == AthHtcTarget::Ar7010, "drivers/net/ath9k_htc_fw", "AR7010 match should stay AR7010");
    KASSERT(p7010.load_address == kAthHtcDownloadBase, "drivers/net/ath9k_htc_fw", "AR7010 download base mismatch");
    KASSERT(p7010.entry_address == kAthHtcEntryAddrAr7010, "drivers/net/ath9k_htc_fw", "AR7010 entry addr mismatch");

    // An image too large for AR9271 offered for an AR9271 match is the
    // wrong chip's firmware: refused, never uploaded.
    {
        AthHtcFirmwareParsed p{};
        auto rw = AthHtcFirmwareParse(huge, 130u * 1024, AthHtcTarget::Ar9271, &p);
        KASSERT(!rw.has_value() && rw.error() == ::duetos::core::ErrorCode::Corrupt && !p.valid,
                "drivers/net/ath9k_htc_fw", "AR7010-only size for an AR9271 match should be Corrupt");
    }

    // Unknown target: InvalidArgument, nothing to derive an address from.
    {
        AthHtcFirmwareParsed p{};
        auto ru = AthHtcFirmwareParse(buf, kSize, AthHtcTarget::Unknown, &p);
        KASSERT(!ru.has_value() && ru.error() == ::duetos::core::ErrorCode::InvalidArgument, "drivers/net/ath9k_htc_fw",
                "Unknown target should return InvalidArgument");
    }

    // Below the minimum band — must Reject as Corrupt.
    {
        u8 small[8] = {0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0x12, 0x34};
        AthHtcFirmwareParsed p{};
        auto rs = AthHtcFirmwareParse(small, sizeof(small), AthHtcTarget::Ar9271, &p);
        KASSERT(!rs.has_value() && rs.error() == ::duetos::core::ErrorCode::Corrupt, "drivers/net/ath9k_htc_fw",
                "tiny blob should be rejected as Corrupt");
    }

    // Above the maximum band.
    {
        AthHtcFirmwareParsed p{};
        auto rh = AthHtcFirmwareParse(huge, sizeof(huge), AthHtcTarget::Ar7010, &p);
        KASSERT(!rh.has_value() && rh.error() == ::duetos::core::ErrorCode::Corrupt, "drivers/net/ath9k_htc_fw",
                "over-cap blob should be rejected as Corrupt");
    }

    // Null inputs.
    {
        AthHtcFirmwareParsed p{};
        auto rn = AthHtcFirmwareParse(nullptr, 32u * 1024, AthHtcTarget::Ar9271, &p);
        KASSERT(!rn.has_value() && rn.error() == ::duetos::core::ErrorCode::InvalidArgument, "drivers/net/ath9k_htc_fw",
                "null blob should return InvalidArgument");
    }

    // Band edges: 48 KiB fits AR9271 only, 72 KiB both, 130 KiB AR7010
    // only, 200 KiB neither; Unknown fits nothing.
    KASSERT(AthHtcSizeFitsTarget(AthHtcTarget::Ar9271, 48u * 1024) &&
                !AthHtcSizeFitsTarget(AthHtcTarget::Ar7010, 48u * 1024),
            "drivers/net/ath9k_htc_fw", "48 KiB should fit only the AR9271 band");
    KASSERT(AthHtcSizeFitsTarget(AthHtcTarget::Ar9271, 72u * 1024) &&
                AthHtcSizeFitsTarget(AthHtcTarget::Ar7010, 72u * 1024),
            "drivers/net/ath9k_htc_fw", "72 KiB should fit both bands");
    KASSERT(!AthHtcSizeFitsTarget(AthHtcTarget::Ar9271, 200u * 1024) &&
                !AthHtcSizeFitsTarget(AthHtcTarget::Ar7010, 200u * 1024),
            "drivers/net/ath9k_htc_fw", "200 KiB should fit no band");
    KASSERT(!AthHtcSizeFitsTarget(AthHtcTarget::Unknown, 72u * 1024), "drivers/net/ath9k_htc_fw",
            "Unknown target should fit no band");
    KASSERT(AthHtcEntryAddressForTarget(AthHtcTarget::Unknown) == 0u, "drivers/net/ath9k_htc_fw",
            "Unknown target should return entry address 0");

    arch::SerialWrite("[ath9k-htc-fw] selftest pass\n");
}

} // namespace duetos::drivers::net
