#pragma once

#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS — Qualcomm Atheros ath9k_htc open firmware validator.
 *
 * The HTC firmware shipped by the `qca/open-ath9k-htc-firmware`
 * tree (and re-distributed by `linux-firmware` as `htc_9271.fw` /
 * `htc_7010.fw`) is a raw target binary: no on-disk record header,
 * no signature, no TLV envelope. The device's bootrom expects the
 * blob to be copied verbatim into target memory starting at ONE
 * download base (0x501000, the same for both chips) and then started
 * at a chip-specific text/entry address (0x903000 AR9271, 0x906000
 * AR7010) named by the FIRMWARE_DOWNLOAD_COMP request. Linux
 * reference: `drivers/net/wireless/ath/ath9k/hif_usb.h`
 * (AR9271_FIRMWARE, AR9271_FIRMWARE_TEXT, AR7010_FIRMWARE_TEXT) and
 * `hif_usb.c::ath9k_hif_usb_download_fw`.
 *
 * That makes "parsing" trivial — but a thin validator still pays
 * its way: it pins a sane size band, computes a stable Fletcher-32
 * digest the boot log can show, and binds the entry address to the
 * target chip the CALLER matched by USB VID/PID. The blob carries no
 * identifier, and the two chips' size bands overlap (an
 * `htc_7010.fw` of 56-96 KiB is inside the AR9271 band too), so the
 * size is only a plausibility check against that target, never the
 * classifier.
 *
 * Why open firmware matters: ath9k_htc is currently the only
 * commodity Wi-Fi target with source-available firmware that can be
 * rebuilt end-to-end. DuetOS's policy matrix flags it `Preferred`
 * (see `kernel/drivers/net/firmware_policy.*`) and the firmware
 * loader's default `OpenThenVendor` search order finds it under
 * `/lib/firmware/duetos/open/ath9k-htc/` before the legacy vendor
 * namespace.
 *
 * Threading: pure function over caller-owned bytes. No global state.
 */

namespace duetos::drivers::net
{

enum class AthHtcTarget : u8
{
    Unknown = 0,
    Ar9271 = 1, // USB 802.11n single-chip; download base 0x501000, entry 0x903000
    Ar7010 = 2, // USB bridge to AR9280/AR9285 PHY; download base 0x501000, entry 0x906000
};

inline constexpr u32 kAthHtcMinBytes = 16u * 1024;  // open-fw ~50 KiB, refuse < 16 KiB
inline constexpr u32 kAthHtcMaxBytes = 256u * 1024; // bound at 256 KiB

// Target addresses, matching Linux hif_usb.h. Every FIRMWARE_DOWNLOAD
// chunk is written at kAthHtcDownloadBase + offset for BOTH chips
// (Linux AR9271_FIRMWARE, used for AR7010 too); only the
// FIRMWARE_DOWNLOAD_COMP request differs, carrying the chip's text
// (entry) address: AR9271_FIRMWARE_TEXT / AR7010_FIRMWARE_TEXT.
inline constexpr u32 kAthHtcDownloadBase = 0x00501000u;
inline constexpr u32 kAthHtcEntryAddrAr9271 = 0x00903000u;
inline constexpr u32 kAthHtcEntryAddrAr7010 = 0x00906000u;

// USB control transfer chunk size used by the HTC firmware download
// protocol. Devices accept up to 4 KiB per FIRMWARE_DOWNLOAD request.
inline constexpr u32 kAthHtcDownloadChunkBytes = 4096;

struct AthHtcFirmwareParsed
{
    bool valid;
    AthHtcTarget target;
    u32 declared_size;
    u32 load_address;     // download base (kAthHtcDownloadBase for every target)
    u32 entry_address;    // target's text/entry address, sent with FIRMWARE_DOWNLOAD_COMP
    u32 fletcher32;       // payload Fletcher-32 (little-endian 16-bit words)
    u32 chunk_count;      // ceil(declared_size / kAthHtcDownloadChunkBytes)
    u32 tail_chunk_bytes; // bytes in the final chunk (< or == chunk size)
};

/// Validate an ath9k_htc firmware blob for the `expected` target (the
/// chip matched by USB VID/PID) and populate `parsed`; `parsed.target`
/// is `expected`, `parsed.load_address` the shared download base and
/// `parsed.entry_address` that chip's entry address.
/// Returns `InvalidArgument` for null args or an `Unknown` target,
/// `Corrupt` if the size is outside `[kAthHtcMinBytes, kAthHtcMaxBytes]`
/// or outside `expected`'s size band (a blob built for the other chip).
/// Length-only validation is intentional: the blob has no on-disk
/// identifier because the bootrom does not inspect it before copying it
/// into target SRAM.
::duetos::core::Result<void> AthHtcFirmwareParse(const u8* blob, u32 blob_size, AthHtcTarget expected,
                                                 AthHtcFirmwareParsed* parsed);

/// True iff `blob_size` is inside the size band observed for `target`'s
/// firmware builds. The bands overlap, so this answers "plausible for
/// this chip", never "which chip". False for `Unknown`.
bool AthHtcSizeFitsTarget(AthHtcTarget target, u32 blob_size);

/// Map a target enum to the text/entry address its bootrom starts at
/// on FIRMWARE_DOWNLOAD_COMP. Returns 0 for `Unknown`.
u32 AthHtcEntryAddressForTarget(AthHtcTarget target);

const char* AthHtcTargetName(AthHtcTarget target);

void AthHtcFirmwareLog(const AthHtcFirmwareParsed& parsed);

void AthHtcFirmwareSelfTest();

} // namespace duetos::drivers::net
