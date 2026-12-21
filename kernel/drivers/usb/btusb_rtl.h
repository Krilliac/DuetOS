#pragma once

#include "util/types.h"

/*
 * DuetOS -- Realtek USB Bluetooth RAM-patch ("epatch" v1) selection and
 * HCI download framing. Pure and host-testable; the transport sequence
 * (Reset, Read_Local_Version, Read ROM Version, 0xFC20 fragments,
 * confirm) lives in btusb.cpp (RtlDownloadPatch).
 *
 * File layout:
 *   [0..8)   "Realtech"
 *   [8..12)  fw_version LE32
 *   [12..14) num_patches LE16
 *   [14..)   chip_id[num] LE16, patch_len[num] LE16, patch_off[num] LE32
 *   ...      patch bodies
 *   tail     extension records read BACKWARD from the 4-byte signature
 *            51 04 FD 77: [data[length]] [length u8] [opcode u8].
 *            opcode 0x00 / length 1 = project id; opcode 0xFF = end of records.
 * The patch for a controller is the entry whose chip_id == ROM version + 1.
 * The downloaded image is that body with its last 4 bytes replaced by
 * fw_version (LE). Download: vendor HCI 0xFC20, params {index, <= 252 bytes};
 * FragmentCount = patch_len / 252 + 1 (final fragment carries patch_len % 252
 * bytes, possibly 0); index = 0 for frag 0, then 1..0x7F repeating, with | 0x80
 * on the final fragment.
 *
 * GAP: epatch v2 ("RTBTCore", RTL8852C and later) and the optional
 * rtl_bt/<chip>_config.bin append are not handled -- revisit with an
 * RTL8852CE / a chip that refuses to run without its config blob.
 */

namespace duetos::drivers::usb::rtl
{

inline constexpr u16 kOpReadRomVersion = 0xFC6Du;
inline constexpr u16 kOpDownload = 0xFC20u;
inline constexpr u32 kFragBytes = 252u;
inline constexpr u32 kDownloadCmdMax = 3u + 1u + kFragBytes;

struct EpatchSelection
{
    bool valid;
    u8 project_id;
    u16 rom_lmp_subver; // controller LMP_Subversion while it runs ROM code
    u32 fw_version;
    u32 patch_offset; // file offset of the selected body
    u32 patch_len;    // image bytes (body length from the table, >= 4)
};

/// ROM LMP_Subversion for an epatch project id; 0 = unsupported project.
u16 ProjectRomLmpSubver(u8 project_id);

/// True iff `lmp_subver` matches one of the known unpatched Realtek ROM
/// LMP_Subversion values in the supported project table.
bool IsKnownRomLmpSubver(u16 lmp_subver);

/// Project id from the extension tail. False if the signature is missing,
/// the records are malformed, or no project record precedes end-of-records.
bool EpatchProjectId(const u8* blob, u32 len, u8* out_project_id);

/// Validate the epatch and select the body for `rom_version`.
bool EpatchSelect(const u8* blob, u32 len, u8 rom_version, EpatchSelection* out);

u32 FragmentCount(const EpatchSelection& sel);
u8 FragmentIndex(u32 frag, u32 frag_count);

/// HCI command bytes for download fragment `frag`; 0 on invalid input.
u32 BuildDownloadCmd(const u8* blob, u32 len, const EpatchSelection& sel, u32 frag, u8* out, u32 cap);

u32 BuildReadRomVersionCmd(u8* out, u32 cap);

/// Command_Complete return parameters of 0xFC6D: {status, rom_version}.
bool ParseReadRomVersion(const u8* rp, u32 rp_len, u8* out_rom_version);

} // namespace duetos::drivers::usb::rtl
