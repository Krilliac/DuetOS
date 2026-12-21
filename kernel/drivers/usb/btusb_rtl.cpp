#include "drivers/usb/btusb_rtl.h"

namespace duetos::drivers::usb::rtl
{

namespace
{

constexpr u8 kMagic[8] = {'R', 'e', 'a', 'l', 't', 'e', 'c', 'h'};
constexpr u8 kExtSig[4] = {0x51u, 0x04u, 0xFDu, 0x77u};
constexpr u32 kHeaderBytes = 14u;

u16 Le16(const u8* p)
{
    return static_cast<u16>(static_cast<u16>(p[0]) | (static_cast<u16>(p[1]) << 8u));
}

u32 Le32(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8u) | (static_cast<u32>(p[2]) << 16u) |
           (static_cast<u32>(p[3]) << 24u);
}

struct ProjectRom
{
    u8 project_id;
    u16 rom_lmp_subver;
};

// Only projects whose silicon is in btusb's vendor table (epatch v1).
constexpr ProjectRom kProjects[] = {
    {10u, 0x8821u}, // RTL8821C
    {13u, 0x8822u}, // RTL8822C
    {18u, 0x8852u}, // RTL8852A
    {20u, 0x8852u}, // RTL8852B
};

} // namespace

u16 ProjectRomLmpSubver(u8 project_id)
{
    for (const ProjectRom& p : kProjects)
    {
        if (p.project_id == project_id)
            return p.rom_lmp_subver;
    }
    return 0u;
}

bool IsKnownRomLmpSubver(u16 lmp_subver)
{
    for (const ProjectRom& p : kProjects)
    {
        if (p.rom_lmp_subver == lmp_subver)
            return true;
    }
    return false;
}

bool EpatchProjectId(const u8* blob, u32 len, u8* out_project_id)
{
    if (blob == nullptr || out_project_id == nullptr || len < kHeaderBytes + 1u + sizeof(kExtSig))
        return false;
    for (u32 i = 0u; i < sizeof(kExtSig); ++i)
    {
        if (blob[len - sizeof(kExtSig) + i] != kExtSig[i])
            return false;
    }
    // `pos` is one past the next byte to read backward.
    // Record layout (low -> high address): [data[length]] [length] [opcode].
    // End-of-records sentinel is a single 0xFF opcode byte.
    u32 pos = len - static_cast<u32>(sizeof(kExtSig));
    while (pos > kHeaderBytes)
    {
        const u8 opcode = blob[--pos];
        if (opcode == 0xFFu)
            return false;
        if (pos <= kHeaderBytes)
            return false;
        const u8 length = blob[--pos];
        if (length == 0u || length > pos - kHeaderBytes)
            return false;
        if (opcode == 0x00u && length == 1u)
        {
            *out_project_id = blob[pos - 1u];
            return true;
        }
        pos -= length;
    }
    return false;
}

bool EpatchSelect(const u8* blob, u32 len, u8 rom_version, EpatchSelection* out)
{
    if (out == nullptr)
        return false;
    *out = {};
    if (blob == nullptr || len < kHeaderBytes)
        return false;
    for (u32 i = 0u; i < sizeof(kMagic); ++i)
    {
        if (blob[i] != kMagic[i])
            return false;
    }
    u8 project = 0u;
    if (!EpatchProjectId(blob, len, &project))
        return false;
    const u16 rom_lmp = ProjectRomLmpSubver(project);
    if (rom_lmp == 0u)
        return false;
    const u32 num = Le16(blob + 12u);
    const u64 table_end = static_cast<u64>(kHeaderBytes) + static_cast<u64>(num) * 8u;
    if (num == 0u || table_end > len)
        return false;
    const u8* chip_ids = blob + kHeaderBytes;
    const u8* lens = chip_ids + 2u * num;
    const u8* offs = chip_ids + 4u * num;
    const u16 want_chip = static_cast<u16>(static_cast<u16>(rom_version) + 1u);
    for (u32 i = 0u; i < num; ++i)
    {
        if (Le16(chip_ids + 2u * i) != want_chip)
            continue;
        const u32 plen = Le16(lens + 2u * i);
        const u32 poff = Le32(offs + 4u * i);
        if (plen < 4u || poff < table_end || poff > len || plen > len - poff)
            return false;
        out->valid = true;
        out->project_id = project;
        out->rom_lmp_subver = rom_lmp;
        out->fw_version = Le32(blob + 8u);
        out->patch_offset = poff;
        out->patch_len = plen;
        return true;
    }
    return false;
}

u32 FragmentCount(const EpatchSelection& sel)
{
    if (!sel.valid)
        return 0u;
    // len / 252 + 1: the final fragment carries len % 252 bytes (possibly 0)
    // and the 0x80 end flag.
    return sel.patch_len / kFragBytes + 1u;
}

u8 FragmentIndex(u32 frag, u32 frag_count)
{
    // 0, then 1..0x7F repeating: never 0 and never 0x80 mid-stream.
    u8 index = (frag == 0u) ? 0u : static_cast<u8>(((frag - 1u) % 0x7Fu) + 1u);
    if (frag_count != 0u && frag == frag_count - 1u)
        index = static_cast<u8>(index | 0x80u);
    return index;
}

u32 BuildDownloadCmd(const u8* blob, u32 len, const EpatchSelection& sel, u32 frag, u8* out, u32 cap)
{
    if (blob == nullptr || out == nullptr || !sel.valid || sel.patch_len < 4u || sel.patch_offset > len ||
        sel.patch_len > len - sel.patch_offset)
        return 0u;
    const u32 count = FragmentCount(sel);
    if (frag >= count)
        return 0u;
    const u32 start = frag * kFragBytes;
    const u32 n = (frag == count - 1u) ? (sel.patch_len % kFragBytes) : kFragBytes;
    if (cap < 4u + n)
        return 0u;
    out[0] = static_cast<u8>(kOpDownload & 0xFFu);
    out[1] = static_cast<u8>(kOpDownload >> 8u);
    out[2] = static_cast<u8>(1u + n);
    out[3] = FragmentIndex(frag, count);
    // The image's last 4 bytes carry fw_version (LE) instead of the body bytes.
    const u32 version_at = sel.patch_len - 4u;
    for (u32 i = 0u; i < n; ++i)
    {
        const u32 img = start + i;
        out[4u + i] = (img < version_at) ? blob[sel.patch_offset + img]
                                         : static_cast<u8>(sel.fw_version >> (8u * (img - version_at)));
    }
    return 4u + n;
}

u32 BuildReadRomVersionCmd(u8* out, u32 cap)
{
    if (out == nullptr || cap < 3u)
        return 0u;
    out[0] = static_cast<u8>(kOpReadRomVersion & 0xFFu);
    out[1] = static_cast<u8>(kOpReadRomVersion >> 8u);
    out[2] = 0u;
    return 3u;
}

bool ParseReadRomVersion(const u8* rp, u32 rp_len, u8* out_rom_version)
{
    if (rp == nullptr || out_rom_version == nullptr || rp_len < 2u || rp[0] != 0u)
        return false;
    *out_rom_version = rp[1];
    return true;
}

} // namespace duetos::drivers::usb::rtl
