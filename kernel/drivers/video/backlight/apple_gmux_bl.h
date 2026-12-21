#pragma once

#include "drivers/video/backlight/backlight_core.h"
#include "util/types.h"

/*
 * DuetOS -- Apple gmux backlight (dual-GPU MacBook Pro / iMac).
 *
 * Sources (Linux, torvalds/master):
 *   - include/linux/apple-gmux.h: GMUX_ACPI_HID "APP000B", GMUX_PORT_*,
 *     GMUX_MIN_IO_LEN, apple_gmux_is_indexed(), apple_gmux_detect().
 *   - drivers/platform/x86/apple-gmux.c: gmux_pio_read32/write32,
 *     gmux_index_wait_ready/complete, gmux_index_read32/write32,
 *     GMUX_BRIGHTNESS_MASK (0x00ffffff), gmux_probe() max-brightness read and
 *     cap, gmux_get_brightness()/gmux_update_status().
 *
 * All three flavours are implemented: classic PIO and indexed through
 * `GmuxPort` here (I/O ports), and the MMIO gmux (T2-era Macs,
 * APPLE_GMUX_TYPE_MMIO) through `GmuxMmioPort` in apple_gmux_mmio.h.
 *
 * Port I/O is abstracted by `GmuxIoOps` so the protocol is host-testable.
 */

namespace duetos::drivers::video::backlight
{

inline constexpr const char* kGmuxAcpiHid = "APP000B";         // GMUX_ACPI_HID
inline constexpr u16 kGmuxPortVersionMajor = 0x04u;            // GMUX_PORT_VERSION_MAJOR
inline constexpr u16 kGmuxPortVersionMinor = 0x05u;            // GMUX_PORT_VERSION_MINOR
inline constexpr u16 kGmuxPortVersionRelease = 0x06u;          // GMUX_PORT_VERSION_RELEASE
inline constexpr u16 kGmuxPortMaxBrightness = 0x70u;           // GMUX_PORT_MAX_BRIGHTNESS
inline constexpr u16 kGmuxPortBrightness = 0x74u;              // GMUX_PORT_BRIGHTNESS
inline constexpr u16 kGmuxPortValue = 0xC2u;                   // GMUX_PORT_VALUE
inline constexpr u16 kGmuxPortRead = 0xD0u;                    // GMUX_PORT_READ
inline constexpr u16 kGmuxPortWrite = 0xD4u;                   // GMUX_PORT_WRITE
inline constexpr u16 kGmuxMinIoLen = kGmuxPortBrightness + 4u; // GMUX_MIN_IO_LEN
inline constexpr u32 kGmuxBrightnessMask = 0x00FFFFFFu;        // GMUX_BRIGHTNESS_MASK
inline constexpr u32 kGmuxMaxBrightness = kGmuxBrightnessMask; // GMUX_MAX_BRIGHTNESS
inline constexpr u32 kGmuxIndexWaitIters = 200u;               // `int i = 200` in gmux_index_wait_*
inline constexpr u32 kGmuxIndexWaitUs = 100u;                  // udelay(100)

/// ACPI EISAID compression (ACPI 6.5 19.6.42 EISAID macro): three 5-bit
/// letters + four hex digits, stored as the little-endian dword of the byte
/// sequence. Returns 0 for a malformed 7-character ID.
constexpr u32 AcpiEisaIdEncode(const char* id)
{
    if (id == nullptr)
        return 0u;
    for (u32 i = 0u; i < 7u; ++i)
    {
        if (id[i] == '\0')
            return 0u;
    }
    if (id[7] != '\0')
        return 0u;
    u32 letters = 0u;
    for (u32 i = 0u; i < 3u; ++i)
    {
        const char c = id[i];
        if (c < 'A' || c > 'Z')
            return 0u;
        letters = (letters << 5u) | static_cast<u32>(c - 0x40);
    }
    u32 prod = 0u;
    for (u32 i = 3u; i < 7u; ++i)
    {
        const char c = id[i];
        u32 nib = 0u;
        if (c >= '0' && c <= '9')
            nib = static_cast<u32>(c - '0');
        else if (c >= 'A' && c <= 'F')
            nib = static_cast<u32>(c - 'A') + 10u;
        else
            return 0u;
        prod = (prod << 4u) | nib;
    }
    const u32 b0 = (letters >> 8u) & 0xFFu;
    const u32 b1 = letters & 0xFFu;
    const u32 b2 = (prod >> 8u) & 0xFFu;
    const u32 b3 = prod & 0xFFu;
    return b0 | (b1 << 8u) | (b2 << 16u) | (b3 << 24u);
}

struct GmuxCrsResources
{
    u16 io_base;
    u16 io_len;
    u64 mem_base;
    u32 mem_len;
    bool has_io;
    bool has_mem;
};

/// Parse an ACPI `_CRS` resource template (ACPI 6.5 6.4.2/6.4.3) for the
/// first I/O range (I/O Port 0x47 / Fixed I/O 0x4B) and the first memory
/// range (Memory32Fixed 0x86 / Memory32 0x85 / DWord 0x87 or QWord 0x8A
/// address space with resource type 0 = memory; ACPI 6.5 6.4.3.5). A QWord
/// length above 32 bits saturates `mem_len`. Returns false on a truncated
/// or unterminated template.
constexpr bool GmuxParseCrs(const u8* buf, u32 len, GmuxCrsResources* out)
{
    if (buf == nullptr || out == nullptr)
        return false;
    *out = GmuxCrsResources{};
    u32 pos = 0u;
    while (pos < len)
    {
        const u8 tag = buf[pos];
        if ((tag & 0x80u) == 0u)
        {
            const u32 item = (tag >> 3u) & 0x0Fu;
            const u32 ilen = tag & 0x07u;
            if (ilen > len - pos - 1u)
                return false;
            if (item == 0x0Fu)
                return true; // End Tag
            if (item == 0x08u && ilen == 7u && !out->has_io)
            {
                // I/O Port: [1] info, [2..3] min base, [4..5] max base, [6] align, [7] length
                out->io_base = static_cast<u16>(buf[pos + 2u] | (static_cast<u32>(buf[pos + 3u]) << 8u));
                out->io_len = buf[pos + 7u];
                out->has_io = out->io_len != 0u;
            }
            else if (item == 0x09u && ilen == 3u && !out->has_io)
            {
                // Fixed I/O: [1..2] 10-bit base, [3] length
                out->io_base = static_cast<u16>((buf[pos + 1u] | (static_cast<u32>(buf[pos + 2u]) << 8u)) & 0x03FFu);
                out->io_len = buf[pos + 3u];
                out->has_io = out->io_len != 0u;
            }
            pos += 1u + ilen;
        }
        else
        {
            if (len - pos < 3u)
                return false;
            const u32 ilen = static_cast<u32>(buf[pos + 1u]) | (static_cast<u32>(buf[pos + 2u]) << 8u);
            if (ilen > len - pos - 3u)
                return false;
            const u8 item = static_cast<u8>(tag & 0x7Fu);
            const u32 body = pos + 3u;
            if (item == 0x06u && ilen == 9u && !out->has_mem)
            {
                // Memory32Fixed: [0] info, [1..4] base, [5..8] length
                u32 base = 0u;
                u32 mlen = 0u;
                for (u32 k = 0u; k < 4u; ++k)
                {
                    base |= static_cast<u32>(buf[body + 1u + k]) << (8u * k);
                    mlen |= static_cast<u32>(buf[body + 5u + k]) << (8u * k);
                }
                if (mlen != 0u)
                {
                    if (static_cast<u64>(base) + static_cast<u64>(mlen) > 0x100000000ull)
                        return false;
                    out->mem_base = base;
                    out->mem_len = mlen;
                    out->has_mem = true;
                }
            }
            else if (item == 0x05u && ilen == 17u && !out->has_mem)
            {
                // Memory32: [0] info, [1..4] min, [5..8] max, [9..12] align, [13..16] length
                u32 min_base = 0u;
                u32 max_base = 0u;
                u32 mlen = 0u;
                for (u32 k = 0u; k < 4u; ++k)
                {
                    min_base |= static_cast<u32>(buf[body + 1u + k]) << (8u * k);
                    max_base |= static_cast<u32>(buf[body + 5u + k]) << (8u * k);
                    mlen |= static_cast<u32>(buf[body + 13u + k]) << (8u * k);
                }
                if (mlen != 0u)
                {
                    if (min_base != max_base || static_cast<u64>(min_base) + static_cast<u64>(mlen) > 0x100000000ull)
                        return false;
                    out->mem_base = min_base;
                    out->mem_len = mlen;
                    out->has_mem = true;
                }
            }
            else if (item == 0x07u && ilen >= 23u && buf[body] == 0u && !out->has_mem)
            {
                // DWord Address Space, memory: [0] type, [1] flags, [2] type
                // flags, [3..6] granularity, [7..10] min, [11..14] max,
                // [15..18] translation, [19..22] length. Reject translated or
                // non-fixed ranges instead of silently dropping `_TRA`.
                const u8 gflags = buf[body + 1u];
                const u8 tflags = buf[body + 2u];
                u32 min_addr = 0u;
                u32 max_addr = 0u;
                u32 tra = 0u;
                u32 mlen = 0u;
                for (u32 k = 0u; k < 4u; ++k)
                {
                    min_addr |= static_cast<u32>(buf[body + 7u + k]) << (8u * k);
                    max_addr |= static_cast<u32>(buf[body + 11u + k]) << (8u * k);
                    tra |= static_cast<u32>(buf[body + 15u + k]) << (8u * k);
                    mlen |= static_cast<u32>(buf[body + 19u + k]) << (8u * k);
                }
                if (mlen != 0u)
                {
                    if ((gflags & 0x0Cu) != 0x0Cu || (tflags & 0x20u) != 0u || tra != 0u || max_addr < min_addr ||
                        static_cast<u64>(max_addr) - static_cast<u64>(min_addr) != static_cast<u64>(mlen) - 1ull ||
                        static_cast<u64>(min_addr) + static_cast<u64>(mlen) > 0x100000000ull)
                        return false;
                    out->mem_base = min_addr;
                    out->mem_len = mlen;
                    out->has_mem = true;
                }
            }
            else if (item == 0x0Au && ilen >= 43u && buf[body] == 0u && !out->has_mem)
            {
                // QWord Address Space, memory: [0] type, [1] flags, [2] type
                // flags, [3..10] granularity, [11..18] min, [19..26] max,
                // [27..34] translation, [35..42] length. Reject translated or
                // non-fixed ranges instead of silently dropping `_TRA`.
                const u8 gflags = buf[body + 1u];
                const u8 tflags = buf[body + 2u];
                u64 min_addr = 0u;
                u64 max_addr = 0u;
                u64 tra = 0u;
                u64 mlen = 0u;
                for (u32 k = 0u; k < 8u; ++k)
                {
                    min_addr |= static_cast<u64>(buf[body + 11u + k]) << (8u * k);
                    max_addr |= static_cast<u64>(buf[body + 19u + k]) << (8u * k);
                    tra |= static_cast<u64>(buf[body + 27u + k]) << (8u * k);
                    mlen |= static_cast<u64>(buf[body + 35u + k]) << (8u * k);
                }
                if (mlen != 0u)
                {
                    if ((gflags & 0x0Cu) != 0x0Cu || (tflags & 0x20u) != 0u || tra != 0ull || max_addr < min_addr ||
                        (max_addr - min_addr) != (mlen - 1ull))
                        return false;
                    out->mem_base = min_addr;
                    out->mem_len = (mlen > 0xFFFFFFFFull) ? 0xFFFFFFFFu : static_cast<u32>(mlen);
                    out->has_mem = true;
                }
            }
            pos += 3u + ilen;
        }
    }
    return false;
}

enum class GmuxType : u8
{
    None = 0,
    Pio = 1,     // APPLE_GMUX_TYPE_PIO ("classic")
    Indexed = 2, // APPLE_GMUX_TYPE_INDEXED
    Mmio = 3,    // APPLE_GMUX_TYPE_MMIO (apple_gmux_mmio.h)
};

struct GmuxIoOps
{
    u8 (*inb)(void* ctx, u16 port);
    u32 (*inl)(void* ctx, u16 port);
    void (*outb)(void* ctx, u16 port, u8 value);
    void (*udelay)(void* ctx, u32 us);
    void* ctx;
};

/// Port-I/O gmux protocol. Owner: apple_gmux_bl.cpp static state. Callers
/// serialise (Linux holds gmux_data->index_lock; DuetOS holds the backlight
/// I/O mutex).
struct GmuxPort
{
    GmuxIoOps io;
    u16 base;
    u16 len;
    GmuxType type;
    u8 _pad[3];

    /// apple_gmux_detect() for an I/O resource: needs len >= GMUX_MIN_IO_LEN;
    /// version bytes all 0xff means "absent or indexed"; indexed is confirmed
    /// by the 0xaa/0x55 handshake on ports +0xcc..+0xce.
    GmuxType Detect(const GmuxIoOps& ops, u16 io_base, u16 io_len)
    {
        io = ops;
        base = io_base;
        len = io_len;
        type = GmuxType::None;
        if (io.inb == nullptr || io.inl == nullptr || io.outb == nullptr || io.udelay == nullptr)
            return type;
        if (io_len < kGmuxMinIoLen)
            return type;
        const u8 maj = io.inb(io.ctx, Port(kGmuxPortVersionMajor));
        const u8 mnr = io.inb(io.ctx, Port(kGmuxPortVersionMinor));
        const u8 rel = io.inb(io.ctx, Port(kGmuxPortVersionRelease));
        if (maj == 0xFFu && mnr == 0xFFu && rel == 0xFFu)
        {
            if (IsIndexed())
                type = GmuxType::Indexed;
            return type;
        }
        type = GmuxType::Pio;
        return type;
    }

    u32 Read32(u16 port)
    {
        if (type == GmuxType::Pio)
            return io.inl(io.ctx, Port(port)); // gmux_pio_read32
        if (type == GmuxType::Indexed)
        {
            // gmux_index_read32
            (void)IndexWaitReady();
            io.outb(io.ctx, Port(kGmuxPortRead), static_cast<u8>(port & 0xFFu));
            (void)IndexWaitComplete();
            return io.inl(io.ctx, Port(kGmuxPortValue));
        }
        return 0xFFFFFFFFu;
    }

    void Write32(u16 port, u32 val)
    {
        if (type == GmuxType::Pio)
        {
            // gmux_pio_write32: byte-wise to port + i
            for (u16 i = 0u; i < 4u; ++i)
                io.outb(io.ctx, Port(static_cast<u16>(port + i)), static_cast<u8>((val >> (i * 8u)) & 0xFFu));
            return;
        }
        if (type == GmuxType::Indexed)
        {
            // gmux_index_write32: value bytes to GMUX_PORT_VALUE + i, then
            // the port index to GMUX_PORT_WRITE.
            for (u16 i = 0u; i < 4u; ++i)
                io.outb(io.ctx, Port(static_cast<u16>(kGmuxPortValue + i)), static_cast<u8>((val >> (i * 8u)) & 0xFFu));
            (void)IndexWaitReady();
            io.outb(io.ctx, Port(kGmuxPortWrite), static_cast<u8>(port & 0xFFu));
            (void)IndexWaitComplete();
        }
    }

  private:
    u16 Port(u16 off) const { return static_cast<u16>(base + off); }

    // apple_gmux_is_indexed()
    bool IsIndexed()
    {
        io.outb(io.ctx, Port(0xCCu), 0xAAu);
        io.outb(io.ctx, Port(0xCDu), 0x55u);
        io.outb(io.ctx, Port(0xCEu), 0x00u);
        const u32 lo = io.inb(io.ctx, Port(0xCCu));
        const u32 hi = io.inb(io.ctx, Port(0xCDu));
        return (lo | (hi << 8u)) == 0x55AAu;
    }

    // gmux_index_wait_ready()
    bool IndexWaitReady()
    {
        u32 i = kGmuxIndexWaitIters;
        u8 gwr = io.inb(io.ctx, Port(kGmuxPortWrite));
        while (i != 0u && (gwr & 0x01u) != 0u)
        {
            (void)io.inb(io.ctx, Port(kGmuxPortRead));
            gwr = io.inb(io.ctx, Port(kGmuxPortWrite));
            io.udelay(io.ctx, kGmuxIndexWaitUs);
            --i;
        }
        return i != 0u;
    }

    // gmux_index_wait_complete()
    bool IndexWaitComplete()
    {
        u32 i = kGmuxIndexWaitIters;
        u8 gwr = io.inb(io.ctx, Port(kGmuxPortWrite));
        while (i != 0u && (gwr & 0x01u) == 0u)
        {
            gwr = io.inb(io.ctx, Port(kGmuxPortWrite));
            io.udelay(io.ctx, kGmuxIndexWaitUs);
            --i;
        }
        if ((gwr & 0x01u) != 0u)
            (void)io.inb(io.ctx, Port(kGmuxPortRead));
        return i != 0u;
    }
};

/// gmux_probe(): max brightness from GMUX_PORT_MAX_BRIGHTNESS, capped at
/// GMUX_MAX_BRIGHTNESS. 0 (or all-ones from a dead bus) is unusable.
constexpr u32 GmuxSanitizeMax(u32 raw_max)
{
    if (raw_max == 0u || raw_max == 0xFFFFFFFFu)
        return 0u;
    return (raw_max > kGmuxMaxBrightness) ? kGmuxMaxBrightness : raw_max;
}

// ---------------------------------------------------------------------------
// Runtime (kernel only; implemented in apple_gmux_bl.cpp)
// ---------------------------------------------------------------------------

struct AppleGmuxProbeInfo
{
    bool acpi_device; // an APP000B device was found
    GmuxType type;    // detected flavour
    u16 io_base;
    u16 io_len;
    u64 mem_base; // `_CRS` memory resource base (MMIO gmux only)
    u32 mem_len;  // `_CRS` memory resource length (MMIO gmux only)
};

/// Find the APP000B ACPI device, parse `_CRS`, detect a PIO / indexed gmux
/// on its I/O range or, with no usable I/O range, an MMIO gmux on its first
/// memory range, and fill a Platform-type descriptor. Detection only reads;
/// no gmux register is written until a brightness set. Process context
/// (AML + port I/O / MMIO).
bool AppleGmuxBacklightProbe(BacklightDeviceDesc* out_desc, AppleGmuxProbeInfo* out_info);

void AppleGmuxBacklightReset();

} // namespace duetos::drivers::video::backlight
