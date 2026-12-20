#pragma once

#include "util/types.h"

/*
 * DuetOS -- Apple gmux MMIO flavour (T2-era Macs, APPLE_GMUX_TYPE_MMIO).
 *
 * Sources (Linux, torvalds/master):
 *   - include/linux/apple-gmux.h: GMUX_MMIO_PORT_SELECT (0x0e),
 *     GMUX_MMIO_COMMAND_SEND (0x0f), GMUX_MMIO_READ (0x00), GMUX_MMIO_WRITE
 *     (0x40), apple_gmux_is_mmio() (ioremap of 16 bytes at the first memory
 *     resource; COMMAND_SEND == 0xff means no gmux decodes the window).
 *   - drivers/platform/x86/apple-gmux.c: gmux_mmio_wait() (`int i = 200`,
 *     udelay(100)), gmux_mmio_read32() / gmux_mmio_write32() (data register
 *     at +0, big-endian: ioread32be / iowrite32be), and gmux_probe():
 *     MMIO_GMUX_MAX_BRIGHTNESS 0xffff is forced for every MMIO gmux (some
 *     iMacs report 0x03ff in GMUX_PORT_MAX_BRIGHTNESS), so the maximum is a
 *     constant, never read from the device.
 *
 * Deliberate divergences from Linux:
 *   - Write32 waits for COMMAND_SEND idle before writing the data register
 *     (Linux's write32 skips the pre-wait; its write8 has it). Read-only,
 *     and it keeps a value from landing under a command still in flight.
 *   - A wait timeout fails closed (Read32 -> kGmuxMmioError, Write32 ->
 *     false) where Linux ignores gmux_mmio_wait()'s return value.
 *
 * Window access goes through `GmuxMmioOps`, so the protocol is host-tested
 * against a fake 16-byte window (tests/host/test_backlight_drivers.cpp).
 * Not verified on Apple hardware.
 *
 * Concurrency: callers serialise (backlight I/O mutex in
 * kernel/drivers/power/backlight.cpp, the role of Linux's index_lock).
 * No allocation; a command is at most 2 x 200 polls of 100 us.
 */

namespace duetos::drivers::video::backlight
{

inline constexpr u32 kGmuxMmioPortSelect = 0x0Eu;       // GMUX_MMIO_PORT_SELECT
inline constexpr u32 kGmuxMmioCommandSend = 0x0Fu;      // GMUX_MMIO_COMMAND_SEND
inline constexpr u8 kGmuxMmioRead = 0x00u;              // GMUX_MMIO_READ
inline constexpr u8 kGmuxMmioWrite = 0x40u;             // GMUX_MMIO_WRITE
inline constexpr u32 kGmuxMmioWindowLen = 0x10u;        // ioremap(iostart, 16)
inline constexpr u32 kGmuxMmioWaitIters = 200u;         // `int i = 200` in gmux_mmio_wait
inline constexpr u32 kGmuxMmioWaitUs = 100u;            // udelay(100)
inline constexpr u32 kGmuxMmioMaxBrightness = 0xFFFFu;  // MMIO_GMUX_MAX_BRIGHTNESS
inline constexpr u32 kGmuxMmioError = 0xFFFFFFFFu;      // the sentinel GmuxGet rejects
inline constexpr u64 kGmuxMmioMaxPhysAddr = 1ull << 52; // paging.cpp MapPage physical-address ceiling (52-bit)

constexpr u32 GmuxBswap32(u32 v)
{
    return ((v & 0x000000FFu) << 24u) | ((v & 0x0000FF00u) << 8u) | ((v & 0x00FF0000u) >> 8u) |
           ((v & 0xFF000000u) >> 24u);
}
static_assert(GmuxBswap32(0x11223344u) == 0x44332211u, "gmux bswap32");

/// Where to map the gmux window: the page holding `phys`, the window's
/// offset in it, and how many bytes to map so all 16 window bytes are
/// covered (two pages when the window straddles a boundary). Fails closed
/// unless `mem_len` covers the full 16-byte register window (including
/// `PORT_SELECT` at +0x0e and `COMMAND_SEND` at +0x0f), `phys` is 4-byte
/// aligned for the 32-bit data register at +0x00, `page_size` is a valid
/// power of two covering the window without overflow, and the resource
/// range does not wrap the 64-bit physical address space.
constexpr bool GmuxMmioMapPlan(u64 phys, u32 mem_len, u64 page_size, u64* page_out, u64* off_out, u64* bytes_out)
{
    if (phys == 0u || (phys & 0x3u) != 0u || mem_len < kGmuxMmioWindowLen || page_size < kGmuxMmioWindowLen ||
        page_size > (1ull << 62) || (page_size & (page_size - 1u)) != 0u || phys > ~0ull - static_cast<u64>(mem_len))
        return false;
    const u64 page = phys & ~(page_size - 1u);
    const u64 off = phys - page;
    const u64 bytes = (off + kGmuxMmioWindowLen + page_size - 1u) & ~(page_size - 1u);
    if (bytes == 0u || page > ~0ull - bytes || page >= kGmuxMmioMaxPhysAddr || bytes > kGmuxMmioMaxPhysAddr - page)
        return false;
    if (page_out != nullptr)
        *page_out = page;
    if (off_out != nullptr)
        *off_out = off;
    if (bytes_out != nullptr)
        *bytes_out = bytes;
    return true;
}

/// Byte-offset accessors for the 16-byte gmux window. `read32`/`write32`
/// are native (little-endian) 32-bit accesses at the given offset; the
/// big-endian conversion lives in GmuxMmioPort. Not owned: `ctx` must
/// outlive the port.
struct GmuxMmioOps
{
    u8 (*read8)(void* ctx, u32 off);
    u32 (*read32)(void* ctx, u32 off);
    void (*write8)(void* ctx, u32 off, u8 v);
    void (*write32)(void* ctx, u32 off, u32 v);
    void (*udelay)(void* ctx, u32 us);
    void* ctx;
};

constexpr bool GmuxMmioOpsValid(const GmuxMmioOps& o)
{
    return o.read8 != nullptr && o.read32 != nullptr && o.write8 != nullptr && o.write32 != nullptr &&
           o.udelay != nullptr;
}

/// apple_gmux_is_mmio(): an idle gmux reads 0x00 in COMMAND_SEND (or one of
/// 0x01/0x04/0x41/0x44 mid-command); 0xFF means nothing decodes the window.
/// Reads one byte, writes nothing.
inline bool GmuxMmioDetect(const GmuxMmioOps& ops)
{
    return GmuxMmioOpsValid(ops) && ops.read8(ops.ctx, kGmuxMmioCommandSend) != 0xFFu;
}

/// MMIO gmux protocol. Owner: apple_gmux_bl.cpp static state (trivially
/// copyable; holds no resource). Const methods: they change device state,
/// not the object.
class GmuxMmioPort
{
  public:
    /// Bind the accessors and run apple_gmux_is_mmio(). Read-only.
    bool Attach(const GmuxMmioOps& ops)
    {
        m_ops = ops;
        m_ready = GmuxMmioDetect(ops);
        return m_ready;
    }

    bool Ready() const { return m_ready; }

    /// gmux_mmio_read32(). kGmuxMmioError when the device stays busy.
    u32 Read32(u16 port) const
    {
        if (!m_ready || !Wait())
            return kGmuxMmioError;
        m_ops.write8(m_ops.ctx, kGmuxMmioPortSelect, static_cast<u8>(port & 0xFFu));
        m_ops.write8(m_ops.ctx, kGmuxMmioCommandSend, static_cast<u8>(kGmuxMmioRead | 4u)); // | sizeof(u32)
        if (!Wait())
            return kGmuxMmioError;
        return GmuxBswap32(m_ops.read32(m_ops.ctx, 0u)); // ioread32be(iomem_base)
    }

    /// gmux_mmio_write32() plus the pre-wait. False when the device stays
    /// busy (before the command: nothing was written; after it: the command
    /// was issued but its completion was never seen).
    bool Write32(u16 port, u32 value) const
    {
        if (!m_ready || !Wait())
            return false;
        m_ops.write32(m_ops.ctx, 0u, GmuxBswap32(value)); // iowrite32be(val, iomem_base)
        m_ops.write8(m_ops.ctx, kGmuxMmioPortSelect, static_cast<u8>(port & 0xFFu));
        m_ops.write8(m_ops.ctx, kGmuxMmioCommandSend, static_cast<u8>(kGmuxMmioWrite | 4u)); // | sizeof(u32)
        return Wait();
    }

  private:
    /// gmux_mmio_wait(): poll COMMAND_SEND until it reads 0, at most
    /// kGmuxMmioWaitIters delays of kGmuxMmioWaitUs.
    bool Wait() const
    {
        u8 busy = m_ops.read8(m_ops.ctx, kGmuxMmioCommandSend);
        for (u32 i = kGmuxMmioWaitIters; i != 0u && busy != 0u; --i)
        {
            m_ops.udelay(m_ops.ctx, kGmuxMmioWaitUs);
            busy = m_ops.read8(m_ops.ctx, kGmuxMmioCommandSend);
        }
        return busy == 0u;
    }

    GmuxMmioOps m_ops{};
    bool m_ready = false;
};

} // namespace duetos::drivers::video::backlight
