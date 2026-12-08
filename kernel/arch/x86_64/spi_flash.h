#pragma once

#include "util/types.h"

/*
 * DuetOS — SPI flash (BIOS) controller status reader, v1.
 *
 * READ-ONLY. Locates the Intel PCH SPI flash controller and reports
 * the flash-configuration lock + descriptor state from its HSFSTS
 * register. It NEVER writes the SPI controller, RCBA, BIOS_CNTL, or
 * flash — writing platform SPI flash bricks the board
 * (wiki/security/Hardware-Safety.md), so this only READS the lock/WP
 * status that firmware left.
 *
 * Paths supported (both strictly read-only):
 *   1. Modern (Skylake / Sunrise-Point and later): SPI controller exposed
 *      as a PCI function at 0:1f.5 (class 0x0C, subclass 0x80), whose BAR0
 *      IS the SPIBAR; HSFSTS_CTL is at SPIBAR+0x04, with FDV (Flash
 *      Descriptor Valid, bit 14) and FLOCKDN (Flash Configuration Lock-Down,
 *      bit 15).
 *   2. Legacy ICH9 / QEMU q35 LPC bridge (0:1f.0, class 0x06, subclass
 *      0x01): read-only PCI config dword at 0xF0 (RCBA — bit 0 Enable,
 *      bits 31:14 16 KiB-aligned physical base); legacy SPIBAR sits at
 *      `RCBA + 0x3800` with HSFS in the low 16 bits of `SPIBAR + 0x04`
 *      (FDV bit 14, FLOCKDN bit 15). Floating all-ones (`0xFFFFFFFF`)
 *      MMIO replies are rejected honestly rather than reported as locked.
 *
 * Non-goals (deliberate, read-only hardware safety):
 *   - JEDEC chip-ID (RDID 0x9F) needs a hardware-sequencing flash cycle
 *     and is intentionally not issued.
 *
 * Context: kernel — runs after PciEnumerate(). Pure decode helpers are
 * freestanding constexpr so host tests verify them without hardware.
 */

namespace duetos::arch
{

inline constexpr u8 kIch9LpcRcbaConfigOffset = 0xF0u;
inline constexpr u32 kIch9RcbaEnableBit = 1u << 0u;
inline constexpr u32 kIch9RcbaBaseMask = 0xFFFFC000u; // bits 31:14 (16 KiB aligned)
inline constexpr u64 kIch9RcbaSpibarOffset = 0x3800ULL;
inline constexpr u64 kSpiHsfsCtlOffset = 0x04ULL;
inline constexpr u32 kSpiHsfsFdvBit = 1u << 14u;
inline constexpr u32 kSpiHsfsFlockdnBit = 1u << 15u;

struct LegacyRcbaDecode
{
    bool valid;      // true iff RCBA bit 0 enable is set and 16 KiB base >= 1 MiB
    u64 rcba_phys;   // decoded 16 KiB-aligned RCRB physical base (0 if !valid)
    u64 spibar_phys; // rcba_phys + 0x3800 (0 if !valid)
};

/// Pure read-only decoder for the Intel ICH9 / QEMU q35 LPC bridge RCBA
/// register (`0:1f.0` PCI config offset `0xF0`).
/// Bit 0 is Enable; bits 31:14 carry the 16 KiB-aligned RCRB physical base;
/// legacy SPIBAR lives at `RCBA + 0x3800`. Fails closed on disabled RCBA,
/// all-ones (`0xFFFFFFFF`), or low-RAM bases (`< 1 MiB`).
constexpr LegacyRcbaDecode SpiDecodeLegacyRcba(u32 rcba_dword)
{
    LegacyRcbaDecode out{};
    if (rcba_dword == 0xFFFFFFFFu || (rcba_dword & kIch9RcbaEnableBit) == 0u)
    {
        return out;
    }
    const u64 base = static_cast<u64>(rcba_dword & kIch9RcbaBaseMask);
    if (base < 0x00100000ULL)
    {
        return out;
    }
    out.valid = true;
    out.rcba_phys = base;
    out.spibar_phys = base + kIch9RcbaSpibarOffset;
    return out;
}

/// True iff a raw HSFSTS/HSFSTS_CTL read looks like a live controller reply
/// rather than floating all-ones (`0xFFFFFFFF`) unbacked MMIO.
constexpr bool SpiHsfsRawPlausible(u32 hsfs_raw)
{
    return hsfs_raw != 0xFFFFFFFFu;
}

/// Pure constexpr decoder for FDV (bit 14) and FLOCKDN (bit 15) in HSFSTS.
constexpr void SpiHsfsDecodePure(u32 hsfs, bool* out_fdv, bool* out_flockdn)
{
    if (out_fdv != nullptr)
    {
        *out_fdv = (hsfs & kSpiHsfsFdvBit) != 0u;
    }
    if (out_flockdn != nullptr)
    {
        *out_flockdn = (hsfs & kSpiHsfsFlockdnBit) != 0u;
    }
}

struct SpiFlashReading
{
    bool valid;          // a PCH SPI controller OR LPC bridge was found
    bool spi_controller; // 0:1f.5-style SPI function (class 0x0C/0x80) found
    bool lpc_present;    // Intel LPC bridge (class 0x06/0x01) found
    bool legacy_rcba;    // SPIBAR decoded via legacy ICH9/Q35 LPC RCBA (0xF0 + 0x3800)
    u16 vendor_id;       // of whichever device matched
    u16 device_id;       //
    u8 bus;              //
    u8 dev;              //
    u8 func;             //
    u64 rcba_phys;       // decoded ICH9 LPC RCBA base (0 if modern 1f.5 or RCBA disabled)
    u64 spibar_phys;     // BAR0 of 1f.5 SPI controller OR RCBA+0x3800 (0 if none)
    bool hsfs_read;      // HSFSTS was mapped + read (and != 0xFFFFFFFF)
    u32 hsfs_raw;        // raw HSFSTS_CTL dword
    bool flockdn;        // Flash Configuration Lock-Down (bit 15)
    bool fdv;            // Flash Descriptor Valid (bit 14)
};

/// Decode the FDV / FLOCKDN bits from an HSFSTS_CTL dword. Exposed for
/// the self-test.
void SpiHsfsDecode(u32 hsfs, bool* out_fdv, bool* out_flockdn);

/// Locate the PCH SPI/LPC device and, read-only, decode SPIBAR + HSFSTS on
/// either the modern 0:1f.5 BAR0 path or the legacy ICH9/Q35 LPC RCBA path.
/// Zeroed (valid=false) when neither device is present.
SpiFlashReading SpiFlashRead();

/// Sample once + log a one-line summary at boot.
void SpiFlashProbe();

/// Pure-math self-test of SpiHsfsDecode and SpiDecodeLegacyRcba. Panics on
/// mismatch; emits one "[spi-flash-selftest] PASS" line.
void SpiFlashSelfTest();

} // namespace duetos::arch
