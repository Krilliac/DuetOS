#include "arch/x86_64/spi_flash.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "drivers/pci/pci.h"
#include "mm/paging.h"

namespace duetos::arch
{

namespace
{
constexpr u16 kVendorIntel = 0x8086;
constexpr u8 kClassSerialBus = 0x0C;
constexpr u8 kSubclassSpi = 0x80; // "other serial bus" — PCH SPI lives here
constexpr u8 kClassBridge = 0x06;
constexpr u8 kSubclassIsa = 0x01; // LPC / ISA bridge
constexpr u64 kHsfsCtlOffset = kSpiHsfsCtlOffset;
constexpr u32 kHsfsFdvBit = kSpiHsfsFdvBit;
constexpr u32 kHsfsFlockdnBit = kSpiHsfsFlockdnBit;
} // namespace

void SpiHsfsDecode(u32 hsfs, bool* out_fdv, bool* out_flockdn)
{
    SpiHsfsDecodePure(hsfs, out_fdv, out_flockdn);
}

SpiFlashReading SpiFlashRead()
{
    namespace pci = duetos::drivers::pci;
    SpiFlashReading r = {};

    const u64 n = pci::PciDeviceCount();
    const pci::Device* spi = nullptr;
    const pci::Device* lpc = nullptr;
    for (u64 i = 0; i < n; ++i)
    {
        const pci::Device& d = pci::PciDevice(i);
        if (d.vendor_id != kVendorIntel)
        {
            continue;
        }
        if (d.class_code == kClassSerialBus && d.subclass == kSubclassSpi && spi == nullptr)
        {
            spi = &d;
        }
        else if (d.class_code == kClassBridge && d.subclass == kSubclassIsa && lpc == nullptr)
        {
            lpc = &d;
        }
    }

    if (spi == nullptr && lpc == nullptr)
    {
        return r; // no Intel PCH SPI/LPC — not an Intel platform we read
    }

    r.valid = true;
    const pci::Device* match = (spi != nullptr) ? spi : lpc;
    r.spi_controller = (spi != nullptr);
    r.lpc_present = (lpc != nullptr);
    r.vendor_id = match->vendor_id;
    r.device_id = match->device_id;
    r.bus = match->addr.bus;
    r.dev = match->addr.device;
    r.func = match->addr.function;

    // Modern path: BAR0 of the 0:1f.5 SPI function is the SPIBAR.
    if (spi != nullptr)
    {
        const pci::Bar bar0 = pci::PciReadBar(spi->addr, 0);
        if (!bar0.is_io && bar0.address != 0 && bar0.size >= 0x40)
        {
            r.spibar_phys = bar0.address;
            void* spibar = mm::MapMmio(bar0.address, 0x1000);
            if (spibar != nullptr)
            {
                const u32 hsfs = *reinterpret_cast<volatile u32*>(static_cast<u8*>(spibar) + kHsfsCtlOffset);
                if (SpiHsfsRawPlausible(hsfs))
                {
                    r.hsfs_read = true;
                    r.hsfs_raw = hsfs;
                    SpiHsfsDecode(hsfs, &r.fdv, &r.flockdn);
                }
            }
        }
    }
    else if (lpc != nullptr)
    {
        // Legacy ICH9 / QEMU q35 read-only path: LPC bridge config 0xF0 (RCBA)
        // bit 0 = Enable, bits 31:14 = 16 KiB RCRB physical base, SPIBAR at +0x3800.
        // Strictly read-only: never writes RCBA, BIOS_CNTL, or any SPI register.
        const u32 rcba_raw = pci::PciConfigRead32(lpc->addr, kIch9LpcRcbaConfigOffset);
        const LegacyRcbaDecode rcba = SpiDecodeLegacyRcba(rcba_raw);
        if (rcba.valid)
        {
            r.legacy_rcba = true;
            r.rcba_phys = rcba.rcba_phys;
            r.spibar_phys = rcba.spibar_phys;
            const u64 page_phys = rcba.spibar_phys & ~0xFFFULL;
            const u64 page_off = rcba.spibar_phys & 0xFFFULL;
            void* page_va = mm::MapMmio(page_phys, 0x1000);
            if (page_va != nullptr)
            {
                const u32 hsfs =
                    *reinterpret_cast<volatile u32*>(static_cast<u8*>(page_va) + page_off + kHsfsCtlOffset);
                if (SpiHsfsRawPlausible(hsfs))
                {
                    r.hsfs_read = true;
                    r.hsfs_raw = hsfs;
                    SpiHsfsDecode(hsfs, &r.fdv, &r.flockdn);
                }
            }
        }
    }
    return r;
}

void SpiFlashProbe()
{
    using arch::SerialWrite;
    const SpiFlashReading r = SpiFlashRead();
    if (!r.valid)
    {
        SerialWrite("[spi] no Intel PCH SPI/LPC controller found\n");
        return;
    }
    SerialWrite("[spi] ");
    if (r.spi_controller)
    {
        SerialWrite("SPI-controller(1f.5)");
    }
    else if (r.legacy_rcba)
    {
        SerialWrite("LPC-RCBA(1f.0)");
    }
    else
    {
        SerialWrite("LPC-bridge(1f.0)");
    }
    SerialWrite(" did=");
    arch::SerialWriteHex(r.device_id);
    if (r.legacy_rcba)
    {
        SerialWrite(" rcba=");
        arch::SerialWriteHex(r.rcba_phys);
        SerialWrite(" spibar=");
        arch::SerialWriteHex(r.spibar_phys);
    }
    if (r.hsfs_read)
    {
        SerialWrite(" hsfs=");
        arch::SerialWriteHex(r.hsfs_raw);
        SerialWrite(r.fdv ? " descriptor=valid" : " descriptor=invalid");
        SerialWrite(r.flockdn ? " flash-config=LOCKED" : " flash-config=unlocked");
    }
    else if (r.legacy_rcba)
    {
        SerialWrite(" hsfs=unpopulated");
    }
    else
    {
        SerialWrite(" hsfs=unavailable(rcba-disabled)");
    }
    SerialWrite("\n");
}

void SpiFlashSelfTest()
{
    using core::PanicWithValue;
    bool fdv = false, flockdn = false;

    SpiHsfsDecode(0x0000u, &fdv, &flockdn);
    if (fdv || flockdn)
    {
        PanicWithValue("arch/spi", "zero HSFS decoded as set", 0);
    }

    SpiHsfsDecode(kHsfsFlockdnBit, &fdv, &flockdn);
    if (!flockdn || fdv)
    {
        PanicWithValue("arch/spi", "FLOCKDN bit15 decode wrong", 1);
    }

    SpiHsfsDecode(kHsfsFdvBit, &fdv, &flockdn);
    if (!fdv || flockdn)
    {
        PanicWithValue("arch/spi", "FDV bit14 decode wrong", 2);
    }

    SpiHsfsDecode(kHsfsFdvBit | kHsfsFlockdnBit, &fdv, &flockdn);
    if (!fdv || !flockdn)
    {
        PanicWithValue("arch/spi", "FDV+FLOCKDN decode wrong", 3);
    }

    // Adjacent bits 13 and 16 must not bleed into FDV/FLOCKDN.
    SpiHsfsDecode((1u << 13) | (1u << 16), &fdv, &flockdn);
    if (fdv || flockdn)
    {
        PanicWithValue("arch/spi", "adjacent bits leaked", 4);
    }

    // Legacy ICH9/Q35 RCBA (0xF0) decode: enabled 16 KiB base + 0x3800 SPIBAR.
    const LegacyRcbaDecode ok = SpiDecodeLegacyRcba(0xFED1C001u);
    if (!ok.valid || ok.rcba_phys != 0xFED1C000ULL || ok.spibar_phys != 0xFED1F800ULL)
    {
        PanicWithValue("arch/spi", "legacy RCBA decode mismatch", 5);
    }
    if (SpiDecodeLegacyRcba(0xFED1C000u).valid || SpiDecodeLegacyRcba(0xFFFFFFFFu).valid ||
        SpiDecodeLegacyRcba(0x00000001u).valid)
    {
        PanicWithValue("arch/spi", "invalid RCBA accepted", 6);
    }
    if (SpiHsfsRawPlausible(0xFFFFFFFFu) || !SpiHsfsRawPlausible(0x0000C000u))
    {
        PanicWithValue("arch/spi", "HSFS plausibility check wrong", 7);
    }

    arch::SerialWrite("[spi-flash-selftest] PASS (HSFSTS + legacy ICH9 RCBA SPIBAR decode)\n");
}

} // namespace duetos::arch
