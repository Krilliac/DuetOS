// Host unit tests for Wave 21 Track 11:
//   - kernel/drivers/storage/sdhci_blk.{h,cpp} (SDHCI block-device adapter over
//     BlockOps/BlockDesc, CMD17/18/24/25 sector I/O, SDSC byte-addressing vs
//     SDHC/SDXC block-addressing, LBA/count overflow guards, write-protect pin
//     enforcement, surprise-eject detach & hot-reattach, ADMA2 alignment/bounds
//     and bounce-buffer fallback)
//   - kernel/drivers/usb/usb4_pci.{h,cpp}      (PCIe 0x0C/0x03/0x40 USB4 NHI
//     class matcher vs xHCI 0x30 rejection, BAR0 probe, NHI TX/RX ring &
//     doorbell health FSM with fail-closed 0xFFFFFFFF guards, Device Manager
//     Usb4BusTelemetry snapshot & UI formatter)
//   - duetos::drivers::SdhciUsb4BusSelfTest() single-line serial verdict.

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "drivers/storage/sdhci_blk.h"
#include "drivers/usb/usb4_pci.h"

#include <cstring>
#include <memory>
#include <string>

namespace
{

using namespace duetos;
using namespace duetos::drivers::storage;
using namespace duetos::drivers::storage::sdhci;
using namespace duetos::drivers::usb::usb4;
namespace pci = duetos::drivers::pci;

pci::Device MakePciEndpoint(u8 bus, u8 dev, u8 fn, u16 vendor, u16 device, u8 cls, u8 sub, u8 prog_if,
                            u8 header_type = 0x00u)
{
    const pci::DeviceAddress addr{bus, dev, fn, 0u};
    const u32 vd = (static_cast<u32>(device) << 16u) | static_cast<u32>(vendor);
    const u32 cr =
        (static_cast<u32>(cls) << 24u) | (static_cast<u32>(sub) << 16u) | (static_cast<u32>(prog_if) << 8u) | 0x01u;
    const u32 hdr = static_cast<u32>(header_type) << 16u;
    return pci::detail::DecodeDeviceIdentity(addr, vd, cr, hdr, 0u, false);
}

// ===========================================================================
// 1. SDHCI Synthetic Card Mount, Multi-Sector Read/Write, Flush & SDSC Mode
// ===========================================================================
void TestSdhciMountAndMultiSectorIo()
{
    // --- Part A: SDHC v4 64-bit ADMA2 card ---
    {
        constexpr u32 kBackingSectors = 32u;
        auto backing = std::make_unique<u8[]>(kBackingSectors * kSdhciSectorSize);
        auto card = std::make_unique<SdhciSyntheticCard>();
        auto blk = std::make_unique<SdhciBlockDevice>();

        SdhciSyntheticCardInit(card.get(), backing.get(), kBackingSectors, true, true);
        const SdhciRegOps reg_ops = SdhciSyntheticMakeRegOps(card.get());
        const SdhciDmaOps dma_ops = SdhciSyntheticMakeDmaOps(card.get());

        EXPECT_EQ(MountBlockDevice(blk.get(), &reg_ops, &dma_ops), SdhciBlkStatus::Ok);
        EXPECT_TRUE(blk->mounted);
        EXPECT_TRUE(blk->media_present);
        EXPECT_FALSE(blk->read_only);
        EXPECT_FALSE(blk->detached);
        EXPECT_EQ(blk->sector_size, kSdhciSectorSize);
        EXPECT_EQ(blk->sector_count, 1024ULL); // CSD v2 C_SIZE=0 -> 1024 blocks

        BlockDesc desc{};
        EXPECT_TRUE(SdhciMakeBlockDesc(blk.get(), "sd0", &desc));
        EXPECT_STREQ(desc.name, "sd0");
        EXPECT_EQ(desc.ops, SdhciBlockOps());
        EXPECT_EQ(desc.cookie, static_cast<void*>(blk.get()));
        EXPECT_EQ(desc.sector_size, kSdhciSectorSize);
        EXPECT_EQ(desc.sector_count, 1024ULL);
        EXPECT_TRUE(RegisterBlockDevice(blk.get(), "sd0"));
        EXPECT_TRUE(blk->registered);

        // Single-sector write (CMD24) & read (CMD17) at LBA 1.
        alignas(8) u8 tx1[kSdhciSectorSize] = {};
        alignas(8) u8 rx1[kSdhciSectorSize] = {};
        for (u32 i = 0u; i < kSdhciSectorSize; ++i)
        {
            tx1[i] = static_cast<u8>((i ^ 0xA5u) & 0xFFu);
        }
        EXPECT_EQ(desc.ops->write(desc.cookie, 1ULL, 1u, tx1), 0);
        EXPECT_EQ(card->cmd24_count, 1u);
        EXPECT_EQ(card->last_data_cmd, kCmdWriteBlock);
        EXPECT_EQ(card->last_data_arg, 1u); // SDHC block addressing
        EXPECT_TRUE(blk->last_adma_used_64bit);

        EXPECT_EQ(desc.ops->read(desc.cookie, 1ULL, 1u, rx1), 0);
        EXPECT_EQ(card->cmd17_count, 1u);
        EXPECT_EQ(card->last_data_cmd, kCmdReadSingleBlock);
        EXPECT_EQ(card->last_data_arg, 1u);
        EXPECT_EQ(std::memcmp(tx1, rx1, kSdhciSectorSize), 0);

        // Multi-sector write (CMD25), flush (CMD13), and read (CMD18) over 6 sectors.
        constexpr u32 kMultiSectors = 6u;
        alignas(8) u8 txm[kMultiSectors * kSdhciSectorSize] = {};
        alignas(8) u8 rxm[kMultiSectors * kSdhciSectorSize] = {};
        for (u32 i = 0u; i < kMultiSectors * kSdhciSectorSize; ++i)
        {
            txm[i] = static_cast<u8>((i * 29u + 11u) & 0xFFu);
        }
        EXPECT_EQ(desc.ops->write(desc.cookie, 4ULL, kMultiSectors, txm), 0);
        EXPECT_EQ(card->cmd25_count, 1u);
        EXPECT_EQ(card->last_data_cmd, kCmdWriteMultipleBlock);
        EXPECT_EQ(card->last_data_arg, 4u);
        EXPECT_EQ(card->block_count, static_cast<u16>(kMultiSectors));
        EXPECT_TRUE((card->transfer_mode & xfer_mode::kMultiBlock) != 0u);
        EXPECT_TRUE((card->transfer_mode & xfer_mode::kAutoCmd12) != 0u);

        EXPECT_EQ(desc.ops->flush(desc.cookie), 0);
        EXPECT_EQ(card->cmd13_count, 1u);
        EXPECT_EQ(blk->flush_count, 1u);

        EXPECT_EQ(desc.ops->read(desc.cookie, 4ULL, kMultiSectors, rxm), 0);
        EXPECT_EQ(card->cmd18_count, 1u);
        EXPECT_EQ(card->last_data_cmd, kCmdReadMultipleBlock);
        EXPECT_EQ(card->last_data_arg, 4u);
        EXPECT_EQ(std::memcmp(txm, rxm, kMultiSectors * kSdhciSectorSize), 0);
        EXPECT_EQ(blk->sectors_written, 7ULL);
        EXPECT_EQ(blk->sectors_read, 7ULL);

        // LBA & count overflow / bounds checks.
        EXPECT_EQ(ReadSectors(blk.get(), 1024ULL, 1u, rx1), SdhciBlkStatus::OutOfRange);
        EXPECT_EQ(ReadSectors(blk.get(), 1020ULL, 5u, rx1), SdhciBlkStatus::OutOfRange);
        EXPECT_EQ(ReadSectors(blk.get(), 0xFFFFFFFFFFFFFFFFULL, 2u, rx1), SdhciBlkStatus::OutOfRange);
        EXPECT_EQ(ReadSectors(blk.get(), 0ULL, 0u, rx1), SdhciBlkStatus::InvalidArg);
        EXPECT_EQ(WriteSectors(blk.get(), 0ULL, 1u, nullptr), SdhciBlkStatus::InvalidArg);
    }

    // --- Part B: SDSC v3 32-bit ADMA2 card (byte addressing: arg == lba * 512) ---
    {
        constexpr u32 kSdscSectors = 32u;
        auto backing = std::make_unique<u8[]>(kSdscSectors * kSdhciSectorSize);
        auto card = std::make_unique<SdhciSyntheticCard>();
        auto blk = std::make_unique<SdhciBlockDevice>();

        SdhciSyntheticCardInit(card.get(), backing.get(), kSdscSectors, false, false);
        const SdhciRegOps reg_ops = SdhciSyntheticMakeRegOps(card.get());
        const SdhciDmaOps dma_ops = SdhciSyntheticMakeDmaOps(card.get());

        EXPECT_EQ(MountBlockDevice(blk.get(), &reg_ops, &dma_ops), SdhciBlkStatus::Ok);
        EXPECT_FALSE(blk->ctrl.card.is_sdhc);
        EXPECT_EQ(blk->ctrl.card.kind, SdhciCardKind::Sdsc);
        EXPECT_EQ(blk->sector_count, 32ULL);

        alignas(8) u8 tx[3u * kSdhciSectorSize] = {};
        alignas(8) u8 rx[3u * kSdhciSectorSize] = {};
        for (u32 i = 0u; i < 3u * kSdhciSectorSize; ++i)
        {
            tx[i] = static_cast<u8>((i * 7u + 3u) & 0xFFu);
        }

        EXPECT_EQ(WriteSectors(blk.get(), 5ULL, 3u, tx), SdhciBlkStatus::Ok);
        EXPECT_EQ(card->last_data_cmd, kCmdWriteMultipleBlock);
        EXPECT_EQ(card->last_data_arg, 5u * kSdhciSectorSize); // SDSC byte address
        EXPECT_FALSE(blk->last_adma_used_64bit);

        EXPECT_EQ(ReadSectors(blk.get(), 5ULL, 3u, rx), SdhciBlkStatus::Ok);
        EXPECT_EQ(card->last_data_cmd, kCmdReadMultipleBlock);
        EXPECT_EQ(card->last_data_arg, 5u * kSdhciSectorSize);
        EXPECT_EQ(std::memcmp(tx, rx, 3u * kSdhciSectorSize), 0);

        // Exact end-of-card boundary check (sector 32 is out-of-range).
        EXPECT_EQ(ReadSectors(blk.get(), 32ULL, 1u, rx), SdhciBlkStatus::OutOfRange);
        EXPECT_EQ(ReadSectors(blk.get(), 30ULL, 3u, rx), SdhciBlkStatus::OutOfRange);
    }
}

// ===========================================================================
// 2. Write-Protect Pin Refusal, Surprise-Eject Detach & Hot-Reattach
// ===========================================================================
void TestSdhciWriteProtectAndSurpriseEject()
{
    constexpr u32 kSectors = 16u;
    auto backing = std::make_unique<u8[]>(kSectors * kSdhciSectorSize);
    auto card = std::make_unique<SdhciSyntheticCard>();
    auto blk = std::make_unique<SdhciBlockDevice>();

    SdhciSyntheticCardInit(card.get(), backing.get(), kSectors, true, true);
    const SdhciRegOps reg_ops = SdhciSyntheticMakeRegOps(card.get());
    const SdhciDmaOps dma_ops = SdhciSyntheticMakeDmaOps(card.get());

    EXPECT_EQ(MountBlockDevice(blk.get(), &reg_ops, &dma_ops), SdhciBlkStatus::Ok);
    EXPECT_TRUE(RegisterBlockDevice(blk.get(), "sd0"));
    BlockDesc desc{};
    EXPECT_TRUE(SdhciMakeBlockDesc(blk.get(), "sd0", &desc));

    alignas(8) u8 seed[kSdhciSectorSize] = {};
    alignas(8) u8 alt[kSdhciSectorSize] = {};
    alignas(8) u8 rx[kSdhciSectorSize] = {};
    std::memset(seed, 0x5Au, sizeof(seed));
    std::memset(alt, 0xC3u, sizeof(alt));
    EXPECT_EQ(WriteSectors(blk.get(), 3ULL, 1u, seed), SdhciBlkStatus::Ok);

    // Toggle physical write-protect pin (clears present_state::kWriteProtectPin).
    card->write_protected = true;
    EXPECT_EQ(WriteSectors(blk.get(), 3ULL, 1u, alt), SdhciBlkStatus::WriteProtected);
    EXPECT_EQ(desc.ops->write(desc.cookie, 3ULL, 1u, alt), -1);
    EXPECT_TRUE(blk->read_only);
    EXPECT_EQ(blk->wp_refusal_count, 2u);

    // Reads still succeed and original sector bytes remain untouched.
    EXPECT_EQ(ReadSectors(blk.get(), 3ULL, 1u, rx), SdhciBlkStatus::Ok);
    EXPECT_EQ(std::memcmp(rx, seed, sizeof(seed)), 0);

    // Force-read-only mount also refuses writes even when pin is writable.
    card->write_protected = false;
    {
        auto ro_blk = std::make_unique<SdhciBlockDevice>();
        EXPECT_EQ(MountBlockDevice(ro_blk.get(), &reg_ops, &dma_ops, true), SdhciBlkStatus::Ok);
        EXPECT_TRUE(ro_blk->read_only);
        EXPECT_EQ(WriteSectors(ro_blk.get(), 0ULL, 1u, alt), SdhciBlkStatus::WriteProtected);
    }

    // Surprise eject: clear card_inserted -> PollMediaPresence transitions to Faulted & detaches.
    card->card_inserted = false;
    EXPECT_EQ(PollMediaPresence(blk.get()), SdhciBlkStatus::CardEjected);
    EXPECT_EQ(blk->ctrl.state, SdhciCardState::Faulted);
    EXPECT_FALSE(blk->mounted);
    EXPECT_FALSE(blk->media_present);
    EXPECT_FALSE(blk->registered);
    EXPECT_TRUE(blk->detached);
    EXPECT_EQ(blk->eject_count, 1u);

    // All I/O and Flush must fail closed while ejected.
    EXPECT_EQ(ReadSectors(blk.get(), 3ULL, 1u, rx), SdhciBlkStatus::CardEjected);
    EXPECT_EQ(WriteSectors(blk.get(), 3ULL, 1u, alt), SdhciBlkStatus::CardEjected);
    EXPECT_EQ(FlushDevice(blk.get()), SdhciBlkStatus::CardEjected);
    EXPECT_EQ(desc.ops->read(desc.cookie, 3ULL, 1u, rx), -1);
    EXPECT_EQ(desc.ops->write(desc.cookie, 3ULL, 1u, alt), -1);
    BlockDesc bad_desc{};
    EXPECT_FALSE(SdhciMakeBlockDesc(blk.get(), "sd0", &bad_desc));

    // Re-insert media -> PollMediaPresence reports NotMounted -> HotReattach recovers cleanly.
    card->card_inserted = true;
    EXPECT_EQ(PollMediaPresence(blk.get()), SdhciBlkStatus::NotMounted);
    EXPECT_EQ(HotReattach(blk.get(), "sd0"), SdhciBlkStatus::Ok);
    EXPECT_EQ(blk->ctrl.state, SdhciCardState::Ready);
    EXPECT_TRUE(blk->mounted);
    EXPECT_TRUE(blk->media_present);
    EXPECT_TRUE(blk->registered);
    EXPECT_FALSE(blk->detached);
    EXPECT_EQ(blk->reattach_count, 1u);

    // Persisted sector is readable and writable again after reattach.
    std::memset(rx, 0, sizeof(rx));
    EXPECT_EQ(ReadSectors(blk.get(), 3ULL, 1u, rx), SdhciBlkStatus::Ok);
    EXPECT_EQ(std::memcmp(rx, seed, sizeof(seed)), 0);
    EXPECT_EQ(WriteSectors(blk.get(), 3ULL, 1u, alt), SdhciBlkStatus::Ok);
    EXPECT_EQ(ReadSectors(blk.get(), 3ULL, 1u, rx), SdhciBlkStatus::Ok);
    EXPECT_EQ(std::memcmp(rx, alt, sizeof(alt)), 0);

    // Controller 0xFFFFFFFF surprise vanish -> DeviceAbsent -> recover when controller returns.
    card->device_absent = true;
    EXPECT_EQ(PollMediaPresence(blk.get()), SdhciBlkStatus::DeviceAbsent);
    EXPECT_FALSE(blk->ctrl.online);
    EXPECT_EQ(blk->ctrl.state, SdhciCardState::Faulted);
    EXPECT_TRUE(blk->detached);
    // Premature HotReattach while still absent must preserve reg_ops for later retry.
    EXPECT_EQ(HotReattach(blk.get(), "sd0"), SdhciBlkStatus::DeviceAbsent);

    card->device_absent = false;
    EXPECT_EQ(HotReattach(blk.get(), "sd0"), SdhciBlkStatus::Ok);
    EXPECT_TRUE(blk->ctrl.online);
    EXPECT_EQ(blk->ctrl.state, SdhciCardState::Ready);
    EXPECT_EQ(blk->reattach_count, 2u);
}

// ===========================================================================
// 3. ADMA2 Alignment, 32-bit/64-bit Bounds & Bounce-Buffer Fallback
// ===========================================================================
void TestSdhciAdma2AlignmentAndBounds()
{
    constexpr u32 kSectors = 16u;
    auto backing = std::make_unique<u8[]>(kSectors * kSdhciSectorSize);
    auto card = std::make_unique<SdhciSyntheticCard>();
    auto blk = std::make_unique<SdhciBlockDevice>();

    // Start with 32-bit v3 controller and no bounce buffer.
    SdhciSyntheticCardInit(card.get(), backing.get(), kSectors, true, false);
    const SdhciRegOps reg_ops = SdhciSyntheticMakeRegOps(card.get());
    const SdhciDmaOps dma_ops = SdhciSyntheticMakeDmaOps(card.get());
    EXPECT_EQ(MountBlockDevice(blk.get(), &reg_ops, &dma_ops), SdhciBlkStatus::Ok);

    // Unaligned caller buffer (+1 byte) without bounce buffer -> DmaError / InvalidAlignment.
    alignas(8) u8 raw_buf[kSdhciSectorSize + 8u] = {};
    u8* unaligned_ptr = raw_buf + 1u;
    for (u32 i = 0u; i < kSdhciSectorSize; ++i)
    {
        unaligned_ptr[i] = static_cast<u8>((i * 5u + 1u) & 0xFFu);
    }
    EXPECT_EQ(WriteSectors(blk.get(), 0ULL, 1u, unaligned_ptr), SdhciBlkStatus::DmaError);
    EXPECT_EQ(blk->last_sdhci_status, SdhciStatus::InvalidAlignment);
    EXPECT_EQ(card->cmd24_count, 0u); // Rejected before issuing SD command

    // 32-bit DMA address > 4 GiB without bounce buffer -> DmaError / AddressOverflow.
    alignas(8) u8 aligned_buf[kSdhciSectorSize] = {};
    card->use_phys_override = true;
    card->data_phys_override = 0x0000000100000000ULL;
    EXPECT_EQ(WriteSectors(blk.get(), 0ULL, 1u, aligned_buf), SdhciBlkStatus::DmaError);
    EXPECT_EQ(blk->last_sdhci_status, SdhciStatus::AddressOverflow);
    card->use_phys_override = false;

    // Attach 4-byte-aligned bounce buffer -> unaligned write & read succeed transparently!
    alignas(8) u8 bounce[2u * kSdhciSectorSize] = {};
    card->bounce_storage = bounce;
    card->bounce_capacity_bytes = static_cast<u32>(sizeof(bounce));

    alignas(8) u8 raw_rx[kSdhciSectorSize + 8u] = {};
    u8* unaligned_rx = raw_rx + 3u;
    EXPECT_EQ(WriteSectors(blk.get(), 2ULL, 1u, unaligned_ptr), SdhciBlkStatus::Ok);
    EXPECT_EQ(ReadSectors(blk.get(), 2ULL, 1u, unaligned_rx), SdhciBlkStatus::Ok);
    EXPECT_EQ(blk->bounce_io_count, 2u);
    EXPECT_EQ(std::memcmp(unaligned_ptr, unaligned_rx, kSdhciSectorSize), 0);

    // Direct PrepareAdma2Transfer bounds checks on embedded 16-entry ADMA2 table.
    {
        u32 desc_count = 0u;
        bool used_64 = false;
        // 32-bit v3 controller rejects > 4 GiB address.
        EXPECT_EQ(PrepareAdma2Transfer(blk.get(), 0x100000000ULL, 4096ULL, &desc_count, &used_64),
                  SdhciStatus::AddressOverflow);
        // Rejects unaligned address and zero length.
        EXPECT_EQ(PrepareAdma2Transfer(blk.get(), 0x00100002ULL, 4096ULL, &desc_count, &used_64),
                  SdhciStatus::InvalidAlignment);
        EXPECT_EQ(PrepareAdma2Transfer(blk.get(), 0x00100000ULL, 0ULL, &desc_count, &used_64), SdhciStatus::InvalidArg);
        // Rejects descriptor table overflow (> 16 * 64 KiB).
        EXPECT_EQ(PrepareAdma2Transfer(blk.get(), 0x00100000ULL,
                                       static_cast<u64>(kSdhciMaxAdma2Descs + 1u) * kAdma2MaxChunkBytes, &desc_count,
                                       &used_64),
                  SdhciStatus::DescriptorOverflow);
        // Valid multi-chunk 32-bit ADMA2 (192 KiB -> 3 descriptors).
        EXPECT_EQ(PrepareAdma2Transfer(blk.get(), 0x00100000ULL, 3ULL * kAdma2MaxChunkBytes, &desc_count, &used_64),
                  SdhciStatus::Ok);
        EXPECT_FALSE(used_64);
        EXPECT_EQ(desc_count, 3u);
        EXPECT_EQ(Adma2TotalBytes32(blk->adma32, desc_count), 3ULL * kAdma2MaxChunkBytes);
    }

    // Direct PrepareAdma2Transfer on v4 64-bit controller crossing 4 GiB boundary.
    {
        SdhciSyntheticCardInit(card.get(), backing.get(), kSectors, true, true);
        EXPECT_EQ(MountBlockDevice(blk.get(), &reg_ops, &dma_ops), SdhciBlkStatus::Ok);
        u32 desc_count = 0u;
        bool used_64 = false;
        EXPECT_EQ(PrepareAdma2Transfer(blk.get(), 0x00000001FFFF0000ULL, 2ULL * kAdma2MaxChunkBytes + 4096ULL,
                                       &desc_count, &used_64),
                  SdhciStatus::Ok);
        EXPECT_TRUE(used_64);
        EXPECT_EQ(desc_count, 3u);
        EXPECT_EQ(Adma2TotalBytes64(blk->adma64, desc_count), 2ULL * kAdma2MaxChunkBytes + 4096ULL);
    }
}

// ===========================================================================
// 4. PCIe USB4 NHI Matcher (0x0C/0x03/0x40 vs xHCI 0x30) & BAR0 Probe
// ===========================================================================
void TestUsb4PciMatcherAndProbe()
{
    // Pure class/subclass/prog_if matcher.
    EXPECT_TRUE(IsUsb4NhiPciDevice(0x0Cu, 0x03u, 0x40u));  // USB4 Host Interface
    EXPECT_FALSE(IsUsb4NhiPciDevice(0x0Cu, 0x03u, 0x30u)); // xHCI must NOT match
    EXPECT_FALSE(IsUsb4NhiPciDevice(0x0Cu, 0x03u, 0x20u)); // EHCI must NOT match
    EXPECT_FALSE(IsUsb4NhiPciDevice(0x0Cu, 0x03u, 0x00u)); // UHCI must NOT match
    EXPECT_FALSE(IsUsb4NhiPciDevice(0x01u, 0x08u, 0x02u)); // NVMe must NOT match
    EXPECT_FALSE(IsUsb4NhiPciDevice(0x08u, 0x05u, 0x01u)); // SDHCI must NOT match

    const pci::Device nhi0 = MakePciEndpoint(0u, 13u, 2u, 0x8086u, 0x9A1Bu, 0x0Cu, 0x03u, 0x40u);
    const pci::Device nhi1 = MakePciEndpoint(0u, 13u, 3u, 0x1022u, 0x1668u, 0x0Cu, 0x03u, 0x40u);
    const pci::Device xhci = MakePciEndpoint(0u, 13u, 0u, 0x8086u, 0x9A13u, 0x0Cu, 0x03u, 0x30u);
    const pci::Device nvme = MakePciEndpoint(1u, 0u, 0u, 0x144Du, 0xA80Au, 0x01u, 0x08u, 0x02u);
    const pci::Device bridge_fake = MakePciEndpoint(0u, 7u, 0u, 0x8086u, 0x9A23u, 0x0Cu, 0x03u, 0x40u, 0x01u);
    const pci::Device absent_dev = MakePciEndpoint(0u, 31u, 7u, 0xFFFFu, 0xFFFFu, 0x0Cu, 0x03u, 0x40u);

    EXPECT_TRUE(IsUsb4NhiPciDevice(nhi0));
    EXPECT_TRUE(IsUsb4NhiPciDevice(nhi1));
    EXPECT_FALSE(IsUsb4NhiPciDevice(xhci));
    EXPECT_FALSE(IsUsb4NhiPciDevice(nvme));
    EXPECT_FALSE(IsUsb4NhiPciDevice(bridge_fake));
    EXPECT_FALSE(IsUsb4NhiPciDevice(absent_dev));

    const pci::Device bus[6] = {xhci, nvme, nhi0, bridge_fake, absent_dev, nhi1};
    Usb4NhiScanResult scan{};
    EXPECT_EQ(ScanPciForUsb4Nhi(bus, 6u, &scan), 2u);
    EXPECT_EQ(scan.scanned_pci_devices, 6u);
    EXPECT_EQ(scan.matched_nhi_devices, 2u);
    EXPECT_EQ(scan.recorded_nhi_devices, 2u);
    EXPECT_EQ(scan.vendor_ids[0], 0x8086u);
    EXPECT_EQ(scan.device_ids[0], 0x9A1Bu);
    EXPECT_EQ(scan.addrs[0].function, 2u);
    EXPECT_EQ(scan.vendor_ids[1], 0x1022u);
    EXPECT_EQ(scan.device_ids[1], 0x1668u);
    EXPECT_EQ(scan.addrs[1].function, 3u);

    // Probe rejections: non-NHI (xHCI), I/O BAR, undersized BAR (< 256 KiB), absent 0xFFFFFFFF MMIO.
    Usb4NhiSyntheticHw hw{};
    Usb4NhiSyntheticHwInit(&hw, 16u, true);
    const Usb4NhiRegOps ops = Usb4NhiMakeSyntheticRegOps(&hw);
    Usb4NhiController ctrl{};

    EXPECT_EQ(ProbeUsb4NhiFromPciDevice(xhci, 0x80000004u, 0x00000001u, 0xFFFC0004u, 0xFFFFFFFFu, &ops, &ctrl),
              Usb4NhiStatus::NotUsb4Nhi);
    // I/O BAR rejected.
    EXPECT_EQ(ProbeUsb4NhiFromPciDevice(nhi0, 0x0000C001u, 0u, 0xFFFFFF01u, 0u, &ops, &ctrl),
              Usb4NhiStatus::InvalidBar);
    // 4 KiB MMIO BAR too small for NHI (< 256 KiB).
    EXPECT_EQ(ProbeUsb4NhiFromPciDevice(nhi0, 0x80000000u, 0u, 0xFFFFF000u, 0u, &ops, &ctrl),
              Usb4NhiStatus::InvalidBar);
    // Absent 0xFFFFFFFF MMIO decode fails closed.
    hw.device_absent = true;
    EXPECT_EQ(ProbeUsb4NhiFromPciDevice(nhi0, 0x80000004u, 0x00000001u, 0xFFFC0004u, 0xFFFFFFFFu, &ops, &ctrl),
              Usb4NhiStatus::DeviceAbsent);
    EXPECT_FALSE(ctrl.online);
    EXPECT_EQ(ctrl.state, Usb4NhiState::Faulted);

    // Valid 64-bit 256 KiB BAR0 probe succeeds.
    hw.device_absent = false;
    EXPECT_EQ(ProbeUsb4NhiFromPciDevice(nhi0, 0x80000004u, 0x00000001u, 0xFFFC0004u, 0xFFFFFFFFu, &ops, &ctrl),
              Usb4NhiStatus::Ok);
    EXPECT_TRUE(ctrl.online);
    EXPECT_EQ(ctrl.state, Usb4NhiState::Probed);
    EXPECT_EQ(ctrl.bar0_phys, 0x0000000180000000ULL);
    EXPECT_EQ(ctrl.bar0_size, 0x40000ULL);
    EXPECT_TRUE(ctrl.bar0_is_64bit);
    EXPECT_EQ(ctrl.max_hop_rings, 16u);
    EXPECT_TRUE(ctrl.fw_ready);
}

// ===========================================================================
// 5. NHI Ring/Doorbell Health FSM & Device Manager Telemetry with Usb4ConnMgr
// ===========================================================================
void TestUsb4NhiHealthAndTelemetry()
{
    const pci::Device nhi0 = MakePciEndpoint(0u, 13u, 2u, 0x8086u, 0x9A1Bu, 0x0Cu, 0x03u, 0x40u);
    const pci::Device nhi1 = MakePciEndpoint(0u, 13u, 3u, 0x8086u, 0x9A1Du, 0x0Cu, 0x03u, 0x40u);

    Usb4NhiSyntheticHw hw0{};
    Usb4NhiSyntheticHwInit(&hw0, 16u, false); // Manual completion to test ring fullness & consumer progression
    const Usb4NhiRegOps ops0 = Usb4NhiMakeSyntheticRegOps(&hw0);

    Usb4NhiController ctrls[2] = {};
    EXPECT_EQ(ProbeUsb4NhiFromPciDevice(nhi0, 0x80000004u, 0x00000001u, 0xFFFC0004u, 0xFFFFFFFFu, &ops0, &ctrls[0]),
              Usb4NhiStatus::Ok);

    // Unaligned ring bases rejected.
    EXPECT_EQ(InitUsb4NhiRings(&ctrls[0], 0x00100008ULL, 0x00101000ULL), Usb4NhiStatus::InvalidArg);
    EXPECT_EQ(InitUsb4NhiRings(&ctrls[0], 0x00100000ULL, 0x00101000ULL), Usb4NhiStatus::Ok);
    EXPECT_EQ(ctrls[0].state, Usb4NhiState::RingsReady);

    // Fill TX ring to bounded depth (kNhiRingDepth - 1 == 15); 16th entry returns RingFull.
    for (u32 i = 0u; i < kNhiRingDepth - 1u; ++i)
    {
        EXPECT_EQ(SubmitTxDescriptor(&ctrls[0], 0x00200000ULL + static_cast<u64>(i) * 64ULL, 64u, 1u, 1u),
                  Usb4NhiStatus::Ok);
    }
    EXPECT_EQ(ctrls[0].tx_in_flight, static_cast<u16>(kNhiRingDepth - 1u));
    EXPECT_EQ(SubmitTxDescriptor(&ctrls[0], 0x00201000ULL, 64u, 1u, 1u), Usb4NhiStatus::RingFull);

    // Simulate hardware consuming 6 TX descriptors and 2 RX descriptors.
    EXPECT_EQ(PostRxDescriptor(&ctrls[0], 0x00300000ULL, 256u), Usb4NhiStatus::Ok);
    EXPECT_EQ(PostRxDescriptor(&ctrls[0], 0x00301000ULL, 256u), Usb4NhiStatus::Ok);
    hw0.tx_cons = 6u;
    hw0.rx_cons = 2u;
    hw0.int_status = 0x3u;

    EXPECT_EQ(PollNhiDoorbellHealth(&ctrls[0]), Usb4NhiStatus::Ok);
    EXPECT_EQ(ctrls[0].state, Usb4NhiState::Healthy);
    EXPECT_EQ(ctrls[0].tx_completions, 6u);
    EXPECT_EQ(ctrls[0].tx_in_flight, 9u);
    EXPECT_EQ(ctrls[0].rx_completions, 2u);
    EXPECT_EQ(ctrls[0].rx_posted, 0u);
    EXPECT_TRUE((ctrls[0].tx_ring[0].attributes & kNhiDescDone) != 0u);
    EXPECT_TRUE((ctrls[0].tx_ring[5].attributes & kNhiDescDone) != 0u);
    EXPECT_FALSE((ctrls[0].tx_ring[6].attributes & kNhiDescDone) != 0u);
    EXPECT_EQ(hw0.int_status, 0u); // ISR acknowledged

    // Second controller: probe healthy, then inject corrupt TX consumer -> Faulted.
    Usb4NhiSyntheticHw hw1{};
    Usb4NhiSyntheticHwInit(&hw1, 8u, true);
    const Usb4NhiRegOps ops1 = Usb4NhiMakeSyntheticRegOps(&hw1);
    EXPECT_EQ(ProbeUsb4NhiFromPciDevice(nhi1, 0x80040004u, 0x00000001u, 0xFFFC0004u, 0xFFFFFFFFu, &ops1, &ctrls[1]),
              Usb4NhiStatus::Ok);
    EXPECT_EQ(InitUsb4NhiRings(&ctrls[1], 0x00104000ULL, 0x00105000ULL), Usb4NhiStatus::Ok);
    hw1.corrupt_tx_cons = true;
    EXPECT_EQ(PollNhiDoorbellHealth(&ctrls[1]), Usb4NhiStatus::ControllerFault);
    EXPECT_EQ(ctrls[1].state, Usb4NhiState::Faulted);
    EXPECT_EQ(ctrls[1].fault_count, 1u);

    // Populate Usb4ConnMgr with 3 routers across 2 host lanes and 3 active tunnels.
    auto mgr = std::make_unique<Usb4ConnMgr>();
    mgr->Reset();
    EXPECT_EQ(mgr->AddHostRouter(0x8086u, 0x9A1Bu), Usb4Status::Ok);
    EXPECT_EQ(mgr->ConfigureAdapter(0ULL, 1u, AdapterType::Lane, kLinkBw40GbpsMbps, true), Usb4Status::Ok);
    EXPECT_EQ(mgr->ConfigureAdapter(0ULL, 2u, AdapterType::Lane, kLinkBw20GbpsMbps, false), Usb4Status::Ok);
    EXPECT_EQ(mgr->ConfigureAdapter(0ULL, 5u, AdapterType::PcieDown), Usb4Status::Ok);
    EXPECT_EQ(mgr->ConfigureAdapter(0ULL, 6u, AdapterType::DpIn), Usb4Status::Ok);
    EXPECT_EQ(mgr->ConfigureAdapter(0ULL, 7u, AdapterType::Usb3Down), Usb4Status::Ok);

    EXPECT_EQ(mgr->AddDeviceRouter(0x01ULL, 0x1B21u, 0x2421u, 1u, kLinkBw40GbpsMbps, true), Usb4Status::Ok);
    EXPECT_EQ(mgr->ConfigureAdapter(0x01ULL, 5u, AdapterType::PcieUp), Usb4Status::Ok);
    EXPECT_EQ(mgr->ConfigureAdapter(0x01ULL, 6u, AdapterType::DpOut), Usb4Status::Ok);

    EXPECT_EQ(mgr->AddDeviceRouter(0x02ULL, 0x1B21u, 0x2422u, 1u, kLinkBw20GbpsMbps, false), Usb4Status::Ok);
    EXPECT_EQ(mgr->ConfigureAdapter(0x02ULL, 7u, AdapterType::Usb3Up), Usb4Status::Ok);

    u32 pcie_id = 0u;
    u32 dp_id = 0u;
    u32 usb3_id = 0u;
    EXPECT_EQ(mgr->CreateTunnel(TunnelType::Pcie, 0x01ULL, 5u, 5u, 18000u, 18000u, &pcie_id), Usb4Status::Ok);
    EXPECT_EQ(mgr->CreateTunnel(TunnelType::DisplayPort, 0x01ULL, 6u, 6u, 12000u, 500u, &dp_id), Usb4Status::Ok);
    EXPECT_EQ(mgr->CreateTunnel(TunnelType::Usb3, 0x02ULL, 7u, 7u, 4000u, 3000u, &usb3_id), Usb4Status::Ok);

    // Collect Device Manager telemetry snapshot across both NHI controllers + ConnMgr.
    Usb4BusTelemetry tel{};
    CollectUsb4BusTelemetry(ctrls, 2u, mgr.get(), &tel);
    EXPECT_EQ(tel.nhi_count, 2u);
    EXPECT_EQ(tel.healthy_nhi_count, 1u);
    EXPECT_EQ(tel.router_count, 3u);
    EXPECT_EQ(tel.active_tunnels, 3u);
    EXPECT_EQ(tel.total_down_mbps, 34000u);
    EXPECT_EQ(tel.total_up_mbps, 21500u);
    EXPECT_STREQ(tel.driver_name, "usb4-nhi");

    char ui_line[128] = {};
    const u32 n = FormatUsb4BusTelemetry(tel, ui_line, static_cast<u32>(sizeof(ui_line)));
    EXPECT_EQ(n, static_cast<u32>(std::strlen(ui_line)));
    EXPECT_STREQ(ui_line, "usb4-nhi: nhi=1/2 routers=3 tunnels=3 bw=34000/21500 Mbps");

    // Truncated buffer remains NUL-terminated and bounded.
    char tiny[12] = {};
    const u32 tiny_n = FormatUsb4BusTelemetry(tel, tiny, static_cast<u32>(sizeof(tiny)));
    EXPECT_EQ(tiny_n, 11u);
    EXPECT_EQ(tiny[11], '\0');

    // Hot-unplug router 0x01 -> telemetry drops cleanly to remaining port-2 tunnel.
    u32 torn = 0u;
    EXPECT_EQ(mgr->HotUnplugRouter(0x01ULL, &torn), 1u);
    EXPECT_EQ(torn, 2u);
    CollectUsb4BusTelemetry(ctrls, 2u, mgr.get(), &tel);
    EXPECT_EQ(tel.router_count, 2u);
    EXPECT_EQ(tel.active_tunnels, 1u);
    EXPECT_EQ(tel.total_down_mbps, 4000u);
    EXPECT_EQ(tel.total_up_mbps, 3000u);

    // Firmware-not-ready transitions Healthy -> Degraded; 0xFFFFFFFF transitions -> Faulted.
    hw0.fw_ready_reg = 0u;
    EXPECT_EQ(PollNhiDoorbellHealth(&ctrls[0]), Usb4NhiStatus::Ok);
    EXPECT_EQ(ctrls[0].state, Usb4NhiState::Degraded);

    hw0.device_absent = true;
    EXPECT_EQ(PollNhiDoorbellHealth(&ctrls[0]), Usb4NhiStatus::DeviceAbsent);
    EXPECT_FALSE(ctrls[0].online);
    EXPECT_EQ(ctrls[0].state, Usb4NhiState::Faulted);
}

// ===========================================================================
// 6. Boot Self-Test `SdhciUsb4BusSelfTest()` Single-Line Serial Verdict
// ===========================================================================
void TestBootSelfTest()
{
    g_crypto_serial.clear();
    duetos::drivers::SdhciUsb4BusSelfTest();

    EXPECT_TRUE(g_crypto_serial.find("[sdhci-usb4-bus-selftest] PASS (") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("FAIL") == std::string::npos);

    // Confirm single-line output (exactly one newline).
    u32 newlines = 0u;
    for (char ch : g_crypto_serial)
    {
        if (ch == '\n')
        {
            ++newlines;
        }
    }
    EXPECT_EQ(newlines, 1u);
}

} // namespace

int main()
{
    TestSdhciMountAndMultiSectorIo();
    TestSdhciWriteProtectAndSurpriseEject();
    TestSdhciAdma2AlignmentAndBounds();
    TestUsb4PciMatcherAndProbe();
    TestUsb4NhiHealthAndTelemetry();
    TestBootSelfTest();
    return duetos_host_test::finish_main("test_sdhci_usb4_bus_wave21");
}
