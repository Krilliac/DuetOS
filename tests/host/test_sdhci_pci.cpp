// Host tests for kernel/drivers/storage/sdhci_pci.{h,cpp}
// (ledger-deep-pass:raid-sdhci-unwired, SDHCI half):
//   - PCI class match (08h/05h, prog-if 00h|01h only), Slot Information
//     decode, ADMA2 capability gate.
//   - SdhciPciVirtToPhys: only the bounce buffer translates; the device's
//     embedded ADMA2 tables are copied into the shadow page; any other
//     address (a caller buffer) is refused.
//   - The bounce read/write loops over the real sdhci_blk transfer path
//     against the synthetic controller, with a fake "device" that walks the
//     ADMA2 table at the address the driver programmed (it must be the
//     shadow) and moves data only at the descriptor addresses (they must be
//     inside the bounce buffer).

#include "host_test_helper.h"

#include "core/boot_safety_policy.h"
#include "drivers/storage/sdhci_blk.h"
#include "drivers/storage/sdhci_pci.h"

#include <cstddef>
#include <cstring>
#include <vector>

namespace
{

using namespace duetos;
using namespace duetos::drivers::storage::sdhci;

constexpr u64 kBouncePhys = 0x10000000ULL;
constexpr u64 kTablePhys = kBouncePhys + kSdhciPciBounceBytes;
constexpr u32 kCardSectors = 4096u;

alignas(4096) u8 g_bounce[kSdhciPciBounceBytes];
alignas(4096) u8 g_table[kSdhciPciTableBytes];

// The fake device's view of the world.
struct FakeDevice
{
    SdhciSyntheticCard* card;
    SdhciPciDmaWindow* win;
    u32 transfers;
    u32 bad_table_addr;
    u32 bad_desc_addr;
    u32 bad_host_buf;
};
FakeDevice g_fake{};

// Translate a device-visible address inside the bounce buffer.
u8* BounceAt(u64 phys, u64 len)
{
    if (phys < kBouncePhys || phys - kBouncePhys > kSdhciPciBounceBytes ||
        len > kSdhciPciBounceBytes - (phys - kBouncePhys))
    {
        return nullptr;
    }
    return g_bounce + (phys - kBouncePhys);
}

// SdhciDmaOps::complete_dma: act as the controller's ADMA2 engine.
SdhciStatus FakeCompleteDma(void* /*ctx*/, bool is_write, u64 lba, u32 count, void* host_buf, u32 desc_count,
                            bool use_64bit)
{
    SdhciSyntheticCard* c = g_fake.card;
    ++g_fake.transfers;
    if (host_buf != static_cast<void*>(g_bounce))
    {
        ++g_fake.bad_host_buf;
    }
    const u64 table_phys = (static_cast<u64>(c->adma_sys_addr_hi) << 32u) | c->adma_sys_addr_lo;
    if (table_phys != kTablePhys)
    {
        ++g_fake.bad_table_addr;
        return SdhciStatus::AddressOverflow;
    }
    u64 card_off = lba * kSdhciSectorSize;
    u64 remaining = static_cast<u64>(count) * kSdhciSectorSize;
    for (u32 i = 0; i < desc_count && remaining > 0u; ++i)
    {
        u64 addr = 0;
        u32 len = 0;
        if (use_64bit)
        {
            Adma2Desc64 d{};
            std::memcpy(&d, g_table + i * sizeof(Adma2Desc64), sizeof(d));
            addr = (static_cast<u64>(d.addr_hi) << 32u) | d.addr_lo;
            len = Adma2DecodeLength16(d.length);
        }
        else
        {
            Adma2Desc32 d{};
            std::memcpy(&d, g_table + i * sizeof(Adma2Desc32), sizeof(d));
            addr = d.addr;
            len = Adma2DecodeLength16(d.length);
        }
        u8* p = BounceAt(addr, len);
        if (p == nullptr)
        {
            ++g_fake.bad_desc_addr;
            return SdhciStatus::AddressOverflow;
        }
        if (is_write)
        {
            std::memcpy(c->backing_storage + card_off, p, len);
        }
        else
        {
            std::memcpy(p, c->backing_storage + card_off, len);
        }
        card_off += len;
        remaining -= len;
    }
    c->normal_int = static_cast<u16>(c->normal_int | normal_int::kTransferComplete);
    return SdhciStatus::Ok;
}

void ResetWindow(SdhciPciDmaWindow& win, const SdhciBlockDevice* dev)
{
    std::memset(g_bounce, 0, sizeof(g_bounce));
    std::memset(g_table, 0, sizeof(g_table));
    win = SdhciPciDmaWindow{g_bounce, kBouncePhys, g_table, kTablePhys, dev, 0u, 0u};
}

void TestClassAndSlotInfo()
{
    EXPECT_TRUE(SdhciPciClassMatches(0x08u, 0x05u, 0x00u));
    EXPECT_TRUE(SdhciPciClassMatches(0x08u, 0x05u, 0x01u));  // QEMU sdhci-pci
    EXPECT_FALSE(SdhciPciClassMatches(0x08u, 0x05u, 0x02u)); // vendor-unique interface
    EXPECT_FALSE(SdhciPciClassMatches(0x08u, 0x06u, 0x01u));
    EXPECT_FALSE(SdhciPciClassMatches(0x01u, 0x06u, 0x01u)); // AHCI

    const SdhciPciSlotInfo zero = SdhciPciDecodeSlotInfo(0x00u);
    EXPECT_EQ(static_cast<u32>(zero.first_bar), 0u);
    EXPECT_EQ(static_cast<u32>(zero.slot_count), 1u);
    EXPECT_TRUE(zero.valid);
    const SdhciPciSlotInfo three = SdhciPciDecodeSlotInfo(0x21u);
    EXPECT_EQ(static_cast<u32>(three.first_bar), 1u);
    EXPECT_EQ(static_cast<u32>(three.slot_count), 3u);
    EXPECT_TRUE(three.valid);
    EXPECT_TRUE(SdhciPciDecodeSlotInfo(0x50u).valid);  // six slots from BAR0
    EXPECT_FALSE(SdhciPciDecodeSlotInfo(0x51u).valid); // six slots from BAR1
    EXPECT_FALSE(SdhciPciDecodeSlotInfo(0x07u).valid); // BAR7 does not exist

    EXPECT_TRUE(SdhciPciSlotUsable(0x057834B4u)); // QEMU default Capabilities
    EXPECT_FALSE(SdhciPciSlotUsable(0x057834B4u & ~cap0::kAdma2Support));
    EXPECT_FALSE(SdhciPciSlotUsable(0xFFFFFFFFu));
    EXPECT_FALSE(SdhciPciSlotUsable(0u));
}

void TestVirtToPhys()
{
    static SdhciBlockDevice dev{};
    SdhciPciDmaWindow win{};
    ResetWindow(win, &dev);
    u64 phys = 0;

    EXPECT_TRUE(SdhciPciVirtToPhys(&win, g_bounce, 512u, &phys));
    EXPECT_EQ(phys, kBouncePhys);
    EXPECT_TRUE(SdhciPciVirtToPhys(&win, g_bounce + kSdhciPciBounceBytes - 512u, 512u, &phys));
    EXPECT_EQ(phys, kBouncePhys + kSdhciPciBounceBytes - 512u);
    EXPECT_FALSE(SdhciPciVirtToPhys(&win, g_bounce + kSdhciPciBounceBytes - 512u, 1024u, &phys));
    EXPECT_FALSE(SdhciPciVirtToPhys(&win, g_bounce + kSdhciPciBounceBytes, 1u, &phys));

    std::vector<u8> caller(4096u, 0u);
    phys = 0xDEADu;
    EXPECT_FALSE(SdhciPciVirtToPhys(&win, caller.data(), 512u, &phys));
    EXPECT_EQ(phys, 0xDEADu);
    EXPECT_FALSE(SdhciPciVirtToPhys(&win, &dev, sizeof(dev), &phys)); // the struct itself
    EXPECT_EQ(win.refusals, 4u);

    dev.adma32[0].attr = 0x1234u;
    dev.adma32[0].addr = 0xCAFEF00Du;
    EXPECT_TRUE(SdhciPciVirtToPhys(&win, dev.adma32, 2u * sizeof(Adma2Desc32), &phys));
    EXPECT_EQ(phys, kTablePhys);
    EXPECT_EQ(win.table_copies, 1u);
    Adma2Desc32 shadow{};
    std::memcpy(&shadow, g_table, sizeof(shadow));
    EXPECT_EQ(static_cast<u32>(shadow.attr), 0x1234u);
    EXPECT_EQ(shadow.addr, 0xCAFEF00Du);

    EXPECT_TRUE(SdhciPciVirtToPhys(&win, dev.adma64, sizeof(dev.adma64), &phys));
    EXPECT_FALSE(SdhciPciVirtToPhys(&win, dev.adma64, sizeof(dev.adma64) + 1u, &phys));
    EXPECT_FALSE(SdhciPciVirtToPhys(&win, &dev.adma32[1], sizeof(Adma2Desc32), &phys)); // not a table start
    EXPECT_FALSE(SdhciPciVirtToPhys(nullptr, g_bounce, 512u, &phys));
    EXPECT_FALSE(SdhciPciVirtToPhys(&win, g_bounce, 0u, &phys));
}

void RunBounceIo(bool v4_64bit)
{
    std::vector<u8> backing(static_cast<size_t>(kCardSectors) * kSdhciSectorSize);
    static SdhciSyntheticCard card{};
    SdhciSyntheticCardInit(&card, backing.data(), kCardSectors, /*is_sdhc=*/true, v4_64bit);
    for (size_t i = 0; i < backing.size(); ++i)
    {
        backing[i] = static_cast<u8>((i * 7u) ^ (i >> 9u));
    }
    const SdhciRegOps reg_ops = SdhciSyntheticMakeRegOps(&card);

    static SdhciBlockDevice dev{};
    SdhciPciDmaWindow win{};
    ResetWindow(win, &dev);
    g_fake = FakeDevice{&card, &win, 0u, 0u, 0u, 0u};
    const SdhciDmaOps dma_ops{&win, &SdhciPciVirtToPhys, nullptr, &FakeCompleteDma};

    const bool mounted = MountBlockDevice(&dev, &reg_ops, &dma_ops, false) == SdhciBlkStatus::Ok && dev.mounted;
    EXPECT_TRUE(mounted);
    if (!mounted)
    {
        return;
    }
    // Mount ran CMD6 (high speed): its status block was drained, so the card
    // is back in the transfer state and takes data commands.
    EXPECT_EQ(card.cmd6_count, 1u);
    EXPECT_FALSE(card.sending_data);

    // 200 sectors = 64 + 64 + 64 + 8 bounce chunks, each one CMD18.
    std::vector<u8> out(200u * kSdhciSectorSize, 0xA5u);
    EXPECT_EQ(SdhciPciBounceRead(&dev, &win, 5u, 200u, out.data()), 0);
    EXPECT_EQ(std::memcmp(out.data(), backing.data() + 5u * kSdhciSectorSize, out.size()), 0);
    EXPECT_EQ(card.cmd18_count, 4u);
    EXPECT_EQ(card.cmd17_count, 0u);
    EXPECT_EQ(win.table_copies, 4u);
    EXPECT_EQ(g_fake.transfers, 4u);

    // Single sector -> CMD17.
    std::vector<u8> one(kSdhciSectorSize, 0xA5u);
    EXPECT_EQ(SdhciPciBounceRead(&dev, &win, kCardSectors - 1u, 1u, one.data()), 0);
    EXPECT_EQ(std::memcmp(one.data(), backing.data() + (kCardSectors - 1u) * kSdhciSectorSize, one.size()), 0);
    EXPECT_EQ(card.cmd17_count, 1u);

    // 70 sectors = 64 + 6, each one CMD25.
    std::vector<u8> in(70u * kSdhciSectorSize);
    for (size_t i = 0; i < in.size(); ++i)
    {
        in[i] = static_cast<u8>(0x5Au ^ i);
    }
    EXPECT_EQ(SdhciPciBounceWrite(&dev, &win, 100u, 70u, in.data()), 0);
    EXPECT_EQ(std::memcmp(backing.data() + 100u * kSdhciSectorSize, in.data(), in.size()), 0);
    EXPECT_EQ(card.cmd25_count, 2u);

    // The device saw only the shadow table and the bounce buffer.
    EXPECT_EQ(g_fake.bad_table_addr, 0u);
    EXPECT_EQ(g_fake.bad_desc_addr, 0u);
    EXPECT_EQ(g_fake.bad_host_buf, 0u);
    EXPECT_EQ(win.refusals, 0u);
    EXPECT_EQ(card.illegal_cmd_count, 0u);

    // no-disk-write: refused before the bounce buffer or the card is touched.
    std::memset(g_bounce, 0x11, sizeof(g_bounce));
    const auto sector300 = static_cast<std::ptrdiff_t>(300u * kSdhciSectorSize);
    const std::vector<u8> before(backing.begin() + sector300,
                                 backing.begin() + sector300 + static_cast<std::ptrdiff_t>(kSdhciSectorSize));
    core::detail::g_boot_safety_policy.no_disk_write = true;
    EXPECT_EQ(SdhciPciBounceWrite(&dev, &win, 300u, 1u, in.data()), -1);
    core::detail::g_boot_safety_policy.no_disk_write = false;
    EXPECT_EQ(card.cmd24_count, 0u);
    EXPECT_EQ(card.cmd25_count, 2u);
    EXPECT_EQ(static_cast<u32>(g_bounce[0]), 0x11u);
    EXPECT_EQ(std::memcmp(backing.data() + 300u * kSdhciSectorSize, before.data(), before.size()), 0);

    // A caller buffer handed straight to sdhci_blk never reaches the device.
    const u32 transfers_before = g_fake.transfers;
    EXPECT_TRUE(ReadSectors(&dev, 0u, 1u, out.data()) == SdhciBlkStatus::DmaError);
    EXPECT_EQ(g_fake.transfers, transfers_before);
    EXPECT_EQ(win.refusals, 1u);

    // Argument and range failures.
    EXPECT_EQ(SdhciPciBounceRead(&dev, &win, 0u, 0u, out.data()), -1);
    EXPECT_EQ(SdhciPciBounceRead(&dev, &win, 0u, 1u, nullptr), -1);
    EXPECT_EQ(SdhciPciBounceRead(nullptr, &win, 0u, 1u, out.data()), -1);
    EXPECT_EQ(SdhciPciBounceRead(&dev, &win, kCardSectors, 1u, out.data()), -1);
    EXPECT_EQ(SdhciPciBounceWrite(&dev, nullptr, 0u, 1u, in.data()), -1);
}

} // namespace

int main()
{
    TestClassAndSlotInfo();
    TestVirtToPhys();
    RunBounceIo(/*v4_64bit=*/false); // 32-bit ADMA2
    RunBounceIo(/*v4_64bit=*/true);  // v4 64-bit ADMA2
    return ::duetos_host_test::finish_main("sdhci_pci");
}
