// test_rtw89_ath1xk_wifi_dma_wave25.cpp — Wave 25 Track 08 host unit tests:
//   - kernel/drivers/net/nic_ids.h:
//       * Realtek rtw89 (RTL8852AE/BE/CE, RTL8922AE) & Qualcomm ath11k/ath12k
//         (QCA6390/WCN6855/QCN9074/WCN7850) PCI ID, tag, BAR, FW path, and
//         fail-closed probe gates (preserving all existing invariants)
//   - kernel/drivers/net/firmware_policy.{h,cpp}:
//       * RealtekRtw89, QualcommAth11k, QualcommAth12k runtime package policy,
//         offline path lookups, and relative-path safety validation
//   - kernel/drivers/net/rtw89_dma.{h,cpp}:
//       * TXBD/TXWD/RXBD/RXWD wire codecs & bounds/alignment validation
//       * Rtw89PciRing TX submit/reclaim & RX post/drain across wrap-around
//       * rtw89 firmware container header + DMEM/IMEM/EMEM section table & CRC-32
//       * H2C/C2H command packet codecs & Rtw89PreflightContract [HW-GATED]
//   - kernel/drivers/net/ath1xk_dma.{h,cpp}:
//       * MHI Channel Context, Event Ring Context, and 16-byte TRE codecs
//       * BHI ELF32 & ELF64 AMSS scatter-segment staging planner
//       * HAL SRNG TCL Data & WBM/REO completion ring wrap-around & loop_cnt
//       * Ath1xkPreflightContract [HW-GATED] lifecycle & failure latching

#include "drivers/net/ath1xk_dma.h"
#include "drivers/net/firmware_policy.h"
#include "drivers/net/nic_ids.h"
#include "drivers/net/rtw89_dma.h"
#include "host_test_helper.h"

namespace
{

using namespace duetos;
using namespace duetos::drivers::net;

void ClearBuf(u8* p, u64 n)
{
    for (u64 i = 0ull; i < n; ++i)
        p[i] = 0u;
}

void PutLe16(u8* p, u16 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
}

void PutLe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16u) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24u) & 0xFFu);
}

void PutLe64(u8* p, u64 v)
{
    PutLe32(p + 0u, static_cast<u32>(v & 0xFFFFFFFFull));
    PutLe32(p + 4u, static_cast<u32>(v >> 32u));
}

// Build a valid 3-section (DMEM + IMEM + EMEM) synthetic rtw89 firmware image.
// Total size = 64 (hdr) + 3 * 20 (sections) + 64 (DMEM) + 128 (IMEM) + 96 (EMEM) = 412 bytes.
constexpr u32 kSynthRtw89FwBytes = 64u + 3u * 20u + 64u + 128u + 96u;

void BuildValidRtw89Firmware(u8* buf, u16 chip_id)
{
    ClearBuf(buf, kSynthRtw89FwBytes);

    constexpr u32 kTableEnd = 64u + 3u * 20u; // 124
    constexpr u32 kOff0 = kTableEnd;          // 124 (4B aligned), len 64
    constexpr u32 kOff1 = kOff0 + 64u;        // 188, len 128
    constexpr u32 kOff2 = kOff1 + 128u;       // 316, len 96

    for (u32 i = 0u; i < 64u; ++i)
        buf[kOff0 + i] = static_cast<u8>((i * 3u + 1u) & 0xFFu);
    for (u32 i = 0u; i < 128u; ++i)
        buf[kOff1 + i] = static_cast<u8>((i * 5u + 7u) & 0xFFu);
    for (u32 i = 0u; i < 96u; ++i)
        buf[kOff2 + i] = static_cast<u8>((i * 11u + 13u) & 0xFFu);

    // Header
    PutLe32(buf + 0u, rtw89::kFwMagic);
    buf[4] = 0u;
    buf[5] = 29u;
    buf[6] = 41u;
    buf[7] = 1u;
    PutLe16(buf + 8u, chip_id);
    buf[10] = static_cast<u8>(rtw89::Rtw89FwType::Normal);
    buf[11] = 3u;
    PutLe32(buf + 12u, 0x20261208u);
    PutLe32(buf + 16u, kSynthRtw89FwBytes);
    PutLe32(buf + 20u, 0u); // zero while computing header CRC

    // Section 0: DMEM
    u8* s0 = buf + 64u;
    PutLe32(s0 + 0u, 0x18E00000u);
    PutLe32(s0 + 4u, 64u);
    PutLe32(s0 + 8u, kOff0);
    PutLe32(s0 + 12u, rtw89::Rtw89Crc32(buf + kOff0, 64u));
    s0[16] = static_cast<u8>(rtw89::Rtw89FwSectionKind::Dmem);
    s0[17] = static_cast<u8>(rtw89::kFwSecFlagVerifyCrc | rtw89::kFwSecFlagDownloadRequired);
    PutLe16(s0 + 18u, 0u);

    // Section 1: IMEM
    u8* s1 = buf + 84u;
    PutLe32(s1 + 0u, 0x18E10000u);
    PutLe32(s1 + 4u, 128u);
    PutLe32(s1 + 8u, kOff1);
    PutLe32(s1 + 12u, rtw89::Rtw89Crc32(buf + kOff1, 128u));
    s1[16] = static_cast<u8>(rtw89::Rtw89FwSectionKind::Imem);
    s1[17] = static_cast<u8>(rtw89::kFwSecFlagVerifyCrc | rtw89::kFwSecFlagDownloadRequired);
    PutLe16(s1 + 18u, 0u);

    // Section 2: EMEM
    u8* s2 = buf + 104u;
    PutLe32(s2 + 0u, 0x20000000u);
    PutLe32(s2 + 4u, 96u);
    PutLe32(s2 + 8u, kOff2);
    PutLe32(s2 + 12u, rtw89::Rtw89Crc32(buf + kOff2, 96u));
    s2[16] = static_cast<u8>(rtw89::Rtw89FwSectionKind::Emem);
    s2[17] = static_cast<u8>(rtw89::kFwSecFlagVerifyCrc | rtw89::kFwSecFlagDownloadRequired);
    PutLe16(s2 + 18u, 0u);

    const u32 hdr_crc = rtw89::Rtw89Crc32(buf, kTableEnd);
    PutLe32(buf + 20u, hdr_crc);
}

void RecomputeRtw89HeaderCrc(u8* buf, u32 section_count)
{
    PutLe32(buf + 20u, 0u);
    const u32 table_end = rtw89::kFwHeaderBytes + section_count * rtw89::kFwSectionHdrBytes;
    const u32 hdr_crc = rtw89::Rtw89Crc32(buf, table_end);
    PutLe32(buf + 20u, hdr_crc);
}

// Build a valid ELF32 AMSS image with 3 PHDRs:
//   - PHDR 0: PT_LOAD 10 KiB (splits into 3 chunks at 4 KiB chunk size: 4096 + 4096 + 2048)
//   - PHDR 1: PT_LOAD 4 KiB
//   - PHDR 2: PT_LOAD BSS-only (p_filesz=0, p_memsz=2048)
constexpr u32 kSynthElf32Bytes = 512u + 10240u + 4096u;

void BuildValidElf32Amss(u8* buf)
{
    ClearBuf(buf, kSynthElf32Bytes);
    buf[0] = 0x7Fu;
    buf[1] = 'E';
    buf[2] = 'L';
    buf[3] = 'F';
    buf[4] = 1u;                     // ELFCLASS32
    buf[5] = 1u;                     // ELFDATA2LSB
    buf[6] = 1u;                     // EV_CURRENT
    PutLe16(buf + 16u, 2u);          // ET_EXEC
    PutLe16(buf + 18u, 164u);        // EM_QDSP6
    PutLe32(buf + 20u, 1u);          // e_version
    PutLe32(buf + 24u, 0x4B000000u); // e_entry
    PutLe32(buf + 28u, 52u);         // e_phoff
    PutLe16(buf + 42u, 32u);         // e_phentsize
    PutLe16(buf + 44u, 3u);          // e_phnum

    // PHDR 0: PT_LOAD @ file 512, len 10240, paddr 0x4B000000
    u8* p0 = buf + 52u;
    PutLe32(p0 + 0u, 1u);
    PutLe32(p0 + 4u, 512u);
    PutLe32(p0 + 8u, 0x4B000000u);
    PutLe32(p0 + 12u, 0x4B000000u);
    PutLe32(p0 + 16u, 10240u);
    PutLe32(p0 + 20u, 10240u);

    // PHDR 1: PT_LOAD @ file 10752, len 4096, paddr 0x4B100000
    u8* p1 = buf + 52u + 32u;
    PutLe32(p1 + 0u, 1u);
    PutLe32(p1 + 4u, 512u + 10240u);
    PutLe32(p1 + 8u, 0x4B100000u);
    PutLe32(p1 + 12u, 0x4B100000u);
    PutLe32(p1 + 16u, 4096u);
    PutLe32(p1 + 20u, 8192u);

    // PHDR 2: PT_LOAD BSS-only
    u8* p2 = buf + 52u + 64u;
    PutLe32(p2 + 0u, 1u);
    PutLe32(p2 + 4u, 0u);
    PutLe32(p2 + 8u, 0x4B200000u);
    PutLe32(p2 + 12u, 0x4B200000u);
    PutLe32(p2 + 16u, 0u);
    PutLe32(p2 + 20u, 2048u);
}

// Build a valid ELF64 AMSS image (WCN7850) with 2 PHDRs (1 PT_NOTE ignored + 1 PT_LOAD 6144B).
constexpr u32 kSynthElf64Bytes = 512u + 6144u;

void BuildValidElf64Amss(u8* buf)
{
    ClearBuf(buf, kSynthElf64Bytes);
    buf[0] = 0x7Fu;
    buf[1] = 'E';
    buf[2] = 'L';
    buf[3] = 'F';
    buf[4] = 2u;                               // ELFCLASS64
    buf[5] = 1u;                               // ELFDATA2LSB
    buf[6] = 1u;                               // EV_CURRENT
    PutLe16(buf + 16u, 3u);                    // ET_DYN
    PutLe16(buf + 18u, 183u);                  // EM_AARCH64
    PutLe32(buf + 20u, 1u);                    // e_version
    PutLe64(buf + 24u, 0x0000000180000000ull); // e_entry
    PutLe64(buf + 32u, 64ull);                 // e_phoff
    PutLe16(buf + 54u, 56u);                   // e_phentsize
    PutLe16(buf + 56u, 2u);                    // e_phnum

    // PHDR 0: PT_NOTE (4) — skipped by loader
    u8* p0 = buf + 64u;
    PutLe32(p0 + 0u, 4u);

    // PHDR 1: PT_LOAD @ file 512, len 6144, paddr 0x180000000
    u8* p1 = buf + 64u + 56u;
    PutLe32(p1 + 0u, 1u);
    PutLe64(p1 + 8u, 512ull);
    PutLe64(p1 + 16u, 0x0000000180000000ull);
    PutLe64(p1 + 24u, 0x0000000180000000ull);
    PutLe64(p1 + 32u, 6144ull);
    PutLe64(p1 + 40u, 8192ull);
}

// ===========================================================================
// 1. PCI ID & Firmware Policy Classification Tests
// ===========================================================================
void TestPciIdsAndFirmwarePolicy()
{
    using namespace duetos::drivers::net::nic_ids;

    // Preserve exact Realtek wireless count (33) expected by test_nic_ids.
    u32 realtek_wifi_count = 0u;
    for (u32 did = 0u; did <= 0xFFFFu; ++did)
    {
        if (RealtekWirelessBackendFromDeviceId(static_cast<u16>(did)) != WirelessBackend::None)
            ++realtek_wifi_count;
    }
    EXPECT_EQ(realtek_wifi_count, 33u);

    // Realtek rtw89 specific Wi-Fi 6/6E/7 chip classifiers.
    struct RtwCase
    {
        u16 did;
        Rtw89ChipFamily fam;
        const char* chip_tag;
        const char* fw_path;
    };
    constexpr RtwCase kRtwCases[] = {
        {0x8852u, Rtw89ChipFamily::Rtl8852a, "rtw89-8852ae", "rtw89/rtw8852a_fw.bin"},
        {0xB852u, Rtw89ChipFamily::Rtl8852b, "rtw89-8852be", "rtw89/rtw8852b_fw-1.bin"},
        {0xC852u, Rtw89ChipFamily::Rtl8852c, "rtw89-8852ce", "rtw89/rtw8852c_fw.bin"},
        {0x8922u, Rtw89ChipFamily::Rtl8922a, "rtw89-8922ae", "rtw89/rtw8922a_fw.bin"},
    };
    for (const RtwCase& c : kRtwCases)
    {
        EXPECT_EQ(RealtekWirelessBackendFromDeviceId(c.did), WirelessBackend::RealtekRtw89);
        EXPECT_STREQ(RealtekWirelessTag(c.did), "rtw89-pci");
        EXPECT_EQ(RealtekWirelessPreferredMmioBar(c.did), 2u);
        EXPECT_FALSE(RealtekWirelessProbeEligible(c.did));
        EXPECT_EQ(Rtw89ChipFamilyFromDeviceId(c.did), c.fam);
        EXPECT_STREQ(Rtw89ChipTag(c.did), c.chip_tag);
        EXPECT_STREQ(Rtw89FirmwarePath(c.did), c.fw_path);
        EXPECT_TRUE(NicFamilyLooksWireless(c.chip_tag));

        const OfflineFirmwarePathPolicy* pol = FirmwarePolicyFindOfflinePath(kVendorRealtek, c.did);
        EXPECT_TRUE(pol != nullptr);
        if (pol != nullptr)
        {
            EXPECT_EQ(pol->family, FirmwareFamily::RealtekRtw89);
            EXPECT_STREQ(pol->primary_path, c.fw_path);
            EXPECT_TRUE(FirmwarePolicyIsOfflineRelativePathSafe(pol->primary_path));
        }
    }
    EXPECT_EQ(Rtw89ChipFamilyFromDeviceId(0x8168u), Rtw89ChipFamily::None);
    EXPECT_TRUE(Rtw89ChipTag(0x8168u) == nullptr);
    EXPECT_TRUE(Rtw89FirmwarePath(0x8168u) == nullptr);

    // Qualcomm ath11k/ath12k PCIe classifiers.
    EXPECT_EQ(kVendorQualcomm, 0x17CBu);
    struct QcomCase
    {
        u16 did;
        QualcommWirelessFamily fam;
        WirelessBackend backend;
        const char* tag;
        const char* chip_tag;
        const char* amss;
        FirmwareFamily fw_fam;
    };
    constexpr QcomCase kQcomCases[] = {
        {0x1101u, QualcommWirelessFamily::Qca6390, WirelessBackend::QualcommAth11k, "ath11k-pci", "ath11k-qca6390",
         "ath11k/QCA6390/hw2.0/amss.bin", FirmwareFamily::QualcommAth11k},
        {0x1103u, QualcommWirelessFamily::Wcn6855, WirelessBackend::QualcommAth11k, "ath11k-pci", "ath11k-wcn6855",
         "ath11k/WCN6855/hw2.0/amss.bin", FirmwareFamily::QualcommAth11k},
        {0x1104u, QualcommWirelessFamily::Qcn9074, WirelessBackend::QualcommAth11k, "ath11k-pci", "ath11k-qcn9074",
         "ath11k/QCN9074/hw1.0/amss.bin", FirmwareFamily::QualcommAth11k},
        {0x1107u, QualcommWirelessFamily::Wcn7850, WirelessBackend::QualcommAth12k, "ath12k-pci", "ath12k-wcn7850",
         "ath12k/WCN7850/hw2.0/amss.bin", FirmwareFamily::QualcommAth12k},
    };
    for (const QcomCase& c : kQcomCases)
    {
        EXPECT_EQ(QualcommWirelessFamilyFromDeviceId(c.did), c.fam);
        EXPECT_EQ(QualcommWirelessBackendFromDeviceId(c.did), c.backend);
        EXPECT_STREQ(QualcommWirelessTag(c.did), c.tag);
        EXPECT_STREQ(QualcommWirelessChipTag(c.did), c.chip_tag);
        EXPECT_EQ(QualcommWirelessPreferredMmioBar(c.did), 0u);
        EXPECT_FALSE(QualcommWirelessProbeEligible(c.did));
        EXPECT_STREQ(QualcommFirmwarePath(c.did), c.amss);
        EXPECT_TRUE(NicFamilyLooksWireless(c.tag));
        EXPECT_TRUE(NicFamilyLooksWireless(c.chip_tag));
        EXPECT_TRUE(WirelessBackendBit(c.backend) != 0u);

        const OfflineFirmwarePathPolicy* pol = FirmwarePolicyFindOfflinePath(kVendorQualcomm, c.did);
        EXPECT_TRUE(pol != nullptr);
        if (pol != nullptr)
        {
            EXPECT_EQ(pol->family, c.fw_fam);
            EXPECT_STREQ(pol->primary_path, c.amss);
            EXPECT_TRUE(pol->secondary_path != nullptr);
            EXPECT_TRUE(pol->board_data_path != nullptr);
            EXPECT_TRUE(FirmwarePolicyIsOfflineRelativePathSafe(pol->primary_path));
            EXPECT_TRUE(FirmwarePolicyIsOfflineRelativePathSafe(pol->secondary_path));
            EXPECT_TRUE(FirmwarePolicyIsOfflineRelativePathSafe(pol->board_data_path));
        }
    }
    EXPECT_EQ(QualcommWirelessBackendFromDeviceId(0x1102u), WirelessBackend::None);
    EXPECT_TRUE(QualcommWirelessTag(0x1102u) == nullptr);
    EXPECT_EQ(QualcommWirelessPreferredMmioBar(0x1102u), kInvalidPciBar);

    // Firmware policy table: existing entries preserved + new entries runtime-loadable only.
    EXPECT_TRUE(FirmwarePolicyFind(FirmwareFamily::IntelIwlwifi) != nullptr);
    EXPECT_TRUE(FirmwarePolicyFind(FirmwareFamily::AtherosAth9kHtc) != nullptr);
    EXPECT_TRUE(FirmwarePolicyFind(FirmwareFamily::RealtekRtl88xx) != nullptr);
    EXPECT_TRUE(FirmwarePolicyFind(FirmwareFamily::MediatekMt76) != nullptr);

    const FirmwareFamily kNewFamilies[] = {
        FirmwareFamily::RealtekRtw89,
        FirmwareFamily::QualcommAth11k,
        FirmwareFamily::QualcommAth12k,
    };
    for (const FirmwareFamily fam : kNewFamilies)
    {
        const FirmwareSourceFacts* facts = FirmwarePolicyFind(fam);
        EXPECT_TRUE(facts != nullptr);
        if (facts != nullptr)
        {
            EXPECT_FALSE(FirmwarePolicyCanBundle(*facts));
            EXPECT_TRUE(FirmwarePolicyCanLoadRuntime(*facts));
            EXPECT_TRUE(facts->may_ship_as_release_artifact);
            EXPECT_TRUE(facts->requires_license_notice);
            EXPECT_TRUE(facts->requires_exact_hash);
        }
    }
    EXPECT_STREQ(FirmwareFamilyName(FirmwareFamily::RealtekRtw89), "realtek-rtw89");
    EXPECT_STREQ(FirmwareFamilyName(FirmwareFamily::QualcommAth11k), "qualcomm-ath11k");
    EXPECT_STREQ(FirmwareFamilyName(FirmwareFamily::QualcommAth12k), "qualcomm-ath12k");
    EXPECT_TRUE(FirmwarePolicyFindByName("rtw89") != nullptr);
    EXPECT_TRUE(FirmwarePolicyFindByName("ath11k") != nullptr);
    EXPECT_TRUE(FirmwarePolicyFindByName("ath12k") != nullptr);
    EXPECT_TRUE(FirmwarePolicyFindOfflinePath(0x8086u, 0x2723u) == nullptr);

    // Relative-path safety negative tests.
    EXPECT_FALSE(FirmwarePolicyIsOfflineRelativePathSafe(nullptr));
    EXPECT_FALSE(FirmwarePolicyIsOfflineRelativePathSafe(""));
    EXPECT_FALSE(FirmwarePolicyIsOfflineRelativePathSafe("/rtw89/rtw8852a_fw.bin"));
    EXPECT_FALSE(FirmwarePolicyIsOfflineRelativePathSafe("rtw89/../etc/passwd"));
    EXPECT_FALSE(FirmwarePolicyIsOfflineRelativePathSafe("rtw89/./fw.bin"));
    EXPECT_FALSE(FirmwarePolicyIsOfflineRelativePathSafe("rtw89\\rtw8852a_fw.bin"));
    EXPECT_FALSE(FirmwarePolicyIsOfflineRelativePathSafe("rtw89//rtw8852a_fw.bin"));
    EXPECT_FALSE(FirmwarePolicyIsOfflineRelativePathSafe("rtw89/fw.bin/"));
    EXPECT_FALSE(FirmwarePolicyIsOfflineRelativePathSafe("C:rtw89/fw.bin"));
    EXPECT_FALSE(FirmwarePolicyIsOfflineRelativePathSafe("rtw89/fw name.bin"));
}

// ===========================================================================
// 2. Realtek rtw89 TXBD/TXWD/RXBD/RXWD & Rtw89PciRing Tests
// ===========================================================================
void TestRtw89DescriptorsAndRings()
{
    using namespace duetos::drivers::net::rtw89;

    // Chip lookup.
    Rtw89ChipInfo info{};
    EXPECT_EQ(Rtw89ChipFromPciId(kPciVendorRealtek, kPciDeviceRtl8922ae, &info), Rtw89Status::Ok);
    EXPECT_EQ(info.gen, Rtw89ChipGen::BeGen2);
    EXPECT_TRUE(info.supports_wifi7);
    EXPECT_TRUE(info.supports_6ghz);
    EXPECT_EQ(Rtw89ChipFromPciId(kPciVendorRealtek, kPciDeviceRtl8852ce, &info), Rtw89Status::Ok);
    EXPECT_EQ(info.gen, Rtw89ChipGen::AxGen1);
    EXPECT_TRUE(info.supports_6ghz);
    EXPECT_FALSE(info.supports_wifi7);
    EXPECT_EQ(Rtw89ChipFromPciId(0x8086u, kPciDeviceRtl8852ae, &info), Rtw89Status::UnsupportedDevice);

    // TXBD 64-bit DMA address (>4 GiB) encode/decode round-trip.
    Rtw89TxbdParams tx_in{};
    tx_in.dma_addr = 0x0000000340001020ull;
    tx_in.length = 1514u;
    tx_in.psb = Rtw89ComputePsb(1514u); // ceil(1514 / 128) = 12
    EXPECT_EQ(tx_in.psb, 12u);
    tx_in.ls = true;
    tx_in.wp_seq = 0x1234u;
    tx_in.flags = kTxbdFlagData;

    Rtw89Txbd tx_raw{};
    EXPECT_EQ(Rtw89TxbdEncode(tx_in, &tx_raw), Rtw89Status::Ok);
    Rtw89TxbdParams tx_out{};
    EXPECT_EQ(Rtw89TxbdDecode(tx_raw, &tx_out), Rtw89Status::Ok);
    EXPECT_EQ(tx_out.dma_addr, tx_in.dma_addr);
    EXPECT_EQ(tx_out.length, tx_in.length);
    EXPECT_EQ(tx_out.psb, tx_in.psb);
    EXPECT_EQ(tx_out.ls, true);
    EXPECT_EQ(tx_out.wp_seq, tx_in.wp_seq);
    EXPECT_EQ(tx_out.flags, kTxbdFlagData);

    // TXBD malformed inputs.
    Rtw89TxbdParams bad_tx = tx_in;
    bad_tx.dma_addr = 0x10000002ull; // misaligned (needs 4B)
    EXPECT_EQ(Rtw89TxbdEncode(bad_tx, &tx_raw), Rtw89Status::AlignmentInvalid);
    bad_tx = tx_in;
    bad_tx.psb = 2u; // too small for 1514 bytes
    EXPECT_EQ(Rtw89TxbdEncode(bad_tx, &tx_raw), Rtw89Status::DescriptorInvalid);
    bad_tx = tx_in;
    bad_tx.dma_addr = 0xFFFFFFFFFFFFFFF0ull;
    bad_tx.length = 64u;
    bad_tx.psb = 1u;
    EXPECT_EQ(Rtw89TxbdEncode(bad_tx, &tx_raw), Rtw89Status::AddressOverflow);
    bad_tx = tx_in;
    bad_tx.flags = 0x0080u;
    EXPECT_EQ(Rtw89TxbdEncode(bad_tx, &tx_raw), Rtw89Status::DescriptorInvalid);

    // TXBD decode rejects missing DMA64 bit or reserved bits.
    EXPECT_EQ(Rtw89TxbdEncode(tx_in, &tx_raw), Rtw89Status::Ok);
    tx_raw.dword0 &= ~kTxbdDma64Bit;
    EXPECT_EQ(Rtw89TxbdDecode(tx_raw, &tx_out), Rtw89Status::DescriptorInvalid);

    // TXWD encode/decode round-trip + negative test.
    Rtw89TxwdParams wd_in{};
    wd_in.tx_pkt_size = 1480u;
    wd_in.wp_offset = 24u;
    wd_in.mac_id = 7u;
    wd_in.hw_ssn_sel = true;
    wd_in.qsel = Rtw89TxQsel::Vo;
    wd_in.tid = 6u;
    wd_in.wd_page = true;
    wd_in.enable_hw_seq = true;
    wd_in.sec_en = true;
    wd_in.sec_type = 4u;
    wd_in.sec_key_id = 1u;
    wd_in.data_rate = 0x1A5u;
    wd_in.data_bw = 2u;
    wd_in.gi_ltf = 3u;
    wd_in.use_rate_sel = true;
    wd_in.max_agg_num = 64u;
    wd_in.agg_en = true;
    wd_in.sw_seq = 0x3A5u;
    wd_in.pkt_id = 0x123u;
    wd_in.lifetime_sel = 2u;
    wd_in.hdr_len = 24u;
    wd_in.band_sel = 1u;
    wd_in.port_id = 2u;

    Rtw89Txwd wd_raw{};
    EXPECT_EQ(Rtw89TxwdEncode(wd_in, &wd_raw), Rtw89Status::Ok);
    Rtw89TxwdParams wd_out{};
    EXPECT_EQ(Rtw89TxwdDecode(wd_raw, &wd_out), Rtw89Status::Ok);
    EXPECT_EQ(wd_out.tx_pkt_size, 1480u);
    EXPECT_EQ(wd_out.qsel, Rtw89TxQsel::Vo);
    EXPECT_EQ(wd_out.mac_id, 7u);
    EXPECT_EQ(wd_out.sw_seq, 0x3A5u);
    EXPECT_EQ(wd_out.band_sel, 1u);
    EXPECT_EQ(wd_out.port_id, 2u);

    wd_raw.dword5 = 1u; // reserved non-zero
    EXPECT_EQ(Rtw89TxwdDecode(wd_raw, &wd_out), Rtw89Status::DescriptorInvalid);

    // RXWD encode/decode round-trip (negative RSSI dBm).
    Rtw89RxwdMeta rxm_in{};
    rxm_in.pkt_size = 512u;
    rxm_in.long_rxdesc = true;
    rxm_in.shift_bytes = 2u;
    rxm_in.drv_info_bytes = 24u;
    rxm_in.phy_status = true;
    rxm_in.data_rate = 0x180u;
    rxm_in.gi_ltf = 2u;
    rxm_in.bw = 2u;
    rxm_in.mac_id = 3u;
    rxm_in.tid = 5u;
    rxm_in.seq_num = 999u;
    rxm_in.frag_num = 0u;
    rxm_in.rssi_dbm = -53;
    rxm_in.channel = 36u;
    rxm_in.freerun_cnt = 0xDEADBEEFu;
    rxm_in.sec_type = 4u;
    rxm_in.decrypted = true;
    rxm_in.ppdu_type = 5u;
    rxm_in.band = 1u;
    rxm_in.addr_cam_hit = true;
    rxm_in.bssid_cam_idx = 2u;

    Rtw89Rxwd rxwd_raw{};
    EXPECT_EQ(Rtw89RxwdEncode(rxm_in, &rxwd_raw), Rtw89Status::Ok);
    Rtw89RxwdMeta rxm_out{};
    EXPECT_EQ(Rtw89RxwdDecode(rxwd_raw, &rxm_out), Rtw89Status::Ok);
    EXPECT_EQ(rxm_out.pkt_size, 512u);
    EXPECT_EQ(rxm_out.rssi_dbm, -53);
    EXPECT_EQ(rxm_out.channel, 36u);
    EXPECT_EQ(rxm_out.freerun_cnt, 0xDEADBEEFu);
    EXPECT_TRUE(rxm_out.decrypted);
    EXPECT_TRUE(rxm_out.addr_cam_hit);

    // TXBD ring submit, fill-to-capacity, reclaim, wrap-around, runaway rejection.
    Rtw89Txbd tx_backing[16] = {};
    Rtw89PciRing tx_ring{};
    EXPECT_EQ(Rtw89PciRingInit(&tx_ring, Rtw89RingKind::TxData, 0x20000008ull, tx_backing, 16u),
              Rtw89Status::AlignmentInvalid);
    EXPECT_EQ(Rtw89PciRingInit(&tx_ring, Rtw89RingKind::TxData, 0x20000000ull, tx_backing, 24u),
              Rtw89Status::RingConfigInvalid);
    EXPECT_EQ(Rtw89PciRingInit(&tx_ring, Rtw89RingKind::TxData, 0x20000000ull, tx_backing, 16u), Rtw89Status::Ok);

    for (u32 i = 0u; i < 15u; ++i)
    {
        Rtw89TxbdParams p = tx_in;
        p.wp_seq = static_cast<u16>(i + 1u);
        u32 slot = 0xFFu;
        EXPECT_EQ(Rtw89PciRingSubmitTx(&tx_ring, p, &slot), Rtw89Status::Ok);
        EXPECT_EQ(slot, i);
    }
    // Ring full at capacity - 1 (15 pending).
    EXPECT_EQ(Rtw89PciRingSubmitTx(&tx_ring, tx_in, nullptr), Rtw89Status::RingFull);

    // Reclaim 10 slots, then submit 8 more to wrap host_idx across 15 -> 0 -> 7.
    u32 reclaimed = 0u;
    EXPECT_EQ(Rtw89PciRingReclaimTx(&tx_ring, 10u, &reclaimed), Rtw89Status::Ok);
    EXPECT_EQ(reclaimed, 10u);
    EXPECT_EQ(tx_ring.pending_count, 5u);

    for (u32 i = 0u; i < 8u; ++i)
        EXPECT_EQ(Rtw89PciRingSubmitTx(&tx_ring, tx_in, nullptr), Rtw89Status::Ok);
    EXPECT_EQ(tx_ring.host_idx, 7u);
    EXPECT_EQ(tx_ring.pending_count, 13u);

    // Runaway hw_idx beyond host_idx (e.g. 9 when hw=10, host=7 -> delta=15 > pending=13) rejected!
    EXPECT_EQ(Rtw89PciRingReclaimTx(&tx_ring, 9u, &reclaimed), Rtw89Status::DescriptorInvalid);
    // Exact catch-up to host_idx=7 reclaims all 13 across wrap-around.
    EXPECT_EQ(Rtw89PciRingReclaimTx(&tx_ring, 7u, &reclaimed), Rtw89Status::Ok);
    EXPECT_EQ(reclaimed, 13u);
    EXPECT_EQ(tx_ring.pending_count, 0u);
    EXPECT_EQ(tx_ring.completed_count, 23u);

    // RXBD ring post + simulated hardware completion + drain (valid, C2H, and corrupt drop).
    Rtw89Rxbd rx_backing[16] = {};
    Rtw89PciRing rx_ring{};
    EXPECT_EQ(Rtw89PciRingInit(&rx_ring, Rtw89RingKind::RxData, 0x30000000ull, rx_backing, 16u), Rtw89Status::Ok);

    for (u32 i = 0u; i < 4u; ++i)
    {
        Rtw89RxbdParams rp{};
        rp.dma_addr = 0x31000000ull + static_cast<u64>(i) * 4096ull;
        rp.buf_size = 2048u;
        rp.tag = static_cast<u16>(100u + i);
        EXPECT_EQ(Rtw89PciRingPostRx(&rx_ring, rp, nullptr), Rtw89Status::Ok);
    }

    // Slot 0: valid data completion (500B).
    Rtw89RxbdParams c0{0x31000000ull, 2048u, 500u, true, true, false, false, 100u, kRxbdFlagDone};
    EXPECT_EQ(Rtw89RxbdEncode(c0, &rx_backing[0]), Rtw89Status::Ok);
    // Slot 1: valid C2H completion (48B).
    Rtw89RxbdParams c1{
        0x31001000ull, 2048u, 48u, true, true, false, false, 101u, static_cast<u16>(kRxbdFlagDone | kRxbdFlagC2h)};
    EXPECT_EQ(Rtw89RxbdEncode(c1, &rx_backing[1]), Rtw89Status::Ok);
    // Slot 2: hardware corruption (rx_pkt_len 4096 > buf_size 2048) -> must be dropped!
    rx_backing[2].dword0 = (2048u & kRxbdBufSizeMask) | (4096u << kRxbdPktLenShift);
    rx_backing[2].dword3 = 102u | (static_cast<u32>(kRxbdFlagDone) << 16u);
    // Slot 3: missing Done flag -> must be dropped!
    Rtw89RxbdParams c3{0x31003000ull, 2048u, 128u, true, true, false, false, 103u, 0u};
    EXPECT_EQ(Rtw89RxbdEncode(c3, &rx_backing[3]), Rtw89Status::Ok);

    Rtw89RxCompletion comps[4] = {};
    u32 drained = 0u;
    EXPECT_EQ(Rtw89PciRingDrainRx(&rx_ring, 4u, comps, 4u, &drained), Rtw89Status::Ok);
    EXPECT_EQ(drained, 2u);
    EXPECT_EQ(rx_ring.completed_count, 2u);
    EXPECT_EQ(rx_ring.dropped_count, 2u);
    EXPECT_EQ(rx_ring.pending_count, 0u);
    EXPECT_EQ(comps[0].rx_pkt_len, 500u);
    EXPECT_FALSE(comps[0].is_c2h);
    EXPECT_EQ(comps[1].rx_pkt_len, 48u);
    EXPECT_TRUE(comps[1].is_c2h);
}

// ===========================================================================
// 3. Realtek rtw89 Firmware Parser & H2C/C2H Codec Tests
// ===========================================================================
void TestRtw89FirmwareAndH2cC2h()
{
    using namespace duetos::drivers::net::rtw89;

    u8 fw[kSynthRtw89FwBytes] = {};
    BuildValidRtw89Firmware(fw, kPciDeviceRtl8922ae);

    Rtw89FwSectionPlan plan{};
    EXPECT_EQ(Rtw89ParseFirmwareContainer(fw, sizeof(fw), kPciDeviceRtl8922ae, &plan), Rtw89Status::Ok);
    EXPECT_EQ(plan.chip_id, kPciDeviceRtl8922ae);
    EXPECT_EQ(plan.major_ver, 0u);
    EXPECT_EQ(plan.minor_ver, 29u);
    EXPECT_EQ(plan.sub_ver, 41u);
    EXPECT_EQ(plan.section_count, 3u);
    EXPECT_EQ(plan.dmem_bytes, 64u);
    EXPECT_EQ(plan.imem_bytes, 128u);
    EXPECT_EQ(plan.emem_bytes, 96u);
    EXPECT_EQ(plan.total_payload_bytes, 288u);

    // Chip mismatch rejected.
    EXPECT_EQ(Rtw89ParseFirmwareContainer(fw, sizeof(fw), kPciDeviceRtl8852ae, &plan), Rtw89Status::UnsupportedDevice);
    EXPECT_EQ(plan.section_count, 0u);

    // Payload CRC tamper rejected.
    u8 bad_fw[kSynthRtw89FwBytes] = {};
    BuildValidRtw89Firmware(bad_fw, kPciDeviceRtl8922ae);
    bad_fw[130] ^= 0x55u;
    EXPECT_EQ(Rtw89ParseFirmwareContainer(bad_fw, sizeof(bad_fw), kPciDeviceRtl8922ae, &plan),
              Rtw89Status::FirmwareChecksumMismatch);

    // Header CRC tamper rejected.
    BuildValidRtw89Firmware(bad_fw, kPciDeviceRtl8922ae);
    bad_fw[4] = 9u;
    EXPECT_EQ(Rtw89ParseFirmwareContainer(bad_fw, sizeof(bad_fw), kPciDeviceRtl8922ae, &plan),
              Rtw89Status::FirmwareChecksumMismatch);

    // Overlapping device target address rejected even with valid header CRC.
    BuildValidRtw89Firmware(bad_fw, kPciDeviceRtl8922ae);
    PutLe32(bad_fw + 84u, 0x18E00020u); // overlaps section 0 [0x18E00000..0x18E00040)
    RecomputeRtw89HeaderCrc(bad_fw, 3u);
    EXPECT_EQ(Rtw89ParseFirmwareContainer(bad_fw, sizeof(bad_fw), kPciDeviceRtl8922ae, &plan),
              Rtw89Status::FirmwareSectionOverlap);

    // Overlapping file offset rejected.
    BuildValidRtw89Firmware(bad_fw, kPciDeviceRtl8922ae);
    PutLe32(bad_fw + 84u + 8u, 140u); // overlaps section 0 [124..188)
    RecomputeRtw89HeaderCrc(bad_fw, 3u);
    EXPECT_EQ(Rtw89ParseFirmwareContainer(bad_fw, sizeof(bad_fw), kPciDeviceRtl8922ae, &plan),
              Rtw89Status::FirmwareSectionOverlap);

    // Truncated / bad magic / oversized rejected.
    EXPECT_EQ(Rtw89ParseFirmwareContainer(fw, 32u, kPciDeviceRtl8922ae, &plan), Rtw89Status::FirmwareTooSmall);
    EXPECT_EQ(Rtw89ParseFirmwareContainer(fw, kMaxFwBytes + 1ull, kPciDeviceRtl8922ae, &plan),
              Rtw89Status::FirmwareTooLarge);

    // H2C encode/decode round-trip + malformed rejection.
    const u8 h2c_payload[6] = {0x11u, 0x22u, 0x33u, 0x44u, 0x55u, 0x66u};
    Rtw89H2cPacket h2c_in{0u, Rtw89H2cCategory::Mac, 0x05u, 0x0Au, true, true, 0x42u, h2c_payload, 6u};
    u8 wire[64] = {};
    u32 written = 0u;
    EXPECT_EQ(Rtw89H2cEncode(h2c_in, wire, 8u, &written), Rtw89Status::BufferTooSmall);
    EXPECT_EQ(Rtw89H2cEncode(h2c_in, wire, sizeof(wire), &written), Rtw89Status::Ok);
    EXPECT_EQ(written, 14u);

    Rtw89H2cPacket h2c_out{};
    EXPECT_EQ(Rtw89H2cDecode(wire, written, &h2c_out), Rtw89Status::Ok);
    EXPECT_EQ(h2c_out.cat, Rtw89H2cCategory::Mac);
    EXPECT_EQ(h2c_out.cls, 0x05u);
    EXPECT_EQ(h2c_out.func, 0x0Au);
    EXPECT_TRUE(h2c_out.request_ack);
    EXPECT_TRUE(h2c_out.done_ack);
    EXPECT_EQ(h2c_out.h2c_seq, 0x42u);
    EXPECT_EQ(h2c_out.payload_len, 6u);
    EXPECT_EQ(h2c_out.payload[5], 0x66u);

    // Length mismatch & reserved bits in H2C rejected.
    EXPECT_EQ(Rtw89H2cDecode(wire, written - 1u, &h2c_out), Rtw89Status::H2cPacketInvalid);
    wire[3] |= 0x80u;
    EXPECT_EQ(Rtw89H2cDecode(wire, written, &h2c_out), Rtw89Status::H2cPacketInvalid);

    // C2H encode/decode round-trip + malformed rejection.
    const u8 c2h_payload[4] = {0xAAu, 0xBBu, 0xCCu, 0xDDu};
    Rtw89C2hPacket c2h_in{Rtw89H2cCategory::Outsrc, 0x12u, 0x03u, 0x00u, 0x7Fu, 0x42u, c2h_payload, 4u};
    EXPECT_EQ(Rtw89C2hEncode(c2h_in, wire, sizeof(wire), &written), Rtw89Status::Ok);
    EXPECT_EQ(written, 12u);

    Rtw89C2hPacket c2h_out{};
    EXPECT_EQ(Rtw89C2hDecode(wire, written, &c2h_out), Rtw89Status::Ok);
    EXPECT_EQ(c2h_out.cat, Rtw89H2cCategory::Outsrc);
    EXPECT_EQ(c2h_out.cls, 0x12u);
    EXPECT_EQ(c2h_out.func, 0x03u);
    EXPECT_EQ(c2h_out.c2h_seq, 0x7Fu);
    EXPECT_EQ(c2h_out.h2c_seq_echo, 0x42u);
    EXPECT_EQ(c2h_out.payload_len, 4u);
    EXPECT_EQ(c2h_out.payload[0], 0xAAu);

    Rtw89C2hPacket bad_c2h = c2h_in;
    bad_c2h.cls = 0x40u; // > 6-bit max
    EXPECT_EQ(Rtw89C2hEncode(bad_c2h, wire, sizeof(wire), &written), Rtw89Status::C2hPacketInvalid);
}

// ===========================================================================
// 4. Realtek rtw89 Fail-Closed Preflight Contract [HW-GATED] Tests
// ===========================================================================
void TestRtw89PreflightContract()
{
    using namespace duetos::drivers::net::rtw89;

    u8 fw[kSynthRtw89FwBytes] = {};
    BuildValidRtw89Firmware(fw, kPciDeviceRtl8852ce);

    const Rtw89PciIdentity id{kPciVendorRealtek, kPciDeviceRtl8852ce, 0x1043u, 0x8852u, kPciBaseClassNetwork,
                              kPciSubclassOther, kPciProgIfZero,      0x01u,   true};
    const Rtw89BarResource bar{0xFE400000ull, 0x100000ull, 0x100000ull, kRequiredBarIndex, true, true, true, true};
    const Rtw89RingSpec rings[5] = {
        {Rtw89RingKind::TxData, 0x10000000ull, 256u}, {Rtw89RingKind::TxH2c, 0x10010000ull, 64u},
        {Rtw89RingKind::TxFwDl, 0x10020000ull, 64u},  {Rtw89RingKind::RxData, 0x10030000ull, 256u},
        {Rtw89RingKind::RxC2h, 0x10040000ull, 64u},
    };

    Rtw89PreflightContract contract{};
    Rtw89PreflightInit(&contract);
    EXPECT_FALSE(Rtw89PreflightMayTouchMmio(contract));
    EXPECT_EQ(Rtw89PreflightRequestMmioAccess(&contract), Rtw89Status::HwGated);

    // Out-of-order BAR before identity latches Failed.
    EXPECT_EQ(Rtw89PreflightAcceptBar(&contract, bar), Rtw89Status::InvalidStateTransition);
    EXPECT_EQ(contract.phase, Rtw89PreflightPhase::Failed);
    EXPECT_EQ(Rtw89PreflightBeginTeardown(&contract), Rtw89Status::Ok);
    EXPECT_EQ(Rtw89PreflightFinishTeardown(&contract), Rtw89Status::Ok);
    EXPECT_EQ(contract.phase, Rtw89PreflightPhase::Cold);
    EXPECT_EQ(contract.generation, 1ull);

    // Full valid sequence -> HwGatedReady, still strictly [HW-GATED].
    EXPECT_EQ(Rtw89PreflightAcceptIdentity(&contract, id), Rtw89Status::Ok);
    EXPECT_EQ(Rtw89PreflightAcceptBar(&contract, bar), Rtw89Status::Ok);
    Rtw89FwSectionPlan plan{};
    EXPECT_EQ(Rtw89PreflightAcceptFirmware(&contract, fw, sizeof(fw), &plan), Rtw89Status::Ok);
    EXPECT_EQ(contract.staged_section_count, 3u);
    EXPECT_EQ(Rtw89PreflightAcceptRings(&contract, rings, 5u), Rtw89Status::Ok);
    EXPECT_EQ(contract.phase, Rtw89PreflightPhase::HwGatedReady);
    EXPECT_FALSE(contract.hw_mmio_allowed);
    EXPECT_FALSE(Rtw89PreflightMayTouchMmio(contract));
    EXPECT_EQ(Rtw89PreflightRequestMmioAccess(&contract), Rtw89Status::HwGated);

    // Teardown increments generation and returns to Cold.
    EXPECT_EQ(Rtw89PreflightBeginTeardown(&contract), Rtw89Status::Ok);
    EXPECT_EQ(Rtw89PreflightFinishTeardown(&contract), Rtw89Status::Ok);
    EXPECT_EQ(contract.generation, 2ull);
    EXPECT_EQ(contract.phase, Rtw89PreflightPhase::Cold);

    // Overlapping rings fail closed.
    Rtw89RingSpec bad_rings[5] = {rings[0], rings[1], rings[2], rings[3], rings[4]};
    bad_rings[1].dma_base = bad_rings[0].dma_base + 128ull;
    EXPECT_EQ(Rtw89PreflightAcceptIdentity(&contract, id), Rtw89Status::Ok);
    EXPECT_EQ(Rtw89PreflightAcceptBar(&contract, bar), Rtw89Status::Ok);
    EXPECT_EQ(Rtw89PreflightAcceptFirmware(&contract, fw, sizeof(fw), nullptr), Rtw89Status::Ok);
    EXPECT_EQ(Rtw89PreflightAcceptRings(&contract, bad_rings, 5u), Rtw89Status::RingConfigInvalid);
    EXPECT_EQ(contract.phase, Rtw89PreflightPhase::Failed);
    EXPECT_STREQ(Rtw89StatusName(Rtw89Status::HwGated), "hw-gated");
}

// ===========================================================================
// 5. Qualcomm ath11k/ath12k MHI Context & TRE Codec Tests
// ===========================================================================
void TestAth1xkMhiCodecs()
{
    using namespace duetos::drivers::net::ath1xk;

    Ath1xkChipInfo info{};
    EXPECT_EQ(Ath1xkChipFromPciId(kPciVendorQualcomm, kPciDeviceWcn7850, &info), Ath1xkStatus::Ok);
    EXPECT_EQ(info.generation, Ath1xkGeneration::Ath12kWifi7);
    EXPECT_TRUE(info.supports_wifi7);
    EXPECT_EQ(info.min_bar_bytes, kMinBarBytesHighEnd);
    EXPECT_EQ(Ath1xkChipFromPciId(kPciVendorQualcomm, kPciDeviceQca6390, &info), Ath1xkStatus::Ok);
    EXPECT_EQ(info.min_bar_bytes, kMinBarBytesAth11kClient);

    // Channel context round-trip.
    Ath1xkMhiChannelConfig ch_in{};
    ch_in.state = MhiChannelState::Enabled;
    ch_in.burst_mode = MhiBurstMode::Enable;
    ch_in.poll_cfg = 4u;
    ch_in.type = MhiChannelType::Outbound;
    ch_in.er_index = 2u;
    ch_in.ring_base_dma = 0x0000000240000000ull;
    ch_in.ring_len_bytes = 64ull * kMhiTreBytes;
    ch_in.read_ptr_dma = ch_in.ring_base_dma;
    ch_in.write_ptr_dma = ch_in.ring_base_dma + 4ull * kMhiTreBytes;

    Ath1xkMhiChannelContext ch_wire{};
    EXPECT_EQ(Ath1xkMhiChannelContextEncode(ch_in, &ch_wire), Ath1xkStatus::Ok);
    Ath1xkMhiChannelConfig ch_out{};
    EXPECT_EQ(Ath1xkMhiChannelContextDecode(ch_wire, &ch_out), Ath1xkStatus::Ok);
    EXPECT_EQ(ch_out.state, MhiChannelState::Enabled);
    EXPECT_EQ(ch_out.burst_mode, MhiBurstMode::Enable);
    EXPECT_EQ(ch_out.type, MhiChannelType::Outbound);
    EXPECT_EQ(ch_out.er_index, 2u);
    EXPECT_EQ(ch_out.ring_base_dma, ch_in.ring_base_dma);
    EXPECT_EQ(ch_out.write_ptr_dma, ch_in.write_ptr_dma);

    // Out-of-bounds wp or misaligned rp rejected.
    Ath1xkMhiChannelConfig bad_ch = ch_in;
    bad_ch.write_ptr_dma = ch_in.ring_base_dma + ch_in.ring_len_bytes;
    EXPECT_EQ(Ath1xkMhiChannelContextEncode(bad_ch, &ch_wire), Ath1xkStatus::MhiContextInvalid);
    bad_ch = ch_in;
    bad_ch.read_ptr_dma = ch_in.ring_base_dma + 8ull;
    EXPECT_EQ(Ath1xkMhiChannelContextEncode(bad_ch, &ch_wire), Ath1xkStatus::AlignmentInvalid);

    // Event ring context round-trip + malformed ertype rejected.
    Ath1xkMhiEventConfig ev_in{
        8u, 2u, 1u, 0x0000000240010000ull, 128ull * kMhiTreBytes, 0x0000000240010000ull, 0x0000000240010000ull};
    Ath1xkMhiEventContext ev_wire{};
    EXPECT_EQ(Ath1xkMhiEventContextEncode(ev_in, &ev_wire), Ath1xkStatus::Ok);
    Ath1xkMhiEventConfig ev_out{};
    EXPECT_EQ(Ath1xkMhiEventContextDecode(ev_wire, &ev_out), Ath1xkStatus::Ok);
    EXPECT_EQ(ev_out.intmod_count, 8u);
    EXPECT_EQ(ev_out.intmod_time_ms, 2u);
    EXPECT_EQ(ev_out.msi_vector, 1u);
    ev_wire.ertype = 99u;
    EXPECT_EQ(Ath1xkMhiEventContextDecode(ev_wire, &ev_out), Ath1xkStatus::MhiContextInvalid);

    // 16-byte TRE codecs (Transfer + StartChannel + malformed).
    Ath1xkMhiTreParams tre_in{MhiTreType::Transfer, 20u, 0x0000000250001000ull, 4096u, true, true, false, true};
    Ath1xkMhiTre tre_wire{};
    EXPECT_EQ(Ath1xkMhiTreEncode(tre_in, &tre_wire), Ath1xkStatus::Ok);
    Ath1xkMhiTreParams tre_out{};
    EXPECT_EQ(Ath1xkMhiTreDecode(tre_wire, &tre_out), Ath1xkStatus::Ok);
    EXPECT_EQ(tre_out.type, MhiTreType::Transfer);
    EXPECT_EQ(tre_out.channel_id, 20u);
    EXPECT_EQ(tre_out.buffer_dma, 0x0000000250001000ull);
    EXPECT_EQ(tre_out.length, 4096u);
    EXPECT_TRUE(tre_out.chain);
    EXPECT_TRUE(tre_out.ieob);
    EXPECT_FALSE(tre_out.ieot);
    EXPECT_TRUE(tre_out.bei);

    Ath1xkMhiTreParams cmd_in{MhiTreType::StartChannel, 21u, 0ull, 0u, false, false, true, false};
    EXPECT_EQ(Ath1xkMhiTreEncode(cmd_in, &tre_wire), Ath1xkStatus::Ok);
    EXPECT_EQ(Ath1xkMhiTreDecode(tre_wire, &tre_out), Ath1xkStatus::Ok);
    EXPECT_EQ(tre_out.type, MhiTreType::StartChannel);
    EXPECT_EQ(tre_out.channel_id, 21u);

    // Malformed TREs: zero DMA on transfer, non-zero DMA on Noop, reserved bits.
    Ath1xkMhiTreParams bad_tre = tre_in;
    bad_tre.buffer_dma = 0ull;
    EXPECT_EQ(Ath1xkMhiTreEncode(bad_tre, &tre_wire), Ath1xkStatus::MhiTreInvalid);
    bad_tre = cmd_in;
    bad_tre.buffer_dma = 0x1000ull;
    EXPECT_EQ(Ath1xkMhiTreEncode(bad_tre, &tre_wire), Ath1xkStatus::MhiTreInvalid);
    EXPECT_EQ(Ath1xkMhiTreEncode(tre_in, &tre_wire), Ath1xkStatus::Ok);
    tre_wire.dword1 |= 0x00000004u; // reserved bit
    EXPECT_EQ(Ath1xkMhiTreDecode(tre_wire, &tre_out), Ath1xkStatus::MhiTreInvalid);
}

// ===========================================================================
// 6. Qualcomm BHI ELF32 & ELF64 AMSS Scatter-Segment Staging Tests
// ===========================================================================
void TestAth1xkBhiElfStaging()
{
    using namespace duetos::drivers::net::ath1xk;

    static u8 elf32[kSynthElf32Bytes];
    BuildValidElf32Amss(elf32);

    Ath1xkBhiPlan plan{};
    EXPECT_EQ(Ath1xkBuildBhiStagingPlan(elf32, sizeof(elf32), 0x40000000ull, 64u * 1024u, 4096u, &plan),
              Ath1xkStatus::Ok);
    EXPECT_FALSE(plan.is_elf64);
    EXPECT_EQ(plan.entry_point, 0x4B000000ull);
    EXPECT_EQ(plan.load_segment_count, 3u);
    EXPECT_EQ(plan.scatter_entry_count, 4u); // 3 chunks (4096+4096+2048) + 1 chunk (4096)
    EXPECT_EQ(plan.total_file_bytes, 14336ull);
    EXPECT_EQ(plan.total_mem_bytes, 20480ull);
    EXPECT_EQ(plan.entries[0].byte_length, 4096u);
    EXPECT_FALSE(plan.entries[0].last_chunk_of_segment);
    EXPECT_EQ(plan.entries[2].byte_length, 2048u);
    EXPECT_TRUE(plan.entries[2].last_chunk_of_segment);
    EXPECT_EQ(plan.entries[3].host_dma_addr, 0x40003000ull);
    EXPECT_EQ(plan.entries[3].device_paddr, 0x4B100000ull);

    // ELF64 AMSS image (WCN7850).
    static u8 elf64[kSynthElf64Bytes];
    BuildValidElf64Amss(elf64);
    EXPECT_EQ(Ath1xkBuildBhiStagingPlan(elf64, sizeof(elf64), 0x50000000ull, 64u * 1024u, 4096u, &plan),
              Ath1xkStatus::Ok);
    EXPECT_TRUE(plan.is_elf64);
    EXPECT_EQ(plan.load_segment_count, 1u);
    EXPECT_EQ(plan.scatter_entry_count, 2u); // 4096 + 2048
    EXPECT_EQ(plan.entries[0].device_paddr, 0x0000000180000000ull);
    EXPECT_EQ(plan.entries[1].byte_length, 2048u);

    // Negative BHI cases: staging buffer too small, bad magic, big-endian, overlapping PT_LOAD, filesz > memsz.
    EXPECT_EQ(Ath1xkBuildBhiStagingPlan(elf32, sizeof(elf32), 0x40000000ull, 8192u, 4096u, &plan),
              Ath1xkStatus::BhiStagingExhausted);
    EXPECT_EQ(Ath1xkBuildBhiStagingPlan(elf32, sizeof(elf32), 0x40000100ull, 65536u, 4096u, &plan),
              Ath1xkStatus::AlignmentInvalid);

    static u8 bad_elf[kSynthElf32Bytes];
    BuildValidElf32Amss(bad_elf);
    bad_elf[5] = 2u; // big-endian
    EXPECT_EQ(Ath1xkBuildBhiStagingPlan(bad_elf, sizeof(bad_elf), 0x40000000ull, 65536u, 4096u, &plan),
              Ath1xkStatus::BhiElfInvalid);

    BuildValidElf32Amss(bad_elf);
    PutLe32(bad_elf + 52u + 32u + 4u, 1024u); // PHDR 1 file offset overlaps PHDR 0 [512..10752)
    EXPECT_EQ(Ath1xkBuildBhiStagingPlan(bad_elf, sizeof(bad_elf), 0x40000000ull, 65536u, 4096u, &plan),
              Ath1xkStatus::BhiSegmentOverlap);

    BuildValidElf32Amss(bad_elf);
    PutLe32(bad_elf + 52u + 20u, 100u); // memsz < filesz
    EXPECT_EQ(Ath1xkBuildBhiStagingPlan(bad_elf, sizeof(bad_elf), 0x40000000ull, 65536u, 4096u, &plan),
              Ath1xkStatus::BhiElfInvalid);
}

// ===========================================================================
// 7. Qualcomm HAL SRNG TCL Data & WBM/REO Completion Ring Tests
// ===========================================================================
void TestAth1xkHalSrngRings()
{
    using namespace duetos::drivers::net::ath1xk;

    u32 tcl_mem[16u * kSrngDescDwords] = {};
    Ath1xkSrngRing tcl{};

    // Unaligned base (needs 64B) & non-power-of-2 rejected.
    EXPECT_EQ(Ath1xkSrngInit(&tcl, Ath1xkSrngType::TclData, 0x60000020ull, tcl_mem, 16u),
              Ath1xkStatus::AlignmentInvalid);
    EXPECT_EQ(Ath1xkSrngInit(&tcl, Ath1xkSrngType::TclData, 0x60000000ull, tcl_mem, 20u),
              Ath1xkStatus::SrngConfigInvalid);
    EXPECT_EQ(Ath1xkSrngInit(&tcl, Ath1xkSrngType::TclData, 0x60000000ull, tcl_mem, 16u), Ath1xkStatus::Ok);
    EXPECT_EQ(tcl.loop_cnt, 1u);

    Ath1xkTclDataParams tx{};
    tx.buf_dma_addr = 0x0000008012340000ull; // 40-bit DMA address
    tx.rbm = 3u;
    tx.sw_cookie = 0x12345u;
    tx.encap_type = 2u;
    tx.data_len = 1500u;
    tx.tid = 5u;
    tx.vdev_id = 1u;
    tx.search_type = 1u;
    tx.lm_id = 0u;
    tx.flags = 0x04u;
    tx.pkt_offset = 0u;
    tx.search_index = 0x42u;
    tx.metadata = 0xCAFEBABEu;
    tx.ring_seq = 1u;

    // Enqueue 15 entries (max capacity - 1).
    for (u32 i = 0u; i < 15u; ++i)
    {
        tx.ring_seq = i + 1u;
        u32 idx = 0xFFu;
        EXPECT_EQ(Ath1xkSrngEnqueueTclData(&tcl, tx, &idx), Ath1xkStatus::Ok);
        EXPECT_EQ(idx, i);
    }
    EXPECT_EQ(Ath1xkSrngEnqueueTclData(&tcl, tx, nullptr), Ath1xkStatus::SrngFull);

    // Decode entry 0 back and verify exact fields & loop_cnt == 1.
    Ath1xkTclDataDesc d0{};
    d0.buf_addr_lo = tcl_mem[0];
    d0.buf_addr_hi_info = tcl_mem[1];
    d0.info0 = tcl_mem[2];
    d0.info1 = tcl_mem[3];
    d0.info2 = tcl_mem[4];
    d0.info3 = tcl_mem[5];
    d0.info4 = tcl_mem[6];
    d0.info5 = tcl_mem[7];
    Ath1xkTclDataParams dec{};
    u8 loop_seen = 0u;
    EXPECT_EQ(Ath1xkSrngDecodeTclData(d0, &dec, &loop_seen), Ath1xkStatus::Ok);
    EXPECT_EQ(dec.buf_dma_addr, tx.buf_dma_addr);
    EXPECT_EQ(dec.sw_cookie, 0x12345u);
    EXPECT_EQ(dec.data_len, 1500u);
    EXPECT_EQ(dec.ring_seq, 1u);
    EXPECT_EQ(loop_seen, 1u);

    // Misaligned tail pointer rejected.
    u32 reclaimed = 0u;
    EXPECT_EQ(Ath1xkSrngAdvanceSrcTail(&tcl, 3u, &reclaimed), Ath1xkStatus::AlignmentInvalid);
    // Reclaim 4 entries (32 dwords), then enqueue 2 more to wrap hp from 15 -> 0 -> 1.
    EXPECT_EQ(Ath1xkSrngAdvanceSrcTail(&tcl, 4u * kSrngDescDwords, &reclaimed), Ath1xkStatus::Ok);
    EXPECT_EQ(reclaimed, 4u);

    tx.ring_seq = 16u;
    EXPECT_EQ(Ath1xkSrngEnqueueTclData(&tcl, tx, nullptr), Ath1xkStatus::Ok);
    EXPECT_EQ(tcl.hp, 0u);
    EXPECT_EQ(tcl.wrap_count, 1u);
    EXPECT_EQ(tcl.loop_cnt, 2u);

    tx.ring_seq = 17u;
    EXPECT_EQ(Ath1xkSrngEnqueueTclData(&tcl, tx, nullptr), Ath1xkStatus::Ok);
    EXPECT_EQ(tcl.hp, kSrngDescDwords);
    // Entry 0 now stamped with loop_cnt == 2!
    EXPECT_EQ((tcl_mem[7] >> 24u) & 0xFFu, 2u);

    // WBM/REO completion ring publish + drain + atomic corrupt-batch rejection.
    u32 reo_mem[16u * kSrngDescDwords] = {};
    Ath1xkSrngRing reo{};
    EXPECT_EQ(Ath1xkSrngInit(&reo, Ath1xkSrngType::Reo2SwDst, 0x61000000ull, reo_mem, 16u), Ath1xkStatus::Ok);

    Ath1xkWbmReoCompParams empty_out[2] = {};
    u32 drained = 0u;
    EXPECT_EQ(Ath1xkSrngDrainDst(&reo, empty_out, 2u, &drained), Ath1xkStatus::SrngEmpty);

    for (u32 i = 0u; i < 3u; ++i)
    {
        Ath1xkWbmReoCompParams c{};
        c.buf_dma_addr = 0x0000001000000000ull + static_cast<u64>(i) * 4096ull;
        c.rbm = 5u;
        c.sw_cookie = 500u + i;
        c.rel_src = 2u;
        c.push_reason = 1u;
        c.status = 0u;
        c.msdu_len = static_cast<u16>(256u + i * 64u);
        c.peer_id = 11u;
        c.tid = 3u;
        c.flags = static_cast<u8>(kCompFlagFirstMsdu | kCompFlagLastMsdu);
        c.seq_num = static_cast<u16>(10u + i);
        c.rssi_comb = 45u;
        c.phy_rate = 1200u;
        c.timestamp = 0x1000u + i;
        EXPECT_EQ(Ath1xkSrngPublishDstEntry(&reo, c, nullptr), Ath1xkStatus::Ok);
    }

    Ath1xkWbmReoCompParams out_comps[4] = {};
    EXPECT_EQ(Ath1xkSrngDrainDst(&reo, out_comps, 4u, &drained), Ath1xkStatus::Ok);
    EXPECT_EQ(drained, 3u);
    EXPECT_EQ(reo.pending_entries, 0u);
    EXPECT_EQ(out_comps[0].sw_cookie, 500u);
    EXPECT_EQ(out_comps[2].msdu_len, 384u);
    EXPECT_EQ(out_comps[2].loop_cnt, 1u);

    // Corrupt descriptor mid-batch leaves ring pointers untouched (atomic failure).
    Ath1xkWbmReoCompParams c_good{};
    c_good.buf_dma_addr = 0x0000001000010000ull;
    c_good.msdu_len = 128u;
    c_good.flags = kCompFlagTxAcked;
    EXPECT_EQ(Ath1xkSrngPublishDstEntry(&reo, c_good, nullptr), Ath1xkStatus::Ok);
    EXPECT_EQ(Ath1xkSrngPublishDstEntry(&reo, c_good, nullptr), Ath1xkStatus::Ok);
    const u32 saved_tp = reo.tp;
    const u32 saved_pending = reo.pending_entries;
    // Corrupt second queued entry with unknown flag bit 0x80.
    const u32 second_off = (reo.tp + kSrngDescDwords) % reo.ring_dwords;
    reo_mem[second_off + 3u] |= 0x80000000u;
    EXPECT_EQ(Ath1xkSrngDrainDst(&reo, out_comps, 2u, &drained), Ath1xkStatus::SrngDescriptorInvalid);
    EXPECT_EQ(reo.tp, saved_tp);
    EXPECT_EQ(reo.pending_entries, saved_pending);
}

// ===========================================================================
// 8. Qualcomm ath11k/ath12k Preflight Gate [HW-GATED] Tests
// ===========================================================================
void TestAth1xkPreflightContract()
{
    using namespace duetos::drivers::net::ath1xk;

    static u8 elf64[kSynthElf64Bytes];
    BuildValidElf64Amss(elf64);

    const Ath1xkPciIdentity wcn7850_id{kPciVendorQualcomm, kPciDeviceWcn7850, 0x17CBu, 0x1107u, kPciBaseClassNetwork,
                                       kPciSubclassOther,  kPciProgIfZero,    0x01u,   true};
    const Ath1xkBarResource bar_1m{
        0xFE000000ull, kMinBarBytesAth11kClient, kMinBarBytesAth11kClient, kRequiredBarIndex, true, true, true, true};
    const Ath1xkBarResource bar_2m{
        0xFE200000ull, kMinBarBytesHighEnd, kMinBarBytesHighEnd, kRequiredBarIndex, true, true, true, true};

    const Ath1xkMhiChannelConfig ul{
        MhiChannelState::Enabled, MhiBurstMode::Enable, 0u,           MhiChannelType::Outbound, 0u, 0x70000000ull,
        64ull * kMhiTreBytes,     0x70000000ull,        0x70000000ull};
    const Ath1xkMhiChannelConfig dl{
        MhiChannelState::Enabled, MhiBurstMode::Enable, 0u,           MhiChannelType::Inbound, 0u, 0x70010000ull,
        64ull * kMhiTreBytes,     0x70010000ull,        0x70010000ull};
    const Ath1xkMhiEventConfig ev{4u, 1u, 0u, 0x70020000ull, 64ull * kMhiTreBytes, 0x70020000ull, 0x70020000ull};

    const Ath1xkSrngSpec srngs[5] = {
        {Ath1xkSrngType::TclData, 0x71000000ull, 256u},       {Ath1xkSrngType::TclCmd, 0x71010000ull, 64u},
        {Ath1xkSrngType::Wbm2SwRelease, 0x71020000ull, 256u}, {Ath1xkSrngType::Reo2SwDst, 0x71030000ull, 256u},
        {Ath1xkSrngType::Sw2ReoCmd, 0x71040000ull, 64u},
    };

    // WCN7850 requires 2 MiB BAR0 -> 1 MiB BAR0 rejected and latches Failed.
    Ath1xkPreflightContract c{};
    Ath1xkPreflightInit(&c);
    EXPECT_EQ(Ath1xkPreflightAcceptIdentity(&c, wcn7850_id), Ath1xkStatus::Ok);
    EXPECT_EQ(Ath1xkPreflightAcceptBar(&c, bar_1m), Ath1xkStatus::BarTooSmall);
    EXPECT_EQ(c.phase, Ath1xkPreflightPhase::Failed);
    EXPECT_EQ(Ath1xkPreflightBeginTeardown(&c), Ath1xkStatus::Ok);
    EXPECT_EQ(Ath1xkPreflightFinishTeardown(&c), Ath1xkStatus::Ok);

    // Full valid WCN7850 preflight sequence -> HwGatedReady, still strictly [HW-GATED].
    EXPECT_EQ(Ath1xkPreflightAcceptIdentity(&c, wcn7850_id), Ath1xkStatus::Ok);
    EXPECT_EQ(Ath1xkPreflightAcceptBar(&c, bar_2m), Ath1xkStatus::Ok);
    EXPECT_EQ(Ath1xkPreflightAcceptMhi(&c, ul, dl, ev), Ath1xkStatus::Ok);
    Ath1xkBhiPlan bhi_plan{};
    EXPECT_EQ(Ath1xkPreflightAcceptBhi(&c, elf64, sizeof(elf64), 0x72000000ull, 64u * 1024u, 4096u, &bhi_plan),
              Ath1xkStatus::Ok);
    EXPECT_EQ(c.bhi_scatter_count, 2u);
    EXPECT_EQ(Ath1xkPreflightAcceptSrngSet(&c, srngs, 5u), Ath1xkStatus::Ok);
    EXPECT_EQ(c.phase, Ath1xkPreflightPhase::HwGatedReady);
    EXPECT_FALSE(c.hw_mmio_allowed);
    EXPECT_FALSE(Ath1xkPreflightMayTouchMmio(c));
    EXPECT_EQ(Ath1xkPreflightRequestMmioAccess(&c), Ath1xkStatus::HwGated);

    EXPECT_EQ(Ath1xkPreflightBeginTeardown(&c), Ath1xkStatus::Ok);
    EXPECT_EQ(Ath1xkPreflightFinishTeardown(&c), Ath1xkStatus::Ok);
    EXPECT_EQ(c.phase, Ath1xkPreflightPhase::Cold);
    EXPECT_EQ(c.generation, 3ull);

    // Overlapping MHI rings fail closed.
    Ath1xkMhiChannelConfig overlap_dl = dl;
    overlap_dl.ring_base_dma = ul.ring_base_dma;
    overlap_dl.read_ptr_dma = ul.ring_base_dma;
    overlap_dl.write_ptr_dma = ul.ring_base_dma;
    EXPECT_EQ(Ath1xkPreflightAcceptIdentity(&c, wcn7850_id), Ath1xkStatus::Ok);
    EXPECT_EQ(Ath1xkPreflightAcceptBar(&c, bar_2m), Ath1xkStatus::Ok);
    EXPECT_EQ(Ath1xkPreflightAcceptMhi(&c, ul, overlap_dl, ev), Ath1xkStatus::MhiContextInvalid);
    EXPECT_EQ(c.phase, Ath1xkPreflightPhase::Failed);
    EXPECT_STREQ(Ath1xkStatusName(Ath1xkStatus::HwGated), "hw-gated");
}

} // namespace

int main()
{
    TestPciIdsAndFirmwarePolicy();
    TestRtw89DescriptorsAndRings();
    TestRtw89FirmwareAndH2cC2h();
    TestRtw89PreflightContract();
    TestAth1xkMhiCodecs();
    TestAth1xkBhiElfStaging();
    TestAth1xkHalSrngRings();
    TestAth1xkPreflightContract();
    return ::duetos_host_test::finish_main("rtw89_ath1xk_wifi_dma_wave25");
}
