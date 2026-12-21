// Hosted regression test for Realtek Bluetooth epatch v1 selection & framing (L16).
// Real code under test:
//   kernel/drivers/usb/btusb_rtl.{h,cpp}

#include "host_test_helper.h"

#include "drivers/usb/btusb_rtl.h"

#include <array>
#include <cstring>
#include <vector>

namespace
{

using namespace duetos;
namespace rtl = duetos::drivers::usb::rtl;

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

// Build a synthetic Realtek epatch v1 file with two chip entries:
//   entry 0: chip_id=1 (rom_version=0), len=16
//   entry 1: chip_id=2 (rom_version=1), len=260 (spans two 252-byte fragments)
// followed by a multi-record extension tail:
//   [0xFF] [project_id, len=1, op=0x00] [0xAA, 0xBB, len=2, op=0x01] [51 04 FD 77]
std::vector<u8> BuildEpatch(u8 project_id = 10u, u32 fw_version = 0x11223344u)
{
    constexpr u32 kHeader = 14u;
    constexpr u32 kNum = 2u;
    constexpr u32 kTableEnd = kHeader + kNum * 8u; // 30
    constexpr u32 kBody0Off = kTableEnd;
    constexpr u32 kBody0Len = 16u;
    constexpr u32 kBody1Off = kBody0Off + kBody0Len;
    constexpr u32 kBody1Len = 260u;

    std::vector<u8> b(kBody1Off + kBody1Len, 0u);
    std::memcpy(b.data(), "Realtech", 8u);
    PutLe32(b.data() + 8u, fw_version);
    PutLe16(b.data() + 12u, kNum);

    // chip_id[0..1]
    PutLe16(b.data() + 14u, 1u);
    PutLe16(b.data() + 16u, 2u);
    // patch_len[0..1]
    PutLe16(b.data() + 18u, kBody0Len);
    PutLe16(b.data() + 20u, kBody1Len);
    // patch_off[0..1]
    PutLe32(b.data() + 22u, kBody0Off);
    PutLe32(b.data() + 26u, kBody1Off);

    for (u32 i = 0u; i < kBody0Len; ++i)
        b[kBody0Off + i] = static_cast<u8>(0xA0u + i);
    for (u32 i = 0u; i < kBody1Len; ++i)
        b[kBody1Off + i] = static_cast<u8>(i & 0xFFu);

    // Extension tail: end marker 0xFF, project record (op=0, len=1),
    // extra 2-byte record (op=1, len=2) to verify multi-record backward skip,
    // and the 4-byte signature 51 04 FD 77.
    b.push_back(0xFFu);
    b.push_back(project_id);
    b.push_back(0x01u);
    b.push_back(0x00u);
    b.push_back(0xAAu);
    b.push_back(0xBBu);
    b.push_back(0x02u);
    b.push_back(0x01u);
    b.push_back(0x51u);
    b.push_back(0x04u);
    b.push_back(0xFDu);
    b.push_back(0x77u);
    return b;
}

void TestProjectTableAndReadRomCmd()
{
    EXPECT_EQ(rtl::ProjectRomLmpSubver(10u), 0x8821u);
    EXPECT_EQ(rtl::ProjectRomLmpSubver(13u), 0x8822u);
    EXPECT_EQ(rtl::ProjectRomLmpSubver(18u), 0x8852u);
    EXPECT_EQ(rtl::ProjectRomLmpSubver(20u), 0x8852u);
    EXPECT_EQ(rtl::ProjectRomLmpSubver(99u), 0u);
    EXPECT_TRUE(rtl::IsKnownRomLmpSubver(0x8821u));
    EXPECT_TRUE(rtl::IsKnownRomLmpSubver(0x8822u));
    EXPECT_TRUE(rtl::IsKnownRomLmpSubver(0x8852u));
    EXPECT_FALSE(rtl::IsKnownRomLmpSubver(0x9999u));

    u8 cmd[8] = {};
    EXPECT_EQ(rtl::BuildReadRomVersionCmd(cmd, 2u), 0u);
    EXPECT_EQ(rtl::BuildReadRomVersionCmd(cmd, sizeof(cmd)), 3u);
    EXPECT_EQ(cmd[0], 0x6Du);
    EXPECT_EQ(cmd[1], 0xFCu);
    EXPECT_EQ(cmd[2], 0x00u);

    u8 rom = 0xFFu;
    const u8 ok_rp[2] = {0x00u, 0x02u};
    EXPECT_TRUE(rtl::ParseReadRomVersion(ok_rp, sizeof(ok_rp), &rom));
    EXPECT_EQ(rom, 2u);

    const u8 err_rp[2] = {0x01u, 0x02u};
    EXPECT_FALSE(rtl::ParseReadRomVersion(err_rp, sizeof(err_rp), &rom));
    EXPECT_FALSE(rtl::ParseReadRomVersion(ok_rp, 1u, &rom));
}

void TestEpatchSelectAndFragments()
{
    const std::vector<u8> blob = BuildEpatch(/*project_id=*/10u, 0x11223344u);
    const u32 blob_len = static_cast<u32>(blob.size());

    u8 proj = 0u;
    EXPECT_TRUE(rtl::EpatchProjectId(blob.data(), blob_len, &proj));
    EXPECT_EQ(proj, 10u);

    rtl::EpatchSelection sel{};
    EXPECT_TRUE(rtl::EpatchSelect(blob.data(), blob_len, /*rom_version=*/1u, &sel));
    EXPECT_TRUE(sel.valid);
    EXPECT_EQ(sel.project_id, 10u);
    EXPECT_EQ(sel.rom_lmp_subver, 0x8821u);
    EXPECT_EQ(sel.fw_version, 0x11223344u);
    EXPECT_EQ(sel.patch_offset, 46u);
    EXPECT_EQ(sel.patch_len, 260u);
    EXPECT_EQ(rtl::FragmentCount(sel), 2u);

    // Fragment 0: full 252 bytes, index 0x00.
    u8 cmd[rtl::kDownloadCmdMax] = {};
    u32 n = rtl::BuildDownloadCmd(blob.data(), blob_len, sel, 0u, cmd, static_cast<u32>(sizeof(cmd)));
    EXPECT_EQ(n, 256u);
    EXPECT_EQ(cmd[0], 0x20u);
    EXPECT_EQ(cmd[1], 0xFCu);
    EXPECT_EQ(cmd[2], 253u);
    EXPECT_EQ(cmd[3], 0x00u);
    EXPECT_EQ(cmd[4], 0x00u);
    EXPECT_EQ(cmd[255], 251u);

    // Fragment 1: remaining 8 bytes, index 0x81, last 4 bytes patched to fw_version LE.
    n = rtl::BuildDownloadCmd(blob.data(), blob_len, sel, 1u, cmd, static_cast<u32>(sizeof(cmd)));
    EXPECT_EQ(n, 12u);
    EXPECT_EQ(cmd[0], 0x20u);
    EXPECT_EQ(cmd[1], 0xFCu);
    EXPECT_EQ(cmd[2], 9u);
    EXPECT_EQ(cmd[3], 0x81u);
    EXPECT_EQ(cmd[4], 252u);
    EXPECT_EQ(cmd[7], 255u);
    EXPECT_EQ(cmd[8], 0x44u);
    EXPECT_EQ(cmd[9], 0x33u);
    EXPECT_EQ(cmd[10], 0x22u);
    EXPECT_EQ(cmd[11], 0x11u);

    // Out-of-range fragment rejected.
    EXPECT_EQ(rtl::BuildDownloadCmd(blob.data(), blob_len, sel, 2u, cmd, static_cast<u32>(sizeof(cmd))), 0u);

    // Index wrap rules: 0, then 1..0x7F repeating (never 0x80 mid-stream!).
    EXPECT_EQ(rtl::FragmentIndex(0u, 1u), 0x80u);
    EXPECT_EQ(rtl::FragmentIndex(0x7Fu, 0x200u), 0x7Fu);
    EXPECT_EQ(rtl::FragmentIndex(0x80u, 0x200u), 0x01u);
    EXPECT_EQ(rtl::FragmentIndex(0xFEu, 0x200u), 0x7Fu);
    EXPECT_EQ(rtl::FragmentIndex(0xFFu, 0x200u), 0x01u);
    EXPECT_EQ(rtl::FragmentIndex(0xFFu, 0x100u), 0x81u);

    // Exact multiple of 252: one full fragment (with patched last 4 bytes), then
    // an empty end fragment carrying only the index byte {0x20, 0xFC, 0x01, 0x81}.
    rtl::EpatchSelection exact = sel;
    exact.patch_len = 252u;
    EXPECT_EQ(rtl::FragmentCount(exact), 2u);
    n = rtl::BuildDownloadCmd(blob.data(), blob_len, exact, 0u, cmd, static_cast<u32>(sizeof(cmd)));
    EXPECT_EQ(n, 256u);
    EXPECT_EQ(cmd[3], 0x00u);
    EXPECT_EQ(cmd[252], 0x44u);
    EXPECT_EQ(cmd[253], 0x33u);
    EXPECT_EQ(cmd[254], 0x22u);
    EXPECT_EQ(cmd[255], 0x11u);
    n = rtl::BuildDownloadCmd(blob.data(), blob_len, exact, 1u, cmd, static_cast<u32>(sizeof(cmd)));
    EXPECT_EQ(n, 4u);
    EXPECT_EQ(cmd[0], 0x20u);
    EXPECT_EQ(cmd[1], 0xFCu);
    EXPECT_EQ(cmd[2], 0x01u);
    EXPECT_EQ(cmd[3], 0x81u);
}

void TestInvalidEpatchesRejected()
{
    rtl::EpatchSelection sel{};

    // Corrupt magic.
    std::vector<u8> bad_magic = BuildEpatch();
    bad_magic[0] = 'X';
    EXPECT_FALSE(rtl::EpatchSelect(bad_magic.data(), static_cast<u32>(bad_magic.size()), 1u, &sel));

    // Missing extension signature.
    std::vector<u8> bad_sig = BuildEpatch();
    bad_sig.back() ^= 0xFFu;
    EXPECT_FALSE(rtl::EpatchSelect(bad_sig.data(), static_cast<u32>(bad_sig.size()), 1u, &sel));

    // Unknown project ID.
    std::vector<u8> bad_proj = BuildEpatch(/*project_id=*/99u);
    EXPECT_FALSE(rtl::EpatchSelect(bad_proj.data(), static_cast<u32>(bad_proj.size()), 1u, &sel));

    // Unmatched ROM version (chip_id = 3 not in table).
    const std::vector<u8> ok = BuildEpatch();
    EXPECT_FALSE(rtl::EpatchSelect(ok.data(), static_cast<u32>(ok.size()), 2u, &sel));

    // End-of-records 0xFF before project record -> EpatchProjectId fails.
    std::vector<u8> eof_early = BuildEpatch();
    eof_early[eof_early.size() - 5u] = 0xFFu;
    u8 proj = 0u;
    EXPECT_FALSE(rtl::EpatchProjectId(eof_early.data(), static_cast<u32>(eof_early.size()), &proj));

    // Patch offset out of bounds.
    std::vector<u8> oob_off = BuildEpatch();
    PutLe32(oob_off.data() + 26u, 0x00100000u);
    EXPECT_FALSE(rtl::EpatchSelect(oob_off.data(), static_cast<u32>(oob_off.size()), 1u, &sel));

    // Patch length < 4 rejected.
    std::vector<u8> tiny_len = BuildEpatch();
    PutLe16(tiny_len.data() + 20u, 3u);
    EXPECT_FALSE(rtl::EpatchSelect(tiny_len.data(), static_cast<u32>(tiny_len.size()), 1u, &sel));

    // Old synthetic opaque "Realtech" blob without extension signature fails.
    std::array<u8, 32> opaque{};
    std::memcpy(opaque.data(), "Realtech", 8u);
    opaque[12] = 1u;
    EXPECT_FALSE(rtl::EpatchSelect(opaque.data(), static_cast<u32>(opaque.size()), 0u, &sel));
}

} // namespace

int main()
{
    TestProjectTableAndReadRomCmd();
    TestEpatchSelectAndFragments();
    TestInvalidEpatchesRejected();
    return duetos_host_test::finish_main("btusb_rtl");
}
