/*
 * Hosted test: ZIP entry CRC-32 is written and verified (triage S18).
 *
 * Covers: kernel/util/zip.cpp (ZipExtractEntry, BuildTestZip,
 * ZipReaderSelfTest), with the real util/deflate.cpp and util/crc32.cpp.
 *
 * Before the fix the reader parsed the central-directory CRC-32 but never
 * compared it, and the only in-kernel writer (the self-test archive
 * builder) stored 0. A flipped payload byte therefore extracted as Ok.
 * The kernel TU is included directly so the test can drive its
 * anonymous-namespace archive builder, the in-kernel writer.
 */

#include "host_test_helper.h"

#include "util/crc32.h"
#include "util/zip.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include "util/zip.cpp"

namespace duetos::arch
{
std::string g_serial;
void SerialWrite(const char* s)
{
    g_serial += s;
}
} // namespace duetos::arch
namespace duetos::core
{
[[noreturn]] void Panic(const char* subsys, const char* msg)
{
    std::fprintf(stderr, "PANIC %s: %s\n", subsys, msg);
    std::abort();
}
} // namespace duetos::core

namespace
{

using duetos::u32;
using duetos::u8;
using duetos::util::Crc32;
using duetos::util::ZipEntryInfo;
using duetos::util::ZipExtractEntry;
using duetos::util::ZipOpen;
using duetos::util::ZipReadEntry;
using duetos::util::ZipReader;
using duetos::util::ZipStatus;
using duetos::util::ZipStatusName;

void Put16(u8* p, duetos::u16 v)
{
    p[0] = static_cast<u8>(v & 0xFF);
    p[1] = static_cast<u8>(v >> 8);
}

void Put32(u8* p, u32 v)
{
    for (int i = 0; i < 4; ++i)
        p[i] = static_cast<u8>(v >> (8 * i));
}

// The in-kernel writer stores the real CRC-32 of each uncompressed payload
// in both the local header and the central directory, and they round-trip.
void TestWriterStoresRealCrc()
{
    u8 buf[512] = {};
    const u32 len = duetos::util::BuildTestZip(buf, sizeof(buf));
    EXPECT_TRUE(len > 0);
    ZipReader r{};
    EXPECT_EQ(ZipOpen(buf, len, &r), ZipStatus::Ok);
    EXPECT_EQ(r.entry_count, 2u);

    ZipEntryInfo e0{};
    ZipEntryInfo e1{};
    EXPECT_EQ(ZipReadEntry(r, 0, &e0), ZipStatus::Ok);
    EXPECT_EQ(ZipReadEntry(r, 1, &e1), ZipStatus::Ok);
    const u32 crc0 = Crc32(duetos::util::kStoredPayload, sizeof(duetos::util::kStoredPayload));
    const u32 crc1 = Crc32(duetos::util::kDeflatePayload, sizeof(duetos::util::kDeflatePayload));
    EXPECT_NE(crc0, 0u);
    EXPECT_EQ(e0.crc32, crc0);
    EXPECT_EQ(e1.crc32, crc1);

    // Local header CRC field (offset 14) of the first record matches too.
    const u32 local_crc0 = u32(buf[14]) | (u32(buf[15]) << 8) | (u32(buf[16]) << 16) | (u32(buf[17]) << 24);
    EXPECT_EQ(local_crc0, crc0);

    u8 out[64] = {};
    u32 produced = 0;
    EXPECT_EQ(ZipExtractEntry(r, 0, out, sizeof(out), &produced), ZipStatus::Ok);
    EXPECT_EQ(produced, static_cast<u32>(sizeof(duetos::util::kStoredPayload)));
    EXPECT_EQ(std::memcmp(out, duetos::util::kStoredPayload, produced), 0);
    EXPECT_EQ(ZipExtractEntry(r, 1, out, sizeof(out), &produced), ZipStatus::Ok);
    EXPECT_EQ(produced, static_cast<u32>(sizeof(duetos::util::kDeflatePayload)));
    EXPECT_EQ(std::memcmp(out, duetos::util::kDeflatePayload, produced), 0);
}

// A stored entry with one payload byte flipped is rejected and reports no
// bytes; a deflate entry whose central CRC does not match is rejected too.
void TestCorruptEntriesRejected()
{
    u8 buf[512] = {};
    const u32 len = duetos::util::BuildTestZip(buf, sizeof(buf));
    EXPECT_TRUE(len > 0);
    ZipReader r{};
    EXPECT_EQ(ZipOpen(buf, len, &r), ZipStatus::Ok);

    // "hi.txt": 30-byte local header + 6-byte name, then the payload.
    buf[30 + 6 + 2] ^= 0x20;
    u8 out[64] = {};
    u32 produced = 0xDEAD;
    const ZipStatus rc0 = ZipExtractEntry(r, 0, out, sizeof(out), &produced);
    EXPECT_STREQ(ZipStatusName(rc0), "CrcMismatch");
    EXPECT_EQ(produced, 0u);
    buf[30 + 6 + 2] ^= 0x20;
    EXPECT_EQ(ZipExtractEntry(r, 0, out, sizeof(out), &produced), ZipStatus::Ok);

    // Second central record (after "hi.txt": 46 + 6 bytes), CRC at +16.
    u8* cd1 = buf + r.central_offset + 46 + 6;
    EXPECT_EQ(cd1[0], 0x50);
    cd1[16] ^= 0x01;
    produced = 0xDEAD;
    const ZipStatus rc1 = ZipExtractEntry(r, 1, out, sizeof(out), &produced);
    EXPECT_STREQ(ZipStatusName(rc1), "CrcMismatch");
    EXPECT_EQ(produced, 0u);
}

// A zero-length stored file carries CRC 0 and extracts as Ok with 0 bytes;
// the same file claiming a non-zero CRC is rejected.
void TestEmptyEntryCrc()
{
    u8 buf[128] = {};
    const char name[] = "empty";
    const duetos::u16 nlen = 5;
    // Local header.
    Put32(buf + 0, 0x04034b50);
    Put16(buf + 4, 20);
    Put16(buf + 8, 0); // stored
    Put32(buf + 14, 0);
    Put32(buf + 18, 0);
    Put32(buf + 22, 0);
    Put16(buf + 26, nlen);
    std::memcpy(buf + 30, name, nlen);
    const u32 cd_off = 30 + nlen;
    // Central directory record.
    u8* cd = buf + cd_off;
    Put32(cd + 0, 0x02014b50);
    Put16(cd + 4, 20);
    Put16(cd + 6, 20);
    Put16(cd + 10, 0);
    Put32(cd + 16, 0); // crc
    Put32(cd + 20, 0);
    Put32(cd + 24, 0);
    Put16(cd + 28, nlen);
    Put32(cd + 42, 0);
    std::memcpy(cd + 46, name, nlen);
    const u32 cd_size = 46 + nlen;
    u8* eocd = buf + cd_off + cd_size;
    Put32(eocd + 0, 0x06054b50);
    Put16(eocd + 8, 1);
    Put16(eocd + 10, 1);
    Put32(eocd + 12, cd_size);
    Put32(eocd + 16, cd_off);
    const u32 len = cd_off + cd_size + 22;

    ZipReader r{};
    EXPECT_EQ(ZipOpen(buf, len, &r), ZipStatus::Ok);
    u8 out[4] = {};
    u32 produced = 0xDEAD;
    EXPECT_EQ(ZipExtractEntry(r, 0, out, sizeof(out), &produced), ZipStatus::Ok);
    EXPECT_EQ(produced, 0u);

    Put32(cd + 16, 0x12345678);
    produced = 0xDEAD;
    EXPECT_STREQ(ZipStatusName(ZipExtractEntry(r, 0, out, sizeof(out), &produced)), "CrcMismatch");
    EXPECT_EQ(produced, 0u);
}

// The boot self-test reports PASS and now includes the CRC negative case.
void TestSelfTestPasses()
{
    duetos::arch::g_serial.clear();
    duetos::util::ZipReaderSelfTest();
    EXPECT_TRUE(duetos::arch::g_serial.find("[zip-st] PASS") != std::string::npos);
    EXPECT_TRUE(duetos::arch::g_serial.find("CRC-32 checked") != std::string::npos);
    EXPECT_TRUE(duetos::arch::g_serial.find("FAIL") == std::string::npos);
    if (duetos::arch::g_serial.find("FAIL") != std::string::npos)
        std::fprintf(stderr, "self-test output: %s", duetos::arch::g_serial.c_str());
}

} // namespace

int main()
{
    TestWriterStoresRealCrc();
    TestCorruptEntriesRejected();
    TestEmptyEntryCrc();
    TestSelfTestPasses();
    return duetos_host_test::finish_main("zip_crc");
}
