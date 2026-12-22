// Hosted unit test for the PCIe Advanced Error Reporting core in
// kernel/drivers/pci/pci_aer.h: status decode, the read/clear step against a
// fake write-1-to-clear register block (including the all-ones read of a
// vanished device), per-class counting and burst rate limiting, and the HEST
// firmware-first ownership check. tools/test/pcie-aer-smoke.sh covers the
// same path against QEMU's error injection.

#include "host_test_helper.h"

#include "drivers/pci/pci_aer.h"

#include <cstring>
#include <vector>

namespace aer = duetos::drivers::pci::aer;

using duetos::u16;
using duetos::u32;
using duetos::u8;

namespace
{

constexpr u32 kRcvr = 1u << 0;
constexpr u32 kBadTlp = 1u << 6;
constexpr u32 kAdvisory = 1u << 13;
constexpr u32 kDlp = 1u << 4;
constexpr u32 kCompTimeout = 1u << 14;
constexpr u32 kUnsupported = 1u << 20;
// The spec's default severity: DLP, Surprise Down, FC protocol, Receiver
// Overflow, Malformed TLP and Internal are fatal.
constexpr u32 kDefaultSeverity = 0x00462030u;

// The AER capability's registers, relative to the capability header. Status
// registers are write-1-to-clear, as on hardware.
struct FakeAer
{
    u32 uncor_status = 0;
    u32 uncor_mask = 0;
    u32 uncor_severity = kDefaultSeverity;
    u32 cor_status = 0;
    u32 cor_mask = kAdvisory;
    bool gone = false;
    u32 reads = 0;
    u32 writes = 0;

    u32 Read32(u16 offset)
    {
        ++reads;
        if (gone)
            return 0xFFFFFFFFu;
        switch (offset)
        {
        case 0x04:
            return uncor_status;
        case 0x08:
            return uncor_mask;
        case 0x0C:
            return uncor_severity;
        case 0x10:
            return cor_status;
        case 0x14:
            return cor_mask;
        default:
            return 0u;
        }
    }

    void Write32(u16 offset, u32 value)
    {
        ++writes;
        if (offset == 0x04)
            uncor_status &= ~value;
        else if (offset == 0x10)
            cor_status &= ~value;
        else
            EXPECT_TRUE(false); // nothing but the two status registers is ever written
    }
};

void TestDecodeSplitsBySeverityAndMask()
{
    const aer::Sample s = aer::DecodeStatus(kDlp | kCompTimeout | kUnsupported, kUnsupported, kDefaultSeverity,
                                            kBadTlp | kAdvisory, kAdvisory);
    EXPECT_EQ(s.bits[0], kBadTlp);
    EXPECT_EQ(s.bits[1], kCompTimeout);
    EXPECT_EQ(s.bits[2], kDlp);
    EXPECT_FALSE(s.vanished);
}

void TestCleanDeviceCostsTwoReadsAndNoWrite()
{
    FakeAer regs;
    const aer::Sample s = aer::SampleAndClear(regs);
    EXPECT_EQ(s.bits[0] | s.bits[1] | s.bits[2], 0u);
    EXPECT_EQ(regs.reads, 2u);
    EXPECT_EQ(regs.writes, 0u);
}

void TestReportedBitsAreClearedAndMaskedOnesLeft()
{
    FakeAer regs;
    regs.cor_status = kRcvr | kBadTlp | kAdvisory;
    regs.uncor_status = kCompTimeout;
    const aer::Sample s = aer::SampleAndClear(regs);
    EXPECT_EQ(s.bits[0], kRcvr | kBadTlp);
    EXPECT_EQ(s.bits[1], kCompTimeout);
    EXPECT_EQ(s.bits[2], 0u);
    EXPECT_EQ(regs.cor_status, kAdvisory);
    EXPECT_EQ(regs.uncor_status, 0u);

    // Cleared: the next pass sees nothing.
    const aer::Sample again = aer::SampleAndClear(regs);
    EXPECT_EQ(again.bits[0] | again.bits[1] | again.bits[2], 0u);
}

void TestVanishedDeviceIsNeitherCountedNorWritten()
{
    FakeAer regs;
    regs.gone = true;
    const aer::Sample s = aer::SampleAndClear(regs);
    EXPECT_TRUE(s.vanished);
    EXPECT_EQ(s.bits[0] | s.bits[1] | s.bits[2], 0u);
    EXPECT_EQ(regs.writes, 0u);

    aer::Tracker t{};
    const aer::Notice n = aer::Note(t, s);
    EXPECT_EQ(n.announce[0] | n.announce[1] | n.announce[2], 0u);
    EXPECT_EQ(t.totals[0] + t.totals[1] + t.totals[2], 0u);
}

void TestOneNoticePerBurstAndEveryErrorCounted()
{
    aer::Tracker t{};
    aer::Sample hit{};
    hit.bits[0] = kBadTlp;
    const aer::Sample clean{};

    EXPECT_EQ(aer::Note(t, hit).announce[0], kBadTlp);
    // A board that floods correctable errors: counted, not announced again.
    for (u32 i = 0; i < 50; ++i)
        EXPECT_EQ(aer::Note(t, hit).announce[0], 0u);
    EXPECT_EQ(t.totals[0], 51u);

    // A pause shorter than the quiet window stays in the same burst.
    for (u32 i = 0; i + 1 < aer::kQuietPolls; ++i)
        (void)aer::Note(t, clean);
    EXPECT_EQ(aer::Note(t, hit).announce[0], 0u);

    // A full quiet window ends it; the next error is announced and counted.
    for (u32 i = 0; i < aer::kQuietPolls; ++i)
        (void)aer::Note(t, clean);
    EXPECT_EQ(aer::Note(t, hit).announce[0], kBadTlp);
    EXPECT_EQ(t.totals[0], 53u);
}

void TestAWorseClassIsAnnouncedDuringACorrectableFlood()
{
    aer::Tracker t{};
    aer::Sample corr{};
    corr.bits[0] = kBadTlp;
    (void)aer::Note(t, corr);

    aer::Sample both = corr;
    both.bits[2] = kDlp;
    const aer::Notice n = aer::Note(t, both);
    EXPECT_EQ(n.announce[0], 0u);
    EXPECT_EQ(n.announce[2], kDlp);
    EXPECT_EQ(t.totals[0], 2u);
    EXPECT_EQ(t.totals[2], 1u);

    // Two bits of one class in one poll are two errors.
    aer::Sample two{};
    two.bits[1] = kCompTimeout | kUnsupported;
    (void)aer::Note(t, two);
    EXPECT_EQ(t.totals[1], 2u);
}

void TestANewUncorrectableTypeIsAnnouncedInsideABurst()
{
    aer::Tracker t{};
    aer::Sample hit{};
    hit.bits[1] = kCompTimeout;
    hit.bits[0] = kBadTlp;
    (void)aer::Note(t, hit);
    hit.bits[1] = kCompTimeout | kUnsupported;
    hit.bits[0] = kBadTlp | kRcvr;
    const aer::Notice n = aer::Note(t, hit);
    EXPECT_EQ(n.announce[1], kUnsupported);
    EXPECT_EQ(n.announce[0], 0u); // a correctable flood stays quiet
}

void TestEveryTypeFitsItsLine()
{
    char label[aer::kLabelBytes];
    aer::FormatLabel(label, 0xff, 0x1f, 0x7, 0xffff, 0xffff);
    for (u32 sev = 0; sev < aer::kSeverityCount; ++sev)
    {
        for (u32 bit = 0; bit < 32; ++bit)
        {
            const char* what = aer::ErrorMessage(static_cast<aer::Severity>(sev), 1u << bit);
            char line[aer::kLineBytes];
            aer::FormatLine(line, what, label);
            EXPECT_TRUE(std::strlen(line) == std::strlen(what) + 1 + std::strlen(label));
        }
    }
}

void TestMessagesNameTheClassAndType()
{
    EXPECT_TRUE(std::strcmp(aer::ErrorMessage(aer::Severity::Corrected, kBadTlp), "corrected error: Bad TLP") == 0);
    EXPECT_TRUE(std::strcmp(aer::ErrorMessage(aer::Severity::NonFatal, kCompTimeout),
                            "non-fatal error: Completion Timeout") == 0);
    EXPECT_TRUE(std::strcmp(aer::ErrorMessage(aer::Severity::Fatal, kDlp), "fatal error: Data Link Protocol") == 0);
    // The lowest set bit names a multi-bit sample; an unnamed bit still says its class.
    EXPECT_TRUE(std::strcmp(aer::ErrorMessage(aer::Severity::Corrected, kRcvr | kBadTlp),
                            "corrected error: Receiver Error") == 0);
    EXPECT_TRUE(std::strcmp(aer::ErrorMessage(aer::Severity::Fatal, 1u << 31), "fatal error: unknown type") == 0);

    char label[aer::kLabelBytes];
    aer::FormatLabel(label, 0x03, 0x1f, 0x7, 0x8086, 0x10d3);
    EXPECT_TRUE(std::strcmp(label, "03:1f.7 8086:10d3") == 0);
}

void TestStatusCell()
{
    char cell[duetos::drivers::pci::aer::kStatusBytes] = "keep";
    EXPECT_FALSE(aer::FormatStatus(cell, {0, 0, 0}));
    EXPECT_TRUE(std::strcmp(cell, "keep") == 0);
    EXPECT_TRUE(aer::FormatStatus(cell, {2, 0, 1}));
    EXPECT_TRUE(std::strcmp(cell, "3 ERR") == 0);
    EXPECT_TRUE(aer::FormatStatus(cell, {0xFFFFFFFFu, 0xFFFFFFFFu, 0}));
    EXPECT_TRUE(std::strcmp(cell, "9999 ERR") == 0);
}

// Minimal HEST writer: header, error source count, then raw entries.
struct Hest
{
    std::vector<u8> bytes = std::vector<u8>(40, 0);

    void Put(size_t at, u32 value, u32 width)
    {
        for (u32 i = 0; i < width; ++i)
            bytes[at + i] = static_cast<u8>(value >> (8u * i));
    }

    // type / size in bytes / FLAGS (offset 6) / bank count at `bank_at`.
    void Add(u16 type, u32 size, u8 flags, u32 bank_at = 0, u8 banks = 0)
    {
        const size_t at = bytes.size();
        bytes.resize(at + size + 28u * banks, 0);
        Put(at, type, 2);
        bytes[at + 6] = flags;
        if (bank_at != 0)
            bytes[at + bank_at] = banks;
        Put(36, Count() + 1u, 4);
    }

    u32 Count() const { return static_cast<u32>(bytes[36]) | (static_cast<u32>(bytes[37]) << 8); }

    aer::Owner Owner()
    {
        std::memcpy(bytes.data(), "HEST", 4);
        Put(4, static_cast<u32>(bytes.size()), 4);
        bytes[9] = 0;
        u8 sum = 0;
        for (const u8 b : bytes)
            sum = static_cast<u8>(sum + b);
        bytes[9] = static_cast<u8>(0u - sum);
        return aer::ParseHestOwner(bytes.data(), static_cast<u32>(bytes.size()));
    }
};

void TestHestOwnership()
{
    constexpr u8 kFirmwareFirst = 1;
    {
        Hest h;
        EXPECT_TRUE(h.Owner() == aer::Owner::Os);
    }
    // AER entries without FIRMWARE_FIRST, after entries of every other layout.
    {
        Hest h;
        h.Add(0, 40, kFirmwareFirst, 32, 3); // machine check: its flag is not about AER
        h.Add(1, 48, kFirmwareFirst, 44, 2);
        h.Add(2, 20, 0);
        h.Add(9, 64, 0);
        h.Add(10, 92, 0);
        h.Add(11, 48, 0, 44, 1);
        h.Add(6, 48, 0);
        h.Add(7, 44, 0);
        h.Add(8, 56, 0);
        EXPECT_TRUE(h.Owner() == aer::Owner::Os);
    }
    for (const u16 type : {u16{6}, u16{7}, u16{8}})
    {
        Hest h;
        h.Add(1, 48, 0, 44, 2);
        h.Add(type, type == 6 ? 48u : (type == 7 ? 44u : 56u), kFirmwareFirst);
        EXPECT_TRUE(h.Owner() == aer::Owner::Firmware);
    }
    // Anything the walk cannot follow leaves AER alone.
    {
        Hest h;
        h.Add(5, 40, 0);
        EXPECT_TRUE(h.Owner() == aer::Owner::Unreadable);
    }
    {
        Hest h;
        h.Add(7, 44, 0);
        h.Put(36, 2, 4); // claims a second entry that is not there
        EXPECT_TRUE(h.Owner() == aer::Owner::Unreadable);
    }
    {
        Hest h;
        (void)h.Owner();
        h.bytes[9] ^= 0x5Au; // bad checksum
        EXPECT_TRUE(aer::ParseHestOwner(h.bytes.data(), static_cast<u32>(h.bytes.size())) == aer::Owner::Unreadable);
        EXPECT_TRUE(aer::ParseHestOwner(h.bytes.data(), 8) == aer::Owner::Unreadable);
        EXPECT_TRUE(aer::ParseHestOwner(nullptr, 40) == aer::Owner::Unreadable);
    }
}

} // namespace

int main()
{
    TestDecodeSplitsBySeverityAndMask();
    TestCleanDeviceCostsTwoReadsAndNoWrite();
    TestReportedBitsAreClearedAndMaskedOnesLeft();
    TestVanishedDeviceIsNeitherCountedNorWritten();
    TestOneNoticePerBurstAndEveryErrorCounted();
    TestAWorseClassIsAnnouncedDuringACorrectableFlood();
    TestANewUncorrectableTypeIsAnnouncedInsideABurst();
    TestEveryTypeFitsItsLine();
    TestMessagesNameTheClassAndType();
    TestStatusCell();
    TestHestOwnership();
    return ::duetos_host_test::finish_main("test_pci_aer");
}
