// Host test: kernel/drivers/usb/msc_bot.cpp, the USB mass-storage Bulk-Only
// Transport command engine, over a mocked BOT stick (usb-msc-unwired).
// Before the fix neither MscBotCommand / MscBotIdentify / MscBotRead /
// MscBotWrite nor MscBuildCbwWrite10 existed, so no USB disk was reachable.
//
// Covers: identify (UNIT ATTENTION retry, MEDIUM NOT PRESENT, non-disk
// INQUIRY, READ CAPACITY(16) fallback), READ/WRITE round trips with
// chunking and READ(10)/READ(16) selection, the BOT recovery rules (CSW
// STALL 5.3.3, data-phase STALL 6.7, mis-tagged CSW and phase error with
// Reset Recovery 5.3.4), a failed Reset Recovery (lost session) and a
// timeout (wedged session) failing closed with zero traffic, the
// no-disk-write refusal, SYNCHRONIZE CACHE, and WRITE(10) CBW bytes.

#include "core/boot_safety_policy.h"
#include "drivers/usb/msc_bot.h"
#include "drivers/usb/msc_scsi.h"
#include "host_test_helper.h"

#include <cstring>
#include <vector>

using duetos::i32;
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;
namespace msc = duetos::drivers::usb::msc;

namespace
{

u32 LeU32(const u8* p)
{
    return u32(p[0]) | (u32(p[1]) << 8) | (u32(p[2]) << 16) | (u32(p[3]) << 24);
}
u32 BeU32(const u8* p)
{
    return (u32(p[0]) << 24) | (u32(p[1]) << 16) | (u32(p[2]) << 8) | u32(p[3]);
}
u64 BeU64(const u8* p)
{
    return (u64(BeU32(p)) << 32) | u64(BeU32(p + 4));
}
void PutLeU32(u8* p, u32 v)
{
    for (u32 i = 0; i < 4; ++i)
        p[i] = u8(v >> (8u * i));
}
void PutBeU32(u8* p, u32 v)
{
    for (u32 i = 0; i < 4; ++i)
        p[i] = u8(v >> (24u - 8u * i));
}
void PutBeU64(u8* p, u64 v)
{
    PutBeU32(p, u32(v >> 32));
    PutBeU32(p + 4, u32(v));
}

enum class Phase
{
    Cbw,
    DataIn,
    DataOut,
    Csw
};

// A BOT target backed by `image`, which models LBAs [lba_base, lba_base + blocks).
struct FakeStick
{
    std::vector<u8> image;
    u64 lba_base = 0;
    u64 reported_last_lba = 0; // READ CAPACITY(16) value
    bool rc10_saturates = false;
    u8 peripheral_type = 0x00;
    Phase phase = Phase::Cbw;
    std::vector<u8> data_in;
    u64 out_lba = 0;
    u32 out_len = 0;
    u32 tag = 0;
    u8 status = 0;
    bool unit_attention = true;   // first TUR reports UA
    bool medium_absent = false;   // every TUR reports NOT READY / 3A
    bool ua_on_next_read = false; // next READ reports UA once
    u8 ua_next_read_asc = 0x29;   // ASC for ua_on_next_read
    bool ua_on_next_write = false;
    u8 ua_next_write_asc = 0x28; // ASC for ua_on_next_write (medium changed)
    bool no_sync_cache = false;  // SYNCHRONIZE CACHE is ILLEGAL REQUEST
    u8 sense_key = 0;
    u8 asc = 0;
    u32 stall_csw = 0;
    bool stall_data_in = false;
    bool corrupt_tag = false;
    bool phase_error_next = false;
    bool timeout_next_in = false;
    bool reset_fails = false;
    bool override_residue = false;
    u32 next_residue = 0;
    u32 short_data_in_cap = 0; // if non-zero, cap next DataIn USB bytes to this value
    u32 resets = 0;
    u32 clears = 0;
    u32 clears_in = 0;
    u32 transfers = 0;
    u32 cbws = 0;
    std::vector<u8> opcodes;

    explicit FakeStick(u32 blocks) : image(blocks * 512u), reported_last_lba(blocks - 1u) {}
};

void Fail(FakeStick& f, u8 key, u8 asc)
{
    f.status = 1;
    f.sense_key = key;
    f.asc = asc;
}

void ReadBlocks(FakeStick& f, u64 lba, u32 n)
{
    const u64 first = (lba - f.lba_base) * 512u;
    f.data_in.assign(f.image.begin() + static_cast<long>(first),
                     f.image.begin() + static_cast<long>(first + u64(n) * 512u));
}

void Execute(FakeStick& f, const u8* cdb, u32 data_len)
{
    f.status = 0;
    f.data_in.clear();
    f.opcodes.push_back(cdb[0]);
    switch (cdb[0])
    {
    case msc::kScsiInquiry:
        f.data_in.assign(36, u8(' '));
        f.data_in[0] = f.peripheral_type;
        f.data_in[1] = 0x80;
        f.data_in[2] = 0x06;
        f.data_in[3] = 0x02;
        f.data_in[4] = 31;
        std::memcpy(&f.data_in[8], "DUETOS  ", 8);
        std::memcpy(&f.data_in[16], "FakeStick       ", 16);
        std::memcpy(&f.data_in[32], "0001", 4);
        break;
    case msc::kScsiTestUnitReady:
        if (f.medium_absent)
            Fail(f, msc::kSenseKeyNotReady, 0x3A);
        else if (f.unit_attention)
        {
            f.unit_attention = false;
            Fail(f, msc::kSenseKeyUnitAttention, 0x28);
        }
        break;
    case msc::kScsiRequestSense:
        f.data_in.assign(18, u8(0));
        f.data_in[0] = 0x70;
        f.data_in[2] = f.sense_key;
        f.data_in[7] = 10;
        f.data_in[12] = f.asc;
        f.sense_key = 0;
        f.asc = 0;
        break;
    case msc::kScsiReadCapacity10:
        f.data_in.assign(8, u8(0));
        PutBeU32(&f.data_in[0], f.rc10_saturates ? 0xFFFFFFFFu : u32(f.reported_last_lba));
        PutBeU32(&f.data_in[4], 512u);
        break;
    case msc::kScsiServiceActionIn16:
        f.data_in.assign(32, u8(0));
        PutBeU64(&f.data_in[0], f.reported_last_lba);
        PutBeU32(&f.data_in[8], 512u);
        break;
    case msc::kScsiRead10:
    case msc::kScsiRead16:
    {
        if (f.ua_on_next_read)
        {
            f.ua_on_next_read = false;
            Fail(f, msc::kSenseKeyUnitAttention, f.ua_next_read_asc);
            break;
        }
        const bool r16 = cdb[0] == msc::kScsiRead16;
        const u64 lba = r16 ? BeU64(cdb + 2) : u64(BeU32(cdb + 2));
        const u32 n = r16 ? BeU32(cdb + 10) : ((u32(cdb[7]) << 8) | u32(cdb[8]));
        ReadBlocks(f, lba, n);
        break;
    }
    case msc::kScsiWrite10:
    case msc::kScsiWrite16:
    {
        if (f.ua_on_next_write)
        {
            f.ua_on_next_write = false;
            Fail(f, msc::kSenseKeyUnitAttention, f.ua_next_write_asc);
            break;
        }
        const bool w16 = cdb[0] == msc::kScsiWrite16;
        f.out_lba = w16 ? BeU64(cdb + 2) : u64(BeU32(cdb + 2));
        f.out_len = 0;
        break;
    }
    case msc::kScsiSynchronizeCache10:
        if (f.no_sync_cache)
            Fail(f, msc::kSenseKeyIllegalRequest, 0x20);
        break;
    default:
        Fail(f, msc::kSenseKeyIllegalRequest, 0x20);
        break;
    }
    if (f.data_in.size() > data_len)
        f.data_in.resize(data_len);
}

msc::MscXfer FakeOut(void* ctx, const u8* buf, u32 len, u32* actual)
{
    auto& f = *static_cast<FakeStick*>(ctx);
    ++f.transfers;
    *actual = 0;
    if (f.phase == Phase::Cbw)
    {
        if (len != msc::kCbwSize || std::memcmp(buf, "USBC", 4) != 0)
            return msc::MscXfer::Stall;
        ++f.cbws;
        f.tag = LeU32(buf + 4);
        const u32 data_len = LeU32(buf + 8);
        const bool in = (buf[12] & 0x80u) != 0;
        const u8* cdb = buf + 15;
        Execute(f, cdb, data_len);
        if (f.status == 0 && (cdb[0] == msc::kScsiWrite10 || cdb[0] == msc::kScsiWrite16))
            f.phase = Phase::DataOut;
        else
            f.phase = (data_len != 0 && in) ? Phase::DataIn : Phase::Csw;
        *actual = len;
        return msc::MscXfer::Ok;
    }
    if (f.phase == Phase::DataOut)
    {
        std::memcpy(f.image.data() + (f.out_lba - f.lba_base) * 512u, buf, len);
        f.phase = Phase::Csw;
        *actual = len;
        return msc::MscXfer::Ok;
    }
    return msc::MscXfer::Stall;
}

msc::MscXfer FakeIn(void* ctx, u8* buf, u32 len, u32* actual)
{
    auto& f = *static_cast<FakeStick*>(ctx);
    ++f.transfers;
    *actual = 0;
    if (f.timeout_next_in)
    {
        f.timeout_next_in = false;
        return msc::MscXfer::Timeout;
    }
    if (f.phase == Phase::DataIn)
    {
        if (f.stall_data_in)
        {
            // Device aborts the data phase with a STALL and fails the command.
            f.stall_data_in = false;
            Fail(f, msc::kSenseKeyMediumError, 0x11);
            f.phase = Phase::Csw;
            return msc::MscXfer::Stall;
        }
        if (f.status != 0)
        {
            // A failed command with an IN data phase: STALL it (BOT 6.7.2).
            f.phase = Phase::Csw;
            return msc::MscXfer::Stall;
        }
        u32 n = len < u32(f.data_in.size()) ? len : u32(f.data_in.size());
        if (f.short_data_in_cap != 0)
        {
            if (n > f.short_data_in_cap)
                n = f.short_data_in_cap;
            f.short_data_in_cap = 0;
        }
        std::memcpy(buf, f.data_in.data(), n);
        *actual = n;
        f.phase = Phase::Csw;
        return msc::MscXfer::Ok;
    }
    if (f.phase == Phase::Csw)
    {
        if (f.stall_csw > 0)
        {
            --f.stall_csw;
            return msc::MscXfer::Stall;
        }
        if (len < msc::kCswSize)
            return msc::MscXfer::Stall;
        std::memcpy(buf, "USBS", 4);
        PutLeU32(buf + 4, f.corrupt_tag ? f.tag + 1u : f.tag);
        f.corrupt_tag = false;
        const u32 res = f.override_residue ? f.next_residue : 0u;
        f.override_residue = false;
        f.next_residue = 0;
        PutLeU32(buf + 8, res);
        buf[12] = f.phase_error_next ? u8(2) : f.status;
        f.phase_error_next = false;
        *actual = msc::kCswSize;
        f.phase = Phase::Cbw;
        return msc::MscXfer::Ok;
    }
    return msc::MscXfer::Stall;
}

bool FakeClear(void* ctx, u8 ep)
{
    auto& f = *static_cast<FakeStick*>(ctx);
    ++f.clears;
    if ((ep & 0x80u) != 0)
        ++f.clears_in;
    return true;
}

bool FakeReset(void* ctx)
{
    auto& f = *static_cast<FakeStick*>(ctx);
    ++f.resets;
    if (f.reset_fails)
        return false;
    f.phase = Phase::Cbw;
    return true;
}

msc::MscBotSession MakeSession(FakeStick& f)
{
    msc::MscBotSession s{};
    s.t.ctx = &f;
    s.t.bulk_out = &FakeOut;
    s.t.bulk_in = &FakeIn;
    s.t.clear_halt = &FakeClear;
    s.t.bot_reset = &FakeReset;
    s.lun = 0;
    s.bulk_in_ep = 0x81;
    s.bulk_out_ep = 0x02;
    s.next_tag = 1;
    return s;
}

void FillPattern(FakeStick& f)
{
    for (u32 i = 0; i < f.image.size(); ++i)
        f.image[i] = u8(i * 7u + 3u);
}

u32 g_backoffs = 0;
void CountBackoff(void*)
{
    ++g_backoffs;
}

void TestIdentifyReadWrite()
{
    FakeStick f(256);
    FillPattern(f);
    msc::MscBotSession s = MakeSession(f);
    msc::MscDiskGeometry g{};
    g_backoffs = 0;
    // TUR -> UNIT ATTENTION -> REQUEST SENSE -> backoff -> TUR passes.
    EXPECT_TRUE(msc::MscBotIdentify(&s, &g, 5, &CountBackoff, nullptr));
    EXPECT_EQ(g_backoffs, 1u);
    EXPECT_EQ(g.last_lba, u64(255));
    EXPECT_EQ(g.block_size, 512u);
    EXPECT_STREQ(g.inquiry.vendor_id, "DUETOS");

    std::vector<u8> rd(200u * 512u);
    EXPECT_EQ(msc::MscBotRead(&s, g, 0, 4, rd.data()), 0);
    EXPECT_EQ(std::memcmp(rd.data(), f.image.data(), 4u * 512u), 0);

    // Chunking: 200 blocks = 128 + 72 -> exactly two READ(10) CBWs.
    const u32 cbws_before = f.cbws;
    EXPECT_EQ(msc::MscBotRead(&s, g, 10, 200, rd.data()), 0);
    EXPECT_EQ(f.cbws - cbws_before, 2u);
    EXPECT_EQ(std::memcmp(rd.data(), f.image.data() + 10u * 512u, 200u * 512u), 0);
    EXPECT_EQ(f.opcodes.back(), msc::kScsiRead10);

    std::vector<u8> wr(512u, u8(0xA5));
    EXPECT_EQ(msc::MscBotWrite(&s, g, 5, 1, wr.data()), 0);
    EXPECT_EQ(f.opcodes.back(), msc::kScsiWrite10);
    EXPECT_EQ(msc::MscBotRead(&s, g, 5, 1, rd.data()), 0);
    EXPECT_EQ(std::memcmp(rd.data(), wr.data(), 512), 0);

    // UNIT ATTENTION on a READ: REQUEST SENSE, one retry, success.
    f.ua_on_next_read = true;
    EXPECT_EQ(msc::MscBotRead(&s, g, 1, 1, rd.data()), 0);
    EXPECT_EQ(std::memcmp(rd.data(), f.image.data() + 512u, 512), 0);

    // Out of range: no traffic.
    const u32 before = f.transfers;
    EXPECT_EQ(msc::MscBotRead(&s, g, 256, 1, rd.data()), -1);
    EXPECT_EQ(msc::MscBotRead(&s, g, 255, 2, rd.data()), -1);
    EXPECT_EQ(f.transfers, before);

    // SYNCHRONIZE CACHE: supported, then rejected as ILLEGAL REQUEST.
    EXPECT_TRUE(msc::MscBotSyncCache(&s) == msc::MscSyncResult::Ok);
    f.no_sync_cache = true;
    EXPECT_TRUE(msc::MscBotSyncCache(&s) == msc::MscSyncResult::Unsupported);
    EXPECT_FALSE(msc::MscBotSessionDead(s));
}

void TestRecoveryRules()
{
    FakeStick f(64);
    FillPattern(f);
    f.unit_attention = false;
    msc::MscBotSession s = MakeSession(f);
    msc::MscDiskGeometry g{};
    EXPECT_TRUE(msc::MscBotIdentify(&s, &g, 2, nullptr, nullptr));
    std::vector<u8> rd(512u);

    // 5.3.3: STALL on the CSW is cleared once and the CSW re-read.
    f.stall_csw = 1;
    EXPECT_EQ(msc::MscBotRead(&s, g, 1, 1, rd.data()), 0);
    EXPECT_EQ(f.clears, 1u);
    EXPECT_EQ(s.stall_clears, 1u);
    EXPECT_EQ(f.resets, 0u);

    // 6.7: STALL in the data-IN phase clears Bulk-In and still reads the
    // CSW (status Failed), so no Reset Recovery and the stick stays usable.
    f.clears = 0;
    f.clears_in = 0;
    f.stall_data_in = true;
    u8 cbw[msc::kCbwSize];
    EXPECT_TRUE(msc::MscBuildCbwRead10(cbw, msc::kCbwSize, 700u, 0, 3, 1, 512));
    u32 moved = 99;
    EXPECT_TRUE(msc::MscBotCommand(&s, cbw, rd.data(), 512, true, &moved) == msc::MscCmdResult::Failed);
    EXPECT_EQ(moved, 0u);
    EXPECT_EQ(f.clears_in, 1u);
    EXPECT_EQ(f.resets, 0u);
    EXPECT_TRUE(f.phase == Phase::Cbw); // the CSW was consumed
    msc::SenseData sd{};
    EXPECT_TRUE(msc::MscBotRequestSense(&s, &sd));
    EXPECT_EQ(sd.sense_key, msc::kSenseKeyMediumError);
    EXPECT_EQ(msc::MscBotRead(&s, g, 3, 1, rd.data()), 0);

    // 5.3.4: a mis-tagged CSW runs exactly one Reset Recovery (reset + both
    // HALT clears); the next command passes.
    f.clears = 0;
    f.corrupt_tag = true;
    EXPECT_TRUE(msc::MscBuildCbwTestUnitReady(cbw, msc::kCbwSize, 900u, 0));
    EXPECT_TRUE(msc::MscBotCommand(&s, cbw, nullptr, 0, false, nullptr) == msc::MscCmdResult::TransportError);
    EXPECT_EQ(f.resets, 1u);
    EXPECT_EQ(f.clears, 2u);
    EXPECT_TRUE(msc::MscBuildCbwTestUnitReady(cbw, msc::kCbwSize, 901u, 0));
    EXPECT_TRUE(msc::MscBotCommand(&s, cbw, nullptr, 0, false, nullptr) == msc::MscCmdResult::Passed);

    // Phase error (CSW status 2): Reset Recovery, PhaseError.
    f.phase_error_next = true;
    EXPECT_TRUE(msc::MscBuildCbwTestUnitReady(cbw, msc::kCbwSize, 902u, 0));
    EXPECT_TRUE(msc::MscBotCommand(&s, cbw, nullptr, 0, false, nullptr) == msc::MscCmdResult::PhaseError);
    EXPECT_EQ(f.resets, 2u);
    EXPECT_FALSE(msc::MscBotSessionDead(s));

    // A phase error whose Reset Recovery fails loses the session: Wedged
    // now, and every later command returns Wedged with zero traffic.
    f.phase_error_next = true;
    f.reset_fails = true;
    EXPECT_TRUE(msc::MscBuildCbwTestUnitReady(cbw, msc::kCbwSize, 903u, 0));
    EXPECT_TRUE(msc::MscBotCommand(&s, cbw, nullptr, 0, false, nullptr) == msc::MscCmdResult::Wedged);
    EXPECT_TRUE(s.lost);
    EXPECT_FALSE(s.wedged);
    const u32 lost_at = f.transfers;
    EXPECT_TRUE(msc::MscBotCommand(&s, cbw, nullptr, 0, false, nullptr) == msc::MscCmdResult::Wedged);
    EXPECT_EQ(msc::MscBotRead(&s, g, 0, 1, rd.data()), -1);
    EXPECT_EQ(f.transfers, lost_at);
}

void TestTimeoutWedges()
{
    FakeStick f(64);
    f.unit_attention = false;
    msc::MscBotSession s = MakeSession(f);
    msc::MscDiskGeometry g{};
    EXPECT_TRUE(msc::MscBotIdentify(&s, &g, 2, nullptr, nullptr));
    std::vector<u8> rd(512u);
    f.timeout_next_in = true;
    EXPECT_EQ(msc::MscBotRead(&s, g, 0, 1, rd.data()), -1);
    EXPECT_TRUE(s.wedged);
    EXPECT_EQ(f.resets, 0u); // a timeout never touches the pipes
    const u32 wedged_at = f.transfers;
    u8 cbw[msc::kCbwSize];
    EXPECT_TRUE(msc::MscBuildCbwTestUnitReady(cbw, msc::kCbwSize, 904u, 0));
    EXPECT_TRUE(msc::MscBotCommand(&s, cbw, nullptr, 0, false, nullptr) == msc::MscCmdResult::Wedged);
    EXPECT_EQ(f.transfers, wedged_at);
}

void TestIdentifyRejects()
{
    {
        // Empty card-reader slot: one TUR, REQUEST SENSE 02/3A, give up.
        FakeStick f(64);
        f.medium_absent = true;
        msc::MscBotSession s = MakeSession(f);
        msc::MscDiskGeometry g{};
        EXPECT_FALSE(msc::MscBotIdentify(&s, &g, 20, nullptr, nullptr));
        u32 turs = 0;
        for (u8 op : f.opcodes)
            turs += op == msc::kScsiTestUnitReady ? 1u : 0u;
        EXPECT_EQ(turs, 1u);
    }
    {
        // Optical drive (peripheral type 5): not bound, no TUR sent.
        FakeStick f(64);
        f.peripheral_type = msc::kScsiPeripheralCdRomDvd;
        msc::MscBotSession s = MakeSession(f);
        msc::MscDiskGeometry g{};
        EXPECT_FALSE(msc::MscBotIdentify(&s, &g, 5, nullptr, nullptr));
        EXPECT_EQ(f.opcodes.size(), size_t(1));
    }
}

void TestReadCapacity16AndRead16()
{
    // A disk past 2^32 blocks: READ CAPACITY(10) saturates, (16) reports the
    // real size, and a read crossing LBA 2^32 uses READ(16).
    FakeStick f(8);
    FillPattern(f);
    f.unit_attention = false;
    f.rc10_saturates = true;
    f.lba_base = 0xFFFFFFFEull;
    f.reported_last_lba = 0x1'0000'0010ull;
    msc::MscBotSession s = MakeSession(f);
    msc::MscDiskGeometry g{};
    EXPECT_TRUE(msc::MscBotIdentify(&s, &g, 2, nullptr, nullptr));
    EXPECT_EQ(g.last_lba, 0x1'0000'0010ull);
    bool saw_rc16 = false;
    for (u8 op : f.opcodes)
        saw_rc16 = saw_rc16 || op == msc::kScsiServiceActionIn16;
    EXPECT_TRUE(saw_rc16);

    std::vector<u8> rd(4u * 512u);
    EXPECT_EQ(msc::MscBotRead(&s, g, 0xFFFFFFFEull, 4, rd.data()), 0);
    EXPECT_EQ(f.opcodes.back(), msc::kScsiRead16);
    EXPECT_EQ(std::memcmp(rd.data(), f.image.data(), rd.size()), 0);
    // Entirely below 2^32: READ(10).
    EXPECT_EQ(msc::MscBotRead(&s, g, 0xFFFFFFFEull, 2, rd.data()), 0);
    EXPECT_EQ(f.opcodes.back(), msc::kScsiRead10);
    // Writes above 2^32 use WRITE(16).
    std::vector<u8> wr(512u, u8(0x5A));
    EXPECT_EQ(msc::MscBotWrite(&s, g, 0x1'0000'0001ull, 1, wr.data()), 0);
    EXPECT_EQ(f.opcodes.back(), msc::kScsiWrite16);
    EXPECT_EQ(std::memcmp(f.image.data() + 3u * 512u, wr.data(), 512), 0);
}

void TestNoDiskWriteAndCdbBytes()
{
    FakeStick f(64);
    f.unit_attention = false;
    msc::MscBotSession s = MakeSession(f);
    msc::MscDiskGeometry g{};
    EXPECT_TRUE(msc::MscBotIdentify(&s, &g, 2, nullptr, nullptr));
    std::vector<u8> wr(512u, u8(0x11));
    u8 cbw[msc::kCbwSize];

    ::duetos::core::BootSafetyPolicyInit("no-disk-write=1");
    const u32 before = f.transfers;
    EXPECT_EQ(msc::MscBotWrite(&s, g, 1, 1, wr.data()), -1);
    EXPECT_EQ(f.transfers, before);
    EXPECT_FALSE(msc::MscBuildCbwWrite10(cbw, msc::kCbwSize, 7u, 0, 0x01020304u, 2, 512));
    ::duetos::core::BootSafetyPolicyInit("");
    EXPECT_EQ(msc::MscBotWrite(&s, g, 1, 1, wr.data()), 0);

    EXPECT_TRUE(msc::MscBuildCbwWrite10(cbw, msc::kCbwSize, 7u, 0, 0x01020304u, 2, 512));
    EXPECT_EQ(LeU32(cbw + 0), msc::kCbwSignature);
    EXPECT_EQ(LeU32(cbw + 4), 7u);
    EXPECT_EQ(LeU32(cbw + 8), 1024u);
    EXPECT_EQ(cbw[12], msc::kCbwFlagOut);
    EXPECT_EQ(cbw[14], u8(10));
    EXPECT_EQ(cbw[15], msc::kScsiWrite10);
    EXPECT_EQ(BeU32(cbw + 17), 0x01020304u);
    EXPECT_EQ(u32((u32(cbw[22]) << 8) | cbw[23]), 2u);
    EXPECT_FALSE(msc::MscBuildCbwWrite10(cbw, msc::kCbwSize, 7u, 0, 0, 0, 512));
    EXPECT_FALSE(msc::MscBuildCbwWrite10(cbw, msc::kCbwSize - 1u, 7u, 0, 0, 1, 512));

    EXPECT_TRUE(msc::MscBotGeometryValid(63, 512));
    EXPECT_TRUE(msc::MscBotGeometryValid(63, 4096));
    EXPECT_FALSE(msc::MscBotGeometryValid(63, 520));
    EXPECT_FALSE(msc::MscBotGeometryValid(~0ULL, 512));
}

// L15 (#33 BLOCKING #3): BOT 1.0 dCSWDataResidue validation.
void TestCswResidueChecks()
{
    FakeStick f(64);
    FillPattern(f);
    f.unit_attention = false;
    msc::MscBotSession s = MakeSession(f);
    msc::MscDiskGeometry g{};
    EXPECT_TRUE(msc::MscBotIdentify(&s, &g, 2, nullptr, nullptr));
    std::vector<u8> buf(512u, u8(0x42));

    // 1. Nonzero CSW residue on READ(10): device transferred 512 USB bytes but
    //    reports 256 bytes residual -> fixed-length block read MUST fail.
    f.override_residue = true;
    f.next_residue = 256u;
    EXPECT_EQ(msc::MscBotRead(&s, g, 0, 1, buf.data()), -1);
    EXPECT_EQ(f.resets, 0u);

    // 2. Nonzero CSW residue on WRITE(10): device reports 512 bytes residual
    //    (dropped all data while returning Pass) -> write MUST fail.
    f.override_residue = true;
    f.next_residue = 512u;
    EXPECT_EQ(msc::MscBotWrite(&s, g, 2, 1, buf.data()), -1);
    EXPECT_EQ(f.resets, 0u);

    // 3. Excessive CSW residue (> dCBWDataTransferLength): invalid CSW -> Reset Recovery.
    const u32 resets_before = f.resets;
    f.override_residue = true;
    f.next_residue = 513u;
    EXPECT_EQ(msc::MscBotRead(&s, g, 0, 1, buf.data()), -1);
    EXPECT_EQ(f.resets, resets_before + 1u);

    // 4. Inconsistent residue (short USB transfer 256 B but CSW claims residue=0,
    //    i.e., claims 512 B transferred): protocol violation -> Reset Recovery.
    f.short_data_in_cap = 256u;
    f.override_residue = true;
    f.next_residue = 0u;
    EXPECT_EQ(msc::MscBotRead(&s, g, 0, 1, buf.data()), -1);
    EXPECT_EQ(f.resets, resets_before + 2u);

    // 5. Variable-length INQUIRY with matching short USB transfer + residue succeeds
    //    and reports exact `data_len - residue` bytes.
    u8 cbw[msc::kCbwSize];
    u8 inq[64] = {};
    EXPECT_TRUE(msc::MscBuildCbwInquiry(cbw, msc::kCbwSize, 888u, 0, 64u));
    f.override_residue = true;
    f.next_residue = 28u; // 64 - 28 = 36 bytes actually returned
    u32 got = 0;
    EXPECT_TRUE(msc::MscBotCommand(&s, cbw, inq, 64u, /*data_in=*/true, &got) == msc::MscCmdResult::Passed);
    EXPECT_EQ(got, 36u);
    msc::InquiryData parsed{};
    EXPECT_TRUE(msc::MscParseInquiryData(inq, got, &parsed));
    EXPECT_STREQ(parsed.vendor_id, "DUETOS");
}

// L15 (#33 BLOCKING #4): UNIT ATTENTION media-change safety and no write replay.
void TestUnitAttentionMediaChangeAndNoWriteReplay()
{
    // 1. WRITE(10) hitting generic reset UA (06/29/00): NEVER replayed.
    {
        FakeStick f(64);
        FillPattern(f);
        f.unit_attention = false;
        msc::MscBotSession s = MakeSession(f);
        msc::MscDiskGeometry g{};
        EXPECT_TRUE(msc::MscBotIdentify(&s, &g, 2, nullptr, nullptr));
        std::vector<u8> wr(512u, u8(0xEE));
        const std::vector<u8> orig_sector(f.image.begin() + 512, f.image.begin() + 1024);
        f.ua_on_next_write = true;
        f.ua_next_write_asc = 0x29;
        const u32 cbws_before = f.cbws;
        EXPECT_EQ(msc::MscBotWrite(&s, g, 1, 1, wr.data()), -1);
        // Exactly 2 CBWs: failed WRITE(10) + REQUEST SENSE (no replay WRITE!).
        EXPECT_EQ(f.cbws - cbws_before, 2u);
        EXPECT_EQ(std::memcmp(f.image.data() + 512, orig_sector.data(), 512), 0);
        EXPECT_FALSE(s.media_changed);
    }

    // 2. WRITE(10) hitting medium-change UA (06/28/00): never replayed, poisons
    //    `s.media_changed` so MscBotSessionDead(s) is true and later I/O emits 0 traffic.
    {
        FakeStick f(64);
        FillPattern(f);
        f.unit_attention = false;
        msc::MscBotSession s = MakeSession(f);
        msc::MscDiskGeometry g{};
        EXPECT_TRUE(msc::MscBotIdentify(&s, &g, 2, nullptr, nullptr));
        std::vector<u8> wr(512u, u8(0xDD));
        f.ua_on_next_write = true;
        f.ua_next_write_asc = 0x28;
        const u32 cbws_before = f.cbws;
        EXPECT_EQ(msc::MscBotWrite(&s, g, 1, 1, wr.data()), -1);
        EXPECT_EQ(f.cbws - cbws_before, 2u);
        EXPECT_TRUE(s.media_changed);
        EXPECT_TRUE(msc::MscBotSessionDead(s));
        const u32 xfers_dead = f.transfers;
        std::vector<u8> rd(512u);
        EXPECT_EQ(msc::MscBotRead(&s, g, 0, 1, rd.data()), -1);
        EXPECT_EQ(msc::MscBotWrite(&s, g, 0, 1, wr.data()), -1);
        EXPECT_EQ(f.transfers, xfers_dead);
    }

    // 3. READ(10) hitting capacity/medium-change UA (06/2A/00): never retried,
    //    poisons `s.media_changed`.
    {
        FakeStick f(64);
        FillPattern(f);
        f.unit_attention = false;
        msc::MscBotSession s = MakeSession(f);
        msc::MscDiskGeometry g{};
        EXPECT_TRUE(msc::MscBotIdentify(&s, &g, 2, nullptr, nullptr));
        std::vector<u8> rd(512u);
        f.ua_on_next_read = true;
        f.ua_next_read_asc = 0x2A;
        const u32 cbws_before = f.cbws;
        EXPECT_EQ(msc::MscBotRead(&s, g, 0, 1, rd.data()), -1);
        EXPECT_EQ(f.cbws - cbws_before, 2u); // failed READ + REQUEST SENSE only
        EXPECT_TRUE(s.media_changed);
        EXPECT_TRUE(msc::MscBotSessionDead(s));
    }
}

} // namespace

int main()
{
    TestIdentifyReadWrite();
    TestRecoveryRules();
    TestTimeoutWedges();
    TestIdentifyRejects();
    TestReadCapacity16AndRead16();
    TestNoDiskWriteAndCdbBytes();
    TestCswResidueChecks();
    TestUnitAttentionMediaChangeAndNoWriteReplay();
    return ::duetos_host_test::finish_main("usb_msc_bot");
}
