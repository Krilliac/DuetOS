// test_update_floor_l19.cpp -- host tests for the durable update anti-rollback floor
// (kernel/security/update_floor.{h,cpp}) and its updater seam (UpdaterSetEpochFloorStore):
//   - the record logic over a fake TPM counter + fake file: first use, raise, never lowered,
//     deleted record / forged record / older record put back / forged MAC, crash between
//     "write record" and "advance counter", key change (reprovision) and the Reset repair;
// The updater-side seam cases (floor folded before any ESP access, error refuses with zero
// writes, only a verified epoch raises it, self-test never reaches it) live in
// test_updater_wave14.cpp next to its in-memory ESP.

#include "crypto_host_shims.h"
#include "host_test_helper.h"

#include "crypto/hmac.h"
#include "security/update_floor.h"

#include <cstring>
#include <vector>

namespace
{

namespace uf = duetos::security::update_floor;
using duetos::i32;
using duetos::u32;
using duetos::u64;
using duetos::u8;

struct FakePlatform
{
    bool counter_defined = false;
    u64 counter = 0;
    bool counter_error = false;
    bool advance_fail = false;
    u32 advances = 0;
    bool file_present = false;
    std::vector<u8> file;
    bool file_error = false;
    bool write_fail = false;
    u32 writes = 0;
    bool key_available = true;
    bool counterless = false; // no-TPM variant: the file alone
    u8 key[32] = {};
    u64 first_counter_value = 0x100; // a TPM counter starts above 0 on first define
};

i32 ReadCounter(void* c, u64* out)
{
    auto* f = static_cast<FakePlatform*>(c);
    if (f->counter_error)
        return -1;
    if (!f->counter_defined)
        return 1;
    *out = f->counter;
    return 0;
}
bool Advance(void* c, u64* out)
{
    auto* f = static_cast<FakePlatform*>(c);
    if (f->advance_fail)
        return false;
    if (!f->counter_defined)
    {
        f->counter_defined = true;
        f->counter = f->first_counter_value;
    }
    else
    {
        ++f->counter;
    }
    ++f->advances;
    *out = f->counter;
    return true;
}
i32 ReadFile(void* c, u8* buf, u32 cap, u32* len)
{
    auto* f = static_cast<FakePlatform*>(c);
    if (f->file_error)
        return -1;
    if (!f->file_present)
        return 1;
    *len = static_cast<u32>(f->file.size());
    if (f->file.size() <= cap)
        std::memcpy(buf, f->file.data(), f->file.size());
    return 0;
}
bool WriteFile(void* c, const u8* buf, u32 len)
{
    auto* f = static_cast<FakePlatform*>(c);
    if (f->write_fail)
        return false;
    f->file.assign(buf, buf + len);
    f->file_present = true;
    ++f->writes;
    return true;
}
bool MacKey(void* c, u8 out[32])
{
    auto* f = static_cast<FakePlatform*>(c);
    if (!f->key_available)
        return false;
    std::memcpy(out, f->key, 32);
    return true;
}

uf::Ops OpsFor(FakePlatform& f)
{
    uf::Ops ops{};
    ops.ctx = &f;
    ops.counterless = f.counterless;
    ops.read_counter = ReadCounter;
    ops.advance_counter = Advance;
    ops.read_file = ReadFile;
    ops.write_file = WriteFile;
    ops.mac_key = MacKey;
    return ops;
}

FakePlatform Fresh()
{
    FakePlatform f;
    for (u32 i = 0; i < 32; ++i)
        f.key[i] = static_cast<u8>(0xA0u + i);
    return f;
}

void TestRecordLogic()
{
    FakePlatform f = Fresh();
    uf::Ops ops = OpsFor(f);
    u64 floor = 99;

    // First use: nothing recorded.
    EXPECT_EQ(uf::Read(ops, &floor), uf::ReadResult::Absent);
    EXPECT_EQ(floor, 0u);
    EXPECT_TRUE(uf::Raise(ops, 5));
    EXPECT_EQ(uf::Read(ops, &floor), uf::ReadResult::Ok);
    EXPECT_EQ(floor, 5u);
    EXPECT_EQ(f.file.size(), static_cast<size_t>(uf::kRecordBytes));
    EXPECT_EQ(f.advances, 1u);

    // Raise moves up, never down; a no-op raise writes nothing.
    EXPECT_TRUE(uf::Raise(ops, 7));
    EXPECT_EQ(uf::Read(ops, &floor), uf::ReadResult::Ok);
    EXPECT_EQ(floor, 7u);
    const u32 writes = f.writes;
    EXPECT_TRUE(uf::Raise(ops, 3));
    EXPECT_EQ(f.writes, writes);
    EXPECT_EQ(uf::Read(ops, &floor), uf::ReadResult::Ok);
    EXPECT_EQ(floor, 7u);

    // An older record put back (counter has moved on): RolledBack.
    const std::vector<u8> old_record = f.file;
    EXPECT_TRUE(uf::Raise(ops, 9));
    EXPECT_TRUE(uf::Raise(ops, 11));
    f.file = old_record;
    EXPECT_EQ(uf::Read(ops, &floor), uf::ReadResult::RolledBack);
    EXPECT_FALSE(uf::Raise(ops, 20)); // never raise over a bad state
    EXPECT_EQ(floor, 0u);
}

void TestDeletedForgedAndKeyChange()
{
    // Record deleted while the counter is defined: Tampered, not "no floor".
    FakePlatform f = Fresh();
    uf::Ops ops = OpsFor(f);
    u64 floor = 0;
    EXPECT_TRUE(uf::Raise(ops, 5));
    f.file_present = false;
    EXPECT_EQ(uf::Read(ops, &floor), uf::ReadResult::Tampered);

    // A record while the counter is undefined: Tampered.
    FakePlatform g = Fresh();
    uf::Ops gops = OpsFor(g);
    EXPECT_TRUE(uf::Raise(gops, 5));
    g.counter_defined = false;
    EXPECT_EQ(uf::Read(gops, &floor), uf::ReadResult::Tampered);

    // Forged record: flipped floor byte -> bad MAC; also magic / length damage.
    FakePlatform h = Fresh();
    uf::Ops hops = OpsFor(h);
    EXPECT_TRUE(uf::Raise(hops, 5));
    const std::vector<u8> good = h.file;
    for (u32 i = 0; i < uf::kRecordBytes; ++i)
    {
        h.file = good;
        h.file[i] ^= 0x01u;
        EXPECT_EQ(uf::Read(hops, &floor), uf::ReadResult::Tampered);
    }
    h.file = good;
    h.file.push_back(0);
    EXPECT_EQ(uf::Read(hops, &floor), uf::ReadResult::Tampered);
    h.file = good;
    EXPECT_EQ(uf::Read(hops, &floor), uf::ReadResult::Ok);

    // Seal key rotated (reprovision): the record no longer authenticates; Reset repairs.
    h.key[0] ^= 0xFFu;
    EXPECT_EQ(uf::Read(hops, &floor), uf::ReadResult::Tampered);
    EXPECT_FALSE(uf::Raise(hops, 6));
    EXPECT_TRUE(uf::Reset(hops, 5));
    EXPECT_EQ(uf::Read(hops, &floor), uf::ReadResult::Ok);
    EXPECT_EQ(floor, 5u);
    // Reset never overwrites a healthy record.
    EXPECT_FALSE(uf::Reset(hops, 99));
    EXPECT_EQ(uf::Read(hops, &floor), uf::ReadResult::Ok);
    EXPECT_EQ(floor, 5u);

    // Key unavailable (store locked): Error, never Absent.
    h.key_available = false;
    EXPECT_EQ(uf::Read(hops, &floor), uf::ReadResult::Error);

    // I/O failures are Error.
    FakePlatform e = Fresh();
    uf::Ops eops = OpsFor(e);
    e.counter_error = true;
    EXPECT_EQ(uf::Read(eops, &floor), uf::ReadResult::Error);
    e.counter_error = false;
    e.file_error = true;
    EXPECT_EQ(uf::Read(eops, &floor), uf::ReadResult::Error);
}

void TestCrashWindows()
{
    // Crash after the record is written but before the counter advances: the record is
    // exactly one ahead, Read accepts it, the next Raise repairs it.
    FakePlatform f = Fresh();
    uf::Ops ops = OpsFor(f);
    u64 floor = 0;
    EXPECT_TRUE(uf::Raise(ops, 5));
    f.advance_fail = true;
    EXPECT_FALSE(uf::Raise(ops, 8)); // record written at counter+1, advance failed
    f.advance_fail = false;
    EXPECT_EQ(uf::Read(ops, &floor), uf::ReadResult::Ok);
    EXPECT_EQ(floor, 8u);
    EXPECT_TRUE(uf::Raise(ops, 9));
    EXPECT_EQ(uf::Read(ops, &floor), uf::ReadResult::Ok);
    EXPECT_EQ(floor, 9u);

    // A failed first write leaves the counter defined with no record: Tampered
    // (operator `update floor-reset`), never "no floor".
    FakePlatform g = Fresh();
    uf::Ops gops = OpsFor(g);
    g.write_fail = true;
    EXPECT_FALSE(uf::Raise(gops, 5));
    g.write_fail = false;
    EXPECT_EQ(uf::Read(gops, &floor), uf::ReadResult::Tampered);
    EXPECT_TRUE(uf::Reset(gops, 5));
    EXPECT_EQ(uf::Read(gops, &floor), uf::ReadResult::Ok);
    EXPECT_EQ(floor, 5u);
}

// Fix cycle 1 (L19): a store registered while the seal key is unavailable must still fail closed.
void TestCounterDefinedNoKeyFailsClosed()
{
    FakePlatform f = Fresh();
    uf::Ops ops = OpsFor(f);
    u64 floor = 0;
    EXPECT_TRUE(uf::Raise(ops, 5));
    const u32 advances = f.advances;
    const u32 writes = f.writes;

    // Seal store locked for this boot: the counter proves a floor exists, so the read is an
    // error, never Absent and never "floor 0".
    f.key_available = false;
    EXPECT_EQ(uf::Read(ops, &floor), uf::ReadResult::Error);
    EXPECT_EQ(floor, 0u);
    // Record deleted while locked: still not Absent (the counter is defined).
    f.file_present = false;
    EXPECT_EQ(uf::Read(ops, &floor), uf::ReadResult::Tampered);
    f.file_present = true;
    // A locked store cannot raise or reset either, and never touches the counter or the file.
    EXPECT_FALSE(uf::Raise(ops, 9));
    EXPECT_FALSE(uf::Reset(ops, 9));
    EXPECT_EQ(f.advances, advances);
    EXPECT_EQ(f.writes, writes);

    // Unverifiable counter (TPM error) is an error whatever the key state.
    f.counter_error = true;
    EXPECT_EQ(uf::Read(ops, &floor), uf::ReadResult::Error);
    f.counter_error = false;

    // Counter undefined and the store locked: Raise must not define the counter and then fail to
    // write a record (that would leave a counter with no record).
    FakePlatform g = Fresh();
    uf::Ops gops = OpsFor(g);
    g.key_available = false;
    EXPECT_FALSE(uf::Raise(gops, 5));
    EXPECT_EQ(g.advances, 0u);
    EXPECT_EQ(g.writes, 0u);
}

// No TPM: UPDFLOOR.DAT MAC'd by the sealed-store subkey, no counter (owner decision 5).
void TestCounterlessVariant()
{
    FakePlatform f = Fresh();
    f.counterless = true;
    f.counter_error = true; // must never be consulted
    uf::Ops ops = OpsFor(f);
    u64 floor = 99;

    EXPECT_EQ(uf::Read(ops, &floor), uf::ReadResult::Absent);
    EXPECT_EQ(floor, 0u);
    EXPECT_TRUE(uf::Raise(ops, 5));
    EXPECT_EQ(f.advances, 0u);
    EXPECT_EQ(f.file.size(), static_cast<size_t>(uf::kRecordBytes));
    EXPECT_EQ(uf::Read(ops, &floor), uf::ReadResult::Ok);
    EXPECT_EQ(floor, 5u);
    EXPECT_TRUE(uf::Raise(ops, 8));
    EXPECT_EQ(uf::Read(ops, &floor), uf::ReadResult::Ok);
    EXPECT_EQ(floor, 8u);
    const u32 writes = f.writes;
    EXPECT_TRUE(uf::Raise(ops, 3)); // never lowered
    EXPECT_EQ(f.writes, writes);
    EXPECT_EQ(uf::Read(ops, &floor), uf::ReadResult::Ok);
    EXPECT_EQ(floor, 8u);

    // Forged bytes fail the MAC: Tampered, never "floor 0" (every byte flip, plus a bad length).
    const std::vector<u8> good = f.file;
    for (u32 i = 0; i < uf::kRecordBytes; ++i)
    {
        f.file = good;
        f.file[i] ^= 0x01u;
        EXPECT_EQ(uf::Read(ops, &floor), uf::ReadResult::Tampered);
    }
    f.file = good;
    f.file.push_back(0);
    EXPECT_EQ(uf::Read(ops, &floor), uf::ReadResult::Tampered);
    f.file = good;

    // Locked store with a record on disk: Error (the record cannot be authenticated).
    f.key_available = false;
    EXPECT_EQ(uf::Read(ops, &floor), uf::ReadResult::Error);
    EXPECT_FALSE(uf::Raise(ops, 20));
    EXPECT_EQ(f.file, good);
    f.key_available = true;

    // Seal key rotated: Tampered; Reset re-establishes; a healthy record is never overwritten.
    f.key[0] ^= 0xFFu;
    EXPECT_EQ(uf::Read(ops, &floor), uf::ReadResult::Tampered);
    EXPECT_TRUE(uf::Reset(ops, 8));
    EXPECT_EQ(uf::Read(ops, &floor), uf::ReadResult::Ok);
    EXPECT_EQ(floor, 8u);
    EXPECT_FALSE(uf::Reset(ops, 99));
    EXPECT_EQ(f.advances, 0u);

    // I/O failure is Error.
    f.file_error = true;
    EXPECT_EQ(uf::Read(ops, &floor), uf::ReadResult::Error);
}

// `update floor-reset` must never lower a floor that an older authentic record proves was applied.
void TestResetKeepsOlderRecordFloor()
{
    FakePlatform f = Fresh();
    uf::Ops ops = OpsFor(f);
    u64 floor = 0;
    EXPECT_TRUE(uf::Raise(ops, 5));
    const std::vector<u8> old_record = f.file; // authentic, floor 5
    EXPECT_TRUE(uf::Raise(ops, 9));
    EXPECT_TRUE(uf::Raise(ops, 11));
    f.file = old_record;
    EXPECT_EQ(uf::Read(ops, &floor), uf::ReadResult::RolledBack);

    u64 applied = 0;
    EXPECT_TRUE(uf::Reset(ops, 3, &applied)); // operator / ESP value below the old record's floor
    EXPECT_EQ(applied, 5u);
    EXPECT_EQ(uf::Read(ops, &floor), uf::ReadResult::Ok);
    EXPECT_EQ(floor, 5u);

    // A higher operator floor wins over the old record's.
    FakePlatform g = Fresh();
    uf::Ops gops = OpsFor(g);
    EXPECT_TRUE(uf::Raise(gops, 5));
    const std::vector<u8> old_g = g.file;
    EXPECT_TRUE(uf::Raise(gops, 9));
    g.file = old_g;
    EXPECT_EQ(uf::Read(gops, &floor), uf::ReadResult::RolledBack);
    EXPECT_TRUE(uf::Reset(gops, 7, &applied));
    EXPECT_EQ(applied, 7u);
    EXPECT_EQ(uf::Read(gops, &floor), uf::ReadResult::Ok);
    EXPECT_EQ(floor, 7u);
}

// The shell seeds `update floor-reset` from max(image epoch, ESP epoch, operator value): a lowered
// ESP record cannot pull the reset floor below the running image's compiled-in epoch.
void TestResetFloorSeedNeverBelowImageEpoch()
{
    EXPECT_EQ(uf::ResetFloorSeed(7, 0, 0), 7u);   // ESP record lowered to 0, no operator value
    EXPECT_EQ(uf::ResetFloorSeed(7, 3, 5), 7u);   // lowered ESP and a low operator value
    EXPECT_EQ(uf::ResetFloorSeed(7, 9, 0), 9u);   // a higher ESP epoch still raises it
    EXPECT_EQ(uf::ResetFloorSeed(7, 3, 12), 12u); // an operator value above both raises it
}

} // namespace

int main()
{
    TestResetFloorSeedNeverBelowImageEpoch();
    TestRecordLogic();
    TestDeletedForgedAndKeyChange();
    TestCrashWindows();
    TestCounterDefinedNoKeyFailsClosed();
    TestCounterlessVariant();
    TestResetKeepsOlderRecordFloor();
    return duetos_host_test::finish_main("update_floor_l19");
}
