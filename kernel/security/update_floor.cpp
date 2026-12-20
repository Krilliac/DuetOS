#include "security/update_floor.h"

#include "crypto/hmac.h"
#include "crypto/wipe.h"

namespace duetos::security::update_floor
{

namespace
{

constexpr u8 kMagic[4] = {'U', 'F', 'L', 'R'};
constexpr u32 kVersion = 1;
constexpr u32 kMacedBytes = 24;

void StoreLe32(u8* p, u32 v)
{
    for (u32 i = 0; i < 4; ++i)
        p[i] = static_cast<u8>(v >> (8 * i));
}
void StoreLe64(u8* p, u64 v)
{
    for (u32 i = 0; i < 8; ++i)
        p[i] = static_cast<u8>(v >> (8 * i));
}
u32 LoadLe32(const u8* p)
{
    u32 v = 0;
    for (u32 i = 0; i < 4; ++i)
        v |= static_cast<u32>(p[i]) << (8 * i);
    return v;
}
u64 LoadLe64(const u8* p)
{
    u64 v = 0;
    for (u32 i = 0; i < 8; ++i)
        v |= static_cast<u64>(p[i]) << (8 * i);
    return v;
}

bool OpsComplete(const Ops& ops)
{
    if (ops.read_file == nullptr || ops.write_file == nullptr || ops.mac_key == nullptr)
        return false;
    return ops.counterless || (ops.read_counter != nullptr && ops.advance_counter != nullptr);
}

// True when the record MAC key can be derived right now. Checked before any
// counter is touched, so a locked store never advances the counter without a record.
bool KeyAvailable(const Ops& ops)
{
    u8 key[32] = {};
    crypto::ScopeWipe wipe{key, sizeof(key)};
    return ops.mac_key(ops.ctx, key);
}

bool Encode(const Ops& ops, u64 floor, u64 nv, u8 out[kRecordBytes])
{
    u8 key[32] = {};
    crypto::ScopeWipe wipe{key, sizeof(key)};
    if (!ops.mac_key(ops.ctx, key))
        return false;
    for (u32 i = 0; i < kRecordBytes; ++i)
        out[i] = 0;
    for (u32 i = 0; i < 4; ++i)
        out[i] = kMagic[i];
    StoreLe32(out + 4, kVersion);
    StoreLe64(out + 8, floor);
    StoreLe64(out + 16, nv);
    crypto::HmacSha256(key, sizeof(key), out, kMacedBytes, out + kMacedBytes);
    return true;
}

enum class Decode : u8
{
    Ok,
    BadKey,
    Forged,
};

Decode DecodeRecord(const Ops& ops, const u8* rec, u32 len, u64* floor, u64* nv)
{
    if (len != kRecordBytes)
        return Decode::Forged;
    for (u32 i = 0; i < 4; ++i)
    {
        if (rec[i] != kMagic[i])
            return Decode::Forged;
    }
    if (LoadLe32(rec + 4) != kVersion)
        return Decode::Forged;
    u8 key[32] = {};
    crypto::ScopeWipe wipe{key, sizeof(key)};
    if (!ops.mac_key(ops.ctx, key))
        return Decode::BadKey;
    if (!crypto::HmacSha256Verify(key, sizeof(key), rec, kMacedBytes, rec + kMacedBytes, crypto::kSha256DigestBytes))
        return Decode::Forged;
    *floor = LoadLe64(rec + 8);
    *nv = LoadLe64(rec + 16);
    return Decode::Ok;
}

struct State
{
    ReadResult result;
    u64 floor;
    u64 counter; // valid when counter_defined
    bool counter_defined;
    bool rec_valid; // a MAC-valid record was decoded
    u64 rec_floor;  // that record's floor; valid when rec_valid
};

State ReadState(const Ops& ops)
{
    State s{ReadResult::Error, 0, 0, false, false, 0};
    if (!ops.counterless)
    {
        const i32 c = ops.read_counter(ops.ctx, &s.counter);
        if (c < 0)
            return s;
        s.counter_defined = (c == 0);
    }
    u8 buf[kRecordBytes + 8] = {};
    u32 len = 0;
    const i32 f = ops.read_file(ops.ctx, buf, sizeof(buf), &len);
    if (f < 0)
        return s;
    const bool have_file = (f == 0);
    if (ops.counterless)
    {
        // No TPM: the MAC'd file alone. A missing file reads Absent (it cannot be told from "never
        // written": GAP, see update_floor.h). A present file must authenticate.
        if (!have_file)
        {
            s.result = ReadResult::Absent;
            return s;
        }
        u64 rec_floor = 0;
        u64 rec_nv = 0;
        const Decode d = DecodeRecord(ops, buf, len, &rec_floor, &rec_nv);
        if (d == Decode::BadKey)
            return s; // Error: a record exists but the store is locked
        if (d != Decode::Ok)
        {
            s.result = ReadResult::Tampered;
            return s;
        }
        s.rec_valid = true;
        s.rec_floor = rec_floor;
        s.result = ReadResult::Ok;
        s.floor = rec_floor;
        return s;
    }
    if (!s.counter_defined && !have_file)
    {
        s.result = ReadResult::Absent;
        return s;
    }
    if (s.counter_defined != have_file)
    {
        s.result = ReadResult::Tampered; // a record with no counter, or a counter with no record
        return s;
    }
    u64 rec_floor = 0;
    u64 rec_nv = 0;
    const Decode d = DecodeRecord(ops, buf, len, &rec_floor, &rec_nv);
    if (d == Decode::BadKey)
    {
        s.result = ReadResult::Error;
        return s;
    }
    if (d != Decode::Ok)
    {
        s.result = ReadResult::Tampered;
        return s;
    }
    s.rec_valid = true;
    s.rec_floor = rec_floor;
    if (rec_nv < s.counter)
    {
        s.result = ReadResult::RolledBack;
        return s;
    }
    if (rec_nv > s.counter + 1)
    {
        s.result = ReadResult::Tampered;
        return s;
    }
    s.result = ReadResult::Ok;
    s.floor = rec_floor;
    return s;
}

// Record + counter step shared by Raise (healthy / first use) and Reset.
bool WriteAndAdvance(const Ops& ops, const State& s, u64 floor)
{
    u8 rec[kRecordBytes];
    if (!KeyAvailable(ops))
        return false;
    if (ops.counterless)
        return Encode(ops, floor, 0, rec) && ops.write_file(ops.ctx, rec, kRecordBytes);
    if (!s.counter_defined)
    {
        // First use: the counter value is only known after the increment.
        u64 n = 0;
        if (!ops.advance_counter(ops.ctx, &n))
            return false;
        return Encode(ops, floor, n, rec) && ops.write_file(ops.ctx, rec, kRecordBytes);
    }
    const u64 next = s.counter + 1;
    if (next == 0)
        return false; // counter wrapped: never
    if (!Encode(ops, floor, next, rec) || !ops.write_file(ops.ctx, rec, kRecordBytes))
        return false;
    u64 got = 0;
    return ops.advance_counter(ops.ctx, &got) && got == next;
}

} // namespace

ReadResult Read(const Ops& ops, u64* floor)
{
    if (floor == nullptr || !OpsComplete(ops))
        return ReadResult::Error;
    *floor = 0;
    const State s = ReadState(ops);
    if (s.result == ReadResult::Ok)
        *floor = s.floor;
    return s.result;
}

bool Raise(const Ops& ops, u64 epoch)
{
    if (!OpsComplete(ops))
        return false;
    const State s = ReadState(ops);
    if (s.result == ReadResult::Ok)
    {
        if (epoch <= s.floor)
            return true; // never lowered, nothing to do
        return WriteAndAdvance(ops, s, epoch);
    }
    if (s.result == ReadResult::Absent)
        return WriteAndAdvance(ops, s, epoch);
    return false;
}

bool Reset(const Ops& ops, u64 floor, u64* applied_floor)
{
    if (!OpsComplete(ops))
        return false;
    const State s = ReadState(ops);
    if (s.result != ReadResult::Tampered && s.result != ReadResult::RolledBack)
        return false;
    // A MAC-valid older record carries a floor that was really applied once: never reset below it.
    if (s.rec_valid && s.rec_floor > floor)
        floor = s.rec_floor;
    if (applied_floor != nullptr)
        *applied_floor = floor;
    // Repair: the counter is defined (Tampered/RolledBack with it undefined means a stray
    // record: define the counter through the same first-use path).
    return WriteAndAdvance(ops, s, floor);
}

} // namespace duetos::security::update_floor
