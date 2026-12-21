/*
 * DuetOS - USB mass storage Bulk-Only Transport command engine.
 * See msc_bot.h. Pure (no xHCI, no allocation); host-tested by
 * tests/host/test_usb_msc_bot.cpp.
 */

#include "drivers/usb/msc_bot.h"

#include "core/boot_safety_policy.h"

namespace duetos::drivers::usb::msc
{

namespace
{

constexpr u32 kSenseBytes = 18u;
constexpr u32 kInquiryBytes = 36u;
constexpr u32 kReadCap10Bytes = 8u;
constexpr u32 kReadCap16Bytes = 32u;
constexpr u8 kAscMediaChanged = 0x28u;
constexpr u8 kAscPowerOnOrReset = 0x29u;
constexpr u8 kAscParamsChanged = 0x2Au;
constexpr u8 kAscMediumNotPresent = 0x3Au;
constexpr u8 kAscOperatingCondChanged = 0x3Fu;

bool IsMediaOrGeometryChangeUa(const SenseData& sd)
{
    return sd.sense_key == kSenseKeyUnitAttention &&
           (sd.asc == kAscMediaChanged || sd.asc == kAscParamsChanged || sd.asc == kAscMediumNotPresent ||
            sd.asc == kAscOperatingCondChanged);
}

u32 CbwTag(const u8* cbw)
{
    return u32(cbw[4]) | (u32(cbw[5]) << 8) | (u32(cbw[6]) << 16) | (u32(cbw[7]) << 24);
}

u32 NextTag(MscBotSession* s)
{
    const u32 tag = s->next_tag++;
    if (s->next_tag == 0u)
        s->next_tag = 1u;
    return tag;
}

// BOT 5.3.4 Reset Recovery: class reset, then clear HALT on Bulk-In, then
// Bulk-Out. A failure leaves host and device out of step: the session is
// lost (fails closed) and the glue retires the binding.
bool ResetRecovery(MscBotSession* s)
{
    ++s->reset_count;
    const bool ok = s->t.bot_reset(s->t.ctx) && s->t.clear_halt(s->t.ctx, s->bulk_in_ep) &&
                    s->t.clear_halt(s->t.ctx, s->bulk_out_ep);
    if (!ok)
        s->lost = true;
    return ok;
}

bool ClearHalt(MscBotSession* s, u8 ep)
{
    ++s->stall_clears;
    return s->t.clear_halt(s->t.ctx, ep);
}

// A timeout wedges (the transfer may still own the buffer); every other
// failure leaves host and device out of step and runs Reset Recovery.
MscCmdResult TransportFail(MscBotSession* s, MscXfer x)
{
    if (x == MscXfer::Timeout)
    {
        s->wedged = true;
        return MscCmdResult::Wedged;
    }
    return ResetRecovery(s) ? MscCmdResult::TransportError : MscCmdResult::Wedged;
}

// After a Failed CSW on READ/WRITE: REQUEST SENSE clears the check condition
// and classifies the UNIT ATTENTION.
//   - Medium/capacity/LUN change UAs (ASC 0x28/0x2A/0x3A/0x3F) poison
//     `s->media_changed` and never retry: the driver must retire the stale
//     block device and re-identify the new medium.
//   - Writes NEVER replay on any UNIT ATTENTION (a bridge can report a generic
//     reset UA after a swap, and replaying a write would clobber the new media).
//   - Reads retry at most once only on a non-media-change reset UA (ASC 0x29).
bool HandleFailedRwCheckCondition(MscBotSession* s, bool write)
{
    SenseData sd{};
    if (!MscBotRequestSense(s, &sd))
        return false;
    if (sd.sense_key != kSenseKeyUnitAttention)
        return false;
    if (IsMediaOrGeometryChangeUa(sd))
    {
        s->media_changed = true;
        return false;
    }
    if (write)
        return false;
    return sd.asc == kAscPowerOnOrReset;
}

bool BuildRw(u8* cbw, u32 tag, u8 lun, u64 lba, u32 n, u32 block_size, bool cdb10, bool write)
{
    if (write)
    {
        return cdb10
                   ? MscBuildCbwWrite10(cbw, kCbwSize, tag, lun, static_cast<u32>(lba), static_cast<u16>(n), block_size)
                   : MscBuildCbwWrite16(cbw, kCbwSize, tag, lun, lba, n, block_size);
    }
    return cdb10 ? MscBuildCbwRead10(cbw, kCbwSize, tag, lun, static_cast<u32>(lba), static_cast<u16>(n), block_size)
                 : MscBuildCbwRead16(cbw, kCbwSize, tag, lun, lba, n, block_size);
}

i32 Transfer(MscBotSession* s, const MscDiskGeometry& g, u64 lba, u32 count, u8* buf, bool write)
{
    if (s == nullptr || buf == nullptr || count == 0u || !MscBotGeometryValid(g.last_lba, g.block_size))
        return -1;
    if (lba > g.last_lba || u64(count) - 1u > g.last_lba - lba)
        return -1;
    // Defence in depth: the block layer refuses too, and so does WRITE(10).
    if (write && ::duetos::core::BootNoDiskWrite())
        return -1;
    const u32 per_cmd = kMscBotMaxCmdBytes / g.block_size; // >= 16, <= 128: fits WRITE(10)'s u16
    while (count != 0u)
    {
        const u32 n = (count < per_cmd) ? count : per_cmd;
        const u32 bytes = n * g.block_size;
        const bool cdb10 = lba + n - 1u <= 0xFFFFFFFFull;
        bool done = false;
        for (u32 attempt = 0; attempt < 2u && !done; ++attempt)
        {
            u8 cbw[kCbwSize];
            if (!BuildRw(cbw, NextTag(s), s->lun, lba, n, g.block_size, cdb10, write))
                return -1;
            u32 moved = 0;
            const MscCmdResult r = MscBotCommand(s, cbw, buf, bytes, !write, &moved);
            if (r == MscCmdResult::Passed && moved == bytes)
                done = true;
            else if (r != MscCmdResult::Failed || !HandleFailedRwCheckCondition(s, write))
                return -1;
        }
        if (!done)
            return -1;
        buf += bytes;
        lba += n;
        count -= n;
    }
    return 0;
}

} // namespace

MscCmdResult MscBotCommand(MscBotSession* s, const u8* cbw, u8* data, u32 data_len, bool data_in, u32* data_actual)
{
    if (data_actual != nullptr)
        *data_actual = 0;
    if (s == nullptr || cbw == nullptr || (data_len != 0u && data == nullptr))
        return MscCmdResult::TransportError;
    if (MscBotSessionDead(*s))
        return MscCmdResult::Wedged;
    const u32 tag = CbwTag(cbw);

    u32 moved = 0;
    MscXfer x = s->t.bulk_out(s->t.ctx, cbw, kCbwSize, &moved);
    if (x != MscXfer::Ok || moved != kCbwSize)
        return TransportFail(s, x == MscXfer::Ok ? MscXfer::Error : x); // CBW not accepted (6.6.1)

    u32 usb_moved = 0;
    if (data_len != 0u)
    {
        moved = 0;
        x = data_in ? s->t.bulk_in(s->t.ctx, data, data_len, &moved) : s->t.bulk_out(s->t.ctx, data, data_len, &moved);
        if (x == MscXfer::Stall)
        {
            // 6.7: the device ended the data phase with a STALL; clear it and still read the CSW.
            if (!ClearHalt(s, data_in ? s->bulk_in_ep : s->bulk_out_ep))
                return TransportFail(s, MscXfer::Error);
        }
        else if (x != MscXfer::Ok)
        {
            return TransportFail(s, x);
        }
        usb_moved = moved;
    }

    u8 csw_bytes[kCswSize] = {};
    moved = 0;
    x = s->t.bulk_in(s->t.ctx, csw_bytes, kCswSize, &moved);
    if (x == MscXfer::Stall)
    {
        // 5.3.3: STALL on the CSW: clear Bulk-In and try exactly once more.
        if (!ClearHalt(s, s->bulk_in_ep))
            return TransportFail(s, MscXfer::Error);
        moved = 0;
        x = s->t.bulk_in(s->t.ctx, csw_bytes, kCswSize, &moved);
    }
    if (x != MscXfer::Ok || moved != kCswSize)
        return TransportFail(s, x == MscXfer::Ok ? MscXfer::Error : x);

    Csw csw{};
    if (!MscParseCsw(csw_bytes, kCswSize, &csw) || !csw.signature_valid || csw.tag != tag)
        return TransportFail(s, MscXfer::Error); // invalid / not meaningful CSW (6.5)
    // BOT 1.0 6.5 / 6.7: dCSWDataResidue must never exceed dCBWDataTransferLength.
    if (csw.data_residue > data_len)
        return TransportFail(s, MscXfer::Error);
    const u32 csw_actual = data_len - csw.data_residue;
    if (csw.status == kCswStatusPass)
    {
        // Device claims more bytes were processed than USB actually transferred.
        if (data_len != 0u && usb_moved < csw_actual)
            return TransportFail(s, MscXfer::Error);
        if (data_actual != nullptr)
            *data_actual = (data_len != 0u) ? csw_actual : 0u;
        return MscCmdResult::Passed;
    }
    if (csw.status == kCswStatusFail)
    {
        if (data_actual != nullptr)
            *data_actual = (usb_moved < csw_actual) ? usb_moved : csw_actual;
        return MscCmdResult::Failed;
    }
    // Phase error (6.7.2) or a reserved status value.
    return ResetRecovery(s) ? MscCmdResult::PhaseError : MscCmdResult::Wedged;
}

bool MscBotRequestSense(MscBotSession* s, SenseData* out)
{
    if (s == nullptr || out == nullptr)
        return false;
    u8 cbw[kCbwSize];
    u8 sense[kSenseBytes] = {};
    if (!MscBuildCbwRequestSense(cbw, kCbwSize, NextTag(s), s->lun, static_cast<u8>(kSenseBytes),
                                 /*descriptor_format=*/false))
        return false;
    u32 got = 0;
    if (MscBotCommand(s, cbw, sense, kSenseBytes, /*data_in=*/true, &got) != MscCmdResult::Passed)
        return false;
    return MscParseRequestSense(sense, got, out);
}

bool MscBotIdentify(MscBotSession* s, MscDiskGeometry* out, u32 tur_attempts, void (*backoff)(void*), void* backoff_ctx,
                    bool* out_transient_no_media)
{
    if (out_transient_no_media != nullptr)
        *out_transient_no_media = false;
    if (s == nullptr || out == nullptr)
        return false;
    u8 cbw[kCbwSize];
    u32 got = 0;

    u8 inq[kInquiryBytes] = {};
    if (!MscBuildCbwInquiry(cbw, kCbwSize, NextTag(s), s->lun, static_cast<u8>(kInquiryBytes)) ||
        MscBotCommand(s, cbw, inq, kInquiryBytes, /*data_in=*/true, &got) != MscCmdResult::Passed ||
        !MscParseInquiryData(inq, got, &out->inquiry))
        return false;
    // GAP: direct-access (disk) LUNs only; optical / MMC media is not bound -- revisit with a CD/DVD block backend.
    if (out->inquiry.peripheral_type != kScsiPeripheralDirectAccess)
        return false;

    bool ready = false;
    bool transient_not_ready = false;
    for (u32 i = 0; i < tur_attempts && !ready; ++i)
    {
        if (!MscBuildCbwTestUnitReady(cbw, kCbwSize, NextTag(s), s->lun))
            return false;
        const MscCmdResult r = MscBotCommand(s, cbw, nullptr, 0, false, nullptr);
        if (r == MscCmdResult::Passed)
        {
            ready = true;
            break;
        }
        if (r == MscCmdResult::Wedged)
            return false;
        if (r == MscCmdResult::Failed)
        {
            SenseData sd{};
            if (MscBotRequestSense(s, &sd))
            {
                if (sd.sense_key == kSenseKeyNotReady && sd.asc == kAscMediumNotPresent)
                {
                    if (out_transient_no_media != nullptr)
                        *out_transient_no_media = true;
                    return false; // empty card-reader slot: retryable on later scan
                }
                if (sd.sense_key == kSenseKeyNotReady || sd.sense_key == kSenseKeyUnitAttention)
                    transient_not_ready = true;
            }
        }
        if (MscBotSessionDead(*s))
            return false;
        if (backoff != nullptr)
            backoff(backoff_ctx);
    }
    if (!ready)
    {
        if (out_transient_no_media != nullptr && transient_not_ready && !MscBotSessionDead(*s))
            *out_transient_no_media = true;
        return false;
    }

    u8 cap[kReadCap16Bytes] = {};
    ReadCapacity10 rc10{};
    if (!MscBuildCbwReadCapacity10(cbw, kCbwSize, NextTag(s), s->lun))
        return false;
    const MscCmdResult rc10_res = MscBotCommand(s, cbw, cap, kReadCap10Bytes, /*data_in=*/true, &got);
    if (rc10_res != MscCmdResult::Passed)
    {
        if (rc10_res == MscCmdResult::Failed && out_transient_no_media != nullptr)
        {
            SenseData sd{};
            if (MscBotRequestSense(s, &sd) &&
                (sd.sense_key == kSenseKeyNotReady || sd.sense_key == kSenseKeyUnitAttention) && !MscBotSessionDead(*s))
                *out_transient_no_media = true;
        }
        return false;
    }
    if (!MscParseReadCapacity10(cap, got, &rc10))
        return false;
    u64 last = rc10.last_lba;
    u32 bs = rc10.block_size;
    if (rc10.last_lba == 0xFFFFFFFFu)
    {
        // Only now: many sticks STALL 16-byte CDBs.
        ReadCapacity16 rc16{};
        if (!MscBuildCbwReadCapacity16(cbw, kCbwSize, NextTag(s), s->lun, kReadCap16Bytes))
            return false;
        const MscCmdResult rc16_res = MscBotCommand(s, cbw, cap, kReadCap16Bytes, /*data_in=*/true, &got);
        if (rc16_res != MscCmdResult::Passed)
        {
            if (rc16_res == MscCmdResult::Failed && out_transient_no_media != nullptr)
            {
                SenseData sd{};
                if (MscBotRequestSense(s, &sd) &&
                    (sd.sense_key == kSenseKeyNotReady || sd.sense_key == kSenseKeyUnitAttention) &&
                    !MscBotSessionDead(*s))
                    *out_transient_no_media = true;
            }
            return false;
        }
        if (!MscParseReadCapacity16(cap, got, &rc16))
            return false;
        last = rc16.last_lba;
        bs = rc16.block_size;
    }
    if (!MscBotGeometryValid(last, bs))
        return false;
    out->last_lba = last;
    out->block_size = bs;
    return true;
}

i32 MscBotRead(MscBotSession* s, const MscDiskGeometry& g, u64 lba, u32 count, void* buf)
{
    return Transfer(s, g, lba, count, static_cast<u8*>(buf), /*write=*/false);
}

i32 MscBotWrite(MscBotSession* s, const MscDiskGeometry& g, u64 lba, u32 count, const void* buf)
{
    // The buffer is only read on the OUT path (bulk_out takes const u8*);
    // Transfer shares one signature with reads.
    return Transfer(s, g, lba, count, const_cast<u8*>(static_cast<const u8*>(buf)), /*write=*/true);
}

MscSyncResult MscBotSyncCache(MscBotSession* s)
{
    if (s == nullptr)
        return MscSyncResult::Failed;
    u8 cbw[kCbwSize];
    if (!MscBuildCbwSynchronizeCache10(cbw, kCbwSize, NextTag(s), s->lun, 0u, 0u))
        return MscSyncResult::Failed;
    const MscCmdResult r = MscBotCommand(s, cbw, nullptr, 0, false, nullptr);
    if (r == MscCmdResult::Passed)
        return MscSyncResult::Ok;
    if (r != MscCmdResult::Failed)
        return MscSyncResult::Failed;
    SenseData sd{};
    if (MscBotRequestSense(s, &sd))
    {
        if (IsMediaOrGeometryChangeUa(sd))
        {
            s->media_changed = true;
            return MscSyncResult::Failed;
        }
        if (sd.sense_key == kSenseKeyIllegalRequest)
            return MscSyncResult::Unsupported;
    }
    return MscSyncResult::Failed;
}

} // namespace duetos::drivers::usb::msc
