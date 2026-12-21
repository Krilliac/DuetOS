#pragma once

#include "drivers/usb/msc_scsi.h"
#include "util/types.h"

/*
 * DuetOS - USB mass storage Bulk-Only Transport (BOT 1.0) command engine.
 *
 * Pure: drives one SCSI command through CBW -> optional data -> CSW over a
 * caller-supplied transport, with the BOT recovery rules:
 *   5.3.3  STALL on the CSW read: clear Bulk-In HALT, read the CSW once more;
 *   6.7    STALL in the data phase: clear that pipe's HALT, still read the CSW;
 *   5.3.4  Reset Recovery (class reset + clear both HALTs) after a CBW the
 *          device did not accept, an invalid / mis-tagged CSW or a phase error.
 * Outcomes that make the session unusable (every later command returns
 * Wedged without touching the transport):
 *   - `wedged`: a transfer timed out and the transport could not reclaim it,
 *     so the controller may still own the staging buffer;
 *   - `lost`: Reset Recovery itself failed, so host and device are out of
 *     step. No transfer is outstanding; the buffer may be freed.
 *
 * No xHCI dependency: the kernel glue is msc_usb.cpp; host tests mock the
 * transport (tests/host/test_usb_msc_bot.cpp). Context: task (callbacks may
 * sleep). One command per session at a time; the caller serialises.
 * Ownership: the session is caller-owned plain data; the engine keeps no
 * global state and allocates nothing.
 */

namespace duetos::drivers::usb::msc
{

enum class MscXfer : u8
{
    Ok = 0,
    Stall,   // endpoint halted (xHCI: any error completion halts the endpoint)
    Error,   // could not submit, or a stuck transfer was reclaimed
    Timeout, // no completion and not reclaimed: the transfer may still own the buffer
};

struct MscBotTransport
{
    void* ctx;
    MscXfer (*bulk_out)(void* ctx, const u8* buf, u32 len, u32* actual);
    MscXfer (*bulk_in)(void* ctx, u8* buf, u32 len, u32* actual);
    bool (*clear_halt)(void* ctx, u8 ep_addr); // host endpoint reset + device CLEAR_FEATURE(ENDPOINT_HALT)
    bool (*bot_reset)(void* ctx);              // class request 0xFF: Bulk-Only Mass Storage Reset
};

enum class MscCmdResult : u8
{
    Passed = 0,
    Failed,         // CSW status 1: REQUEST SENSE has the reason
    PhaseError,     // CSW status 2: Reset Recovery done and succeeded
    TransportError, // Reset Recovery done and succeeded
    Wedged,         // session unusable (`wedged` or `lost`, see above)
};

struct MscBotSession
{
    MscBotTransport t;
    u8 lun;
    u8 bulk_in_ep;
    u8 bulk_out_ep;
    u32 next_tag;
    bool wedged;        // a timed-out transfer may still own the staging buffer
    bool lost;          // Reset Recovery failed: pipes out of step (no transfer outstanding)
    bool media_changed; // SCSI UNIT ATTENTION indicated medium/capacity/LUN change: retire and re-identify
    u32 reset_count;
    u32 stall_clears;
};

struct MscDiskGeometry
{
    u64 last_lba;
    u32 block_size;
    InquiryData inquiry;
};

/// Largest data phase one SCSI command carries (READ/WRITE are split).
inline constexpr u32 kMscBotMaxCmdBytes = 64u * 1024u;

/// Block sizes the block layer can address; capacity must fit in 64 bits.
constexpr bool MscBotGeometryValid(u64 last_lba, u32 block_size)
{
    if (block_size != 512u && block_size != 1024u && block_size != 2048u && block_size != 4096u)
        return false;
    if (last_lba == ~0ULL)
        return false;
    return last_lba + 1u <= ~0ULL / block_size;
}

/// True when the session can no longer carry commands (wedged, lost, or
/// invalidated by a medium / geometry change).
constexpr bool MscBotSessionDead(const MscBotSession& s)
{
    return s.wedged || s.lost || s.media_changed;
}

/// Run one command. `cbw` is a kCbwSize-byte wrapper from an MscBuildCbw*
/// builder (its tag is checked against the CSW). `data` is the data-phase
/// buffer (`data_len` bytes, direction `data_in`); `*data_actual` (may be
/// null) gets the bytes actually moved.
MscCmdResult MscBotCommand(MscBotSession* s, const u8* cbw, u8* data, u32 data_len, bool data_in, u32* data_actual);

/// REQUEST SENSE (fixed format, 18 bytes). False when it cannot be read.
bool MscBotRequestSense(MscBotSession* s, SenseData* out);

/// INQUIRY (direct-access only), TEST UNIT READY (up to `tur_attempts`,
/// `backoff` between tries; MEDIUM NOT PRESENT gives up at once), READ
/// CAPACITY(10), and (16) only when (10) saturates. False on anything else.
/// When `out_transient_no_media` is non-null, sets it to true iff INQUIRY
/// confirmed a direct-access LUN whose medium is transiently absent or not
/// yet ready (empty card reader / spinning up) so callers may retry with
/// backoff instead of permanently rejecting the USB device incarnation.
bool MscBotIdentify(MscBotSession* s, MscDiskGeometry* out, u32 tur_attempts, void (*backoff)(void*), void* backoff_ctx,
                    bool* out_transient_no_media = nullptr);

/// Block I/O: 0 on success, -1 on a bad range, a refused write, any nonzero
/// CSW data residue, or any command failure. READ(10)/WRITE(10) below 2^32,
/// READ(16)/WRITE(16) above, split at kMscBotMaxCmdBytes. Writes never replay
/// on UNIT ATTENTION; reads retry at most once only on a non-media-change
/// reset UA (ASC 0x29). Medium/capacity/LUN change UAs poison `media_changed`
/// so the caller retires and re-identifies the device. Writes refuse (no
/// transport traffic) under core::BootNoDiskWrite().
i32 MscBotRead(MscBotSession* s, const MscDiskGeometry& g, u64 lba, u32 count, void* buf);
i32 MscBotWrite(MscBotSession* s, const MscDiskGeometry& g, u64 lba, u32 count, const void* buf);

enum class MscSyncResult : u8
{
    Ok = 0,
    Unsupported, // the device rejected SYNCHRONIZE CACHE as ILLEGAL REQUEST
    Failed,
};

/// SYNCHRONIZE CACHE(10) over the whole medium (flush the device's write
/// cache). Not gated by core::BootNoDiskWrite(): a flush only persists
/// writes the policy already allowed.
MscSyncResult MscBotSyncCache(MscBotSession* s);

} // namespace duetos::drivers::usb::msc
