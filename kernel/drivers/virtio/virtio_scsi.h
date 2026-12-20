#pragma once

#include "drivers/virtio/virtio_pci.h"
#include "util/types.h"

/*
 * DuetOS — virtio-scsi host adapter driver & wire contract (virtio 1.0 §5.6).
 *
 * Queues:
 *   queue 0: controlq  (TMF / AN query)
 *   queue 1: eventq    (asynchronous transport / hotplug events)
 *   queue 2: requestq  (SCSI command execution)
 */

namespace duetos::drivers::virtio
{

namespace virtio_scsi_contract
{

inline constexpr u64 kFeatureInout = 1ULL << 0;
inline constexpr u64 kFeatureHotplug = 1ULL << 1;
inline constexpr u64 kFeatureChange = 1ULL << 2;
inline constexpr u64 kFeatureT10Pi = 1ULL << 3;

inline constexpr u16 kQueueControl = 0u;
inline constexpr u16 kQueueEvent = 1u;
inline constexpr u16 kQueueRequest = 2u;
inline constexpr u16 kMinQueues = 3u;

inline constexpr u32 kDefaultCdbSize = 32u;
inline constexpr u32 kDefaultSenseSize = 96u;
inline constexpr u32 kCmdReqWireBytes = 19u + kDefaultCdbSize; // 51 bytes (§5.6.6.1)
inline constexpr u32 kMaxDataTransferBytes = 4096u;

// Response codes (virtio 1.0 §5.6.6.1).
inline constexpr u8 kRespOk = 0u;
inline constexpr u8 kRespOverrun = 1u;
inline constexpr u8 kRespAborted = 2u;
inline constexpr u8 kRespBadTarget = 3u;
inline constexpr u8 kRespReset = 4u;
inline constexpr u8 kRespBusy = 5u;
inline constexpr u8 kRespTransportFailure = 6u;
inline constexpr u8 kRespTargetFailure = 7u;
inline constexpr u8 kRespNexusFailure = 8u;
inline constexpr u8 kRespFailure = 9u;

// Standard SAM-4 SCSI status bytes.
inline constexpr u8 kScsiStatusGood = 0x00u;
inline constexpr u8 kScsiStatusCheckCondition = 0x02u;

// Control TMF request types (§5.6.6.2).
inline constexpr u32 kCtrlTypeTmf = 0u;
inline constexpr u32 kCtrlTypeAnQuery = 1u;
inline constexpr u32 kCtrlTypeAnSubscribe = 2u;

enum class DataDirection : u8
{
    None = 0,
    Read = 1,  // device -> driver (data-in)
    Write = 2, // driver -> device (data-out)
};

struct Config
{
    u32 num_queues;
    u32 seg_max;
    u32 max_sectors;
    u32 cmd_per_lun;
    u32 event_info_size;
    u32 sense_size;
    u32 cdb_size;
    u16 max_channel;
    u16 max_target;
    u32 max_lun;
};
static_assert(sizeof(Config) == 36u, "virtio_scsi_config must be 36 bytes");

struct CmdReq
{
    u8 lun[8];
    u64 tag;
    u8 task_attr;
    u8 prio;
    u8 crn;
    u8 cdb_len;
    u8 cdb[kDefaultCdbSize];
};

struct CmdResp
{
    u32 sense_len;
    u32 resid;
    u16 status_qualifier;
    u8 status;
    u8 response;
    u8 sense[kDefaultSenseSize];
};
static_assert(sizeof(CmdResp) == 108u, "virtio_scsi_cmd_resp must be 108 bytes");

struct EventRecord
{
    u32 event;
    u8 lun[8];
    u32 reason;
};
static_assert(sizeof(EventRecord) == 16u, "virtio_scsi_event must be 16 bytes");

struct ChainBuildResult
{
    bool ok;
    u16 desc_count;
    u16 head_index;
};

/// Encode a VirtIO-SCSI LUN address (virtio 1.0 §5.6.6.1):
///   lun[0] = 1, lun[1] = target (0..255), lun[2..3] = single-level LUN (0..16383),
///   lun[4..7] = 0.
constexpr bool EncodeLun(u16 target, u16 lun, u8 out_lun[8])
{
    if (out_lun == nullptr || target > 255u || lun > 16383u)
        return false;
    out_lun[0] = 1u;
    out_lun[1] = static_cast<u8>(target & 0xFFu);
    out_lun[2] = static_cast<u8>(((lun >> 8u) & 0x3Fu) | 0x40u);
    out_lun[3] = static_cast<u8>(lun & 0xFFu);
    out_lun[4] = 0u;
    out_lun[5] = 0u;
    out_lun[6] = 0u;
    out_lun[7] = 0u;
    return true;
}

/// Serialize `CmdReq` into the exact 51-byte VirtIO-SCSI wire header.
constexpr bool EncodeCmdReqWire(const CmdReq& req, u8 out_wire[kCmdReqWireBytes])
{
    if (out_wire == nullptr || req.cdb_len == 0u || req.cdb_len > kDefaultCdbSize)
        return false;
    if (req.lun[0] != 1u)
        return false;
    for (u32 i = 0u; i < 8u; ++i)
        out_wire[i] = req.lun[i];
    for (u32 i = 0u; i < 8u; ++i)
        out_wire[8u + i] = static_cast<u8>((req.tag >> (i * 8u)) & 0xFFULL);
    out_wire[16] = req.task_attr;
    out_wire[17] = req.prio;
    out_wire[18] = req.crn;
    for (u32 i = 0u; i < kDefaultCdbSize; ++i)
        out_wire[19u + i] = (i < req.cdb_len) ? req.cdb[i] : 0u;
    return true;
}

/// Validate a SCSI config snapshot against surprise-removal / malformed values.
constexpr bool ConfigValid(const Config& cfg)
{
    if (VirtioMmioGone32(cfg.num_queues) || VirtioMmioGone32(cfg.cdb_size) || VirtioMmioGone32(cfg.sense_size))
        return false;
    if (cfg.num_queues == 0u || cfg.cdb_size == 0u || cfg.cdb_size > kDefaultCdbSize)
        return false;
    if (cfg.sense_size > kDefaultSenseSize)
        return false;
    return true;
}

/// Build a 2- or 3-descriptor split virtqueue chain for one VirtIO-SCSI request
/// per §5.6.6.1 ordering:
///   Write (data-out): req_hdr (ro) -> data (ro) -> resp_hdr (wo)
///   Read  (data-in):  req_hdr (ro) -> resp_hdr (wo) -> data (wo)
///   None:             req_hdr (ro) -> resp_hdr (wo)
constexpr ChainBuildResult BuildRequestChain(VirtqDesc* desc_table, u16 queue_size, u16 head, u64 req_phys,
                                             u64 resp_phys, u64 data_phys, u32 data_len, DataDirection dir)
{
    ChainBuildResult res{};
    if (desc_table == nullptr || req_phys == 0u || resp_phys == 0u)
        return res;
    const u16 needed = (dir == DataDirection::None) ? static_cast<u16>(2u) : static_cast<u16>(3u);
    if (queue_size < needed || head > queue_size - needed)
        return res;
    if (dir != DataDirection::None && (data_phys == 0u || data_len == 0u || data_len > kMaxDataTransferBytes))
        return res;
    if (dir == DataDirection::None && data_len != 0u)
        return res;

    // Desc 0: request header (driver-write / device-read).
    desc_table[head].addr = req_phys;
    desc_table[head].len = kCmdReqWireBytes;
    desc_table[head].flags = kVirtqDescNext;
    desc_table[head].next = static_cast<u16>(head + 1u);

    if (dir == DataDirection::None)
    {
        desc_table[head + 1u].addr = resp_phys;
        desc_table[head + 1u].len = sizeof(CmdResp);
        desc_table[head + 1u].flags = kVirtqDescWrite;
        desc_table[head + 1u].next = 0u;
    }
    else if (dir == DataDirection::Write)
    {
        // Data-out precedes response header per virtio 1.0 §5.6.6.1.
        desc_table[head + 1u].addr = data_phys;
        desc_table[head + 1u].len = data_len;
        desc_table[head + 1u].flags = kVirtqDescNext;
        desc_table[head + 1u].next = static_cast<u16>(head + 2u);

        desc_table[head + 2u].addr = resp_phys;
        desc_table[head + 2u].len = sizeof(CmdResp);
        desc_table[head + 2u].flags = kVirtqDescWrite;
        desc_table[head + 2u].next = 0u;
    }
    else
    {
        // Data-in follows response header per virtio 1.0 §5.6.6.1.
        desc_table[head + 1u].addr = resp_phys;
        desc_table[head + 1u].len = sizeof(CmdResp);
        desc_table[head + 1u].flags = static_cast<u16>(kVirtqDescNext | kVirtqDescWrite);
        desc_table[head + 1u].next = static_cast<u16>(head + 2u);

        desc_table[head + 2u].addr = data_phys;
        desc_table[head + 2u].len = data_len;
        desc_table[head + 2u].flags = kVirtqDescWrite;
        desc_table[head + 2u].next = 0u;
    }

    res.ok = true;
    res.desc_count = needed;
    res.head_index = head;
    return res;
}

constexpr bool ValidateResponse(const CmdResp& resp, u32 used_len, u32 requested_data_len)
{
    if (used_len < sizeof(CmdResp))
        return false;
    if (resp.sense_len > kDefaultSenseSize)
        return false;
    if (resp.resid > requested_data_len)
        return false;
    return resp.response == kRespOk && resp.status == kScsiStatusGood;
}

} // namespace virtio_scsi_contract

bool VirtioScsiProbe(const VirtioPciLayout& L);
/// Whole-module teardown (VirtioShutdown, the "drivers/virtio" fault-domain
/// restart). Task context: waits for an in-flight command, at most one
/// command poll budget. Not for UI dispatch.
void VirtioScsiQuiesce();
/// Single-function eject. Never sleeps: while a command (or another
/// teardown) owns the request slot it returns Busy for the attached
/// function and tears nothing down.
VirtioDetachResult VirtioScsiDetach(pci::DeviceAddress addr);
/// True while the adapter is up and its device answers. Never sleeps: while
/// a command is in flight it reports the adapter's `up` flag (the command
/// itself notices a removed device).
bool VirtioScsiPresent();

/// Execute one synchronous SCSI command on the attached virtio-scsi host
/// adapter. Returns true iff transport response is OK and SCSI status is GOOD.
bool VirtioScsiExecute(u16 target, u16 lun, const u8* cdb, u8 cdb_len, void* data, u32 data_len,
                       virtio_scsi_contract::DataDirection dir, virtio_scsi_contract::CmdResp* out_resp);

/// Boot self-test: validates wire encoding, LUN packing, descriptor chain
/// builders, and response checks unconditionally; runs a live INQUIRY probe
/// only when a virtio-scsi device is attached (skips gracefully otherwise).
void VirtioScsiSelfTest();

} // namespace duetos::drivers::virtio
