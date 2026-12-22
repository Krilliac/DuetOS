// Hosted regression test for kernel/drivers/usb/msc_usb.cpp (L15 #33).
// Compiles the real msc_usb.cpp + msc_bot.cpp + msc_scsi.cpp with controlled
// xHCI / block / frame-allocator fakes and real threads.
//
// Covers:
//   1. Clean bind -> block read -> clean MscDetachDevice(token, dma_released=true)
//      frees the staging frame (0 leaks) and unregisters the block device.
//   2. Timed-out detach drain (BLOCKING #1): an in-flight MscBlockRead parked
//      inside BulkStaged past kMscDrainTicks keeps b.staging
//      valid (no nullptr deref / UAF) until the worker leaves the gate, after
//      which the next probe reaps and frees the staging frame cleanly.
//   3. Early dead-session retirement + late MscDetachDevice(token, true):
//      worker quarantines the staging frame until Disable Slot completes, then
//      late MscDetachDevice reclaims and frees it (0 leaks).
//   4. Bounded detach-pending fallback (IMPORTANT #1): a device stuck in
//      XhciDeviceDetachPending for > kMaxDetachPendingScans is force-retired
//      instead of remaining permanently registered.
//   5. AC64 staging frame enforcement (BLOCKING #8): non-AC64 controller rejects
//      a >4 GiB staging frame and frees it immediately without binding.
//   6. Swapped-media UNIT ATTENTION (BLOCKING #4 + IMPORTANT #1): medium-change
//      UA (06/28/00) fails WRITE(10) with 0 replay CBWs, retires the binding
//      without rejecting the token, and re-identifies the new medium cleanly.
//   7. Multi-controller overlapping slot IDs (IMPORTANT #2): two controllers
//      both exposing slot_id == 1 bind independently via device tokens and read
//      their own distinct images.

#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "core/boot_safety_policy.h"
#include "drivers/storage/block.h"
#include "drivers/usb/msc_bot.h"
#include "drivers/usb/msc_scsi.h"
#include "drivers/usb/msc_usb.h"
#include "drivers/usb/xhci.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/kheap.h"
#include "mm/page.h"
#include "sched/sched.h"
#include "util/crc32.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <vector>

namespace duetos::drivers::usb::msc
{
void MscTestProbeOnce();
void MscTestResetState();
} // namespace duetos::drivers::usb::msc

namespace
{

using duetos::i32;
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;
using duetos::usize;
namespace msc = duetos::drivers::usb::msc;

// ---- Counting frame pool (with injectable >4 GiB physical address) ----
constexpr u32 kPoolFrames = 160;
constexpr u32 kAreaFrames = 16; // staging frames one bound stick owns (64 KiB)
constexpr duetos::mm::PhysAddr kLowPoolBase = 0x400000ULL;
constexpr duetos::mm::PhysAddr kHighPoolBase = 0x100000000ULL;
alignas(4096) std::array<std::array<u8, 4096>, kPoolFrames> g_frames{};
std::array<bool, kPoolFrames> g_used{};
std::array<duetos::mm::PhysAddr, kPoolFrames> g_phys_addr{};
std::mutex g_pool_mu;
bool g_alloc_above_4g = false;
u32 g_bad_frees = 0;

u32 FramesInUse()
{
    std::lock_guard<std::mutex> lk(g_pool_mu);
    u32 n = 0;
    for (bool u : g_used)
        n += u ? 1u : 0u;
    return n;
}

// ---- Real per-Mutex synchronization ----
std::mutex g_mutex_map_mu;
std::unordered_map<const duetos::sched::Mutex*, std::mutex> g_mutex_map;

std::mutex& HostMutexFor(const duetos::sched::Mutex* m)
{
    std::lock_guard<std::mutex> lk(g_mutex_map_mu);
    return g_mutex_map[m];
}

// ---- Fake block registry ----
struct RegDisk
{
    bool active = false;
    u32 handle = 0;
    duetos::drivers::storage::BlockDesc desc{};
};
std::mutex g_block_mu;
std::vector<RegDisk> g_disks;
u32 g_next_handle = 100;
u32 g_unregisters = 0;

RegDisk* FindDisk(u32 handle)
{
    for (RegDisk& d : g_disks)
    {
        if (d.active && d.handle == handle)
            return &d;
    }
    return nullptr;
}

// ---- Fake USB MSC device (BOT 1.0 state machine per token) ----
enum class BotPhase
{
    Cbw,
    DataIn,
    DataOut,
    Csw
};

struct FakeMscDevice
{
    u64 token = 0;
    u8 slot_id = 1;
    bool alive = true;
    bool detach_pending = false;
    bool ac64 = true;
    bool config_set = false;
    std::vector<u8> image;
    u32 block_count = 64;
    BotPhase phase = BotPhase::Cbw;
    std::vector<u8> data_in;
    u32 data_done = 0; // bytes of the current data phase already moved
    u32 data_len = 0;  // dCBWDataTransferLength of the current command
    u64 out_lba = 0;
    u32 tag = 0;
    u8 status = 0;
    u8 sense_key = 0;
    u8 asc = 0;
    bool ua_next_write = false;
    bool medium_not_present = false;
    bool timeout_next_bulk_in = false;
    bool recover_ok = true;
    u32 cbw_count = 0;
    u32 data_submits = 0; // doorbells rung for data phases
    u32 max_segs = 0;     // most segments one submit takes; 0 = all
    u32 stall_after = 0;  // data-IN: stall once this many bytes moved; 0 = never
    // data-IN, once: the transfer errors after this many bytes, the last page
    // is garbage, and the CSW claims success for exactly those bytes.
    u32 babble_after = 0;
    u32 residue = 0;

    // Last submitted bulk TRB state (one in-flight per device).
    u64 active_trb = 0;
    std::vector<duetos::drivers::usb::xhci::XhciBulkSegment> active_segs;
    u32 active_len = 0;
    bool active_is_in = false;
};

// Minimal USB config descriptor with one Mass Storage / SCSI / BOT interface.
constexpr u8 kMscConfig[] = {
    9, 0x02, 32,   0,    1, 1,    0,    0x80, 50, // Config (32 bytes)
    9, 0x04, 0,    0,    2, 0x08, 0x06, 0x50, 0,  // Interface 0: MSC / SCSI / BOT
    7, 0x05, 0x81, 0x02, 0, 2,    0,              // Bulk-IN 0x81, MPS 512
    7, 0x05, 0x02, 0x02, 0, 2,    0,              // Bulk-OUT 0x02, MPS 512
};
static_assert(sizeof(kMscConfig) == 32);

std::mutex g_dev_mu;
std::vector<FakeMscDevice> g_devs;
u64 g_next_trb = 0x80000;

// Hook to park a specific bulk-IN poll in mid-flight across MscDetachDevice.
std::atomic<bool> g_park_data_in{false};
std::atomic<bool> g_in_parked_poll{false};
std::atomic<bool> g_release_parked_poll{false};

FakeMscDevice* FindDevLocked(u64 token)
{
    for (FakeMscDevice& d : g_devs)
    {
        if (d.token == token)
            return &d;
    }
    return nullptr;
}

u32 LeU32(const u8* p)
{
    return u32(p[0]) | (u32(p[1]) << 8) | (u32(p[2]) << 16) | (u32(p[3]) << 24);
}
u32 BeU32(const u8* p)
{
    return (u32(p[0]) << 24) | (u32(p[1]) << 16) | (u32(p[2]) << 8) | u32(p[3]);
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

void ExecCdb(FakeMscDevice& d, const u8* cdb, u32 data_len)
{
    d.status = 0;
    d.data_in.clear();
    switch (cdb[0])
    {
    case msc::kScsiInquiry:
        d.data_in.assign(36, u8(' '));
        d.data_in[0] = 0x00;
        d.data_in[1] = 0x80;
        d.data_in[2] = 0x06;
        d.data_in[3] = 0x02;
        d.data_in[4] = 31;
        std::memcpy(&d.data_in[8], "DUETOS  ", 8);
        std::memcpy(&d.data_in[16], "LifeStick       ", 16);
        std::memcpy(&d.data_in[32], "0001", 4);
        break;
    case msc::kScsiTestUnitReady:
        if (d.medium_not_present)
        {
            d.status = 1;
            d.sense_key = msc::kSenseKeyNotReady;
            d.asc = 0x3Au; // MEDIUM NOT PRESENT
        }
        break;
    case msc::kScsiRequestSense:
        d.data_in.assign(18, u8(0));
        d.data_in[0] = 0x70;
        d.data_in[2] = d.sense_key;
        d.data_in[7] = 10;
        d.data_in[12] = d.asc;
        d.sense_key = 0;
        d.asc = 0;
        break;
    case msc::kScsiReadCapacity10:
        d.data_in.assign(8, u8(0));
        PutBeU32(&d.data_in[0], d.block_count - 1u);
        PutBeU32(&d.data_in[4], 512u);
        break;
    case msc::kScsiRead10:
    {
        const u64 lba = BeU32(cdb + 2);
        const u32 n = (u32(cdb[7]) << 8) | u32(cdb[8]);
        const u64 off = lba * 512u;
        const u64 bytes = u64(n) * 512u;
        if (off + bytes <= d.image.size())
            d.data_in.assign(d.image.begin() + static_cast<long>(off),
                             d.image.begin() + static_cast<long>(off + bytes));
        else
            d.status = 1;
        break;
    }
    case msc::kScsiWrite10:
        if (d.ua_next_write)
        {
            d.ua_next_write = false;
            d.status = 1;
            d.sense_key = msc::kSenseKeyUnitAttention;
            d.asc = 0x28; // MEDIUM MAY HAVE CHANGED
            break;
        }
        d.out_lba = BeU32(cdb + 2);
        break;
    default:
        d.status = 1;
        d.sense_key = msc::kSenseKeyIllegalRequest;
        d.asc = 0x20;
        break;
    }
    if (d.data_in.size() > data_len)
        d.data_in.resize(data_len);
}

FakeMscDevice MakeStick(u64 token, u8 slot_id, u32 blocks, u8 fill_seed)
{
    FakeMscDevice d{};
    d.token = token;
    d.slot_id = slot_id;
    d.block_count = blocks;
    d.image.resize(blocks * 512u);
    for (size_t i = 0; i < d.image.size(); ++i)
        d.image[i] = static_cast<u8>((i * 7u + fill_seed) & 0xFFu);
    return d;
}

void ResetAll()
{
    msc::MscTestResetState();
    {
        std::lock_guard<std::mutex> lk(g_pool_mu);
        g_used.fill(false);
        g_phys_addr.fill(0);
        g_alloc_above_4g = false;
        g_bad_frees = 0;
    }
    {
        std::lock_guard<std::mutex> lk(g_block_mu);
        g_disks.clear();
        g_unregisters = 0;
    }
    {
        std::lock_guard<std::mutex> lk(g_dev_mu);
        g_devs.clear();
    }
    g_park_data_in.store(false);
    g_in_parked_poll.store(false);
    g_release_parked_poll.store(false);
    duetos::core::BootSafetyPolicyInit("");
}

} // namespace

namespace duetos::mm
{
core::Result<PhysAddr> AllocateFrame()
{
    std::lock_guard<std::mutex> lk(g_pool_mu);
    const PhysAddr base = g_alloc_above_4g ? kHighPoolBase : kLowPoolBase;
    for (u32 i = 0; i < kPoolFrames; ++i)
    {
        if (!g_used[i])
        {
            g_used[i] = true;
            g_phys_addr[i] = base + PhysAddr(i) * 0x1000ULL;
            g_frames[i].fill(0);
            return core::Result<PhysAddr>(g_phys_addr[i]);
        }
    }
    return core::Err{core::ErrorCode::OutOfMemory};
}
void FreeFrame(PhysAddr frame)
{
    std::lock_guard<std::mutex> lk(g_pool_mu);
    for (u32 i = 0; i < kPoolFrames; ++i)
    {
        if (g_used[i] && g_phys_addr[i] == frame)
        {
            g_used[i] = false;
            g_phys_addr[i] = 0;
            return;
        }
    }
    ++g_bad_frees;
}
void* PhysToVirt(PhysAddr phys)
{
    std::lock_guard<std::mutex> lk(g_pool_mu);
    for (u32 i = 0; i < kPoolFrames; ++i)
    {
        if (g_used[i] && g_phys_addr[i] == phys)
            return g_frames[i].data();
    }
    return nullptr;
}
void* KMalloc(usize size)
{
    return std::malloc(size == 0 ? 1 : size);
}
void KFree(void* p)
{
    std::free(p);
}
} // namespace duetos::mm

namespace duetos::arch
{
SerialLineGuard::SerialLineGuard() : m_flags(0), m_owned(false) {}
SerialLineGuard::~SerialLineGuard() {}
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::util
{
u32 Crc32(const u8* data, u64 len)
{
    u32 crc = 0xFFFFFFFFu;
    for (u64 i = 0; i < len; ++i)
    {
        crc ^= data[i];
        for (u32 b = 0; b < 8; ++b)
            crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
    }
    return ~crc;
}
} // namespace duetos::util

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
} // namespace duetos::core

namespace duetos::sched
{
void MutexLock(Mutex* m)
{
    HostMutexFor(m).lock();
}
void MutexUnlock(Mutex* m)
{
    HostMutexFor(m).unlock();
}
bool MutexTryLock(Mutex* m)
{
    return HostMutexFor(m).try_lock();
}
void SchedSleepTicks(u64 ticks)
{
    if (ticks != 0)
        std::this_thread::sleep_for(std::chrono::milliseconds(ticks));
}
TaskCreateResult SchedCreate(TaskEntry, void*, const char*, TaskPriority)
{
    return TaskCreateResult{true, 1};
}
} // namespace duetos::sched

namespace duetos::drivers::storage
{
u32 BlockDeviceRegister(const BlockDesc& desc)
{
    std::lock_guard<std::mutex> lk(g_block_mu);
    const u32 h = g_next_handle++;
    g_disks.push_back(RegDisk{true, h, desc});
    return h;
}
bool BlockDeviceUnregister(u32 handle)
{
    std::lock_guard<std::mutex> lk(g_block_mu);
    RegDisk* d = FindDisk(handle);
    if (d == nullptr)
        return false;
    d->active = false;
    ++g_unregisters;
    return true;
}
i32 BlockDeviceRead(u32 handle, u64 lba, u32 count, void* buf)
{
    BlockDesc desc{};
    {
        std::lock_guard<std::mutex> lk(g_block_mu);
        RegDisk* d = FindDisk(handle);
        if (d == nullptr || d->desc.ops == nullptr || d->desc.ops->read == nullptr)
            return -1;
        desc = d->desc;
    }
    return desc.ops->read(desc.cookie, lba, count, buf);
}
} // namespace duetos::drivers::storage

namespace duetos::drivers::usb::xhci
{
void XhciHealthPoll() {}

u32 XhciEnumerateDeviceTokens(u64* out, u32 max)
{
    std::lock_guard<std::mutex> lk(g_dev_mu);
    u32 n = 0;
    for (const FakeMscDevice& d : g_devs)
    {
        if (d.alive && n < max)
            out[n++] = d.token;
    }
    return n;
}

bool XhciDeviceIsAlive(u64 token)
{
    std::lock_guard<std::mutex> lk(g_dev_mu);
    FakeMscDevice* d = FindDevLocked(token);
    return d != nullptr && d->alive;
}

bool XhciDeviceDetachPending(u64 token)
{
    std::lock_guard<std::mutex> lk(g_dev_mu);
    FakeMscDevice* d = FindDevLocked(token);
    return d != nullptr && !d->alive && d->detach_pending;
}

bool XhciDeviceAllows64BitDma(u64 token)
{
    std::lock_guard<std::mutex> lk(g_dev_mu);
    FakeMscDevice* d = FindDevLocked(token);
    return d != nullptr && d->alive && d->ac64;
}

bool XhciDeviceHasMassStorage(u64 token, bool* already_configured, u8* out_slot_id)
{
    std::lock_guard<std::mutex> lk(g_dev_mu);
    FakeMscDevice* d = FindDevLocked(token);
    if (d == nullptr || !d->alive)
        return false;
    if (already_configured != nullptr)
        *already_configured = d->config_set;
    if (out_slot_id != nullptr)
        *out_slot_id = d->slot_id;
    return true;
}

bool XhciControlInByToken(u64 token, u8, u8, u16 wValue, u16, void* buf, u16 len)
{
    std::lock_guard<std::mutex> lk(g_dev_mu);
    FakeMscDevice* d = FindDevLocked(token);
    if (d == nullptr || !d->alive)
        return false;
    if ((wValue >> 8) != 0x02)
        return false;
    const u16 n = len < sizeof(kMscConfig) ? len : static_cast<u16>(sizeof(kMscConfig));
    std::memcpy(buf, kMscConfig, n);
    return true;
}

bool XhciControlOutByToken(u64 token, u8 bmReqType, u8 bReq, u16, u16, const void*, u16)
{
    std::lock_guard<std::mutex> lk(g_dev_mu);
    FakeMscDevice* d = FindDevLocked(token);
    if (d == nullptr || !d->alive)
        return false;
    if (bmReqType == 0x21 && bReq == 0xFF)
        d->phase = BotPhase::Cbw;
    return true;
}

bool XhciConfigureBulkEndpointByToken(u64 token, u8, u16)
{
    std::lock_guard<std::mutex> lk(g_dev_mu);
    FakeMscDevice* d = FindDevLocked(token);
    return d != nullptr && d->alive;
}

u64 XhciBulkSubmitChainByToken(u64 token, u8 ep_addr, const XhciBulkSegment* segs, u32 count, u32* out_len)
{
    *out_len = 0;
    std::lock_guard<std::mutex> lk(g_dev_mu);
    FakeMscDevice* d = FindDevLocked(token);
    if (d == nullptr || !d->alive)
        return 0;
    if (d->phase == BotPhase::DataIn || d->phase == BotPhase::DataOut)
        ++d->data_submits;
    const u64 trb = (g_next_trb += 0x10);
    d->active_trb = trb;
    // The ring's end cuts a chain short: see XhciBulkSubmitChainByToken.
    if (d->max_segs != 0 && count > d->max_segs)
        count = d->max_segs;
    d->active_segs.assign(segs, segs + count);
    d->active_len = 0;
    for (u32 i = 0; i < count; ++i)
        d->active_len += segs[i].len;
    *out_len = d->active_len;
    d->active_is_in = (ep_addr & 0x80u) != 0;
    return trb;
}

bool XhciBulkPollByToken(u64 token, u8, u64 trb_phys, u32* out_bytes, u64)
{
    bool should_park = false;
    {
        std::lock_guard<std::mutex> lk(g_dev_mu);
        FakeMscDevice* d = FindDevLocked(token);
        if (d == nullptr || d->active_trb != trb_phys)
            return false;
        should_park = d->active_is_in && d->phase == BotPhase::DataIn && g_park_data_in.load();
    }
    if (should_park)
    {
        g_in_parked_poll.store(true);
        while (!g_release_parked_poll.load())
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        g_in_parked_poll.store(false);
    }

    std::lock_guard<std::mutex> lk(g_dev_mu);
    FakeMscDevice* d = FindDevLocked(token);
    if (d == nullptr || d->active_trb != trb_phys)
        return false;
    // CBW and CSW fit the first segment; data phases walk all of them.
    auto* virt = static_cast<u8*>(duetos::mm::PhysToVirt(d->active_segs[0].phys));
    if (virt == nullptr)
        return false;
    const auto move_data = [&](u8* device, u32 bytes, bool to_host)
    {
        for (const XhciBulkSegment& seg : d->active_segs)
        {
            const u32 n = bytes < seg.len ? bytes : seg.len;
            void* host = duetos::mm::PhysToVirt(seg.phys);
            if (to_host)
                std::memcpy(host, device, n);
            else
                std::memcpy(device, host, n);
            device += n;
            bytes -= n;
        }
    };

    if (!d->active_is_in)
    {
        if (d->phase == BotPhase::Cbw)
        {
            ++d->cbw_count;
            d->tag = LeU32(virt + 4);
            const u32 data_len = LeU32(virt + 8);
            const bool in = (virt[12] & 0x80u) != 0;
            const u8* cdb = virt + 15;
            ExecCdb(*d, cdb, data_len);
            d->data_done = 0;
            d->data_len = data_len;
            if (cdb[0] == msc::kScsiWrite10)
                d->phase = BotPhase::DataOut;
            else
                d->phase = (data_len != 0 && in) ? BotPhase::DataIn : BotPhase::Csw;
            if (out_bytes != nullptr)
                *out_bytes = d->active_len;
            return true;
        }
        if (d->phase == BotPhase::DataOut)
        {
            if (d->status != 0)
            {
                d->phase = BotPhase::Csw;
                if (out_bytes != nullptr)
                    *out_bytes = 0;
                return false; // Bulk-OUT STALL on Check Condition -> BOT clears halt & reads CSW
            }
            move_data(d->image.data() + d->out_lba * 512u + d->data_done, d->active_len, /*to_host=*/false);
            d->data_done += d->active_len;
            if (d->data_done >= d->data_len)
                d->phase = BotPhase::Csw;
            if (out_bytes != nullptr)
                *out_bytes = d->active_len;
            return true;
        }
        return false;
    }

    if (d->timeout_next_bulk_in)
    {
        d->timeout_next_bulk_in = false;
        return false; // out_bytes untouched -> timeout!
    }
    if (d->phase == BotPhase::DataIn)
    {
        if (d->status != 0)
        {
            d->phase = BotPhase::Csw;
            if (out_bytes != nullptr)
                *out_bytes = 0;
            return false; // Stall
        }
        const u32 left = u32(d->data_in.size()) - d->data_done;
        const u32 n = d->active_len < left ? d->active_len : left;
        if (d->stall_after != 0 && n > d->stall_after)
        {
            move_data(d->data_in.data(), d->stall_after, /*to_host=*/true);
            d->status = 1;
            d->phase = BotPhase::Csw;
            if (out_bytes != nullptr)
                *out_bytes = d->stall_after;
            return false;
        }
        if (d->babble_after != 0)
        {
            std::vector<u8> torn(d->data_in.begin(), d->data_in.begin() + d->babble_after);
            std::fill(torn.begin() + (d->babble_after - 1u) / 4096u * 4096u, torn.end(), u8(0xBD));
            move_data(torn.data(), d->babble_after, /*to_host=*/true);
            d->residue = d->data_len - d->babble_after;
            d->phase = BotPhase::Csw;
            if (out_bytes != nullptr)
                *out_bytes = d->babble_after;
            d->babble_after = 0;
            return false;
        }
        move_data(d->data_in.data() + d->data_done, n, /*to_host=*/true);
        d->data_done += n;
        // A short packet or the last byte ends the data phase.
        if (n < d->active_len || d->data_done == d->data_in.size())
            d->phase = BotPhase::Csw;
        if (out_bytes != nullptr)
            *out_bytes = n;
        return true;
    }
    if (d->phase == BotPhase::Csw)
    {
        std::memcpy(virt, "USBS", 4);
        PutLeU32(virt + 4, d->tag);
        PutLeU32(virt + 8, d->residue);
        d->residue = 0;
        virt[12] = d->status;
        d->phase = BotPhase::Cbw;
        if (out_bytes != nullptr)
            *out_bytes = msc::kCswSize;
        return true;
    }
    return false;
}

bool XhciEndpointRecoverByToken(u64 token, u8, u64, XhciEndpointRecoverResult* out)
{
    if (out != nullptr)
        *out = XhciEndpointRecoverResult{};
    std::lock_guard<std::mutex> lk(g_dev_mu);
    FakeMscDevice* d = FindDevLocked(token);
    if (d == nullptr || !d->alive)
        return false;
    return d->recover_ok;
}
} // namespace duetos::drivers::usb::xhci

namespace
{

// Bind all live sticks (msc_usb binds on the 2nd scan that sees a token).
void BindScan()
{
    msc::MscTestProbeOnce();
    msc::MscTestProbeOnce();
}

void TestCleanBindAndDetachFreesFrame()
{
    ResetAll();
    const u64 tok = duetos::drivers::usb::xhci::XhciMakeDeviceToken(0, 1);
    g_devs.push_back(MakeStick(tok, 1, 64, 0x11));
    BindScan();
    EXPECT_EQ(g_disks.size(), size_t(1));
    EXPECT_TRUE(g_disks[0].active);
    EXPECT_EQ(FramesInUse(), 1u * kAreaFrames);

    std::vector<u8> sec(512u);
    EXPECT_EQ(duetos::drivers::storage::BlockDeviceRead(g_disks[0].handle, 0, 1, sec.data()), 0);
    EXPECT_EQ(std::memcmp(sec.data(), g_devs[0].image.data(), 512), 0);

    EXPECT_TRUE(msc::MscDetachDevice(tok, /*dma_released=*/true));
    EXPECT_FALSE(g_disks[0].active);
    EXPECT_EQ(FramesInUse(), 0u);
    EXPECT_EQ(g_bad_frees, 0u);
}

// A 64 KiB command is one transfer to the controller: one doorbell, one
// completion wait. Each wait costs up to a scheduler tick, so sixteen 4 KiB
// transfers per command are what made sticks crawl.
void TestLargeTransferRingsOneDoorbell()
{
    ResetAll();
    const u64 tok = duetos::drivers::usb::xhci::XhciMakeDeviceToken(0, 7);
    g_devs.push_back(MakeStick(tok, 1, 512, 0x31));
    BindScan();
    EXPECT_EQ(g_disks.size(), size_t(1));
    const duetos::drivers::storage::BlockDesc desc = g_disks[0].desc;

    constexpr u32 kSectors = 128; // 64 KiB, one BOT command
    std::vector<u8> rd(kSectors * 512u, 0);
    g_devs[0].data_submits = 0;
    EXPECT_EQ(desc.ops->read(desc.cookie, 3, kSectors, rd.data()), 0);
    EXPECT_EQ(std::memcmp(rd.data(), g_devs[0].image.data() + 3u * 512u, rd.size()), 0);
    EXPECT_EQ(g_devs[0].data_submits, 1u);

    std::vector<u8> wr(kSectors * 512u);
    for (size_t i = 0; i < wr.size(); ++i)
        wr[i] = static_cast<u8>((i * 13u + (i >> 12)) & 0xFFu);
    g_devs[0].data_submits = 0;
    EXPECT_EQ(desc.ops->write(desc.cookie, 200, kSectors, wr.data()), 0);
    EXPECT_EQ(std::memcmp(wr.data(), g_devs[0].image.data() + 200u * 512u, wr.size()), 0);
    EXPECT_EQ(g_devs[0].data_submits, 1u);

    // A chain cut short at the ring's end: the rest follows, nothing is lost.
    g_devs[0].max_segs = 5;
    g_devs[0].data_submits = 0;
    std::fill(rd.begin(), rd.end(), u8(0));
    EXPECT_EQ(desc.ops->read(desc.cookie, 200, kSectors, rd.data()), 0);
    EXPECT_EQ(std::memcmp(rd.data(), wr.data(), rd.size()), 0);
    EXPECT_EQ(g_devs[0].data_submits, 4u); // 5 + 5 + 5 + 1 pages
    g_devs[0].max_segs = 0;

    // A stall in the middle of the chain fails the read, and only that read.
    g_devs[0].stall_after = 3u * 4096u + 512u;
    EXPECT_EQ(desc.ops->read(desc.cookie, 200, kSectors, rd.data()), -1);
    g_devs[0].stall_after = 0;
    EXPECT_EQ(desc.ops->read(desc.cookie, 200, kSectors, rd.data()), 0);
    EXPECT_EQ(std::memcmp(rd.data(), wr.data(), rd.size()), 0);

    // The transfer errors, but the CSW says all is well and its residue matches
    // the byte count of the failed transfer: in the last page, and mid-chain.
    // The bytes of the page it failed on must never reach a successful read.
    for (const u32 bytes : {kSectors * 512u, 3u * 4096u + 512u})
    {
        g_devs[0].babble_after = bytes;
        std::fill(rd.begin(), rd.end(), u8(0));
        const i32 rc = desc.ops->read(desc.cookie, 200, kSectors, rd.data());
        EXPECT_EQ(g_devs[0].babble_after, 0u);
        EXPECT_TRUE(rc != 0 || std::memcmp(rd.data(), wr.data(), rd.size()) == 0);
        EXPECT_EQ(desc.ops->read(desc.cookie, 200, kSectors, rd.data()), 0);
        EXPECT_EQ(std::memcmp(rd.data(), wr.data(), rd.size()), 0);
    }

    // Unplugged with a chain on the ring: the controller may still write to
    // all sixteen frames, so all of them wait for Disable Slot.
    g_devs[0].timeout_next_bulk_in = true;
    g_devs[0].recover_ok = false;
    EXPECT_EQ(desc.ops->read(desc.cookie, 200, kSectors, rd.data()), -1);
    g_devs[0].alive = false;
    msc::MscTestProbeOnce();
    EXPECT_FALSE(g_disks[0].active);
    EXPECT_EQ(FramesInUse(), kAreaFrames);

    (void)msc::MscDetachDevice(tok, /*dma_released=*/true);
    EXPECT_EQ(FramesInUse(), 0u);
    EXPECT_EQ(g_bad_frees, 0u);
}

// BLOCKING #1 + L15 r3 (#93 I7): Detach drain timeout keeps b.staging
// valid while a concurrent replacement device binds to a distinct
// binding slot BEFORE the parked worker exits; then late exit + probe/detach
// cleanly reaps the deferred frame.
void TestTimedOutDetachKeepsStagingFrameValidUntilWorkerExits()
{
    ResetAll();
    const u64 tok = duetos::drivers::usb::xhci::XhciMakeDeviceToken(0, 2);
    g_devs.push_back(MakeStick(tok, 1, 64, 0x22));
    BindScan();
    EXPECT_EQ(g_disks.size(), size_t(1));
    const duetos::drivers::storage::BlockDesc desc = g_disks[0].desc;
    EXPECT_EQ(FramesInUse(), 1u * kAreaFrames);

    g_park_data_in.store(true);
    std::vector<u8> sec(512u, 0);
    i32 read_rc = -99;
    std::thread reader([&] { read_rc = desc.ops->read(desc.cookie, 0, 1, sec.data()); });
    while (!g_in_parked_poll.load())
        std::this_thread::sleep_for(std::chrono::milliseconds(1));

    // Detach times out on the gate drain while reader is parked inside BulkStaged!
    EXPECT_TRUE(msc::MscDetachDevice(tok, /*dma_released=*/false));
    EXPECT_FALSE(g_disks[0].active);
    // Frame MUST remain allocated & mapped while the reader is still inside!
    EXPECT_EQ(FramesInUse(), 1u * kAreaFrames);

    // Concurrent replacement device attaches and binds BEFORE the parked reader
    // exits: must use a distinct binding without touching the deferred frame.
    const u64 tok2 = duetos::drivers::usb::xhci::XhciMakeDeviceToken(1, 9);
    {
        std::lock_guard<std::mutex> lk(g_dev_mu);
        g_devs[0].alive = false;
        g_devs.push_back(MakeStick(tok2, 2, 48, 0x77));
    }
    g_park_data_in.store(false); // let replacement's LBA 0 read complete normally
    BindScan();
    EXPECT_EQ(g_disks.size(), size_t(2));
    EXPECT_TRUE(g_disks[1].active);
    EXPECT_EQ(FramesInUse(), 2u * kAreaFrames);
    std::vector<u8> sec2(512u, 0);
    EXPECT_EQ(duetos::drivers::storage::BlockDeviceRead(g_disks[1].handle, 0, 1, sec2.data()), 0);
    EXPECT_EQ(std::memcmp(sec2.data(), g_devs[1].image.data(), 512), 0);

    // Unblock original reader: BulkStaged copies out of the preserved
    // staging frames cleanly even while tok2 is already active in a
    // distinct binding slot; then the subsequent CSW fails closed (-1) because
    // tok's device is already dead (`alive == false`).
    g_release_parked_poll.store(true);
    reader.join();
    EXPECT_EQ(read_rc, -1);
    EXPECT_EQ(std::memcmp(sec.data(), g_devs[0].image.data(), 512), 0);

    // Gate is idle: probe moves frame to quarantine (dma_released was false),
    // then late MscDetachDevice(tok, true) frees only tok's frame.
    msc::MscTestProbeOnce();
    EXPECT_EQ(FramesInUse(), 2u * kAreaFrames);
    (void)msc::MscDetachDevice(tok, /*dma_released=*/true);
    EXPECT_EQ(FramesInUse(), 1u * kAreaFrames);
    EXPECT_TRUE(g_disks[1].active);

    EXPECT_TRUE(msc::MscDetachDevice(tok2, /*dma_released=*/true));
    EXPECT_EQ(FramesInUse(), 0u);
    EXPECT_EQ(g_bad_frees, 0u);
}

// L15 r3 (#93 B2): RetireDeadLocked with a timed-out drain MUST NOT free the
// staging frame if the in-flight worker subsequently times out and wedges the
// session; frame stays quarantined until MscDetachDevice(tok, true) confirms
// the controller dropped the slot.
void TestRetireDeadTimedOutDrainQuarantinesLateWedgedTransfer()
{
    ResetAll();
    const u64 tok = duetos::drivers::usb::xhci::XhciMakeDeviceToken(0, 12);
    g_devs.push_back(MakeStick(tok, 1, 64, 0xA5));
    BindScan();
    EXPECT_EQ(g_disks.size(), size_t(1));
    const duetos::drivers::storage::BlockDesc desc = g_disks[0].desc;
    EXPECT_EQ(FramesInUse(), 1u * kAreaFrames);

    g_park_data_in.store(true);
    std::vector<u8> sec(512u, 0);
    i32 read_rc = 0;
    std::thread reader([&] { read_rc = desc.ops->read(desc.cookie, 0, 1, sec.data()); });
    while (!g_in_parked_poll.load())
        std::this_thread::sleep_for(std::chrono::milliseconds(1));

    // Token vanishes (without detach_pending) while the worker is still inside
    // b.gate; RetireDeadLocked times out draining the gate and must NOT read
    // b.session or mark dma_released=true.
    {
        std::lock_guard<std::mutex> lk(g_dev_mu);
        g_devs[0].alive = false;
        g_devs[0].detach_pending = false;
        g_devs[0].timeout_next_bulk_in = true;
        g_devs[0].recover_ok = false;
    }
    msc::MscTestProbeOnce();
    EXPECT_FALSE(g_disks[0].active);
    EXPECT_EQ(FramesInUse(), 1u * kAreaFrames);

    // Unblock worker: transfer times out with recover_ok=false -> wedges session.
    g_park_data_in.store(false);
    g_release_parked_poll.store(true);
    reader.join();
    EXPECT_EQ(read_rc, -1);

    // Probe reaps idle gate into quarantine (still NOT freed because controller
    // may own the wedged TD).
    msc::MscTestProbeOnce();
    EXPECT_EQ(FramesInUse(), 1u * kAreaFrames);

    // Disable Slot completes -> MscDetachDevice(tok, true) reclaims the frame.
    (void)msc::MscDetachDevice(tok, /*dma_released=*/true);
    EXPECT_EQ(FramesInUse(), 0u);
    EXPECT_EQ(g_bad_frees, 0u);
}

// L15 r3 (#93 I2): After media-change retirement, a temporarily empty card
// reader (NOT READY / MEDIUM NOT PRESENT) must NOT be permanently added to
// g_rejected; once replacement media is inserted, later probes bind it on the
// same USB device token.
void TestEmptyCardReaderRetriesAfterMediaChange()
{
    ResetAll();
    const u64 tok = duetos::drivers::usb::xhci::XhciMakeDeviceToken(0, 13);
    g_devs.push_back(MakeStick(tok, 1, 64, 0x5A));
    BindScan();
    EXPECT_EQ(g_disks.size(), size_t(1));
    EXPECT_EQ(g_disks[0].desc.sector_count, 64u);

    // Eject card: WRITE reports UA 06/28/00, slot is temporarily empty.
    g_devs[0].ua_next_write = true;
    g_devs[0].medium_not_present = true;
    std::vector<u8> wr(512u, u8(0xCC));
    EXPECT_EQ(g_disks[0].desc.ops->write(g_disks[0].desc.cookie, 1, 1, wr.data()), -1);

    // Scan 1 retires old binding; scan 2 probes empty reader (NOT READY /
    // MEDIUM NOT PRESENT) and enters transient backoff instead of g_rejected.
    msc::MscTestProbeOnce();
    EXPECT_FALSE(g_disks[0].active);
    EXPECT_EQ(FramesInUse(), 0u);
    msc::MscTestProbeOnce();
    EXPECT_EQ(g_disks.size(), size_t(1));
    EXPECT_EQ(FramesInUse(), 0u);

    // Insert a 96-sector replacement card on the SAME USB device token.
    g_devs[0].medium_not_present = false;
    g_devs[0].block_count = 96;
    g_devs[0].image.assign(96u * 512u, u8(0x3C));

    for (u32 s = 0; s < 6u && g_disks.size() < 2u; ++s)
        msc::MscTestProbeOnce();
    EXPECT_EQ(g_disks.size(), size_t(2));
    if (g_disks.size() >= 2u)
    {
        EXPECT_TRUE(g_disks[1].active);
        EXPECT_EQ(g_disks[1].desc.sector_count, 96u);
        std::vector<u8> rd(512u, 0);
        EXPECT_EQ(duetos::drivers::storage::BlockDeviceRead(g_disks[1].handle, 0, 1, rd.data()), 0);
        EXPECT_EQ(std::memcmp(rd.data(), g_devs[0].image.data(), 512), 0);
    }
    EXPECT_TRUE(msc::MscDetachDevice(tok, /*dma_released=*/true));
    EXPECT_EQ(FramesInUse(), 0u);
    EXPECT_EQ(g_bad_frees, 0u);
}

// L15 r3 (#93 B2 / Codex I2): Quarantine-table overflow (>8 quarantined frames)
// keeps overflow frames tracked in non-reusable bindings until MscDetachDevice
// frees them instead of silently dropping ownership.
void TestQuarantineOverflowRetainsOwnershipUntilDetach()
{
    ResetAll();
    std::vector<u64> tokens;
    // Quarantine 9 wedged sticks (> kMaxQuarantinedFrames == 8): the 9th
    // overflows g_quarantined and stays tracked on its binding until detach.
    for (u32 i = 0; i < 9u; ++i)
    {
        const u64 tok = duetos::drivers::usb::xhci::XhciMakeDeviceToken(i % 4u, 100u + i);
        g_devs.clear();
        g_devs.push_back(MakeStick(tok, static_cast<u8>((i % 4u) + 1u), 32, static_cast<u8>(0x10u + i)));
        BindScan();
        EXPECT_EQ(g_disks.size(), size_t(i + 1u));
        const u32 h = g_disks.back().handle;
        g_devs[0].timeout_next_bulk_in = true;
        g_devs[0].recover_ok = false;
        std::vector<u8> sec(512u);
        EXPECT_EQ(duetos::drivers::storage::BlockDeviceRead(h, 0, 1, sec.data()), -1);
        g_devs[0].alive = false;
        g_devs[0].detach_pending = false;
        msc::MscTestProbeOnce();
        tokens.push_back(tok);
    }
    EXPECT_EQ(FramesInUse(), 9u * kAreaFrames);

    // Detach every token (including the 9th overflow token): all 9 frames freed!
    for (u64 tok : tokens)
        (void)msc::MscDetachDevice(tok, /*dma_released=*/true);
    EXPECT_EQ(FramesInUse(), 0u);
    EXPECT_EQ(g_bad_frees, 0u);
}

// Early unplug wedges the session before XhciPortDetach runs: worker retires and
// quarantines the frame under `tok`; late MscDetachDevice(tok, true) frees it.
void TestEarlyRetirementQuarantinesThenLateDetachFrees()
{
    ResetAll();
    const u64 tok = duetos::drivers::usb::xhci::XhciMakeDeviceToken(0, 3);
    g_devs.push_back(MakeStick(tok, 1, 64, 0x33));
    BindScan();
    EXPECT_EQ(FramesInUse(), 1u * kAreaFrames);
    const u32 h = g_disks[0].handle;

    // Timeout during read with unreclaimable endpoint wedges the session.
    g_devs[0].timeout_next_bulk_in = true;
    g_devs[0].recover_ok = false;
    std::vector<u8> sec(512u);
    EXPECT_EQ(duetos::drivers::storage::BlockDeviceRead(h, 0, 1, sec.data()), -1);

    // Worker retires dead wedged binding, keeping frame quarantined while slot live.
    g_devs[0].alive = false;
    g_devs[0].detach_pending = true;
    msc::MscTestProbeOnce();
    EXPECT_FALSE(g_disks[0].active);
    EXPECT_EQ(FramesInUse(), 1u * kAreaFrames);

    // Disable Slot finally completes -> MscDetachDevice(tok, true) reclaims frame!
    (void)msc::MscDetachDevice(tok, /*dma_released=*/true);
    EXPECT_EQ(FramesInUse(), 0u);
    EXPECT_EQ(g_bad_frees, 0u);
}

// IMPORTANT #1: Stuck detach_pending defers up to 15 scans then force-retires.
void TestBoundedDetachPendingFallback()
{
    ResetAll();
    const u64 tok = duetos::drivers::usb::xhci::XhciMakeDeviceToken(0, 4);
    g_devs.push_back(MakeStick(tok, 1, 64, 0x44));
    BindScan();
    EXPECT_TRUE(g_disks[0].active);

    // Device marked gone by health poll, hotplug poller never runs.
    g_devs[0].alive = false;
    g_devs[0].detach_pending = true;
    for (u32 s = 0; s < 15u; ++s)
    {
        msc::MscTestProbeOnce();
        EXPECT_TRUE(g_disks[0].active);
    }
    // Scan 16 exceeds kMaxDetachPendingScans (15): force-retired!
    msc::MscTestProbeOnce();
    EXPECT_FALSE(g_disks[0].active);
    // Late MscDetachDevice still reclaims the quarantined frame cleanly.
    (void)msc::MscDetachDevice(tok, /*dma_released=*/true);
    EXPECT_EQ(FramesInUse(), 0u);
    EXPECT_EQ(g_bad_frees, 0u);
}

// BLOCKING #8: Non-AC64 controller rejects a >4 GiB staging frame cleanly.
void TestNonAc64RejectsAbove4GiBStagingFrame()
{
    ResetAll();
    const u64 tok = duetos::drivers::usb::xhci::XhciMakeDeviceToken(0, 5);
    FakeMscDevice d = MakeStick(tok, 1, 64, 0x55);
    d.ac64 = false;
    g_devs.push_back(d);
    g_alloc_above_4g = true;
    BindScan();
    EXPECT_TRUE(g_disks.empty());
    EXPECT_EQ(FramesInUse(), 0u); // rejected frame was freed immediately!
    EXPECT_EQ(g_bad_frees, 0u);
}

// Too little memory for a full staging area: the stick still works, with more
// transfers per command.
void TestBindsWithAPartialStagingArea()
{
    ResetAll();
    for (u32 i = 0; i < kPoolFrames - 3u; ++i)
        g_used[i] = true;
    const u64 tok = duetos::drivers::usb::xhci::XhciMakeDeviceToken(0, 8);
    g_devs.push_back(MakeStick(tok, 1, 256, 0x47));
    BindScan();
    EXPECT_EQ(g_disks.size(), size_t(1));
    EXPECT_EQ(FramesInUse(), kPoolFrames);
    g_devs[0].data_submits = 0;
    std::vector<u8> rd(128u * 512u, 0);
    EXPECT_EQ(duetos::drivers::storage::BlockDeviceRead(g_disks[0].handle, 0, 128, rd.data()), 0);
    EXPECT_EQ(std::memcmp(rd.data(), g_devs[0].image.data(), rd.size()), 0);
    EXPECT_EQ(g_devs[0].data_submits, 6u); // 5 x 3 pages + 1
    EXPECT_TRUE(msc::MscDetachDevice(tok, /*dma_released=*/true));
    EXPECT_EQ(FramesInUse(), kPoolFrames - 3u);
    EXPECT_EQ(g_bad_frees, 0u);
}

// BLOCKING #4 + IMPORTANT #1: Medium-change UA fails WRITE(10) with 0 replay
// CBWs, retires without permanently rejecting the device token, and re-identifies
// the new medium on subsequent scans with updated capacity.
void TestMediaChangeRetiresAndReidentifies()
{
    ResetAll();
    const u64 tok = duetos::drivers::usb::xhci::XhciMakeDeviceToken(0, 6);
    g_devs.push_back(MakeStick(tok, 1, 64, 0x66));
    BindScan();
    EXPECT_EQ(g_disks.size(), size_t(1));
    EXPECT_EQ(g_disks[0].desc.sector_count, 64u);

    // Swap medium to 128 blocks; next WRITE reports UA 06/28/00.
    g_devs[0].block_count = 128;
    g_devs[0].image.assign(128u * 512u, u8(0x99));
    g_devs[0].ua_next_write = true;
    const u32 cbws_before = g_devs[0].cbw_count;
    std::vector<u8> wr(512u, u8(0xAA));
    EXPECT_EQ(g_disks[0].desc.ops->write(g_disks[0].desc.cookie, 1, 1, wr.data()), -1);
    EXPECT_EQ(g_devs[0].cbw_count - cbws_before, 2u); // WRITE + REQUEST SENSE only
    EXPECT_EQ(g_devs[0].image[512u], u8(0x99));       // swapped medium untouched

    // Worker scan 1: retires old binding (frees frame) and sees token as pending;
    // scan 2: re-identifies the swapped medium with 128 blocks!
    msc::MscTestProbeOnce();
    EXPECT_FALSE(g_disks[0].active);
    EXPECT_EQ(FramesInUse(), 0u);
    msc::MscTestProbeOnce();
    EXPECT_EQ(g_disks.size(), size_t(2));
    EXPECT_TRUE(g_disks[1].active);
    EXPECT_EQ(g_disks[1].desc.sector_count, 128u);
    EXPECT_EQ(FramesInUse(), 1u * kAreaFrames);

    EXPECT_TRUE(msc::MscDetachDevice(tok, /*dma_released=*/true));
    EXPECT_EQ(FramesInUse(), 0u);
    EXPECT_EQ(g_bad_frees, 0u);
}

// IMPORTANT #2: Two controllers sharing slot_id == 1 bind independently via tokens.
void TestMultiControllerOverlappingSlotIds()
{
    ResetAll();
    const u64 tok0 = duetos::drivers::usb::xhci::XhciMakeDeviceToken(0, 10);
    const u64 tok1 = duetos::drivers::usb::xhci::XhciMakeDeviceToken(1, 20);
    g_devs.push_back(MakeStick(tok0, /*slot_id=*/1, 32, 0x10));
    g_devs.push_back(MakeStick(tok1, /*slot_id=*/1, 48, 0x80));
    BindScan();
    EXPECT_EQ(g_disks.size(), size_t(2));
    EXPECT_EQ(FramesInUse(), 2u * kAreaFrames);

    std::vector<u8> s0(512u), s1(512u);
    EXPECT_EQ(duetos::drivers::storage::BlockDeviceRead(g_disks[0].handle, 0, 1, s0.data()), 0);
    EXPECT_EQ(duetos::drivers::storage::BlockDeviceRead(g_disks[1].handle, 0, 1, s1.data()), 0);
    EXPECT_EQ(std::memcmp(s0.data(), g_devs[0].image.data(), 512), 0);
    EXPECT_EQ(std::memcmp(s1.data(), g_devs[1].image.data(), 512), 0);

    // Detaching tok0 leaves tok1 bound and readable!
    EXPECT_TRUE(msc::MscDetachDevice(tok0, /*dma_released=*/true));
    EXPECT_FALSE(g_disks[0].active);
    EXPECT_TRUE(g_disks[1].active);
    EXPECT_EQ(FramesInUse(), 1u * kAreaFrames);
    EXPECT_EQ(duetos::drivers::storage::BlockDeviceRead(g_disks[1].handle, 0, 1, s1.data()), 0);
    EXPECT_EQ(std::memcmp(s1.data(), g_devs[1].image.data(), 512), 0);

    EXPECT_TRUE(msc::MscDetachDevice(tok1, /*dma_released=*/true));
    EXPECT_EQ(FramesInUse(), 0u);
    EXPECT_EQ(g_bad_frees, 0u);
}

} // namespace

int main()
{
    TestCleanBindAndDetachFreesFrame();
    TestLargeTransferRingsOneDoorbell();
    TestBindsWithAPartialStagingArea();
    TestTimedOutDetachKeepsStagingFrameValidUntilWorkerExits();
    TestRetireDeadTimedOutDrainQuarantinesLateWedgedTransfer();
    TestEmptyCardReaderRetriesAfterMediaChange();
    TestQuarantineOverflowRetainsOwnershipUntilDetach();
    TestEarlyRetirementQuarantinesThenLateDetachFrees();
    TestBoundedDetachPendingFallback();
    TestNonAc64RejectsAbove4GiBStagingFrame();
    TestMediaChangeRetiresAndReidentifies();
    TestMultiControllerOverlappingSlotIds();
    return duetos_host_test::finish_main("usb_msc_lifecycle");
}
