/*
 * DuetOS — virtio-gpu driver (host-emulated GPU): implementation.
 *
 * Companion to virtio_gpu.h — see there for the controller
 * record and the framebuffer surface contract.
 *
 * WHAT
 *   Drives the virtio-gpu PCI device QEMU exposes when run with
 *   `-vga virtio`. Provides a real 2D framebuffer the
 *   compositor renders into and a working flush path
 *   (`TRANSFER_TO_HOST_2D` + `RESOURCE_FLUSH`).
 *
 * HOW
 *   Two virtqueues: control (commands) and cursor. Each command
 *   is built into a guest buffer, descriptored into the queue,
 *   and the device is kicked via the doorbell. We poll the
 *   used-ring for completions — interrupt routing is a future
 *   slice.
 *
 *   Resource lifecycle: at init we create one 2D resource
 *   sized to the boot-elected framebuffer dimensions, attach
 *   guest backing, and use it as the scanout target. Every
 *   compositor flush is a transfer + flush pair on that
 *   resource.
 */

#include "drivers/gpu/virtio_gpu.h"

#include "arch/x86_64/serial.h"
#include "log/klog.h"
#include "drivers/gpu/gpu_resources.h"
#include "drivers/pci/pci.h"
#include "drivers/video/framebuffer.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "mm/paging.h"

namespace duetos::drivers::gpu
{

namespace
{

// virtio-pci capability (virtio 1.0 §4.1.4):
//   cap + 0  : standard PCI cap header (id=0x09, next)
//   cap + 2  : cap_len (at least 16)
//   cap + 3  : cfg_type (1=common, 2=notify, 3=isr, 4=device, 5=access)
//   cap + 4  : bar (0..5)
//   cap + 5  : id (allows multiple caps of same type)
//   cap + 6  : padding
//   cap + 8  : offset (u32 LE) — byte offset into the BAR
//   cap + 12 : length (u32 LE) — bytes
// For cfg_type == 2 (notify), a trailing u32 at cap + 16 carries
// `notify_off_multiplier`.
constexpr u8 kVirtioCapId = 0x09;
constexpr u8 kVirtioCfgCommon = 1;
constexpr u8 kVirtioCfgNotify = 2;
constexpr u8 kVirtioCfgIsr = 3;
constexpr u8 kVirtioCfgDevice = 4;

// Common config register offsets (virtio 1.0 §4.1.4.3).
constexpr u64 kCcDeviceFeatureSelect = 0x00;
constexpr u64 kCcDeviceFeature = 0x04;
constexpr u64 kCcDeviceStatus = 0x14;
constexpr u64 kCcNumQueues = 0x12;

// Device status bits (virtio 1.0 §2.1).
[[maybe_unused]] constexpr u8 kStatusAck = 0x01;
[[maybe_unused]] constexpr u8 kStatusDriver = 0x02;
[[maybe_unused]] constexpr u8 kStatusDriverOk = 0x04;
[[maybe_unused]] constexpr u8 kStatusFeaturesOk = 0x08;

constinit VirtioGpuLayout g_last = {};
constinit u32 g_notify_length = 0;

u8 CapRead8(pci::DeviceAddress a, u8 off)
{
    return pci::PciConfigRead8(a, off);
}
u16 CapRead16(pci::DeviceAddress a, u8 off)
{
    return pci::PciConfigRead16(a, off);
}
u32 CapRead32(pci::DeviceAddress a, u8 off)
{
    return pci::PciConfigRead32(a, off);
}

volatile u8* MapCapRegion(pci::DeviceAddress a, u8 bir, u32 offset, u32 length, u64* out_phys)
{
    const pci::Bar bar = pci::PciReadBar(a, bir);
    if (bar.size == 0 || bar.is_io || length == 0 || static_cast<u64>(offset) > bar.size ||
        static_cast<u64>(length) > bar.size - static_cast<u64>(offset))
        return nullptr;
    const u64 region_phys = bar.address + offset;
    *out_phys = region_phys;
    // Page-align the map so MapMmio's alignment-granular bounds
    // are respected; return a pointer into the leading-padded
    // region.
    constexpr u64 kPageMask = 0xFFFu;
    const u64 base_phys = region_phys & ~kPageMask;
    const u64 leading = region_phys - base_phys;
    const u64 bytes = (leading + length + kPageMask) & ~kPageMask;
    void* virt = mm::MapMmio(base_phys, bytes);
    if (virt == nullptr)
        return nullptr;
    return static_cast<volatile u8*>(virt) + leading;
}

} // namespace

VirtioGpuLayout VirtioGpuProbe(u8 bus, u8 device, u8 function)
{
    VirtioGpuLayout L = {};
    pci::DeviceAddress addr = {};
    addr.bus = bus;
    addr.device = device;
    addr.function = function;

    // Capabilities list present bit.
    const u16 status = CapRead16(addr, 0x06);
    if ((status & (1U << 4)) == 0)
        return L;
    u8 cursor = CapRead8(addr, 0x34) & 0xFC;
    for (int hops = 0; hops < 48 && cursor != 0; ++hops)
    {
        const u8 id = CapRead8(addr, cursor);
        const u8 next = CapRead8(addr, static_cast<u8>(cursor + 1)) & 0xFC;
        if (id == kVirtioCapId)
        {
            const u8 cap_len = CapRead8(addr, static_cast<u8>(cursor + 2));
            const u8 cfg_type = CapRead8(addr, static_cast<u8>(cursor + 3));
            const u8 bir = CapRead8(addr, static_cast<u8>(cursor + 4));
            const u32 offset = CapRead32(addr, static_cast<u8>(cursor + 8));
            const u32 length = CapRead32(addr, static_cast<u8>(cursor + 12));
            // Only the common / notify / ISR / device caps describe a BAR
            // window. cfg_type 5 (PCI configuration access) is driven
            // through config space and its bar/offset/length are zero on
            // QEMU, so mapping it only logged a spurious "map failed";
            // unknown types are ignored the same way.
            const bool has_bar_window = cfg_type >= kVirtioCfgCommon && cfg_type <= kVirtioCfgDevice;
            u64 phys = 0;
            volatile u8* mapped = has_bar_window ? MapCapRegion(addr, bir, offset, length, &phys) : nullptr;
            if (has_bar_window && mapped == nullptr)
            {
                arch::SerialWrite("[virtio-gpu] cap cfg_type=");
                arch::SerialWriteHex(cfg_type);
                arch::SerialWrite(" map failed (bar ");
                arch::SerialWriteHex(bir);
                arch::SerialWrite(")\n");
            }
            else if (mapped != nullptr)
            {
                switch (cfg_type)
                {
                case kVirtioCfgCommon:
                    L.common_cfg = mapped;
                    L.common_cfg_phys = phys;
                    break;
                case kVirtioCfgNotify:
                    if (length >= sizeof(u16))
                    {
                        L.notify = mapped;
                        L.notify_phys = phys;
                        g_notify_length = length;
                        if (cap_len >= 20)
                        {
                            L.notify_off_multiplier = CapRead32(addr, static_cast<u8>(cursor + 16));
                        }
                    }
                    break;
                case kVirtioCfgIsr:
                    L.isr = mapped;
                    L.isr_phys = phys;
                    break;
                case kVirtioCfgDevice:
                    L.device_cfg = mapped;
                    L.device_cfg_phys = phys;
                    break;
                default:
                    break; // ignore pci-access + unknown
                }
            }
        }
        if (next == cursor)
            break;
        cursor = next;
    }

    if (L.common_cfg != nullptr)
    {
        // Reset: write 0 to device_status, read back until 0 to
        // confirm the controller saw it. virtio 1.0 §3.1.1.
        *reinterpret_cast<volatile u8*>(L.common_cfg + kCcDeviceStatus) = 0;
        for (u32 i = 0; i < 1000; ++i)
        {
            if (*reinterpret_cast<volatile u8*>(L.common_cfg + kCcDeviceStatus) == 0)
                break;
            asm volatile("pause" ::: "memory");
        }
        L.device_status_after_reset = *reinterpret_cast<volatile u8*>(L.common_cfg + kCcDeviceStatus);
        L.num_queues = *reinterpret_cast<volatile u16*>(L.common_cfg + kCcNumQueues);
        // Snapshot low-32 of device features.
        *reinterpret_cast<volatile u32*>(L.common_cfg + kCcDeviceFeatureSelect) = 0;
        L.device_features_lo = *reinterpret_cast<volatile u32*>(L.common_cfg + kCcDeviceFeature);
        L.present = true;

        arch::SerialWrite("[virtio-gpu] common_cfg phys=");
        arch::SerialWriteHex(L.common_cfg_phys);
        arch::SerialWrite(" num_queues=");
        arch::SerialWriteHex(L.num_queues);
        arch::SerialWrite(" device_features_lo=");
        arch::SerialWriteHex(L.device_features_lo);
        arch::SerialWrite(" status_after_reset=");
        arch::SerialWriteHex(L.device_status_after_reset);
        arch::SerialWrite("\n");
    }
    else
    {
        arch::SerialWrite("[virtio-gpu] common_cfg capability not found — probe aborted\n");
    }

    g_last = L;
    return L;
}

VirtioGpuLayout VirtioGpuLastLayout()
{
    return g_last;
}

// ======================================================================
// virtio-gpu v1 — split virtqueue + GET_DISPLAY_INFO
// ======================================================================

namespace
{

// Split-virtqueue descriptor (virtio 1.0 §2.6.5). 16 bytes.
struct VirtqDesc
{
    u64 addr;
    u32 len;
    u16 flags;
    u16 next;
};

constexpr u16 kDescNext = 0x1;
constexpr u16 kDescWrite = 0x2;

// Available ring (virtio 1.0 §2.6.6). Variable-length ring[] follows.
struct VirtqAvailHdr
{
    u16 flags;
    u16 idx;
    // u16 ring[queue_size] follows here.
};

// Used-ring element (virtio 1.0 §2.6.8).
struct VirtqUsedElem
{
    u32 id;
    u32 len;
};

// Used ring header (variable-length ring[] follows).
struct VirtqUsedHdr
{
    u16 flags;
    u16 idx;
    // VirtqUsedElem ring[queue_size] follows here.
};

// Chosen queue size. Needs to be a power of 2 and <= the device's
// advertised queue_size. 32 is well under every sane device cap
// (QEMU's virtio-gpu exposes 256) and keeps per-queue memory tiny.
constexpr u16 kQueueSize = 32;

// VIRTIO_F_VERSION_1 is feature bit 32: bit 0 of feature page 1.
constexpr u32 kFeatureHiVersion1 = 1u << 0;

// Controlq size to program for a device advertising `dev_qsize`: the
// largest power of two <= min(dev_qsize, kQueueSize), or 0 when that is
// below 2 (every command is a desc 0 -> desc 1 chain).
constexpr u16 ChooseControlqSize(u16 dev_qsize)
{
    u16 size = kQueueSize;
    while (size > dev_qsize)
        size = static_cast<u16>(size >> 1);
    return size >= 2 ? size : 0;
}
static_assert(ChooseControlqSize(0) == 0 && ChooseControlqSize(1) == 0 && ChooseControlqSize(2) == 2);
static_assert(ChooseControlqSize(24) == 16 && ChooseControlqSize(256) == kQueueSize);

// common_cfg offsets (virtio 1.0 §4.1.4.3) — any we didn't need in
// the probe.
constexpr u64 kCcDriverFeatureSelect = 0x08;
constexpr u64 kCcDriverFeature = 0x0C;
constexpr u64 kCcQueueSelect = 0x16;
constexpr u64 kCcQueueSize = 0x18;
constexpr u64 kCcQueueEnable = 0x1C;
constexpr u64 kCcQueueNotifyOff = 0x1E;
constexpr u64 kCcQueueDesc = 0x20;
constexpr u64 kCcQueueDriver = 0x28;
constexpr u64 kCcQueueDevice = 0x30;

// device_status bits.
constexpr u8 kStsAck = 0x01;
constexpr u8 kStsDriver = 0x02;
constexpr u8 kStsDriverOk = 0x04;
constexpr u8 kStsFeaturesOk = 0x08;
constexpr u8 kStsFailed = 0x80;

// virtio-gpu control commands (virtio 1.0 §5.7.6.7).
constexpr u32 kCmdGetDisplayInfo = 0x0100;

// virtio-gpu response types.
constexpr u32 kRespOkDisplayInfo = 0x1101;

// Control header (virtio 1.0 §5.7.6.8). 24 bytes.
struct GpuCtrlHdr
{
    u32 type;
    u32 flags;
    u64 fence_id;
    u32 ctx_id;
    u8 ring_idx;
    u8 padding[3];
};

// Response to GET_DISPLAY_INFO (virtio 1.0 §5.7.6.4).
struct GpuRespDisplayInfo
{
    GpuCtrlHdr hdr;
    struct
    {
        u32 x;
        u32 y;
        u32 width;
        u32 height;
        u32 enabled;
        u32 flags;
    } pmodes[kVirtioGpuMaxScanouts];
};

struct ControlQ
{
    bool up;
    // A timed-out or malformed completion leaves the device-owned
    // descriptor chain and response page live. Do not recycle the
    // queue until a reset path exists; callers fall back to the CPU
    // framebuffer instead.
    bool faulted;
    u16 queue_size;
    u16 last_used_idx; // last `used->idx` we consumed
    u16 next_avail;    // our own increment, written into avail->idx

    ::duetos::mm::PhysAddr desc_phys;
    ::duetos::mm::PhysAddr avail_phys;
    ::duetos::mm::PhysAddr used_phys;
    ::duetos::mm::PhysAddr req_phys;
    ::duetos::mm::PhysAddr resp_phys;

    volatile VirtqDesc* desc;
    volatile VirtqAvailHdr* avail_hdr;
    volatile u16* avail_ring;
    volatile VirtqUsedHdr* used_hdr;
    volatile VirtqUsedElem* used_ring;
    volatile u8* notify_reg;

    // Shared request/response pages. One command is in flight at a
    // time (we poll), so a single page pair suffices.
    u8* req_buf;
    u8* resp_buf;
};

constinit ControlQ g_cq = {};
constinit VirtioDisplayInfo g_last_display = {};

#if defined(DUETOS_HOST_TEST)
constinit VirtioGpuTestResponder g_test_responder = nullptr;
alignas(4) constinit u16 g_test_notify_sink = 0;
#endif

u8 ReadStatus()
{
    return *reinterpret_cast<volatile u8*>(g_last.common_cfg + kCcDeviceStatus);
}

void WriteStatus(u8 v)
{
    *reinterpret_cast<volatile u8*>(g_last.common_cfg + kCcDeviceStatus) = v;
}

void Write16(u64 off, u16 v)
{
    *reinterpret_cast<volatile u16*>(g_last.common_cfg + off) = v;
}

u16 Read16(u64 off)
{
    return *reinterpret_cast<volatile u16*>(g_last.common_cfg + off);
}

void Write32(u64 off, u32 v)
{
    *reinterpret_cast<volatile u32*>(g_last.common_cfg + off) = v;
}

void Write64(u64 off, u64 v)
{
    // common_cfg alignment is 4 bytes (virtio 1.0 §4.1.3), so split
    // 64-bit writes into two 32-bit stores, low half first.
    *reinterpret_cast<volatile u32*>(g_last.common_cfg + off) = static_cast<u32>(v);
    *reinterpret_cast<volatile u32*>(g_last.common_cfg + off + 4) = static_cast<u32>(v >> 32);
}

bool AllocOnePage(::duetos::mm::PhysAddr* phys_out, void** virt_out)
{
    auto f_r = ::duetos::mm::AllocateFrame();
    if (!f_r)
        return false;
    const ::duetos::mm::PhysAddr f = f_r.value();
    void* v = ::duetos::mm::PhysToVirt(f);
    // Zero the page — descriptor tables and buffers must start at a
    // known state so stale bits don't look like valid entries.
    u8* bytes = static_cast<u8*>(v);
    for (u64 i = 0; i < 4096; ++i)
        bytes[i] = 0;
    *phys_out = f;
    *virt_out = v;
    return true;
}

bool AllocateQueueRings(ControlQ& q)
{
    // Each ring fits comfortably in one 4 KiB page at queue_size=32:
    //   desc: 32 * 16 = 512 B
    //   avail: 4 + 32*2 = 68 B
    //   used:  4 + 32*8 = 260 B
    void* desc_v = nullptr;
    void* avail_v = nullptr;
    void* used_v = nullptr;
    void* req_v = nullptr;
    void* resp_v = nullptr;
    bool desc_allocated = false;
    bool avail_allocated = false;
    bool used_allocated = false;
    bool req_allocated = false;
    bool resp_allocated = false;
    if (!AllocOnePage(&q.desc_phys, &desc_v))
        goto fail;
    desc_allocated = true;
    if (!AllocOnePage(&q.avail_phys, &avail_v))
        goto fail;
    avail_allocated = true;
    if (!AllocOnePage(&q.used_phys, &used_v))
        goto fail;
    used_allocated = true;
    if (!AllocOnePage(&q.req_phys, &req_v))
        goto fail;
    req_allocated = true;
    if (!AllocOnePage(&q.resp_phys, &resp_v))
        goto fail;
    resp_allocated = true;
    q.desc = static_cast<volatile VirtqDesc*>(desc_v);
    q.avail_hdr = static_cast<volatile VirtqAvailHdr*>(avail_v);
    q.avail_ring = reinterpret_cast<volatile u16*>(static_cast<u8*>(avail_v) + sizeof(VirtqAvailHdr));
    q.used_hdr = static_cast<volatile VirtqUsedHdr*>(used_v);
    q.used_ring = reinterpret_cast<volatile VirtqUsedElem*>(static_cast<u8*>(used_v) + sizeof(VirtqUsedHdr));
    q.req_buf = static_cast<u8*>(req_v);
    q.resp_buf = static_cast<u8*>(resp_v);
    q.queue_size = kQueueSize;
    return true;

fail:
    // Nothing has been published to the device before all five pages
    // are allocated, so every successful allocation is still ours to
    // return immediately.
    if (resp_allocated)
        ::duetos::mm::FreeFrame(q.resp_phys);
    if (req_allocated)
        ::duetos::mm::FreeFrame(q.req_phys);
    if (used_allocated)
        ::duetos::mm::FreeFrame(q.used_phys);
    if (avail_allocated)
        ::duetos::mm::FreeFrame(q.avail_phys);
    if (desc_allocated)
        ::duetos::mm::FreeFrame(q.desc_phys);
    q = {};
    return false;
}

} // namespace

bool VirtioGpuBringUp()
{
    if (g_cq.faulted)
    {
        arch::SerialWrite("[virtio-gpu] bring-up: controlq faulted; CPU fallback remains active\n");
        return false;
    }
    if (g_cq.up)
        return true;
    if (!g_last.present || g_last.common_cfg == nullptr || g_last.notify == nullptr)
    {
        // The probe walks the PCI capability list to find the
        // common_cfg + notify BAR regions; if either is null here
        // the probe was never run or it failed silently. Routing
        // through klog gives the panic dump a record of why no
        // virtio-gpu framebuffer ever came online.
        KLOG_ERROR("drivers/gpu/virtio_gpu",
                   "bring-up failed: missing common_cfg or notify region — run VirtioGpuProbe first");
        return false;
    }

    // Spec step 2 + 3: ACK → DRIVER. Status was zero after reset in
    // VirtioGpuProbe, so start fresh.
    WriteStatus(kStsAck);
    WriteStatus(kStsAck | kStsDriver);

    // Spec step 4: feature negotiation. This is a modern (virtio 1.x)
    // PCI transport, so VIRTIO_F_VERSION_1 (bit 32, feature page 1 bit
    // 0) is mandatory: the driver MUST accept it when offered (virtio
    // 1.1 §6.1) and a device that does not offer it is a legacy-only
    // device this driver does not speak. No device-specific feature is
    // needed — the 2D cycle (GET_DISPLAY_INFO, CREATE_2D, ATTACH,
    // SET_SCANOUT, TRANSFER, FLUSH) has no feature dependencies — so
    // VIRGL / EDID / RESOURCE_UUID in page 0 are left unaccepted.
    Write32(kCcDeviceFeatureSelect, 1);
    const u32 feat_hi = *reinterpret_cast<volatile u32*>(g_last.common_cfg + kCcDeviceFeature);
    if ((feat_hi & kFeatureHiVersion1) == 0)
    {
        arch::SerialWrite("[virtio-gpu] bring-up: device does not offer VIRTIO_F_VERSION_1 (legacy-only) — FAILED\n");
        WriteStatus(kStsFailed);
        return false;
    }
    Write32(kCcDriverFeatureSelect, 0);
    Write32(kCcDriverFeature, 0);
    Write32(kCcDriverFeatureSelect, 1);
    Write32(kCcDriverFeature, kFeatureHiVersion1);

    // Spec step 5: FEATURES_OK. Spec step 6: read back and confirm.
    WriteStatus(kStsAck | kStsDriver | kStsFeaturesOk);
    if ((ReadStatus() & kStsFeaturesOk) == 0)
    {
        arch::SerialWrite("[virtio-gpu] bring-up: device rejected VERSION_1-only feature set — FAILED\n");
        WriteStatus(kStsFailed);
        return false;
    }

    // Spec step 7: queue setup. We only need controlq (queue 0).
    // SubmitControlq chains descriptors 0 -> 1 for every command, so a
    // ring smaller than 2 cannot carry one request; split-ring sizes
    // must be powers of two (virtio 1.0 §2.4), so take the largest power
    // of two that fits both the device's cap and kQueueSize.
    Write16(kCcQueueSelect, 0);
    const u16 dev_qsize = Read16(kCcQueueSize);
    const u16 chosen_qsize = ChooseControlqSize(dev_qsize);
    if (chosen_qsize == 0)
    {
        arch::SerialWrite("[virtio-gpu] bring-up: controlq size=");
        arch::SerialWriteHex(dev_qsize);
        arch::SerialWrite(" cannot hold a 2-descriptor command — FAILED\n");
        WriteStatus(kStsFailed);
        return false;
    }
    Write16(kCcQueueSize, chosen_qsize);

    // Validate notify offset BEFORE allocating ring frames so a malformed
    // device fails cleanly without leaking the 5 queue pages.
    const u16 qno = Read16(kCcQueueNotifyOff);
    const u64 notify_bytes = static_cast<u64>(qno) * static_cast<u64>(g_last.notify_off_multiplier);
    if (g_notify_length != 0 &&
        (notify_bytes > g_notify_length || sizeof(u16) > static_cast<u64>(g_notify_length) - notify_bytes))
    {
        arch::SerialWrite("[virtio-gpu] bring-up: notify offset exceeds notify cap length — FAILED\n");
        WriteStatus(kStsFailed);
        return false;
    }

    if (!AllocateQueueRings(g_cq))
    {
        arch::SerialWrite("[virtio-gpu] bring-up: ring allocation failed (out of contiguous frames)\n");
        WriteStatus(kStsFailed);
        return false;
    }
    // AllocateQueueRings defaults queue_size to kQueueSize; the ring the
    // device was told about is `chosen_qsize`, and every avail/used slot
    // index must wrap at that size, not at the allocation's capacity.
    g_cq.queue_size = chosen_qsize;

    Write64(kCcQueueDesc, g_cq.desc_phys);
    Write64(kCcQueueDriver, g_cq.avail_phys);
    Write64(kCcQueueDevice, g_cq.used_phys);

    g_cq.notify_reg = g_last.notify + notify_bytes;

    // Enable queue 0 last (spec §3.1.1 step 7).
    Write16(kCcQueueEnable, 1);

    // Spec step 8: DRIVER_OK. Device is now operational.
    WriteStatus(kStsAck | kStsDriver | kStsFeaturesOk | kStsDriverOk);

    g_cq.up = true;
    g_cq.last_used_idx = 0;
    g_cq.next_avail = 0;

    arch::SerialWrite("[virtio-gpu] bring-up OK  queue_size=");
    arch::SerialWriteHex(g_cq.queue_size);
    arch::SerialWrite(" desc_phys=");
    arch::SerialWriteHex(g_cq.desc_phys);
    arch::SerialWrite(" notify_off=");
    arch::SerialWriteHex(qno);
    arch::SerialWrite(" notify_mult=");
    arch::SerialWriteHex(g_last.notify_off_multiplier);
    arch::SerialWrite("\n");
    return true;
}

// Invalidate the cached display info (no memcpy — all fields
// explicit so the kernel freestanding link doesn't need libc).
void ResetLastDisplay()
{
    g_last_display.valid = false;
    g_last_display.active_scanouts = 0;
    for (u32 i = 0; i < kVirtioGpuMaxScanouts; ++i)
    {
        g_last_display.rects[i].x = 0;
        g_last_display.rects[i].y = 0;
        g_last_display.rects[i].width = 0;
        g_last_display.rects[i].height = 0;
        g_last_display.enabled[i] = 0;
        g_last_display.flags[i] = 0;
    }
}

// Generic command submission over controlq. Builds a two-descriptor
// chain (device-read of req, device-write of resp), kicks the
// device, polls the used ring with a bounded spin, returns true on
// a timely completion. `resp_bytes_out` (optional) captures the
// used-ring len field so callers can verify a variable-length
// response shape.
//
// Supports up to one request + one response per call — enough for
// every GPU command whose backing list fits in the req_buf page
// (which is the case for every 2D-cycle command since ATTACH_BACKING
// only needs a handful of mem_entry records for single-chunk
// resources).
bool SubmitControlq(u32 req_len, u32 resp_len, u32* resp_bytes_out)
{
    if (!g_cq.up || g_cq.faulted || g_cq.queue_size == 0 || g_cq.queue_size > kQueueSize)
        return false;
    if (req_len > 4096 || resp_len > 4096)
        return false;

    // Descriptor 0: device-read of request.
    g_cq.desc[0].addr = g_cq.req_phys;
    g_cq.desc[0].len = req_len;
    g_cq.desc[0].flags = kDescNext;
    g_cq.desc[0].next = 1;

    // Descriptor 1: device-write of response.
    g_cq.desc[1].addr = g_cq.resp_phys;
    g_cq.desc[1].len = resp_len;
    g_cq.desc[1].flags = kDescWrite;
    g_cq.desc[1].next = 0;

    const u16 slot = g_cq.next_avail % g_cq.queue_size;
    g_cq.avail_ring[slot] = 0; // head descriptor index
    asm volatile("" ::: "memory");
    g_cq.next_avail = static_cast<u16>(g_cq.next_avail + 1);
    g_cq.avail_hdr->idx = g_cq.next_avail;

    asm volatile("" ::: "memory");
    asm volatile("mfence" ::: "memory");
    *reinterpret_cast<volatile u16*>(g_cq.notify_reg) = 0;

#if defined(DUETOS_HOST_TEST)
    // Fake device: complete the chain synchronously, like a host that
    // services the notify before the first poll.
    if (g_test_responder != nullptr)
    {
        const u32 written = g_test_responder(g_cq.req_buf, req_len, g_cq.resp_buf, resp_len);
        if (written != 0)
        {
            const u16 used_slot_fake = g_cq.last_used_idx % g_cq.queue_size;
            g_cq.used_ring[used_slot_fake].id = 0;
            g_cq.used_ring[used_slot_fake].len = written;
            g_cq.used_hdr->idx = static_cast<u16>(g_cq.last_used_idx + 1);
        }
    }
#endif

    u64 spins = 0;
    while (g_cq.used_hdr->idx == g_cq.last_used_idx)
    {
        asm volatile("pause" ::: "memory");
        if (++spins > 1'000'000)
        {
            arch::SerialWrite("[virtio-gpu] submit: timeout waiting for used ring\n");
            // The device may still own descriptor 0 and either DMA
            // buffer. Poison the queue rather than overwriting those
            // buffers on a later call; the caller stays on CPU paint.
            g_cq.faulted = true;
            g_cq.up = false;
            return false;
        }
    }
    const u16 expected_used_idx = static_cast<u16>(g_cq.last_used_idx + 1);
    if (g_cq.used_hdr->idx != expected_used_idx)
    {
        arch::SerialWrite("[virtio-gpu] submit: used-ring index jumped; controlq faulted\n");
        g_cq.faulted = true;
        g_cq.up = false;
        return false;
    }
    const u16 used_slot = g_cq.last_used_idx % g_cq.queue_size;
    if (g_cq.used_ring[used_slot].id != 0)
    {
        arch::SerialWrite("[virtio-gpu] submit: used-ring returned an unknown descriptor; controlq faulted\n");
        g_cq.faulted = true;
        g_cq.up = false;
        return false;
    }
    const u32 resp_bytes = g_cq.used_ring[used_slot].len;
    if (resp_bytes > resp_len)
    {
        arch::SerialWrite("[virtio-gpu] submit: used length exceeds response buffer; controlq faulted\n");
        g_cq.faulted = true;
        g_cq.up = false;
        return false;
    }
    g_cq.last_used_idx = static_cast<u16>(g_cq.last_used_idx + 1);

    asm volatile("mfence" ::: "memory");

    if (resp_bytes_out != nullptr)
        *resp_bytes_out = resp_bytes;
    return true;
}

// Zero the request + response buffers (no memset on freestanding
// link) up to the given lengths — caller populates req after.
void ClearIoBuffers(u32 req_len, u32 resp_len)
{
    for (u32 i = 0; i < req_len; ++i)
        g_cq.req_buf[i] = 0;
    for (u32 i = 0; i < resp_len; ++i)
        g_cq.resp_buf[i] = 0;
}

void FillCtrlHdr(volatile GpuCtrlHdr* h, u32 type)
{
    h->type = type;
    h->flags = 0;
    h->fence_id = 0;
    h->ctx_id = 0;
    h->ring_idx = 0;
    h->padding[0] = 0;
    h->padding[1] = 0;
    h->padding[2] = 0;
}

const VirtioDisplayInfo& VirtioGpuGetDisplayInfo()
{
    ResetLastDisplay();
    if (!g_cq.up)
    {
        arch::SerialWrite("[virtio-gpu] GET_DISPLAY_INFO: bring-up has not run\n");
        return g_last_display;
    }

    ClearIoBuffers(sizeof(GpuCtrlHdr), sizeof(GpuRespDisplayInfo));
    FillCtrlHdr(reinterpret_cast<volatile GpuCtrlHdr*>(g_cq.req_buf), kCmdGetDisplayInfo);

    u32 resp_bytes = 0;
    if (!SubmitControlq(sizeof(GpuCtrlHdr), sizeof(GpuRespDisplayInfo), &resp_bytes))
        return g_last_display;

    if (resp_bytes < sizeof(GpuRespDisplayInfo))
    {
        arch::SerialWrite("[virtio-gpu] GET_DISPLAY_INFO: short response; controlq faulted\n");
        g_cq.faulted = true;
        g_cq.up = false;
        return g_last_display;
    }

    auto* resp = reinterpret_cast<const GpuRespDisplayInfo*>(g_cq.resp_buf);
    if (resp->hdr.type != kRespOkDisplayInfo)
    {
        arch::SerialWrite("[virtio-gpu] GET_DISPLAY_INFO: unexpected resp_type=");
        arch::SerialWriteHex(resp->hdr.type);
        arch::SerialWrite(" (expected 0x1101)  len=");
        arch::SerialWriteHex(resp_bytes);
        arch::SerialWrite("\n");
        return g_last_display;
    }

    g_last_display.valid = true;
    g_last_display.active_scanouts = 0;
    for (u32 i = 0; i < kVirtioGpuMaxScanouts; ++i)
    {
        g_last_display.rects[i].x = resp->pmodes[i].x;
        g_last_display.rects[i].y = resp->pmodes[i].y;
        g_last_display.rects[i].width = resp->pmodes[i].width;
        g_last_display.rects[i].height = resp->pmodes[i].height;
        g_last_display.enabled[i] = resp->pmodes[i].enabled;
        g_last_display.flags[i] = resp->pmodes[i].flags;
        if (resp->pmodes[i].enabled != 0)
            g_last_display.active_scanouts++;
    }

    arch::SerialWrite("[virtio-gpu] GET_DISPLAY_INFO: active_scanouts=");
    arch::SerialWriteHex(g_last_display.active_scanouts);
    arch::SerialWrite("\n");
    for (u32 i = 0; i < kVirtioGpuMaxScanouts; ++i)
    {
        if (g_last_display.enabled[i] == 0)
            continue;
        arch::SerialWrite("  scanout ");
        arch::SerialWriteHex(i);
        arch::SerialWrite(": ");
        arch::SerialWriteHex(g_last_display.rects[i].width);
        arch::SerialWrite("x");
        arch::SerialWriteHex(g_last_display.rects[i].height);
        arch::SerialWrite(" @ (");
        arch::SerialWriteHex(g_last_display.rects[i].x);
        arch::SerialWrite(",");
        arch::SerialWriteHex(g_last_display.rects[i].y);
        arch::SerialWrite(") flags=");
        arch::SerialWriteHex(g_last_display.flags[i]);
        arch::SerialWrite("\n");
    }

    return g_last_display;
}

const VirtioDisplayInfo& VirtioGpuLastDisplayInfo()
{
    return g_last_display;
}

// ======================================================================
// virtio-gpu v2 — 2D resource + scanout + transfer + flush
// ======================================================================

namespace
{

// Command numbers (virtio 1.0 §5.7.6.7).
constexpr u32 kCmdResourceCreate2d = 0x0101;
constexpr u32 kCmdResourceUnref = 0x0102;
constexpr u32 kCmdSetScanout = 0x0103;
constexpr u32 kCmdResourceFlush = 0x0104;
constexpr u32 kCmdTransferToHost2d = 0x0105;
constexpr u32 kCmdResourceAttachBacking = 0x0106;

// Success response for every command below.
constexpr u32 kRespOkNoData = 0x1100;

// Pixel format (virtio 1.0 §5.7.5).
constexpr u32 kFmtB8G8R8A8Unorm = 1;

// Command bodies (virtio 1.0 §5.7.6.x).

struct GpuRect
{
    u32 x;
    u32 y;
    u32 width;
    u32 height;
};

struct ResCreate2d
{
    GpuCtrlHdr hdr;
    u32 resource_id;
    u32 format;
    u32 width;
    u32 height;
};

struct ResUnref
{
    GpuCtrlHdr hdr;
    u32 resource_id;
    u32 padding;
};

struct SetScanout
{
    GpuCtrlHdr hdr;
    GpuRect r;
    u32 scanout_id;
    u32 resource_id;
};

struct ResourceFlush
{
    GpuCtrlHdr hdr;
    GpuRect r;
    u32 resource_id;
    u32 padding;
};

struct TransferToHost2d
{
    GpuCtrlHdr hdr;
    GpuRect r;
    u64 offset;
    u32 resource_id;
    u32 padding;
};

struct MemEntry
{
    u64 addr;
    u32 length;
    u32 padding;
};

// ATTACH_BACKING request: header + (resource_id, nr_entries) + entries[].
// We always use a single contiguous entry in v2.
struct ResourceAttachBacking
{
    GpuCtrlHdr hdr;
    u32 resource_id;
    u32 nr_entries;
    MemEntry entries[1]; // nr_entries = 1 in v2
};

// These wire sizes are part of the virtio-gpu protocol, not compiler
// convenience. Keep the request/response pages bounded if a future
// field edit changes alignment or accidentally grows a command.
static_assert(sizeof(GpuCtrlHdr) == 24);
static_assert(sizeof(GpuRespDisplayInfo) == 408);
static_assert(sizeof(ResCreate2d) == 40);
static_assert(sizeof(ResUnref) == 32);
static_assert(sizeof(SetScanout) == 48);
static_assert(sizeof(ResourceFlush) == 48);
static_assert(sizeof(TransferToHost2d) == 56);
static_assert(sizeof(ResourceAttachBacking) == 48);

constinit VirtioScanoutInfo g_scanout = {};

// Whether the scanout is currently bound to its real resource_id
// (true, default after SetupScanout) or detached via a SET_SCANOUT
// with resource_id=0 (false). Toggled by VirtioGpuSetScanoutEnabled
// from the DPMS dispatcher; flush-scanout silently no-ops while
// detached so the compositor doesn't pump round-trips at a host
// that isn't displaying.
constinit bool g_scanout_enabled = true;

// GPU resource handles for the kernel-owned scanout. Registered
// against `kPidKernel` (these outlive any user process) so the
// leak detector's per-class snapshots include them and a future
// teardown / re-setup path retires them cleanly.
constinit GpuResourceHandle g_scanout_surface = kInvalidGpuResource;
constinit GpuResourceHandle g_scanout_vram = kInvalidGpuResource;

struct PendingResourceCleanup
{
    bool active;
    // False when the backing is not ours to free on UNREF ACK: the
    // previous-mode recovery in VirtioGpuResetScanout reattaches the
    // backing the CPU framebuffer still maps, which stays retained.
    bool free_backing;
    u32 resource_id;
    ::duetos::mm::PhysAddr backing_phys;
    u64 backing_bytes;
};

constinit PendingResourceCleanup g_pending_cleanup = {};

// Old scanout backing retired by a successful mode reset. The device let
// go of it at the RESOURCE_UNREF ACK, but the CPU framebuffer
// (framebuffer.cpp g_info.virt) keeps pointing at it until DisplaySetMode
// rebinds it to the new backing, and not every framebuffer writer is
// serialised by the compositor lock DisplaySetMode holds: the BSOD painter
// (diag/bsod.cpp) draws through FramebufferGet() from any CPU with no
// lock. So the frames are freed only once FramebufferGet() is observed to
// have moved off them (TryReleaseRetiredBacking), never inside the reset.
//
// Concurrency: TryReleaseRetiredBacking runs from VirtioGpuFlushScanout,
// which the compositor reaches under CompositorLock but the BSOD path
// reaches lock-free (bsod.cpp -> FramebufferPresent -> gpu.cpp present
// hook). Ownership of the slot is therefore claimed with an atomic state
// word, so exactly one caller frees a retired run and the fields are never
// rewritten while another CPU reads them:
//   kRetiredEmpty  -> kRetiredBusy   (publisher CAS, fills fields)
//   kRetiredBusy   -> kRetiredActive (publisher, release store)
//   kRetiredActive -> kRetiredBusy   (releaser CAS: inspect, maybe free)
//   kRetiredBusy   -> kRetiredEmpty  (after the free) or -> kRetiredActive
//                                     (framebuffer still maps it)
//
// GAP: check-then-free, no framebuffer-wide grace period — a painter that
// copied FramebufferGet() before the rebind and paints outside
// CompositorLock could still write after the free. Every compositor-side
// painter (cursor, dialog, menu, widget renderers) holds CompositorLock,
// which DisplaySetMode also holds across reset + rebind, so they cannot.
// The one lock-free painter is the BSOD, and the panic path NMIs every
// peer and waits for them to halt before BsodRender (core/panic.cpp:1195 /
// :1204 in Panic, :1306 / :1311 in PanicWithValue: PanicBroadcastNmi then
// PanicWaitPeersHalt), so no other CPU paints concurrently; the residual
// window is that bounded wait timing out on a wedged peer. Closing it fully needs a framebuffer epoch every painter passes —
// revisit if a second lock-free painter appears.
constexpr u8 kRetiredEmpty = 0;
constexpr u8 kRetiredBusy = 1;
constexpr u8 kRetiredActive = 2;

struct RetiredBacking
{
    u8 state; // kRetired*; accessed only through __atomic builtins
    ::duetos::mm::PhysAddr phys;
    u64 bytes;
    void* va;
};

constinit RetiredBacking g_retired_backing = {};

// Publish (phys, bytes, va) as the retired run. False if the slot is occupied (a prior
// retired run has not been released yet).
bool PublishRetiredBacking(::duetos::mm::PhysAddr phys, u64 bytes, void* va)
{
    u8 expected = kRetiredEmpty;
    if (!__atomic_compare_exchange_n(&g_retired_backing.state, &expected, kRetiredBusy, /*weak=*/false,
                                     __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
        return false;
    g_retired_backing.phys = phys;
    g_retired_backing.bytes = bytes;
    g_retired_backing.va = va;
    __atomic_store_n(&g_retired_backing.state, kRetiredActive, __ATOMIC_RELEASE);
    return true;
}

constexpr u32 kScanoutResourceId = 1;
constexpr u32 kScanoutId = 0;
constexpr u64 kPageSize = 4096;

enum class HeaderCommandResult : u8
{
    kOk,
    kDeviceError,
    kTransportFailure,
};

// Issue one header-returning command with a prebuilt request. Logs
// a failure line and returns false if the response type isn't
// RESP_OK_NODATA. `label` is purely for log clarity.
HeaderCommandResult SubmitHeaderCommandResultFor(u32 req_len, const char* label)
{
    u32 resp_bytes = 0;
    if (!SubmitControlq(req_len, sizeof(GpuCtrlHdr), &resp_bytes))
        return HeaderCommandResult::kTransportFailure;
    if (resp_bytes < sizeof(GpuCtrlHdr))
    {
        arch::SerialWrite("[virtio-gpu] ");
        arch::SerialWrite(label);
        arch::SerialWrite(": short response; controlq faulted\n");
        g_cq.faulted = true;
        g_cq.up = false;
        return HeaderCommandResult::kTransportFailure;
    }
    auto* resp = reinterpret_cast<const GpuCtrlHdr*>(g_cq.resp_buf);
    if (resp->type != kRespOkNoData)
    {
        arch::SerialWrite("[virtio-gpu] ");
        arch::SerialWrite(label);
        arch::SerialWrite(": unexpected resp_type=");
        arch::SerialWriteHex(resp->type);
        arch::SerialWrite(" (expected 0x1100)\n");
        return HeaderCommandResult::kDeviceError;
    }
    return HeaderCommandResult::kOk;
}

bool SubmitHeaderCommand(u32 req_len, const char* label)
{
    return SubmitHeaderCommandResultFor(req_len, label) == HeaderCommandResult::kOk;
}

void FreeScanoutBacking(::duetos::mm::PhysAddr backing_phys, u64 backing_bytes)
{
    const u64 pages = (backing_bytes + kPageSize - 1) / kPageSize;
    ::duetos::mm::FreeContiguousFrames(backing_phys, pages);
}

// Free the retired backing once the CPU framebuffer no longer maps it.
// Called from the scanout entry points; a no-op while the framebuffer
// still points anywhere inside the retired run.
void TryReleaseRetiredBacking()
{
    // Claim the slot: only the caller that wins Active -> Busy may touch
    // the fields, so two CPUs flushing at once cannot both free the run.
    u8 expected = kRetiredActive;
    if (!__atomic_compare_exchange_n(&g_retired_backing.state, &expected, kRetiredBusy, /*weak=*/false,
                                     __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
        return;
    const auto fb = ::duetos::drivers::video::FramebufferGet();
    const auto* fb_va = static_cast<const u8*>(fb.virt);
    const auto* lo = static_cast<const u8*>(g_retired_backing.va);
    if (fb_va != nullptr && fb_va >= lo && fb_va < lo + g_retired_backing.bytes)
    {
        __atomic_store_n(&g_retired_backing.state, kRetiredActive, __ATOMIC_RELEASE);
        return;
    }
    FreeScanoutBacking(g_retired_backing.phys, g_retired_backing.bytes);
    g_retired_backing.phys = 0;
    g_retired_backing.bytes = 0;
    g_retired_backing.va = nullptr;
    __atomic_store_n(&g_retired_backing.state, kRetiredEmpty, __ATOMIC_RELEASE);
    arch::SerialWrite("[virtio-gpu] resource-lifecycle: framebuffer rebound; retired backing released\n");
}

bool TryReleasePendingResource()
{
    if (!g_pending_cleanup.active)
        return true;
    if (!g_cq.up || g_cq.faulted)
        return false;

    ClearIoBuffers(sizeof(ResUnref), sizeof(GpuCtrlHdr));
    auto* req = reinterpret_cast<volatile ResUnref*>(g_cq.req_buf);
    FillCtrlHdr(&req->hdr, kCmdResourceUnref);
    req->resource_id = g_pending_cleanup.resource_id;
    req->padding = 0;
    if (SubmitHeaderCommandResultFor(sizeof(ResUnref), "RESOURCE_UNREF(cleanup)") != HeaderCommandResult::kOk)
        return false;

    const bool free_backing = g_pending_cleanup.free_backing;
    if (free_backing)
        FreeScanoutBacking(g_pending_cleanup.backing_phys, g_pending_cleanup.backing_bytes);
    g_pending_cleanup = {};
    arch::SerialWrite(free_backing ? "[virtio-gpu] resource-lifecycle: cleanup ACKed; backing released\n"
                                   : "[virtio-gpu] resource-lifecycle: cleanup ACKed; backing retained (CPU-mapped)\n");
    return true;
}

void RememberPendingResource(::duetos::mm::PhysAddr backing_phys, u64 backing_bytes, bool free_backing)
{
    g_pending_cleanup.active = true;
    g_pending_cleanup.free_backing = free_backing;
    g_pending_cleanup.resource_id = kScanoutResourceId;
    g_pending_cleanup.backing_phys = backing_phys;
    g_pending_cleanup.backing_bytes = backing_bytes;
    arch::SerialWrite("[virtio-gpu] resource-lifecycle: retaining backing until RESOURCE_UNREF is ACKed\n");
}

bool CleanupFailedSetup(::duetos::mm::PhysAddr backing_phys, u64 backing_bytes, bool resource_may_exist,
                        bool owns_backing, const char* stage)
{
    if (!resource_may_exist)
    {
        if (owns_backing)
            FreeScanoutBacking(backing_phys, backing_bytes);
        return false;
    }

    RememberPendingResource(backing_phys, backing_bytes, owns_backing);
    if (!TryReleasePendingResource())
    {
        arch::SerialWrite("[virtio-gpu] setup-scanout: ");
        arch::SerialWrite(stage);
        arch::SerialWrite(" failed; CPU fallback remains active\n");
    }
    return false;
}

// Backing supplied by the caller instead of freshly allocated. The
// caller keeps ownership on failure: no setup failure path frees it.
struct ExistingBacking
{
    ::duetos::mm::PhysAddr phys;
    u64 bytes;
    void* va;
};

// Re-point scanout 0 at the live scanout resource after a reset detached
// it but could not tear the resource down. While DPMS has the scanout
// detached (g_scanout_enabled false) the detach changed nothing, so there
// is nothing to re-bind.
bool RebindLiveScanoutResource()
{
    if (!g_scanout_enabled)
        return true;
    ClearIoBuffers(sizeof(SetScanout), sizeof(GpuCtrlHdr));
    auto* req = reinterpret_cast<volatile SetScanout*>(g_cq.req_buf);
    FillCtrlHdr(&req->hdr, kCmdSetScanout);
    req->r.x = 0;
    req->r.y = 0;
    req->r.width = g_scanout.width;
    req->r.height = g_scanout.height;
    req->scanout_id = g_scanout.scanout_id;
    req->resource_id = g_scanout.resource_id;
    return SubmitHeaderCommand(sizeof(SetScanout), "SET_SCANOUT(rebind)");
}

// A reset left the old scanout detached (or, after a controlq fault, in
// an unknown state) while its resource may still hold `backing`, which
// the CPU framebuffer also still maps. Mark the scanout down so modeset
// and the present path stop treating it as live, retire the accountant
// handles, and queue the resource's UNREF for the next SetupScanoutOn.
// The backing is never freed (free_backing=false): the framebuffer may
// keep drawing into it until something rebinds it.
void AbandonDetachedScanout(const ExistingBacking& backing)
{
    g_scanout.ready = false;
    if (g_scanout_surface != kInvalidGpuResource)
        GpuSurfaceRelease(g_scanout_surface);
    if (g_scanout_vram != kInvalidGpuResource)
        GpuVramRelease(g_scanout_vram);
    g_scanout_surface = kInvalidGpuResource;
    g_scanout_vram = kInvalidGpuResource;
    RememberPendingResource(backing.phys, backing.bytes, /*free_backing=*/false);
}

bool SetupScanoutOn(u32 width, u32 height, const ExistingBacking* existing)
{
    if (g_scanout.ready && g_scanout.width == width && g_scanout.height == height)
        return true;
    if (g_scanout.ready)
    {
        arch::SerialWrite("[virtio-gpu] setup-scanout: already set up at a different size; "
                          "re-setup not supported in v2\n");
        return false;
    }
    if (!g_cq.up)
    {
        arch::SerialWrite("[virtio-gpu] setup-scanout: bring-up has not run\n");
        return false;
    }
    if (!TryReleasePendingResource())
    {
        arch::SerialWrite("[virtio-gpu] setup-scanout: pending resource cleanup not complete; "
                          "CPU fallback remains active\n");
        return false;
    }
    if (width == 0 || height == 0 || width > 4096 || height > 4096)
    {
        arch::SerialWrite("[virtio-gpu] setup-scanout: invalid dimensions\n");
        return false;
    }

    const u64 pitch = static_cast<u64>(width) * 4;
    const u64 bytes = pitch * height;
    const bool owns_backing = (existing == nullptr);
    ::duetos::mm::PhysAddr base = 0;
    void* backing_va = nullptr;
    if (existing != nullptr)
    {
        // Reattach a backing the caller still owns (and the CPU
        // framebuffer may still map). Keep its pixels.
        if (existing->va == nullptr || existing->bytes < bytes)
        {
            arch::SerialWrite("[virtio-gpu] setup-scanout: supplied backing too small\n");
            return false;
        }
        base = existing->phys;
        backing_va = existing->va;
    }
    else
    {
        const u64 pages = (bytes + kPageSize - 1) / kPageSize;
        auto base_r = ::duetos::mm::AllocateContiguousFrames(pages);
        if (!base_r)
        {
            arch::SerialWrite("[virtio-gpu] setup-scanout: could not allocate ");
            arch::SerialWriteHex(pages);
            arch::SerialWrite(" contiguous frames for backing\n");
            return false;
        }
        base = base_r.value();
        backing_va = ::duetos::mm::PhysToVirt(base);
        // Zero the backing so the first flush shows a predictable colour
        // rather than stale kernel memory.
        for (u64 i = 0; i < bytes; ++i)
            static_cast<u8*>(backing_va)[i] = 0;
    }

    bool resource_may_exist = false;

    // 1) RESOURCE_CREATE_2D
    {
        ClearIoBuffers(sizeof(ResCreate2d), sizeof(GpuCtrlHdr));
        auto* req = reinterpret_cast<volatile ResCreate2d*>(g_cq.req_buf);
        FillCtrlHdr(&req->hdr, kCmdResourceCreate2d);
        req->resource_id = kScanoutResourceId;
        req->format = kFmtB8G8R8A8Unorm;
        req->width = width;
        req->height = height;
        const HeaderCommandResult result = SubmitHeaderCommandResultFor(sizeof(ResCreate2d), "RESOURCE_CREATE_2D");
        if (result != HeaderCommandResult::kOk)
            return CleanupFailedSetup(base, bytes, result == HeaderCommandResult::kTransportFailure, owns_backing,
                                      "RESOURCE_CREATE_2D");
        resource_may_exist = true;
    }

    // 2) RESOURCE_ATTACH_BACKING (single contiguous entry).
    {
        ClearIoBuffers(sizeof(ResourceAttachBacking), sizeof(GpuCtrlHdr));
        auto* req = reinterpret_cast<volatile ResourceAttachBacking*>(g_cq.req_buf);
        FillCtrlHdr(&req->hdr, kCmdResourceAttachBacking);
        req->resource_id = kScanoutResourceId;
        req->nr_entries = 1;
        req->entries[0].addr = base;
        req->entries[0].length = static_cast<u32>(bytes);
        req->entries[0].padding = 0;
        if (SubmitHeaderCommandResultFor(sizeof(ResourceAttachBacking), "RESOURCE_ATTACH_BACKING") !=
            HeaderCommandResult::kOk)
            return CleanupFailedSetup(base, bytes, resource_may_exist, owns_backing, "RESOURCE_ATTACH_BACKING");
    }

    // 3) SET_SCANOUT
    {
        ClearIoBuffers(sizeof(SetScanout), sizeof(GpuCtrlHdr));
        auto* req = reinterpret_cast<volatile SetScanout*>(g_cq.req_buf);
        FillCtrlHdr(&req->hdr, kCmdSetScanout);
        req->r.x = 0;
        req->r.y = 0;
        req->r.width = width;
        req->r.height = height;
        req->scanout_id = kScanoutId;
        req->resource_id = kScanoutResourceId;
        if (SubmitHeaderCommandResultFor(sizeof(SetScanout), "SET_SCANOUT") != HeaderCommandResult::kOk)
            return CleanupFailedSetup(base, bytes, resource_may_exist, owns_backing, "SET_SCANOUT");
    }

    g_scanout.ready = true;
    g_scanout.scanout_id = kScanoutId;
    g_scanout.resource_id = kScanoutResourceId;
    g_scanout.width = width;
    g_scanout.height = height;
    g_scanout.pitch = static_cast<u32>(pitch);
    g_scanout.backing_phys = base;
    g_scanout.backing_bytes = bytes;
    g_scanout.backing_va = backing_va;
    g_scanout_enabled = true;

    // Register with the GPU resource accountant: the scanout is
    // a kernel-owned surface (host-side render target) and a
    // matching VRAM-byte allocation (the guest-side backing).
    // The leak detector's snapshot now reflects what the device
    // actually owns instead of returning zero.
    g_scanout_surface = GpuSurfaceRegister(kPidKernel, bytes, "virtio-gpu-scanout");
    g_scanout_vram = GpuVramRegister(kPidKernel, bytes, "virtio-gpu-backing");

    arch::SerialWrite("[virtio-gpu] setup-scanout OK  res=");
    arch::SerialWriteHex(kScanoutResourceId);
    arch::SerialWrite(" scanout=");
    arch::SerialWriteHex(kScanoutId);
    arch::SerialWrite(" ");
    arch::SerialWriteHex(width);
    arch::SerialWrite("x");
    arch::SerialWriteHex(height);
    arch::SerialWrite("  backing phys=");
    arch::SerialWriteHex(base);
    arch::SerialWrite("/");
    arch::SerialWriteHex(bytes);
    arch::SerialWrite(" va=");
    arch::SerialWriteHex(reinterpret_cast<u64>(backing_va));
    arch::SerialWrite("\n");
    arch::SerialWrite("[virtio-gpu] resource-lifecycle: committed; guest backing remains live until "
                      "RESOURCE_UNREF ACK\n");
    return true;
}

} // namespace

bool VirtioGpuSetupScanout(u32 width, u32 height)
{
    TryReleaseRetiredBacking();
    return SetupScanoutOn(width, height, nullptr);
}

bool VirtioGpuResetScanout(u32 width, u32 height)
{
    TryReleaseRetiredBacking();
    if (g_scanout.ready && g_scanout.width == width && g_scanout.height == height)
        return true;
    if (!g_scanout.ready)
        return VirtioGpuSetupScanout(width, height);
    if (!g_cq.up)
    {
        arch::SerialWrite("[virtio-gpu] reset-scanout: bring-up has not run\n");
        return false;
    }
    if (width == 0 || height == 0 || width > 4096 || height > 4096)
    {
        arch::SerialWrite("[virtio-gpu] reset-scanout: invalid dimensions\n");
        return false;
    }

    // Remember the live geometry AND backing so that if the new-size
    // setup fails AFTER we've torn the old resource down (a device-command
    // failure the feasibility probe below can't predict), we can rebuild
    // the PREVIOUS mode on the very same frames. The CPU framebuffer
    // (framebuffer.cpp) maps this backing until the caller rebinds it, so
    // the frames are not returned to the allocator unless a replacement
    // scanout on DIFFERENT frames is committed.
    const u32 old_width = g_scanout.width;
    const u32 old_height = g_scanout.height;
    const ExistingBacking old_backing = {static_cast<::duetos::mm::PhysAddr>(g_scanout.backing_phys),
                                         g_scanout.backing_bytes, g_scanout.backing_va};

    // Feasibility probe: confirm the new backing run is allocatable
    // BEFORE tearing the live scanout down. If the contiguous frames
    // aren't available we bail with the old scanout fully intact —
    // the screen never goes dark. The probe-free / setup-alloc window
    // is single-threaded (modeset runs under the compositor lock), so
    // the run we just proved free is the run SetupScanout re-takes.
    {
        const u64 probe_bytes = static_cast<u64>(width) * 4ULL * height;
        const u64 probe_pages = (probe_bytes + kPageSize - 1) / kPageSize;
        auto probe = ::duetos::mm::AllocateContiguousFrames(probe_pages);
        if (!probe)
        {
            arch::SerialWrite("[virtio-gpu] reset-scanout: new backing not allocatable; keeping old mode\n");
            return false;
        }
        ::duetos::mm::FreeContiguousFrames(probe.value(), probe_pages);
    }

    // Detach scanout 0 from its resource first so the host stops
    // compositing the old resource the moment we unref it.
    {
        ClearIoBuffers(sizeof(SetScanout), sizeof(GpuCtrlHdr));
        auto* req = reinterpret_cast<volatile SetScanout*>(g_cq.req_buf);
        FillCtrlHdr(&req->hdr, kCmdSetScanout);
        req->r.x = 0;
        req->r.y = 0;
        req->r.width = g_scanout.width;
        req->r.height = g_scanout.height;
        req->scanout_id = g_scanout.scanout_id;
        req->resource_id = 0u; // detach
        const HeaderCommandResult detach = SubmitHeaderCommandResultFor(sizeof(SetScanout), "SET_SCANOUT(detach)");
        if (detach == HeaderCommandResult::kDeviceError)
            return false; // host refused the detach: old mode still bound and intact
        if (detach == HeaderCommandResult::kTransportFailure)
        {
            // The controlq faulted mid-detach: the host scanout state is
            // unknown and no further command (UNREF, re-bind) can be sent.
            AbandonDetachedScanout(old_backing);
            arch::SerialWrite("[virtio-gpu] reset-scanout: detach did not complete; scanout down, old backing "
                              "retained\n");
            return false;
        }
    }

    // RESOURCE_UNREF the old 2D resource. Its ACK means the host dropped
    // its backing reference (UNREF detaches backing), so the device no
    // longer reads these frames; the CPU framebuffer still may.
    {
        ClearIoBuffers(sizeof(ResUnref), sizeof(GpuCtrlHdr));
        auto* req = reinterpret_cast<volatile ResUnref*>(g_cq.req_buf);
        FillCtrlHdr(&req->hdr, kCmdResourceUnref);
        req->resource_id = g_scanout.resource_id;
        req->padding = 0;
        const HeaderCommandResult unref = SubmitHeaderCommandResultFor(sizeof(ResUnref), "RESOURCE_UNREF");
        if (unref != HeaderCommandResult::kOk)
        {
            // The detach above was ACKed, so the host no longer scans the
            // old resource out, but the resource (and the backing the CPU
            // framebuffer maps) still exists. Re-bind it so the old mode is
            // live again instead of reporting "ready" over a dark scanout;
            // only a device-error UNREF leaves a controlq to try that on.
            if (unref == HeaderCommandResult::kDeviceError && RebindLiveScanoutResource())
            {
                arch::SerialWrite("[virtio-gpu] reset-scanout: RESOURCE_UNREF refused; previous resource re-bound, "
                                  "old mode kept\n");
                return false;
            }
            AbandonDetachedScanout(old_backing);
            arch::SerialWrite("[virtio-gpu] reset-scanout: RESOURCE_UNREF failed and the previous resource could "
                              "not be re-bound; scanout down, old backing retained\n");
            return false;
        }
    }

    // Retire the resource-accountant handles so the leak detector's
    // snapshot stays honest; whichever scanout is rebuilt below
    // registers fresh ones.
    if (g_scanout_surface != kInvalidGpuResource)
        GpuSurfaceRelease(g_scanout_surface);
    if (g_scanout_vram != kInvalidGpuResource)
        GpuVramRelease(g_scanout_vram);
    g_scanout_surface = kInvalidGpuResource;
    g_scanout_vram = kInvalidGpuResource;

    // Mark the scanout torn down and rebuild it at the new size via
    // the canonical create/attach/set path. On a re-setup failure the
    // scanout is left not-ready — the caller must not rebind the
    // framebuffer to a stale backing.
    g_scanout.ready = false;
    g_scanout_enabled = true;
    arch::SerialWrite("[virtio-gpu] reset-scanout: torn down old resource, rebuilding at ");
    arch::SerialWriteHex(width);
    arch::SerialWrite("x");
    arch::SerialWriteHex(height);
    arch::SerialWrite("\n");
    if (SetupScanoutOn(width, height, nullptr))
    {
        // The new scanout lives on fresh frames and the device dropped the
        // old ones at the UNREF ACK, but the CPU framebuffer still maps
        // them until the caller rebinds it. Retire them; the next scanout
        // entry point (normally the compose's flush) frees them once
        // FramebufferGet() has moved to the new backing.
        if (!PublishRetiredBacking(old_backing.phys, old_backing.bytes, old_backing.va))
        {
            // An earlier retired run is still framebuffer-mapped (its
            // rebind never happened) or being released right now. Keep
            // this one allocated for the boot rather than guess which run
            // the framebuffer will land on: a deliberate, bounded leak of
            // one framebuffer-sized run per occurrence.
            arch::SerialWrite("[virtio-gpu] reset-scanout: retired slot busy; old backing kept allocated\n");
        }
        return true;
    }

    // New-size setup failed on a device command AFTER teardown. Best
    // effort: rebuild the PREVIOUS mode on the SAME frames, which the CPU
    // framebuffer still maps, so the display recovers with its pixels
    // intact. Return false either way: the REQUESTED mode was not applied.
    // The caller rebinds the framebuffer to whatever scanout is live
    // (recovered old mode, or none) by checking `ready`.
    arch::SerialWrite("[virtio-gpu] reset-scanout: new-mode setup failed; restoring previous mode\n");
    if (old_width != 0 && old_height != 0 && SetupScanoutOn(old_width, old_height, &old_backing))
    {
        arch::SerialWrite("[virtio-gpu] reset-scanout: previous mode restored\n");
        return false;
    }

    // Nothing could be rebuilt. The framebuffer still points at the old
    // frames and there is no live scanout to repoint it at, so keep them
    // allocated for the boot: returning them would let the compositor's
    // blits land in whatever the allocator hands out next. The run is
    // never reclaimed, so every such double failure (new mode AND
    // previous-mode rebuild both fail) leaks one framebuffer-sized run.
    // In practice that is one per boot: with the scanout down,
    // DisplayModesetAvailable() is false and no further reset is issued.
    arch::SerialWrite("[virtio-gpu] reset-scanout: RECOVERY FAILED — scanout is down; old backing retained "
                      "(framebuffer still maps it) phys=");
    arch::SerialWriteHex(old_backing.phys);
    arch::SerialWrite("/");
    arch::SerialWriteHex(old_backing.bytes);
    arch::SerialWrite("\n");
    return false;
}

const VirtioScanoutInfo& VirtioGpuScanoutInfo()
{
    return g_scanout;
}

bool VirtioGpuFlushScanout(u32 x, u32 y, u32 w, u32 h)
{
    // The compose that calls this has already presented into the live
    // framebuffer, so after a mode reset this is where the retired backing
    // is normally released.
    TryReleaseRetiredBacking();
    if (!g_scanout.ready)
        return false;
    // When the scanout has been detached via SET_SCANOUT(resource=0)
    // for DPMS-low-power, drop the transfer + flush silently. The
    // compositor still bumps its damage rect; we just don't pump it
    // to a host that isn't displaying. Re-enabling re-runs whatever
    // pixels are in the backing on the first subsequent flush.
    if (!g_scanout_enabled)
        return true;
    // Clip to the resource extent — the host rejects rects outside.
    if (x >= g_scanout.width || y >= g_scanout.height)
        return false;
    // Use subtraction after the bounds checks; x + w can wrap before
    // the comparison when a damaged rect comes from a hostile caller.
    const u32 available_w = g_scanout.width - x;
    const u32 available_h = g_scanout.height - y;
    if (w > available_w)
        w = available_w;
    if (h > available_h)
        h = available_h;
    if (w == 0 || h == 0)
        return true; // nothing to flush

    // 1) TRANSFER_TO_HOST_2D — copy dirty rect from guest backing
    //    into host resource.
    {
        ClearIoBuffers(sizeof(TransferToHost2d), sizeof(GpuCtrlHdr));
        auto* req = reinterpret_cast<volatile TransferToHost2d*>(g_cq.req_buf);
        FillCtrlHdr(&req->hdr, kCmdTransferToHost2d);
        req->r.x = x;
        req->r.y = y;
        req->r.width = w;
        req->r.height = h;
        req->offset = static_cast<u64>(y) * g_scanout.pitch + static_cast<u64>(x) * 4;
        req->resource_id = g_scanout.resource_id;
        req->padding = 0;
        if (!SubmitHeaderCommand(sizeof(TransferToHost2d), "TRANSFER_TO_HOST_2D"))
            return false;
    }

    // 2) RESOURCE_FLUSH — tell the host to composite the resource
    //    to the scanout's display surface.
    {
        ClearIoBuffers(sizeof(ResourceFlush), sizeof(GpuCtrlHdr));
        auto* req = reinterpret_cast<volatile ResourceFlush*>(g_cq.req_buf);
        FillCtrlHdr(&req->hdr, kCmdResourceFlush);
        req->r.x = x;
        req->r.y = y;
        req->r.width = w;
        req->r.height = h;
        req->resource_id = g_scanout.resource_id;
        req->padding = 0;
        if (!SubmitHeaderCommand(sizeof(ResourceFlush), "RESOURCE_FLUSH"))
            return false;
    }
    return true;
}

bool VirtioGpuSetScanoutEnabled(bool enable)
{
    if (!g_scanout.ready)
        return false;
    if (g_scanout_enabled == enable)
        return true; // idempotent

    // SET_SCANOUT carries the same rect both for re-bind (the
    // original resource extent) and for detach (per spec the rect
    // is ignored when resource_id == 0, but we send the original
    // extent anyway so a buggy host has consistent inputs).
    ClearIoBuffers(sizeof(SetScanout), sizeof(GpuCtrlHdr));
    auto* req = reinterpret_cast<volatile SetScanout*>(g_cq.req_buf);
    FillCtrlHdr(&req->hdr, kCmdSetScanout);
    req->r.x = 0;
    req->r.y = 0;
    req->r.width = g_scanout.width;
    req->r.height = g_scanout.height;
    req->scanout_id = g_scanout.scanout_id;
    req->resource_id = enable ? g_scanout.resource_id : 0u;
    if (!SubmitHeaderCommand(sizeof(SetScanout), enable ? "SET_SCANOUT(enable)" : "SET_SCANOUT(disable)"))
        return false;

    g_scanout_enabled = enable;
    arch::SerialWrite("[virtio-gpu] scanout ");
    arch::SerialWrite(enable ? "enabled" : "disabled");
    arch::SerialWrite(" (resource_id=");
    arch::SerialWriteHex(enable ? g_scanout.resource_id : 0u);
    arch::SerialWrite(")\n");

    // Re-binding the scanout shows a stale host-side composite
    // until the next flush lands fresh pixels — push one full-
    // resource flush so the operator sees current content the
    // moment power comes back on.
    if (enable)
        (void)VirtioGpuFlushScanout(0, 0, g_scanout.width, g_scanout.height);
    return true;
}

#if defined(DUETOS_HOST_TEST)
bool VirtioGpuInstallTestControlq(VirtioGpuTestResponder responder)
{
    g_cq = {};
    g_scanout = {};
    g_pending_cleanup = {};
    g_retired_backing = {};
    g_scanout_enabled = true;
    g_scanout_surface = kInvalidGpuResource;
    g_scanout_vram = kInvalidGpuResource;
    if (!AllocateQueueRings(g_cq))
        return false;
    g_cq.notify_reg = reinterpret_cast<volatile u8*>(&g_test_notify_sink);
    g_cq.up = true;
    g_test_responder = responder;
    return true;
}

void VirtioGpuInstallTestDevice(volatile u8* common_cfg, volatile u8* notify, u32 notify_len,
                                VirtioGpuTestResponder responder)
{
    g_cq = {};
    g_scanout = {};
    g_pending_cleanup = {};
    g_retired_backing = {};
    g_scanout_enabled = true;
    g_scanout_surface = kInvalidGpuResource;
    g_scanout_vram = kInvalidGpuResource;
    g_last = {};
    g_last.present = true;
    g_last.common_cfg = common_cfg;
    g_last.notify = notify;
    g_notify_length = notify_len;
    g_test_responder = responder;
}

u16 VirtioGpuTestControlqSize()
{
    return g_cq.queue_size;
}
#endif

} // namespace duetos::drivers::gpu
