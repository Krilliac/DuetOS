#include "drivers/virtio/virtio_pci.h"

#include "arch/x86_64/traps.h"
#include "log/klog.h"
#include "mm/dma.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"

namespace duetos::drivers::virtio
{

namespace
{

// Common-config register offsets for queue management (virtio 1.0
// §4.1.4.3). Duplicated from virtio_pci.cpp's anon ns rather than
// exposed in the header because they are an internal detail of
// the transport; flipping to a different transport (MMIO) would
// reuse the same struct shapes but different offsets.
constexpr u64 kCcMsixConfig = 0x10; // device-global config-change MSI-X entry
constexpr u64 kCcQueueSelect = 0x16;
constexpr u64 kCcQueueSize = 0x18;
constexpr u64 kCcQueueMsixVector = 0x1A; // per-queue MSI-X table entry (virtio 1.0 §4.1.4.3)
constexpr u64 kCcQueueEnable = 0x1C;
constexpr u64 kCcQueueNotifyOff = 0x1E;
constexpr u64 kCcQueueDesc = 0x20;
constexpr u64 kCcQueueDriver = 0x28;
constexpr u64 kCcQueueDevice = 0x30;
constexpr u64 kCcDeviceStatus = 0x14;
constexpr u64 kCcConfigGeneration = 0x15; // u8, bumped by the device on every config change

// 64-bit writes must split into two 32-bit stores (virtio 1.0
// §4.1.3.1; the common_cfg is 4-byte aligned, not 8-byte).
void Write64(volatile u8* base, u64 off, u64 v)
{
    *reinterpret_cast<volatile u32*>(base + off) = static_cast<u32>(v);
    *reinterpret_cast<volatile u32*>(base + off + 4) = static_cast<u32>(v >> 32);
}

void Write16(volatile u8* base, u64 off, u16 v)
{
    *reinterpret_cast<volatile u16*>(base + off) = v;
}

u16 Read16(volatile u8* base, u64 off)
{
    return *reinterpret_cast<volatile u16*>(base + off);
}

// Allocate one zero-filled 4 KiB device-visible page: through the device's
// DMA domain when it has a DmaDevice (mapped read/write there), otherwise a
// plain frame exactly as before DP-20. Returns false on OOM / map failure.
bool AllocZeroPage(mm::DmaDevice* dev, u64* phys_out, void** virt_out)
{
    if (dev != nullptr)
    {
        auto b = mm::AllocDmaCoherent(*dev, mm::kPageSize, mm::Zone::Normal); // zeroed
        if (!b.has_value())
            return false;
        *phys_out = b.value().phys;
        *virt_out = b.value().virt;
        return true;
    }
    auto f_r = mm::AllocateFrame();
    if (!f_r)
        return false;
    const mm::PhysAddr f = f_r.value();
    void* v = mm::PhysToVirt(f);
    u8* bytes = static_cast<u8*>(v);
    for (u64 i = 0; i < 4096; ++i)
        bytes[i] = 0;
    *phys_out = f;
    *virt_out = v;
    return true;
}

// Release a page from AllocZeroPage with the same `dev`.
void FreeZeroPage(mm::DmaDevice* dev, u64 phys)
{
    if (phys == mm::kNullFrame)
        return;
    if (dev != nullptr)
    {
        mm::DmaBuffer b{phys, mm::PhysToVirt(phys), mm::kPageSize, mm::Zone::Normal, dev};
        mm::FreeDmaCoherent(b); // unmaps first; leaks on unmap failure
        return;
    }
    mm::FreeFrame(phys);
}

} // namespace

bool VirtioDmaAllocPage(const VirtioPciLayout* L, u64* phys_out, void** virt_out)
{
    if (L == nullptr || phys_out == nullptr || virt_out == nullptr)
        return false;
    return AllocZeroPage(L->dma_device, phys_out, virt_out);
}

void VirtioDmaFreePage(const VirtioPciLayout* L, u64 phys)
{
    if (L == nullptr)
        return;
    FreeZeroPage(L->dma_device, phys);
}

bool VirtioQueueSetup(VirtioPciLayout* L, VirtioQueue* q, u16 queue_index, u16 want_size)
{
    if (L == nullptr || q == nullptr || q->up || !L->present || L->common_cfg == nullptr || L->notify == nullptr)
        return false;

    // Select the queue and read the device's max size. queue_size
    // is the device's hard cap; we pick min(want, advertised) but
    // also enforce our own kVirtqDefaultSize ceiling so the v0
    // single-page allocation invariant holds.
    Write16(L->common_cfg, kCcQueueSelect, queue_index);
    const u16 dev_max = Read16(L->common_cfg, kCcQueueSize);
    if (dev_max == 0 || VirtioMmioGone16(dev_max))
    {
        KLOG_WARN_V("drivers/virtio/queue", "queue not available on device", static_cast<u64>(queue_index));
        return false;
    }
    u16 size = want_size;
    if (size == 0 || size > dev_max)
        size = dev_max;
    if (size > kVirtqDefaultSize)
        size = kVirtqDefaultSize;

    // Allocate the three ring regions. Each fits in a single page
    // at queue_size=32; see header.
    mm::PhysAddr desc_phys = mm::kNullFrame;
    mm::PhysAddr avail_phys = mm::kNullFrame;
    mm::PhysAddr used_phys = mm::kNullFrame;
    void* desc_v = nullptr;
    void* avail_v = nullptr;
    void* used_v = nullptr;
    mm::DmaDevice* const dev = L->dma_device;
    if (!AllocZeroPage(dev, &desc_phys, &desc_v))
        return false;
    if (!AllocZeroPage(dev, &avail_phys, &avail_v))
    {
        FreeZeroPage(dev, desc_phys);
        return false;
    }
    if (!AllocZeroPage(dev, &used_phys, &used_v))
    {
        FreeZeroPage(dev, avail_phys);
        FreeZeroPage(dev, desc_phys);
        return false;
    }

    const u16 notify_off = Read16(L->common_cfg, kCcQueueNotifyOff);
    if (VirtioMmioGone16(notify_off) ||
        !VirtioNotifyOffsetValid(notify_off, L->notify_off_multiplier, L->notify_length))
    {
        KLOG_WARN_2V("drivers/virtio/queue", "notify offset exceeds notify cap bounds", "notify_off",
                     static_cast<u64>(notify_off), "notify_len", static_cast<u64>(L->notify_length));
        FreeZeroPage(dev, used_phys);
        FreeZeroPage(dev, avail_phys);
        FreeZeroPage(dev, desc_phys);
        return false;
    }

    q->dma_device = dev;
    q->desc_phys = desc_phys;
    q->avail_phys = avail_phys;
    q->used_phys = used_phys;

    q->queue_index = queue_index;
    q->queue_size = size;
    q->last_used_idx = 0;
    q->next_avail = 0;
    q->faulted = false;
    q->desc = static_cast<volatile VirtqDesc*>(desc_v);
    q->avail_hdr = static_cast<volatile VirtqAvailHdr*>(avail_v);
    q->avail_ring = reinterpret_cast<volatile u16*>(static_cast<u8*>(avail_v) + sizeof(VirtqAvailHdr));
    q->used_hdr = static_cast<volatile VirtqUsedHdr*>(used_v);
    q->used_ring = reinterpret_cast<volatile VirtqUsedElem*>(static_cast<u8*>(used_v) + sizeof(VirtqUsedHdr));

    // Publish the ring physical addresses + size to the device.
    Write16(L->common_cfg, kCcQueueSize, size);
    Write64(L->common_cfg, kCcQueueDesc, q->desc_phys);
    Write64(L->common_cfg, kCcQueueDriver, q->avail_phys);
    Write64(L->common_cfg, kCcQueueDevice, q->used_phys);
    q->notify_off = notify_off;
    Write16(L->common_cfg, kCcQueueEnable, 1);

    q->up = true;
    KLOG_INFO_2V("drivers/virtio/queue", "queue ready", "qid", static_cast<u64>(queue_index), "size",
                 static_cast<u64>(size));
    return true;
}

bool VirtioQueueMsixVectorSet(VirtioPciLayout* L, VirtioQueue* q, u16 msix_entry)
{
    if (L == nullptr || q == nullptr || !q->up || L->common_cfg == nullptr)
        return false;

    // Route this queue's used-buffer notifications at MSI-X table
    // entry `msix_entry` (virtio 1.0 §4.1.4.3 / §4.1.5.1.2). The
    // device acks by echoing the value on readback; it answers
    // VIRTIO_MSI_NO_VECTOR (0xFFFF) when it could not map the
    // vector — the caller falls back to polling in that case.
    // Must run after VirtioQueueSetup and BEFORE VirtioMarkDriverOk
    // so the device latches the route before any I/O is possible.
    //
    // The config-change vector is parked at NO_VECTOR here (the
    // reset default, restated); a driver that consumes config-change
    // interrupts routes it afterwards with VirtioBindConfigMsix.
    Write16(L->common_cfg, kCcMsixConfig, kVirtioMsiNoVector);
    Write16(L->common_cfg, kCcQueueSelect, q->queue_index);
    Write16(L->common_cfg, kCcQueueMsixVector, msix_entry);
    const u16 readback = Read16(L->common_cfg, kCcQueueMsixVector);
    if (msix_entry == kVirtioMsiNoVector)
        return readback == kVirtioMsiNoVector;
    return readback != kVirtioMsiNoVector;
}

u8 VirtioBindQueuesMsix(VirtioPciLayout* L, VirtioQueue* const* queues, u32 queue_count, void (*handler)())
{
    if (L == nullptr || !L->present || L->common_cfg == nullptr || queues == nullptr || queue_count == 0 ||
        handler == nullptr)
        return 0;

    for (u32 i = 0; i < queue_count; ++i)
    {
        if (queues[i] == nullptr || !queues[i]->up)
            return 0;
    }

    pci::MsixRoute route{};
    auto bind = pci::PciMsixBindSimple(L->addr, /*entry_index=*/0, handler, &route);
    const bool msix_bound = bind.has_value();
    const u8 bound_vec = msix_bound ? bind.value() : 0;

    u32 routed = 0;
    if (msix_bound)
    {
        for (; routed < queue_count; ++routed)
        {
            if (!VirtioQueueMsixVectorSet(L, queues[routed], /*msix_entry=*/0))
                break;
        }
    }

    const auto decision = virtio_irq_contract::EvaluateMsixBind(msix_bound, bound_vec, queue_count, routed);
    if (decision.unroute_partial_queues)
    {
        for (u32 i = 0; i < routed; ++i)
            (void)VirtioQueueMsixVectorSet(L, queues[i], kVirtioMsiNoVector);
    }
    if (decision.release_idt_vector)
    {
        // The bind left MSI-X entry 0 programmed and unmasked: mask it so the
        // device can no longer signal the vector, then return it to the pool.
        pci::PciMsixMaskEntry(route.table_base, route.table_size, route.entry_index);
        duetos::arch::IrqFreeVector(bound_vec);
    }
    return decision.active_vector;
}

bool VirtioConfigMsixVectorSet(VirtioPciLayout* L, u16 msix_entry)
{
    if (L == nullptr || L->common_cfg == nullptr)
        return false;
    Write16(L->common_cfg, kCcMsixConfig, msix_entry);
    const u16 readback = Read16(L->common_cfg, kCcMsixConfig);
    if (msix_entry == kVirtioMsiNoVector)
        return readback == kVirtioMsiNoVector;
    return readback == msix_entry;
}

u8 VirtioBindConfigMsix(VirtioPciLayout* L, u16 msix_entry, void (*handler)())
{
    if (L == nullptr || !L->present || L->common_cfg == nullptr || handler == nullptr ||
        msix_entry == kVirtioMsiNoVector)
        return 0;
    pci::MsixRoute route{};
    auto bind = pci::PciMsixBindSimple(L->addr, msix_entry, handler, &route);
    if (!bind.has_value())
        return 0;
    const u8 vec = bind.value();
    if (!VirtioConfigMsixVectorSet(L, msix_entry))
    {
        (void)VirtioConfigMsixVectorSet(L, kVirtioMsiNoVector);
        // Mask the programmed entry before the vector can be re-granted.
        pci::PciMsixMaskEntry(route.table_base, route.table_size, route.entry_index);
        duetos::arch::IrqFreeVector(vec);
        return 0;
    }
    return vec;
}

namespace
{
struct DeviceCfgCtx
{
    volatile u8* common_cfg;
    volatile u8* device_cfg;
};

u8 DeviceCfgGeneration(void* raw)
{
    const auto* c = static_cast<const DeviceCfgCtx*>(raw);
    return *reinterpret_cast<volatile u8*>(c->common_cfg + kCcConfigGeneration);
}

u32 DeviceCfgRead32(void* raw, u32 offset)
{
    const auto* c = static_cast<const DeviceCfgCtx*>(raw);
    return *reinterpret_cast<volatile u32*>(c->device_cfg + offset);
}
} // namespace

bool VirtioReadDeviceCfg64(const VirtioPciLayout* L, u32 offset, u64* out)
{
    if (L == nullptr || L->common_cfg == nullptr || L->device_cfg == nullptr || out == nullptr || (offset & 3u) != 0u ||
        L->device_cfg_length < 8u || offset > L->device_cfg_length - 8u)
        return false;
    DeviceCfgCtx ctx{L->common_cfg, L->device_cfg};
    const virtio_irq_contract::ConfigReadOps ops{&DeviceCfgGeneration, &DeviceCfgRead32, &ctx};
    return virtio_irq_contract::ReadConfigU64Stable(ops, offset, virtio_irq_contract::kConfigGenerationMaxAttempts,
                                                    out);
}

void VirtioMarkDriverOk(VirtioPciLayout* L)
{
    if (L == nullptr || L->common_cfg == nullptr)
        return;
    const u8 cur = *reinterpret_cast<volatile u8*>(L->common_cfg + kCcDeviceStatus);
    if (VirtioStatusGone(cur))
        return;
    *reinterpret_cast<volatile u8*>(L->common_cfg + kCcDeviceStatus) = static_cast<u8>(cur | kStatusDriverOk);
}

bool VirtioQueueReprogram(VirtioPciLayout* L, VirtioQueue* q)
{
    if (L == nullptr || q == nullptr || !L->present || L->common_cfg == nullptr || L->notify == nullptr ||
        q->desc_phys == mm::kNullFrame || q->avail_phys == mm::kNullFrame || q->used_phys == mm::kNullFrame ||
        q->desc == nullptr || q->avail_hdr == nullptr || q->used_hdr == nullptr || q->queue_size == 0)
        return false;

    Write16(L->common_cfg, kCcQueueSelect, q->queue_index);
    const u16 dev_max = Read16(L->common_cfg, kCcQueueSize);
    if (dev_max == 0 || VirtioMmioGone16(dev_max) || q->queue_size > dev_max)
        return false;

    const u16 notify_off = Read16(L->common_cfg, kCcQueueNotifyOff);
    if (VirtioMmioGone16(notify_off) ||
        !VirtioNotifyOffsetValid(notify_off, L->notify_off_multiplier, L->notify_length))
        return false;

    auto zero_page = [](mm::PhysAddr phys)
    {
        auto* bytes = static_cast<volatile u8*>(mm::PhysToVirt(phys));
        for (u64 i = 0; i < mm::kPageSize; ++i)
            bytes[i] = 0;
    };
    zero_page(q->desc_phys);
    zero_page(q->avail_phys);
    zero_page(q->used_phys);
    q->last_used_idx = 0;
    q->next_avail = 0;
    q->faulted = false;

    Write16(L->common_cfg, kCcQueueSize, q->queue_size);
    Write64(L->common_cfg, kCcQueueDesc, q->desc_phys);
    Write64(L->common_cfg, kCcQueueDriver, q->avail_phys);
    Write64(L->common_cfg, kCcQueueDevice, q->used_phys);
    q->notify_off = notify_off;
    Write16(L->common_cfg, kCcQueueEnable, 1);
    q->up = true;
    return true;
}

void VirtioQueuePublish(VirtioPciLayout* L, VirtioQueue* q, u16 desc_head)
{
    if (L == nullptr || q == nullptr || !q->up || L->notify == nullptr)
        return;
    if (L->common_cfg != nullptr && VirtioStatusGone(*reinterpret_cast<volatile u8*>(L->common_cfg + kCcDeviceStatus)))
        return;

    // Slot in the available ring. `idx` is monotonic; modulo by
    // queue_size when indexing.
    const u16 slot = q->next_avail % q->queue_size;
    q->avail_ring[slot] = desc_head;

    // Spec §2.6.13: writer must publish descriptor content and
    // ring[slot] BEFORE bumping avail->idx, and the device must
    // see the new avail->idx before the notify write. The kernel
    // is single-CPU during this v0 path, but a `mfence` keeps
    // store ordering correct across any CPU model.
    asm volatile("mfence" ::: "memory");
    q->next_avail = static_cast<u16>(q->next_avail + 1);
    q->avail_hdr->idx = q->next_avail;
    asm volatile("mfence" ::: "memory");

    // Notify the device. The notify register address is:
    //   notify_addr = notify_base + (queue_notify_off * notify_off_multiplier)
    // We snapshotted notify_off during VirtioQueueSetup.
    if (L->notify == nullptr || !VirtioNotifyOffsetValid(q->notify_off, L->notify_off_multiplier, L->notify_length))
        return;
    const u64 off = static_cast<u64>(q->notify_off) * L->notify_off_multiplier;
    *reinterpret_cast<volatile u16*>(L->notify + off) = q->queue_index;
}

bool VirtioQueueTryPop(VirtioQueue* q, u32* out_desc_head, u32* out_used_len)
{
    if (q == nullptr || !q->up || q->faulted)
        return false;
    // Acquire: the next_avail load below cannot be hoisted above this one, so a
    // publisher on another CPU that bumped next_avail before the device
    // completed the buffer is never seen stale (a sticky false fault).
    const u16 dev_idx = __atomic_load_n(&q->used_hdr->idx, __ATOMIC_ACQUIRE);
    if (dev_idx == q->last_used_idx)
        return false;
    // The device may complete only buffers the driver published: the used
    // index can lead last_used_idx by at most the outstanding count
    // (next_avail - last_used_idx, u16 wrap-safe), which itself never exceeds
    // queue_size. A larger lead is a forged index: fault the queue instead of
    // replaying up to 65,535 ring entries inside the vq_lock/IRQ drain, and
    // bound a device that keeps bumping idx to the published buffers.
    const u16 pending = static_cast<u16>(dev_idx - q->last_used_idx);
    const u16 outstanding = static_cast<u16>(__atomic_load_n(&q->next_avail, __ATOMIC_ACQUIRE) - q->last_used_idx);
    if (pending > outstanding || pending > q->queue_size)
    {
        q->faulted = true;
        KLOG_WARN_V("drivers/virtio/queue", "used ring index ahead of published buffers; queue faulted",
                    static_cast<u64>(q->queue_index));
        return false;
    }
    // Virtio spec, "Receiving Used Buffers From The Device": enforce read
    // ordering so used_ring[slot] is never speculatively loaded before
    // observing the updated used_hdr->idx.
    asm volatile("lfence" ::: "memory");
    const u16 slot = q->last_used_idx % q->queue_size;
    const u32 id = q->used_ring[slot].id;
    const u32 len = q->used_ring[slot].len;
    // The id is a descriptor index: anything outside the ring is forged.
    if (id >= q->queue_size)
    {
        q->faulted = true;
        KLOG_WARN_V("drivers/virtio/queue", "used ring id outside the ring; queue faulted",
                    static_cast<u64>(q->queue_index));
        return false;
    }
    q->last_used_idx = static_cast<u16>(q->last_used_idx + 1);
    if (out_desc_head != nullptr)
        *out_desc_head = id;
    if (out_used_len != nullptr)
        *out_used_len = len;
    return true;
}

void VirtioQueueTeardown(VirtioQueue* q)
{
    if (q == nullptr)
        return;
    FreeZeroPage(q->dma_device, q->desc_phys);
    FreeZeroPage(q->dma_device, q->avail_phys);
    FreeZeroPage(q->dma_device, q->used_phys);
    *q = {};
}

} // namespace duetos::drivers::virtio
