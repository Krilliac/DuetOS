#pragma once

/*
 * DuetOS - staging buffer for a user-supplied datagram on its way into the socket layer.
 *
 * The syscall layers (Linux sendto/sendmsg, native SYS_SOCKET_OP sendto) used to stage at most one Ethernet
 * payload (1500 bytes) on the stack and silently truncate anything longer. UDP datagrams larger than that are
 * now fragmented on TX (ip_fragment.h), so the staging buffer must hold up to the IPv6 datagram maximum.
 * Up to kDgramStageInline bytes live inline; longer ones come from the kernel heap and are freed by the
 * destructor on every exit path.
 *
 * Ownership: the object owns the heap block, is not copyable and not movable. Thread affinity: one task's
 * stack object; Acquire may allocate, so call it in task context with no spinlock held.
 */

#include "mm/kheap.h"
#include "net/ip_fragment.h"
#include "util/types.h"

namespace duetos::net
{

inline constexpr u32 kDgramStageInline = 1500;

class DgramStage
{
  public:
    DgramStage() = default;
    DgramStage(const DgramStage&) = delete;
    DgramStage& operator=(const DgramStage&) = delete;
    ~DgramStage()
    {
        if (heap_ != nullptr)
            mm::KFree(heap_);
    }

    // Returns a buffer of at least `len` bytes, or nullptr when `len` exceeds the largest datagram any family
    // can carry (kIpv6UdpMaxPayload) or the heap is exhausted. May be called once per object.
    u8* Acquire(u64 len)
    {
        if (len <= kDgramStageInline)
            return inline_;
        if (len > kIpv6UdpMaxPayload || heap_ != nullptr)
            return nullptr;
        heap_ = static_cast<u8*>(mm::KMalloc(len));
        return heap_;
    }

  private:
    u8 inline_[kDgramStageInline];
    u8* heap_ = nullptr;
};

} // namespace duetos::net
