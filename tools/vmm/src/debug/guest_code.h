// debug::GuestCode over a live WHP partition: the one place where the
// debugger surfaces turn a guest virtual address into a host byte.
#pragma once

#include <utility>
#include <vector>

#include "debug/breakpoints.h"
#include "guest_memory.h"
#include "whp.h"

namespace duetos::vmm
{

class LiveGuestCode final : public debug::GuestCode
{
  public:
    LiveGuestCode(const Partition& part, const GuestMemory& mem, std::vector<debug::ImageSegment> image)
        : m_part(part), m_mem(mem), m_image(std::move(image))
    {
    }

    bool Translate(uint64_t gva, uint64_t& gpa) const override
    {
        // With paging off WHvTranslateGva reports success for any address,
        // also for a higher-half one that means nothing yet.
        return debug::ResolveGva(m_part.PagingOn(0), m_image, gva, gpa,
                                 [this](uint64_t va, uint64_t& pa) { return m_part.TranslateGva(0, va, pa); });
    }
    uint8_t* Byte(uint64_t gpa) const override { return static_cast<uint8_t*>(m_mem.HostPtr(gpa, 1)); }

  private:
    const Partition& m_part;
    const GuestMemory& m_mem;
    const std::vector<debug::ImageSegment> m_image;
};

} // namespace duetos::vmm
