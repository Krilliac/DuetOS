// debug::GuestCode over a live WHP partition: the one place where the
// debugger surfaces turn a guest virtual address into a host byte.
#pragma once

#include "debug/breakpoints.h"
#include "guest_memory.h"
#include "whp.h"

namespace duetos::vmm
{

class LiveGuestCode final : public debug::GuestCode
{
  public:
    LiveGuestCode(const Partition& part, const GuestMemory& mem) : m_part(part), m_mem(mem) {}

    bool Translate(uint64_t gva, uint64_t& gpa) const override
    {
        if (!m_part.PagingOn(0))
        {
            // WHvTranslateGva reports success here for any address, also for
            // a higher-half one that means nothing yet.
            gpa = gva;
            return gva < (1ull << 32);
        }
        return m_part.TranslateGva(0, gva, gpa);
    }
    uint8_t* Byte(uint64_t gpa) const override { return static_cast<uint8_t*>(m_mem.HostPtr(gpa, 1)); }

  private:
    const Partition& m_part;
    const GuestMemory& m_mem;
};

} // namespace duetos::vmm
