// The decisions behind the VMM's software breakpoints: which are planted,
// who owns a trap, when exception exits are wanted, what gdb is told.
//
// Header-only and free of Windows and WHP types, so tests/host can prove it
// on any build machine (tests/host/test_vmm_breakpoints.cpp). gdb_server.cpp,
// vmm_dbg.cpp, host_stop.cpp and vmm.cpp apply what is decided here.
#pragma once

#include <cstddef>
#include <cstdint>
#include <map>

namespace duetos::vmm::debug
{

// How the breakpoint code reaches guest memory.
struct GuestCode
{
    virtual ~GuestCode() = default;
    // Guest virtual -> guest physical; false while `gva` is not mapped.
    virtual bool Translate(uint64_t gva, uint64_t& gpa) const = 0;
    // Host byte behind `gpa`; nullptr when no guest RAM is there.
    virtual uint8_t* Byte(uint64_t gpa) const = 0;
};

enum class BpState
{
    Planted, // 0xCC is in guest memory
    Pending, // kept; planted as soon as the address can be translated
    Refused, // can never be planted; not kept
};

// One debugger's breakpoints. Not thread-safe: the owner serialises.
class BreakpointSet
{
  public:
    explicit BreakpointSet(const GuestCode& guest) : m_guest(guest) {}

    BpState Insert(uint64_t gva)
    {
        if (m_bps.count(gva) != 0)
        {
            return BpState::Planted;
        }
        uint8_t* p = At(gva);
        if (p == nullptr)
        {
            return BpState::Refused;
        }
        m_bps[gva] = *p;
        *p = kInt3;
        return BpState::Planted;
    }

    bool Remove(uint64_t gva)
    {
        auto it = m_bps.find(gva);
        if (it == m_bps.end())
        {
            return false;
        }
        if (uint8_t* p = At(gva))
        {
            *p = it->second;
        }
        m_bps.erase(it);
        return true;
    }

    // Writes 0xCC again wherever it was lifted.
    void Replant()
    {
        for (const auto& [gva, original] : m_bps)
        {
            if (uint8_t* p = At(gva))
            {
                *p = kInt3;
            }
        }
    }

    // Puts the original byte back so the instruction can run once; the
    // breakpoint stays in the set.
    bool Lift(uint64_t gva)
    {
        auto it = m_bps.find(gva);
        if (it == m_bps.end())
        {
            return false;
        }
        if (uint8_t* p = At(gva))
        {
            *p = it->second;
        }
        return true;
    }

    // True when a trap at `gva` is one of ours.
    bool Owns(uint64_t gva) const { return m_bps.count(gva) != 0; }

    // The byte a debugger must see at `gva` instead of our 0xCC.
    uint8_t Original(uint64_t gva, uint8_t current) const
    {
        auto it = m_bps.find(gva);
        return it != m_bps.end() ? it->second : current;
    }

  private:
    static constexpr uint8_t kInt3 = 0xCC;

    uint8_t* At(uint64_t gva) const
    {
        uint64_t gpa = 0;
        return m_guest.Translate(gva, gpa) ? m_guest.Byte(gpa) : nullptr;
    }

    const GuestCode& m_guest;
    std::map<uint64_t, uint8_t> m_bps; // gva -> original byte
};

// Whether #DB/#BP leave the guest. `gdbStub`: the stub is open.
// `hostClaimed`: vmm_dbg::Claim() is in effect.
constexpr bool WantDebugExits(bool gdbStub, bool /*hostClaimed*/)
{
    return gdbStub;
}

// Whether the guest is held until a gdb client connects.
constexpr bool HoldForGdbClient(bool gdbStub, bool /*clientAttached*/, bool /*hostClaimed*/)
{
    return gdbStub;
}

// What a #DB/#BP exit was, for the host bridge.
enum class DebugTrap
{
    OwnBreakpoint, // rewind RIP by one and stop
    OwnStep,       // the single step that was armed is done
    GuestInt3,     // the guest's own int3: goes back to the guest
    GuestDebug,    // the guest's own #DB: goes back to the guest
};

constexpr DebugTrap ClassifyDebugTrap(uint8_t vector, bool /*ownBreakpointBehindRip*/, bool /*stepArmed*/)
{
    return vector == 3 ? DebugTrap::OwnBreakpoint : DebugTrap::OwnStep;
}

// The stub's answer to Z0.
constexpr const char* InsertReply(BpState /*state*/)
{
    return "OK";
}

} // namespace duetos::vmm::debug
