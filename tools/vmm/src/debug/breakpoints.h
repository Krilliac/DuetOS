// The decisions behind the VMM's software breakpoints: which are planted,
// who owns a trap, when exception exits are wanted, what gdb is told.
//
// Header-only and free of Windows and WHP types, so tests/host can prove it
// on any build machine (tests/host/test_vmm_breakpoints.cpp). gdb_server.cpp,
// vmm_dbg.cpp, host_stop.cpp and vmm.cpp apply what is decided here.
#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <map>
#include <vector>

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

// One loaded segment of the kernel image: linked at `gva`, loaded at `gpa`.
struct ImageSegment
{
    uint64_t gva = 0;
    uint64_t gpa = 0;
    uint64_t bytes = 0;
};

// Guest virtual -> guest physical. `walk(gva, gpa)` asks the guest's page
// tables and is not used while paging is off.
//
// An address in the kernel image that the guest does not map right now is
// looked up in `image`: the kernel stays where it was loaded. So its code and
// data can be reached while boot.S is still in 32-bit mode, and while a user
// page table without the kernel is active.
template <typename Walk>
bool ResolveGva(bool pagingOn, const std::vector<ImageSegment>& image, uint64_t gva, uint64_t& gpa, Walk&& walk)
{
    if (pagingOn ? walk(gva, gpa) : gva < (1ull << 32))
    {
        if (!pagingOn)
        {
            gpa = gva;
        }
        return true;
    }
    for (const ImageSegment& seg : image)
    {
        if (gva >= seg.gva && gva - seg.gva < seg.bytes)
        {
            gpa = seg.gpa + (gva - seg.gva);
            return true;
        }
    }
    return false;
}

enum class BpState
{
    Planted, // 0xCC is in guest memory
    Pending, // kept; planted as soon as the address can be translated
    Refused, // can never be planted; not kept
};

// One debugger's breakpoints. Not thread-safe: the owner serialises.
//
// An address that has no mapping yet stays in the set and is planted by a
// later Replant(). A planted one is put back at the guest physical address it
// was planted at, so a changed page table cannot leave a 0xCC behind or
// write into another process's page.
class BreakpointSet
{
  public:
    explicit BreakpointSet(const GuestCode& guest, bool armed = true) : m_guest(guest), m_armed(armed) {}

    BpState Insert(uint64_t gva)
    {
        auto it = m_bps.find(gva);
        if (it == m_bps.end())
        {
            it = m_bps.emplace(gva, Entry{}).first;
        }
        const BpState state = Canonical(gva) ? Plant(gva, it->second) : BpState::Refused;
        if (state == BpState::Refused)
        {
            m_bps.erase(it);
        }
        return state;
    }

    bool Remove(uint64_t gva)
    {
        auto it = m_bps.find(gva);
        if (it == m_bps.end())
        {
            return false;
        }
        Restore(it->second);
        m_bps.erase(it);
        return true;
    }

    // Plants every breakpoint that is not in guest memory now: one that was
    // lifted, and a pending one whose address has become reachable. Calls
    // `changed(gva, state)` for each pending one that was settled; one that
    // turns out to be Refused leaves the set.
    template <typename Changed> void Replant(Changed&& changed)
    {
        for (auto it = m_bps.begin(); it != m_bps.end();)
        {
            const uint64_t gva = it->first;
            const bool wasPending = !it->second.resolved;
            const BpState state = Plant(gva, it->second);
            it = state == BpState::Refused ? m_bps.erase(it) : std::next(it);
            if (wasPending && state != BpState::Pending)
            {
                changed(gva, state);
            }
        }
    }
    void Replant()
    {
        Replant([](uint64_t, BpState) {});
    }

    // Puts the original byte back so the instruction can run once; the
    // breakpoint stays in the set until the next Replant().
    bool Lift(uint64_t gva)
    {
        auto it = m_bps.find(gva);
        if (it == m_bps.end() || !it->second.planted)
        {
            return false;
        }
        // Not Restore(): a second address of the same byte must not keep it.
        if (uint8_t* p = m_guest.Byte(it->second.gpa))
        {
            *p = it->second.original;
        }
        it->second.planted = false;
        return true;
    }

    // A set that is not armed keeps its breakpoints out of guest memory: its
    // debugger does not get the traps, so the guest would run into them.
    void SetArmed(bool armed)
    {
        m_armed = armed;
        if (armed)
        {
            Replant();
            return;
        }
        for (auto& [gva, entry] : m_bps)
        {
            Restore(entry);
            entry.resolved = false;
        }
    }

    // True when a trap at `gva` is one of ours. Not while it is lifted: an
    // int3 that the guest runs there then is its own.
    bool Owns(uint64_t gva) const
    {
        auto it = m_bps.find(gva);
        return it != m_bps.end() && it->second.planted;
    }

    // The byte a debugger must see at `gva` instead of our 0xCC.
    uint8_t Original(uint64_t gva, uint8_t current) const
    {
        auto it = m_bps.find(gva);
        return it != m_bps.end() && it->second.planted ? it->second.original : current;
    }

  private:
    static constexpr uint8_t kInt3 = 0xCC;

    struct Entry
    {
        uint64_t gpa = 0;     // valid while resolved
        uint8_t original = 0; // valid while resolved
        bool resolved = false;
        bool planted = false; // false while pending or lifted
    };

    // 48-bit canonical: the kernel runs with 4-level paging.
    static bool Canonical(uint64_t gva)
    {
        const uint64_t top = gva >> 47;
        return top == 0 || top == 0x1ffff;
    }

    BpState Plant(uint64_t gva, Entry& entry)
    {
        if (entry.planted)
        {
            return BpState::Planted;
        }
        uint64_t gpa = entry.gpa;
        if (!entry.resolved && !m_guest.Translate(gva, gpa))
        {
            return BpState::Pending;
        }
        uint8_t* p = m_guest.Byte(gpa);
        if (p == nullptr)
        {
            return BpState::Refused;
        }
        if (!m_armed)
        {
            return BpState::Pending;
        }
        if (!entry.resolved || *p != kInt3) // *p may be new code after a step
        {
            entry.original = *p;
            for (const auto& [otherGva, other] : m_bps)
            {
                if (*p == kInt3 && other.planted && other.gpa == gpa)
                {
                    entry.original = other.original; // *p is that one's 0xCC
                }
            }
        }
        entry.gpa = gpa;
        entry.resolved = true;
        entry.planted = true;
        *p = kInt3;
        return BpState::Planted;
    }

    void Restore(Entry& entry)
    {
        if (!entry.planted)
        {
            return;
        }
        entry.planted = false;
        for (const auto& [gva, other] : m_bps)
        {
            if (other.planted && other.gpa == entry.gpa)
            {
                return; // a second address of the same byte still needs it
            }
        }
        uint8_t* p = m_guest.Byte(entry.gpa);
        if (p != nullptr && *p == kInt3) // else the guest put other code there
        {
            *p = entry.original;
        }
    }

    const GuestCode& m_guest;
    std::map<uint64_t, Entry> m_bps; // by gva
    bool m_armed;
};

// Whether #DB/#BP leave the guest. `gdbStub`: the stub is open.
// `hostClaimed`: vmm_dbg::Claim() is in effect. With neither, nobody would
// answer such an exit, so the guest handles its own; that includes --break
// followed by no Claim(). Except while `lateStep`: a debugger that is gone has
// left a TF in the guest, whose #DB must be caught. The rest is passed on.
constexpr bool WantDebugExits(bool gdbStub, bool hostClaimed, bool lateStep)
{
    return gdbStub || hostClaimed || lateStep;
}

// Whether the guest is held until a gdb client connects.
constexpr bool HoldForGdbClient(bool gdbStub, bool clientAttached, bool hostClaimed)
{
    return gdbStub && !clientAttached && !hostClaimed;
}

// A #DB/#BP exit, or where the vCPU stands when a step ends without one.
struct DebugExit
{
    uint8_t vector = 0; // 1 = #DB, 3 = #BP, 0 = neither
    uint64_t dr6 = 0;   // of a #DB
    uint64_t dr7 = 0;
    uint64_t rip = 0;
    uint64_t rsp = 0;
    bool trapFlag = false; // RFLAGS.TF is set now
};

// What a #DB/#BP exit was. A #BP exits with RIP at the int3, not behind it,
// so `ownBreakpoint` is Owns(RIP) and there is nothing to rewind.
enum class DebugTrap
{
    OwnBreakpoint, // stop here
    OwnStep,       // the single step that was armed is done
    LateStep,      // TF of a step that had ended: nobody waits for it
    GuestInt3,     // the guest's own int3: goes back to the guest
    GuestDebug,    // the guest's own #DB: goes back to the guest
};

// Whether a #DB comes from RFLAGS.TF. DR6.BS says so; a #DB that names no cause
// at all counts too, so that a step is never lost.
constexpr bool IsStepTrap(uint64_t dr6)
{
    constexpr uint64_t kStep = 1ull << 14;
    constexpr uint64_t kOther = 0xF | 1ull << 13 | 1ull << 15; // DR0-DR3, DR access, task switch
    return (dr6 & kStep) != 0 || (dr6 & kOther) == 0;
}

// `lateStep`: TF of an ended step can have raised a #DB here.
constexpr DebugTrap ClassifyDebugTrap(uint8_t vector, uint64_t dr6, bool ownBreakpoint, bool stepArmed, bool lateStep)
{
    if (vector == 3)
    {
        return ownBreakpoint ? DebugTrap::OwnBreakpoint : DebugTrap::GuestInt3;
    }
    if (!IsStepTrap(dr6))
    {
        return DebugTrap::GuestDebug;
    }
    if (stepArmed)
    {
        return DebugTrap::OwnStep;
    }
    return lateStep ? DebugTrap::LateStep : DebugTrap::GuestDebug;
}

// Whether an enabled debug register of the guest hit in the same instruction as
// the debugger's step: that part of the #DB is still the guest's.
constexpr bool GuestHitToo(uint64_t dr6, uint64_t dr7)
{
    for (int i = 0; i < 4; ++i)
    {
        if ((dr6 >> i & 1) != 0 && (dr7 >> (2 * i) & 3) != 0)
        {
            return true;
        }
    }
    return false;
}

// The single step (RFLAGS.TF) that a debugger has begun; one for both, since
// there is one vCPU. Not thread-safe: vCPU thread only.
//
// An interrupt or fault before the stepped instruction saves RFLAGS with TF
// and clears it. If something else stops the guest in that handler, the step is
// over, but TF comes back with the iret, perhaps much later: the late step. It
// is the debugger's, and a kernel that is handed it stops in its own debugger.
// So the place of each such step is kept until its #DB has come.
class SingleStep
{
  public:
    explicit SingleStep(const GuestCode& guest) : m_guest(guest) {}

    // The caller sets TF; the vCPU stands at `rip` with no breakpoint on it.
    void Begin(uint64_t rip, uint64_t rsp)
    {
        m_armed = true;
        m_now = {rip, rsp, PushesFlags(rip)};
    }
    bool Armed() const { return m_armed; }

    // TF of an ended step is still saved somewhere in the guest, so #DB must
    // go on leaving it.
    bool LateExpected() const { return !m_late.empty(); }

    DebugTrap Classify(const DebugExit& at, bool ownBreakpoint) const
    {
        return ClassifyDebugTrap(at.vector, at.dr6, ownBreakpoint, m_armed, FindLate(at) != m_late.end());
    }

    // The guest stops, or a late step came. True when TF, if it is set now, is
    // the debugger's: the caller clears it.
    bool End(const DebugExit& at)
    {
        const bool wasArmed = m_armed;
        m_armed = false;
        const bool stepped = at.vector == 1 && IsStepTrap(at.dr6);
        if (!at.trapFlag && !stepped)
        {
            if (wasArmed)
            {
                m_late.push_back(m_now); // saved by what interrupted the step
            }
            return wasArmed;
        }
        const auto late = FindLate(at);
        if (late == m_late.end())
        {
            if (wasArmed)
            {
                DropPushedTrapFlag(m_now, at);
            }
            return wasArmed;
        }
        // This TF is of the earlier step. An armed step is done too if it was
        // the iret that brought TF back; otherwise it was interrupted itself.
        const Origin was = *late;
        const bool atWas = at.rip == was.rip && at.rsp == was.rsp;
        const bool armedDone = wasArmed && (m_now.Reaches(at) || atWas);
        if (!armedDone || was.OnStack(at))
        {
            m_late.erase(late);
        }
        if (wasArmed && !armedDone)
        {
            m_late.push_back(m_now);
        }
        DropPushedTrapFlag(armedDone ? m_now : was, at);
        return true;
    }

  private:
    struct Origin
    {
        uint64_t rip = 0;
        uint64_t rsp = 0;
        bool pushesFlags = false;

        // Whether `at` is on the stack where the step began, give or take one
        // instruction. Nothing else runs there before the interrupted code goes
        // on: the handler's frame lies below it.
        bool OnStack(const DebugExit& at) const
        {
            constexpr uint64_t kPushed = 8;
            constexpr uint64_t kMaxPopped = 256; // ret n
            return at.rsp - (rsp - kPushed) <= kPushed + kMaxPopped;
        }

        // Whether a step from here can end at `at`: not far behind (an int n
        // and one instruction), or, after a jump, call or return, on the same
        // stack.
        bool Reaches(const DebugExit& at) const
        {
            constexpr uint64_t kMaxAdvance = 2 + 15;
            return at.rip - rip <= kMaxAdvance || OnStack(at);
        }
    };

    std::vector<Origin>::const_iterator FindLate(const DebugExit& at) const
    {
        return std::find_if(m_late.begin(), m_late.end(), [&at](const Origin& from) { return from.Reaches(at); });
    }

    uint8_t* Byte(uint64_t gva) const
    {
        uint64_t gpa = 0;
        return m_guest.Translate(gva, gpa) ? m_guest.Byte(gpa) : nullptr;
    }

    // pushf, with any operand-size or REX prefix.
    bool PushesFlags(uint64_t rip) const
    {
        for (uint64_t i = 0; i < 3; ++i)
        {
            const uint8_t* p = Byte(rip + i);
            if (p == nullptr)
            {
                return false;
            }
            if (*p != 0x66 && (*p & 0xF0) != 0x40)
            {
                return *p == 0x9C;
            }
        }
        return false;
    }

    // A stepped pushf has pushed TF too; a later popf would bring it back.
    void DropPushedTrapFlag(const Origin& from, const DebugExit& at) const
    {
        if (from.pushesFlags && at.rsp < from.rsp && from.rsp - at.rsp <= 8)
        {
            if (uint8_t* p = Byte(at.rsp + 1))
            {
                *p &= 0xFE; // bit 8 of the pushed flags
            }
        }
    }

    const GuestCode& m_guest;
    bool m_armed = false;
    Origin m_now;               // while armed
    std::vector<Origin> m_late; // ended, TF not back yet
};

// The stub's answer to Z0. A pending breakpoint is OK: the stub keeps it and
// plants it later. For an error gdb tells the user and does not resume.
constexpr const char* InsertReply(BpState state)
{
    return state == BpState::Refused ? "E14" : "OK"; // 14 = EFAULT, as for 'm'
}

} // namespace duetos::vmm::debug
