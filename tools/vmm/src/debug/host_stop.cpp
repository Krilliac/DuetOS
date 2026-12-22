// host_stop.cpp — Host-attach guest-stop implementation.
// See host_stop.h for the ownership model and thread-safety contract.
#include "debug/host_stop.h"

#include <chrono>
#include <cstdio>
#include <intrin.h>
#include <thread>

#include "vmm.h"

namespace duetos::vmm
{

// ---------------------------------------------------------------------------
// Global definitions
// ---------------------------------------------------------------------------

GuestStopState       g_stop_state;
std::atomic<bool>    g_hostAttachOwns{false};

bool HostAttachOwnsDebug()
{
    return g_hostAttachOwns.load(std::memory_order_acquire);
}

void HostBridge::SetArmed(bool armed)
{
    std::lock_guard<std::mutex> lk(mutex);
    runAfterStep = false;
    bps.SetArmed(armed);
}

void HostBridge::PlantPending()
{
    std::lock_guard<std::mutex> lk(mutex);
    bps.Replant([](uint64_t gva, debug::BpState state)
                { std::fprintf(stderr, "[vmm/host-stop] pending breakpoint at 0x%llx %s\n", (unsigned long long)gva,
                               state == debug::BpState::Planted ? "is set now" : "cannot be set: no RAM there"); });
}

// ---------------------------------------------------------------------------
// HandleHostStop
// ---------------------------------------------------------------------------

bool HandleHostStop(Vmm& vmm, const WHV_RUN_VP_EXIT_CONTEXT& exit)
{
    const uint8_t et = exit.VpException.ExceptionType;

    // Only handle #BP (3) and #DB single-step (1).
    if (et != 1 && et != 3)
    {
        return false;
    }

    Partition& part = vmm.DbgPartition();

    HostBridge& bridge = vmm.DbgHostBridge();

    const debug::DebugExit at = vmm.DbgExitState(exit);
    debug::DebugTrap trap;
    {
        std::lock_guard<std::mutex> lk(bridge.mutex);
        trap = vmm.DbgStep().Classify(at, bridge.bps.Owns(at.rip));
        if (vmm.DbgStep().Armed() && trap != debug::DebugTrap::GuestDebug)
        {
            bridge.bps.Replant(); // whatever was lifted for the step
        }
    }
    if (trap == debug::DebugTrap::GuestDebug)
    {
        part.DeliverGuestDebugTrap(0, exit.VpException.ExceptionParameter);
        return true; // an armed step goes on
    }
    vmm.EndStep(at);
    if (et == 1 && debug::GuestHitToo(at.dr6, at.dr7))
    {
        part.DeliverGuestDebugTrap(0, exit.VpException.ExceptionParameter); // when the guest resumes
    }
    if (trap == debug::DebugTrap::LateStep)
    {
        return true;
    }
    const bool runOn = bridge.runAfterStep && trap == debug::DebugTrap::OwnStep;
    bridge.runAfterStep = false;
    if (runOn)
    {
        return true; // past the breakpoint that Run() started from
    }
    if (trap == debug::DebugTrap::GuestInt3)
    {
        part.DeliverGuestInt3(0, exit.VpContext); // when the guest resumes
    }

    // Snapshot the full register set into g_stop_state.
    // Layout mirrors the GDB stub's kRegs array: rax rbx rcx rdx rsi rdi
    // rbp rsp r8-r15, rip, rflags, cr2, cr3.
    {
        constexpr WHV_REGISTER_NAME kNames[] = {
            WHvX64RegisterRax,    WHvX64RegisterRbx,
            WHvX64RegisterRcx,    WHvX64RegisterRdx,
            WHvX64RegisterRsi,    WHvX64RegisterRdi,
            WHvX64RegisterRbp,    WHvX64RegisterRsp,
            WHvX64RegisterR8,     WHvX64RegisterR9,
            WHvX64RegisterR10,    WHvX64RegisterR11,
            WHvX64RegisterR12,    WHvX64RegisterR13,
            WHvX64RegisterR14,    WHvX64RegisterR15,
            WHvX64RegisterRip,    WHvX64RegisterRflags,
            WHvX64RegisterCr2,    WHvX64RegisterCr3,
        };
        constexpr uint32_t kN =
            static_cast<uint32_t>(sizeof(kNames) / sizeof(kNames[0]));

        WHV_REGISTER_VALUE v[kN] = {};
        part.GetRegisters(0, kNames, kN, v);

        g_stop_state.rax    = v[0].Reg64;
        g_stop_state.rbx    = v[1].Reg64;
        g_stop_state.rcx    = v[2].Reg64;
        g_stop_state.rdx    = v[3].Reg64;
        g_stop_state.rsi    = v[4].Reg64;
        g_stop_state.rdi    = v[5].Reg64;
        g_stop_state.rbp    = v[6].Reg64;
        g_stop_state.rsp    = v[7].Reg64;
        g_stop_state.r8     = v[8].Reg64;
        g_stop_state.r9     = v[9].Reg64;
        g_stop_state.r10    = v[10].Reg64;
        g_stop_state.r11    = v[11].Reg64;
        g_stop_state.r12    = v[12].Reg64;
        g_stop_state.r13    = v[13].Reg64;
        g_stop_state.r14    = v[14].Reg64;
        g_stop_state.r15    = v[15].Reg64;
        g_stop_state.rip    = v[16].Reg64;
        g_stop_state.rflags = v[17].Reg64;
        g_stop_state.cr2    = v[18].Reg64;
        g_stop_state.cr3    = v[19].Reg64;
    }

    g_stop_state.stop_reason = et;

    // Symbolise RIP.
    {
        std::string sym = vmm.DbgSymbols().Symbolize(g_stop_state.rip);
        std::snprintf(g_stop_state.rip_sym, sizeof(g_stop_state.rip_sym),
                      "%s", sym.c_str());
    }

    std::fprintf(stderr,
                 "[vmm/host-stop] guest stopped: rip=%s reason=%u "
                 "(call vmm_dbg::Run() / Step() to resume)\n",
                 g_stop_state.rip_sym,
                 static_cast<unsigned>(et));
    std::fflush(stderr);

    // Publish the stop to the host thread BEFORE invoking __debugbreak,
    // so that when VS halts the VMM the Watch window shows
    // g_stop_state.stopped == true (consistent with the stderr sentinel
    // above).  All other fields were written before this store; the
    // release-store publishes them as a unit.
    g_stop_state.stopped.store(true, std::memory_order_release);

    // Signal VS (or any attached native debugger) that the guest has
    // stopped.  The IsDebuggerPresent() guard is critical: headless /
    // CI runs must not crash on this path.
    if (IsDebuggerPresent())
    {
        __debugbreak();
    }

    // Spin until the host calls Step() or Run(), which clear `stopped`.
    while (g_stop_state.stopped.load(std::memory_order_acquire))
    {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }

    if (!HostAttachOwnsDebug())
    {
        return true; // released while stopped: Vmm::SyncDebugOwner() hands over
    }
    bool lifted = false;
    {
        std::lock_guard<std::mutex> lk(bridge.mutex);
        bridge.bps.Replant(); // set during this stop
        lifted = bridge.bps.Lift(part.GetRip(0));
    }
    if (g_stop_state.step || lifted)
    {
        bridge.runAfterStep = !g_stop_state.step;
        vmm.BeginStep();
    }
    return true;
}

} // namespace duetos::vmm
