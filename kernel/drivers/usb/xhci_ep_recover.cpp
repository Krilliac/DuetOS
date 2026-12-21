#include "drivers/usb/xhci_ep_recover.h"

#if !defined(DUETOS_HOST_TEST)
#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#endif

namespace duetos::drivers::usb::xhci::eprecover
{

Outcome Run(IssueFn issue, void* ctx)
{
    if (issue == nullptr)
        return Outcome::StopFailed;
    bool was_halted = false;
    const u32 stop_cc = issue(ctx, Cmd::StopEndpoint);
    if (stop_cc == kCcContextStateError)
    {
        // Stop Endpoint is refused on a Halted (or already Stopped) endpoint.
        const u32 reset_cc = issue(ctx, Cmd::ResetEndpoint);
        if (reset_cc == kCcSuccess)
            was_halted = true;
        else if (reset_cc != kCcContextStateError) // CSE here: it was already Stopped
            return Outcome::ResetFailed;
    }
    else if (stop_cc != kCcSuccess)
    {
        return Outcome::StopFailed;
    }
    if (issue(ctx, Cmd::SetTrDequeue) != kCcSuccess)
        return was_halted ? Outcome::SetDequeueFailedWasHalted : Outcome::SetDequeueFailed;
    return was_halted ? Outcome::ReclaimedWasHalted : Outcome::Reclaimed;
}

const char* OutcomeName(Outcome o)
{
    switch (o)
    {
    case Outcome::Reclaimed:
        return "reclaimed";
    case Outcome::ReclaimedWasHalted:
        return "reclaimed-was-halted";
    case Outcome::StopFailed:
        return "stop-endpoint-failed";
    case Outcome::ResetFailed:
        return "reset-endpoint-failed";
    case Outcome::SetDequeueFailed:
        return "set-tr-dequeue-failed";
    case Outcome::SetDequeueFailedWasHalted:
        return "set-tr-dequeue-failed-was-halted";
    }
    return "?";
}

#if !defined(DUETOS_HOST_TEST)
namespace
{

struct Script
{
    const u32* replies;
    u32 count;
    u32 issued;
};

u32 ScriptIssue(void* raw, Cmd)
{
    auto* s = static_cast<Script*>(raw);
    const u32 r = s->issued < s->count ? s->replies[s->issued] : kCmdNoCompletion;
    ++s->issued;
    return r;
}

bool Expect(const u32* replies, u32 count, Outcome want, u32 want_issued)
{
    Script s{replies, count, 0};
    return Run(ScriptIssue, &s) == want && s.issued == want_issued;
}

} // namespace

void SelfTest()
{
    const u32 running[] = {kCcSuccess, kCcSuccess};
    const u32 halted[] = {kCcContextStateError, kCcSuccess, kCcSuccess};
    const u32 halted_deq_fail[] = {kCcContextStateError, kCcSuccess, 5u};
    const u32 stopped[] = {kCcContextStateError, kCcContextStateError, kCcSuccess};
    const u32 wedged[] = {kCmdNoCompletion};
    const bool ok = Expect(running, 2, Outcome::Reclaimed, 2) && Expect(halted, 3, Outcome::ReclaimedWasHalted, 3) &&
                    Expect(halted_deq_fail, 3, Outcome::SetDequeueFailedWasHalted, 3) &&
                    Expect(stopped, 3, Outcome::Reclaimed, 3) && Expect(wedged, 1, Outcome::StopFailed, 1) &&
                    EpCmdControl(3, 4) == 0x03040000u && SetTrDequeueParam(0x12345000ull, 2, 1) == 0x12345021ull;
    if (!ok)
    {
        arch::SerialWrite("[xhci] self-test FAILED: endpoint reclaim sequencer\n");
        KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, 0x74C2u);
        return;
    }
    arch::SerialWrite("[xhci-eprecover-selftest] PASS (running + halted + stopped + wedged)\n");
}
#endif

} // namespace duetos::drivers::usb::xhci::eprecover
