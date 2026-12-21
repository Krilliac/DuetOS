#pragma once

#include "util/types.h"

/*
 * DuetOS - xHCI endpoint reclaim sequencer (pure, host-testable).
 *
 * Turns an endpoint whose transfer never completed (device NAKs forever,
 * or its completion was evicted from the event side cache) or failed
 * (stall / babble -> Halted) back into a Stopped endpoint whose TR Dequeue
 * Pointer is the driver's enqueue position. Driven by command completion
 * codes, never by reading the output device context:
 *   Stop Endpoint   Success            -> was Running, now Stopped
 *                   Context State Err  -> Halted or already Stopped:
 *     Reset Endpoint  Success            -> was Halted, now Stopped
 *                     Context State Err  -> already Stopped
 *   Set TR Dequeue  Success            -> reclaimed
 * xHCI 1.2 4.6.8 (Reset Endpoint, Halted only), 4.6.9 (Stop Endpoint),
 * 4.6.10 (Set TR Dequeue, Stopped / Error only). The kernel issuer is
 * XhciEndpointRecover in xhci_xfer.cpp. Context: task.
 */

namespace duetos::drivers::usb::xhci::eprecover
{

inline constexpr u32 kTrbTypeResetEndpoint = 14;
inline constexpr u32 kTrbTypeStopEndpoint = 15;
inline constexpr u32 kTrbTypeSetTrDequeue = 16;
inline constexpr u32 kCcSuccess = 1;
inline constexpr u32 kCcContextStateError = 19;
inline constexpr u32 kCmdNoCompletion = 0xFFFFFFFFu;

/// Control DWORD for Stop / Reset / Set TR Dequeue (xHCI 1.2 6.4.3.7-9):
/// Slot ID bits 31:24, Endpoint ID (DCI) bits 20:16. Type + cycle are
/// added by SubmitCmd.
constexpr u32 EpCmdControl(u8 slot_id, u8 dci)
{
    return (u32(slot_id) << 24) | (u32(dci & 0x1Fu) << 16);
}

/// Set TR Dequeue Pointer parameter: 16-byte-aligned TRB address | SCT=0 | DCS.
constexpr u64 SetTrDequeueParam(u64 ring_phys, u32 idx, u32 cycle)
{
    return ((ring_phys + u64(idx) * 16u) & ~0xFull) | u64(cycle & 1u);
}

enum class Cmd : u8
{
    StopEndpoint,
    ResetEndpoint,
    SetTrDequeue,
};

enum class Outcome : u8
{
    Reclaimed,          // endpoint was Running or Stopped; now Stopped at the new dequeue
    ReclaimedWasHalted, // endpoint was Halted; caller clears the device-side halt
    StopFailed,
    ResetFailed,
    SetDequeueFailed,          // endpoint was Running/Stopped; Set TR Dequeue failed
    SetDequeueFailedWasHalted, // endpoint was Halted and Reset Endpoint succeeded, then Set TR Dequeue failed
};

/// Issue one command; returns its completion code, or kCmdNoCompletion on
/// a submit failure / timeout.
using IssueFn = u32 (*)(void* ctx, Cmd cmd);

/// Run the reclaim sequence: 2 or 3 commands through `issue`.
Outcome Run(IssueFn issue, void* ctx);

constexpr bool Succeeded(Outcome o)
{
    return o == Outcome::Reclaimed || o == Outcome::ReclaimedWasHalted;
}

const char* OutcomeName(Outcome o);

/// Boot self-test: scripted Running / Halted / Stopped / wedged cases.
/// Emits one "[xhci-eprecover-selftest] PASS" line.
void SelfTest();

} // namespace duetos::drivers::usb::xhci::eprecover
