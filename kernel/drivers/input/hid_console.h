#pragma once

#include "util/types.h"

/*
 * DuetOS - kernel-owned capture queue for the keys of every local keyboard
 * that is not PS/2 (USB boot and NKRO, Bluetooth, virtio-input), while a
 * kernel-modal prompt (the Security Guard consent prompt) is up.
 *
 * Why: the prompt polls raw device rings (COM1 and the PS/2 ring). Any other
 * keyboard injects decoded KeyEvents into a different ring that only the
 * shell/console consumer reads, so on a machine with no PS/2 controller the
 * local admin could never answer the prompt and it always timed out to deny.
 * While a prompt holds the capture open, HidKeyboardDeliverEvent, which all of
 * them deliver through, offers each newly pressed ASCII key here first; an
 * accepted key is diverted to the prompt and never reaches the shell (the same
 * way the prompt consumes the PS/2 bytes the shell would have read). Remote
 * input (DRSH, RDP) does not come through there and can never answer a prompt.
 *
 * Locks: g_hid_capture_lock (irqsave) guards the ring and the capture flag.
 * Context: HidConsoleOfferChar runs from the HID report path (IRQ / softirq
 * / poller task); Begin / End / TryRead / Pending run in task context.
 * Keys typed before CaptureBegin are never captured, and Begin / End both
 * discard unread keys, so a keystroke made before the prompt can never answer
 * it and keys typed at the prompt never replay into the shell. An Offer that
 * races the End may be dropped (one lost keystroke at disarm): fail-safe.
 */

namespace duetos::drivers::input
{

/// Fixed 64-slot single-lock ring. Host-testable: no kernel dependency.
struct HidCaptureRing
{
    static constexpr u32 kCapacity = 64;
    char buf[kCapacity] = {};
    u32 head = 0;
    u32 tail = 0;

    /// False (key dropped) when full.
    constexpr bool Push(char c) noexcept
    {
        const u32 n = (head + 1u) % kCapacity;
        if (n == tail)
            return false;
        buf[head] = c;
        head = n;
        return true;
    }
    /// 0 when empty.
    constexpr char Pop() noexcept
    {
        if (tail == head)
            return 0;
        const char c = buf[tail];
        tail = (tail + 1u) % kCapacity;
        return c;
    }
    [[nodiscard]] constexpr bool Empty() const noexcept { return head == tail; }
    constexpr void Clear() noexcept { head = tail = 0; }
};

/// The capture state machine (ring + armed flag), separated from the lock so
/// the kernel wrapper and the host test run identical logic.
struct HidCaptureState
{
    HidCaptureRing ring{};
    bool capturing = false;

    constexpr void Begin() noexcept
    {
        ring.Clear();
        capturing = true;
    }
    constexpr void End() noexcept
    {
        capturing = false;
        ring.Clear();
    }
    /// True when the key was consumed (capture is armed).
    constexpr bool Offer(char c) noexcept
    {
        if (!capturing)
            return false;
        (void)ring.Push(c);
        return true;
    }
    constexpr char TryRead() noexcept { return ring.Pop(); }
    [[nodiscard]] constexpr bool Pending() const noexcept { return !ring.Empty(); }
};

/// Arm the capture (clears stale keys). Task context.
void HidConsoleCaptureBegin();
/// Disarm and discard unread keys. Task context.
void HidConsoleCaptureEnd();
/// Offer a translated key. True when it was captured and must NOT be
/// delivered to the shell. Any context.
bool HidConsoleOfferChar(char c);
/// Next captured key, or 0 when none.
char HidConsoleTryReadChar();
/// True when a captured key is waiting (distinguishes "empty" from a 0 key).
bool HidConsolePending();

} // namespace duetos::drivers::input
