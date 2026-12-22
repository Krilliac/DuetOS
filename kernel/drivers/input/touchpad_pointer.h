#pragma once

#include "drivers/input/ps2mouse.h"
#include "drivers/input/touchpad.h"
#include "drivers/input/touchpad_hid.h"
#include "util/types.h"

/*
 * DuetOS -- the last step of every precision touchpad path, whatever bus the
 * touchpad is on: gesture actions and the pad's button become MousePackets.
 * Also finds the Input Mode feature that switches a touchpad from mouse
 * reports to finger reports.
 *
 * Pure integer code: no hardware access, no allocation, no locks. One
 * TouchpadPointer belongs to one device and to the task that polls it.
 *
 * GAP: swipes with three or four fingers and pinch zoom give no packet --
 * revisit when the window manager takes gesture actions from a driver.
 */

namespace duetos::drivers::input::touchpad
{

inline constexpr u16 kHidUsageInputMode = 0x0052u;
inline constexpr u8 kInputModeTouchpad = 3u; // "Windows Precision Touchpad collection"
inline constexpr u32 kMaxInputModeReportBytes = 16u;

/// Where the Input Mode value sits in its feature report.
struct InputModeFeature
{
    u8 report_id = 0u;    // 0 = the report has no id byte
    u8 report_bytes = 0u; // payload size without the id byte
    u16 bit_offset = 0u;  // from the start of the payload
    u8 bit_size = 0u;
};

/// Find the Input Mode feature (Digitizers page, usage 0x52). False when the
/// descriptor is malformed, has no such feature, or its report is longer than
/// `kMaxInputModeReportBytes`.
bool FindInputModeFeature(const u8* desc, usize len, InputModeFeature* out) noexcept;

/// Payload that selects finger reports; the other bits stay 0. Returns its
/// length (without the id byte), or 0 when `feature` does not fit.
u32 BuildInputModePayload(const InputModeFeature& feature, u8* out, u32 cap) noexcept;

/// Gesture settings every touchpad path uses. The tracker works on a pad that
/// is 4096 units wide, about 40 units per millimetre: one wheel tick is 3 mm
/// of travel, and the content follows the fingers, as Windows does by default.
CompositorGestureConfig DefaultTouchpadGestures() noexcept;

class TouchpadPointer
{
  public:
    static constexpr u32 kMaxPackets = 2u;

    /// Turn one decoded frame's action and button into 0..2 packets. A tap
    /// gives a press and a release. Holding the pad's button down holds the
    /// left button, or the right one when two fingers were down at the press.
    u32 Translate(const CompositorGestureAction& action, const TouchpadFrame& frame,
                  MousePacket (&out)[kMaxPackets]) noexcept;

    /// Forget all state. Returns true, with a packet, when a button was held
    /// and has to be released for the rest of the system.
    bool Reset(MousePacket* out) noexcept;

  private:
    u8 m_held = 0u;
    i32 m_rest_x = 0; // pointer motion below one pixel, in 1/256 pixel
    i32 m_rest_y = 0;
};

} // namespace duetos::drivers::input::touchpad
