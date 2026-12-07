// test_touchpad_gestures_wave20.cpp -- hosted ASan+UBSan & MSVC /W4 /WX tests
// for Wave 20 Track 9 Precision Touchpad (HID Usage Page 0x0D / PTP):
//   - HID PTP wire report codec & malformed report/frame rejection
//   - Integer square root & pointer acceleration curve
//   - 1-finger pointer motion & 1-finger tap-to-click (time/radius/wrap/button)
//   - Palm rejection (edge zone, oversized area, low confidence, hard-palm latch,
//     edge inward promotion) without disrupting active non-palm pointer motion
//   - 2-finger Scroll2F vs PinchZoom disambiguation (opposed & single-anchored)
//     plus 2-finger right-click tap (simultaneous & staggered liftoff)
//   - 3-finger & 4-finger directional swipes (Left/Right/Up/Down, one-shot latch)
//   - TouchpadSelfTest() PASS verdict captured in g_crypto_serial

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "drivers/input/touchpad.h"

#include <string>

namespace
{

using duetos::i16;
using duetos::i32;
using duetos::u16;
using duetos::u8;
using namespace duetos::drivers::input::touchpad;

TouchpadContact MkContact(u8 id, i32 x, i32 y, i32 w = 80, i32 h = 80, bool tip = true, bool conf = true)
{
    TouchpadContact c{};
    c.contact_id = id;
    c.tip_switch = tip;
    c.confidence = conf;
    c.x = x;
    c.y = y;
    c.width = w;
    c.height = h;
    return c;
}

void WriteI16LE(u8* p, i16 v)
{
    const u16 u = static_cast<u16>(v);
    p[0] = static_cast<u8>(u & 0xFFu);
    p[1] = static_cast<u8>((u >> 8u) & 0xFFu);
}

// ---------------------------------------------------------------------------
// 1. Integer square root & pointer acceleration curve
// ---------------------------------------------------------------------------

void TestISqrtAndAccelerationCurve()
{
    EXPECT_EQ(ISqrt64(0ull), 0u);
    EXPECT_EQ(ISqrt64(1ull), 1u);
    EXPECT_EQ(ISqrt64(2ull), 1u);
    EXPECT_EQ(ISqrt64(16ull), 4u);
    EXPECT_EQ(ISqrt64(100ull), 10u);
    EXPECT_EQ(ISqrt64(200ull), 14u);
    EXPECT_EQ(ISqrt64(1000000ull), 1000u);
    EXPECT_EQ(ISqrt64(1000000000000ull), 1000000u);

    EXPECT_EQ(PointerAccelScaleQ8(0u), 256u);
    EXPECT_EQ(PointerAccelScaleQ8(16u), 256u);
    EXPECT_EQ(PointerAccelScaleQ8(40u), 384u);
    EXPECT_EQ(PointerAccelScaleQ8(64u), 512u);
    EXPECT_EQ(PointerAccelScaleQ8(160u), 768u);
    EXPECT_EQ(PointerAccelScaleQ8(500u), 768u);

    i32 dx = 0;
    i32 dy = 0;
    ApplyPointerAcceleration(1, 0, &dx, &dy);
    EXPECT_EQ(dx, 1);
    EXPECT_EQ(dy, 0);

    i32 slow_dx = 0;
    i32 slow_dy = 0;
    ApplyPointerAcceleration(12, -8, &slow_dx, &slow_dy);
    EXPECT_EQ(slow_dx, 12);
    EXPECT_EQ(slow_dy, -8);

    i32 pos_dx = 0;
    i32 pos_dy = 0;
    i32 neg_dx = 0;
    i32 neg_dy = 0;
    ApplyPointerAcceleration(80, 60, &pos_dx, &pos_dy);
    ApplyPointerAcceleration(-80, -60, &neg_dx, &neg_dy);
    EXPECT_EQ(pos_dx, -neg_dx);
    EXPECT_EQ(pos_dy, -neg_dy);
    EXPECT_TRUE(pos_dx > 160);
    EXPECT_TRUE(pos_dy > 120);
}

// ---------------------------------------------------------------------------
// 2. HID PTP codec & malformed report rejection
// ---------------------------------------------------------------------------

void TestPtpCodecAndMalformedReportRejection()
{
    const TouchpadConfig cfg{};
    TouchpadFrame src{};
    src.contact_count = 5u;
    src.scan_time = 65432u;
    src.button_down = true;
    src.contacts[0] = MkContact(0u, 0, 0, 0, 0, true, true);
    src.contacts[1] = MkContact(1u, 1000, 500, 100, 120, true, true);
    src.contacts[2] = MkContact(2u, 2000, 1000, 120, 130, true, false);
    src.contacts[3] = MkContact(3u, 3000, 1500, 80, 80, false, true);
    src.contacts[4] = MkContact(63u, cfg.max_x, cfg.max_y, 200, 200, true, true);

    u8 wire[kPtpReportBytes]{};
    EXPECT_TRUE(EncodePtpReport(src, wire, kPtpReportBytes));

    TouchpadFrame dst{};
    EXPECT_EQ(DecodePtpReport(wire, kPtpReportBytes, cfg, &dst), DecodeStatus::Ok);
    EXPECT_EQ(dst.contact_count, 5u);
    EXPECT_EQ(dst.scan_time, 65432u);
    EXPECT_TRUE(dst.button_down);
    EXPECT_EQ(dst.contacts[4].contact_id, 63u);
    EXPECT_EQ(dst.contacts[4].x, cfg.max_x);
    EXPECT_EQ(dst.contacts[4].y, cfg.max_y);
    EXPECT_FALSE(dst.contacts[3].tip_switch);
    EXPECT_FALSE(dst.contacts[2].confidence);

    // Null / invalid args & invalid config.
    EXPECT_EQ(DecodePtpReport(nullptr, kPtpReportBytes, cfg, &dst), DecodeStatus::InvalidArg);
    EXPECT_EQ(DecodePtpReport(wire, kPtpReportBytes, cfg, nullptr), DecodeStatus::InvalidArg);

    TouchpadConfig bad_cfg = cfg;
    bad_cfg.max_x = 0;
    EXPECT_FALSE(ValidateConfig(bad_cfg));
    EXPECT_EQ(DecodePtpReport(wire, kPtpReportBytes, bad_cfg, &dst), DecodeStatus::InvalidConfig);

    TouchpadConfig bad_margin = cfg;
    bad_margin.edge_margin = cfg.max_x / 2;
    EXPECT_FALSE(ValidateConfig(bad_margin));

    // Truncated report.
    EXPECT_EQ(DecodePtpReport(wire, kPtpReportBytes - 1u, cfg, &dst), DecodeStatus::TruncatedReport);

    // Reserved Report ID 0.
    u8 bad_id[kPtpReportBytes]{};
    std::memcpy(bad_id, wire, kPtpReportBytes);
    bad_id[0] = 0u;
    EXPECT_EQ(DecodePtpReport(bad_id, kPtpReportBytes, cfg, &dst), DecodeStatus::InvalidReportId);

    // Out-of-bounds contact count (> 5).
    u8 bad_cnt[kPtpReportBytes]{};
    std::memcpy(bad_cnt, wire, kPtpReportBytes);
    bad_cnt[48] = 6u;
    EXPECT_EQ(DecodePtpReport(bad_cnt, kPtpReportBytes, cfg, &dst), DecodeStatus::ContactCountOob);
    bad_cnt[48] = 255u;
    EXPECT_EQ(DecodePtpReport(bad_cnt, kPtpReportBytes, cfg, &dst), DecodeStatus::ContactCountOob);

    // Negative / OOB coordinates.
    u8 bad_x_neg[kPtpReportBytes]{};
    std::memcpy(bad_x_neg, wire, kPtpReportBytes);
    WriteI16LE(&bad_x_neg[1u + 1u], static_cast<i16>(-1));
    EXPECT_EQ(DecodePtpReport(bad_x_neg, kPtpReportBytes, cfg, &dst), DecodeStatus::CoordinateOob);

    u8 bad_x_hi[kPtpReportBytes]{};
    std::memcpy(bad_x_hi, wire, kPtpReportBytes);
    WriteI16LE(&bad_x_hi[1u + 1u], static_cast<i16>(cfg.max_x + 1));
    EXPECT_EQ(DecodePtpReport(bad_x_hi, kPtpReportBytes, cfg, &dst), DecodeStatus::CoordinateOob);

    u8 bad_y_hi[kPtpReportBytes]{};
    std::memcpy(bad_y_hi, wire, kPtpReportBytes);
    WriteI16LE(&bad_y_hi[1u + 3u], static_cast<i16>(cfg.max_y + 1));
    EXPECT_EQ(DecodePtpReport(bad_y_hi, kPtpReportBytes, cfg, &dst), DecodeStatus::CoordinateOob);

    // Negative & OOB dimensions.
    u8 bad_w_neg[kPtpReportBytes]{};
    std::memcpy(bad_w_neg, wire, kPtpReportBytes);
    WriteI16LE(&bad_w_neg[1u + 5u], static_cast<i16>(-5));
    EXPECT_EQ(DecodePtpReport(bad_w_neg, kPtpReportBytes, cfg, &dst), DecodeStatus::InvalidDimension);

    u8 bad_h_hi[kPtpReportBytes]{};
    std::memcpy(bad_h_hi, wire, kPtpReportBytes);
    WriteI16LE(&bad_h_hi[1u + 7u], static_cast<i16>(cfg.max_y + 10));
    EXPECT_EQ(DecodePtpReport(bad_h_hi, kPtpReportBytes, cfg, &dst), DecodeStatus::InvalidDimension);

    // Duplicate contact_id in one frame.
    TouchpadFrame dup{};
    dup.contact_count = 2u;
    dup.contacts[0] = MkContact(4u, 1000, 1000);
    dup.contacts[1] = MkContact(4u, 1500, 1000);
    EXPECT_EQ(ValidateFrame(dup, cfg), DecodeStatus::DuplicateContactId);

    // Malformed report mid-session must not corrupt active tracking state.
    TouchpadTracker tracker(cfg);
    TouchpadFrame f1{};
    f1.contact_count = 1u;
    f1.scan_time = 100u;
    f1.contacts[0] = MkContact(1u, 2000, 1200);
    EXPECT_EQ(tracker.ProcessFrame(f1).kind, TouchpadEventKind::None);

    TouchpadEvent ev{};
    EXPECT_EQ(tracker.ProcessRawReport(bad_cnt, kPtpReportBytes, &ev), DecodeStatus::ContactCountOob);
    EXPECT_EQ(ev.kind, TouchpadEventKind::None);
    EXPECT_EQ(tracker.Stats().rejected_frames, 1ull);
    EXPECT_EQ(tracker.ActiveValidFingerCount(), 1u);

    TouchpadFrame f2{};
    f2.contact_count = 1u;
    f2.scan_time = 200u;
    f2.contacts[0] = MkContact(1u, 2010, 1205);
    const TouchpadEvent move = tracker.ProcessFrame(f2);
    EXPECT_EQ(move.kind, TouchpadEventKind::PointerMove);
    EXPECT_EQ(move.dx, 10);
    EXPECT_EQ(move.dy, 5);
}

// ---------------------------------------------------------------------------
// 3. 1-finger pointer move & tap-to-click
// ---------------------------------------------------------------------------

void TestOneFingerMoveAndTapToClick()
{
    const TouchpadConfig cfg{};
    TouchpadTracker tracker(cfg);

    // Precision move (10, -5) -> 1.0x gain.
    TouchpadFrame f{};
    f.contact_count = 1u;
    f.scan_time = 1000u;
    f.contacts[0] = MkContact(1u, 2000, 1200);
    EXPECT_EQ(tracker.ProcessFrame(f).kind, TouchpadEventKind::None);

    f.scan_time = 1100u;
    f.contacts[0] = MkContact(1u, 2010, 1195);
    const TouchpadEvent slow = tracker.ProcessFrame(f);
    EXPECT_EQ(slow.kind, TouchpadEventKind::PointerMove);
    EXPECT_EQ(slow.dx, 10);
    EXPECT_EQ(slow.dy, -5);

    // Fast flick (+100, 0) -> accelerated (> 200) and exceeds tap_max_move.
    f.scan_time = 1200u;
    f.contacts[0] = MkContact(1u, 2110, 1195);
    const TouchpadEvent fast = tracker.ProcessFrame(f);
    EXPECT_EQ(fast.kind, TouchpadEventKind::PointerMove);
    EXPECT_TRUE(fast.dx > 200);
    EXPECT_EQ(fast.dy, 0);

    // Lifting after large move must NOT emit TapClick.
    f.contact_count = 0u;
    f.scan_time = 1300u;
    EXPECT_EQ(tracker.ProcessFrame(f).kind, TouchpadEventKind::None);

    // Quick 1F tap with small jitter within radius & time budget (via tip_switch==false).
    f.contact_count = 1u;
    f.scan_time = 65400u; // test 16-bit HID scan_time wraparound
    f.contacts[0] = MkContact(2u, 1500, 1000);
    EXPECT_EQ(tracker.ProcessFrame(f).kind, TouchpadEventKind::None);

    f.scan_time = 65500u;
    f.contacts[0] = MkContact(2u, 1510, 1005); // dist ~11 <= 48
    EXPECT_EQ(tracker.ProcessFrame(f).kind, TouchpadEventKind::PointerMove);

    f.scan_time = 200u; // wrapped: (65536 - 65400) + 200 = 336 ticks (33.6 ms <= 200 ms)
    f.contacts[0] = MkContact(2u, 1510, 1005, 80, 80, false, true);
    const TouchpadEvent tap = tracker.ProcessFrame(f);
    EXPECT_EQ(tap.kind, TouchpadEventKind::TapClick);
    EXPECT_EQ(tap.fingers, 1u);

    // 1F hold exceeding tap_max_time_ms (250 ms > 200 ms) must NOT tap.
    f.contact_count = 1u;
    f.scan_time = 1000u;
    f.contacts[0] = MkContact(3u, 1500, 1000);
    EXPECT_EQ(tracker.ProcessFrame(f).kind, TouchpadEventKind::None);

    f.contact_count = 0u;
    f.scan_time = 3500u; // 250 ms
    EXPECT_EQ(tracker.ProcessFrame(f).kind, TouchpadEventKind::None);

    // Physical clickpad press (button_down == true) must NOT emit synthetic TapClick.
    f.contact_count = 1u;
    f.scan_time = 4000u;
    f.button_down = true;
    f.contacts[0] = MkContact(4u, 1500, 1000);
    EXPECT_EQ(tracker.ProcessFrame(f).kind, TouchpadEventKind::None);

    f.contact_count = 0u;
    f.scan_time = 4500u;
    f.button_down = false;
    EXPECT_EQ(tracker.ProcessFrame(f).kind, TouchpadEventKind::None);
}

// ---------------------------------------------------------------------------
// 4. Palm rejection (edge, area, confidence) without disrupting pointer
// ---------------------------------------------------------------------------

void TestPalmRejectionWithoutDisruptingPointer()
{
    const TouchpadConfig cfg{};

    // Pure ClassifyPalm checks.
    EXPECT_EQ(ClassifyPalm(MkContact(1u, 2000, 1200, 80, 80, true, false), cfg), PalmReason::LowConfidence);
    EXPECT_EQ(ClassifyPalm(MkContact(2u, 2000, 1200, 401, 400, true, true), cfg), PalmReason::OversizedArea);
    EXPECT_EQ(ClassifyPalm(MkContact(3u, 100, 1200, 80, 80, true, true), cfg), PalmReason::EdgeZone);
    EXPECT_EQ(ClassifyPalm(MkContact(4u, 3950, 1200, 80, 80, true, true), cfg), PalmReason::EdgeZone);
    // Boundary at edge_margin is valid.
    EXPECT_EQ(ClassifyPalm(MkContact(5u, cfg.edge_margin, 1200, 80, 80, true, true), cfg), PalmReason::None);
    // Inward motion from left edge promotes.
    EXPECT_EQ(ClassifyPalm(MkContact(3u, 200, 1200, 80, 80, true, true), cfg, 100), PalmReason::None);
    // Inward motion from right edge promotes.
    EXPECT_EQ(ClassifyPalm(MkContact(4u, 3850, 1200, 80, 80, true, true), cfg, 3950), PalmReason::None);
    // Finger originating in center that moves into edge is NOT a palm.
    EXPECT_EQ(ClassifyPalm(MkContact(6u, 80, 1200, 80, 80, true, true), cfg, 2000), PalmReason::None);

    // Active pointer continues cleanly while 4 simultaneous palms touch, move, shrink, and lift.
    TouchpadTracker tracker(cfg);
    TouchpadFrame f{};
    f.contact_count = 1u;
    f.scan_time = 100u;
    f.contacts[0] = MkContact(1u, 2000, 1200);
    EXPECT_EQ(tracker.ProcessFrame(f).kind, TouchpadEventKind::None);

    // All 4 palm archetypes land alongside valid finger 1.
    f.contact_count = 5u;
    f.scan_time = 200u;
    f.contacts[0] = MkContact(1u, 2012, 1206);                       // Valid finger (+12, +6)
    f.contacts[1] = MkContact(2u, 60, 1400, 80, 80, true, true);     // Left edge palm
    f.contacts[2] = MkContact(3u, 4020, 1400, 80, 80, true, true);   // Right edge palm
    f.contacts[3] = MkContact(4u, 1500, 1800, 500, 400, true, true); // Oversized palm (200k > 160k)
    f.contacts[4] = MkContact(5u, 2500, 1800, 80, 80, true, false);  // Firmware confidence==false
    const TouchpadEvent ev1 = tracker.ProcessFrame(f);
    EXPECT_EQ(ev1.kind, TouchpadEventKind::PointerMove);
    EXPECT_EQ(ev1.dx, 12);
    EXPECT_EQ(ev1.dy, 6);
    EXPECT_EQ(tracker.ActiveValidFingerCount(), 1u);

    // Oversized palm (ID 4) shrinks slightly below area threshold while still touching:
    // hard-palm latch keeps it suppressed! Edge palms jitter slightly without inward threshold.
    f.scan_time = 300u;
    f.contacts[0] = MkContact(1u, 2022, 1210);                       // Valid finger (+10, +4)
    f.contacts[1] = MkContact(2u, 80, 1400, 80, 80, true, true);     // Inward = 20 < 96
    f.contacts[2] = MkContact(3u, 4000, 1400, 80, 80, true, true);   // Inward = 20 < 96
    f.contacts[3] = MkContact(4u, 1500, 1800, 100, 100, true, true); // Still latched hard_palm!
    f.contacts[4] = MkContact(5u, 2500, 1800, 80, 80, true, true);   // Still latched hard_palm!
    const TouchpadEvent ev2 = tracker.ProcessFrame(f);
    EXPECT_EQ(ev2.kind, TouchpadEventKind::PointerMove);
    EXPECT_EQ(ev2.dx, 10);
    EXPECT_EQ(ev2.dy, 4);
    EXPECT_EQ(tracker.ActiveValidFingerCount(), 1u);

    // Palms lift; pointer continues with zero discontinuity.
    f.contact_count = 1u;
    f.scan_time = 400u;
    f.contacts[0] = MkContact(1u, 2030, 1212); // (+8, +2)
    const TouchpadEvent ev3 = tracker.ProcessFrame(f);
    EXPECT_EQ(ev3.kind, TouchpadEventKind::PointerMove);
    EXPECT_EQ(ev3.dx, 8);
    EXPECT_EQ(ev3.dy, 2);
    EXPECT_TRUE(tracker.Stats().palm_suppressed_contacts >= 8ull);

    // Lift all, then verify edge finger moving inward promotes cleanly without cursor jump.
    f.contact_count = 0u;
    f.scan_time = 500u;
    (void)tracker.ProcessFrame(f);

    f.contact_count = 1u;
    f.scan_time = 600u;
    f.contacts[0] = MkContact(7u, 80, 1200);
    EXPECT_EQ(tracker.ProcessFrame(f).kind, TouchpadEventKind::None);
    EXPECT_EQ(tracker.ActiveValidFingerCount(), 0u);

    f.scan_time = 700u;
    f.contacts[0] = MkContact(7u, 200, 1200); // Inward = 120 >= 96 -> promotes as anchor (no jump)
    EXPECT_EQ(tracker.ProcessFrame(f).kind, TouchpadEventKind::None);
    EXPECT_EQ(tracker.ActiveValidFingerCount(), 1u);

    f.scan_time = 800u;
    f.contacts[0] = MkContact(7u, 212, 1200); // (+12, 0)
    const TouchpadEvent promo_move = tracker.ProcessFrame(f);
    EXPECT_EQ(promo_move.kind, TouchpadEventKind::PointerMove);
    EXPECT_EQ(promo_move.dx, 12);
    EXPECT_EQ(promo_move.dy, 0);
}

// ---------------------------------------------------------------------------
// 5. 2-finger scroll vs pinch-to-zoom disambiguation & 2-finger tap
// ---------------------------------------------------------------------------

void TestTwoFingerScrollVsPinchAndRightClickTap()
{
    const TouchpadConfig cfg{};
    TouchpadTracker tracker(cfg);

    // (a) 2-finger parallel scroll (with slot order swap on frame 2 & odd remainder).
    TouchpadFrame f{};
    f.contact_count = 2u;
    f.scan_time = 100u;
    f.contacts[0] = MkContact(1u, 1600, 1000);
    f.contacts[1] = MkContact(2u, 2100, 1000);
    EXPECT_EQ(tracker.ProcessFrame(f).kind, TouchpadEventKind::None);

    // Sub-threshold motion stays Undecided.
    f.scan_time = 150u;
    f.contacts[0] = MkContact(1u, 1600, 1010);
    f.contacts[1] = MkContact(2u, 2100, 1010);
    EXPECT_EQ(tracker.ProcessFrame(f).kind, TouchpadEventKind::None);

    // Crosses scroll_threshold (24): emits Scroll2F(0, 40).
    f.scan_time = 200u;
    f.contacts[0] = MkContact(1u, 1600, 1040);
    f.contacts[1] = MkContact(2u, 2100, 1040);
    const TouchpadEvent sc1 = tracker.ProcessFrame(f);
    EXPECT_EQ(sc1.kind, TouchpadEventKind::Scroll2F);
    EXPECT_EQ(sc1.dx, 0);
    EXPECT_EQ(sc1.dy, 40);

    // Firmware swaps slot ordering [id=2, id=1]; horizontal + vertical scroll continues smoothly.
    f.scan_time = 250u;
    f.contacts[0] = MkContact(2u, 2120, 1071); // +20, +31
    f.contacts[1] = MkContact(1u, 1620, 1070); // +20, +30 -> sum_y = 61 -> out_y = 30, rem = 1
    const TouchpadEvent sc2 = tracker.ProcessFrame(f);
    EXPECT_EQ(sc2.kind, TouchpadEventKind::Scroll2F);
    EXPECT_EQ(sc2.dx, 20);
    EXPECT_EQ(sc2.dy, 30);

    // Lift after scroll must NOT emit TapClick.
    f.contact_count = 0u;
    f.scan_time = 300u;
    EXPECT_EQ(tracker.ProcessFrame(f).kind, TouchpadEventKind::None);

    // (b) 2-finger opposed spread (zoom in) then pinch (zoom out).
    f.contact_count = 2u;
    f.scan_time = 500u;
    f.contacts[0] = MkContact(1u, 1800, 1200);
    f.contacts[1] = MkContact(2u, 2200, 1200); // initial dist = 400
    EXPECT_EQ(tracker.ProcessFrame(f).kind, TouchpadEventKind::None);

    f.scan_time = 600u;
    f.contacts[0] = MkContact(1u, 1750, 1200);
    f.contacts[1] = MkContact(2u, 2250, 1200); // dist = 500 -> +100/400 = +250 permille
    const TouchpadEvent pz1 = tracker.ProcessFrame(f);
    EXPECT_EQ(pz1.kind, TouchpadEventKind::PinchZoom);
    EXPECT_EQ(pz1.scale_delta_permille, 250);

    f.scan_time = 700u;
    f.contacts[0] = MkContact(1u, 1800, 1200);
    f.contacts[1] = MkContact(2u, 2200, 1200); // dist = 400 -> -100/500 = -200 permille
    const TouchpadEvent pz2 = tracker.ProcessFrame(f);
    EXPECT_EQ(pz2.kind, TouchpadEventKind::PinchZoom);
    EXPECT_EQ(pz2.scale_delta_permille, -200);

    f.contact_count = 0u;
    f.scan_time = 800u;
    EXPECT_EQ(tracker.ProcessFrame(f).kind, TouchpadEventKind::None);

    // (c) Single-finger-anchored pinch (thumb stationary, index spreads).
    f.contact_count = 2u;
    f.scan_time = 1000u;
    f.contacts[0] = MkContact(1u, 1800, 1200);
    f.contacts[1] = MkContact(2u, 2200, 1200); // dist = 400
    EXPECT_EQ(tracker.ProcessFrame(f).kind, TouchpadEventKind::None);

    f.scan_time = 1100u;
    f.contacts[0] = MkContact(1u, 1800, 1200);
    f.contacts[1] = MkContact(2u, 2300, 1200); // dist = 500, dot = 0, radial = 100 > centroid = 50
    const TouchpadEvent pz3 = tracker.ProcessFrame(f);
    EXPECT_EQ(pz3.kind, TouchpadEventKind::PinchZoom);
    EXPECT_EQ(pz3.scale_delta_permille, 250);

    f.contact_count = 0u;
    f.scan_time = 1200u;
    EXPECT_EQ(tracker.ProcessFrame(f).kind, TouchpadEventKind::None);

    // (d) 2-finger tap (right-click) with staggered touchdown (1 -> 2) & liftoff (2 -> 1 -> 0).
    f.contact_count = 1u;
    f.scan_time = 2000u;
    f.contacts[0] = MkContact(1u, 1800, 1200);
    EXPECT_EQ(tracker.ProcessFrame(f).kind, TouchpadEventKind::None);

    f.contact_count = 2u;
    f.scan_time = 2100u;
    f.contacts[0] = MkContact(1u, 1800, 1200);
    f.contacts[1] = MkContact(2u, 2200, 1200);
    EXPECT_EQ(tracker.ProcessFrame(f).kind, TouchpadEventKind::None);

    // One finger lifts first; must NOT emit pointer move.
    f.contact_count = 1u;
    f.scan_time = 2500u;
    f.contacts[0] = MkContact(2u, 2200, 1200);
    EXPECT_EQ(tracker.ProcessFrame(f).kind, TouchpadEventKind::None);

    // Second finger lifts within tap budget -> TapClick(2).
    f.contact_count = 0u;
    f.scan_time = 2600u;
    const TouchpadEvent rclick = tracker.ProcessFrame(f);
    EXPECT_EQ(rclick.kind, TouchpadEventKind::TapClick);
    EXPECT_EQ(rclick.fingers, 2u);
}

// ---------------------------------------------------------------------------
// 6. 3-finger & 4-finger directional swipes
// ---------------------------------------------------------------------------

void TestThreeAndFourFingerDirectionalSwipes()
{
    const TouchpadConfig cfg{};
    TouchpadTracker tracker(cfg);

    auto run_3f_swipe = [&](i32 dx, i32 dy, SwipeDirection expected_dir, bool add_edge_palm)
    {
        TouchpadFrame f{};
        f.contact_count = add_edge_palm ? 4u : 3u;
        f.scan_time = 100u;
        f.contacts[0] = MkContact(1u, 1600, 1200);
        f.contacts[1] = MkContact(2u, 2000, 1200);
        f.contacts[2] = MkContact(3u, 2400, 1200);
        if (add_edge_palm)
        {
            f.contacts[3] = MkContact(9u, 50, 1800); // Edge palm suppressed
        }
        EXPECT_EQ(tracker.ProcessFrame(f).kind, TouchpadEventKind::None);

        // Half-threshold move stays quiet.
        f.scan_time = 200u;
        f.contacts[0].x += dx / 2;
        f.contacts[0].y += dy / 2;
        f.contacts[1].x += dx / 2;
        f.contacts[1].y += dy / 2;
        f.contacts[2].x += dx / 2;
        f.contacts[2].y += dy / 2;
        EXPECT_EQ(tracker.ProcessFrame(f).kind, TouchpadEventKind::None);

        // Full move crosses threshold -> Swipe3F.
        f.scan_time = 300u;
        f.contacts[0].x = 1600 + dx;
        f.contacts[0].y = 1200 + dy;
        f.contacts[1].x = 2000 + dx;
        f.contacts[1].y = 1200 + dy;
        f.contacts[2].x = 2400 + dx;
        f.contacts[2].y = 1200 + dy;
        const TouchpadEvent sw = tracker.ProcessFrame(f);
        EXPECT_EQ(sw.kind, TouchpadEventKind::Swipe3F);
        EXPECT_EQ(sw.direction, expected_dir);

        // Continued motion & staggered liftoff remain suppressed until all fingers lift.
        f.scan_time = 400u;
        f.contacts[0].x += dx / 2;
        f.contacts[1].x += dx / 2;
        f.contacts[2].x += dx / 2;
        EXPECT_EQ(tracker.ProcessFrame(f).kind, TouchpadEventKind::None);

        f.contact_count = 1u;
        f.scan_time = 450u;
        EXPECT_EQ(tracker.ProcessFrame(f).kind, TouchpadEventKind::None);

        f.contact_count = 0u;
        f.scan_time = 500u;
        EXPECT_EQ(tracker.ProcessFrame(f).kind, TouchpadEventKind::None);
    };

    run_3f_swipe(-300, 20, SwipeDirection::Left, false);
    run_3f_swipe(300, -15, SwipeDirection::Right, true);
    run_3f_swipe(10, -280, SwipeDirection::Up, false);
    run_3f_swipe(-10, 280, SwipeDirection::Down, false);

    // 4-finger swipe Left & Down.
    auto run_4f_swipe = [&](i32 dx, i32 dy, SwipeDirection expected_dir)
    {
        TouchpadFrame f{};
        f.contact_count = 4u;
        f.scan_time = 100u;
        f.contacts[0] = MkContact(1u, 1200, 1200);
        f.contacts[1] = MkContact(2u, 1600, 1200);
        f.contacts[2] = MkContact(3u, 2000, 1200);
        f.contacts[3] = MkContact(4u, 2400, 1200);
        EXPECT_EQ(tracker.ProcessFrame(f).kind, TouchpadEventKind::None);

        f.scan_time = 250u;
        for (u8 i = 0u; i < 4u; ++i)
        {
            f.contacts[i].x += dx;
            f.contacts[i].y += dy;
        }
        const TouchpadEvent sw = tracker.ProcessFrame(f);
        EXPECT_EQ(sw.kind, TouchpadEventKind::Swipe4F);
        EXPECT_EQ(sw.direction, expected_dir);

        f.contact_count = 0u;
        f.scan_time = 350u;
        EXPECT_EQ(tracker.ProcessFrame(f).kind, TouchpadEventKind::None);
    };

    run_4f_swipe(-300, 0, SwipeDirection::Left);
    run_4f_swipe(0, 300, SwipeDirection::Down);
}

// ---------------------------------------------------------------------------
// 7. TouchpadSelfTest() serial verdict check
// ---------------------------------------------------------------------------

void TestSelfTestOutputInSerial()
{
    g_crypto_serial.clear();
    TouchpadSelfTest();
    EXPECT_NE(g_crypto_serial.find("[touchpad-selftest] PASS ("), std::string::npos);
    EXPECT_EQ(g_crypto_serial.find("FAIL"), std::string::npos);
}

} // namespace

int main()
{
    TestISqrtAndAccelerationCurve();
    TestPtpCodecAndMalformedReportRejection();
    TestOneFingerMoveAndTapToClick();
    TestPalmRejectionWithoutDisruptingPointer();
    TestTwoFingerScrollVsPinchAndRightClickTap();
    TestThreeAndFourFingerDirectionalSwipes();
    TestSelfTestOutputInSerial();
    return ::duetos_host_test::finish_main("touchpad_gestures_wave20");
}
