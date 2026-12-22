// tests/host/test_bt_hogp.cpp
//
// HID-over-GATT end to end on the host: GattClientSession discovers a
// HID service whose Report Map is longer than ATT_MTU - 1 (Read + Read
// Blob), reads each Report Reference, subscribes every Input report, and
// hands the map to the HID layer's report-descriptor decoder. Then
// keyboard / mouse / gamepad notifications are routed by Report ID, the
// generic ReadCharacteristic / WriteCharacteristic API is exercised, and
// hostile servers (endless Read Blob, denied Report Map) are survived.
// Classic HIDP with an attached descriptor is covered at the end.

#include "host_test_helper.h"

#include "crypto_host_shims.h"

#include "drivers/input/hid_gamepad.h"
#include "drivers/input/hid_keyboard.h"
#include "drivers/input/ps2kbd.h"
#include "log/klog.h"
#include "net/bluetooth/gatt.h"
#include "net/bluetooth/hid.h"
#include "net/bluetooth/hid_report_desc.h"
#include "sync/spinlock.h"

#include <cstring>
#include <vector>

// Fail the expectation and leave the current void test function.
#define REQUIRE(cond)                                                                                                  \
    do                                                                                                                 \
    {                                                                                                                  \
        EXPECT_TRUE(cond);                                                                                             \
        if (!(cond))                                                                                                   \
            return;                                                                                                    \
    } while (0)

namespace
{

duetos::u32 g_kbd_events = 0u;
duetos::drivers::input::KeyEvent g_last_kbd{};

const char* LowerMap()
{
    static char map[256] = {};
    map[0x1E] = 'a';
    map[0x30] = 'b';
    map[0x2E] = 'c';
    return map;
}

} // namespace

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{0u};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
} // namespace duetos::core

namespace duetos::drivers::input
{
const char* Ps2KeyboardActiveLowerMap()
{
    return LowerMap();
}
const char* Ps2KeyboardActiveUpperMap()
{
    return LowerMap();
}
const Keymap& Ps2KeyboardActiveKeymap()
{
    static const Keymap map{KeyboardLayout::US, Ps2KeyboardActiveLowerMap(), Ps2KeyboardActiveUpperMap(), nullptr};
    return map;
}
void KeyboardInjectEvent(const KeyEvent& ev)
{
    g_last_kbd = ev;
    ++g_kbd_events;
}
} // namespace duetos::drivers::input

using namespace duetos;
using namespace duetos::net::bluetooth;

namespace
{

// Composite report map: keyboard (ID 1), 16-bit mouse + wheel + AC Pan
// (ID 2), gamepad (ID 4: 16 buttons, hat, X/Y/Z/Rz) with rumble output
// (ID 5). 220+ bytes: needs Read + ten Read Blobs at ATT_MTU 23.
const u8 kMap[] = {
    // Keyboard, report ID 1
    0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0x85, 0x01, 0x05, 0x07, 0x19, 0xE0, 0x29, 0xE7, 0x15, 0x00, 0x25, 0x01, 0x75,
    0x01, 0x95, 0x08, 0x81, 0x02, 0x75, 0x08, 0x95, 0x01, 0x81, 0x01, 0x95, 0x06, 0x75, 0x08, 0x15, 0x00, 0x26, 0xFF,
    0x00, 0x19, 0x00, 0x2A, 0xFF, 0x00, 0x81, 0x00, 0xC0,
    // Mouse, report ID 2
    0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x85, 0x02, 0x09, 0x01, 0xA1, 0x00, 0x05, 0x09, 0x19, 0x01, 0x29, 0x10, 0x15,
    0x00, 0x25, 0x01, 0x95, 0x10, 0x75, 0x01, 0x81, 0x02, 0x05, 0x01, 0x16, 0x01, 0x80, 0x26, 0xFF, 0x7F, 0x75, 0x10,
    0x95, 0x02, 0x09, 0x30, 0x09, 0x31, 0x81, 0x06, 0x15, 0x81, 0x25, 0x7F, 0x75, 0x08, 0x95, 0x01, 0x09, 0x38, 0x81,
    0x06, 0x05, 0x0C, 0x0A, 0x38, 0x02, 0x95, 0x01, 0x81, 0x06, 0xC0, 0xC0,
    // Gamepad, report ID 4 (+ rumble output ID 5)
    0x05, 0x01, 0x09, 0x05, 0xA1, 0x01, 0x85, 0x04, 0x05, 0x09, 0x19, 0x01, 0x29, 0x10, 0x15, 0x00, 0x25, 0x01, 0x75,
    0x01, 0x95, 0x10, 0x81, 0x02, 0x05, 0x01, 0x09, 0x39, 0x15, 0x00, 0x25, 0x07, 0x35, 0x00, 0x46, 0x3B, 0x01, 0x65,
    0x14, 0x75, 0x04, 0x95, 0x01, 0x81, 0x42, 0x75, 0x04, 0x95, 0x01, 0x81, 0x03, 0x05, 0x01, 0x09, 0x30, 0x09, 0x31,
    0x09, 0x32, 0x09, 0x35, 0x15, 0x00, 0x26, 0xFF, 0x00, 0x75, 0x08, 0x95, 0x04, 0x81, 0x02, 0x85, 0x05, 0x05, 0x0F,
    0x09, 0x70, 0x09, 0x70, 0x15, 0x00, 0x26, 0xFF, 0x00, 0x75, 0x08, 0x95, 0x02, 0x91, 0x02, 0xC0};

// 5-button mouse with 8-bit X/Y/Wheel, no report ID.
const u8 kWheelMouse[] = {0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x09, 0x01, 0xA1, 0x00, 0x05, 0x09, 0x19,
                          0x01, 0x29, 0x05, 0x15, 0x00, 0x25, 0x01, 0x95, 0x05, 0x75, 0x01, 0x81, 0x02,
                          0x95, 0x01, 0x75, 0x03, 0x81, 0x01, 0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x09,
                          0x38, 0x15, 0x81, 0x25, 0x7F, 0x75, 0x08, 0x95, 0x03, 0x81, 0x06, 0xC0, 0xC0};

struct Pointer
{
    int calls = 0;
    u16 acl = 0;
    HidMouseInput last{};
} g_ptr;

struct Pad
{
    int calls = 0;
    std::vector<u8> last;
} g_pad;

void PointerSink(void*, u16 acl, const HidMouseInput& m)
{
    ++g_ptr.calls;
    g_ptr.acl = acl;
    g_ptr.last = m;
}

void GamepadSink(void*, u16, const u8* report, u32 len)
{
    ++g_pad.calls;
    g_pad.last.assign(report, report + len);
}

// Fake peripheral: a GattServerTable for everything except the Report
// Map value, which the test serves itself (it is longer than the table's
// per-attribute storage) so Read Blob is exercised for real.
struct Peripheral
{
    GattServerTable srv;
    GattClientSession cli;
    u16 map_handle = 0;
    bool map_denied = false;
    bool endless = false; // hostile: every Read Blob returns a full chunk
    int blob_reqs = 0;
    u16 r_kbd = 0, r_mouse = 0, r_pad = 0, r_out = 0;
    u16 c_kbd = 0, c_mouse = 0, c_pad = 0;
};

Peripheral* g_p = nullptr;

void ServeMap(Peripheral& p, const u8* pdu, u32 len)
{
    const u8 op = pdu[0];
    u16 handle = 0, offset = 0;
    if (op == kAttOpReadReq)
    {
        if (!AttDecodeReadReq(pdu, len, &handle))
            return;
    }
    else if (!AttDecodeReadBlobReq(pdu, len, &handle, &offset))
    {
        return;
    }
    else
    {
        ++p.blob_reqs;
    }
    u8 rsp[64];
    u32 rl = 0;
    if (p.map_denied)
    {
        const AttErrorRsp err{op, handle, kAttErrReadNotPermitted};
        (void)AttEncodeErrorRsp(err, rsp, sizeof(rsp), &rl);
        (void)p.cli.HandleAttPdu(rsp, rl);
        return;
    }
    const u16 chunk_max = static_cast<u16>(p.cli.Mtu() - 1u);
    if (p.endless)
    {
        u8 junk[64];
        std::memset(junk, 0x41, sizeof(junk));
        if (op == kAttOpReadReq)
            (void)AttEncodeReadRsp(junk, chunk_max, rsp, sizeof(rsp), &rl);
        else
            (void)AttEncodeReadBlobRsp(junk, chunk_max, rsp, sizeof(rsp), &rl);
        (void)p.cli.HandleAttPdu(rsp, rl);
        return;
    }
    if (offset > sizeof(kMap))
    {
        const AttErrorRsp err{op, handle, kAttErrInvalidOffset};
        (void)AttEncodeErrorRsp(err, rsp, sizeof(rsp), &rl);
        (void)p.cli.HandleAttPdu(rsp, rl);
        return;
    }
    const u32 remain = static_cast<u32>(sizeof(kMap)) - offset;
    const u16 n = static_cast<u16>(remain < chunk_max ? remain : chunk_max);
    if (op == kAttOpReadReq)
        (void)AttEncodeReadRsp(kMap + offset, n, rsp, sizeof(rsp), &rl);
    else
        (void)AttEncodeReadBlobRsp(kMap + offset, n, rsp, sizeof(rsp), &rl);
    (void)p.cli.HandleAttPdu(rsp, rl);
}

bool ClientTx(void*, u16, const u8* pdu, u32 len)
{
    Peripheral& p = *g_p;
    if (len >= 3u && (pdu[0] == kAttOpReadReq || pdu[0] == kAttOpReadBlobReq) &&
        static_cast<u16>(pdu[1] | (pdu[2] << 8)) == p.map_handle)
    {
        ServeMap(p, pdu, len);
        return true;
    }
    if (pdu[0] == kAttOpHandleValueCfm)
        return true;
    u8 rsp[256];
    u32 rl = 0;
    if (p.srv.HandleAttRequest(pdu, len, rsp, sizeof(rsp), &rl) && rl > 0u)
        (void)p.cli.HandleAttPdu(rsp, rl);
    return true;
}

void BuildPeripheral(Peripheral& p)
{
    p.srv.Clear();
    p.srv.SetMtu(23u);
    u16 h = 0, dummy = 0;
    const u8 zeros[8] = {};
    const u8 one[1] = {0};
    EXPECT_TRUE(p.srv.AddPrimaryService16(kGattUuidHidService, &h));
    EXPECT_TRUE(
        p.srv.AddCharacteristic16(kGattPropRead, kGattUuidHidReportMap, kGattPermRead, one, 1u, &h, &p.map_handle));
    const u8 rr_kbd[2] = {1, kGattHidReportInput};
    const u8 rr_mouse[2] = {2, kGattHidReportInput};
    const u8 rr_pad[2] = {4, kGattHidReportInput};
    const u8 rr_out[2] = {5, kGattHidReportOutput};
    const auto rr_uuid = GattUuid::From16(kGattUuidReportRef);
    EXPECT_TRUE(p.srv.AddCharacteristic16(static_cast<u8>(kGattPropRead | kGattPropNotify), kGattUuidHidReport,
                                          kGattPermRead, zeros, 8u, &h, &p.r_kbd));
    EXPECT_TRUE(p.srv.AddCccd(&p.c_kbd));
    EXPECT_TRUE(p.srv.AddAttribute(rr_uuid, kGattPermRead, rr_kbd, 2u, &dummy));
    EXPECT_TRUE(p.srv.AddCharacteristic16(static_cast<u8>(kGattPropRead | kGattPropNotify), kGattUuidHidReport,
                                          kGattPermRead, zeros, 8u, &h, &p.r_mouse));
    EXPECT_TRUE(p.srv.AddCccd(&p.c_mouse));
    EXPECT_TRUE(p.srv.AddAttribute(rr_uuid, kGattPermRead, rr_mouse, 2u, &dummy));
    EXPECT_TRUE(p.srv.AddCharacteristic16(static_cast<u8>(kGattPropRead | kGattPropNotify), kGattUuidHidReport,
                                          kGattPermRead, zeros, 7u, &h, &p.r_pad));
    EXPECT_TRUE(p.srv.AddCccd(&p.c_pad));
    EXPECT_TRUE(p.srv.AddAttribute(rr_uuid, kGattPermRead, rr_pad, 2u, &dummy));
    EXPECT_TRUE(p.srv.AddCharacteristic16(static_cast<u8>(kGattPropRead | kGattPropWrite | kGattPropWriteNoRsp),
                                          kGattUuidHidReport, static_cast<u8>(kGattPermRead | kGattPermWrite), zeros,
                                          2u, &h, &p.r_out));
    EXPECT_TRUE(p.srv.AddAttribute(rr_uuid, kGattPermRead, rr_out, 2u, &dummy));
}

void Notify(Peripheral& p, u16 handle, const u8* v, u16 n)
{
    u8 pdu[64];
    u32 len = 0;
    EXPECT_TRUE(AttEncodeHandleValueNtf(handle, v, n, pdu, sizeof(pdu), &len));
    (void)p.cli.HandleAttPdu(pdu, len);
}

u16 CccdValue(Peripheral& p, u16 h)
{
    const GattAttribute* a = p.srv.FindByHandle(h);
    if (a == nullptr || a->value_len < 2u)
        return 0xFFFF;
    return static_cast<u16>(a->value[0] | (a->value[1] << 8));
}

void TestReadBlobCodec()
{
    u8 b[64];
    u32 n = 0;
    EXPECT_TRUE(AttEncodeReadBlobReq(0x0010, 0x0016, b, sizeof(b), &n));
    EXPECT_EQ(n, 5u);
    EXPECT_EQ(b[0], kAttOpReadBlobReq);
    u16 h = 0, off = 0;
    EXPECT_TRUE(AttDecodeReadBlobReq(b, n, &h, &off));
    EXPECT_EQ(h, 0x0010);
    EXPECT_EQ(off, 0x0016);
    EXPECT_FALSE(AttDecodeReadBlobReq(b, 4, &h, &off));
    EXPECT_FALSE(AttEncodeReadBlobReq(0, 0, b, sizeof(b), &n));
    b[1] = 0;
    b[2] = 0;
    EXPECT_FALSE(AttDecodeReadBlobReq(b, 5, &h, &off)); // handle 0
    const u8 v[3] = {1, 2, 3};
    EXPECT_TRUE(AttEncodeReadBlobRsp(v, 3, b, sizeof(b), &n));
    const u8* out = nullptr;
    u16 ol = 0;
    EXPECT_TRUE(AttDecodeReadBlobRsp(b, n, &out, &ol));
    EXPECT_EQ(ol, 3);
    EXPECT_EQ(out[2], 3);
    EXPECT_FALSE(AttEncodeReadBlobRsp(v, 3, b, 3, &n));
    EXPECT_FALSE(AttDecodeReadRsp(b, n, &out, &ol)); // wrong opcode

    // Server side: Read Blob past a 40-byte value with MTU 23.
    static GattServerTable srv;
    srv.Clear();
    srv.SetMtu(23u);
    u16 sh = 0, vh = 0;
    u8 val[40];
    for (u32 i = 0; i < sizeof(val); ++i)
        val[i] = static_cast<u8>(i);
    EXPECT_TRUE(srv.AddPrimaryService16(0x180A, &sh));
    EXPECT_TRUE(srv.AddCharacteristic16(kGattPropRead, 0x2A29, kGattPermRead, val, sizeof(val), &sh, &vh));
    u8 req[8], rsp[64];
    u32 rl = 0, ql = 0;
    EXPECT_TRUE(AttEncodeReadBlobReq(vh, 22, req, sizeof(req), &ql));
    EXPECT_TRUE(srv.HandleAttRequest(req, ql, rsp, sizeof(rsp), &rl));
    EXPECT_EQ(rsp[0], kAttOpReadBlobRsp);
    EXPECT_EQ(rl, 1u + 18u);
    EXPECT_EQ(rsp[1], 22);
    EXPECT_TRUE(AttEncodeReadBlobReq(vh, 41, req, sizeof(req), &ql));
    EXPECT_TRUE(srv.HandleAttRequest(req, ql, rsp, sizeof(rsp), &rl));
    EXPECT_EQ(rsp[0], kAttOpErrorRsp);
    EXPECT_EQ(rsp[4], kAttErrInvalidOffset);
}

void TestHogpEndToEnd()
{
    static Peripheral p;
    g_p = &p;
    BuildPeripheral(p);
    constexpr u16 kAcl = 0x0040;
    BtHidInit();
    BtHidUnregister(kAcl);
    BtHidSetPointerSink(PointerSink, nullptr);
    BtHidSetGamepadSink(GamepadSink, nullptr);

    p.cli.Reset(kAcl);
    p.cli.SetTxCallback(ClientTx, nullptr);
    EXPECT_TRUE(p.cli.StartDiscovery(247u));
    REQUIRE(p.cli.State() == GattClientState::Ready);
    EXPECT_EQ(p.cli.Mtu(), 23u);
    REQUIRE(p.cli.HidReportMapLen() == sizeof(kMap));
    EXPECT_EQ(std::memcmp(p.cli.HidReportMap(), kMap, sizeof(kMap)), 0);
    EXPECT_TRUE(p.blob_reqs >= static_cast<int>(sizeof(kMap) / 22u));
    EXPECT_TRUE(p.cli.HidAutoBound());
    EXPECT_TRUE(BtHidHasReportMap(kAcl));

    // Every Input report subscribed (notify), the Output report not.
    EXPECT_EQ(CccdValue(p, p.c_kbd), 0x0001);
    EXPECT_EQ(CccdValue(p, p.c_mouse), 0x0001);
    EXPECT_EQ(CccdValue(p, p.c_pad), 0x0001);
    EXPECT_TRUE(p.cli.IsHidInputHandle(p.r_kbd));
    EXPECT_TRUE(p.cli.IsHidInputHandle(p.r_mouse));
    EXPECT_TRUE(p.cli.IsHidInputHandle(p.r_pad));
    EXPECT_FALSE(p.cli.IsHidInputHandle(p.r_out));

    // Keyboard report (ID 1 implied by the handle): key 'a'.
    g_kbd_events = 0;
    const u8 kbd[8] = {0, 0, 0x04, 0, 0, 0, 0, 0};
    Notify(p, p.r_kbd, kbd, sizeof(kbd));
    EXPECT_EQ(g_kbd_events, 1u);
    EXPECT_EQ(g_last_kbd.code, static_cast<u16>('a'));
    // Short keyboard report is dropped.
    const u8 short_kbd[3] = {0, 0, 0x05};
    Notify(p, p.r_kbd, short_kbd, sizeof(short_kbd));
    EXPECT_EQ(g_kbd_events, 1u);

    // Mouse report (ID 2): right button, X = -300, Y = +1000, wheel +2, pan -1.
    g_ptr = {};
    const u8 mouse[8] = {0x02, 0x00, 0xD4, 0xFE, 0xE8, 0x03, 0x02, 0xFF};
    Notify(p, p.r_mouse, mouse, sizeof(mouse));
    EXPECT_EQ(g_ptr.calls, 1);
    EXPECT_EQ(g_ptr.acl, kAcl);
    EXPECT_EQ(g_ptr.last.buttons, 0x02);
    EXPECT_EQ(g_ptr.last.dx, -300);
    EXPECT_EQ(g_ptr.last.dy, 1000);
    EXPECT_EQ(g_ptr.last.wheel, 2);
    EXPECT_EQ(g_ptr.last.pan, -1);
    EXPECT_EQ(g_kbd_events, 1u); // a mouse report never becomes keystrokes

    // Gamepad report (ID 4) arrives re-prefixed with its Report ID.
    g_pad = {};
    const u8 pad[7] = {0x01, 0x80, 0x02, 0x10, 0x20, 0x30, 0x40};
    Notify(p, p.r_pad, pad, sizeof(pad));
    REQUIRE(g_pad.calls == 1);
    REQUIRE(g_pad.last.size() == 8u);
    EXPECT_EQ(g_pad.last[0], 4);
    EXPECT_EQ(g_pad.last[1], 0x01);
    EXPECT_EQ(g_pad.last[7], 0x40);
    drivers::input::HidGamepadLayout layout{};
    EXPECT_TRUE(BtHidGetGamepadLayout(kAcl, &layout));
    EXPECT_EQ(layout.report_id, 4);
    EXPECT_EQ(layout.button_count, 16u);
    // Truncated gamepad report is dropped.
    Notify(p, p.r_pad, pad, 3);
    EXPECT_EQ(g_pad.calls, 1);

    // Output-report handle notifications are not decoded as input.
    Notify(p, p.r_out, kbd, sizeof(kbd));
    EXPECT_EQ(g_kbd_events, 1u);

    // Generic long read of the Report Map in Ready state.
    struct ReadResult
    {
        int calls = 0;
        u8 err = 0xFF;
        std::vector<u8> v;
    } rr;
    auto read_cb = [](void* ctx, u16, u8 err, const u8* v, u32 n)
    {
        auto* r = static_cast<ReadResult*>(ctx);
        ++r->calls;
        r->err = err;
        r->v.assign(v, v + n);
    };
    p.blob_reqs = 0;
    EXPECT_TRUE(p.cli.ReadCharacteristic(p.map_handle, read_cb, &rr));
    EXPECT_EQ(rr.calls, 1);
    EXPECT_EQ(rr.err, 0);
    EXPECT_EQ(rr.v.size(), sizeof(kMap));
    EXPECT_FALSE(p.cli.RequestPending());
    // Short read (fits one PDU).
    rr = {};
    EXPECT_TRUE(p.cli.ReadCharacteristic(p.r_kbd, read_cb, &rr));
    EXPECT_EQ(rr.err, 0);
    EXPECT_EQ(rr.v.size(), 8u);
    // CCCD read is fine; reading a handle that does not exist reports the ATT error.
    rr = {};
    EXPECT_FALSE(p.cli.ReadCharacteristic(0, read_cb, &rr));
    EXPECT_TRUE(p.cli.ReadCharacteristic(0x0FFF, read_cb, &rr));
    EXPECT_EQ(rr.calls, 1);
    EXPECT_EQ(rr.err, kAttErrInvalidHandle);

    // Write with response to the Output report, then Write Command.
    struct WriteResult
    {
        int calls = 0;
        u8 err = 0xFF;
    } wr;
    auto write_cb = [](void* ctx, u16, u8 err)
    {
        auto* w = static_cast<WriteResult*>(ctx);
        ++w->calls;
        w->err = err;
    };
    const u8 leds[2] = {0x02, 0x00};
    EXPECT_TRUE(p.cli.WriteCharacteristic(p.r_out, leds, 2, true, write_cb, &wr));
    EXPECT_EQ(wr.calls, 1);
    EXPECT_EQ(wr.err, 0);
    EXPECT_EQ(p.srv.FindByHandle(p.r_out)->value[0], 0x02);
    const u8 leds2[2] = {0x05, 0x00};
    EXPECT_TRUE(p.cli.WriteCharacteristic(p.r_out, leds2, 2, false, nullptr, nullptr));
    EXPECT_EQ(p.srv.FindByHandle(p.r_out)->value[0], 0x05);
    // Write to a read-only handle -> ATT error surfaces.
    wr = {};
    EXPECT_TRUE(p.cli.WriteCharacteristic(p.r_kbd, leds, 2, true, write_cb, &wr));
    EXPECT_EQ(wr.err, kAttErrWriteNotPermitted);
    // Too long for ATT_MTU 23.
    u8 big[21] = {};
    EXPECT_FALSE(p.cli.WriteCharacteristic(p.r_out, big, sizeof(big), true, write_cb, &wr));

    // Hostile server: every Read Blob answers a full chunk forever. The
    // client stops at the 512-byte attribute ceiling and reports failure.
    p.endless = true;
    p.blob_reqs = 0;
    rr = {};
    EXPECT_TRUE(p.cli.ReadCharacteristic(p.map_handle, read_cb, &rr));
    EXPECT_EQ(rr.calls, 1);
    EXPECT_EQ(rr.err, kAttErrUnlikelyError);
    EXPECT_TRUE(p.blob_reqs <= static_cast<int>(kGattMaxLongValue / 22u) + 1);
    EXPECT_FALSE(p.cli.RequestPending());
    p.endless = false;

    // Unsolicited response while idle is rejected.
    u8 stray[4] = {kAttOpReadRsp, 1, 2, 3};
    EXPECT_FALSE(p.cli.HandleAttPdu(stray, sizeof(stray)));

    BtHidUnregister(kAcl);
    BtHidSetPointerSink(nullptr, nullptr);
    BtHidSetGamepadSink(nullptr, nullptr);
}

void TestHogpMapDenied()
{
    static Peripheral p;
    g_p = &p;
    BuildPeripheral(p);
    p.map_denied = true;
    constexpr u16 kAcl = 0x0041;
    BtHidUnregister(kAcl);
    p.cli.Reset(kAcl);
    p.cli.SetTxCallback(ClientTx, nullptr);
    EXPECT_TRUE(p.cli.StartDiscovery(23u));
    REQUIRE(p.cli.State() == GattClientState::Ready);
    EXPECT_EQ(p.cli.HidReportMapLen(), 0u);
    EXPECT_FALSE(BtHidHasReportMap(kAcl));
    EXPECT_TRUE(p.cli.HidAutoBound());
    // Boot fast path still works on the bound report handle.
    g_kbd_events = 0;
    const u8 kbd[8] = {0, 0, 0x05, 0, 0, 0, 0, 0};
    Notify(p, p.cli.HidBoundHandle(), kbd, sizeof(kbd));
    EXPECT_EQ(g_kbd_events, 1u);
    EXPECT_EQ(g_last_kbd.code, static_cast<u16>('b'));
    BtHidUnregister(kAcl);
}

void TestClassicWithMap()
{
    BtHidSetPointerSink(PointerSink, nullptr);
    constexpr u16 kAcl = 0x0060;
    constexpr u16 kCid = 0x0041;
    BtHidUnregister(kAcl);
    EXPECT_TRUE(BtHidRegisterClassicKeyboard(kAcl, kCid).has_value());
    EXPECT_FALSE(BtHidAttachReportMap(0x0777, kWheelMouse, sizeof(kWheelMouse))); // unregistered
    EXPECT_TRUE(BtHidAttachReportMap(kAcl, kWheelMouse, sizeof(kWheelMouse)));
    EXPECT_FALSE(BtHidMapReportHandle(kAcl, 0x0010, 0)); // classic: no ATT handles
    g_ptr = {};
    const u8 hidp[5] = {kHidpHdrDataInput, 0x01, 0x05, 0xFB, 0x01};
    EXPECT_TRUE(BtHidDeliverHidpSdu(kAcl, kCid, hidp, sizeof(hidp)));
    EXPECT_EQ(g_ptr.calls, 1);
    EXPECT_EQ(g_ptr.last.buttons, 0x01);
    EXPECT_EQ(g_ptr.last.dx, 5);
    EXPECT_EQ(g_ptr.last.dy, -5);
    EXPECT_EQ(g_ptr.last.wheel, 1);
    // An 8-byte boot-looking report on a mouse map does not become keystrokes.
    g_kbd_events = 0;
    const u8 bootish[9] = {kHidpHdrDataInput, 0, 0, 0x04, 0, 0, 0, 0, 0};
    (void)BtHidDeliverHidpSdu(kAcl, kCid, bootish, sizeof(bootish)); // decodes as a mouse report
    EXPECT_EQ(g_kbd_events, 0u);
    EXPECT_EQ(g_ptr.calls, 2);

    // Composite map with report IDs: ID in-band on classic.
    EXPECT_TRUE(BtHidAttachReportMap(kAcl, kMap, sizeof(kMap)));
    g_ptr = {};
    const u8 m2[10] = {kHidpHdrDataInput, 0x02, 0x01, 0x00, 0x0A, 0x00, 0xF6, 0xFF, 0x00, 0x00};
    EXPECT_TRUE(BtHidDeliverHidpSdu(kAcl, kCid, m2, sizeof(m2)));
    EXPECT_EQ(g_ptr.calls, 1);
    EXPECT_EQ(g_ptr.last.dx, 10);
    EXPECT_EQ(g_ptr.last.dy, -10);
    const u8 k1[10] = {kHidpHdrDataInput, 0x01, 0, 0, 0x06, 0, 0, 0, 0, 0};
    EXPECT_TRUE(BtHidDeliverHidpSdu(kAcl, kCid, k1, sizeof(k1)));
    EXPECT_EQ(g_kbd_events, 1u);
    EXPECT_EQ(g_last_kbd.code, static_cast<u16>('c'));
    // Undeclared report ID 9: dropped.
    const u8 k9[10] = {kHidpHdrDataInput, 0x09, 0, 0, 0x04, 0, 0, 0, 0, 0};
    EXPECT_FALSE(BtHidDeliverHidpSdu(kAcl, kCid, k9, sizeof(k9)));
    EXPECT_EQ(g_kbd_events, 1u);
    // Rejected descriptor clears the map; boot path resumes.
    const u8 bad[] = {0x05, 0x01, 0x09, 0x06, 0xA1, 0x01}; // unbalanced collection
    EXPECT_FALSE(BtHidAttachReportMap(kAcl, bad, sizeof(bad)));
    EXPECT_FALSE(BtHidHasReportMap(kAcl));
    const u8 boot[9] = {kHidpHdrDataInput, 0, 0, 0x04, 0, 0, 0, 0, 0};
    EXPECT_TRUE(BtHidDeliverHidpSdu(kAcl, kCid, boot, sizeof(boot)));
    BtHidUnregister(kAcl);
    BtHidSetPointerSink(nullptr, nullptr);
}

// Keys held when the link (or the whole adapter) goes away are released.
void TestHeldKeysReleasedOnDisconnect()
{
    constexpr u16 kAcl = 0x0061;
    const u8 held[11] = {kAttHandleValueNotification, 0x10, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00};
    BtHidInit();
    BtHidSetRequireAuthorizedInput(true);
    for (int by_reset = 0; by_reset < 2; ++by_reset)
    {
        EXPECT_TRUE(BtHidRegisterLeKeyboard(kAcl, 0x0010).has_value());
        EXPECT_TRUE(BtHidSetLinkAuthorized(kAcl, true));
        g_kbd_events = 0;
        EXPECT_TRUE(BtHidDeliverAttSdu(kAcl, held, sizeof(held), false));
        EXPECT_EQ(g_kbd_events, 1u);
        // Trust is often withdrawn before the disconnect arrives.
        EXPECT_TRUE(BtHidSetLinkAuthorized(kAcl, false));
        if (by_reset != 0)
            BtHidResetAll(false);
        else
            BtHidUnregister(kAcl);
        EXPECT_EQ(g_kbd_events, 2u);
        EXPECT_TRUE(g_last_kbd.is_release);
        EXPECT_EQ(g_last_kbd.code, static_cast<u16>('a'));
        BtHidUnregister(kAcl); // nothing is held any more
        EXPECT_EQ(g_kbd_events, 2u);
    }
    BtHidSetRequireAuthorizedInput(false);
}

} // namespace

int main()
{
    TestReadBlobCodec();
    TestHogpEndToEnd();
    TestHogpMapDenied();
    TestClassicWithMap();
    TestHeldKeysReleasedOnDisconnect();
    return duetos_host_test::finish_main("bt_hogp");
}
