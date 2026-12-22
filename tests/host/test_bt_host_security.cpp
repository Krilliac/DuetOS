#include "net/bluetooth/bt_host.h"

#include "arch/x86_64/timer.h"
#include "crypto_host_shims.h"
#include "drivers/input/hid_gamepad.h"
#include "drivers/input/hid_keyboard.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/input/ps2mouse.h"
#include "host_test_helper.h"
#include "log/klog.h"
#include "net/bluetooth/acl_ingress.h"
#include "net/bluetooth/hci.h"
#include "net/bluetooth/hci_flow.h"
#include "net/bluetooth/hid.h"
#include "net/bluetooth/l2cap.h"
#include "net/bluetooth/smp.h"
#include "net/bluetooth/smp_crypto.h"
#include "net/ec.h"
#include "net/hci_rust/include/hci_rust.h"
#include "sched/sched.h"
#include "sync/adaptive_mutex.h"
#include "sync/spinlock.h"
#include "util/random.h"

#include <atomic>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace
{

using namespace duetos;
using namespace duetos::net::bluetooth;

std::mutex g_adaptive_mu;
std::mutex g_spin_mu;
std::mutex g_log_mu;
std::atomic<u64> g_ticks{100u};
std::atomic<u32> g_kbd_events{0u};
duetos::drivers::input::MousePacket g_mouse_last{};
u32 g_mouse_packets = 0u;
constexpr u32 kTestGamepadSlot = 2u;
u32 g_gamepad_connects = 0u;
u32 g_gamepad_reports = 0u;
u32 g_gamepad_disconnects = 0u; // of kTestGamepadSlot
std::atomic<u32> g_bdaddr_sentinel_logs{0u};
std::string g_bdaddr_sentinel_transport;
std::string g_pairing_prompt; // the last log line that shows a code

const char* LowerMap()
{
    static char map[256] = {};
    map[0x04] = 'a';
    return map;
}

} // namespace

namespace duetos::arch
{
u64 TimerTicks()
{
    return g_ticks.fetch_add(1u, std::memory_order_relaxed);
}
} // namespace duetos::arch

namespace duetos::sync
{
void AdaptiveMutexLock(AdaptiveMutex&)
{
    g_adaptive_mu.lock();
}
void AdaptiveMutexUnlock(AdaptiveMutex&)
{
    g_adaptive_mu.unlock();
}
IrqFlags SpinLockAcquire(SpinLock&)
{
    g_spin_mu.lock();
    return IrqFlags{0u};
}
void SpinLockRelease(SpinLock&, IrqFlags)
{
    g_spin_mu.unlock();
}
} // namespace duetos::sync

namespace duetos::sched
{
TaskCreateResult SchedCreate(TaskEntry, void*, const char*, TaskPriority)
{
    return TaskCreateResult{true, 1u};
}
void SchedSleepTicks(u64) {}
} // namespace duetos::sched

namespace duetos::core
{
void Log(LogLevel, const char*, const char* message, const char*, u32)
{
    if (message != nullptr && std::strstr(message, "pairing code matches") != nullptr)
    {
        std::lock_guard<std::mutex> lk(g_log_mu);
        g_pairing_prompt = message;
    }
}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char* message, const char*, const char* value_str, const char*, u32)
{
    if (message != nullptr && std::strcmp(message, "controller BD_ADDR read over transport") == 0)
    {
        std::lock_guard<std::mutex> lk(g_log_mu);
        g_bdaddr_sentinel_logs.fetch_add(1u, std::memory_order_relaxed);
        g_bdaddr_sentinel_transport = (value_str != nullptr) ? value_str : "";
    }
}
void RandomFillBytes(void* buf, u64 len)
{
    static std::atomic<u32> state{0x13572468u};
    auto* p = static_cast<u8*>(buf);
    for (u64 i = 0u; i < len; ++i)
    {
        u32 x = state.fetch_add(0x9E3779B9u, std::memory_order_relaxed);
        x ^= x >> 16u;
        x *= 0x85EBCA6Bu;
        x ^= x >> 13u;
        p[i] = static_cast<u8>(x & 0xFFu);
    }
}
// false: the boot-clock-only pool that key consumers must refuse.
static bool g_pool_seeded = true;
bool RandomIsSeeded()
{
    return g_pool_seeded;
}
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
void KeyboardInjectEvent(const KeyEvent&)
{
    g_kbd_events.fetch_add(1u, std::memory_order_relaxed);
}
void MouseInjectPacket(const MousePacket& p)
{
    g_mouse_last = p;
    ++g_mouse_packets;
}
u32 GamepadConnect(const HidGamepadLayout*)
{
    ++g_gamepad_connects;
    return kTestGamepadSlot;
}
void GamepadDisconnect(u32 slot)
{
    g_gamepad_disconnects += slot == kTestGamepadSlot ? 1u : 0u;
}
void GamepadInjectReport(u32 slot, const u8*, u32)
{
    g_gamepad_reports += slot == kTestGamepadSlot ? 1u : 0u;
}
} // namespace duetos::drivers::input

// Host-side C++ mirror of kernel/net/hci_rust (tested directly by cargo-host-test.sh
// and fuzz_bt_hci) so this host test links without rustc on both Linux and MSVC.
extern "C"
{
    bool duetos_hci_parse_event_header(const u8* buf, usize len, duetos::net::hci_rust::DuetosHciEvent* out)
    {
        if (out == nullptr)
            return false;
        *out = {};
        if (buf == nullptr || len < 2u)
            return false;
        const u8 plen = buf[1];
        if (2u + static_cast<usize>(plen) > len)
            return false;
        out->event_code = buf[0];
        out->param_total_length = plen;
        out->param_off = 2u;
        out->ok = 1u;
        return true;
    }

    bool duetos_hci_parse_command_complete(const u8* buf, usize len,
                                           duetos::net::hci_rust::DuetosHciCommandComplete* out)
    {
        if (out == nullptr)
            return false;
        *out = {};
        duetos::net::hci_rust::DuetosHciEvent hdr{};
        if (!duetos_hci_parse_event_header(buf, len, &hdr) || hdr.event_code != 0x0Eu || hdr.param_total_length < 3u)
            return false;
        const usize off = hdr.param_off;
        out->num_hci_command_packets = buf[off];
        out->command_opcode =
            static_cast<u16>(static_cast<u32>(buf[off + 1u]) | (static_cast<u32>(buf[off + 2u]) << 8u));
        out->return_parameters_off = static_cast<u16>(off + 3u);
        out->return_parameters_size = static_cast<u16>(hdr.param_total_length - 3u);
        out->ok = 1u;
        return true;
    }

    bool duetos_hci_parse_command_status(const u8* buf, usize len, duetos::net::hci_rust::DuetosHciCommandStatus* out)
    {
        if (out == nullptr)
            return false;
        *out = {};
        duetos::net::hci_rust::DuetosHciEvent hdr{};
        if (!duetos_hci_parse_event_header(buf, len, &hdr) || hdr.event_code != 0x0Fu || hdr.param_total_length != 4u)
            return false;
        const usize off = hdr.param_off;
        out->status = buf[off];
        out->num_hci_command_packets = buf[off + 1u];
        out->command_opcode =
            static_cast<u16>(static_cast<u32>(buf[off + 2u]) | (static_cast<u32>(buf[off + 3u]) << 8u));
        out->ok = 1u;
        return true;
    }

    bool duetos_hci_parse_read_local_version(const u8* buf, usize len,
                                             duetos::net::hci_rust::DuetosHciReadLocalVersion* out)
    {
        if (out == nullptr)
            return false;
        *out = {};
        if (buf == nullptr || len < 9u)
            return false;
        out->status = buf[0];
        out->hci_version = buf[1];
        out->hci_revision = static_cast<u16>(static_cast<u32>(buf[2]) | (static_cast<u32>(buf[3]) << 8u));
        out->lmp_version = buf[4];
        out->manufacturer_name = static_cast<u16>(static_cast<u32>(buf[5]) | (static_cast<u32>(buf[6]) << 8u));
        out->lmp_subversion = static_cast<u16>(static_cast<u32>(buf[7]) | (static_cast<u32>(buf[8]) << 8u));
        out->ok = 1u;
        return true;
    }

    bool duetos_hci_parse_read_bd_addr(const u8* buf, usize len, duetos::net::hci_rust::DuetosHciReadBdAddr* out)
    {
        if (out == nullptr)
            return false;
        *out = {};
        if (buf == nullptr || len < 7u)
            return false;
        out->status = buf[0];
        std::memcpy(out->bd_addr, buf + 1u, 6u);
        out->ok = 1u;
        return true;
    }

    bool duetos_hci_parse_disconnection_complete(const u8* buf, usize len,
                                                 duetos::net::hci_rust::DuetosHciDisconnectionComplete* out)
    {
        if (out == nullptr)
            return false;
        *out = {};
        duetos::net::hci_rust::DuetosHciEvent hdr{};
        if (!duetos_hci_parse_event_header(buf, len, &hdr) || hdr.event_code != 0x05u || hdr.param_total_length != 4u)
            return false;
        const usize off = hdr.param_off;
        out->status = buf[off];
        out->connection_handle =
            static_cast<u16>((static_cast<u32>(buf[off + 1u]) | (static_cast<u32>(buf[off + 2u]) << 8u)) & 0x0FFFu);
        out->reason = buf[off + 3u];
        out->ok = 1u;
        return true;
    }
}

namespace
{

struct FakeTransport
{
    const char* name = "fake-a";
    std::mutex mu;
    BtHostEventSink on_event = nullptr;
    BtHostAclSink on_acl = nullptr;
    u32 sink_set_calls = 0u;
    u32 sink_clear_calls = 0u;
    bool detach_during_set_rx_sinks = false;
    bool refuse_cmds = false; // the transport itself turns commands away
    std::vector<std::vector<u8>> cmds;
    std::vector<std::vector<u8>> acls;

    static bool SendCmd(void* ctx, const u8* cmd, u32 len)
    {
        auto* self = static_cast<FakeTransport*>(ctx);
        std::lock_guard<std::mutex> lk(self->mu);
        if (self->refuse_cmds)
            return false;
        self->cmds.emplace_back(cmd, cmd + len);
        return true;
    }

    static bool SendAcl(void* ctx, const u8* acl, u32 len)
    {
        auto* self = static_cast<FakeTransport*>(ctx);
        std::lock_guard<std::mutex> lk(self->mu);
        self->acls.emplace_back(acl, acl + len);
        return true;
    }

    static void SetRxSinks(void* ctx, BtHostEventSink ev, BtHostAclSink acl)
    {
        auto* self = static_cast<FakeTransport*>(ctx);
        bool trigger_detach = false;
        {
            std::lock_guard<std::mutex> lk(self->mu);
            if ((ev != nullptr || acl != nullptr) && self->detach_during_set_rx_sinks)
            {
                self->detach_during_set_rx_sinks = false;
                trigger_detach = true;
            }
        }
        if (trigger_detach)
            BtHostDetach(self->Make());
        std::lock_guard<std::mutex> lk(self->mu);
        self->on_event = ev;
        self->on_acl = acl;
        if (ev != nullptr || acl != nullptr)
            ++self->sink_set_calls;
        else
            ++self->sink_clear_calls;
    }

    BtHciTransport Make() { return BtHciTransport{name, this, &SendCmd, &SendAcl, &SetRxSinks}; }

    void EmitEvent(const std::vector<u8>& evt)
    {
        BtHostEventSink sink = nullptr;
        {
            std::lock_guard<std::mutex> lk(mu);
            sink = on_event;
        }
        if (sink != nullptr)
            sink(nullptr, evt.data(), static_cast<u32>(evt.size()));
    }

    void EmitL2cap(u16 handle, u16 cid, const std::vector<u8>& sdu)
    {
        BtHostAclSink sink = nullptr;
        {
            std::lock_guard<std::mutex> lk(mu);
            sink = on_acl;
        }
        if (sink == nullptr)
            return;
        std::vector<u8> bframe(4u + sdu.size());
        bframe[0] = static_cast<u8>(sdu.size() & 0xFFu);
        bframe[1] = static_cast<u8>(sdu.size() >> 8u);
        bframe[2] = static_cast<u8>(cid & 0xFFu);
        bframe[3] = static_cast<u8>(cid >> 8u);
        if (!sdu.empty())
            std::memcpy(bframe.data() + 4u, sdu.data(), sdu.size());
        sink(nullptr, handle, bframe.data(), static_cast<u32>(bframe.size()));
    }

    // Drain every queued HCI command by replying with Command Complete.
    void AckQueuedCommands(const u8 bd_addr[6])
    {
        usize idx = 0u;
        for (;;)
        {
            std::vector<u8> cmd;
            {
                std::lock_guard<std::mutex> lk(mu);
                if (idx >= cmds.size())
                    break;
                cmd = cmds[idx++];
            }
            if (cmd.size() < 3u)
                continue;
            const u16 op = static_cast<u16>(static_cast<u32>(cmd[0]) | (static_cast<u32>(cmd[1]) << 8u));
            std::vector<u8> cc = {kEvtCommandComplete, 4u, 1u, cmd[0], cmd[1], 0x00u};
            if (op == HciOpcode(kOgfInformational, kOcfReadBdAddr))
            {
                cc[1] = 10u;
                for (u32 i = 0u; i < 6u; ++i)
                    cc.push_back(bd_addr[i]);
            }
            else if (op == HciOpcode(kOgfLeController, kOcfLeReadBufferSize))
            {
                cc[1] = 7u;
                cc.push_back(0xFBu); // 251-byte LE ACL packet length
                cc.push_back(0x00u);
                cc.push_back(0x10u); // 16 LE ACL packets
            }
            else if (op == HciOpcode(kOgfInformational, kOcfReadBufferSize))
            {
                cc[1] = 11u;
                cc.insert(cc.end(), {0xFBu, 0x00u, 0x40u, 0x04u, 0x00u, 0x04u, 0x00u});
            }
            EmitEvent(cc);
        }
    }

    bool SawDisconnect(u16 handle, u8 reason)
    {
        std::lock_guard<std::mutex> lk(mu);
        const u16 disc_op = HciOpcode(kOgfLinkControl, kOcfDisconnect);
        for (const auto& c : cmds)
        {
            if (c.size() >= 6u && static_cast<u16>(static_cast<u32>(c[0]) | (static_cast<u32>(c[1]) << 8u)) == disc_op)
            {
                const u16 h = static_cast<u16>((static_cast<u32>(c[3]) | (static_cast<u32>(c[4]) << 8u)) & 0x0FFFu);
                if (h == handle && c[5] == reason)
                    return true;
            }
        }
        return false;
    }
};

// Reassemble outbound ACL frames from FakeTransport, from `*cursor` on, into the
// L2CAP SDUs sent on `cid` (optionally for one ACL handle only).
constexpr u16 kAnyHandle = 0xFFFFu;
std::vector<std::vector<u8>> ExtractPdus(FakeTransport& t, usize* cursor, u16 cid, u16 only_handle = kAnyHandle)
{
    struct Cap
    {
        std::vector<std::vector<u8>> out;
        u16 cid;
        u16 only_handle;
    } cap{{}, cid, only_handle};
    BtAclReassembler reasm{};
    auto on_bframe = [](void* ctx, u16 handle, const u8* pdu, u32 len)
    {
        auto* c = static_cast<Cap*>(ctx);
        if (len < 4u || (c->only_handle != kAnyHandle && c->only_handle != handle))
            return;
        if (static_cast<u16>(static_cast<u32>(pdu[2]) | (static_cast<u32>(pdu[3]) << 8u)) == c->cid)
            c->out.emplace_back(pdu + 4u, pdu + len);
    };
    std::vector<std::vector<u8>> batch;
    {
        std::lock_guard<std::mutex> lk(t.mu);
        while (*cursor < t.acls.size())
            batch.push_back(t.acls[(*cursor)++]);
    }
    for (const auto& pkt : batch)
        (void)reasm.FeedAclPacket(pkt.data(), static_cast<u32>(pkt.size()), on_bframe, &cap);
    return cap.out;
}

std::vector<std::vector<u8>> ExtractSmpPdus(FakeTransport& t, usize* cursor)
{
    return ExtractPdus(t, cursor, kL2capCidSmp);
}

// Complete LE Secure Connections Just Works pairing with user confirmation so
// `handle` becomes Paired + HID-authorized through the REAL bt_host + SMP code.
// `compare_codes`: a peer with a display and yes/no keys; stops when both sides
// show the six digits.
void PairAndAuthorizeLink(FakeTransport& t, u16 handle, const u8 local_bd[6], const u8 peer_bd[6],
                          bool compare_codes = false)
{
    // 1. Deliver LE Connection Complete (role=0 central, peer_type=0 public).
    std::vector<u8> conn = {kEvtLeMetaEvent,
                            19u,
                            kLeSubEvtConnectionComplete,
                            0x00u,
                            static_cast<u8>(handle & 0xFFu),
                            static_cast<u8>(handle >> 8u),
                            0x00u, // role = central
                            0x00u, // peer addr type = public
                            peer_bd[0],
                            peer_bd[1],
                            peer_bd[2],
                            peer_bd[3],
                            peer_bd[4],
                            peer_bd[5],
                            0x18u,
                            0x00u,
                            0x00u,
                            0x00u,
                            0x64u,
                            0x00u,
                            0x00u};
    usize acl_cursor = 0u;
    {
        std::lock_guard<std::mutex> lk(t.mu);
        acl_cursor = t.acls.size();
    }
    t.EmitEvent(conn);

    // 2. Receive Pairing Request, send Pairing Response (NoInputNoOutput, SC+Bonding, no dist keys).
    auto pdus = ExtractSmpPdus(t, &acl_cursor);
    EXPECT_TRUE(!pdus.empty() && pdus[0][0] == kSmpPairingRequest);
    u8 pres[7] = {kSmpPairingResponse,
                  kSmpIoNoInputNoOutput,
                  0x00u,
                  static_cast<u8>(kSmpAuthBonding | kSmpAuthSc),
                  16u,
                  0x00u,
                  0x00u};
    if (compare_codes)
    {
        pres[1] = kSmpIoDisplayYesNo;
        pres[3] |= kSmpAuthMitm;
    }
    t.EmitL2cap(handle, kL2capCidSmp, std::vector<u8>(pres, pres + 7u));

    // 2.5. User approves Just Works pairing (`bt confirm <handle> yes`) before SMP sends Public Key.
    if (!compare_codes)
        EXPECT_TRUE(BtHostConfirm(handle, true));

    // 3. Receive initiator Public Key, reply with responder Public Key + Confirm Cb.
    pdus = ExtractSmpPdus(t, &acl_cursor);
    EXPECT_TRUE(!pdus.empty() && pdus[0][0] == kSmpPairingPublicKey);
    if (pdus.empty() || pdus[0].size() < 65u)
        return;
    P256PublicKey peer_pk{};
    SmpReverse(peer_pk.x, pdus[0].data() + 1u, 32u);
    SmpReverse(peer_pk.y, pdus[0].data() + 33u, 32u);
    u8 priv[32] = {};
    do
    {
        duetos::core::RandomFillBytes(priv, sizeof(priv));
    } while (!P256PrivateKeyValid(priv));
    P256PublicKey my_pk{};
    P256DerivePublicKey(priv, &my_pk);
    u8 dhkey[32] = {};
    P256Ecdh(priv, peer_pk, dhkey);

    std::vector<u8> pk_pdu(65u);
    pk_pdu[0] = kSmpPairingPublicKey;
    SmpReverse(pk_pdu.data() + 1u, my_pk.x, 32u);
    SmpReverse(pk_pdu.data() + 33u, my_pk.y, 32u);
    t.EmitL2cap(handle, kL2capCidSmp, pk_pdu);

    u8 nb[16] = {};
    duetos::core::RandomFillBytes(nb, sizeof(nb));
    u8 cb[16] = {};
    SmpF4(my_pk.x, peer_pk.x, nb, 0u, cb);
    std::vector<u8> cb_pdu(17u);
    cb_pdu[0] = kSmpPairingConfirm;
    SmpReverse(cb_pdu.data() + 1u, cb, 16u);
    t.EmitL2cap(handle, kL2capCidSmp, cb_pdu);

    // 4. Receive Na, send Nb.
    pdus = ExtractSmpPdus(t, &acl_cursor);
    EXPECT_TRUE(!pdus.empty() && pdus[0][0] == kSmpPairingRandom);
    if (pdus.empty() || pdus[0].size() < 17u)
        return;
    u8 na[16] = {};
    SmpReverse(na, pdus[0].data() + 1u, 16u);
    std::vector<u8> nb_pdu(17u);
    nb_pdu[0] = kSmpPairingRandom;
    SmpReverse(nb_pdu.data() + 1u, nb, 16u);
    t.EmitL2cap(handle, kL2capCidSmp, nb_pdu);
    if (compare_codes)
        return;

    // 5. Receive Ea, reply with Eb.
    pdus = ExtractSmpPdus(t, &acl_cursor);
    EXPECT_TRUE(!pdus.empty() && pdus[0][0] == kSmpPairingDhKeyCheck);
    if (pdus.empty() || pdus[0].size() < 17u)
        return;
    u8 a[7] = {0u}, b[7] = {0u};
    SmpReverse(a + 1u, local_bd, 6u);
    SmpReverse(b + 1u, peer_bd, 6u);
    u8 mackey[16] = {}, ltk[16] = {};
    SmpF5(dhkey, na, nb, a, b, mackey, ltk);
    u8 rv[16] = {};
    const u8 iob[3] = {pres[3], pres[2], pres[1]};
    u8 eb[16] = {};
    SmpF6(mackey, nb, na, rv, iob, b, a, eb);
    std::vector<u8> eb_pdu(17u);
    eb_pdu[0] = kSmpPairingDhKeyCheck;
    SmpReverse(eb_pdu.data() + 1u, eb, 16u);
    t.EmitL2cap(handle, kL2capCidSmp, eb_pdu);

    // 7. Ack LE Enable Encryption command and deliver Encryption Change (enabled=1).
    t.AckQueuedCommands(local_bd);
    std::vector<u8> enc_on = {kEvtEncryptionChange,          4u,   0x00u, static_cast<u8>(handle & 0xFFu),
                              static_cast<u8>(handle >> 8u), 0x01u};
    t.EmitEvent(enc_on);
}

void TestSingleControllerDetachAndDbS17()
{
    FakeTransport tA;
    tA.name = "btusb";
    FakeTransport tB;
    tB.name = "btuart";
    const u8 bdA[6] = {0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x06u};
    const u8 bdB[6] = {0x11u, 0x22u, 0x33u, 0x44u, 0x55u, 0x66u};
    const u8 peer[6] = {0xAAu, 0xBBu, 0xCCu, 0xDDu, 0xEEu, 0x01u};

    g_bdaddr_sentinel_logs.store(0u);
    g_kbd_events.store(0u);

    // Attach transport A.
    EXPECT_TRUE(BtHostAttach(tA.Make()));
    EXPECT_EQ(tA.sink_set_calls, static_cast<u32>(1u));
    tA.AckQueuedCommands(bdA);
    EXPECT_EQ(g_bdaddr_sentinel_logs.load(), static_cast<u32>(1u));
    EXPECT_STREQ(g_bdaddr_sentinel_transport.c_str(), "btusb");

    // Re-attaching the SAME transport is idempotent (no new commands queued).
    const usize cmds_before = tA.cmds.size();
    EXPECT_TRUE(BtHostAttach(tA.Make()));
    EXPECT_EQ(tA.cmds.size(), cmds_before);

    // A SECOND, different transport is refused while A is attached.
    EXPECT_FALSE(BtHostAttach(tB.Make()));
    EXPECT_EQ(tB.sink_set_calls, static_cast<u32>(0u));

    // Pair & authorize link handle 0x0040 on transport A, verify HID input flows.
    PairAndAuthorizeLink(tA, 0x0040u, bdA, peer);
    EXPECT_TRUE(BtHidLinkAuthorized(0x0040u));
    EXPECT_TRUE(BtHidRegisterLeKeyboard(0x0040u, 0x0010u).has_value());
    const u8 key_a[11] = {
        kAttHandleValueNotification, 0x10u, 0x00u, 0x00u, 0x00u, 0x04u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u};
    EXPECT_TRUE(BtHidDeliverAttSdu(0x0040u, key_a, sizeof(key_a), false));
    EXPECT_TRUE(g_kbd_events.load() > 0u);

    // Detaching the wrong transport does nothing.
    BtHostDetach(tB.Make());
    EXPECT_TRUE(BtHostStatsRead().attached);
    EXPECT_TRUE(BtHidLinkAuthorized(0x0040u));

    // db:s17:00: Detach transport A -> links torn down, HID auth & connections wiped,
    // adapter generation bumped, RX sinks cleared!
    const BtHostEventSink saved_evt_a = tA.on_event;
    const BtHostAclSink saved_acl_a = tA.on_acl;
    EXPECT_TRUE(saved_evt_a != nullptr);
    EXPECT_TRUE(saved_acl_a != nullptr);
    const u64 gen_before = BtHidAdapterGeneration();
    BtHostDetach(tA.Make());
    EXPECT_FALSE(BtHostStatsRead().attached);
    EXPECT_EQ(tA.sink_clear_calls, static_cast<u32>(1u));
    EXPECT_FALSE(BtHidLinkAuthorized(0x0040u));
    EXPECT_EQ(BtHidConnectionCount(), static_cast<u32>(0u));
    EXPECT_TRUE(BtHidAdapterGeneration() > gen_before);

    // Late EventHook / AclIngress firing after BtHostDetach MUST be ignored.
    const u32 logs_before_late = g_bdaddr_sentinel_logs.load();
    const std::vector<u8> late_bdaddr_cc = {
        kEvtCommandComplete, 10u, 1u, 0x09u, 0x10u, 0x00u, bdA[0], bdA[1], bdA[2], bdA[3], bdA[4], bdA[5]};
    saved_evt_a(nullptr, late_bdaddr_cc.data(), static_cast<u32>(late_bdaddr_cc.size()));
    EXPECT_EQ(g_bdaddr_sentinel_logs.load(), logs_before_late);
    std::vector<u8> late_conn(21u, 0u);
    late_conn[0] = kEvtLeMetaEvent;
    late_conn[1] = 19u;
    late_conn[2] = kLeSubEvtConnectionComplete;
    late_conn[3] = 0x00u;
    late_conn[4] = 0x45u;
    late_conn[5] = 0x00u;
    std::memcpy(late_conn.data() + 8u, peer, 6u);
    saved_evt_a(nullptr, late_conn.data(), static_cast<u32>(late_conn.size()));
    EXPECT_EQ(BtHostStatsRead().le_links, static_cast<u32>(0u));
    const u8 late_l2cap[6] = {2u, 0u, 0x04u, 0x00u, 0x02u, 0x00u};
    saved_acl_a(nullptr, 0x0045u, late_l2cap, static_cast<u32>(sizeof(late_l2cap)));
    EXPECT_FALSE(BtHostStatsRead().attached);
    EXPECT_EQ(BtHostStatsRead().le_links, static_cast<u32>(0u));

    // Concurrent detach racing with set_rx_sinks in BtHostAttach MUST clear
    // the newly installed sinks before returning false.
    FakeTransport tRace;
    tRace.name = "bt-race";
    tRace.detach_during_set_rx_sinks = true;
    EXPECT_FALSE(BtHostAttach(tRace.Make()));
    EXPECT_FALSE(BtHostStatsRead().attached);
    EXPECT_EQ(tRace.on_event, nullptr);
    EXPECT_EQ(tRace.on_acl, nullptr);

    // Attach replacement transport B -> reconfigures controller and logs BD_ADDR sentinel!
    EXPECT_TRUE(BtHostAttach(tB.Make()));
    EXPECT_EQ(tB.sink_set_calls, static_cast<u32>(1u));
    tB.AckQueuedCommands(bdB);
    EXPECT_EQ(g_bdaddr_sentinel_logs.load(), static_cast<u32>(2u));
    EXPECT_STREQ(g_bdaddr_sentinel_transport.c_str(), "btuart");

    // Replacement adapter reusing handle 0x0040 without pairing MUST NOT inject input!
    EXPECT_FALSE(BtHidLinkAuthorized(0x0040u));
    EXPECT_TRUE(BtHidRegisterLeKeyboard(0x0040u, 0x0010u).has_value());
    const u32 kbd_before = g_kbd_events.load();
    const u64 drops_before = BtHidUnauthorizedDrops();
    EXPECT_FALSE(BtHidDeliverAttSdu(0x0040u, key_a, sizeof(key_a), false));
    EXPECT_EQ(g_kbd_events.load(), kbd_before);
    EXPECT_EQ(BtHidUnauthorizedDrops(), drops_before + 1u);

    BtHostDetach(tB.Make());
}

void TestGmS28EncryptionDropAndFailedKeyRefresh()
{
    FakeTransport t;
    t.name = "btusb";
    const u8 bd[6] = {0x21u, 0x22u, 0x23u, 0x24u, 0x25u, 0x26u};
    const u8 peer1[6] = {0xB1u, 0xB2u, 0xB3u, 0xB4u, 0xB5u, 0x01u};
    const u8 peer2[6] = {0xC1u, 0xC2u, 0xC3u, 0xC4u, 0xC5u, 0x02u};
    const u8 key_a[11] = {
        kAttHandleValueNotification, 0x10u, 0x00u, 0x00u, 0x00u, 0x04u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u};

    EXPECT_TRUE(BtHostAttach(t.Make()));
    t.AckQueuedCommands(bd);

    // Case 1: Paired link 0x0041 receives Encryption Change (enabled=0) ->
    // MUST immediately revoke HID authorization, disconnect with AuthFailure, and drop input.
    PairAndAuthorizeLink(t, 0x0041u, bd, peer1);
    EXPECT_TRUE(BtHidLinkAuthorized(0x0041u));
    EXPECT_TRUE(BtHidRegisterLeKeyboard(0x0041u, 0x0010u).has_value());

    std::vector<u8> enc_off = {kEvtEncryptionChange, 4u, 0x00u, 0x41u, 0x00u, 0x00u};
    t.EmitEvent(enc_off);
    t.AckQueuedCommands(bd);

    EXPECT_FALSE(BtHidLinkAuthorized(0x0041u));
    EXPECT_TRUE(t.SawDisconnect(0x0041u, kHciReasonAuthFailure));
    const u32 kbd_before_1 = g_kbd_events.load();
    EXPECT_FALSE(BtHidDeliverAttSdu(0x0041u, key_a, sizeof(key_a), false));
    EXPECT_EQ(g_kbd_events.load(), kbd_before_1);

    // Deliver Disconnection Complete to clean up slot.
    std::vector<u8> disc1 = {kEvtDisconnectionComplete, 4u, 0x00u, 0x41u, 0x00u, kHciReasonAuthFailure};
    t.EmitEvent(disc1);

    // Case 2: Paired link 0x0042 receives failed Encryption Key Refresh Complete (status=0x06) ->
    // MUST immediately revoke HID authorization, disconnect with AuthFailure, and drop input.
    PairAndAuthorizeLink(t, 0x0042u, bd, peer2);
    EXPECT_TRUE(BtHidLinkAuthorized(0x0042u));
    EXPECT_TRUE(BtHidRegisterLeKeyboard(0x0042u, 0x0010u).has_value());

    std::vector<u8> refresh_fail = {kEvtEncryptionKeyRefreshComplete, 3u, 0x06u, 0x42u, 0x00u};
    t.EmitEvent(refresh_fail);
    t.AckQueuedCommands(bd);

    EXPECT_FALSE(BtHidLinkAuthorized(0x0042u));
    EXPECT_TRUE(t.SawDisconnect(0x0042u, kHciReasonAuthFailure));
    const u32 kbd_before_2 = g_kbd_events.load();
    EXPECT_FALSE(BtHidDeliverAttSdu(0x0042u, key_a, sizeof(key_a), false));
    EXPECT_EQ(g_kbd_events.load(), kbd_before_2);

    BtHostDetach(t.Make());
}

std::vector<u8> LeConnected(u16 handle, const u8 peer[6])
{
    std::vector<u8> e = {kEvtLeMetaEvent,
                         19u,
                         kLeSubEvtConnectionComplete,
                         0x00u,
                         static_cast<u8>(handle & 0xFFu),
                         static_cast<u8>(handle >> 8u),
                         0x00u,
                         0x00u};
    e.insert(e.end(), peer, peer + 6);
    e.insert(e.end(), {0x18u, 0x00u, 0x00u, 0x00u, 0x64u, 0x00u, 0x00u});
    return e;
}

std::vector<u8> ClassicConnected(u16 handle, const u8 peer[6])
{
    constexpr u8 kEvtConnectionComplete = 0x03u; // Vol 4 Part E 7.7.3
    std::vector<u8> e = {kEvtConnectionComplete, 11u, 0x00u, static_cast<u8>(handle & 0xFFu),
                         static_cast<u8>(handle >> 8u)};
    e.insert(e.end(), peer, peer + 6);
    e.insert(e.end(), {0x01u, 0x00u}); // ACL, not encrypted
    return e;
}

std::vector<u8> Disconnected(u16 handle)
{
    return {kEvtDisconnectionComplete,     4u, 0x00u, static_cast<u8>(handle & 0xFFu), static_cast<u8>(handle >> 8u),
            kHciReasonRemoteUserTerminated};
}

std::vector<u8> InformationRequests(u32 count)
{
    std::vector<u8> sdu;
    for (u32 i = 0u; i < count; ++i)
        sdu.insert(sdu.end(), {0x0Au, static_cast<u8>(i + 1u), 0x02u, 0x00u, 0x02u, 0x00u});
    return sdu;
}

// ACL data that arrives after its link has gone must not be answered: the
// controller never returns the buffers of packets sent to a dead handle.
void TestDataForADeadLinkUsesNoAclBuffers()
{
    FakeTransport t;
    t.name = "btusb";
    const u8 bd[6] = {0x41u, 0x42u, 0x43u, 0x44u, 0x45u, 0x46u};
    const u8 peer1[6] = {0xD1u, 0xD2u, 0xD3u, 0xD4u, 0xD5u, 0x01u};
    const u8 peer2[6] = {0xD1u, 0xD2u, 0xD3u, 0xD4u, 0xD5u, 0x02u};
    EXPECT_TRUE(BtHostAttach(t.Make()));
    const u16 le_buf = HciOpcode(kOgfLeController, kOcfLeReadBufferSize);
    t.EmitEvent({kEvtCommandComplete, 7u, 1u, static_cast<u8>(le_buf & 0xFFu), static_cast<u8>(le_buf >> 8u), 0x00u,
                 27u, 0x00u, 4u}); // 4 buffers of 27 bytes
    const u16 rd_addr = HciOpcode(kOgfInformational, kOcfReadBdAddr);
    t.EmitEvent({kEvtCommandComplete, 10u, 1u, static_cast<u8>(rd_addr & 0xFFu), static_cast<u8>(rd_addr >> 8u), 0x00u,
                 bd[0], bd[1], bd[2], bd[3], bd[4], bd[5]});
    EXPECT_EQ(BtHostStatsRead().acl_credits_free, 4u);

    // LE link: gone, then a late request PDU for it.
    t.EmitEvent(LeConnected(0x0040u, peer1));
    EXPECT_EQ(BtHostStatsRead().le_links, 1u);
    t.EmitEvent(Disconnected(0x0040u));
    EXPECT_EQ(BtHostStatsRead().le_links, 0u);
    EXPECT_EQ(BtHostStatsRead().acl_credits_free, 4u);
    u64 sent = BtHostStatsRead().acl_packets_sent;
    t.EmitL2cap(0x0040u, kL2capCidSignaling, InformationRequests(40u));
    EXPECT_EQ(BtHostStatsRead().acl_credits_free, 4u);
    EXPECT_EQ(BtHostStatsRead().acl_packets_sent, sent);

    // A classic link is answered while it is up, and gives its buffers back.
    t.EmitEvent(ClassicConnected(0x0080u, peer1));
    t.EmitL2cap(0x0080u, kL2capCidSignaling, InformationRequests(1u));
    EXPECT_EQ(BtHostStatsRead().acl_packets_sent, sent + 1u);
    t.EmitEvent(Disconnected(0x0080u));
    EXPECT_EQ(BtHostStatsRead().acl_credits_free, 4u);
    sent = BtHostStatsRead().acl_packets_sent;
    t.EmitL2cap(0x0080u, kL2capCidSignaling, InformationRequests(40u));
    EXPECT_EQ(BtHostStatsRead().acl_credits_free, 4u);
    EXPECT_EQ(BtHostStatsRead().acl_packets_sent, sent);

    // The next link can still start pairing.
    usize cursor = 0u;
    {
        std::lock_guard<std::mutex> lk(t.mu);
        cursor = t.acls.size();
    }
    t.EmitEvent(LeConnected(0x0041u, peer2));
    const auto pdus = ExtractSmpPdus(t, &cursor);
    EXPECT_TRUE(!pdus.empty() && pdus[0][0] == kSmpPairingRequest);
    EXPECT_FALSE(t.SawDisconnect(0x0041u, kHciReasonAuthFailure));
    BtHostDetach(t.Make());
}

// The first half of a PDU from a dead link must not be completed by the next
// link that gets the same handle.
void TestReassemblyForgetsADeadHandle()
{
    BtAclReassembler reasm{};
    u32 delivered = 0u;
    auto sink = [](void* ctx, u16, const u8*, u32) { ++*static_cast<u32*>(ctx); };
    const u8 start[6] = {4u, 0u, 0x04u, 0x00u, 1u, 2u};
    const u8 rest[2] = {3u, 4u};
    EXPECT_FALSE(reasm.FeedFragment(0x0040u, 2u, start, sizeof(start), sink, &delivered));
    EXPECT_FALSE(reasm.FeedFragment(0x0041u, 2u, start, sizeof(start), sink, &delivered));
    const auto gone = Disconnected(0x0040u);
    reasm.OnHciEvent(gone.data(), static_cast<u32>(gone.size()));
    EXPECT_FALSE(reasm.FeedFragment(0x0040u, kBtAclPbContinuation, rest, sizeof(rest), sink, &delivered));
    EXPECT_TRUE(reasm.FeedFragment(0x0041u, kBtAclPbContinuation, rest, sizeof(rest), sink, &delivered));
    EXPECT_EQ(delivered, 1u);
}

void TestConcurrentAttachDetachAndEventsTsan()
{
    FakeTransport t;
    t.name = "tsan-bt";
    const u8 bd[6] = {0x31u, 0x32u, 0x33u, 0x34u, 0x35u, 0x36u};
    std::atomic<bool> stop{false};

    std::thread rx_worker(
        [&]()
        {
            const std::vector<u8> benign_cc = {
                kEvtCommandComplete, 10u, 1u, 0x09u, 0x10u, 0x00u, bd[0], bd[1], bd[2], bd[3], bd[4], bd[5]};
            while (!stop.load(std::memory_order_relaxed))
            {
                t.EmitEvent(benign_cc);
                (void)BtHostStatsRead();
            }
        });

    for (u32 i = 0u; i < 40u; ++i)
    {
        (void)BtHostAttach(t.Make());
        BtHostDetach(t.Make());
    }
    stop.store(true, std::memory_order_relaxed);
    rx_worker.join();
    EXPECT_FALSE(BtHostStatsRead().attached);
}

// ---- Helpers for the connection-lifecycle tests ------------------------------

// Move the fake clock (100 Hz ticks). The bt-host-timer task never runs in this
// test, so follow it with Nudge to let the host act on the new time.
void AdvanceMs(u64 ms)
{
    g_ticks.fetch_add(ms / 10u, std::memory_order_relaxed);
}

// A harmless controller event (Command Complete for the NOP opcode, one credit).
void Nudge(FakeTransport& t)
{
    t.EmitEvent({kEvtCommandComplete, 3u, 1u, 0x00u, 0x00u});
}

void EmitCommandStatus(FakeTransport& t, u8 status, u16 opcode)
{
    t.EmitEvent({kEvtCommandStatus, 4u, status, 1u, static_cast<u8>(opcode & 0xFFu), static_cast<u8>(opcode >> 8u)});
}

void EmitConnectionComplete(FakeTransport& t, u8 status, u16 handle, const LeAddress& peer)
{
    std::vector<u8> e = {kEvtLeMetaEvent,
                         19u,
                         kLeSubEvtConnectionComplete,
                         status,
                         static_cast<u8>(handle & 0xFFu),
                         static_cast<u8>(handle >> 8u),
                         0x00u,
                         peer.type};
    e.insert(e.end(), peer.addr, peer.addr + 6u);
    e.insert(e.end(), {0x0Cu, 0x00u, 0x00u, 0x00u, 0x90u, 0x01u, 0x00u});
    t.EmitEvent(e);
}

// Commands with `opcode` seen by the controller, from index `from` on.
std::vector<std::vector<u8>> CmdsWithOpcode(FakeTransport& t, u16 opcode, usize from = 0u)
{
    std::vector<std::vector<u8>> out;
    std::lock_guard<std::mutex> lk(t.mu);
    for (usize i = from; i < t.cmds.size(); ++i)
    {
        const auto& c = t.cmds[i];
        if (c.size() >= 3u && c[0] == static_cast<u8>(opcode & 0xFFu) && c[1] == static_cast<u8>(opcode >> 8u))
            out.push_back(c);
    }
    return out;
}

constexpr u16 kOpCreateConn = HciOpcode(kOgfLeController, kOcfLeCreateConnection);
constexpr u16 kOpCreateConnCancel = HciOpcode(kOgfLeController, kOcfLeCreateConnectionCancel);

// A peer that never answers (switched off, out of range, or a spoofed advert)
// must not leave the manager in Connecting for ever.
void TestConnectAttemptTimesOut()
{
    FakeTransport t;
    const u8 bd[6] = {0x51u, 0x52u, 0x53u, 0x54u, 0x55u, 0x56u};
    const LeAddress x{0u, {0xD1u, 0xD2u, 0xD3u, 0xD4u, 0xD5u, 0xD6u}};
    const LeAddress y{0u, {0xE1u, 0xE2u, 0xE3u, 0xE4u, 0xE5u, 0xE6u}};
    EXPECT_TRUE(BtHostAttach(t.Make()));
    t.AckQueuedCommands(bd);

    EXPECT_TRUE(BtHostConnect(x));
    t.AckQueuedCommands(bd);
    EXPECT_EQ(CmdsWithOpcode(t, kOpCreateConn).size(), static_cast<usize>(1u));
    EmitCommandStatus(t, 0x00u, kOpCreateConn);
    AdvanceMs(5000u);
    Nudge(t);
    EXPECT_EQ(CmdsWithOpcode(t, kOpCreateConnCancel).size(), static_cast<usize>(0u)); // a user's attempt gets longer
    AdvanceMs(25000u);
    Nudge(t);
    EXPECT_EQ(CmdsWithOpcode(t, kOpCreateConnCancel).size(), static_cast<usize>(1u));
    // The controller confirms the cancel: the host is usable again.
    t.EmitEvent({kEvtCommandComplete, 4u, 1u, static_cast<u8>(kOpCreateConnCancel & 0xFFu),
                 static_cast<u8>(kOpCreateConnCancel >> 8u), 0x00u});
    EmitConnectionComplete(t, 0x02u, 0u, x);
    EXPECT_TRUE(BtHostConnect(y));

    // The answer to a cancel is lost: give up after the command timeout.
    t.AckQueuedCommands(bd);
    AdvanceMs(30000u);
    Nudge(t);
    EXPECT_EQ(CmdsWithOpcode(t, kOpCreateConnCancel).size(), static_cast<usize>(2u));
    EXPECT_FALSE(BtHostConnect(x));
    AdvanceMs(3000u);
    Nudge(t);
    EXPECT_TRUE(BtHostConnect(x));
    BtHostDetach(t.Make());
}

constexpr u16 kOpScanParams = HciOpcode(kOgfLeController, kOcfLeSetScanParameters);
constexpr u16 kOpScanEnable = HciOpcode(kOgfLeController, kOcfLeSetScanEnable);
const std::vector<u8> kHidAd = {0x02u, 0x01u, 0x06u, 0x03u, 0x03u, 0x12u, 0x18u}; // flags, HID service UUID

usize CmdMark(FakeTransport& t)
{
    std::lock_guard<std::mutex> lk(t.mu);
    return t.cmds.size();
}

void EmitAdvert(FakeTransport& t, u8 event_type, const LeAddress& a, const std::vector<u8>& ad)
{
    std::vector<u8> e = {kEvtLeMetaEvent, static_cast<u8>(12u + ad.size()), kLeSubEvtAdvertisingReport, 1u, event_type,
                         a.type};
    e.insert(e.end(), a.addr, a.addr + 6u);
    e.push_back(static_cast<u8>(ad.size()));
    e.insert(e.end(), ad.begin(), ad.end());
    e.push_back(static_cast<u8>(-50));
    t.EmitEvent(e);
}

void EmitDisconnection(FakeTransport& t, u16 handle, u8 reason)
{
    t.EmitEvent(
        {kEvtDisconnectionComplete, 4u, 0x00u, static_cast<u8>(handle & 0xFFu), static_cast<u8>(handle >> 8u), reason});
}

usize ScanStarts(FakeTransport& t, usize from)
{
    usize n = 0u;
    for (const auto& c : CmdsWithOpcode(t, kOpScanEnable, from))
        n += (c.size() >= 4u && c[3] == 1u) ? 1u : 0u;
    return n;
}

bool ConnectsTo(FakeTransport& t, usize from, const LeAddress& a)
{
    for (const auto& c : CmdsWithOpcode(t, kOpCreateConn, from))
    {
        if (c.size() >= 15u && c[8] == a.type && std::memcmp(c.data() + 9u, a.addr, 6u) == 0)
            return true;
    }
    return false;
}

// Losing a bonded keyboard (it sleeps, or walks out of range) must bring the scan
// back, and its next advert must connect it again.
void TestBondedDevicesReconnect()
{
    FakeTransport t;
    const u8 bd[6] = {0x61u, 0x62u, 0x63u, 0x64u, 0x65u, 0x66u};
    const LeAddress kbd{0u, {0xA1u, 0xA2u, 0xA3u, 0xA4u, 0xA5u, 0xA6u}};
    const LeAddress mouse{0u, {0xB1u, 0xB2u, 0xB3u, 0xB4u, 0xB5u, 0xB6u}};
    EXPECT_TRUE(BtHostAttach(t.Make()));
    t.AckQueuedCommands(bd);
    Nudge(t);
    t.AckQueuedCommands(bd);
    // No bond, so nothing could be reconnected: no scan.
    EXPECT_EQ(ScanStarts(t, 0u), static_cast<usize>(0u));

    EXPECT_TRUE(BtHostConnect(kbd));
    t.AckQueuedCommands(bd);
    PairAndAuthorizeLink(t, 0x0043u, bd, kbd.addr);
    EXPECT_TRUE(BtHidLinkAuthorized(0x0043u));
    Nudge(t);
    t.AckQueuedCommands(bd);
    EXPECT_EQ(ScanStarts(t, 0u), static_cast<usize>(0u)); // the only bonded device is connected

    // The keyboard goes to sleep: scan (passively), and connect on its advert.
    usize mark = CmdMark(t);
    EmitDisconnection(t, 0x0043u, 0x13u);
    Nudge(t);
    t.AckQueuedCommands(bd);
    EXPECT_EQ(ScanStarts(t, mark), static_cast<usize>(1u));
    const auto params = CmdsWithOpcode(t, kOpScanParams, mark);
    EXPECT_TRUE(!params.empty() && params.back()[3] == kLeScanTypePassive);
    mark = CmdMark(t);
    EmitAdvert(t, kLeAdvInd, kbd, kHidAd);
    t.AckQueuedCommands(bd);
    EXPECT_TRUE(ConnectsTo(t, mark, kbd));

    // The attempt fails (0x3E): the scan comes back, and the next try waits a little.
    mark = CmdMark(t);
    EmitConnectionComplete(t, 0x3Eu, 0u, kbd);
    Nudge(t);
    t.AckQueuedCommands(bd);
    EXPECT_EQ(ScanStarts(t, mark), static_cast<usize>(1u));
    EmitAdvert(t, kLeAdvInd, kbd, kHidAd);
    t.AckQueuedCommands(bd);
    EXPECT_FALSE(ConnectsTo(t, mark, kbd)); // backing off

    // A directed advert has no AD data. It counts for a bonded address that is no
    // longer in the scan table, and for nobody else.
    for (u8 i = 0u; i < 20u; ++i)
        EmitAdvert(t, kLeAdvNonconnInd, LeAddress{0u, {i, 1u, 1u, 1u, 1u, 1u}}, {});
    AdvanceMs(5000u);
    Nudge(t);
    EmitAdvert(t, kLeAdvDirectInd, mouse, {});
    t.AckQueuedCommands(bd);
    EXPECT_FALSE(ConnectsTo(t, mark, mouse));
    EmitAdvert(t, kLeAdvDirectInd, kbd, {});
    t.AckQueuedCommands(bd);
    EXPECT_TRUE(ConnectsTo(t, mark, kbd));

    // An automatic attempt is cut short after a few seconds, then scanning goes on.
    mark = CmdMark(t);
    EmitCommandStatus(t, 0x00u, kOpCreateConn);
    AdvanceMs(6000u);
    Nudge(t);
    t.AckQueuedCommands(bd);
    EXPECT_EQ(CmdsWithOpcode(t, kOpCreateConnCancel, mark).size(), static_cast<usize>(1u));
    EmitConnectionComplete(t, 0x02u, 0u, kbd);
    Nudge(t);
    t.AckQueuedCommands(bd);
    EXPECT_EQ(ScanStarts(t, mark), static_cast<usize>(1u));

    // While the mouse is connected the host still looks for the keyboard.
    EXPECT_TRUE(BtHostConnect(mouse));
    t.AckQueuedCommands(bd);
    mark = CmdMark(t);
    PairAndAuthorizeLink(t, 0x0044u, bd, mouse.addr);
    EXPECT_TRUE(BtHidLinkAuthorized(0x0044u));
    Nudge(t);
    t.AckQueuedCommands(bd);
    EXPECT_EQ(ScanStarts(t, mark), static_cast<usize>(1u));
    AdvanceMs(60000u);
    EmitAdvert(t, kLeAdvInd, kbd, kHidAd);
    t.AckQueuedCommands(bd);
    EXPECT_TRUE(ConnectsTo(t, mark, kbd));
    BtHostDetach(t.Make());
}

// Anyone can send an advert with a bonded address. When the peer then fails to
// encrypt, the host must not reconnect to it in a tight loop.
void TestSpoofedReconnectBacksOff()
{
    FakeTransport t;
    const u8 bd[6] = {0x71u, 0x72u, 0x73u, 0x74u, 0x75u, 0x76u};
    const LeAddress kbd{0u, {0xA7u, 0xA2u, 0xA3u, 0xA4u, 0xA5u, 0xA6u}};
    EXPECT_TRUE(BtHostAttach(t.Make()));
    t.AckQueuedCommands(bd);
    EXPECT_TRUE(BtHostConnect(kbd));
    t.AckQueuedCommands(bd);
    PairAndAuthorizeLink(t, 0x0045u, bd, kbd.addr);
    EmitDisconnection(t, 0x0045u, 0x13u);
    Nudge(t);
    t.AckQueuedCommands(bd);

    u32 connects = 0u;
    for (u32 second = 0u; second < 60u; ++second)
    {
        const usize mark = CmdMark(t);
        EmitAdvert(t, kLeAdvInd, kbd, kHidAd);
        t.AckQueuedCommands(bd);
        if (ConnectsTo(t, mark, kbd))
        {
            ++connects;
            EmitConnectionComplete(t, 0x00u, 0x0046u, kbd);
            t.EmitEvent({kEvtEncryptionChange, 4u, 0x06u, 0x46u, 0x00u, 0x00u}); // PIN or Key Missing
            t.AckQueuedCommands(bd);
            EmitDisconnection(t, 0x0046u, kHciReasonAuthFailure);
        }
        AdvanceMs(1000u);
        Nudge(t);
        t.AckQueuedCommands(bd);
    }
    EXPECT_TRUE(connects >= 2u);
    EXPECT_TRUE(connects <= 8u);
    BtHostDetach(t.Make());
}

// One PDU of 250 unknown 4-byte commands must not fill the send queue that all
// links share.
void TestSignallingFloodStaysOnItsLink()
{
    FakeTransport t;
    const u8 bd[6] = {0x81u, 0x82u, 0x83u, 0x84u, 0x85u, 0x86u};
    const LeAddress a{0u, {0xC1u, 0xC2u, 0xC3u, 0xC4u, 0xC5u, 0xC6u}};
    const LeAddress b{0u, {0xC7u, 0xC2u, 0xC3u, 0xC4u, 0xC5u, 0xC6u}};
    EXPECT_TRUE(BtHostAttach(t.Make()));
    t.AckQueuedCommands(bd);
    std::vector<u8> flood;
    for (u32 i = 0u; i < 250u; ++i)
        flood.insert(flood.end(), {0x7Fu, static_cast<u8>(1u + (i % 255u)), 0x00u, 0x00u});

    // A classic link gets one Command Reject: signalling MTU exceeded, ours is 48.
    const u8 classic_peer[6] = {0xB1u, 0xB2u, 0xB3u, 0xB4u, 0xB5u, 0xB6u};
    t.EmitEvent(ClassicConnected(0x0077u, classic_peer));
    usize cursor = 0u;
    t.EmitL2cap(0x0077u, kL2capCidSignaling, flood);
    auto rejects = ExtractPdus(t, &cursor, kL2capCidSignaling, 0x0077u);
    EXPECT_EQ(rejects.size(), static_cast<usize>(1u));
    const std::vector<u8> want = {0x01u, 0x01u, 0x04u, 0x00u, 0x01u, 0x00u, 0x30u, 0x00u};
    EXPECT_TRUE(!rejects.empty() && rejects[0] == want);
    t.EmitEvent({kEvtNumberOfCompletedPackets, 5u, 1u, 0x77u, 0x00u, 0x10u, 0x00u});

    // LE has no such channel (its signalling is CID 0x0005): no answer at all, and a
    // second link can still start pairing.
    EmitConnectionComplete(t, 0x00u, 0x0047u, a);
    (void)ExtractPdus(t, &cursor, kL2capCidSmp);
    t.EmitL2cap(0x0047u, kL2capCidSignaling, flood);
    EXPECT_TRUE(ExtractPdus(t, &cursor, kL2capCidSignaling).empty());
    EmitConnectionComplete(t, 0x00u, 0x0048u, b);
    t.AckQueuedCommands(bd);
    const auto smp = ExtractPdus(t, &cursor, kL2capCidSmp, 0x0048u);
    EXPECT_TRUE(!smp.empty() && smp[0][0] == kSmpPairingRequest);
    EXPECT_FALSE(t.SawDisconnect(0x0048u, kHciReasonAuthFailure));
    BtHostDetach(t.Make());
}

// A button held while the link drops must not stay pressed.
void TestHeldMouseButtonIsReleased()
{
    FakeTransport t;
    const u8 bd[6] = {0x91u, 0x92u, 0x93u, 0x94u, 0x95u, 0x96u};
    const u8 peer[6] = {0xF1u, 0xF2u, 0xF3u, 0xF4u, 0xF5u, 0xF6u};
    // 5-button mouse with 8-bit X/Y/Wheel, no report ID.
    const u8 map[] = {0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x09, 0x01, 0xA1, 0x00, 0x05, 0x09, 0x19,
                      0x01, 0x29, 0x05, 0x15, 0x00, 0x25, 0x01, 0x95, 0x05, 0x75, 0x01, 0x81, 0x02,
                      0x95, 0x01, 0x75, 0x03, 0x81, 0x01, 0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x09,
                      0x38, 0x15, 0x81, 0x25, 0x7F, 0x75, 0x08, 0x95, 0x03, 0x81, 0x06, 0xC0, 0xC0};
    EXPECT_TRUE(BtHostAttach(t.Make()));
    t.AckQueuedCommands(bd);
    for (u32 round = 0u; round < 3u; ++round)
    {
        const bool held = round != 1u;
        const bool forced = round == 2u; // we end the link: released then, not when it is gone
        const u16 h = static_cast<u16>(0x0049u + round);
        const u8 addr[6] = {static_cast<u8>(peer[0] + round), peer[1], peer[2], peer[3], peer[4], peer[5]};
        PairAndAuthorizeLink(t, h, bd, addr);
        t.EmitEvent({kEvtNumberOfCompletedPackets, 5u, 1u, static_cast<u8>(h), 0x00u, 0x10u, 0x00u});
        EXPECT_TRUE(BtHidRegisterLeKeyboard(h, 0x0010u).has_value());
        EXPECT_TRUE(BtHidAttachReportMap(h, map, sizeof(map)));
        EXPECT_TRUE(BtHidMapReportHandle(h, 0x0011u, 0u));
        const u8 press[7] = {kAttHandleValueNotification, 0x11u, 0x00u, 0x01u, 0x05u, 0x00u, 0x00u};
        const u8 release[7] = {kAttHandleValueNotification, 0x11u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u};
        g_mouse_packets = 0u;
        (void)BtHidDeliverAttSdu(h, press, sizeof(press), false);
        EXPECT_EQ(g_mouse_packets, static_cast<u32>(1u));
        EXPECT_EQ(g_mouse_last.buttons, static_cast<u8>(1u));
        if (!held)
            (void)BtHidDeliverAttSdu(h, release, sizeof(release), false);
        if (forced)
        {
            EXPECT_TRUE(BtHostDisconnect(h));
            EXPECT_EQ(g_mouse_packets, static_cast<u32>(2u));
        }
        EmitDisconnection(t, h, 0x08u);                   // supervision timeout
        EXPECT_EQ(g_mouse_packets, static_cast<u32>(2u)); // the release, sent exactly once
        EXPECT_EQ(g_mouse_last.buttons, static_cast<u8>(0u));
        EXPECT_EQ(g_mouse_last.dx, 0);
    }
    BtHostDetach(t.Make());
}

// A device that was reset has lost its key. The host never replaces the bond by
// itself; after the user forgot it, pairing starts from scratch.
void TestForgetAllowsPairingAgain()
{
    FakeTransport t;
    const u8 bd[6] = {0x4Au, 0x42u, 0x43u, 0x44u, 0x45u, 0x46u};
    const LeAddress peer{0u, {0x3Au, 0x32u, 0x33u, 0x34u, 0x35u, 0x36u}};
    const LeAddress other{0u, {0x3Bu, 0x32u, 0x33u, 0x34u, 0x35u, 0x36u}};
    constexpr u16 kOpEncrypt = HciOpcode(kOgfLeController, kOcfLeEnableEncryption);
    EXPECT_TRUE(BtHostAttach(t.Make()));
    t.AckQueuedCommands(bd);
    PairAndAuthorizeLink(t, 0x0050u, bd, peer.addr);
    EXPECT_EQ(BtHostStatsRead().smp_bonds, static_cast<u32>(1u));
    EmitDisconnection(t, 0x0050u, 0x13u);

    // Reconnect: the stored key is offered, the device refuses it (PIN or Key Missing).
    usize mark = CmdMark(t);
    EmitConnectionComplete(t, 0x00u, 0x0051u, peer);
    t.AckQueuedCommands(bd);
    EXPECT_EQ(CmdsWithOpcode(t, kOpEncrypt, mark).size(), static_cast<usize>(1u));
    t.EmitEvent({kEvtEncryptionChange, 4u, 0x06u, 0x51u, 0x00u, 0x00u});
    t.AckQueuedCommands(bd);
    EXPECT_TRUE(t.SawDisconnect(0x0051u, kHciReasonAuthFailure));
    EmitDisconnection(t, 0x0051u, 0x16u);
    EXPECT_EQ(BtHostStatsRead().smp_bonds, static_cast<u32>(1u)); // kept: this could be a spoofed device

    EXPECT_FALSE(BtHostForget(other));
    EXPECT_TRUE(BtHostForget(peer));
    EXPECT_FALSE(BtHostForget(peer));
    EXPECT_EQ(BtHostStatsRead().smp_bonds, static_cast<u32>(0u));

    mark = CmdMark(t);
    usize cursor = 0u;
    (void)ExtractPdus(t, &cursor, kL2capCidSmp);
    EmitConnectionComplete(t, 0x00u, 0x0052u, peer);
    t.AckQueuedCommands(bd);
    const auto smp = ExtractPdus(t, &cursor, kL2capCidSmp, 0x0052u);
    EXPECT_TRUE(!smp.empty() && smp[0][0] == kSmpPairingRequest);
    EXPECT_TRUE(CmdsWithOpcode(t, kOpEncrypt, mark).empty());
    EmitDisconnection(t, 0x0052u, 0x13u);

    // Forgetting a device that is connected also ends its link.
    PairAndAuthorizeLink(t, 0x0053u, bd, peer.addr);
    EXPECT_TRUE(BtHostForget(peer));
    t.AckQueuedCommands(bd);
    EXPECT_TRUE(t.SawDisconnect(0x0053u, kHciReasonRemoteUserTerminated));
    EXPECT_FALSE(BtHidLinkAuthorized(0x0053u));
    BtHostDetach(t.Make());
}

// The user can look for devices and pick one instead of knowing its address.
void TestDiscoveryListsNearbyDevices()
{
    FakeTransport t;
    const u8 bd[6] = {0x4Cu, 0x42u, 0x43u, 0x44u, 0x45u, 0x46u};
    const LeAddress mouse{1u, {0x3Cu, 0x32u, 0x33u, 0x34u, 0x35u, 0xF6u}};
    const LeAddress kbd{0u, {0x3Du, 0x32u, 0x33u, 0x34u, 0x35u, 0x36u}};
    BtHostNearbyDevice near[kLeMaxScanResults] = {};
    EXPECT_FALSE(BtHostStartDiscovery()); // not attached
    EXPECT_EQ(BtHostScanSnapshot(near, kLeMaxScanResults), static_cast<u32>(0u));
    EXPECT_TRUE(BtHostAttach(t.Make()));
    t.AckQueuedCommands(bd);
    PairAndAuthorizeLink(t, 0x0054u, bd, kbd.addr);

    usize mark = CmdMark(t);
    EXPECT_TRUE(BtHostStartDiscovery());
    t.AckQueuedCommands(bd);
    EXPECT_EQ(ScanStarts(t, mark), static_cast<usize>(1u));
    const auto params = CmdsWithOpcode(t, kOpScanParams, mark);
    EXPECT_TRUE(!params.empty() && params.back()[3] == kLeScanTypeActive); // names come in scan responses

    // Name "My Mouse" with a control byte in it, mouse appearance (0x03C2).
    EmitAdvert(t, kLeAdvInd, mouse, {0x03u, 0x19u, 0xC2u, 0x03u});
    EmitAdvert(t, kLeAdvScanRsp, mouse, {0x09u, 0x09u, 'M', 'y', 0x1Bu, 'M', 'o', 'u', 's', 'e'});
    EmitAdvert(t, kLeAdvInd, kbd, kHidAd);
    const u32 n = BtHostScanSnapshot(near, kLeMaxScanResults);
    EXPECT_EQ(n, static_cast<u32>(2u));
    EXPECT_STREQ(near[0].name, "My?Mouse");
    EXPECT_TRUE(near[0].addr.type == 1u && std::memcmp(near[0].addr.addr, mouse.addr, 6u) == 0);
    EXPECT_TRUE(near[0].input_device && near[0].connectable);
    EXPECT_FALSE(near[0].bonded || near[0].connected);
    EXPECT_EQ(near[0].rssi, static_cast<i8>(-50));
    EXPECT_TRUE(near[1].bonded && near[1].connected);
    EXPECT_EQ(BtHostScanSnapshot(near, 1u), static_cast<u32>(1u));

    // Bounded: the scan ends by itself, the list stays.
    mark = CmdMark(t);
    AdvanceMs(31000u);
    Nudge(t);
    t.AckQueuedCommands(bd);
    const auto stops = CmdsWithOpcode(t, kOpScanEnable, mark);
    EXPECT_TRUE(!stops.empty() && stops.back()[3] == 0u);
    EXPECT_EQ(BtHostScanSnapshot(near, kLeMaxScanResults), static_cast<u32>(2u));

    // Bonds, links and the pairing that waits for the user.
    EmitConnectionComplete(t, 0x00u, 0x0055u, mouse);
    t.EmitL2cap(0x0055u, kL2capCidSmp,
                {kSmpPairingResponse, kSmpIoNoInputNoOutput, 0x00u, static_cast<u8>(kSmpAuthBonding | kSmpAuthSc), 16u,
                 0x00u, 0x00u});
    BtHostKnownDevice known[kBtHostMaxKnownDevices] = {};
    EXPECT_EQ(BtHostKnownSnapshot(known, kBtHostMaxKnownDevices), static_cast<u32>(2u));
    EXPECT_TRUE(known[0].bonded && known[0].connected && known[0].handle == 0x0054u);
    EXPECT_TRUE(known[0].waiting == BtHostWaiting::Nothing);
    EXPECT_TRUE(!known[1].bonded && known[1].connected && known[1].handle == 0x0055u);
    EXPECT_TRUE(known[1].waiting == BtHostWaiting::Approval);

    // Disconnected on purpose: it stays away until the user asks for it again.
    EXPECT_TRUE(BtHostDisconnect(0x0054u));
    EmitDisconnection(t, 0x0054u, 0x16u);
    AdvanceMs(120000u);
    Nudge(t);
    mark = CmdMark(t);
    EmitAdvert(t, kLeAdvInd, kbd, kHidAd);
    t.AckQueuedCommands(bd);
    EXPECT_FALSE(ConnectsTo(t, mark, kbd));
    EXPECT_TRUE(BtHostConnect(kbd));
    BtHostDetach(t.Make());
}

// ATT is symmetric: a peripheral may ask us, and stops all traffic (key reports
// too) when a request is not answered within 30 s.
void TestAttRequestsAreAnswered()
{
    FakeTransport t;
    const u8 bd[6] = {0x41u, 0x42u, 0x43u, 0x44u, 0x45u, 0x46u};
    const LeAddress peer{0u, {0x31u, 0x32u, 0x33u, 0x34u, 0x35u, 0x36u}};
    EXPECT_TRUE(BtHostAttach(t.Make()));
    t.AckQueuedCommands(bd);
    usize cursor = 0u;
    const u16 h = 0x004Bu;
    auto ask = [&](const std::vector<u8>& req)
    {
        (void)ExtractPdus(t, &cursor, kL2capCidAtt);
        t.EmitL2cap(h, kL2capCidAtt, req);
        t.EmitEvent({kEvtNumberOfCompletedPackets, 5u, 1u, static_cast<u8>(h), 0x00u, 0x10u, 0x00u});
        return ExtractPdus(t, &cursor, kL2capCidAtt, h);
    };
    auto expect_reply = [&](const std::vector<u8>& req, const std::vector<u8>& want)
    {
        const auto got = ask(req);
        EXPECT_EQ(got.size(), static_cast<usize>(1u));
        EXPECT_TRUE(got.size() == 1u && got[0] == want);
    };

    // Before encryption already.
    EmitConnectionComplete(t, 0x00u, h, peer);
    expect_reply({0x02u, 0xF7u, 0x00u}, {0x03u, 0x17u, 0x00u});
    EmitDisconnection(t, h, 0x13u);

    PairAndAuthorizeLink(t, h, bd, peer.addr);
    expect_reply({0x02u, 0xF7u, 0x00u}, {0x03u, 0x17u, 0x00u});               // MTU stays 23
    expect_reply({0x0Au, 0x99u, 0x00u}, {0x01u, 0x0Au, 0x99u, 0x00u, 0x01u}); // no such handle
    expect_reply({0x0Eu, 0x01u, 0x00u, 0x02u, 0x00u}, {0x01u, 0x0Eu, 0x00u, 0x00u, 0x06u});
    // Read By Type, Device Name (0x2A00).
    auto name = ask({0x08u, 0x01u, 0x00u, 0xFFu, 0xFFu, 0x00u, 0x2Au});
    EXPECT_EQ(name.size(), static_cast<usize>(1u));
    EXPECT_TRUE(name.size() == 1u && name[0].size() > 4u && name[0][0] == 0x09u &&
                std::string(name[0].begin() + 4, name[0].end()) == "DuetOS");
    // Nothing can be written, and a command never gets an answer.
    const auto write = ask({0x12u, 0x03u, 0x00u, 0x41u});
    EXPECT_TRUE(write.size() == 1u && write[0].size() == 5u && write[0][0] == 0x01u && write[0][4] == 0x03u);
    EXPECT_TRUE(ask({0x52u, 0x03u, 0x00u, 0x41u}).empty());
    EXPECT_TRUE(ask({0x1Eu}).empty());
    BtHostDetach(t.Make());
}

// The peripheral asks for its power-saving link settings (L2CAP code 0x12).
void TestConnectionParameterUpdate()
{
    FakeTransport t;
    const u8 bd[6] = {0x47u, 0x42u, 0x43u, 0x44u, 0x45u, 0x46u};
    const LeAddress peer{0u, {0x37u, 0x32u, 0x33u, 0x34u, 0x35u, 0x36u}};
    constexpr u16 kOpConnUpdate = HciOpcode(kOgfLeController, 0x0013u);
    const u16 h = 0x004Cu;
    EXPECT_TRUE(BtHostAttach(t.Make()));
    t.AckQueuedCommands(bd);
    EmitConnectionComplete(t, 0x00u, h, peer);
    usize cursor = 0u;
    auto ask = [&](const std::vector<u8>& req)
    {
        (void)ExtractPdus(t, &cursor, kL2capCidLeSignaling);
        t.EmitL2cap(h, kL2capCidLeSignaling, req);
        const auto got = ExtractPdus(t, &cursor, kL2capCidLeSignaling, h);
        return got.size() == 1u ? got[0] : std::vector<u8>{};
    };
    const std::vector<u8> accepted = {0x13u, 0x01u, 0x02u, 0x00u, 0x00u, 0x00u};
    const std::vector<u8> refused = {0x13u, 0x01u, 0x02u, 0x00u, 0x01u, 0x00u};
    // interval 9..12, latency 20, timeout 300
    const std::vector<u8> good = {0x12u, 0x01u, 0x08u, 0x00u, 0x09u, 0x00u, 0x0Cu, 0x00u, 0x14u, 0x00u, 0x2Cu, 0x01u};

    // 24..40, latency 30, timeout 300: 3000 ms is not above 31 * 50 ms * 2.
    EXPECT_TRUE(ask({0x12u, 0x01u, 0x08u, 0x00u, 0x18u, 0x00u, 0x28u, 0x00u, 0x1Eu, 0x00u, 0x2Cu, 0x01u}) == refused);
    // min above max; interval below 7.5 ms; latency above 499.
    EXPECT_TRUE(ask({0x12u, 0x01u, 0x08u, 0x00u, 0x0Cu, 0x00u, 0x09u, 0x00u, 0x00u, 0x00u, 0x2Cu, 0x01u}) == refused);
    EXPECT_TRUE(ask({0x12u, 0x01u, 0x08u, 0x00u, 0x05u, 0x00u, 0x09u, 0x00u, 0x00u, 0x00u, 0x2Cu, 0x01u}) == refused);
    EXPECT_TRUE(ask({0x12u, 0x01u, 0x08u, 0x00u, 0x06u, 0x00u, 0x06u, 0x00u, 0xF4u, 0x01u, 0x80u, 0x0Cu}) == refused);
    // Not eight bytes long: Command Reject, not silence.
    const std::vector<u8> not_understood = {0x01u, 0x01u, 0x02u, 0x00u, 0x00u, 0x00u};
    EXPECT_TRUE(ask({0x12u, 0x01u, 0x02u, 0x00u, 0x09u, 0x00u}) == not_understood);
    t.AckQueuedCommands(bd);
    EXPECT_TRUE(CmdsWithOpcode(t, kOpConnUpdate).empty());

    EXPECT_TRUE(ask(good) == accepted);
    t.AckQueuedCommands(bd);
    auto upd = CmdsWithOpcode(t, kOpConnUpdate);
    EXPECT_EQ(upd.size(), static_cast<usize>(1u));
    const std::vector<u8> want = {0x13u, 0x20u, 0x0Eu, 0x4Cu, 0x00u, 0x09u, 0x00u, 0x0Cu, 0x00u,
                                  0x14u, 0x00u, 0x2Cu, 0x01u, 0x00u, 0x00u, 0x00u, 0x00u};
    EXPECT_TRUE(!upd.empty() && upd[0] == want);

    // One update at a time, so a peer cannot fill the command queue.
    EXPECT_TRUE(ask(good) == refused);
    t.EmitEvent({kEvtLeMetaEvent, 10u, kLeSubEvtConnectionUpdateComplete, 0x00u, 0x4Cu, 0x00u, 0x0Cu, 0x00u, 0x14u,
                 0x00u, 0x2Cu, 0x01u});
    EXPECT_TRUE(ask(good) == accepted);
    // The controller refuses the command: the next request is not locked out.
    t.AckQueuedCommands(bd);
    EmitCommandStatus(t, 0x1Au, kOpConnUpdate);
    EXPECT_TRUE(ask(good) == accepted);

    // The transport refuses the command at once: the peer is not told that an
    // update is coming, and is not locked out either.
    t.AckQueuedCommands(bd);
    EmitCommandStatus(t, 0x1Au, kOpConnUpdate);
    t.refuse_cmds = true;
    EXPECT_TRUE(ask(good) == refused);
    t.refuse_cmds = false;
    EXPECT_TRUE(ask(good) == accepted);
    BtHostDetach(t.Make());
}

// Answer the commands from index `from` on, once each; a scan start gets
// `scan_status`, scan parameters get `params_status`.
void AckFrom(FakeTransport& t, usize from, u8 scan_status = 0u, u8 params_status = 0u)
{
    for (usize i = from; i < CmdMark(t); ++i)
    {
        std::vector<u8> c;
        {
            std::lock_guard<std::mutex> lk(t.mu);
            c = t.cmds[i];
        }
        const u16 op = static_cast<u16>(c[0] | (c[1] << 8u));
        u8 status = 0u;
        if (op == kOpScanEnable && c[3] == 1u)
            status = scan_status;
        else if (op == kOpScanParams)
            status = params_status;
        t.EmitEvent({kEvtCommandComplete, 4u, 1u, c[0], c[1], status});
    }
}

// Attach and leave one bonded, disconnected keyboard behind. Returns the index
// of the first command after its link went away; nothing from there on is answered.
usize AttachWithSleepingKeyboard(FakeTransport& t, const LeAddress& kbd)
{
    const u8 bd[6] = {0x48u, 0x42u, 0x43u, 0x44u, 0x45u, 0x46u};
    EXPECT_TRUE(BtHostAttach(t.Make()));
    t.AckQueuedCommands(bd);
    PairAndAuthorizeLink(t, 0x0060u, bd, kbd.addr);
    EXPECT_TRUE(BtHidLinkAuthorized(0x0060u));
    t.AckQueuedCommands(bd);
    const usize mark = CmdMark(t);
    EmitDisconnection(t, 0x0060u, 0x13u);
    Nudge(t);
    return mark;
}

// The controller refuses to scan, or its answer is lost. The host must not
// believe that it scans: without adverts nothing would ever reconnect.
void TestFailedScanStartIsRetried()
{
    const LeAddress kbd{0u, {0x39u, 0x32u, 0x33u, 0x34u, 0x35u, 0x36u}};
    enum class Failure
    {
        EnableRefused,
        ParamsRefused,
        EnableLost,
    };
    for (const Failure f : {Failure::EnableRefused, Failure::ParamsRefused, Failure::EnableLost})
    {
        FakeTransport t;
        usize mark = AttachWithSleepingKeyboard(t, kbd);
        if (f == Failure::EnableLost)
        {
            t.EmitEvent({kEvtCommandComplete, 4u, 1u, static_cast<u8>(kOpScanParams & 0xFFu),
                         static_cast<u8>(kOpScanParams >> 8u), 0u});
            EXPECT_EQ(ScanStarts(t, mark), static_cast<usize>(1u));
            mark = CmdMark(t);
            AdvanceMs(2500u); // the command watchdog gives up on it
            Nudge(t);
        }
        else
        {
            AckFrom(t, mark, f == Failure::EnableRefused ? 0x0Cu : 0u, f == Failure::ParamsRefused ? 0x0Cu : 0u);
            EXPECT_EQ(ScanStarts(t, mark), static_cast<usize>(1u));
            // Refused as "disallowed": an attempt whose cancel was lost may still run.
            EXPECT_EQ(CmdsWithOpcode(t, kOpCreateConnCancel, mark).size(),
                      static_cast<usize>(f == Failure::EnableRefused ? 1u : 0u));
            mark = CmdMark(t);
        }
        for (u32 i = 0u; i < 5u; ++i)
            Nudge(t);
        EXPECT_EQ(ScanStarts(t, mark), static_cast<usize>(0u)); // not on every event
        AdvanceMs(3000u);
        Nudge(t);
        AckFrom(t, mark);
        EXPECT_EQ(ScanStarts(t, mark), static_cast<usize>(1u));

        // Now it runs, so it is left alone, and the keyboard comes back.
        mark = CmdMark(t);
        AdvanceMs(60000u);
        Nudge(t);
        AckFrom(t, mark);
        EXPECT_EQ(ScanStarts(t, mark), static_cast<usize>(0u));
        EmitAdvert(t, kLeAdvInd, kbd, kHidAd);
        AckFrom(t, mark);
        EXPECT_TRUE(ConnectsTo(t, mark, kbd));
        BtHostDetach(t.Make());
    }

    // A controller that never agrees is asked again and again, but slowly.
    FakeTransport t;
    const usize start = AttachWithSleepingKeyboard(t, kbd);
    AckFrom(t, start, 0x0Cu);
    for (u32 second = 0u; second < 60u; ++second)
    {
        const usize mark = CmdMark(t);
        AdvanceMs(1000u);
        Nudge(t);
        AckFrom(t, mark, 0x0Cu);
    }
    EXPECT_TRUE(ScanStarts(t, start) >= 10u);
    EXPECT_TRUE(ScanStarts(t, start) <= 40u);
    BtHostDetach(t.Make());
}

// `bt forget` while the stored key is in use: the link may not become trusted
// any more, and it must end even if the command queue was full at that moment.
void TestForgottenLinkStaysUntrusted()
{
    const LeAddress kbd{0u, {0x38u, 0x32u, 0x33u, 0x34u, 0x35u, 0x36u}};
    for (const bool queue_full : {false, true})
    {
        FakeTransport t;
        usize mark = AttachWithSleepingKeyboard(t, kbd);
        AckFrom(t, mark);
        mark = CmdMark(t);
        usize cursor = 0u;
        (void)ExtractPdus(t, &cursor, kL2capCidAtt);
        EmitConnectionComplete(t, 0x00u, 0x0061u, kbd);
        if (queue_full)
        {
            for (u32 i = 0u; i < 20u; ++i)
                EXPECT_TRUE(BtHostStartDiscovery());
        }
        const u64 dropped = BtHostStatsRead().hci_cmds_dropped;
        EXPECT_TRUE(BtHostForget(kbd));
        EXPECT_EQ(BtHostStatsRead().hci_cmds_dropped > dropped, queue_full);
        t.EmitEvent({kEvtEncryptionChange, 4u, 0x00u, 0x61u, 0x00u, 0x01u});
        EXPECT_FALSE(BtHidLinkAuthorized(0x0061u));
        EXPECT_TRUE(ExtractPdus(t, &cursor, kL2capCidAtt).empty()); // no GATT discovery
        EXPECT_FALSE(BtHostConfirm(0x0061u, true));
        AckFrom(t, mark);
        Nudge(t);
        AckFrom(t, mark);
        EXPECT_TRUE(t.SawDisconnect(0x0061u, kHciReasonRemoteUserTerminated));
        EXPECT_EQ(BtHostStatsRead().smp_bonds, static_cast<u32>(0u));
        BtHostDetach(t.Make());
    }
}

// `bt forget` while an automatic reconnect runs, and the link beats the cancel:
// nobody asked for a new pairing.
void TestForgetWithdrawsReconnect()
{
    const LeAddress kbd{0u, {0x36u, 0x32u, 0x33u, 0x34u, 0x35u, 0x36u}};
    FakeTransport t;
    usize mark = AttachWithSleepingKeyboard(t, kbd);
    AckFrom(t, mark);
    mark = CmdMark(t);
    EmitAdvert(t, kLeAdvInd, kbd, kHidAd);
    AckFrom(t, mark);
    EXPECT_TRUE(ConnectsTo(t, mark, kbd));
    mark = CmdMark(t);
    EXPECT_TRUE(BtHostForget(kbd));
    EXPECT_EQ(CmdsWithOpcode(t, kOpCreateConnCancel, mark).size(), static_cast<usize>(1u));
    usize cursor = 0u;
    (void)ExtractPdus(t, &cursor, kL2capCidSmp);
    EmitConnectionComplete(t, 0x00u, 0x0062u, kbd);
    AckFrom(t, mark);
    EXPECT_TRUE(ExtractPdus(t, &cursor, kL2capCidSmp).empty());
    EXPECT_TRUE(t.SawDisconnect(0x0062u, kHciReasonRemoteUserTerminated));
    BtHostDetach(t.Make());
}

// Anyone can trigger an automatic attempt with a copied address, so it must not
// keep the user from connecting.
void TestUserConnectBeatsReconnect()
{
    const LeAddress kbd{0u, {0x35u, 0x32u, 0x33u, 0x34u, 0x35u, 0x36u}};
    const LeAddress mouse{1u, {0x34u, 0x32u, 0x33u, 0x34u, 0x35u, 0xF6u}};
    enum class End
    {
        Cancelled,
        CancelLost,
        LinkWins,
        WantedLinkWins,
    };
    for (const End end : {End::Cancelled, End::CancelLost, End::LinkWins, End::WantedLinkWins})
    {
        FakeTransport t;
        usize mark = AttachWithSleepingKeyboard(t, kbd);
        AckFrom(t, mark);
        mark = CmdMark(t);
        EmitAdvert(t, kLeAdvInd, kbd, kHidAd);
        AckFrom(t, mark);
        EXPECT_TRUE(ConnectsTo(t, mark, kbd));

        mark = CmdMark(t);
        const LeAddress& wanted = (end == End::WantedLinkWins) ? kbd : mouse;
        EXPECT_TRUE(BtHostConnect(wanted));
        EXPECT_FALSE(BtHostConnect(mouse)); // one at a time
        AckFrom(t, mark);
        EXPECT_EQ(CmdsWithOpcode(t, kOpCreateConnCancel, mark).size(), static_cast<usize>(1u));
        EXPECT_TRUE(CmdsWithOpcode(t, kOpCreateConn, mark).empty()); // not before the cancel is through
        if (end == End::Cancelled)
        {
            EmitConnectionComplete(t, 0x02u, 0u, kbd);
        }
        else if (end == End::CancelLost)
        {
            AdvanceMs(3000u);
            Nudge(t);
        }
        else
        {
            EmitConnectionComplete(t, 0x00u, 0x0063u, kbd);
        }
        AckFrom(t, mark);
        const usize creates = CmdsWithOpcode(t, kOpCreateConn, mark).size();
        EXPECT_EQ(creates, static_cast<usize>(end == End::WantedLinkWins ? 0u : 1u));
        EXPECT_EQ(ConnectsTo(t, mark, mouse), end != End::WantedLinkWins);
        EXPECT_FALSE(t.SawDisconnect(0x0063u, kHciReasonRemoteUserTerminated));

        // It is the user's attempt now: it gets the longer deadline.
        if (end == End::Cancelled)
        {
            mark = CmdMark(t);
            AdvanceMs(10000u);
            Nudge(t);
            EXPECT_TRUE(CmdsWithOpcode(t, kOpCreateConnCancel, mark).empty());
            EXPECT_FALSE(BtHostConnect(kbd));
        }
        BtHostDetach(t.Make());
    }
}

// The transport refuses a connect at once: no attempt runs, so the next one
// must not have to wait for a deadline.
void TestRefusedConnectEndsAtOnce()
{
    const LeAddress x{0u, {0x31u, 0x33u, 0x33u, 0x34u, 0x35u, 0x36u}};
    const u8 bd[6] = {0x4Au, 0x42u, 0x43u, 0x44u, 0x45u, 0x46u};
    FakeTransport t;
    EXPECT_TRUE(BtHostAttach(t.Make()));
    t.AckQueuedCommands(bd);
    t.refuse_cmds = true;
    EXPECT_FALSE(BtHostConnect(x));
    t.refuse_cmds = false;
    const usize mark = CmdMark(t);
    EXPECT_TRUE(BtHostConnect(x));
    EXPECT_TRUE(ConnectsTo(t, mark, x));
    BtHostDetach(t.Make());
}

// Only the answer to a scan start was lost, and nothing needs the scan any
// more: the controller must not go on scanning. One stop is enough.
void TestUnansweredScanIsStopped()
{
    const LeAddress kbd{0u, {0x33u, 0x32u, 0x33u, 0x34u, 0x35u, 0x36u}};
    FakeTransport t;
    usize mark = AttachWithSleepingKeyboard(t, kbd);
    t.EmitEvent({kEvtCommandComplete, 4u, 1u, static_cast<u8>(kOpScanParams & 0xFFu),
                 static_cast<u8>(kOpScanParams >> 8u), 0u});
    EXPECT_EQ(ScanStarts(t, mark), static_cast<usize>(1u));
    AdvanceMs(2500u); // the command watchdog gives up on it
    Nudge(t);
    mark = CmdMark(t);
    BtHostSetAutoConnectHid(false);
    AckFrom(t, mark);
    for (u32 i = 0u; i < 5u; ++i)
    {
        AdvanceMs(3000u);
        Nudge(t);
        AckFrom(t, mark);
    }
    const auto scans = CmdsWithOpcode(t, kOpScanEnable, mark);
    EXPECT_EQ(scans.size(), static_cast<usize>(1u));
    EXPECT_TRUE(!scans.empty() && scans[0][3] == 0u);
    BtHostDetach(t.Make());
}

usize Disconnects(FakeTransport& t, usize from, u16 handle)
{
    usize n = 0u;
    for (const auto& c : CmdsWithOpcode(t, HciOpcode(kOgfLinkControl, kOcfDisconnect), from))
        n += (c.size() >= 6u && (c[3] | (c[4] << 8u)) == handle) ? 1u : 0u;
    return n;
}

// A disconnect that did not reach the controller, or whose answer was lost, is
// sent again until the link is gone.
void TestFailedDisconnectIsSentAgain()
{
    const u8 bd[6] = {0x4Bu, 0x42u, 0x43u, 0x44u, 0x45u, 0x46u};
    const LeAddress peer{0u, {0x41u, 0x32u, 0x33u, 0x34u, 0x35u, 0x36u}};
    const u16 h = 0x0070u;
    constexpr u16 kOpDisconnect = HciOpcode(kOgfLinkControl, kOcfDisconnect);
    enum class Failure
    {
        TransportRefused,
        AnswerLost,
        ControllerError,
    };
    for (const Failure f : {Failure::TransportRefused, Failure::AnswerLost, Failure::ControllerError})
    {
        FakeTransport t;
        EXPECT_TRUE(BtHostAttach(t.Make()));
        t.AckQueuedCommands(bd);
        PairAndAuthorizeLink(t, h, bd, peer.addr);
        t.AckQueuedCommands(bd);
        usize mark = CmdMark(t);
        t.refuse_cmds = f == Failure::TransportRefused;
        EXPECT_TRUE(BtHostDisconnect(h));
        t.refuse_cmds = false;
        EXPECT_EQ(Disconnects(t, mark, h), static_cast<usize>(f == Failure::TransportRefused ? 0u : 1u));
        if (f == Failure::AnswerLost)
        {
            AdvanceMs(2500u); // the command watchdog gives up on it
            Nudge(t);
        }
        else if (f == Failure::ControllerError)
        {
            EmitCommandStatus(t, 0x1Fu, kOpDisconnect);
        }
        mark = CmdMark(t);
        for (u32 i = 0u; i < 5u; ++i)
            Nudge(t);
        EXPECT_EQ(Disconnects(t, mark, h), static_cast<usize>(0u)); // not on every event
        AdvanceMs(3000u);
        Nudge(t);
        EXPECT_EQ(Disconnects(t, mark, h), static_cast<usize>(1u));
        EmitCommandStatus(t, 0x00u, kOpDisconnect);
        AdvanceMs(3000u);
        Nudge(t);
        EXPECT_EQ(Disconnects(t, mark, h), static_cast<usize>(1u)); // under way: only its end is missing
        EmitDisconnection(t, h, 0x16u);
        AdvanceMs(60000u);
        Nudge(t);
        EXPECT_EQ(Disconnects(t, mark, h), static_cast<usize>(1u));
        EXPECT_EQ(BtHostStatsRead().le_links, static_cast<u32>(0u));
        EXPECT_TRUE(BtHostConnect(peer));
        BtHostDetach(t.Make());
    }

    // A link too many has no entry in any table, and has to go all the same.
    FakeTransport t;
    EXPECT_TRUE(BtHostAttach(t.Make()));
    t.AckQueuedCommands(bd);
    for (u16 i = 0u; i <= kLeMaxConnections; ++i)
    {
        t.refuse_cmds = i == kLeMaxConnections;
        EmitConnectionComplete(t, 0x00u, static_cast<u16>(0x0080u + i),
                               LeAddress{0u, {static_cast<u8>(i), 0x32u, 0x33u, 0x34u, 0x35u, 0x36u}});
    }
    t.refuse_cmds = false;
    const u16 extra = static_cast<u16>(0x0080u + kLeMaxConnections);
    const usize mark = CmdMark(t);
    AdvanceMs(3000u);
    Nudge(t);
    EXPECT_EQ(Disconnects(t, mark, extra), static_cast<usize>(1u));
    EmitCommandStatus(t, 0x00u, kOpDisconnect);
    EmitDisconnection(t, extra, 0x16u);
    AdvanceMs(3000u);
    Nudge(t);
    EXPECT_EQ(Disconnects(t, mark, extra), static_cast<usize>(1u));
    EXPECT_EQ(BtHostStatsRead().le_links, static_cast<u32>(kLeMaxConnections));
    BtHostDetach(t.Make());
}

usize ScanStops(FakeTransport& t, usize from)
{
    return CmdsWithOpcode(t, kOpScanEnable, from).size() - ScanStarts(t, from);
}

// A scan stop that failed leaves the controller scanning: stop it again. When
// the controller says "disallowed", no scan runs.
void TestFailedScanStopIsSentAgain()
{
    const u8 bd[6] = {0x4Cu, 0x42u, 0x43u, 0x44u, 0x45u, 0x46u};
    enum class Failure
    {
        TransportRefused,
        AnswerLost,
        Disallowed,
    };
    for (const Failure f : {Failure::TransportRefused, Failure::AnswerLost, Failure::Disallowed})
    {
        FakeTransport t;
        EXPECT_TRUE(BtHostAttach(t.Make()));
        t.AckQueuedCommands(bd);
        usize mark = CmdMark(t);
        EXPECT_TRUE(BtHostStartDiscovery());
        AckFrom(t, mark);
        EXPECT_EQ(ScanStarts(t, mark), static_cast<usize>(1u));

        mark = CmdMark(t);
        t.refuse_cmds = f == Failure::TransportRefused;
        AdvanceMs(kBtHostDiscoveryMs + 1000u);
        Nudge(t);
        t.refuse_cmds = false;
        EXPECT_EQ(ScanStops(t, mark), static_cast<usize>(f == Failure::TransportRefused ? 0u : 1u));
        if (f == Failure::AnswerLost)
        {
            AdvanceMs(2500u); // the command watchdog gives up on it
            Nudge(t);
        }
        else if (f == Failure::Disallowed)
        {
            t.EmitEvent({kEvtCommandComplete, 4u, 1u, static_cast<u8>(kOpScanEnable & 0xFFu),
                         static_cast<u8>(kOpScanEnable >> 8u), 0x0Cu});
        }
        mark = CmdMark(t);
        for (u32 i = 0u; i < 5u; ++i)
            Nudge(t);
        EXPECT_EQ(ScanStops(t, mark), static_cast<usize>(0u)); // not on every event
        for (u32 i = 0u; i < 5u; ++i)
        {
            const usize from = CmdMark(t);
            AdvanceMs(3000u);
            Nudge(t);
            AckFrom(t, from);
        }
        EXPECT_EQ(ScanStops(t, mark), static_cast<usize>(f == Failure::Disallowed ? 0u : 1u));
        EXPECT_EQ(ScanStarts(t, mark), static_cast<usize>(0u));
        BtHostDetach(t.Make());
    }
}

// The key-up report of a link we end is not taken any more, so the key goes up
// when the link loses its trust, not when the link is gone.
void TestHeldKeyIsReleasedWhenWeDisconnect()
{
    const u8 bd[6] = {0x4Du, 0x42u, 0x43u, 0x44u, 0x45u, 0x46u};
    const LeAddress peer{0u, {0x42u, 0x32u, 0x33u, 0x34u, 0x35u, 0x36u}};
    const u8 held[11] = {kAttHandleValueNotification, 0x10u, 0x00u, 0x00u, 0x00u, 0x04u};
    FakeTransport t;
    EXPECT_TRUE(BtHostAttach(t.Make()));
    t.AckQueuedCommands(bd);
    PairAndAuthorizeLink(t, 0x0072u, bd, peer.addr);
    EXPECT_TRUE(BtHidRegisterLeKeyboard(0x0072u, 0x0010u).has_value());
    const u32 before = g_kbd_events.load();
    (void)BtHidDeliverAttSdu(0x0072u, held, sizeof(held), false);
    EXPECT_EQ(g_kbd_events.load(), before + 1u);
    EXPECT_TRUE(BtHostDisconnect(0x0072u));
    EXPECT_EQ(g_kbd_events.load(), before + 2u);
    (void)BtHidDeliverAttSdu(0x0072u, held, sizeof(held), false);
    EmitDisconnection(t, 0x0072u, 0x16u);
    EXPECT_EQ(g_kbd_events.load(), before + 2u);
    BtHostDetach(t.Make());
}

// The buttons a gamepad holds go up with its slot, when we end the link and not
// when the link is gone.
void TestGamepadLeavesWhenWeDisconnect()
{
    const u8 bd[6] = {0x4Fu, 0x42u, 0x43u, 0x44u, 0x45u, 0x46u};
    const LeAddress peer{0u, {0x44u, 0x32u, 0x33u, 0x34u, 0x35u, 0x36u}};
    // 16 buttons, a hat and four 8-bit axes, no report ID.
    const u8 map[] = {0x05, 0x01, 0x09, 0x05, 0xA1, 0x01, 0x05, 0x09, 0x19, 0x01, 0x29, 0x10, 0x15, 0x00, 0x25, 0x01,
                      0x75, 0x01, 0x95, 0x10, 0x81, 0x02, 0x05, 0x01, 0x09, 0x39, 0x15, 0x00, 0x25, 0x07, 0x75, 0x04,
                      0x95, 0x01, 0x81, 0x42, 0x75, 0x04, 0x95, 0x01, 0x81, 0x03, 0x09, 0x30, 0x09, 0x31, 0x09, 0x32,
                      0x09, 0x35, 0x15, 0x00, 0x26, 0xFF, 0x00, 0x75, 0x08, 0x95, 0x04, 0x81, 0x02, 0xC0};
    const u8 held[10] = {kAttHandleValueNotification, 0x11u, 0x00u, 0x01u, 0x00u, 0x08u, 0x80u, 0x80u, 0x80u, 0x80u};
    FakeTransport t;
    EXPECT_TRUE(BtHostAttach(t.Make()));
    t.AckQueuedCommands(bd);
    PairAndAuthorizeLink(t, 0x0074u, bd, peer.addr);
    t.EmitEvent({kEvtNumberOfCompletedPackets, 5u, 1u, 0x74u, 0x00u, 0x10u, 0x00u});
    EXPECT_TRUE(BtHidRegisterLeKeyboard(0x0074u, 0x0010u).has_value());
    EXPECT_TRUE(BtHidAttachReportMap(0x0074u, map, sizeof(map)));
    EXPECT_TRUE(BtHidMapReportHandle(0x0074u, 0x0011u, 0u));
    (void)BtHidDeliverAttSdu(0x0074u, held, sizeof(held), false);
    EXPECT_EQ(g_gamepad_connects, static_cast<u32>(1u));
    EXPECT_EQ(g_gamepad_reports, static_cast<u32>(1u));
    EXPECT_EQ(g_gamepad_disconnects, static_cast<u32>(0u));
    EXPECT_TRUE(BtHostDisconnect(0x0074u));
    EXPECT_EQ(g_gamepad_disconnects, static_cast<u32>(1u));
    (void)BtHidDeliverAttSdu(0x0074u, held, sizeof(held), false); // no longer taken
    EmitDisconnection(t, 0x0074u, 0x16u);
    EXPECT_EQ(g_gamepad_connects, static_cast<u32>(1u));
    EXPECT_EQ(g_gamepad_disconnects, static_cast<u32>(1u));
    BtHostDetach(t.Make());
}

// The user compares the logged code with the one on the device.
void TestPairingPromptIsComplete()
{
    const u8 bd[6] = {0x4Eu, 0x42u, 0x43u, 0x44u, 0x45u, 0x46u};
    const LeAddress peer{0u, {0x43u, 0x32u, 0x33u, 0x34u, 0x35u, 0x36u}};
    FakeTransport t;
    EXPECT_TRUE(BtHostAttach(t.Make()));
    t.AckQueuedCommands(bd);
    PairAndAuthorizeLink(t, 0x0073u, bd, peer.addr, /*compare_codes=*/true);
    BtHostKnownDevice d{};
    EXPECT_EQ(BtHostKnownSnapshot(&d, 1u), static_cast<u32>(1u));
    EXPECT_TRUE(d.waiting == BtHostWaiting::CompareCode);
    std::string code = std::to_string(d.code % 1000000u);
    code.insert(0u, 6u - code.size(), '0');
    EXPECT_TRUE(g_pairing_prompt == "confirm pairing code matches the device (`bt confirm <handle> yes|no`): " + code);
    BtHostDetach(t.Make());
}

// No credited entropy: the ECDH key, the nonces and the passkey would come from
// clock readings, so the link is refused before the first pairing PDU.
void TestUnseededPoolRefusesPairing()
{
    FakeTransport t;
    t.name = "btusb";
    const u8 bd[6] = {0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x06u};
    const u16 handle = 0x0046u;
    EXPECT_TRUE(BtHostAttach(t.Make()));
    t.AckQueuedCommands(bd);
    usize cursor = 0u;
    {
        std::lock_guard<std::mutex> lk(t.mu);
        cursor = t.acls.size();
    }
    duetos::core::g_pool_seeded = false;
    // LE Connection Complete: central, public peer address.
    std::vector<u8> conn = {kEvtLeMetaEvent,
                            19u,
                            kLeSubEvtConnectionComplete,
                            0x00u,
                            static_cast<u8>(handle & 0xFFu),
                            static_cast<u8>(handle >> 8u),
                            0x00u,
                            0x00u,
                            0xAAu,
                            0xBBu,
                            0xCCu,
                            0xDDu,
                            0xEEu,
                            0x46u,
                            0x18u,
                            0x00u,
                            0x00u,
                            0x00u,
                            0x64u,
                            0x00u,
                            0x00u};
    t.EmitEvent(conn);
    EXPECT_TRUE(ExtractSmpPdus(t, &cursor).empty());
    EXPECT_TRUE(t.SawDisconnect(handle, kHciReasonAuthFailure));
    duetos::core::g_pool_seeded = true;
    BtHostDetach(t.Make());
}

} // namespace

int main()
{
    TestSingleControllerDetachAndDbS17();
    TestGmS28EncryptionDropAndFailedKeyRefresh();
    TestConnectAttemptTimesOut();
    TestBondedDevicesReconnect();
    TestSpoofedReconnectBacksOff();
    TestSignallingFloodStaysOnItsLink();
    TestHeldMouseButtonIsReleased();
    TestForgetAllowsPairingAgain();
    TestDiscoveryListsNearbyDevices();
    TestAttRequestsAreAnswered();
    TestConnectionParameterUpdate();
    TestFailedScanStartIsRetried();
    TestForgottenLinkStaysUntrusted();
    TestForgetWithdrawsReconnect();
    TestUserConnectBeatsReconnect();
    TestRefusedConnectEndsAtOnce();
    TestUnansweredScanIsStopped();
    TestFailedDisconnectIsSentAgain();
    TestFailedScanStopIsSentAgain();
    TestHeldKeyIsReleasedWhenWeDisconnect();
    TestGamepadLeavesWhenWeDisconnect();
    TestPairingPromptIsComplete();
    TestDataForADeadLinkUsesNoAclBuffers();
    TestReassemblyForgetsADeadHandle();
    TestConcurrentAttachDetachAndEventsTsan();
    TestUnseededPoolRefusesPairing();
    return ::duetos_host_test::finish_main("bt_host_security");
}
