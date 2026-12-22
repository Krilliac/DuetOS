// Host test: hw-usb-net-bt-autobind. Real code under test:
//   kernel/drivers/usb/usb_class_bind.h   the matcher over configuration
//                                         descriptors
//   kernel/drivers/usb/usb_class_bind.cpp the bind task's pass: who gets a
//                                         driver, retries, one device at a time
//   kernel/drivers/usb/usb_net.h and the route selection of net/stack.cpp:
//                                         a PCI NIC keeps the default route
//   kernel/drivers/usb/xhci_admin.cpp     which devices the task is offered
//   kernel/security/login.cpp             the sign-in screen's flag, whose fall
//                                         wakes the task
// The drivers' ProbeDevice calls, the scheduler and the toast are recording
// fakes.

#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "drivers/usb/btusb.h"
#include "drivers/usb/cdc_ecm.h"
#include "drivers/usb/rndis.h"
#include "drivers/usb/usb_class_bind.h"
#include "drivers/usb/usb_net.h"
#include "drivers/usb/xhci.h"
#include "drivers/usb/xhci_internal.h"
#include "drivers/video/notify.h"
#include "drivers/video/widget.h"
#include "log/klog.h"
#include "net/ipv4_parse.h"
#include "net/removable_iface.h"
#include "net/stack.h"
#include "sched/sched.h"
#include "security/login.h"

#include <algorithm>
#include <map>
#include <string>
#include <utility>
#include <vector>

namespace
{
using namespace duetos;
using namespace duetos::drivers::usb;

using Bytes = std::vector<u8>;

struct Dev
{
    u32 index; // in the xHCI device table
    UsbClassDriver driver;
    bool enumerated = true;
};
constexpr u64 Tok(u32 index)
{
    return xhci::XhciMakeDeviceToken(index, 1);
}
std::map<u64, UsbClassBindResult> g_result; // answer per token, Failed when absent
std::vector<std::pair<UsbClassDriver, u64>> g_probes;
std::vector<std::string> g_toasts;
u32 g_tasks = 0;
u32 g_wakes = 0;
bool g_refuse_task = false;
bool g_compositor_held = false;
u64 g_now = 0;         // the tick counter
u64 g_probe_ticks = 0; // how long a probe takes

UsbClassBindResult Probe(UsbClassDriver driver, u64 token)
{
    g_probes.emplace_back(driver, token);
    g_now += g_probe_ticks;
    const auto it = g_result.find(token);
    return it == g_result.end() ? UsbClassBindResult::Failed : it->second;
}

// ---- net: interface table seen by the real route selection ----
struct FakeInterface
{
    bool bound = false;
    net::Ipv4InterfaceConfig config{};
};
FakeInterface g_ifaces[net::kMaxNetInterfaces];
} // namespace

namespace duetos::net
{
u64 InterfaceCount()
{
    return kMaxNetInterfaces;
}
bool InterfaceIsBound(u32 index)
{
    return index < kMaxNetInterfaces && g_ifaces[index].bound;
}
u64 InterfaceGenerationRead(u32)
{
    return 1; // what the bind below hands out; the PCI slots are never marked
}
Ipv4InterfaceConfig InterfaceIpv4ConfigRead(u32 index)
{
    return g_ifaces[index].config;
}
bool NetStackBindInterfaceOwned(u32 index, MacAddress, Ipv4Address, NetTxContextFn, void*, NetInterfaceBinding* out)
{
    g_ifaces[index].bound = true;
    *out = NetInterfaceBinding{.iface_index = index, .generation = 1};
    return true;
}
#include "ucm_active_config.inc"
#include "ucm_target_config.inc"
} // namespace duetos::net

namespace duetos::core
{
struct
{
    bool active;
} g_login;
#include "ucm_login_active_load.inc"
#include "ucm_login_active_store.inc"
#include "ucm_login_is_active.inc"
} // namespace duetos::core

namespace duetos::drivers::usb
{
UsbClassBindResult CdcEcmProbeDevice(u64 token)
{
    return Probe(UsbClassDriver::CdcEcm, token);
}
UsbClassBindResult RndisProbeDevice(u64 token)
{
    return Probe(UsbClassDriver::Rndis, token);
}
UsbClassBindResult BtusbProbeDevice(u64 token)
{
    return Probe(UsbClassDriver::Bluetooth, token);
}
namespace xhci
{
namespace internal
{
constinit DeviceState g_devices[kMaxDevicesTotal] = {};
DeviceState* DeviceOpAcquireByToken(u64 token)
{
    for (u32 i = 0; i < kMaxDevicesTotal; ++i)
        if (g_devices[i].in_use && XhciMakeDeviceToken(i, g_devices[i].device_gen) == token)
            return &g_devices[i];
    return nullptr;
}
void DeviceOpRelease(DeviceState&) {}
} // namespace internal
using namespace internal;
#include "ucm_device_tokens.inc"
#include "ucm_device_class_driver.inc"
} // namespace xhci
} // namespace duetos::drivers::usb

namespace duetos::drivers::video
{
void CompositorLock()
{
    EXPECT_FALSE(g_compositor_held);
    g_compositor_held = true;
}
void CompositorUnlock()
{
    EXPECT_TRUE(g_compositor_held);
    g_compositor_held = false;
}
// The toast text and its history are plain data under the compositor lock.
void NotifyShow(const char* text)
{
    EXPECT_TRUE(g_compositor_held);
    g_toasts.emplace_back(text);
}
} // namespace duetos::drivers::video

namespace
{
void Iface(Bytes& c, u8 number, u8 alt, u8 endpoints, u8 cls, u8 sub, u8 proto)
{
    c.insert(c.end(), {9, 4, number, alt, endpoints, cls, sub, proto, 0});
}
void Endpoint(Bytes& c, u8 address, u8 type)
{
    c.insert(c.end(), {7, 5, address, type, 0x40, 0, 1});
}
void EthernetDescriptor(Bytes& c)
{
    c.insert(c.end(), {13, 0x24, 0x0F, 3, 0, 0, 0, 0, 0xEA, 5, 0, 0, 0});
}
Bytes Config(const Bytes& body)
{
    const u32 total = 9 + static_cast<u32>(body.size());
    Bytes c = {9, 2, static_cast<u8>(total), static_cast<u8>(total >> 8), 2, 1, 0, 0xC0, 50};
    c.insert(c.end(), body.begin(), body.end());
    return c;
}
UsbClassDriver Match(const Bytes& c, u8 device_class = 0)
{
    return UsbClassMatchConfig(device_class, c.data(), static_cast<u32>(c.size()));
}

// QEMU usb-net's first configuration (hw/usb/dev-network.c).
Bytes QemuRndis()
{
    Bytes b;
    Iface(b, 0, 0, 1, 0x02, 0x02, 0xFF);
    b.insert(b.end(), {5, 0x24, 0, 0x10, 1, 5, 0x24, 1, 0, 1, 4, 0x24, 2, 0, 5, 0x24, 6, 0, 1});
    Endpoint(b, 0x81, 3);
    Iface(b, 1, 0, 2, 0x0A, 0, 0);
    Endpoint(b, 0x82, 2);
    Endpoint(b, 0x02, 2);
    return Config(b);
}
Bytes RndisWithControl(u8 cls, u8 sub, u8 proto)
{
    Bytes b;
    Iface(b, 0, 0, 1, cls, sub, proto);
    Endpoint(b, 0x81, 3);
    Iface(b, 1, 0, 2, 0x0A, 0, 0);
    Endpoint(b, 0x82, 2);
    Endpoint(b, 0x02, 2);
    return Config(b);
}
Bytes CdcEthernet(u8 control_subclass, bool with_mac = true, u8 data_alt = 1)
{
    Bytes b;
    Iface(b, 0, 0, 1, 0x02, control_subclass, 0);
    if (with_mac)
        EthernetDescriptor(b);
    Endpoint(b, 0x81, 3);
    Iface(b, 1, 0, 0, 0x0A, 0, 0);
    Iface(b, 1, data_alt, 2, 0x0A, 0, 0);
    Endpoint(b, 0x82, 2);
    Endpoint(b, 0x02, 2);
    return Config(b);
}
Bytes Bluetooth(u8 protocol = 1, bool event = true)
{
    Bytes b;
    Iface(b, 0, 0, 3, 0xE0, 1, protocol);
    if (event)
        Endpoint(b, 0x81, 3);
    Endpoint(b, 0x82, 2);
    Endpoint(b, 0x02, 2);
    Iface(b, 1, 0, 2, 0xE0, 1, protocol);
    Endpoint(b, 0x83, 1);
    Endpoint(b, 0x03, 1);
    return Config(b);
}
Bytes OneInterface(u8 cls, u8 sub, u8 proto)
{
    Bytes b;
    Iface(b, 0, 0, 2, cls, sub, proto);
    Endpoint(b, 0x81, 2);
    Endpoint(b, 0x02, 2);
    return Config(b);
}

void Matches()
{
    EXPECT_TRUE(Match(QemuRndis()) == UsbClassDriver::Rndis);
    EXPECT_TRUE(Match(RndisWithControl(0xEF, 4, 1)) == UsbClassDriver::Rndis);
    EXPECT_TRUE(Match(RndisWithControl(0xE0, 1, 3)) == UsbClassDriver::Rndis); // Android tethering
    EXPECT_TRUE(Match(CdcEthernet(6)) == UsbClassDriver::CdcEcm);
    EXPECT_TRUE(Match(Bluetooth()) == UsbClassDriver::Bluetooth);
}

void Ignores()
{
    EXPECT_TRUE(Match(CdcEthernet(0x0D)) == UsbClassDriver::None);           // NCM: same shape, other framing
    EXPECT_TRUE(Match(CdcEthernet(6, false)) == UsbClassDriver::None);       // no address descriptor
    EXPECT_TRUE(Match(CdcEthernet(6, true, 2)) == UsbClassDriver::None);     // data not on setting 1
    EXPECT_TRUE(Match(RndisWithControl(2, 2, 1)) == UsbClassDriver::None);   // a serial modem
    EXPECT_TRUE(Match(QemuRndis(), 9) == UsbClassDriver::None);              // a hub, whatever else it says
    EXPECT_TRUE(Match(OneInterface(3, 1, 1)) == UsbClassDriver::None);       // keyboard
    EXPECT_TRUE(Match(OneInterface(8, 6, 0x50)) == UsbClassDriver::None);    // stick
    EXPECT_TRUE(Match(OneInterface(0x0E, 1, 0)) == UsbClassDriver::None);    // camera
    EXPECT_TRUE(Match(OneInterface(0xFF, 0xFF, 0)) == UsbClassDriver::None); // vendor-specific adapter
    EXPECT_TRUE(Match(Bluetooth(4)) == UsbClassDriver::None);                // AMP controller
    EXPECT_TRUE(Match(Bluetooth(1, false)) == UsbClassDriver::None);         // no event endpoint

    // A function that already selected the configuration must not have it reset.
    Bytes combo = QemuRndis();
    Iface(combo, 2, 0, 2, 8, 6, 0x50);
    combo[2] = static_cast<u8>(combo.size());
    EXPECT_TRUE(Match(combo) == UsbClassDriver::None);
    combo = CdcEthernet(6);
    Iface(combo, 2, 0, 1, 9, 0, 0); // a hub: enumeration keeps talking to it
    combo[2] = static_cast<u8>(combo.size());
    EXPECT_TRUE(Match(combo) == UsbClassDriver::None);
}

// Every cut and every single-byte corruption stays inside the buffer (ASan)
// and a cut that loses an endpoint is not a match.
void Malformed()
{
    EXPECT_TRUE(UsbClassMatchConfig(0, nullptr, 64) == UsbClassDriver::None);
    for (const Bytes& whole : {QemuRndis(), CdcEthernet(6), Bluetooth()})
    {
        for (size_t n = 0; n + 7 < whole.size(); ++n)
        {
            const Bytes cut(whole.begin(), whole.begin() + static_cast<long>(n));
            const UsbClassDriver got = UsbClassMatchConfig(0, cut.data(), static_cast<u32>(cut.size()));
            EXPECT_TRUE(got == UsbClassDriver::None || got == UsbClassDriver::Bluetooth);
        }
        for (size_t at = 0; at < whole.size(); ++at)
        {
            for (const u8 value : {u8(0), u8(1), u8(0xFF)})
            {
                Bytes bad = whole;
                bad[at] = value;
                (void)Match(bad);
            }
        }
    }
}

// The devices on the bus from now on.
void Plug(const std::vector<Dev>& devices)
{
    for (xhci::internal::DeviceState& d : xhci::internal::g_devices)
        d = {};
    for (const Dev& dev : devices)
    {
        xhci::internal::DeviceState& d = xhci::internal::g_devices[dev.index];
        d.in_use = true;
        d.slot_id = 1;
        d.device_gen = 1;
        d.class_driver = static_cast<u8>(dev.driver);
        d.enumerated = dev.enumerated;
    }
}

u64 Scan(u64 now)
{
    g_now = now;
    return UsbClassBindTestScan(now);
}

void Reset()
{
    UsbClassBindTestReset();
    g_probe_ticks = 0;
    Plug({});
    g_result.clear();
    g_probes.clear();
    g_toasts.clear();
    g_tasks = 0;
    g_refuse_task = false;
    core::LoginActiveStore(false);
    g_wakes = 0;
}

void BindsOnlyTheMatchingDevice()
{
    Reset();
    Plug({{1, UsbClassDriver::None}, {2, UsbClassDriver::Rndis}, {3, UsbClassDriver::Bluetooth}});
    g_result = {{Tok(2), UsbClassBindResult::Bound}, {Tok(3), UsbClassBindResult::Bound}};
    const u64 due = 1000;
    EXPECT_EQ(Scan(due), u64(0));
    const std::vector<std::pair<UsbClassDriver, u64>> want = {{UsbClassDriver::Rndis, Tok(2)},
                                                              {UsbClassDriver::Bluetooth, Tok(3)}};
    EXPECT_TRUE(g_probes == want);
    EXPECT_EQ(g_toasts.size(), size_t(2));
    EXPECT_TRUE(g_toasts[0] == "USB network adapter ready"); // no lease yet
    EXPECT_FALSE(g_compositor_held);
    // Bound: later passes leave it alone.
    EXPECT_EQ(Scan(due + 5000), u64(0));
    EXPECT_EQ(g_probes.size(), size_t(2));
    // Re-plugged: a new token starts over.
    Plug({{12, UsbClassDriver::Rndis}});
    g_result = {{Tok(12), UsbClassBindResult::Bound}};
    (void)Scan(due + 6000);
    EXPECT_EQ(g_probes.size(), size_t(3));
}

// Enumeration sends its transfers on the same endpoint-0 ring a driver would
// use. However long it takes, no pass touches the device before it is done.
void EnumerationKeepsTheDeviceToItself()
{
    Reset();
    g_result = {{Tok(4), UsbClassBindResult::Bound}};
    Plug({{4, UsbClassDriver::Rndis, false}});
    for (u64 now = 0; now < 1'000'000; now += 1000)
        EXPECT_EQ(Scan(now), u64(0));
    EXPECT_TRUE(g_probes.empty());
    Plug({{4, UsbClassDriver::Rndis}});
    EXPECT_EQ(Scan(1'000'000), u64(0));
    EXPECT_EQ(g_probes.size(), size_t(1));
}

void FailureBacksOffAndEnds()
{
    Reset();
    Plug({{7, UsbClassDriver::CdcEcm}});
    u64 now = 100;
    u64 last_gap = 0;
    u32 passes = 0;
    for (; passes < 50; ++passes)
    {
        const u64 next = Scan(now);
        if (next == 0)
            break;
        EXPECT_TRUE(next > now);
        EXPECT_TRUE(passes == 0 || next - now > last_gap);
        last_gap = next - now;
        now = next;
    }
    EXPECT_EQ(g_probes.size(), size_t(5));
    EXPECT_TRUE(g_toasts.empty());
}

// A probe waits for a device that does not answer, longer than the first
// gaps. The gap starts when it is over, or the next pass follows at once.
void TheGapStartsAfterTheAttempt()
{
    for (const UsbClassBindResult result : {UsbClassBindResult::Failed, UsbClassBindResult::Busy})
    {
        Reset();
        Plug({{7, UsbClassDriver::CdcEcm}});
        g_result = {{Tok(7), result}};
        g_probe_ticks = 700;
        const u64 next = Scan(100);
        EXPECT_TRUE(next >= g_now + 100);
        EXPECT_TRUE(next <= g_now + 500);
    }
}

void SecondDeviceTakesOverWhenTheFirstLeaves()
{
    Reset();
    Plug({{1, UsbClassDriver::Rndis}, {2, UsbClassDriver::Rndis}});
    g_result = {{Tok(1), UsbClassBindResult::Bound}, {Tok(2), UsbClassBindResult::Busy}};
    u64 now = Scan(0);
    for (int i = 0; i < 20; ++i) // far more than the failure limit
        now = Scan(now);
    EXPECT_TRUE(now != 0);
    Plug({{2, UsbClassDriver::Rndis}});
    g_result[Tok(2)] = UsbClassBindResult::Bound;
    EXPECT_EQ(Scan(now), u64(0));
    EXPECT_EQ(g_toasts.size(), size_t(2));
}

// Whoever plugs something into an unattended PC gets no network path from it.
void WaitsForSignIn()
{
    Reset();
    Plug({{1, UsbClassDriver::Rndis}});
    g_result = {{Tok(1), UsbClassBindResult::Bound}};
    u64 now = 1000;
    const auto pass = [&now]
    {
        const u64 next = Scan(now);
        now = next != 0 ? next : now + 10000;
        return next;
    };
    (void)pass(); // an image without a sign-in starts it at once
    EXPECT_EQ(g_probes.size(), size_t(1));

    // The running adapter stays; a new one waits, for free.
    core::LoginActiveStore(true);
    EXPECT_EQ(g_wakes, 0u);
    Plug({{1, UsbClassDriver::Rndis}, {2, UsbClassDriver::CdcEcm}}); // the new one refuses to start
    for (int i = 0; i < 20; ++i)
        (void)pass();
    EXPECT_EQ(g_probes.size(), size_t(1));
    EXPECT_EQ(pass(), u64(0)); // asleep until the sign-in

    core::LoginActiveStore(false);
    EXPECT_EQ(g_wakes, 1u); // nothing else ends that sleep
    for (int i = 0; i < 20; ++i)
        (void)pass();
    EXPECT_EQ(g_probes.size(), size_t(1 + 5)); // all five attempts were left

    // Locked between two attempts: the retry waits as well.
    Plug({{3, UsbClassDriver::CdcEcm}});
    while (g_probes.size() < 1 + 5 + 2)
        (void)pass();
    core::LoginActiveStore(true);
    for (int i = 0; i < 20; ++i)
        (void)pass();
    EXPECT_EQ(g_probes.size(), size_t(1 + 5 + 2));
}

// The adapter sits in the last entry of a full device table.
void FindsTheAdapterBehindOtherDevices()
{
    Reset();
    constexpr u32 last = xhci::internal::kMaxDevicesTotal - 1;
    std::vector<Dev> devices;
    for (u32 i = 0; i < last; ++i)
        devices.push_back({i, UsbClassDriver::None});
    devices.push_back({last, UsbClassDriver::Rndis});
    Plug(devices);
    g_result = {{Tok(last), UsbClassBindResult::Bound}};
    EXPECT_EQ(Scan(1000), u64(0));
    EXPECT_EQ(g_probes.size(), size_t(1));
}

void OneTaskOnFirstArrival()
{
    Reset();
    g_refuse_task = true;
    UsbClassBindArrived();
    EXPECT_EQ(g_tasks, 0u);
    g_refuse_task = false;
    UsbClassBindArrived(); // a refused creation is tried again
    UsbClassBindArrived();
    EXPECT_EQ(g_tasks, 1u);
    EXPECT_EQ(g_wakes, 1u);
    UsbClassBindSignedIn();
    EXPECT_EQ(g_tasks, 1u);
    EXPECT_EQ(g_wakes, 2u);
}

net::Ipv4InterfaceConfig Lease(u8 subnet)
{
    net::Ipv4InterfaceConfig c{};
    c.source = net::Ipv4ConfigSource::Dhcp;
    c.address = {{10, 0, subnet, 15}};
    c.prefix_length = 24;
    c.gateway = {{10, 0, subnet, 2}};
    c.dns = {{10, 0, subnet, 3}};
    return c;
}

// The metric between two default routes is the interface index: PCI NICs
// fill it from 0, USB NICs from the top.
void PciKeepsTheDefaultRoute()
{
    for (FakeInterface& i : g_ifaces)
        i = {};
    net::NetInterfaceBinding usb{};
    const auto tx = +[](void*, u32, const void*, u64) { return true; };
    EXPECT_TRUE(UsbNetBindFreeInterface({}, tx, nullptr, &usb));
    EXPECT_EQ(usb.iface_index, u32(net::kMaxNetInterfaces - 1));
    g_ifaces[usb.iface_index].config = Lease(3);

    u32 index = 99;
    net::Ipv4InterfaceConfig config{};
    const net::Ipv4Address internet{{1, 1, 1, 1}};
    // USB alone: it is the way out.
    EXPECT_TRUE(net::Ipv4ConfigForTargetRead(internet, &index, &config));
    EXPECT_EQ(index, usb.iface_index);
    // The PCI NIC gets its lease later and takes the default route and DNS.
    g_ifaces[0] = {true, Lease(2)};
    EXPECT_TRUE(net::Ipv4ConfigForTargetRead(internet, &index, &config));
    EXPECT_EQ(index, 0u);
    EXPECT_TRUE(net::ActiveIpv4ConfigRead(&index, &config, net::Ipv4ConfigRequirement::Dns));
    EXPECT_EQ(index, 0u);
    // The USB network itself stays reachable.
    EXPECT_TRUE(net::Ipv4ConfigForTargetRead({{10, 0, 3, 9}}, &index, &config));
    EXPECT_EQ(index, usb.iface_index);
    // A USB lease that claims a public range does not take it from the PCI NIC.
    for (const u8 prefix : {u8(1), u8(8), u8(24)})
    {
        net::Ipv4InterfaceConfig& lease = g_ifaces[usb.iface_index].config;
        lease.address = prefix == 1 ? net::Ipv4Address{{64, 0, 0, 2}} : net::Ipv4Address{{1, 1, 1, 2}};
        lease.prefix_length = prefix;
        EXPECT_TRUE(net::Ipv4ConfigForTargetRead(internet, &index, &config));
        EXPECT_EQ(index, 0u);
        g_ifaces[0].config = {}; // alone, its neighbours are on its wire
        EXPECT_TRUE(net::Ipv4ConfigForTargetRead(internet, &index, &config));
        EXPECT_EQ(index, usb.iface_index);
        g_ifaces[0].config = Lease(2);
    }
    // Private, link-local and carrier-grade NAT ranges are still its own.
    for (const net::Ipv4Address own :
         {net::Ipv4Address{{10, 9, 0, 2}}, net::Ipv4Address{{172, 31, 0, 2}}, net::Ipv4Address{{192, 168, 42, 129}},
          net::Ipv4Address{{169, 254, 7, 2}}, net::Ipv4Address{{100, 127, 0, 2}}})
    {
        g_ifaces[usb.iface_index].config.address = own;
        g_ifaces[usb.iface_index].config.prefix_length = 24;
        net::Ipv4Address neighbour = own;
        neighbour.octets[3] = 77;
        EXPECT_TRUE(net::Ipv4ConfigForTargetRead(neighbour, &index, &config));
        EXPECT_EQ(index, usb.iface_index);
    }
    // One past each of those ranges is public.
    for (const net::Ipv4Address own : {net::Ipv4Address{{11, 0, 0, 2}}, net::Ipv4Address{{172, 32, 0, 2}},
                                       net::Ipv4Address{{192, 169, 0, 2}}, net::Ipv4Address{{100, 128, 0, 2}}})
    {
        g_ifaces[usb.iface_index].config.address = own;
        net::Ipv4Address neighbour = own;
        neighbour.octets[3] = 77;
        EXPECT_TRUE(net::Ipv4ConfigForTargetRead(neighbour, &index, &config));
        EXPECT_EQ(index, 0u);
    }
    // The DNS server and the gateway of the PCI NIC stay behind it, also when
    // the USB lease covers their private addresses.
    g_ifaces[usb.iface_index].config = Lease(3);
    g_ifaces[usb.iface_index].config.prefix_length = 8;
    net::Ipv4InterfaceConfig& office = g_ifaces[0].config;
    office.address = {{192, 168, 1, 50}};
    office.gateway = {{192, 168, 1, 1}};
    office.dns = {{10, 1, 1, 5}};
    const auto route = [&index, &config](net::Ipv4Address target)
    { return net::Ipv4ConfigForTargetRead(target, &index, &config) ? index : 99u; };
    EXPECT_TRUE(net::ActiveIpv4ConfigRead(&index, &config, net::Ipv4ConfigRequirement::Dns));
    EXPECT_EQ(route(config.dns), 0u);
    EXPECT_EQ(route({{10, 1, 1, 6}}), usb.iface_index); // the limit: any other private neighbour
    office.gateway = {{10, 1, 1, 1}};                   // off-link, as on a /32 lease
    EXPECT_EQ(route(office.gateway), 0u);
    office.prefix_length = 0; // a static address without a mask or a gateway
    office.gateway = {};
    EXPECT_EQ(route(office.dns), 0u);
    office.prefix_length = 24; // it cannot reach that server at all
    EXPECT_EQ(route(office.dns), usb.iface_index);
    office = Lease(2);
    g_ifaces[usb.iface_index].config.address = {{1, 1, 1, 2}};
    // A second PCI NIC keeps its public neighbours.
    g_ifaces[1] = {true, Lease(5)};
    g_ifaces[1].config.address = {{1, 1, 1, 9}};
    EXPECT_TRUE(net::Ipv4ConfigForTargetRead(internet, &index, &config));
    EXPECT_EQ(index, 1u);
    g_ifaces[1] = {};
    // Cable out of the PCI NIC and its lease gone: USB takes over.
    g_ifaces[0].config = {};
    EXPECT_TRUE(net::Ipv4ConfigForTargetRead(internet, &index, &config));
    EXPECT_EQ(index, usb.iface_index);
}
} // namespace

namespace duetos::arch
{
bool InitIsComplete()
{
    return true;
}
void SerialWrite(const char*) {}
SerialLineGuard::SerialLineGuard() {}
SerialLineGuard::~SerialLineGuard() {}
} // namespace duetos::arch

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
} // namespace duetos::core

namespace duetos::sched
{
u64 SchedNowTicks()
{
    return g_now;
}
void SchedSleepTicks(u64) {}
void SchedExemptCurrentFromHungTask() {}
TaskCreateResult SchedCreate(TaskEntry, void*, const char*, TaskPriority)
{
    if (g_refuse_task)
        return {};
    ++g_tasks;
    TaskCreateResult r{};
    r.created = true;
    return r;
}
Task* WaitQueueWakeOne(WaitQueue*)
{
    ++g_wakes;
    return nullptr;
}
WaitQueueBlockResult WaitQueueBlockIfSequenceUnchangedCancellable(WaitQueue*, const u64*, u64)
{
    return WaitQueueBlockResult::Cancelled;
}
WaitQueueBlockResult WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(WaitQueue*, const u64*, u64, u64)
{
    return WaitQueueBlockResult::Cancelled;
}
} // namespace duetos::sched

int main()
{
    Matches();
    Ignores();
    Malformed();
    BindsOnlyTheMatchingDevice();
    EnumerationKeepsTheDeviceToItself();
    FailureBacksOffAndEnds();
    TheGapStartsAfterTheAttempt();
    SecondDeviceTakesOverWhenTheFirstLeaves();
    WaitsForSignIn();
    FindsTheAdapterBehindOtherDevices();
    OneTaskOnFirstArrival();
    PciKeepsTheDefaultRoute();
    return duetos_host_test::finish_main("usb_class_match");
}
