// test_usb_xhci_decode_bounds_w3sc3.cpp -- hosted regression test for the
// read-only xHCI boot decode in kernel/drivers/usb/usb.cpp (finding S10).
//
// DecodeXhciCaps reads the operational registers and the PORTSC bank at
// BAR0 + CAPLENGTH + offset, where CAPLENGTH is a device-supplied byte (up
// to 0xFF). The old bound was `0x400 + max_ports * 0x10 <= mmio_size`: it
// left CAPLENGTH out and compared against the BAR size instead of the bytes
// actually mapped. A hostile device with a 4 KiB BAR, CAPLENGTH 0xFF and
// 190 ports passed that check and steered the PORTSC walk past the mapping.
//
// This test pins:
//   - XhciOpRegsFit / XhciPortRegsFit (drivers/usb/usb.h, the real helpers
//     DecodeXhciCaps calls) include CAPLENGTH and compare against the
//     mapped size, with exact fit / one-past boundaries;
//   - the real usb.cpp Mmio32 accessor (extracted by host_kernel_function)
//     refuses every dword not wholly inside the mapped window, including
//     offsets that would wrap. Under ASan an out-of-window read on a
//     malloc'd window is a heap-buffer-overflow, so the old accessor (no
//     bound) aborts here.
//   - the real usb.cpp FormatXhciVersion renders the BCD HCIVERSION u16.
//     The old inline decode shifted the already-extracted u16 by 24/16
//     and printed "(0.00)" for every controller (seen on QEMU qemu-xhci).
//   - the real usb.cpp DecodeXhciCaps (with a capturing serial fake)
//     passes `mmio_mapped`, not `mmio_size`, to the bound helpers, skips
//     a misaligned CAPLENGTH and an unmapped capability block, and never
//     makes Mmio32 refuse a read (every caller bound is right).
//
// Not covered here: UsbInit's `mmio_mapped` assignment needs the PCI cache
// and MapMmio. The bringup boot smoke (QEMU qemu-xhci) covers it: a dropped
// assignment prints "[xhci] cap regs not mapped" instead of the usbcmd line.

#include "host_test_helper.h"

#include "drivers/usb/usb.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

namespace w3sc3_fake
{
std::string g_serial;            // everything DecodeXhciCaps wrote
duetos::u64 g_mmio_refusals = 0; // Mmio32 refusal-leg KLOG_DEBUG_V hits
} // namespace w3sc3_fake

// Serial fake: the extracted DecodeXhciCaps calls arch::SerialWrite*.
namespace duetos::arch
{
void SerialWrite(const char* str)
{
    w3sc3_fake::g_serial += str;
}
void SerialWriteHex(u64 value)
{
    char buf[24] = {};
    std::snprintf(buf, sizeof(buf), "0x%llx", static_cast<unsigned long long>(value));
    w3sc3_fake::g_serial += buf;
}
} // namespace duetos::arch

// The Mmio32 refusal leg logs at DEBUG; count it instead.
#define KLOG_DEBUG_V(subsys, msg, val)                                                                                 \
    do                                                                                                                 \
    {                                                                                                                  \
        (void)(subsys);                                                                                                \
        (void)(msg);                                                                                                   \
        (void)(val);                                                                                                   \
        ++::w3sc3_fake::g_mmio_refusals;                                                                               \
    } while (0)

namespace duetos::drivers::usb
{
namespace
{
// usb.cpp's file-local register constants (xHCI spec §5.4); the extractor
// copies functions only, so the decode's constants are restated here.
constexpr u64 kXhciOpUsbCmd = 0x00;
constexpr u64 kXhciOpUsbSts = 0x04;
constexpr u64 kXhciOpPageSize = 0x08;
constexpr u32 kXhciStsHcHalted = 1u << 0;
constexpr u32 kXhciStsHse = 1u << 2;
constexpr u32 kXhciStsCnr = 1u << 11;
constexpr u32 kXhciStsHce = 1u << 12;
constexpr u32 kXhciPortScCcs = 1u << 0;
constexpr u32 kXhciPortScPed = 1u << 1;
constexpr u32 kXhciPortScPr = 1u << 4;
#include "w3sc3_usb_mmio32.inc"
#include "w3sc3_usb_format_version.inc"
#include "w3sc3_usb_port_speed_name.inc"
#include "w3sc3_usb_decode_xhci_caps.inc"
} // namespace
} // namespace duetos::drivers::usb

namespace
{

using duetos::drivers::usb::DecodeXhciCaps;
using duetos::drivers::usb::FormatXhciVersion;
using duetos::drivers::usb::HostControllerInfo;
using duetos::drivers::usb::Mmio32;
using duetos::drivers::usb::XhciOpRegsFit;
using duetos::drivers::usb::XhciPortRegsFit;

void TestHostileCaplenWithFourKibBar()
{
    // The finding's case: old check 0x400 + 190 * 0x10 = 0xFE0 <= 0x1000
    // passed, but the last PORTSC read lands at 0xFF + 0xFE0 - 0x10.
    EXPECT_FALSE(XhciPortRegsFit(0xFF, 190, 0x1000));
    // Largest CAPLENGTH + port count still inside a 4 KiB mapping.
    EXPECT_TRUE(XhciPortRegsFit(0xFF, 176, 0x1000));  // 0xFF + 0x400 + 0xB00 = 0xFFF
    EXPECT_FALSE(XhciPortRegsFit(0xFF, 177, 0x1000)); // 0xFF + 0x400 + 0xB10 = 0x100F
}

void TestPortBankExactBoundary()
{
    // caplen 0x20: 0x20 + 0x400 + 190 * 0x10 == 0x1000 exactly fits.
    EXPECT_TRUE(XhciPortRegsFit(0x20, 190, 0x1000));
    EXPECT_FALSE(XhciPortRegsFit(0x20, 191, 0x1000));
    // The bank is measured against the mapped size, not the BAR size:
    // the same controller with only 0xFFF bytes mapped must be refused.
    EXPECT_FALSE(XhciPortRegsFit(0x20, 190, 0xFFF));
    // Spec maximum (255 ports, CAPLENGTH 0xFF) inside the 1 MiB cap.
    EXPECT_TRUE(XhciPortRegsFit(0xFF, 255, 1ULL << 20));
    // Typical QEMU qemu-xhci: CAPLENGTH 0x40, 8 ports, 16 KiB BAR.
    EXPECT_TRUE(XhciPortRegsFit(0x40, 8, 0x4000));
}

void TestOpRegsWindow()
{
    // Op regs USBCMD..CONFIG occupy [caplen, caplen + 0x3C).
    EXPECT_TRUE(XhciOpRegsFit(0xFF, 0xFF + 0x3C));
    EXPECT_FALSE(XhciOpRegsFit(0xFF, 0xFF + 0x3B));
    EXPECT_TRUE(XhciOpRegsFit(0x20, 0x5C));
    EXPECT_FALSE(XhciOpRegsFit(0x20, 0x10)); // 16-byte BAR
    EXPECT_FALSE(XhciOpRegsFit(0x20, 0));    // nothing mapped
}

void TestMmio32StaysInsideMapping()
{
    constexpr duetos::u64 kWindow = 0x100;
    auto* window = static_cast<duetos::u8*>(std::malloc(kWindow));
    EXPECT_TRUE(window != nullptr);
    if (window == nullptr)
        return;
    for (duetos::u64 i = 0; i < kWindow; ++i)
        window[i] = static_cast<duetos::u8>(i + 1);

    HostControllerInfo h = {};
    h.mmio_virt = window;
    h.mmio_mapped = kWindow;
    h.mmio_size = 0x1000; // BAR larger than the mapping: must not widen reads

    duetos::u32 first = 0;
    std::memcpy(&first, window, sizeof(first));
    duetos::u32 last = 0;
    std::memcpy(&last, window + kWindow - 4, sizeof(last));
    EXPECT_EQ(Mmio32(h, 0), first);
    EXPECT_EQ(Mmio32(h, kWindow - 4), last);

    // Every dword that is not wholly inside the window reads as 0
    // without touching memory (ASan would flag the old accessor here).
    EXPECT_EQ(Mmio32(h, kWindow - 3), 0u);
    EXPECT_EQ(Mmio32(h, kWindow), 0u);
    EXPECT_EQ(Mmio32(h, 0xFF + 0x400), 0u);
    EXPECT_EQ(Mmio32(h, ~0ULL), 0u);     // offset beyond mapped
    EXPECT_EQ(Mmio32(h, ~0ULL - 2), 0u); // offset + 4 would wrap

    h.mmio_mapped = 0;
    EXPECT_EQ(Mmio32(h, 0), 0u);
    h.mmio_mapped = kWindow;
    h.mmio_virt = nullptr;
    EXPECT_EQ(Mmio32(h, 0), 0u);

    std::free(window);
}

void TestVersionRendering()
{
    char buf[6] = {};
    FormatXhciVersion(0x0100, buf);
    EXPECT_STREQ(buf, "1.00"); // QEMU qemu-xhci
    FormatXhciVersion(0x0110, buf);
    EXPECT_STREQ(buf, "1.10");
    FormatXhciVersion(0x0120, buf);
    EXPECT_STREQ(buf, "1.20");
    FormatXhciVersion(0x1099, buf);
    EXPECT_STREQ(buf, "10.99"); // two-digit BCD major fits the 6-byte buffer
    FormatXhciVersion(0x01AF, buf);
    EXPECT_STREQ(buf, "1.??"); // non-BCD nibbles from a broken device
}

// --- DecodeXhciCaps against a fake controller window -----------------

// A zeroed, malloc'd register window (so ASan sees any read past it) with
// the capability dwords filled in. Owned by the caller; free with std::free.
duetos::u8* MakeWindow(duetos::u64 bytes, duetos::u8 caplen, duetos::u8 max_ports)
{
    auto* w = static_cast<duetos::u8*>(std::calloc(bytes, 1));
    if (w == nullptr)
        return nullptr;
    const duetos::u32 cap0 = 0x01000000u | caplen; // HCIVERSION 1.00
    const duetos::u32 hcsp1 = (duetos::u32(max_ports) << 24) | 0x08u;
    std::memcpy(w + 0x00, &cap0, sizeof(cap0));
    std::memcpy(w + 0x04, &hcsp1, sizeof(hcsp1));
    return w;
}

void PutU32(duetos::u8* w, duetos::u64 offset, duetos::u32 value)
{
    std::memcpy(w + offset, &value, sizeof(value));
}

bool Has(const char* needle)
{
    return w3sc3_fake::g_serial.find(needle) != std::string::npos;
}

duetos::u64 CountOf(const char* needle)
{
    duetos::u64 n = 0;
    for (std::string::size_type at = w3sc3_fake::g_serial.find(needle); at != std::string::npos;
         at = w3sc3_fake::g_serial.find(needle, at + 1))
        ++n;
    return n;
}

void RunDecode(const HostControllerInfo& h)
{
    w3sc3_fake::g_serial.clear();
    w3sc3_fake::g_mmio_refusals = 0;
    DecodeXhciCaps(h);
}

void TestDecodeHappyPath()
{
    // QEMU-like: CAPLENGTH 0x20, 4 ports, port 2 connected at high speed.
    duetos::u8* w = MakeWindow(0x1000, 0x20, 4);
    EXPECT_TRUE(w != nullptr);
    if (w == nullptr)
        return;
    PutU32(w, 0x20 + 0x04, 0x1);            // USBSTS: halted
    PutU32(w, 0x20 + 0x400 + 0x10, 0x0C03); // PORTSC 2: CCS|PED, speed 3
    HostControllerInfo h = {};
    h.mmio_virt = w;
    h.mmio_mapped = 0x1000;
    h.mmio_size = 0x1000;
    RunDecode(h);
    EXPECT_TRUE(Has("(1.00)"));
    EXPECT_TRUE(Has("[xhci]   usbcmd="));
    EXPECT_TRUE(Has("(halted)"));
    EXPECT_EQ(CountOf("[xhci]   port 0x"), 1u);
    EXPECT_TRUE(Has("[xhci]   port 0x2 portsc=0xc03 connected,enabled speed=high"));
    EXPECT_EQ(w3sc3_fake::g_mmio_refusals, 0u);
    std::free(w);
}

void TestDecodePortBankBoundedByMappedNotBar()
{
    // 0x20 + 0x400 + 191 * 0x10 = 0x1010 > 0x1000 mapped, but well inside
    // the 1 MiB BAR. Bounding by mmio_size would walk the bank and make
    // Mmio32 refuse the last port read.
    duetos::u8* w = MakeWindow(0x1000, 0x20, 191);
    EXPECT_TRUE(w != nullptr);
    if (w == nullptr)
        return;
    HostControllerInfo h = {};
    h.mmio_virt = w;
    h.mmio_mapped = 0x1000;
    h.mmio_size = 0x100000;
    RunDecode(h);
    EXPECT_TRUE(Has("[xhci]   usbcmd="));
    EXPECT_TRUE(Has("[xhci]   port region outside mapped BAR, skipping"));
    EXPECT_EQ(CountOf("[xhci]   port 0x"), 0u);
    EXPECT_EQ(w3sc3_fake::g_mmio_refusals, 0u);
    std::free(w);
}

void TestDecodeOpRegsBoundedByMappedNotBar()
{
    // Only 0x40 bytes mapped: CONFIG at 0x20 + 0x38 is outside the mapping.
    duetos::u8* w = MakeWindow(0x40, 0x20, 4);
    EXPECT_TRUE(w != nullptr);
    if (w == nullptr)
        return;
    HostControllerInfo h = {};
    h.mmio_virt = w;
    h.mmio_mapped = 0x40;
    h.mmio_size = 0x100000;
    RunDecode(h);
    EXPECT_TRUE(Has("[xhci]   op regs outside mapped BAR, skipping"));
    EXPECT_FALSE(Has("[xhci]   usbcmd="));
    EXPECT_EQ(w3sc3_fake::g_mmio_refusals, 0u);
    std::free(w);
}

void TestDecodeRejectsMisalignedCaplen()
{
    // CAPLENGTH 0x22 passes the 0x20 minimum but would make every op
    // register read a misaligned u32 access.
    duetos::u8* w = MakeWindow(0x1000, 0x22, 4);
    EXPECT_TRUE(w != nullptr);
    if (w == nullptr)
        return;
    HostControllerInfo h = {};
    h.mmio_virt = w;
    h.mmio_mapped = 0x1000;
    h.mmio_size = 0x1000;
    RunDecode(h);
    EXPECT_TRUE(Has("not dword-aligned; skipping op regs"));
    EXPECT_FALSE(Has("[xhci]   usbcmd="));
    std::free(w);
}

void TestDecodeUnmappedCapBlock()
{
    HostControllerInfo h = {};
    h.mmio_size = 0x1000;
    RunDecode(h); // map failed: mmio_virt null, mmio_mapped 0
    EXPECT_TRUE(Has("[xhci] cap regs not mapped, skipping decode"));
    EXPECT_FALSE(Has("[xhci] caplen="));

    duetos::u8* w = MakeWindow(0x20, 0x20, 4);
    EXPECT_TRUE(w != nullptr);
    if (w == nullptr)
        return;
    h.mmio_virt = w;
    h.mmio_mapped = 0x10; // less than the spec-minimum capability block
    RunDecode(h);
    EXPECT_TRUE(Has("[xhci] cap regs not mapped, skipping decode"));
    EXPECT_EQ(w3sc3_fake::g_mmio_refusals, 0u);
    std::free(w);
}

} // namespace

int main()
{
    TestHostileCaplenWithFourKibBar();
    TestPortBankExactBoundary();
    TestOpRegsWindow();
    TestMmio32StaysInsideMapping();
    TestVersionRendering();
    TestDecodeHappyPath();
    TestDecodePortBankBoundedByMappedNotBar();
    TestDecodeOpRegsBoundedByMappedNotBar();
    TestDecodeRejectsMisalignedCaplen();
    TestDecodeUnmappedCapBlock();
    return ::duetos_host_test::finish_main("usb_xhci_decode_bounds_w3sc3");
}
