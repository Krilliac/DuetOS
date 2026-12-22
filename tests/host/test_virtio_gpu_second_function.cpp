// test_virtio_gpu_second_function.cpp -- two virtio-gpu functions in one
// machine, through the real GpuInit / GpuShutdown (kernel/drivers/gpu/gpu.cpp)
// and the real driver (kernel/drivers/gpu/virtio_gpu.cpp).
//
// The driver drives one function; GpuInit probes every one. After a restart of
// the drivers/gpu domain the first function gets its scanout back on the live
// desktop's backing. The second one used to run the same bind code, was taken
// for a fresh scanout, and painted the boot test pattern over the desktop.

#include "host_test_helper.h"

#include "crypto_host_shims.h"

#include "arch/x86_64/hypervisor.h"
#include "core/init.h"
#include "drivers/gpu/amd_gpu.h"
#include "drivers/gpu/bochs_vbe.h"
#include "drivers/gpu/dpms.h"
#include "drivers/gpu/gpu.h"
#include "drivers/gpu/gpu_resources.h"
#include "drivers/gpu/intel_gpu.h"
#include "drivers/gpu/nvidia_gpu.h"
#include "drivers/gpu/virtio_gpu.h"
#include "drivers/pci/pci.h"
#include "drivers/video/framebuffer.h"
#include "loader/firmware_loader.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "mm/paging.h"
#include "security/fault_domain.h"
#include "time/timekeeper.h"

#include <chrono>
#include <cstdlib>
#include <cstring>
#include <vector>

using namespace duetos_host_test;
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;
using duetos::usize;

namespace
{

constexpr u64 kPage = 4096;
constexpr u64 kBarPhys = 0xFE000000ull;
constexpr u64 kBarStride = 0x100000ull;
constexpr u64 kBarSize = 0x4000;
constexpr u8 kFirstDevice = 3;

alignas(4096) u8 g_bar[2][kBarSize];
u8 g_pci_cfg[2][256];

struct Run
{
    u64 phys;
    u64 bytes;
    u8* host;
};
std::vector<Run> g_runs;
u64 g_next_phys = 0x40000000ull;

duetos::drivers::video::FramebufferInfo g_fb{};
bool g_fb_available = false;
u32 g_transfers = 0;

usize IndexOf(duetos::drivers::pci::DeviceAddress a)
{
    return a.device == kFirstDevice ? 0u : 1u;
}

void Put32(u8* p, u32 v)
{
    std::memcpy(p, &v, sizeof(v));
}

void PutCap(u8* cfg, u8 at, u8 next, u8 cap_len, u8 type, u32 offset, u32 length)
{
    cfg[at + 0] = 0x09;
    cfg[at + 1] = next;
    cfg[at + 2] = cap_len;
    cfg[at + 3] = type;
    Put32(cfg + at + 8, offset);
    Put32(cfg + at + 12, length);
}

void BuildFunction(usize i)
{
    u8* cfg = g_pci_cfg[i];
    std::memset(cfg, 0, sizeof(g_pci_cfg[i]));
    std::memset(g_bar[i], 0, kBarSize);
    cfg[0x06] = 0x10;
    cfg[0x34] = 0x40;
    PutCap(cfg, 0x40, 0x54, 16, 1, 0x0000, 0x38);
    PutCap(cfg, 0x54, 0x6C, 20, 2, 0x1000, 4);
    PutCap(cfg, 0x6C, 0x7C, 16, 3, 0x2000, 1);
    PutCap(cfg, 0x7C, 0x00, 16, 4, 0x3000, 16);
    Put32(g_bar[i] + 0x04, 1u); // VIRTIO_F_VERSION_1 (every feature page reads this)
    const u16 qsize = 256;
    std::memcpy(g_bar[i] + 0x18, &qsize, sizeof(qsize));
}

u32 Responder(const u8* req, u32 req_len, u8* resp, u32 resp_cap)
{
    if (req_len < 4 || resp_cap < 24)
        return 0;
    u32 type = 0;
    std::memcpy(&type, req, sizeof(type));
    if (type == 0x0100 && resp_cap >= 24 + 16 * 24) // GET_DISPLAY_INFO
    {
        std::memset(resp, 0, 24 + 16 * 24);
        Put32(resp, 0x1101);
        Put32(resp + 24 + 8, 320);  // pmodes[0].r.width
        Put32(resp + 24 + 12, 200); // .height
        Put32(resp + 24 + 16, 1);   // .enabled
        return 24 + 16 * 24;
    }
    if (type == 0x0105) // TRANSFER_TO_HOST_2D
        ++g_transfers;
    std::memset(resp, 0, 24);
    Put32(resp, 0x1100);
    return 24;
}

usize PixelsNotEqual(u32 want)
{
    const u32* px = static_cast<const u32*>(g_fb.virt);
    usize bad = 0;
    for (usize i = 0; i < static_cast<usize>(g_fb.width) * g_fb.height; ++i)
        bad += (px[i] != want) ? 1u : 0u;
    return bad;
}

void TestRestartKeepsDesktopWithTwoFunctions()
{
    using namespace duetos::drivers::gpu;
    BuildFunction(0);
    BuildFunction(1);
    EXPECT_TRUE(VirtioGpuInstallTestControlq(&Responder));

    GpuInit();
    EXPECT_EQ(GpuCount(), 2u);
    EXPECT_TRUE(g_fb_available);
    EXPECT_EQ(g_fb.width, 320u);
    if (g_fb.virt == nullptr)
        return;
    void* const backing = g_fb.virt;
    EXPECT_EQ(g_transfers, 1u); // one display, one boot flush

    // The composed desktop.
    constexpr u32 kDesktop = 0xFF336699u;
    u32* px = static_cast<u32*>(g_fb.virt);
    for (usize i = 0; i < static_cast<usize>(g_fb.width) * g_fb.height; ++i)
        px[i] = kDesktop;

    // domain restart drivers/gpu
    EXPECT_TRUE(GpuShutdown().has_value());
    GpuInit();
    EXPECT_EQ(GpuCount(), 2u);
    EXPECT_TRUE(g_fb.virt == backing);
    EXPECT_TRUE(VirtioGpuScanoutInfo().ready);
    EXPECT_EQ(PixelsNotEqual(kDesktop), 0u);
    EXPECT_EQ(VirtioGpuLastLayout().common_cfg_phys, kBarPhys);
}

} // namespace

namespace duetos::arch
{
bool IsEmulator()
{
    return true;
}
} // namespace duetos::arch

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void InitcallAutoRegister(Phase, const char*, InitcallFn) {}
Result<FwBlob> FwLoad(const FwLoadRequest&)
{
    return Err{ErrorCode::NotFound};
}
void FwRelease(const FwBlob&) {}
FaultDomainId FaultDomainFind(const char*)
{
    return kFaultDomainInvalid;
}
void FaultDomainMarkRestart(FaultDomainId) {}
} // namespace duetos::core

namespace duetos::time
{
u64 MonotonicNs()
{
    const auto now = std::chrono::steady_clock::now().time_since_epoch();
    return static_cast<u64>(std::chrono::duration_cast<std::chrono::nanoseconds>(now).count()) | 1u;
}
} // namespace duetos::time

namespace duetos::mm
{
core::Result<PhysAddr> AllocateContiguousFrames(u64 count)
{
    Run r{};
    r.phys = g_next_phys;
    r.bytes = count * kPage;
    r.host = static_cast<u8*>(std::calloc(static_cast<usize>(count), static_cast<usize>(kPage)));
    g_runs.push_back(r);
    g_next_phys += r.bytes + kPage;
    return r.phys;
}
void FreeContiguousFrames(PhysAddr base, u64)
{
    for (Run& r : g_runs)
    {
        if (r.phys == base)
        {
            std::free(r.host);
            r.host = nullptr;
        }
    }
}
core::Result<PhysAddr> AllocateFrame()
{
    return AllocateContiguousFrames(1);
}
void FreeFrame(PhysAddr frame)
{
    FreeContiguousFrames(frame, 1);
}
void* PhysToVirt(PhysAddr phys)
{
    for (const Run& r : g_runs)
    {
        if (r.host != nullptr && phys >= r.phys && phys < r.phys + r.bytes)
            return r.host + (phys - r.phys);
    }
    return nullptr;
}
void* MapMmio(PhysAddr phys, u64 bytes)
{
    for (usize i = 0; i < 2; ++i)
    {
        const u64 base = kBarPhys + i * kBarStride;
        if (phys >= base && phys - base <= kBarSize && bytes <= kBarSize - (phys - base))
            return g_bar[i] + (phys - base);
    }
    return nullptr;
}
void* MapMmioShared(PhysAddr phys, u64 bytes)
{
    return MapMmio(phys, bytes);
}
} // namespace duetos::mm

namespace duetos::drivers::pci
{
u64 PciDeviceCount()
{
    return 2;
}
const Device& PciDevice(u64 index)
{
    static Device s_dev[2] = {};
    Device& d = s_dev[index];
    d.addr.device = static_cast<u8>(kFirstDevice + index);
    d.vendor_id = 0x1AF4;
    d.device_id = 0x1050;
    d.class_code = 0x03;
    return d;
}
u32 PciConfigRead32(DeviceAddress a, u8 off)
{
    u32 v = 0;
    std::memcpy(&v, g_pci_cfg[IndexOf(a)] + (off & 0xFCu), sizeof(v));
    return v;
}
u16 PciConfigRead16(DeviceAddress a, u8 off)
{
    u16 v = 0;
    std::memcpy(&v, g_pci_cfg[IndexOf(a)] + (off & 0xFEu), sizeof(v));
    return v;
}
u8 PciConfigRead8(DeviceAddress a, u8 off)
{
    return g_pci_cfg[IndexOf(a)][off];
}
Bar PciReadBar(DeviceAddress a, u8 index)
{
    Bar b{};
    if (index == 0)
    {
        b.address = kBarPhys + IndexOf(a) * kBarStride;
        b.size = kBarSize;
    }
    return b;
}
} // namespace duetos::drivers::pci

namespace duetos::drivers::video
{
FramebufferInfo FramebufferGet()
{
    return g_fb;
}
bool FramebufferAvailable()
{
    return g_fb_available;
}
bool FramebufferRebindExternal(void* virt, u64 phys, u32 width, u32 height, u32 pitch, u8 bpp)
{
    g_fb.virt = virt;
    g_fb.phys = phys;
    g_fb.width = width;
    g_fb.height = height;
    g_fb.pitch = pitch;
    g_fb.bpp = bpp;
    g_fb_available = true;
    return true;
}
void FramebufferSetPresentHook(FramebufferPresentFn) {}
} // namespace duetos::drivers::video

namespace duetos::drivers::gpu
{
void VbeSelfTest() {}
DpmsState DpmsGet()
{
    return DpmsState::On;
}
GpuResourceHandle GpuSurfaceRegister(u64, u64, const char*)
{
    return 1;
}
void GpuSurfaceRelease(GpuResourceHandle) {}
GpuResourceHandle GpuVramRegister(u64, u64, const char*)
{
    return 2;
}
void GpuVramRelease(GpuResourceHandle) {}

namespace intel
{
void Probe(GpuInfo&) {}
::duetos::core::Result<void> Bringup(GpuInfo&)
{
    return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
}
} // namespace intel
namespace nvidia
{
void Probe(GpuInfo&) {}
::duetos::core::Result<void> Bringup(GpuInfo&)
{
    return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
}
} // namespace nvidia
namespace amd
{
void Probe(GpuInfo&) {}
::duetos::core::Result<void> Bringup(GpuInfo&, const MmioOps*)
{
    return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
}
} // namespace amd
} // namespace duetos::drivers::gpu

int main()
{
    TestRestartKeepsDesktopWithTwoFunctions();
    for (Run& r : g_runs)
        std::free(r.host);
    return finish_main("virtio_gpu_second_function");
}
