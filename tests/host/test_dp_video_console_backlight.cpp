// tests/host/test_dp_video_console_backlight.cpp
//
// Deep Pass regression tests for Video / Console / ConsoleMux / Intel Backlight:
//   - db:s19:00 + gm:s19:00: IntelBacklightProbe must NOT retain dangling stack
//                            &GpuInfo pointers in PWM or eDP AUX callbacks.
//   - dual:s19:1+6:          Concurrent ConsoleWriteKlog / ConsoleRedraw /
//                            ConsoleRegisterMirror must not race or OOB buffer[].
//   - gm:s19:01:             ConsoleMux init, session ring writes, sink
//                            registration/unregister, and close must be
//                            race-free with zero torn (fn, ctx) or sink_ctx UAF.

#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "crypto_host_shims.h"
#include "drivers/gpu/gpu.h"
#include "drivers/gpu/intel_display.h"
#include "drivers/gpu/intel_gpu.h"
#include "drivers/pci/pci.h"
#include "drivers/video/backlight/edp_aux_bl.h"
#include "drivers/video/backlight/intel_backlight.h"
#include "drivers/video/console.h"
#include "drivers/video/console_capture.h"
#include "drivers/video/console_mux.h"
#include "drivers/video/framebuffer.h"

#include <atomic>
#include <cstdint>
#include <cstring>
#include <thread>
#include <vector>

using namespace duetos_host_test;
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;

namespace
{

// Mock Intel GPU + DPCD state for IntelBacklightProbe tests.
std::vector<u8> g_bl_bar0;
duetos::drivers::gpu::GpuInfo g_mock_intel_gpu{};
bool g_mock_intel_present = false;
u8 g_mock_dpcd[0x800]{};
std::atomic<u32> g_aux_bad_gpu_seen{0u};
std::atomic<u32> g_fb_draw_calls{0u};
std::atomic<u32> g_mirror_calls{0u};

void StoreLe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16u) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24u) & 0xFFu);
}

// Clobber stack memory below current frame to expose dangling stack pointers
// deterministically even without ASan use-after-return detection.
__attribute__((noinline)) void ClobberStackFrame(int depth)
{
    volatile u8 poison[512];
    for (u32 i = 0u; i < sizeof(poison); ++i)
        poison[i] = 0xA5u;
    if (depth > 0)
        ClobberStackFrame(depth - 1);
}

__attribute__((noinline)) bool RunProbeInSeparateStackFrame(
    duetos::drivers::video::backlight::BacklightDeviceDesc* out_pwm,
    duetos::drivers::video::backlight::BacklightDeviceDesc* out_aux,
    duetos::drivers::video::backlight::IntelBacklightProbeInfo* out_info)
{
    return duetos::drivers::video::backlight::IntelBacklightProbe(out_pwm, out_aux, out_info);
}

void MirrorSinkA(char)
{
    g_mirror_calls.fetch_add(1u, std::memory_order_relaxed);
}

void MirrorSinkB(char)
{
    g_mirror_calls.fetch_add(1u, std::memory_order_relaxed);
}

} // namespace

namespace duetos::arch
{

void SerialWriteByte(u8) {}

} // namespace duetos::arch

namespace duetos::drivers::pci
{

u64 PciDeviceCount()
{
    return 0u;
}

const Device& PciDevice(u64)
{
    static Device d{};
    return d;
}

} // namespace duetos::drivers::pci

namespace duetos::drivers::gpu
{

u64 GpuCount()
{
    return g_mock_intel_present ? 1u : 0u;
}

bool GpuSnapshot(u64 index, GpuInfo* out, u64* count_out)
{
    if (count_out != nullptr)
        *count_out = GpuCount();
    if (!g_mock_intel_present || index != 0u || out == nullptr)
        return false;
    *out = g_mock_intel_gpu;
    return true;
}

namespace intel
{

bool IntelSafeModeEnabled()
{
    return false;
}

bool DpAuxNativeReadDpcd(const GpuInfo& g, u32, u32 addr, u8* buf, u32 len)
{
    if (g.vendor_id != kVendorIntel || g.mmio_virt != g_bl_bar0.data() || !g.mmio_live ||
        g.mmio_size != static_cast<u64>(g_bl_bar0.size()))
    {
        g_aux_bad_gpu_seen.fetch_add(1u, std::memory_order_relaxed);
        return false;
    }
    if (addr >= sizeof(g_mock_dpcd) || len > sizeof(g_mock_dpcd) - addr)
        return false;
    std::memcpy(buf, g_mock_dpcd + addr, len);
    return true;
}

bool DpAuxNativeWriteDpcd(const GpuInfo& g, u32, u32 addr, const u8* buf, u32 len)
{
    if (g.vendor_id != kVendorIntel || g.mmio_virt != g_bl_bar0.data() || !g.mmio_live ||
        g.mmio_size != static_cast<u64>(g_bl_bar0.size()))
    {
        g_aux_bad_gpu_seen.fetch_add(1u, std::memory_order_relaxed);
        return false;
    }
    if (addr >= sizeof(g_mock_dpcd) || len > sizeof(g_mock_dpcd) - addr)
        return false;
    std::memcpy(g_mock_dpcd + addr, buf, len);
    return true;
}

} // namespace intel
} // namespace duetos::drivers::gpu

namespace duetos::drivers::video
{

void FramebufferFillRect(u32, u32, u32, u32, u32)
{
    g_fb_draw_calls.fetch_add(1u, std::memory_order_relaxed);
}

void FramebufferDrawChar(u32, u32, char, u32, u32)
{
    g_fb_draw_calls.fetch_add(1u, std::memory_order_relaxed);
}

namespace capture
{

bool Begin(char*, u32, u32*)
{
    return false;
}
void End() {}
bool Full()
{
    return false;
}
bool CaptureChar(char)
{
    return false;
}

} // namespace capture
} // namespace duetos::drivers::video

namespace
{

// db:s19:00 + gm:s19:00: IntelBacklightProbe must store GpuInfo by value, never &g.
void TestIntelBacklightNoDanglingStackGpuInfo()
{
    using namespace duetos::drivers::video::backlight;
    namespace gpu = duetos::drivers::gpu;

    g_bl_bar0.assign(1024u * 1024u, 0u);
    // Meteor Lake Xe-LPG (verified_gen, integrated, fake PCH = Mtl -> CNP PWM variant).
    g_mock_intel_gpu = gpu::GpuInfo{};
    g_mock_intel_gpu.vendor_id = gpu::kVendorIntel;
    g_mock_intel_gpu.device_id = 0x7D40u;
    g_mock_intel_gpu.mmio_phys = 0xF0000000ULL;
    g_mock_intel_gpu.mmio_size = static_cast<u64>(g_bl_bar0.size());
    g_mock_intel_gpu.mmio_virt = g_bl_bar0.data();
    g_mock_intel_gpu.mmio_live = true;
    g_mock_intel_present = true;

    // Enable CNP controller 0 PWM: max=1000, duty=500.
    StoreLe32(g_bl_bar0.data() + kIntelBxtBlcPwmCtl1, kIntelBxtBlcPwmEnable);
    StoreLe32(g_bl_bar0.data() + kIntelBxtBlcPwmFreq1, 1000u);
    StoreLe32(g_bl_bar0.data() + kIntelBxtBlcPwmDuty1, 500u);

    // Populate eDP 1.5 DPCD backlight capability & state registers (0x700..0x726).
    std::memset(g_mock_dpcd, 0, sizeof(g_mock_dpcd));
    g_mock_dpcd[kDpEdpDpcdRev] = kDpEdp15;
    g_mock_dpcd[kDpEdpGeneralCap1] = kDpEdpTconBacklightAdjustmentCap | kDpEdpBacklightAuxEnableCap;
    g_mock_dpcd[kDpEdpBacklightAdjustmentCap] = kDpEdpBrightnessAuxSetCap; // 8-bit brightness
    g_mock_dpcd[kDpEdpDisplayControlRegister] = kDpEdpBacklightEnable;
    g_mock_dpcd[kDpEdpBacklightModeSetRegister] = kDpEdpBacklightControlModeDpcd;
    g_mock_dpcd[kDpEdpBacklightBrightnessMsb] = 128u;
    g_mock_dpcd[kDpEdpPwmgenBitCount] = 8u;
    g_mock_dpcd[kDpEdpPwmgenBitCountCapMin] = 8u;
    g_mock_dpcd[kDpEdpPwmgenBitCountCapMax] = 8u;
    g_aux_bad_gpu_seen.store(0u, std::memory_order_relaxed);

    BacklightDeviceDesc pwm{};
    BacklightDeviceDesc aux{};
    IntelBacklightProbeInfo info{};
    const bool probed = RunProbeInSeparateStackFrame(&pwm, &aux, &info);
    EXPECT_TRUE(probed);
    EXPECT_TRUE(info.pwm_ready);
    EXPECT_TRUE(info.edp_aux_ready);

    // Overwrite the dead stack frame that IntelBacklightProbe just returned from.
    ClobberStackFrame(8);

    // Invoke both PWM and eDP AUX callbacks after IntelBacklightProbe has returned.
    u32 pwm_raw = 0u;
    EXPECT_TRUE(pwm.ops.get != nullptr && pwm.ops.get(pwm.ops.ctx, &pwm_raw));
    EXPECT_EQ(pwm_raw, 500u);
    EXPECT_TRUE(pwm.ops.set != nullptr && pwm.ops.set(pwm.ops.ctx, 750u));
    EXPECT_TRUE(pwm.ops.get(pwm.ops.ctx, &pwm_raw));
    EXPECT_EQ(pwm_raw, 750u);

    u32 aux_raw = 0u;
    EXPECT_TRUE(aux.ops.get != nullptr && aux.ops.get(aux.ops.ctx, &aux_raw));
    EXPECT_EQ(aux_raw, 128u);
    EXPECT_TRUE(aux.ops.set != nullptr && aux.ops.set(aux.ops.ctx, 200u));
    EXPECT_TRUE(aux.ops.get(aux.ops.ctx, &aux_raw));
    EXPECT_EQ(aux_raw, 200u);
    EXPECT_EQ(g_aux_bad_gpu_seen.load(std::memory_order_relaxed), 0u);

    IntelBacklightReset();
    g_mock_intel_present = false;
}

// dual:s19:1+6: Concurrent ConsoleWriteKlog + ConsoleWrite + ConsoleRedraw +
// ConsoleRegisterMirror must have zero OOB writes and zero data races.
void TestConcurrentConsoleKlogAndMirror()
{
    using namespace duetos::drivers::video;

    ConsoleMuxReset();
    ConsoleInit(0u, 0u, 0x00FFFFFFu, 0x00000000u);
    ConsoleSetPaintEnabled(true);
    ConsoleSelectKlog();

    // Advance klog cursor to the bottom row (row 39) to maximize newline/scroll contention.
    for (u32 i = 0u; i < kConsoleRows + 4u; ++i)
        ConsoleWriteKlog("prime-line\n");

    std::atomic<bool> stop{false};
    std::vector<std::thread> threads;

    // 4 concurrent klog writers hammering newlines + text on row 39.
    for (int t = 0; t < 4; ++t)
    {
        threads.emplace_back(
            [t]()
            {
                const char* msg = (t & 1) ? "[W] unknown syscall on cpu\nX\n" : "[I] klog burst line 12345\n\n";
                for (int i = 0; i < 600; ++i)
                    ConsoleWriteKlog(msg);
            });
    }

    // Concurrent shell writer + mirror switcher + redrawer.
    threads.emplace_back(
        [&stop]()
        {
            while (!stop.load(std::memory_order_acquire))
            {
                ConsoleRegisterMirror(&MirrorSinkA);
                ConsoleWrite("shell-out\n");
                ConsoleRegisterMirror(&MirrorSinkB);
                ConsoleWrite("more\b!\n");
                ConsoleRegisterMirror(nullptr);
            }
        });
    threads.emplace_back(
        [&stop]()
        {
            while (!stop.load(std::memory_order_acquire))
            {
                ConsoleRedraw();
                (void)ConsoleShellCursorRow();
                (void)ConsoleShellCursorCol();
                (void)ConsoleShellCharAt(0u, 0u);
            }
        });

    for (int t = 0; t < 4; ++t)
        threads[static_cast<std::size_t>(t)].join();
    stop.store(true, std::memory_order_release);
    threads[4].join();
    threads[5].join();

    ConsoleRegisterMirror(nullptr);
    EXPECT_TRUE(ConsoleShellCursorRow() < kConsoleRows);
    EXPECT_TRUE(ConsoleShellCursorCol() < kConsoleCols);
}

// gm:s19:01: Concurrent ConsoleMux writes vs RegisterSink teardown (freeing ctx
// immediately after unregister) and CloseSession/CreateSession must have zero
// UAF, zero torn (fn, ctx), and zero TSan data races.
void TestConcurrentConsoleMuxSinkLifetime()
{
    using namespace duetos::drivers::video;

    struct HeapSinkCtx
    {
        u64 magic;
        std::atomic<u64> bytes_seen;
    };
    static constexpr u64 kSinkMagic = 0x514E4B4354584D47ULL;
    static std::atomic<u32> g_torn_or_bad_ctx{0u};

    auto heap_sink = [](ConsoleSessionId, const char*, u32 len, void* user_ctx)
    {
        auto* ctx = static_cast<HeapSinkCtx*>(user_ctx);
        if (ctx == nullptr || ctx->magic != kSinkMagic)
        {
            g_torn_or_bad_ctx.fetch_add(1u, std::memory_order_relaxed);
            return;
        }
        ctx->bytes_seen.fetch_add(len, std::memory_order_relaxed);
        // Tiny work loop widens the window if RegisterSink fails to drain in-flight sinks.
        for (int spin = 0; spin < 64; ++spin)
        {
            std::atomic_signal_fence(std::memory_order_seq_cst);
        }
    };

    ConsoleMuxReset();
    g_torn_or_bad_ctx.store(0u, std::memory_order_relaxed);

    const ConsoleSessionId sid = ConsoleMuxCreateSession("race-tab");
    EXPECT_NE(sid, kConsoleSessionInvalid);

    std::atomic<bool> stop{false};

    // 2 writer threads continuously pumping bytes into `sid`.
    std::thread w1(
        [&stop, sid]()
        {
            while (!stop.load(std::memory_order_acquire))
            {
                (void)ConsoleMuxWriteSession(sid, "AAAA1234", 8u);
            }
        });
    std::thread w2(
        [&stop, sid]()
        {
            while (!stop.load(std::memory_order_acquire))
            {
                (void)ConsoleMuxWriteSession(sid, "BBBB5678", 8u);
                char hist[64]{};
                (void)ConsoleMuxReadHistory(sid, hist, sizeof(hist));
            }
        });

    // Churn thread registers a fresh heap context, unregisters it, and IMMEDIATELY
    // poisons & deletes it. Without sink drain synchronization, w1/w2 dereference
    // freed memory (ASan heap-use-after-free) or observe a torn (fn, nullptr) pair.
    for (int iter = 0; iter < 250; ++iter)
    {
        auto* ctx = new HeapSinkCtx{kSinkMagic, {0u}};
        EXPECT_TRUE(ConsoleMuxRegisterSink(sid, heap_sink, ctx));
        std::this_thread::yield();
        EXPECT_TRUE(ConsoleMuxRegisterSink(sid, nullptr, nullptr));
        ctx->magic = 0xDEADBEEFDEADBEEFULL;
        delete ctx;
    }

    stop.store(true, std::memory_order_release);
    w1.join();
    w2.join();

    EXPECT_EQ(g_torn_or_bad_ctx.load(std::memory_order_relaxed), 0u);
    EXPECT_TRUE(ConsoleMuxCloseSession(sid));

    // Also verify concurrent Create/Close + WriteSession on secondary slots.
    std::atomic<bool> stop2{false};
    std::thread churn(
        [&stop2, heap_sink]()
        {
            for (int i = 0; i < 150; ++i)
            {
                const ConsoleSessionId s = ConsoleMuxCreateSession("tmp");
                if (s != kConsoleSessionInvalid)
                {
                    auto* ctx = new HeapSinkCtx{kSinkMagic, {0u}};
                    (void)ConsoleMuxRegisterSink(s, heap_sink, ctx);
                    (void)ConsoleMuxWriteSession(s, "xyz", 3u);
                    (void)ConsoleMuxCloseSession(s);
                    ctx->magic = 0u;
                    delete ctx;
                }
            }
            stop2.store(true, std::memory_order_release);
        });
    std::thread hammer(
        [&stop2]()
        {
            while (!stop2.load(std::memory_order_acquire))
            {
                for (ConsoleSessionId s = 1u; s < kMaxMuxSessions; ++s)
                    (void)ConsoleMuxWriteSession(s, "ping", 4u);
            }
        });
    churn.join();
    hammer.join();
    EXPECT_EQ(g_torn_or_bad_ctx.load(std::memory_order_relaxed), 0u);
}

} // namespace

int main(int argc, char** argv)
{
    const char* only = (argc > 1) ? argv[1] : nullptr;
    auto want = [only](const char* name) -> bool { return only == nullptr || std::strcmp(only, name) == 0; };

    if (want("backlight"))
        TestIntelBacklightNoDanglingStackGpuInfo();
    if (want("console"))
        TestConcurrentConsoleKlogAndMirror();
    if (want("console_mux"))
        TestConcurrentConsoleMuxSinkLifetime();

    return duetos_host_test::finish_main("dp_video_console_backlight");
}
