// tests/host/test_modeset_bochs.cpp
//
// The Bochs VBE runtime-modeset logic (kernel/drivers/gpu/modeset_bochs.h)
// against a fake controller + framebuffer: probe, caps and VRAM refusals,
// apply, both rollbacks, the "is this framebuffer really the Bochs BAR"
// check and the probe that must not cache a busy GPU table.

#include "host_test_helper.h"

#include "drivers/gpu/modeset_bochs.h"

#include <string>
#include <vector>

using namespace duetos::drivers::gpu;
using duetos::u16;
using duetos::u32;
using duetos::u64;

namespace
{

constexpr u64 kBar0 = 0xFD000000ull;
constexpr u64 kBar0Size = 16ull * 1024ull * 1024ull;
constexpr u64 kOtherGpuFb = 0xE0000000ull; // a second card's framebuffer

struct FakeBochs
{
    bool blocked = false;
    BochsPciBar pci{BochsPciStatus::kFound, kBar0, kBar0Size};
    VbeCaps caps{true, 5u, 2560u, 1600u, 32u, 1280u, 800u, 32u, true};
    BochsFramebuffer fb{kBar0, 1280u, 800u, 1280u * 4u};
    // Controller side: what the VBE registers show.
    u32 ctrl_w = 1280u;
    u32 ctrl_h = 800u;
    // The Nth SetMode / Rebind call (1-based) fails; 0 = none fails.
    u32 fail_set_mode_on = 0u;
    u32 fail_rebind_on = 0u;

    u32 find_pci_calls = 0u;
    u32 query_calls = 0u;
    u32 set_mode_calls = 0u;
    u32 rebind_calls = 0u;
    u32 wc_calls = 0u;
    u32 drop_calls = 0u;
    std::vector<std::string> log;

    bool ModesetBlocked() const { return blocked; }
    BochsPciBar FindPci()
    {
        ++find_pci_calls;
        return pci;
    }
    VbeCaps QueryCaps()
    {
        ++query_calls;
        return caps;
    }
    BochsFramebuffer Framebuffer() const { return fb; }
    bool SetMode(u16 w, u16 h)
    {
        ++set_mode_calls;
        if (set_mode_calls == fail_set_mode_on)
        {
            // A refused write leaves the controller on neither mode.
            ctrl_w = 0u;
            ctrl_h = 0u;
            return false;
        }
        ctrl_w = w;
        ctrl_h = h;
        return true;
    }
    bool Rebind(u64 phys, u32 w, u32 h, u32 pitch)
    {
        ++rebind_calls;
        if (rebind_calls == fail_rebind_on)
            return false;
        fb = BochsFramebuffer{phys, w, h, pitch};
        return true;
    }
    void EnableWriteCombining() { ++wc_calls; }
    void DropComposeBuffers() { ++drop_calls; }
    void Log(const char* line) { log.emplace_back(line); }
};

void TestProbeAndApply()
{
    FakeBochs be;
    BochsVbeState st{};
    EXPECT_TRUE(BochsProbe(be, st).available);
    EXPECT_EQ(be.query_calls, 1u);
    // Cached: Settings polls this every frame and must not reach the ports.
    EXPECT_TRUE(BochsProbe(be, st).available);
    EXPECT_EQ(be.query_calls, 1u);
    EXPECT_EQ(be.find_pci_calls, 1u);

    bool changed = false;
    EXPECT_TRUE(BochsApplyMode(be, st, 1920u, 1080u, &changed) == DisplaySetModeResult::kApplied);
    EXPECT_TRUE(changed);
    EXPECT_EQ(be.ctrl_w, 1920u);
    EXPECT_EQ(be.ctrl_h, 1080u);
    EXPECT_EQ(be.fb.phys, kBar0);
    EXPECT_EQ(be.fb.width, 1920u);
    EXPECT_EQ(be.fb.height, 1080u);
    EXPECT_EQ(be.fb.pitch, 1920u * 4u);
    EXPECT_EQ(be.wc_calls, 1u);
    EXPECT_EQ(be.drop_calls, 1u);

    // Asking for the live mode programs nothing.
    changed = true;
    EXPECT_TRUE(BochsApplyMode(be, st, 1920u, 1080u, &changed) == DisplaySetModeResult::kApplied);
    EXPECT_FALSE(changed);
    EXPECT_EQ(be.set_mode_calls, 1u);
    EXPECT_EQ(be.rebind_calls, 1u);
}

void TestProbeRefusals()
{
    {
        FakeBochs be;
        be.blocked = true; // hw-safe=1 / nomodeset
        BochsVbeState st{};
        EXPECT_FALSE(BochsProbe(be, st).available);
        EXPECT_EQ(be.find_pci_calls, 0u);
        EXPECT_EQ(be.query_calls, 0u);
    }
    {
        FakeBochs be;
        be.pci.status = BochsPciStatus::kAbsent;
        BochsVbeState st{};
        EXPECT_FALSE(BochsProbe(be, st).available);
        EXPECT_EQ(be.query_calls, 0u); // no Bochs device: ports 0x1CE/0x1CF stay untouched
    }
    {
        FakeBochs be;
        be.caps.max_bpp = 16u;
        BochsVbeState st{};
        EXPECT_FALSE(BochsProbe(be, st).available);
    }
}

void TestCapsAndVramRefusals()
{
    {
        FakeBochs be;
        BochsVbeState st{};
        (void)BochsProbe(be, st);
        bool changed = true;
        EXPECT_TRUE(BochsApplyMode(be, st, 3840u, 2160u, &changed) == DisplaySetModeResult::kFailed);
        EXPECT_FALSE(changed);
        EXPECT_TRUE(BochsApplyMode(be, st, 0u, 1080u, &changed) == DisplaySetModeResult::kFailed);
        EXPECT_TRUE(BochsApplyMode(be, st, 70000u, 1080u, &changed) == DisplaySetModeResult::kFailed);
        EXPECT_EQ(be.set_mode_calls, 0u);
        EXPECT_EQ(be.rebind_calls, 0u);
    }
    {
        FakeBochs be;
        be.pci.bar0_size = 4ull * 1024ull * 1024ull; // 1920x1080x32 needs 8.3 MiB
        BochsVbeState st{};
        (void)BochsProbe(be, st);
        EXPECT_TRUE(BochsApplyMode(be, st, 1920u, 1080u, nullptr) == DisplaySetModeResult::kFailed);
        EXPECT_EQ(be.set_mode_calls, 0u);
        // 1280x720x32 (3.5 MiB) still fits.
        EXPECT_TRUE(BochsApplyMode(be, st, 1280u, 720u, nullptr) == DisplaySetModeResult::kApplied);
    }
}

void TestRollbacks()
{
    // The controller refuses the new mode: back to the prior one.
    {
        FakeBochs be;
        BochsVbeState st{};
        (void)BochsProbe(be, st);
        be.fail_set_mode_on = 1u;
        bool changed = true;
        EXPECT_TRUE(BochsApplyMode(be, st, 1920u, 1080u, &changed) == DisplaySetModeResult::kRecoveredPrior);
        EXPECT_FALSE(changed);
        EXPECT_EQ(be.set_mode_calls, 2u);
        EXPECT_EQ(be.ctrl_w, 1280u);
        EXPECT_EQ(be.ctrl_h, 800u);
        EXPECT_EQ(be.fb.width, 1280u);
        EXPECT_EQ(be.fb.height, 800u);
        EXPECT_EQ(be.fb.pitch, 1280u * 4u);
    }
    // The mode is programmed but the framebuffer cannot follow: back again.
    {
        FakeBochs be;
        BochsVbeState st{};
        (void)BochsProbe(be, st);
        be.fail_rebind_on = 1u;
        bool changed = true;
        EXPECT_TRUE(BochsApplyMode(be, st, 1920u, 1080u, &changed) == DisplaySetModeResult::kRecoveredPrior);
        EXPECT_FALSE(changed);
        EXPECT_EQ(be.ctrl_w, 1280u);
        EXPECT_EQ(be.ctrl_h, 800u);
        EXPECT_EQ(be.fb.width, 1280u);
        EXPECT_EQ(be.fb.height, 800u);
        EXPECT_TRUE(be.drop_calls >= 1u);
    }
    // Neither the new nor the prior mode takes: say so.
    {
        struct DeadController : FakeBochs
        {
            bool SetMode(u16, u16)
            {
                ++set_mode_calls;
                return false;
            }
        } dead;
        BochsVbeState st{};
        (void)BochsProbe(dead, st);
        EXPECT_TRUE(BochsApplyMode(dead, st, 1920u, 1080u, nullptr) == DisplaySetModeResult::kFailed);
        EXPECT_EQ(dead.set_mode_calls, 2u);
    }
}

// M3: `-vga std` next to a second GPU whose framebuffer the firmware handed
// over. The Bochs ports must not be reprogrammed for a framebuffer that is
// not the Bochs aperture.
void TestFramebufferMustBeTheBochsBar()
{
    {
        FakeBochs be;
        be.fb.phys = kOtherGpuFb;
        BochsVbeState st{};
        EXPECT_FALSE(BochsProbe(be, st).available);
    }
    // The framebuffer moved off the BAR after the probe.
    {
        FakeBochs be;
        BochsVbeState st{};
        EXPECT_TRUE(BochsProbe(be, st).available);
        be.fb.phys = kOtherGpuFb;
        bool changed = true;
        EXPECT_TRUE(BochsApplyMode(be, st, 1920u, 1080u, &changed) == DisplaySetModeResult::kFailed);
        EXPECT_FALSE(changed);
        EXPECT_EQ(be.set_mode_calls, 0u);
        EXPECT_EQ(be.rebind_calls, 0u);
    }
    // The room left in the BAR counts from where the framebuffer starts.
    {
        FakeBochs be;
        be.fb.phys = kBar0 + 12ull * 1024ull * 1024ull;
        BochsVbeState st{};
        (void)BochsProbe(be, st);
        EXPECT_TRUE(BochsApplyMode(be, st, 1920u, 1080u, nullptr) == DisplaySetModeResult::kFailed);
        EXPECT_EQ(be.set_mode_calls, 0u);
    }
    // A BAR of unknown size cannot vouch for any mode.
    {
        FakeBochs be;
        be.pci.bar0_size = 0ull;
        BochsVbeState st{};
        EXPECT_FALSE(BochsProbe(be, st).available);
    }
}

// M8: one busy GPU table read (driver domain restarting) must not switch
// Bochs modeset off for the rest of the boot.
void TestBusyProbeIsNotCached()
{
    FakeBochs be;
    be.pci.status = BochsPciStatus::kBusy;
    BochsVbeState st{};
    EXPECT_FALSE(BochsProbe(be, st).available);
    EXPECT_EQ(be.query_calls, 0u);

    be.pci.status = BochsPciStatus::kFound;
    EXPECT_TRUE(BochsProbe(be, st).available);
    EXPECT_EQ(be.find_pci_calls, 2u);
}

} // namespace

int main()
{
    TestProbeAndApply();
    TestProbeRefusals();
    TestCapsAndVramRefusals();
    TestRollbacks();
    TestFramebufferMustBeTheBochsBar();
    TestBusyProbeIsNotCached();
    return duetos_host_test::finish_main("modeset_bochs");
}
