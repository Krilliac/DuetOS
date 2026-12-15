// Standalone single-TU host tests for Wave 15 Track 4 deliverables:
//   1. `kernel/apps/devicemgr.cpp` — VirtIO PCI class/device-ID classification
//      (modern 0x1041..0x1059, transitional 0x1000..0x1005, vendors 0x1AF4 &
//      0x6900, PCI subclass fallback, and non-VirtIO driver mappings).
//   2. `kernel/apps/devicemgr.cpp` — Eject capability & safety-precheck gating
//      (`EvaluateEjectRequest` precedence, system-critical/root/mounted/busy/
//      unsupported refusals, `BlockNameMatchesController`,
//      `IsRootOrSystemMountPoint`, and `EjectDecisionLabel`).
//   3. `tools/test/tactility-soak.sh` & wiki consistency invariants
//      (`Daily-Driver-Readiness.md`, `Roadmap.md`, `History.md`).

#define DUETOS_DEVICEMGR_PURE_ONLY 1
#include "apps/devicemgr.cpp"
#include "host_test_helper.h"

#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>

namespace
{

using namespace duetos::apps::devicemgr::detail;

std::string ReadWholeFile(const std::filesystem::path& p)
{
    std::ifstream ifs(p, std::ios::binary);
    if (!ifs.is_open())
        return {};
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return oss.str();
}

bool Contains(const std::string& hay, const char* needle)
{
    return hay.find(needle) != std::string::npos;
}

void TestVirtioModernClassification()
{
    struct Case
    {
        duetos::u16 device_id;
        duetos::u8 cls;
        duetos::u8 sub;
        const char* expected;
        bool expected_detach;
    };

    constexpr Case kCases[] = {
        {kVirtioDevNet, 0x02u, 0x00u, "virtio-net", true},
        {kVirtioDevBlk, 0x01u, 0x00u, "virtio-blk", true},
        {kVirtioDevConsole, 0x07u, 0x80u, "virtio-console", true},
        {kVirtioDevRng, 0x00u, 0xFFu, "virtio-rng", true},
        {kVirtioDevBalloon, 0x00u, 0xFFu, "virtio-balloon", true},
        {kVirtioDevScsi, 0x01u, 0x00u, "virtio-scsi", true},
        {kVirtioDevGpu, 0x03u, 0x00u, "virtio-gpu", false},
        {kVirtioDevInput, 0x09u, 0x80u, "virtio-input", true},
        {kVirtioDevVsock, 0x02u, 0x80u, "virtio-vsock", true},
        {kVirtioDevSnd, 0x04u, 0x01u, "virtio-snd", false},
    };

    EXPECT_EQ(kVirtioClassCount, 10u);

    constexpr duetos::u16 kVendors[] = {kVendorRedHatVirtio, kVendorVirtioAlt};
    for (duetos::u16 vendor : kVendors)
    {
        EXPECT_TRUE(IsVirtioVendor(vendor));
        for (const auto& tc : kCases)
        {
            const char* got = PciDriverName(tc.cls, tc.sub, 0x00u, vendor, tc.device_id);
            EXPECT_STREQ(got, tc.expected);
            EXPECT_TRUE(HasBoundDriver(got));
            EXPECT_STREQ(VirtioDriverName(vendor, tc.device_id, tc.cls, tc.sub), tc.expected);
            EXPECT_EQ(VirtioSupportsDetach(vendor, tc.device_id, tc.cls, tc.sub), tc.expected_detach);

            // Device ID must win even if PCI class/subclass is generic 0xFF/0x00.
            EXPECT_STREQ(PciDriverName(0xFFu, 0x00u, 0x00u, vendor, tc.device_id), tc.expected);
        }
    }

    // Modern IDs must follow VirtIO 1.0 §4.1.2.1 (0x1040 + subsystem_id).
    for (duetos::u32 i = 0u; i < kVirtioClassCount; ++i)
    {
        const auto& e = kVirtioClassTable[i];
        EXPECT_EQ(e.modern_device_id, static_cast<duetos::u16>(kVirtioModernBase + e.subsystem_id));
    }
}

void TestVirtioLegacyAndFallbackClassification()
{
    // Transitional VirtIO PCI IDs (0x1000..0x1005) on both vendors.
    constexpr duetos::u16 kVendors[] = {kVendorRedHatVirtio, kVendorVirtioAlt};
    for (duetos::u16 vendor : kVendors)
    {
        EXPECT_STREQ(PciDriverName(0x02u, 0x00u, 0x00u, vendor, kVirtioLegacyNet), "virtio-net");
        EXPECT_STREQ(PciDriverName(0x01u, 0x00u, 0x00u, vendor, kVirtioLegacyBlk), "virtio-blk");
        EXPECT_STREQ(PciDriverName(0x05u, 0x00u, 0x00u, vendor, kVirtioLegacyBalloon), "virtio-balloon");
        EXPECT_STREQ(PciDriverName(0x07u, 0x80u, 0x00u, vendor, kVirtioLegacyConsole), "virtio-console");
        EXPECT_STREQ(PciDriverName(0x01u, 0x00u, 0x00u, vendor, kVirtioLegacyScsi), "virtio-scsi");
        EXPECT_STREQ(PciDriverName(0x00u, 0xFFu, 0x00u, vendor, kVirtioLegacyRng), "virtio-rng");

        // Subclass fallback when device_id == 0.
        EXPECT_STREQ(PciDriverName(0x02u, 0x00u, 0x00u, vendor, 0u), "virtio-net");
        EXPECT_STREQ(PciDriverName(0x01u, 0x00u, 0x00u, vendor, 0u), "virtio-blk");
        EXPECT_STREQ(PciDriverName(0x01u, 0x07u, 0x00u, vendor, 0u), "virtio-scsi");
        EXPECT_STREQ(PciDriverName(0x07u, 0x80u, 0x00u, vendor, 0u), "virtio-console");
        EXPECT_STREQ(PciDriverName(0x03u, 0x00u, 0x00u, vendor, 0u), "virtio-gpu");
        EXPECT_STREQ(PciDriverName(0x09u, 0x80u, 0x00u, vendor, 0u), "virtio-input");
        EXPECT_STREQ(PciDriverName(0x04u, 0x01u, 0x00u, vendor, 0u), "virtio-snd");

        // Unknown VirtIO device ID with unclassified PCI code fails closed.
        const char* unknown = PciDriverName(0xFFu, 0x00u, 0x00u, vendor, 0x107Fu);
        EXPECT_STREQ(unknown, "no driver");
        EXPECT_FALSE(HasBoundDriver(unknown));
        EXPECT_FALSE(VirtioSupportsDetach(vendor, 0x107Fu, 0xFFu, 0x00u));
    }

    // Non-VirtIO PCI drivers stay intact.
    EXPECT_FALSE(IsVirtioVendor(0x8086u));
    EXPECT_STREQ(PciDriverName(0x01u, 0x06u, 0x01u, 0x8086u, 0x2922u), "ahci");
    EXPECT_STREQ(PciDriverName(0x01u, 0x06u, 0x00u, 0x8086u, 0x2922u), "no driver");
    EXPECT_STREQ(PciDriverName(0x01u, 0x08u, 0x02u, 0x1B36u, 0x0010u), "nvme");
    EXPECT_STREQ(PciDriverName(0x02u, 0x00u, 0x00u, 0x8086u, 0x10D3u), "e1000");
    EXPECT_STREQ(PciDriverName(0x02u, 0x00u, 0x00u, 0x10ECu, 0x8125u), "rtl8125");
    EXPECT_STREQ(PciDriverName(0x02u, 0x00u, 0x00u, 0x1022u, 0x2000u), "pcnet");
    EXPECT_STREQ(PciDriverName(0x03u, 0x00u, 0x00u, 0x8086u, 0x1912u), "intel-gpu");
    EXPECT_STREQ(PciDriverName(0x03u, 0x00u, 0x00u, 0x1002u, 0x73DFu), "amdgpu");
    EXPECT_STREQ(PciDriverName(0x03u, 0x00u, 0x00u, 0x10DEu, 0x2684u), "nvidia");
    EXPECT_STREQ(PciDriverName(0x04u, 0x03u, 0x00u, 0x8086u, 0x2668u), "intel-hda");
    EXPECT_STREQ(PciDriverName(0x0Cu, 0x03u, 0x30u, 0x1B36u, 0x000Du), "xhci");
    EXPECT_STREQ(PciDriverName(0x06u, 0x00u, 0x00u, 0x8086u, 0x29C0u), "no driver");
    EXPECT_FALSE(HasBoundDriver(nullptr));
    EXPECT_FALSE(HasBoundDriver(""));
    EXPECT_FALSE(HasBoundDriver("no driver"));
    EXPECT_TRUE(HasBoundDriver("ahci"));
}

void TestEjectGatingRules()
{
    EjectTarget base{};
    base.vendor_id = kVendorRedHatVirtio;
    base.device_id = kVirtioDevRng;
    base.class_code = 0x00u;
    base.subclass = 0xFFu;
    base.prog_if = 0x00u;
    base.caller_is_admin = true;
    base.already_detached = false;
    base.has_mounted_volume = false;
    base.is_root_volume = false;
    base.is_busy = false;
    base.driver_supports_detach = true;

    // 1. Clean admin eject of an unmounted, non-busy, detach-capable VirtIO device.
    EXPECT_EQ(EvaluateEjectRequest(base), EjectDecision::Allow);

    // 2. Capability gate runs first and overrides every other condition.
    {
        EjectTarget t = base;
        t.caller_is_admin = false;
        t.already_detached = true;
        t.class_code = 0x06u;
        t.is_root_volume = true;
        t.is_busy = true;
        t.driver_supports_detach = false;
        EXPECT_EQ(EvaluateEjectRequest(t), EjectDecision::DenyCapability);
    }

    // 3. Already-detached guard runs before critical/mount/busy checks.
    {
        EjectTarget t = base;
        t.already_detached = true;
        t.class_code = 0x06u;
        EXPECT_EQ(EvaluateEjectRequest(t), EjectDecision::DenyAlreadyDetached);
    }

    // 4. Every system-critical PCI class is refused even for admin.
    constexpr duetos::u8 kCriticalClasses[] = {0x03u, 0x05u, 0x06u, 0x08u, 0x0Bu};
    for (duetos::u8 cls : kCriticalClasses)
    {
        EXPECT_TRUE(IsSystemCriticalPciClass(cls));
        EjectTarget t = base;
        t.class_code = cls;
        EXPECT_EQ(EvaluateEjectRequest(t), EjectDecision::DenySystemCritical);
    }
    EXPECT_FALSE(IsSystemCriticalPciClass(0x01u));
    EXPECT_FALSE(IsSystemCriticalPciClass(0x02u));
    EXPECT_FALSE(IsSystemCriticalPciClass(0x07u));
    EXPECT_FALSE(IsSystemCriticalPciClass(0x09u));
    EXPECT_FALSE(IsSystemCriticalPciClass(0x0Cu));

    // 5. Root volume and active VFS mount guards refuse storage eject.
    {
        EjectTarget t = base;
        t.device_id = kVirtioDevBlk;
        t.class_code = 0x01u;
        t.subclass = 0x00u;
        t.is_root_volume = true;
        EXPECT_EQ(EvaluateEjectRequest(t), EjectDecision::DenyRootOrMounted);

        t.is_root_volume = false;
        t.has_mounted_volume = true;
        EXPECT_EQ(EvaluateEjectRequest(t), EjectDecision::DenyRootOrMounted);

        // Once unmounted, an admin can cleanly eject virtio-blk.
        t.has_mounted_volume = false;
        EXPECT_EQ(EvaluateEjectRequest(t), EjectDecision::Allow);
    }

    // 6. Busy device (e.g. USB xHCI with connected HID) is refused.
    {
        EjectTarget t = base;
        t.class_code = 0x0Cu;
        t.subclass = 0x03u;
        t.is_busy = true;
        EXPECT_EQ(EvaluateEjectRequest(t), EjectDecision::DenyBusy);
    }

    // 7. Unsupported driver (no hot-unplug detach path) is refused honestly.
    {
        EjectTarget t = base;
        t.vendor_id = 0x8086u;
        t.device_id = 0x2922u;
        t.class_code = 0x01u;
        t.subclass = 0x06u;
        t.prog_if = 0x01u;
        t.driver_supports_detach = false;
        EXPECT_EQ(EvaluateEjectRequest(t), EjectDecision::DenyUnsupportedDriver);
    }

    // 8. All decision labels are non-empty.
    constexpr EjectDecision kAllDecisions[] = {
        EjectDecision::Allow,
        EjectDecision::DenyNoSelection,
        EjectDecision::DenyCapability,
        EjectDecision::DenyAlreadyDetached,
        EjectDecision::DenySystemCritical,
        EjectDecision::DenyRootOrMounted,
        EjectDecision::DenyBusy,
        EjectDecision::DenyUnsupportedDriver,
    };
    for (EjectDecision d : kAllDecisions)
    {
        const char* lbl = EjectDecisionLabel(d);
        EXPECT_TRUE(lbl != nullptr && lbl[0] != '\0');
    }

    // 9. Block-name and root-mount matchers.
    EXPECT_TRUE(BlockNameMatchesController("vblk0", "virtio-blk"));
    EXPECT_TRUE(BlockNameMatchesController("vblk0p1", "virtio-blk"));
    EXPECT_FALSE(BlockNameMatchesController("nvme0p1", "virtio-blk"));
    EXPECT_TRUE(BlockNameMatchesController("vscsi0", "virtio-scsi"));
    EXPECT_TRUE(BlockNameMatchesController("scsi1", "virtio-scsi"));
    EXPECT_TRUE(BlockNameMatchesController("nvme0p2", "nvme"));
    EXPECT_TRUE(BlockNameMatchesController("sata0p1", "ahci"));
    EXPECT_TRUE(BlockNameMatchesController("ahci0", "ahci"));
    EXPECT_FALSE(BlockNameMatchesController("ram0", "ahci"));
    EXPECT_FALSE(BlockNameMatchesController(nullptr, "nvme"));
    EXPECT_FALSE(BlockNameMatchesController("nvme0", nullptr));

    EXPECT_TRUE(IsRootOrSystemMountPoint("/"));
    EXPECT_TRUE(IsRootOrSystemMountPoint("/system"));
    EXPECT_TRUE(IsRootOrSystemMountPoint("/esp"));
    EXPECT_FALSE(IsRootOrSystemMountPoint("/disk/0"));
    EXPECT_FALSE(IsRootOrSystemMountPoint("/system2"));
    EXPECT_FALSE(IsRootOrSystemMountPoint(""));
    EXPECT_FALSE(IsRootOrSystemMountPoint(nullptr));
}

void TestTactilitySoakAndWikiConsistency()
{
    const std::filesystem::path repo_root = std::filesystem::path(__FILE__).parent_path().parent_path().parent_path();

    // 1. tools/test/tactility-soak.sh invariants
    const std::string soak = ReadWholeFile(repo_root / "tools" / "test" / "tactility-soak.sh");
    EXPECT_TRUE(!soak.empty());
    EXPECT_FALSE(Contains(soak, "already\n# `theme=classic`"));
    EXPECT_FALSE(Contains(soak, "already `theme=classic`"));
    EXPECT_TRUE(Contains(soak, "theme=duet"));
    EXPECT_TRUE(Contains(soak, "DUETOS_EXTRA_CMDLINE"));
    EXPECT_TRUE(Contains(soak, "\\[blend-selftest\\] PASS"));
    EXPECT_TRUE(Contains(soak, "\\[shadow-selftest\\] PASS"));
    EXPECT_TRUE(Contains(soak, "\\[theme-selftest\\] tactility-matrix PASS"));
    EXPECT_TRUE(Contains(soak, "\\[tactility-selftest\\] PASS"));

    // 2. wiki/reference/Daily-Driver-Readiness.md invariants
    const std::string ddr = ReadWholeFile(repo_root / "wiki" / "reference" / "Daily-Driver-Readiness.md");
    EXPECT_TRUE(!ddr.empty());
    EXPECT_FALSE(Contains(ddr, "verification blocked"));
    EXPECT_FALSE(Contains(ddr, "| **System updater** | None. |"));
    EXPECT_FALSE(Contains(ddr, "ext4 remains read-only"));
    EXPECT_FALSE(Contains(ddr, "VT-d discovery→enable implemented but gated OFF"));
    EXPECT_FALSE(Contains(ddr, "| **Device Manager — virtio + eject + hot-unplug** | PCI + USB tables, read-only. |"));
    EXPECT_FALSE(Contains(ddr, "150 hosted CTests pass"));
    EXPECT_TRUE(Contains(ddr, "[cxxeh] RESULT PASS"));
    EXPECT_TRUE(Contains(ddr, "DUPK"));
    EXPECT_TRUE(Contains(ddr, "root=duetfs"));
    EXPECT_TRUE(Contains(ddr, "DUETOS_IOMMU_ENABLE"));
    EXPECT_TRUE(Contains(ddr, "VirtioPciDetachDevice"));
    EXPECT_TRUE(Contains(ddr, "virtio-snd"));
    EXPECT_TRUE(Contains(ddr, "0 `[SW-NOW]`"));

    // 3. wiki/reference/Roadmap.md invariants (only still-open items remain on
    // Roadmap.md; landed boot-default, VFS-root, virtio-snd, and tactility-soak
    // assertions live on their owning wiki pages below).
    const std::string roadmap = ReadWholeFile(repo_root / "wiki" / "reference" / "Roadmap.md");
    EXPECT_TRUE(!roadmap.empty());
    EXPECT_FALSE(Contains(roadmap, "is **not the boot default**"));
    EXPECT_FALSE(Contains(roadmap, "Today:** BMP works (`kernel/apps/imageview.cpp`)"));
    EXPECT_FALSE(Contains(roadmap, "Blocks on:** code-signing infrastructure."));
    EXPECT_FALSE(Contains(roadmap, "declares one global\n  `sched::Mutex g_fat32_mutex`"));
    EXPECT_TRUE(Contains(roadmap, "VolumeLockState"));
    EXPECT_TRUE(Contains(roadmap, "DUPK"));

    // 3b. Owning wiki pages for the landed items pruned from Roadmap.md
    const std::string compositor = ReadWholeFile(repo_root / "wiki" / "subsystems" / "Compositor.md");
    EXPECT_TRUE(!compositor.empty());
    EXPECT_TRUE(Contains(compositor, "`ThemeId::Duet = 3` as boot default"));
    EXPECT_TRUE(Contains(compositor, "tactility-soak.sh"));

    const std::string vfs = ReadWholeFile(repo_root / "wiki" / "filesystem" / "VFS.md");
    EXPECT_TRUE(!vfs.empty());
    EXPECT_TRUE(Contains(vfs, "ProcessSetVfsRoot"));

    // 4. wiki/getting-started/History.md invariants
    const std::string history = ReadWholeFile(repo_root / "wiki" / "getting-started" / "History.md");
    EXPECT_TRUE(!history.empty());
    EXPECT_TRUE(Contains(history, "### Wave 14"));
    EXPECT_TRUE(Contains(history, "### Wave 15"));
    EXPECT_TRUE(Contains(history, "test_apps_ux_wave15.cpp"));
}

} // namespace

int main()
{
    TestVirtioModernClassification();
    TestVirtioLegacyAndFallbackClassification();
    TestEjectGatingRules();
    TestTactilitySoakAndWikiConsistency();
    return duetos_host_test::finish_main("apps_ux_wave15");
}
