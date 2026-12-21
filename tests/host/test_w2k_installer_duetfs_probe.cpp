// Hosted ASan + UBSan test, wave-2 lane w2k: the installer's post-mkfs
// DuetFS check treats only a probe result of 1 as DuetFS. duetfs_probe
// returns 0 for "not DuetFS" and kProbeRefused (2) when it could not look
// (metadata lock refused); a refusal is retried once and never read as a
// verdict. DuetFsProbeConfirms is extracted verbatim from
// kernel/fs/installer.cpp (host_kernel_function).
//
// Before the fix Install tested `duetfs_probe(...) == 0`, so a refused
// probe (2) passed as "is DuetFS" and the install continued on an
// unverified system volume.
//
// FindBootSlotVolume (also extracted): the boot-slot writers use the ESP the
// system-volume selection latched (fat32::Fat32EspVolume, w2r slice 2), not
// the old scan for the first volume holding /boot/duetos-slot.cfg, so the
// slot writers and the reserved-path gate agree on one ESP. The stubs below
// let the old scan compile and find a record-carrying volume 0, so the old
// body fails these checks instead of silently passing.

#include "host_test_helper.h"

#include "fs/boot_slot.h"
#include "fs/duetfs/include/duetfs.h"
#include "fs/fat32.h"
#include "log/klog.h"

#include <initializer_list>

namespace
{
using duetos::u32;

// Scripted probe results, consumed in order.
u32 g_results[4] = {};
u32 g_result_count = 0;
u32 g_calls = 0;
u32 g_warns = 0;

duetos::fs::fat32::Volume g_esp{};
duetos::fs::fat32::Volume g_other{}; // carries /boot/duetos-slot.cfg + /boot
const duetos::fs::fat32::Volume* g_selected_esp = nullptr;

void Script(std::initializer_list<u32> results)
{
    g_result_count = 0;
    for (const u32 r : results)
        g_results[g_result_count++] = r;
    g_calls = 0;
    g_warns = 0;
}
} // namespace

namespace duetos::core
{
void Log(LogLevel level, const char*, const char*, const char*, u32)
{
    if (level == LogLevel::Warn)
        ++g_warns;
}
} // namespace duetos::core

namespace duetos::fs::duetfs
{
extern "C" u32 duetfs_probe(const Device*)
{
    const u32 r = g_calls < g_result_count ? g_results[g_calls] : 0u;
    ++g_calls;
    return r;
}
} // namespace duetos::fs::duetfs

namespace duetos::fs::fat32
{
const Volume* Fat32EspVolume()
{
    return g_selected_esp;
}
bool Fat32VolumeIsReadOnly(const Volume* v)
{
    return v == nullptr || v->read_only;
}
u32 Fat32VolumeCount()
{
    return 1;
}
const Volume* Fat32Volume(u32 index)
{
    return index == 0 ? &g_other : nullptr;
}
bool Fat32LookupPath(const Volume* v, const char*, DirEntry* out)
{
    *out = DirEntry{};
    out->attributes = 0x10;
    return v == &g_other;
}
} // namespace duetos::fs::fat32

namespace duetos::fs::installer
{
namespace
{
#include "w2k_duetfs_probe_confirms.inc"
[[maybe_unused]] bool HasBootLayout(const fat32::Volume* v) // what the old scan called
{
    return v == &g_other;
}
} // namespace
#include "w2k_find_boot_slot_volume.inc"
} // namespace duetos::fs::installer

int main()
{
    using duetos::fs::installer::DuetFsProbeConfirms;
    const duetos::fs::duetfs::Device dev{};

    // 1 = DuetFS: confirmed on the first probe.
    Script({1});
    EXPECT_TRUE(DuetFsProbeConfirms(&dev));
    EXPECT_EQ(g_calls, 1u);
    EXPECT_EQ(g_warns, 0u);

    // 0 = not DuetFS: rejected, no retry.
    Script({0});
    EXPECT_FALSE(DuetFsProbeConfirms(&dev));
    EXPECT_EQ(g_calls, 1u);
    EXPECT_EQ(g_warns, 1u);

    // Refused, then DuetFS: one retry, confirmed.
    Script({duetos::fs::duetfs::kProbeRefused, 1});
    EXPECT_TRUE(DuetFsProbeConfirms(&dev));
    EXPECT_EQ(g_calls, 2u);

    // Refused twice: never read as DuetFS; WARN, exactly one retry.
    Script({duetos::fs::duetfs::kProbeRefused, duetos::fs::duetfs::kProbeRefused, 1});
    EXPECT_FALSE(DuetFsProbeConfirms(&dev));
    EXPECT_EQ(g_calls, 2u);
    EXPECT_EQ(g_warns, 1u);

    // Refused, then not DuetFS: rejected.
    Script({duetos::fs::duetfs::kProbeRefused, 0});
    EXPECT_FALSE(DuetFsProbeConfirms(&dev));

    // FindBootSlotVolume follows the latched ESP only.
    using duetos::fs::installer::FindBootSlotVolume;
    g_selected_esp = nullptr; // no install record matched / nothing selected
    EXPECT_TRUE(FindBootSlotVolume() == nullptr);
    g_selected_esp = &g_esp;
    EXPECT_TRUE(FindBootSlotVolume() == &g_esp);
    g_esp.read_only = true; // a read-only ESP cannot take the record
    EXPECT_TRUE(FindBootSlotVolume() == nullptr);
    g_esp.read_only = false;

    return duetos_host_test::finish_main("w2k_installer_duetfs_probe");
}
