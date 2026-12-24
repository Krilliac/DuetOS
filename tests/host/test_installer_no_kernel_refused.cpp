// b1-install (fr-01): Install() erased the disk and only afterwards noticed
// that the build carries no kernel to put on it, leaving a disk whose GRUB
// menu points at files that do not exist. The real kernel/fs/installer.cpp and
// boot_slot.cpp run here over an in-memory disk that counts writes.

#include "installer_host_world.h"

namespace
{
using namespace duetos;
namespace inst = duetos::fs::installer;

constexpr u64 kGiB = 1024ull * 1024 * 1024;

// By name, so this file also compiled before the statuses existed (RED).
bool Is(inst::Status st, const char* name)
{
    const bool ok = std::strcmp(inst::StatusName(st), name) == 0;
    if (!ok)
        std::fprintf(stderr, "status is %s, want %s\n", inst::StatusName(st), name);
    return ok;
}

void TestNoKernelIsRefusedBeforeAnyWrite()
{
    world::Reset();
    world::g.kernel.clear(); // DUETOS_INSTALLER_KERNEL_EMBED=OFF
    const u32 disk = world::AddDisk("sata0", kGiB);
    inst::Report rep{};
    EXPECT_TRUE(Is(inst::Install(disk, false, &rep), "NoKernelImage"));
    EXPECT_EQ(world::g.devs[disk].writes, 0u);
    EXPECT_EQ(world::g.grants, 0u);

    // Explicit artifacts without a kernel, fallback off: the same.
    inst::BootArtifacts art{};
    art.efi_bytes = world::g.loader.data();
    art.efi_size = world::g.loader.size();
    art.allow_ramfs_fallback = false;
    EXPECT_TRUE(Is(inst::InstallWithArtifacts(disk, false, &art, &rep), "NoKernelImage"));
    EXPECT_EQ(world::g.devs[disk].writes, 0u);
}

void TestNoLoaderIsRefusedBeforeAnyWrite()
{
    world::Reset();
    world::g.loader.clear(); // built without GRUB x86_64-efi tooling
    const u32 disk = world::AddDisk("sata0", kGiB);
    inst::Report rep{};
    EXPECT_TRUE(Is(inst::Install(disk, false, &rep), "NoBootLoader"));
    EXPECT_EQ(world::g.devs[disk].writes, 0u);
}

void TestEmbeddedKernelInstallsBothSlots()
{
    world::Reset();
    const u32 disk = world::AddDisk("sata0", kGiB);
    inst::Report rep{};
    EXPECT_TRUE(Is(inst::Install(disk, false, &rep), "Ok"));
    EXPECT_TRUE(world::g.devs[disk].writes > 0u);
    EXPECT_TRUE(rep.efi_staged);
    EXPECT_TRUE(rep.staged_slot != 0u);
    EXPECT_TRUE(world::HasFile(0, "/EFI/BOOT/BOOTX64.EFI", world::g.loader));
    EXPECT_TRUE(world::HasFile(0, "/boot/duetos-kernel-a.elf", world::g.kernel));
    EXPECT_TRUE(world::HasFile(0, "/boot/duetos-kernel-b.elf", world::g.kernel));
    EXPECT_TRUE(world::HasFile(1, "/boot/duetos-kernel.elf", world::g.kernel));
    EXPECT_TRUE(world::g.vols[0].files.count("/boot/grub/grub.cfg") != 0);
}
} // namespace

int main()
{
    TestNoKernelIsRefusedBeforeAnyWrite();
    TestNoLoaderIsRefusedBeforeAnyWrite();
    TestEmbeddedKernelInstallsBothSlots();
    return ::duetos_host_test::finish_main("installer_no_kernel_refused");
}
