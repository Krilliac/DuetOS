// Which disks the virtio-blk boot self-test may write to
// (VirtioBlkSelfTestMayWrite, kernel/drivers/virtio/virtio_blk.cpp). Only a
// disk that carries the scratch marker in sector 0 is one; a file system or an
// encrypted container directly on the device has no partition signature and
// must be left alone.

#include "host_test_helper.h"

#define DUETOS_VIRTIO_BLK_PURE_ONLY 1
#include "drivers/virtio/virtio_blk.cpp"

#include <cstring>

using namespace duetos;
using drivers::virtio::VirtioBlkSelfTestMayWrite;

namespace
{

constexpr u64 kSectors16M = 32768;
// What tools/qemu/make-scratch-disk.sh writes (test-vblk-scratch-marker.py
// compares the script with the kernel's constant).
constexpr char kMarker[] = "DUETOS-SCRATCH-DISK-V1";

struct Sector
{
    u8 b[4096];
    Sector() { std::memset(b, 0, sizeof(b)); }
    void Put(u32 off, const void* p, size_t n) { std::memcpy(b + off, p, n); }
};

} // namespace

int main()
{
    // ext4 and others leave the first 1024 bytes zero.
    {
        Sector s;
        EXPECT_FALSE(VirtioBlkSelfTestMayWrite(s.b, 512, kSectors16M));
        EXPECT_FALSE(VirtioBlkSelfTestMayWrite(s.b, 4096, kSectors16M));
    }
    // LUKS1 / LUKS2 header.
    {
        Sector s;
        s.Put(0, "LUKS\xba\xbe\0\2", 8);
        EXPECT_FALSE(VirtioBlkSelfTestMayWrite(s.b, 512, kSectors16M));
    }
    // XFS.
    {
        Sector s;
        s.Put(0, "XFSB", 4);
        EXPECT_FALSE(VirtioBlkSelfTestMayWrite(s.b, 512, kSectors16M));
    }
    // The marked scratch disk is the one place to write.
    {
        Sector s;
        s.Put(0, kMarker, sizeof(kMarker));
        EXPECT_TRUE(VirtioBlkSelfTestMayWrite(s.b, 512, kSectors16M));
        EXPECT_TRUE(VirtioBlkSelfTestMayWrite(s.b, 4096, kSectors16M));
        // The lanes need sectors 1024..1071 and one more.
        EXPECT_TRUE(VirtioBlkSelfTestMayWrite(s.b, 512, 1073));
        EXPECT_FALSE(VirtioBlkSelfTestMayWrite(s.b, 512, 1072));
        // A later partition table wins over a marker that was left behind.
        s.b[510] = 0x55;
        s.b[511] = 0xAA;
        EXPECT_FALSE(VirtioBlkSelfTestMayWrite(s.b, 512, kSectors16M));
    }
    // A marker that differs in one place, is cut off, or is not at the start.
    {
        Sector s;
        s.Put(0, kMarker, sizeof(kMarker));
        s.b[sizeof(kMarker) - 2] ^= 1;
        EXPECT_FALSE(VirtioBlkSelfTestMayWrite(s.b, 512, kSectors16M));
        Sector longer;
        longer.Put(0, kMarker, sizeof(kMarker));
        longer.b[sizeof(kMarker) - 1] = '0';
        EXPECT_FALSE(VirtioBlkSelfTestMayWrite(longer.b, 512, kSectors16M));
        Sector moved;
        moved.Put(1, kMarker, sizeof(kMarker));
        EXPECT_FALSE(VirtioBlkSelfTestMayWrite(moved.b, 512, kSectors16M));
    }
    return ::duetos_host_test::finish_main("virtio_blk_selftest_scratch");
}
