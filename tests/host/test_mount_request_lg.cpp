// tests/host/test_mount_request_lg.cpp
//
// LG-netfs U7/U8: the shell `mount` attach/detach argument parser
// (kernel/fs/mount_request.h). Foreign FAT32/exFAT volumes are read-only with
// no read-write option, NFS defaults to read-only, and malformed sources,
// mount points and options are refused before anything touches the VFS.

#include "host_test_helper.h"

#include "fs/mount_request.h"

#include <cstring>
#include <string>
#include <vector>

namespace
{

using namespace duetos;
using namespace duetos::fs;

bool Parse(std::vector<const char*> args, MountRequest* out)
{
    return ParseMountRequest(static_cast<u32>(args.size()), args.data(), out);
}

void TestForeignVolumes()
{
    MountRequest r{};
    EXPECT_TRUE(Parse({"mount", "-t", "fat32", "3", "/mnt/usb"}, &r));
    EXPECT_TRUE(r.kind == MountRequestKind::Attach);
    EXPECT_TRUE(r.type == FsType::Fat32);
    EXPECT_FALSE(r.read_write);
    EXPECT_EQ(r.block_handle, 3u);
    EXPECT_STREQ(r.mount_point, "/mnt/usb");

    EXPECT_TRUE(Parse({"mount", "-t", "vfat", "-o", "ro", "0x1F", "/mnt/esp"}, &r));
    EXPECT_TRUE(r.type == FsType::Fat32);
    EXPECT_EQ(r.block_handle, 0x1Fu);

    EXPECT_TRUE(Parse({"mount", "-o", "ro", "-t", "exfat", "12", "/mnt/sd"}, &r));
    EXPECT_TRUE(r.type == FsType::Exfat);
    EXPECT_EQ(r.block_handle, 12u);

    // Never writable.
    EXPECT_FALSE(Parse({"mount", "-t", "fat32", "-o", "rw", "3", "/mnt/usb"}, &r));
    EXPECT_FALSE(Parse({"mount", "-t", "exfat", "-o", "rw", "3", "/mnt/usb"}, &r));
    // Bad handles.
    EXPECT_FALSE(Parse({"mount", "-t", "fat32", "0", "/mnt/usb"}, &r));
    EXPECT_FALSE(Parse({"mount", "-t", "fat32", "0x", "/mnt/usb"}, &r));
    EXPECT_FALSE(Parse({"mount", "-t", "fat32", "12a", "/mnt/usb"}, &r));
    EXPECT_FALSE(Parse({"mount", "-t", "fat32", "4294967296", "/mnt/usb"}, &r));
    EXPECT_FALSE(Parse({"mount", "-t", "fat32", "-3", "/mnt/usb"}, &r));
}

void TestNfs()
{
    MountRequest r{};
    EXPECT_TRUE(Parse({"mount", "-t", "nfs", "10.0.2.2:/export/data", "/nfs/data"}, &r));
    EXPECT_TRUE(r.type == FsType::Nfs3);
    EXPECT_FALSE(r.read_write); // read-only unless asked
    EXPECT_EQ(r.server_ip[0], 10u);
    EXPECT_EQ(r.server_ip[1], 0u);
    EXPECT_EQ(r.server_ip[2], 2u);
    EXPECT_EQ(r.server_ip[3], 2u);
    EXPECT_STREQ(r.export_path, "/export/data");
    EXPECT_STREQ(r.mount_point, "/nfs/data");

    EXPECT_TRUE(Parse({"mount", "-t", "nfs", "-o", "rw", "192.168.1.250:/srv", "/nfs/srv"}, &r));
    EXPECT_TRUE(r.read_write);
    EXPECT_EQ(r.server_ip[3], 250u);

    EXPECT_FALSE(Parse({"mount", "-t", "nfs", "10.0.2.2/export", "/nfs/x"}, &r));      // no colon
    EXPECT_FALSE(Parse({"mount", "-t", "nfs", "10.0.2:/export", "/nfs/x"}, &r));       // three octets
    EXPECT_FALSE(Parse({"mount", "-t", "nfs", "10.0.2.256:/export", "/nfs/x"}, &r));   // octet range
    EXPECT_FALSE(Parse({"mount", "-t", "nfs", "10.0.2.2.1:/export", "/nfs/x"}, &r));   // five octets
    EXPECT_FALSE(Parse({"mount", "-t", "nfs", "10..2.2:/export", "/nfs/x"}, &r));      // empty octet
    EXPECT_FALSE(Parse({"mount", "-t", "nfs", "10.0.2.2:export", "/nfs/x"}, &r));      // relative export
    EXPECT_FALSE(Parse({"mount", "-t", "nfs", "10.0.2.2:/a/../b", "/nfs/x"}, &r));     // traversal
    EXPECT_FALSE(Parse({"mount", "-t", "nfs", "host.example:/export", "/nfs/x"}, &r)); // names unsupported
}

void TestMountPointsAndSyntax()
{
    MountRequest r{};
    EXPECT_FALSE(Parse({"mount", "-t", "fat32", "3", "mnt/usb"}, &r)); // relative
    EXPECT_FALSE(Parse({"mount", "-t", "fat32", "3", "/"}, &r));       // root
    EXPECT_FALSE(Parse({"mount", "-t", "fat32", "3", "/mnt/../etc"}, &r));
    EXPECT_FALSE(Parse({"mount", "-t", "fat32", "3", "/mnt/./x"}, &r));
    EXPECT_FALSE(Parse({"mount", "-t", "fat32", "3", "/mnt\\x"}, &r));
    std::string long_mp = "/" + std::string(70, 'a');
    EXPECT_FALSE(Parse({"mount", "-t", "fat32", "3", long_mp.c_str()}, &r)); // > 63 chars

    EXPECT_FALSE(Parse({"mount", "-t", "ntfs", "3", "/mnt/x"}, &r));    // unknown type
    EXPECT_FALSE(Parse({"mount", "3", "/mnt/x"}, &r));                  // no type
    EXPECT_FALSE(Parse({"mount", "-t", "fat32", "3"}, &r));             // one positional
    EXPECT_FALSE(Parse({"mount", "-t", "fat32", "3", "/a", "/b"}, &r)); // three positionals
    EXPECT_FALSE(Parse({"mount", "-t", "fat32", "-t", "exfat", "3", "/a"}, &r));
    EXPECT_FALSE(Parse({"mount", "-t", "fat32", "-o", "ro,noexec", "3", "/a"}, &r));
    EXPECT_FALSE(Parse({"mount", "-t"}, &r));
    EXPECT_FALSE(Parse({"mount"}, &r));
    EXPECT_FALSE(ParseMountRequest(3u, nullptr, &r));

    EXPECT_TRUE(Parse({"mount", "-u", "/mnt/usb"}, &r));
    EXPECT_TRUE(r.kind == MountRequestKind::Detach);
    EXPECT_STREQ(r.mount_point, "/mnt/usb");
    EXPECT_FALSE(Parse({"mount", "-u", "/mnt/usb", "extra"}, &r));
    EXPECT_FALSE(Parse({"mount", "-u", "relative"}, &r));
}

} // namespace

int main()
{
    TestForeignVolumes();
    TestNfs();
    TestMountPointsAndSyntax();
    return duetos_host_test::finish_main("mount_request_lg");
}
