// Hosted coverage for kernel/fs/fat32_geometry.h.
//
// Pins every BPB geometry invariant required before any FAT32 reader,
// walker, or writer performs sector/cluster division or scratch staging.

#include "fs/fat32_geometry.h"
#include "host_test_helper.h"

#include <initializer_list>

using duetos::u32;
using duetos::fs::fat32::CheckGeometry;
using duetos::fs::fat32::ClusterPiece;
using duetos::fs::fat32::ComputeDataStartSector;
using duetos::fs::fat32::Geometry;
using duetos::fs::fat32::GeometryStatus;
using duetos::fs::fat32::GeometryStatusName;
using duetos::fs::fat32::IsPowerOfTwo;
using duetos::fs::fat32::kMaxClusterBytes;
using duetos::fs::fat32::NextClusterPiece;
using duetos::fs::fat32::ValidateGeometry;

namespace
{

constexpr Geometry MakeValidBpb()
{
    return Geometry{
        .bytes_per_sector = 512u,
        .sectors_per_cluster = 8u,
        .reserved_sectors = 32u,
        .num_fats = 2u,
        .fat_size_sectors = 1024u,
        .total_sectors = 131072u,
        .root_cluster = 2u,
        .data_start_sector = 32u + 2u * 1024u,
    };
}

struct VolumeLike
{
    u32 block_handle;
    u32 bytes_per_sector;
    u32 sectors_per_cluster;
    u32 reserved_sectors;
    u32 num_fats;
    u32 fat_size_sectors;
    u32 total_sectors;
    u32 root_cluster;
    u32 data_start_sector;
    bool read_only;
};

static_assert(ValidateGeometry(MakeValidBpb()));
static_assert(IsPowerOfTwo(512u));
static_assert(!IsPowerOfTwo(0u));
static_assert(!IsPowerOfTwo(3u));

} // namespace

int main()
{
    // ---- Valid geometries across power-of-two sector and cluster sizes.
    {
        const Geometry g = MakeValidBpb();
        EXPECT_TRUE(ValidateGeometry(g));
        EXPECT_EQ(CheckGeometry(g), GeometryStatus::Ok);
        EXPECT_STREQ(GeometryStatusName(GeometryStatus::Ok), "Ok");

        // Every sector size up to the 64 KiB cluster limit: 512 * 128 ... 4096 * 16.
        for (u32 bps : {512u, 1024u, 2048u, 4096u})
        {
            const u32 max_spc = kMaxClusterBytes / bps;
            for (u32 spc = 1u; spc <= max_spc; spc <<= 1u)
            {
                Geometry variant = g;
                variant.bytes_per_sector = bps;
                variant.sectors_per_cluster = spc;
                EXPECT_TRUE(ValidateGeometry(variant));
            }
        }

        // Exact data_start == total_sectors boundary (zero data sectors, no underflow).
        Geometry min_total = g;
        min_total.total_sectors = min_total.data_start_sector;
        EXPECT_TRUE(ValidateGeometry(min_total));

        // A caller may ask for a lower cluster limit than the format's.
        Geometry big_cluster = g;
        big_cluster.sectors_per_cluster = 16u;
        EXPECT_FALSE(ValidateGeometry(big_cluster, 4096u));
        EXPECT_TRUE(ValidateGeometry(big_cluster, 8192u));
    }

    // ---- Divide-by-zero traps: zero bytes_per_sector / zero sectors_per_cluster.
    {
        Geometry zero_bps = MakeValidBpb();
        zero_bps.bytes_per_sector = 0u;
        EXPECT_FALSE(ValidateGeometry(zero_bps));
        EXPECT_EQ(CheckGeometry(zero_bps), GeometryStatus::InvalidBytesPerSector);

        Geometry zero_spc = MakeValidBpb();
        zero_spc.sectors_per_cluster = 0u;
        EXPECT_FALSE(ValidateGeometry(zero_spc));
        EXPECT_EQ(CheckGeometry(zero_spc), GeometryStatus::InvalidSectorsPerCluster);
    }

    // ---- Undersized and non-power-of-two bytes_per_sector.
    for (u32 bad_bps : {1u, 128u, 256u, 511u, 513u, 768u, 1000u, 1536u, 3072u, 4095u, 8192u, 65536u})
    {
        Geometry g = MakeValidBpb();
        g.bytes_per_sector = bad_bps;
        g.sectors_per_cluster = 1u;
        EXPECT_FALSE(ValidateGeometry(g));
        EXPECT_EQ(CheckGeometry(g), GeometryStatus::InvalidBytesPerSector);
    }

    // ---- Non-power-of-two sectors_per_cluster.
    for (u32 bad_spc : {3u, 5u, 6u, 7u, 9u, 12u, 15u, 24u, 255u})
    {
        Geometry g = MakeValidBpb();
        g.sectors_per_cluster = bad_spc;
        EXPECT_FALSE(ValidateGeometry(g, 65536u));
        EXPECT_EQ(CheckGeometry(g, 65536u), GeometryStatus::InvalidSectorsPerCluster);
    }

    // ---- Oversize cluster & 32-bit multiplication wraparound traps.
    {
        Geometry over_512 = MakeValidBpb();
        over_512.bytes_per_sector = 512u;
        over_512.sectors_per_cluster = 256u; // 131072 > 65536
        EXPECT_FALSE(ValidateGeometry(over_512));
        EXPECT_EQ(CheckGeometry(over_512), GeometryStatus::ClusterTooLarge);

        Geometry over_4096 = MakeValidBpb();
        over_4096.bytes_per_sector = 4096u;
        over_4096.sectors_per_cluster = 32u; // 131072 > 65536
        EXPECT_FALSE(ValidateGeometry(over_4096));
        EXPECT_EQ(CheckGeometry(over_4096), GeometryStatus::ClusterTooLarge);

        // 512 * 0x00800000 wraps to 0 in u32; 64-bit check must reject it.
        Geometry wrap_cluster = MakeValidBpb();
        wrap_cluster.bytes_per_sector = 512u;
        wrap_cluster.sectors_per_cluster = 0x00800000u;
        EXPECT_FALSE(ValidateGeometry(wrap_cluster));
        EXPECT_EQ(CheckGeometry(wrap_cluster), GeometryStatus::ClusterTooLarge);

        // Tiny / zero cluster budget rejects any valid sector size.
        EXPECT_EQ(CheckGeometry(MakeValidBpb(), 0u), GeometryStatus::ClusterTooLarge);
        EXPECT_EQ(CheckGeometry(MakeValidBpb(), 511u), GeometryStatus::ClusterTooLarge);
    }

    // ---- Reserved sectors, FAT count, FAT size, and root cluster bounds.
    {
        Geometry zero_res = MakeValidBpb();
        zero_res.reserved_sectors = 0u;
        zero_res.data_start_sector = 2u * 1024u;
        EXPECT_EQ(CheckGeometry(zero_res), GeometryStatus::ZeroReservedSectors);

        Geometry zero_fats = MakeValidBpb();
        zero_fats.num_fats = 0u;
        zero_fats.data_start_sector = 32u;
        EXPECT_EQ(CheckGeometry(zero_fats), GeometryStatus::ZeroNumFats);

        Geometry zero_fat_sz = MakeValidBpb();
        zero_fat_sz.fat_size_sectors = 0u;
        zero_fat_sz.data_start_sector = 32u;
        EXPECT_EQ(CheckGeometry(zero_fat_sz), GeometryStatus::ZeroFatSize);

        for (u32 bad_root : {0u, 1u})
        {
            Geometry bad = MakeValidBpb();
            bad.root_cluster = bad_root;
            EXPECT_EQ(CheckGeometry(bad), GeometryStatus::InvalidRootCluster);
        }
    }

    // ---- Overflow-safe data_start_sector and total_sectors >= data_start_sector.
    {
        u32 ds = 0u;
        EXPECT_FALSE(ComputeDataStartSector(32u, 2u, 1024u, nullptr));
        EXPECT_TRUE(ComputeDataStartSector(32u, 2u, 1024u, &ds));
        EXPECT_EQ(ds, 2080u);

        // num_fats * fat_size_sectors overflows u32.
        EXPECT_FALSE(ComputeDataStartSector(32u, 2u, 0x80000000u, &ds));
        Geometry mul_ovf = MakeValidBpb();
        mul_ovf.num_fats = 2u;
        mul_ovf.fat_size_sectors = 0x80000000u;
        mul_ovf.data_start_sector = 32u;
        EXPECT_EQ(CheckGeometry(mul_ovf), GeometryStatus::DataStartOverflow);

        // reserved_sectors + fat_extent overflows u32.
        EXPECT_FALSE(ComputeDataStartSector(32u, 1u, 0xFFFFFFF0u, &ds));
        Geometry add_ovf = MakeValidBpb();
        add_ovf.reserved_sectors = 32u;
        add_ovf.num_fats = 1u;
        add_ovf.fat_size_sectors = 0xFFFFFFF0u;
        add_ovf.data_start_sector = 16u;
        EXPECT_EQ(CheckGeometry(add_ovf), GeometryStatus::DataStartOverflow);

        // Exact u32 max fits if total_sectors also equals u32 max.
        EXPECT_TRUE(ComputeDataStartSector(15u, 1u, 0xFFFFFFF0u, &ds));
        EXPECT_EQ(ds, 0xFFFFFFFFu);
        Geometry exact_max = MakeValidBpb();
        exact_max.reserved_sectors = 15u;
        exact_max.num_fats = 1u;
        exact_max.fat_size_sectors = 0xFFFFFFF0u;
        exact_max.data_start_sector = 0xFFFFFFFFu;
        exact_max.total_sectors = 0xFFFFFFFFu;
        EXPECT_TRUE(ValidateGeometry(exact_max));

        // Mismatched cached data_start_sector is rejected.
        Geometry mismatch = MakeValidBpb();
        mismatch.data_start_sector += 1u;
        EXPECT_EQ(CheckGeometry(mismatch), GeometryStatus::DataStartMismatch);

        // total_sectors < data_start_sector is rejected (prevents u32 underflow).
        Geometry short_vol = MakeValidBpb();
        short_vol.total_sectors = short_vol.data_start_sector - 1u;
        EXPECT_EQ(CheckGeometry(short_vol), GeometryStatus::TotalSectorsTooSmall);

        Geometry zero_total = MakeValidBpb();
        zero_total.total_sectors = 0u;
        EXPECT_EQ(CheckGeometry(zero_total), GeometryStatus::TotalSectorsTooSmall);
    }

    // ---- NextClusterPiece: every (sector size, cluster size, offset, length)
    // walk covers the range once, in order, stays inside the cluster and never
    // hands out a transfer larger than the staging buffer.
    {
        constexpr u32 kStaging = 4096u;
        constexpr duetos::u64 kLba = 1000u;
        u32 bad = 0;
        u32 walks = 0;
        for (u32 bps : {512u, 1024u, 2048u, 4096u})
        {
            for (u32 cb = bps; cb <= kMaxClusterBytes; cb <<= 1u)
            {
                const u32 marks[] = {0u, 1u, 31u, bps - 1u, bps, bps + 1u, 4095u, 4096u, 4097u, cb / 2u, cb - 1u, cb};
                for (u32 from : marks)
                {
                    for (u32 to : marks)
                    {
                        if (from >= to || to > cb)
                            continue;
                        ++walks;
                        u32 at = from;
                        while (at < to)
                        {
                            ClusterPiece p{};
                            if (!NextClusterPiece(kLba, bps, cb, at, to - at, kStaging, &p) || p.bytes == 0u)
                            {
                                ++bad;
                                break;
                            }
                            const duetos::u64 start = (p.lba - kLba) * bps + p.skip;
                            const duetos::u64 end_sector = p.lba - kLba + p.sectors;
                            const bool ok = start == at && p.sectors >= 1u && p.sectors * bps <= kStaging &&
                                            p.skip + p.bytes <= p.sectors * bps && end_sector * bps <= cb &&
                                            at + p.bytes <= to && p.whole == (p.bytes == p.sectors * bps);
                            bad += ok ? 0u : 1u;
                            at += p.bytes;
                        }
                    }
                }
            }
        }
        EXPECT_EQ(bad, 0u);
        EXPECT_TRUE(walks > 1000u);

        ClusterPiece p{};
        EXPECT_FALSE(NextClusterPiece(kLba, 512u, 8192u, 8192u, 1u, kStaging, &p)); // past the end
        EXPECT_FALSE(NextClusterPiece(kLba, 512u, 8192u, 0u, 0u, kStaging, &p));    // nothing wanted
        EXPECT_FALSE(NextClusterPiece(kLba, 8192u, 8192u, 0u, 1u, kStaging, &p));   // sector over staging
        EXPECT_FALSE(NextClusterPiece(kLba, 0u, 8192u, 0u, 1u, kStaging, &p));
        EXPECT_FALSE(NextClusterPiece(kLba, 512u, 8192u, 0u, 1u, kStaging, nullptr));
    }

    // ---- Templated Volume-like overload exercises the exact kernel call shape.
    {
        VolumeLike vol{
            .block_handle = 3u,
            .bytes_per_sector = 512u,
            .sectors_per_cluster = 8u,
            .reserved_sectors = 32u,
            .num_fats = 2u,
            .fat_size_sectors = 512u,
            .total_sectors = 65536u,
            .root_cluster = 2u,
            .data_start_sector = 32u + 2u * 512u,
            .read_only = true,
        };
        EXPECT_TRUE(ValidateGeometry(vol));
        vol.sectors_per_cluster = 0u;
        EXPECT_FALSE(ValidateGeometry(vol));
        EXPECT_EQ(CheckGeometry(vol), GeometryStatus::InvalidSectorsPerCluster);
    }

    return duetos_host_test::finish_main("fat32_geometry");
}
