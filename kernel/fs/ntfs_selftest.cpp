// ntfs_selftest.cpp — NtfsSelfTest: builds a minimal synthetic NTFS
// volume in a fresh RAM block device and drives the read path end to
// end: probe -> MFT-record-by-index read (with USA fixup) -> root
// directory enumerate ($I30 resident INDEX_ROOT) -> find a regular
// file -> resolve its resident $DATA -> read it back and compare ->
// multi-run non-resident $DATA with positive AND negative LCN deltas ->
// non-resident sparse $DATA mixed with real data runs -> multi-component
// directory descent through $INDEX_ALLOCATION INDX blocks (including
// true B-tree VCN sub-node descent) -> foreign RO write refusal ->
// DuetOS-owned RW volume lifecycle.
//
// Hand-building a valid minimal NTFS image is the hard part. The key
// invariant the C++ reader enforces is the update-sequence-array
// (USA) fixup: every 512-byte sector of a FILE record has its last
// two bytes replaced by a per-record check word, with the real bytes
// stashed in the USA. PutRecord() below performs that substitution
// when it lays each record down, so NtfsReadMftRecord's fixup pass
// finds matching check words and restores the originals.
//
// Geometry (deliberately minimal, 128 sectors total):
//   - 512-byte sectors, 1 sector/cluster (bytes_per_cluster = 512).
//   - 1024-byte MFT records (clusters_per_mft_record raw = -10 ->
//     2^10 = 1024). One record spans 2 sectors -> USA count = 3.
//   - $MFT at LCN kMftLcn (LBA 4..69 covers records 0..32):
//       5:  $Root (resident $INDEX_ROOT $I30)
//       24: "hello.txt" (resident $DATA)
//       25: "sub" (resident directory)
//       26: "sub/deep.txt" (resident $DATA)
//       27: "big" (large dir: 105 files + "nested" subdir in 2-run
//           $INDEX_ALLOCATION INDX blocks, $BITMAP-gated with ghost)
//       28: shared big-dir target file
//       29: "nonres.bin" (3-run non-resident $DATA with +114, -6, +12
//           signed LCN deltas across disjoint clusters)
//       30: "sparse.bin" (4-run non-resident $DATA mixing real runs,
//           sparse zero-fill runs, and negative LCN delta across sparse)
//       31: "big/nested" (dir reached inside big's INDX block 8, itself
//           backed by B-tree $INDEX_ROOT + $INDEX_ALLOCATION INDX VCN 0)
//       32: "big/nested/leaf.txt" (resident $DATA reached via INDX descent)
//
// Stack discipline: every function keeps stack frames < 512 bytes (well
// below the 2 KiB kernel stack-frame ceiling) by staging records, INDX
// blocks, directory listings, DataLocation, and VfsNode in module-static
// scratch buffers (NtfsSelfTest runs single-threaded during boot bringup).

#include "fs/ntfs.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "drivers/storage/block.h"
#include "fs/mount.h"
#include "fs/ramfs.h"
#include "fs/vfs.h"
#include "log/klog.h"

namespace duetos::fs::ntfs
{

namespace
{

constexpr u32 kSectorSize = 512;
constexpr u32 kSectorsPerCluster = 1;
constexpr u32 kBytesPerCluster = kSectorSize * kSectorsPerCluster;
constexpr u32 kRecordSize = 1024; // 2 sectors per record
constexpr u32 kSectorsPerRecord = kRecordSize / kSectorSize;

constexpr u64 kMftLcn = 4;               // $MFT starts at LBA 4 (records 0..32 -> LBA 4..69)
constexpr u64 kRootRecordNum = 5;        // $Root
constexpr u64 kFileRecordNum = 24;       // "hello.txt" (direct child of root)
constexpr u64 kSubDirRecordNum = 25;     // "sub" directory (child of root)
constexpr u64 kDeepFileRecordNum = 26;   // "deep.txt" file (child of "sub")
constexpr u64 kBigDirRecordNum = 27;     // "big" directory (child of root)
constexpr u64 kBigFileRecordNum = 28;    // shared target of every "fileNNN.txt" entry
constexpr u64 kNonResFileRecordNum = 29; // "nonres.bin" (3-run +/- LCN deltas)
constexpr u64 kSparseFileRecordNum = 30; // "sparse.bin" (mixed real + sparse runs)
constexpr u64 kNestedDirRecordNum = 31;  // "big/nested" (INDX-backed B-tree subdir)
constexpr u64 kNestedLeafRecordNum = 32; // "big/nested/leaf.txt"
constexpr u32 kTotalSectors = 128;       // tiny 64 KiB synthetic volume

// File body the test plants and reads back.
constexpr char kFileBody[] = "hello from ntfs\n";
constexpr u32 kFileBodyLen = 16; // strlen, excludes the NUL
constexpr char kFileName[] = "hello.txt";
constexpr u8 kFileNameUnits = 9;

// Nested fixture for the resident multi-component walk: root -> "sub" -> "deep.txt".
constexpr char kSubDirName[] = "sub";
constexpr u8 kSubDirNameUnits = 3;
constexpr char kDeepFileName[] = "deep.txt";
constexpr u8 kDeepFileNameUnits = 8;
constexpr char kDeepBody[] = "deep ntfs file\n";
constexpr u32 kDeepBodyLen = 15; // strlen, excludes the NUL

// Large-directory fixture: "big" (record 27) keeps an EMPTY resident
// $INDEX_ROOT (large-index flag set) and spills every entry into a
// non-resident $INDEX_ALLOCATION stream of 1 KiB INDX blocks across
// TWO data runs. Block 8 (in Run 2) also carries the "nested" subdir
// entry (record 31) for multi-component INDX directory descent.
constexpr char kBigDirName[] = "big";
constexpr u8 kBigDirNameUnits = 3;
constexpr char kBigBody[] = "big dir file\n";
constexpr u32 kBigBodyLen = 13; // strlen, excludes the NUL

constexpr u32 kIndexBlockSize = 1024;                                        // INDX block = 2 sectors
constexpr u32 kIndexBlockSectors = kIndexBlockSize / kSectorSize;            // 2
constexpr u32 kIndxBlockCount = 16;                                          // 15 in-use + 1 bitmap-free ghost
constexpr u32 kIndxEntriesPerBlock = 7;                                      // "fileNNN.txt" entries per block
constexpr u32 kBigEntryCount = (kIndxBlockCount - 1) * kIndxEntriesPerBlock; // 105 files
constexpr u32 kIndxBlocksPerRun = 8;
constexpr u64 kIndxRun1Lcn = 70; // blocks 0..7  (16 clusters @ LBA 70..85)
constexpr u64 kIndxRun2Lcn = 90; // blocks 8..15 (16 clusters @ LBA 90..105)

// Multi-component INDX descent fixture: "/big/nested/leaf.txt".
// "nested" lives in "big"'s INDX block 8 (Run 2 @ LCN 90..91) and itself
// has a real B-tree $INDEX_ROOT (separator key "zzz.txt" -> sub-node VCN 0)
// descending into an $INDEX_ALLOCATION INDX block @ LCN 124..125 holding "leaf.txt".
constexpr char kNestedDirName[] = "nested";
constexpr u8 kNestedDirNameUnits = 6;
constexpr char kNestedSepName[] = "zzz.txt";
constexpr u8 kNestedSepNameUnits = 7;
constexpr char kNestedLeafName[] = "leaf.txt";
constexpr u8 kNestedLeafNameUnits = 8;
constexpr char kNestedLeafBody[] = "indx nested leaf\n";
constexpr u32 kNestedLeafBodyLen = 17; // strlen, excludes the NUL
constexpr u64 kNestedIndxLcn = 124;    // 2 clusters @ LBA 124..125

// Non-resident multi-run $DATA fixture: "nonres.bin" (record 29) stores
// 2300 bytes across THREE disjoint data runs exercising BOTH positive and
// negative signed LCN deltas:
//   Run 1: 2 clusters @ LCN 114 (delta +114; bytes 0..1023)
//   Run 2: 2 clusters @ LCN 108 (delta -6;   bytes 1024..2047)
//   Run 3: 1 cluster  @ LCN 120 (delta +12;  bytes 2048..2559; EOF @ 2300)
constexpr char kNonResFileName[] = "nonres.bin";
constexpr u8 kNonResFileNameUnits = 10;
constexpr u64 kNonResRun1Lcn = 114;
constexpr u64 kNonResRun1Clusters = 2;
constexpr u64 kNonResRun2Lcn = 108;
constexpr u64 kNonResRun2Clusters = 2;
constexpr u64 kNonResRun3Lcn = 120;
constexpr u64 kNonResRun3Clusters = 1;
constexpr u32 kNonResFileLen = 2300;

inline u8 NonResPatternByte(u32 offset)
{
    return u8((((offset * 37u) + 0x5Au) & 0xFFu) | 1u);
}

// Non-resident SPARSE $DATA fixture: "sparse.bin" (record 30) stores
// 2400 bytes across FOUR mixed runs (real + sparse + negative-delta real
// across the sparse gap + trailing sparse):
//   Run 1 (real):   1 cluster  @ LCN 122 (delta +122; bytes 0..511)
//   Run 2 (sparse): 2 clusters, LCN=0 (no LCN field; bytes 512..1535 -> zeroes)
//   Run 3 (real):   1 cluster  @ LCN 116 (delta -6 from prev_lcn=122; bytes 1536..2047)
//   Run 4 (sparse): 1 cluster,  LCN=0 (no LCN field; bytes 2048..2559 -> zeroes; EOF @ 2400)
constexpr char kSparseFileName[] = "sparse.bin";
constexpr u8 kSparseFileNameUnits = 10;
constexpr u64 kSparseRun1Lcn = 122;
constexpr u64 kSparseRun1Clusters = 1;
constexpr u64 kSparseRun2Clusters = 2;
constexpr u64 kSparseRun3Lcn = 116;
constexpr u64 kSparseRun3Clusters = 1;
constexpr u64 kSparseRun4Clusters = 1;
constexpr u32 kSparseFileLen = 2400;

inline u8 SparsePatternByte(u32 offset)
{
    return u8((((offset * 53u) + 0xA3u) & 0xFFu) | 1u);
}

// Ghost fixture: block 15 holds valid INDX bytes on disk but is
// marked FREE in $BITMAP — its sole entry must never be found.
constexpr char kGhostName[] = "ghost.txt";

// Module-static scratch buffers keeping every function stack frame < 512 B.
alignas(16) constinit u8 g_st_rec[kRecordSize] = {};
alignas(16) constinit u8 g_st_blk[kIndexBlockSize] = {};
alignas(16) constinit u8 g_st_clus[kBytesPerCluster] = {};
alignas(16) constinit u8 g_st_readbuf[512] = {};
constinit DirEntry g_st_entries[kMaxDirEntries] = {};
constinit DataLocation g_st_data = {};
constinit VfsNode g_st_vfsnode = {};

inline void StoreLe16(u8* p, u16 v)
{
    p[0] = u8(v & 0xFFu);
    p[1] = u8((v >> 8) & 0xFFu);
}

inline void StoreLe32(u8* p, u32 v)
{
    p[0] = u8(v & 0xFFu);
    p[1] = u8((v >> 8) & 0xFFu);
    p[2] = u8((v >> 16) & 0xFFu);
    p[3] = u8((v >> 24) & 0xFFu);
}

inline void StoreLe64(u8* p, u64 v)
{
    for (u32 i = 0; i < 8; ++i)
        p[i] = u8((v >> (i * 8)) & 0xFFu);
}

inline void Zero(void* p, u64 n)
{
    auto* b = static_cast<volatile u8*>(p);
    for (u64 i = 0; i < n; ++i)
        b[i] = 0;
}

inline void FillByte(u8* p, u32 n, u8 val)
{
    for (u32 i = 0; i < n; ++i)
        p[i] = val;
}

// Write `units` UTF-16LE code units of an ASCII name into `dst`.
void PutUtf16Name(u8* dst, const char* name, u8 units)
{
    for (u8 i = 0; i < units; ++i)
        StoreLe16(dst + i * 2, u16(u8(name[i])));
}

// Stamp the update-sequence array into a record / INDX-block image.
void StampUsa(u8* buf, u32 bytes, u16 usa_off)
{
    const u16 sectors = u16(bytes / kSectorSize);
    constexpr u16 kUsn = 0x0001;
    StoreLe16(buf + 4, usa_off);
    StoreLe16(buf + 6, u16(sectors + 1)); // usa_count includes the USN word
    StoreLe16(buf + usa_off, kUsn);
    for (u32 s = 0; s < sectors; ++s)
    {
        const u32 tail = (s + 1) * kSectorSize - 2;
        const u32 usa_entry = usa_off + 2 * (s + 1);
        buf[usa_entry] = buf[tail];
        buf[usa_entry + 1] = buf[tail + 1];
        StoreLe16(buf + tail, kUsn);
    }
}

bool PutRecord(u32 handle, u64 record_num, u8* rec)
{
    StampUsa(rec, kRecordSize, /*usa_off=*/0x30);
    const u64 lba = kMftLcn * kSectorsPerCluster + record_num * kSectorsPerRecord;
    return drivers::storage::BlockDeviceWrite(handle, lba, kSectorsPerRecord, rec) == 0;
}

bool PutBootSector(u32 handle)
{
    u8* bs = g_st_clus;
    Zero(bs, kSectorSize);
    const char* oem = "NTFS    ";
    for (u32 i = 0; i < 8; ++i)
        bs[3 + i] = u8(oem[i]);
    StoreLe16(bs + 11, u16(kSectorSize));     // bytes per sector
    bs[13] = u8(kSectorsPerCluster);          // sectors per cluster
    StoreLe64(bs + 0x28, u64(kTotalSectors)); // total sectors
    StoreLe64(bs + 0x30, kMftLcn);            // $MFT LCN
    StoreLe64(bs + 0x38, kMftLcn + 1);        // $MFTMirr LCN
    bs[0x40] = u8(i8(-10));                   // clusters_per_mft_record -> 1024
    bs[0x44] = 0x01;                          // clusters_per_index_block
    StoreLe64(bs + 0x48, 0xCAFEBABEull);      // foreign volume serial
    bs[510] = 0x55;
    bs[511] = 0xAA;
    return drivers::storage::BlockDeviceWrite(handle, 0, 1, bs) == 0;
}

void PutIndexEntry(u8* rec, u32* cursor, u64 mft_ref, const char* name, u8 units, bool is_dir, bool has_subnode = false,
                   u64 subnode_vcn = 0)
{
    const u32 entry = *cursor;
    const u32 key = entry + 0x10;
    const u32 key_len = 0x42 + u32(units) * 2;
    const u32 entry_len = 0x10 + ((key_len + 7u) & ~7u) + (has_subnode ? 8u : 0u);
    StoreLe64(rec + entry + 0x00, mft_ref);
    StoreLe16(rec + entry + 0x08, u16(entry_len));
    StoreLe16(rec + entry + 0x0A, u16(key_len));
    StoreLe16(rec + entry + 0x0C, has_subnode ? u16(0x0001u) : u16(0x0000u));
    StoreLe32(rec + key + 0x38, is_dir ? 0x10000000u : 0x00000000u);
    rec[key + 0x40] = units;
    PutUtf16Name(rec + key + 0x42, name, units);
    if (has_subnode)
        StoreLe64(rec + entry + entry_len - 8u, subnode_vcn);
    *cursor = entry + entry_len;
}

bool PutResidentDataRecord(u32 handle, u64 record_num, const char* body, u32 body_len)
{
    u8* rec = g_st_rec;
    Zero(rec, kRecordSize);
    StoreLe32(rec + 0, kFileRecordMagic); // "FILE"
    StoreLe16(rec + 0x16, u16(0x0001));   // flags: in_use, regular file
    constexpr u16 kFirstAttr = 0x38;
    StoreLe16(rec + 0x14, kFirstAttr);

    const u32 attr = kFirstAttr;
    const u32 value = attr + 0x18;
    for (u32 i = 0; i < body_len; ++i)
        rec[value + i] = u8(body[i]);
    const u32 attr_len_aligned = ((0x18 + body_len) + 7u) & ~7u;
    StoreLe32(rec + attr + 0x00, kAttrTypeData);
    StoreLe32(rec + attr + 0x04, attr_len_aligned);
    rec[attr + 0x08] = 0;                   // resident
    rec[attr + 0x09] = 0;                   // unnamed
    StoreLe32(rec + attr + 0x10, body_len); // value length
    StoreLe16(rec + attr + 0x14, 0x18);     // value offset

    StoreLe32(rec + attr + attr_len_aligned, kAttrTypeEnd);
    return PutRecord(handle, record_num, rec);
}

// Build $Root (record 5): resident $INDEX_ROOT ($I30) holding big, hello.txt,
// nonres.bin, sparse.bin, and sub in NTFS collation order.
bool PutRootRecord(u32 handle)
{
    u8* rec = g_st_rec;
    Zero(rec, kRecordSize);
    StoreLe32(rec + 0, kFileRecordMagic); // "FILE"
    StoreLe16(rec + 0x16, u16(0x0003));   // flags: in_use | is_directory
    constexpr u16 kFirstAttr = 0x38;
    StoreLe16(rec + 0x14, kFirstAttr);

    const u32 attr = kFirstAttr;
    const u32 value = attr + 0x18;
    const u32 hdr = value + 0x10;
    const u32 entries_off = 0x10;

    u32 cursor = hdr + entries_off;
    PutIndexEntry(rec, &cursor, kBigDirRecordNum, kBigDirName, kBigDirNameUnits, /*is_dir=*/true);
    PutIndexEntry(rec, &cursor, kFileRecordNum, kFileName, kFileNameUnits, /*is_dir=*/false);
    PutIndexEntry(rec, &cursor, kNonResFileRecordNum, kNonResFileName, kNonResFileNameUnits, /*is_dir=*/false);
    PutIndexEntry(rec, &cursor, kSparseFileRecordNum, kSparseFileName, kSparseFileNameUnits, /*is_dir=*/false);
    PutIndexEntry(rec, &cursor, kSubDirRecordNum, kSubDirName, kSubDirNameUnits, /*is_dir=*/true);

    const u32 last = cursor;
    StoreLe16(rec + last + 0x08, 0x10);
    StoreLe16(rec + last + 0x0C, 0x02); // flags: last entry
    const u32 list_end = last + 0x10;

    StoreLe32(rec + hdr + 0x00, entries_off);
    StoreLe32(rec + hdr + 0x04, list_end - hdr);
    StoreLe32(rec + hdr + 0x08, list_end - hdr);
    rec[hdr + 0x0C] = 0; // small index

    StoreLe32(rec + value + 0x00, kAttrTypeFileName);
    StoreLe32(rec + value + 0x04, 0x00000001);
    StoreLe32(rec + value + 0x08, kBytesPerCluster);
    rec[value + 0x0C] = 1;

    const u32 val_len = list_end - value;
    const u32 attr_len_aligned = ((0x18 + val_len) + 7u) & ~7u;
    StoreLe32(rec + attr + 0x00, kAttrTypeIndexRoot);
    StoreLe32(rec + attr + 0x04, attr_len_aligned);
    rec[attr + 0x08] = 0;
    rec[attr + 0x09] = 0;
    StoreLe32(rec + attr + 0x10, val_len);
    StoreLe16(rec + attr + 0x14, 0x18);

    StoreLe32(rec + attr + attr_len_aligned, kAttrTypeEnd);
    return PutRecord(handle, kRootRecordNum, rec);
}

bool PutSubDirRecord(u32 handle)
{
    u8* rec = g_st_rec;
    Zero(rec, kRecordSize);
    StoreLe32(rec + 0, kFileRecordMagic);
    StoreLe16(rec + 0x16, u16(0x0003));
    constexpr u16 kFirstAttr = 0x38;
    StoreLe16(rec + 0x14, kFirstAttr);

    const u32 attr = kFirstAttr;
    const u32 value = attr + 0x18;
    const u32 hdr = value + 0x10;
    const u32 entries_off = 0x10;

    u32 cursor = hdr + entries_off;
    PutIndexEntry(rec, &cursor, kDeepFileRecordNum, kDeepFileName, kDeepFileNameUnits, /*is_dir=*/false);

    const u32 last = cursor;
    StoreLe16(rec + last + 0x08, 0x10);
    StoreLe16(rec + last + 0x0C, 0x02);
    const u32 list_end = last + 0x10;

    StoreLe32(rec + hdr + 0x00, entries_off);
    StoreLe32(rec + hdr + 0x04, list_end - hdr);
    StoreLe32(rec + hdr + 0x08, list_end - hdr);
    rec[hdr + 0x0C] = 0;

    StoreLe32(rec + value + 0x00, kAttrTypeFileName);
    StoreLe32(rec + value + 0x04, 0x00000001);
    StoreLe32(rec + value + 0x08, kBytesPerCluster);
    rec[value + 0x0C] = 1;

    const u32 val_len = list_end - value;
    const u32 attr_len_aligned = ((0x18 + val_len) + 7u) & ~7u;
    StoreLe32(rec + attr + 0x00, kAttrTypeIndexRoot);
    StoreLe32(rec + attr + 0x04, attr_len_aligned);
    rec[attr + 0x08] = 0;
    rec[attr + 0x09] = 0;
    StoreLe32(rec + attr + 0x10, val_len);
    StoreLe16(rec + attr + 0x14, 0x18);

    StoreLe32(rec + attr + attr_len_aligned, kAttrTypeEnd);
    return PutRecord(handle, kSubDirRecordNum, rec);
}

u8 FormatBigName(u32 n, char* out)
{
    out[0] = 'f';
    out[1] = 'i';
    out[2] = 'l';
    out[3] = 'e';
    out[4] = char('0' + (n / 100) % 10);
    out[5] = char('0' + (n / 10) % 10);
    out[6] = char('0' + n % 10);
    out[7] = '.';
    out[8] = 't';
    out[9] = 'x';
    out[10] = 't';
    out[11] = '\0';
    return 11;
}

bool PutBigDirRecord(u32 handle)
{
    u8* rec = g_st_rec;
    Zero(rec, kRecordSize);
    StoreLe32(rec + 0, kFileRecordMagic);
    StoreLe16(rec + 0x16, u16(0x0003));
    constexpr u16 kFirstAttr = 0x38;
    StoreLe16(rec + 0x14, kFirstAttr);

    // ---- $INDEX_ROOT (0x90), resident, named "$I30".
    const u32 ir = kFirstAttr;
    const u32 ir_value = ir + 0x20;
    const u32 ir_hdr = ir_value + 0x10;
    const u32 ir_entry = ir_hdr + 0x10;
    StoreLe16(rec + ir_entry + 0x08, 0x18);
    StoreLe16(rec + ir_entry + 0x0C, 0x03); // last | sub-node
    StoreLe64(rec + ir_entry + 0x10, 0);
    const u32 ir_list_end = ir_entry + 0x18;
    StoreLe32(rec + ir_hdr + 0x00, 0x10);
    StoreLe32(rec + ir_hdr + 0x04, ir_list_end - ir_hdr);
    StoreLe32(rec + ir_hdr + 0x08, ir_list_end - ir_hdr);
    rec[ir_hdr + 0x0C] = 1; // large index
    StoreLe32(rec + ir_value + 0x00, kAttrTypeFileName);
    StoreLe32(rec + ir_value + 0x04, 0x00000001);
    StoreLe32(rec + ir_value + 0x08, kIndexBlockSize);
    rec[ir_value + 0x0C] = u8(kIndexBlockSize / kBytesPerCluster);

    const u32 ir_val_len = ir_list_end - ir_value;
    const u32 ir_len = ((0x20 + ir_val_len) + 7u) & ~7u;
    StoreLe32(rec + ir + 0x00, kAttrTypeIndexRoot);
    StoreLe32(rec + ir + 0x04, ir_len);
    rec[ir + 0x08] = 0;
    rec[ir + 0x09] = 4;
    StoreLe16(rec + ir + 0x0A, 0x18);
    StoreLe32(rec + ir + 0x10, ir_val_len);
    StoreLe16(rec + ir + 0x14, 0x20);
    PutUtf16Name(rec + ir + 0x18, "$I30", 4);

    // ---- $INDEX_ALLOCATION (0xA0), non-resident, named "$I30".
    const u32 ia = ir + ir_len;
    constexpr u32 kStreamBytes = kIndxBlockCount * kIndexBlockSize;
    constexpr u32 kRunClusters = (kIndxBlocksPerRun * kIndexBlockSize) / kBytesPerCluster;
    StoreLe64(rec + ia + 0x10, 0);
    StoreLe64(rec + ia + 0x18, u64(2 * kRunClusters) - 1);
    StoreLe16(rec + ia + 0x20, 0x48);
    StoreLe64(rec + ia + 0x28, kStreamBytes);
    StoreLe64(rec + ia + 0x30, kStreamBytes);
    StoreLe64(rec + ia + 0x38, kStreamBytes);
    PutUtf16Name(rec + ia + 0x40, "$I30", 4);
    u32 mp = ia + 0x48;
    rec[mp++] = 0x11;
    rec[mp++] = u8(kRunClusters);
    rec[mp++] = u8(kIndxRun1Lcn);
    rec[mp++] = 0x11;
    rec[mp++] = u8(kRunClusters);
    rec[mp++] = u8(kIndxRun2Lcn - kIndxRun1Lcn);
    rec[mp++] = 0x00;
    const u32 ia_len = ((mp - ia) + 7u) & ~7u;
    StoreLe32(rec + ia + 0x00, kAttrTypeIndexAlloc);
    StoreLe32(rec + ia + 0x04, ia_len);
    rec[ia + 0x08] = 1;
    rec[ia + 0x09] = 4;
    StoreLe16(rec + ia + 0x0A, 0x40);

    // ---- $BITMAP (0xB0), resident, named "$I30". Blocks 0..14 in use, 15 free.
    const u32 bm = ia + ia_len;
    const u32 bm_len = ((0x20 + 2) + 7u) & ~7u;
    StoreLe32(rec + bm + 0x00, kAttrTypeBitmap);
    StoreLe32(rec + bm + 0x04, bm_len);
    rec[bm + 0x08] = 0;
    rec[bm + 0x09] = 4;
    StoreLe16(rec + bm + 0x0A, 0x18);
    StoreLe32(rec + bm + 0x10, 2);
    StoreLe16(rec + bm + 0x14, 0x20);
    PutUtf16Name(rec + bm + 0x18, "$I30", 4);
    rec[bm + 0x20] = 0xFF;
    rec[bm + 0x21] = 0x7F;

    StoreLe32(rec + bm + bm_len, kAttrTypeEnd);
    return PutRecord(handle, kBigDirRecordNum, rec);
}

u64 IndxBlockLba(u32 b)
{
    if (b < kIndxBlocksPerRun)
        return kIndxRun1Lcn * kSectorsPerCluster + u64(b) * kIndexBlockSectors;
    return kIndxRun2Lcn * kSectorsPerCluster + u64(b - kIndxBlocksPerRun) * kIndexBlockSectors;
}

bool PutIndxBlock(u32 handle, u32 b, u32 first, u32 count, const char* override_name, bool add_nested_subdir)
{
    u8* blk = g_st_blk;
    Zero(blk, kIndexBlockSize);
    StoreLe32(blk + 0, kIndxRecordMagic);
    StoreLe64(blk + 0x10, u64(b) * (kIndexBlockSize / kBytesPerCluster));

    constexpr u32 kIhdr = 0x18;
    const u32 entries_start = 0x30;
    u32 cursor = entries_start;
    if (override_name != nullptr)
    {
        u8 units = 0;
        while (override_name[units] != '\0')
            ++units;
        PutIndexEntry(blk, &cursor, kBigFileRecordNum, override_name, units, /*is_dir=*/false);
    }
    else
    {
        for (u32 i = 0; i < count; ++i)
        {
            char name[12];
            const u8 units = FormatBigName(first + i, name);
            PutIndexEntry(blk, &cursor, kBigFileRecordNum, name, units, /*is_dir=*/false);
        }
        if (add_nested_subdir)
        {
            PutIndexEntry(blk, &cursor, kNestedDirRecordNum, kNestedDirName, kNestedDirNameUnits, /*is_dir=*/true);
        }
    }
    StoreLe16(blk + cursor + 0x08, 0x10);
    StoreLe16(blk + cursor + 0x0C, 0x02);
    const u32 list_end = cursor + 0x10;

    StoreLe32(blk + kIhdr + 0x00, entries_start - kIhdr);
    StoreLe32(blk + kIhdr + 0x04, list_end - kIhdr);
    StoreLe32(blk + kIhdr + 0x08, kIndexBlockSize - kIhdr);
    StoreLe32(blk + kIhdr + 0x0C, 0);

    StampUsa(blk, kIndexBlockSize, /*usa_off=*/0x28);
    return drivers::storage::BlockDeviceWrite(handle, IndxBlockLba(b), kIndexBlockSectors, blk) == 0;
}

bool PutBigDirIndexBlocks(u32 handle)
{
    for (u32 b = 0; b + 1 < kIndxBlockCount; ++b)
    {
        // Place "nested" subdirectory inside block 8 (first block of Run 2)
        // so "/big/nested/leaf.txt" traverses Run 2's INDX block to descend.
        const bool with_nested = (b == kIndxBlocksPerRun);
        if (!PutIndxBlock(handle, b, b * kIndxEntriesPerBlock, kIndxEntriesPerBlock, nullptr, with_nested))
            return false;
    }
    return PutIndxBlock(handle, kIndxBlockCount - 1, 0, 0, kGhostName, false);
}

// Build record 31 ("big/nested") with a real B-tree $INDEX_ROOT (separator
// key "zzz.txt" -> sub-node VCN 0) + non-resident $INDEX_ALLOCATION INDX
// block @ LCN 124..125 + resident $BITMAP, plus leaf file record 32.
bool PutNestedIndxDirAndLeaf(u32 handle)
{
    u8* rec = g_st_rec;
    Zero(rec, kRecordSize);
    StoreLe32(rec + 0, kFileRecordMagic);
    StoreLe16(rec + 0x16, u16(0x0003)); // in_use | is_directory
    constexpr u16 kFirstAttr = 0x38;
    StoreLe16(rec + 0x14, kFirstAttr);

    // ---- $INDEX_ROOT (0x90), resident, named "$I30" with separator key "zzz.txt".
    const u32 ir = kFirstAttr;
    const u32 ir_value = ir + 0x20;
    const u32 ir_hdr = ir_value + 0x10;
    u32 cursor = ir_hdr + 0x10;
    PutIndexEntry(rec, &cursor, kNestedLeafRecordNum, kNestedSepName, kNestedSepNameUnits, /*is_dir=*/false,
                  /*has_subnode=*/true, /*subnode_vcn=*/0);
    StoreLe16(rec + cursor + 0x08, 0x10);
    StoreLe16(rec + cursor + 0x0C, 0x02); // last entry (no sub-node)
    const u32 ir_list_end = cursor + 0x10;

    StoreLe32(rec + ir_hdr + 0x00, 0x10);
    StoreLe32(rec + ir_hdr + 0x04, ir_list_end - ir_hdr);
    StoreLe32(rec + ir_hdr + 0x08, ir_list_end - ir_hdr);
    rec[ir_hdr + 0x0C] = 1; // large index
    StoreLe32(rec + ir_value + 0x00, kAttrTypeFileName);
    StoreLe32(rec + ir_value + 0x04, 0x00000001);
    StoreLe32(rec + ir_value + 0x08, kIndexBlockSize);
    rec[ir_value + 0x0C] = u8(kIndexBlockSize / kBytesPerCluster);

    const u32 ir_val_len = ir_list_end - ir_value;
    const u32 ir_len = ((0x20 + ir_val_len) + 7u) & ~7u;
    StoreLe32(rec + ir + 0x00, kAttrTypeIndexRoot);
    StoreLe32(rec + ir + 0x04, ir_len);
    rec[ir + 0x08] = 0;
    rec[ir + 0x09] = 4;
    StoreLe16(rec + ir + 0x0A, 0x18);
    StoreLe32(rec + ir + 0x10, ir_val_len);
    StoreLe16(rec + ir + 0x14, 0x20);
    PutUtf16Name(rec + ir + 0x18, "$I30", 4);

    // ---- $INDEX_ALLOCATION (0xA0), non-resident, named "$I30": 2 clusters @ LCN 124.
    const u32 ia = ir + ir_len;
    StoreLe64(rec + ia + 0x10, 0);
    StoreLe64(rec + ia + 0x18, 1);
    StoreLe16(rec + ia + 0x20, 0x48);
    StoreLe64(rec + ia + 0x28, kIndexBlockSize);
    StoreLe64(rec + ia + 0x30, kIndexBlockSize);
    StoreLe64(rec + ia + 0x38, kIndexBlockSize);
    PutUtf16Name(rec + ia + 0x40, "$I30", 4);
    u32 mp = ia + 0x48;
    rec[mp++] = 0x11;
    rec[mp++] = u8(kIndexBlockSize / kBytesPerCluster); // 2 clusters
    rec[mp++] = u8(kNestedIndxLcn);                     // LCN 124 (< 128 -> positive i8)
    rec[mp++] = 0x00;
    const u32 ia_len = ((mp - ia) + 7u) & ~7u;
    StoreLe32(rec + ia + 0x00, kAttrTypeIndexAlloc);
    StoreLe32(rec + ia + 0x04, ia_len);
    rec[ia + 0x08] = 1;
    rec[ia + 0x09] = 4;
    StoreLe16(rec + ia + 0x0A, 0x40);

    // ---- $BITMAP (0xB0), resident, named "$I30": block 0 in use.
    const u32 bm = ia + ia_len;
    const u32 bm_len = ((0x20 + 1) + 7u) & ~7u;
    StoreLe32(rec + bm + 0x00, kAttrTypeBitmap);
    StoreLe32(rec + bm + 0x04, bm_len);
    rec[bm + 0x08] = 0;
    rec[bm + 0x09] = 4;
    StoreLe16(rec + bm + 0x0A, 0x18);
    StoreLe32(rec + bm + 0x10, 1);
    StoreLe16(rec + bm + 0x14, 0x20);
    PutUtf16Name(rec + bm + 0x18, "$I30", 4);
    rec[bm + 0x20] = 0x01;

    StoreLe32(rec + bm + bm_len, kAttrTypeEnd);
    if (!PutRecord(handle, kNestedDirRecordNum, rec))
        return false;

    // Lay down the INDX leaf block for "nested" at VCN 0 (LCN 124..125).
    u8* blk = g_st_blk;
    Zero(blk, kIndexBlockSize);
    StoreLe32(blk + 0, kIndxRecordMagic);
    StoreLe64(blk + 0x10, 0); // self-VCN = 0
    constexpr u32 kIhdr = 0x18;
    const u32 entries_start = 0x30;
    u32 bc = entries_start;
    PutIndexEntry(blk, &bc, kNestedLeafRecordNum, kNestedLeafName, kNestedLeafNameUnits, /*is_dir=*/false);
    StoreLe16(blk + bc + 0x08, 0x10);
    StoreLe16(blk + bc + 0x0C, 0x02);
    const u32 blist_end = bc + 0x10;
    StoreLe32(blk + kIhdr + 0x00, entries_start - kIhdr);
    StoreLe32(blk + kIhdr + 0x04, blist_end - kIhdr);
    StoreLe32(blk + kIhdr + 0x08, kIndexBlockSize - kIhdr);
    StoreLe32(blk + kIhdr + 0x0C, 0);
    StampUsa(blk, kIndexBlockSize, /*usa_off=*/0x28);
    if (drivers::storage::BlockDeviceWrite(handle, kNestedIndxLcn * kSectorsPerCluster, kIndexBlockSectors, blk) != 0)
        return false;

    return PutResidentDataRecord(handle, kNestedLeafRecordNum, kNestedLeafBody, kNestedLeafBodyLen);
}

// Build record 29 ("nonres.bin") with a 3-run non-resident unnamed $DATA
// attribute exercising BOTH positive and negative signed LCN deltas:
//   Run 1: 2 clusters @ LCN 114 (+114)
//   Run 2: 2 clusters @ LCN 108 (-6 signed delta -> 0xFA)
//   Run 3: 1 cluster  @ LCN 120 (+12 signed delta -> 0x0C)
bool PutNonResFileAndData(u32 handle)
{
    u8* rec = g_st_rec;
    Zero(rec, kRecordSize);
    StoreLe32(rec + 0, kFileRecordMagic);
    StoreLe16(rec + 0x16, u16(0x0001));
    constexpr u16 kFirstAttr = 0x38;
    StoreLe16(rec + 0x14, kFirstAttr);

    const u32 attr = kFirstAttr;
    constexpr u64 kTotalClusters = kNonResRun1Clusters + kNonResRun2Clusters + kNonResRun3Clusters;
    constexpr u64 kAllocBytes = kTotalClusters * kBytesPerCluster;
    StoreLe64(rec + attr + 0x10, 0);
    StoreLe64(rec + attr + 0x18, kTotalClusters - 1);
    StoreLe16(rec + attr + 0x20, 0x40);
    StoreLe64(rec + attr + 0x28, kAllocBytes);
    StoreLe64(rec + attr + 0x30, kNonResFileLen);
    StoreLe64(rec + attr + 0x38, kNonResFileLen);

    u32 mp = attr + 0x40;
    // Run 1: 2 clusters @ LCN 114 (delta +114).
    rec[mp++] = 0x11;
    rec[mp++] = u8(kNonResRun1Clusters);
    rec[mp++] = u8(kNonResRun1Lcn);
    // Run 2: 2 clusters @ LCN 108 (negative delta -6 from LCN 114).
    rec[mp++] = 0x11;
    rec[mp++] = u8(kNonResRun2Clusters);
    rec[mp++] = u8(i8(i64(kNonResRun2Lcn) - i64(kNonResRun1Lcn)));
    // Run 3: 1 cluster @ LCN 120 (positive delta +12 from LCN 108).
    rec[mp++] = 0x11;
    rec[mp++] = u8(kNonResRun3Clusters);
    rec[mp++] = u8(i8(i64(kNonResRun3Lcn) - i64(kNonResRun2Lcn)));
    rec[mp++] = 0x00;

    const u32 attr_len_aligned = ((mp - attr) + 7u) & ~7u;
    StoreLe32(rec + attr + 0x00, kAttrTypeData);
    StoreLe32(rec + attr + 0x04, attr_len_aligned);
    rec[attr + 0x08] = 1;
    rec[attr + 0x09] = 0;
    StoreLe32(rec + attr + attr_len_aligned, kAttrTypeEnd);

    if (!PutRecord(handle, kNonResFileRecordNum, rec))
        return false;

    const u64 cluster_lcns[5] = {
        kNonResRun1Lcn + 0, kNonResRun1Lcn + 1, kNonResRun2Lcn + 0, kNonResRun2Lcn + 1, kNonResRun3Lcn + 0,
    };
    u8* clus = g_st_clus;
    for (u32 c = 0; c < 5u; ++c)
    {
        Zero(clus, kBytesPerCluster);
        const u32 base_off = c * kBytesPerCluster;
        for (u32 b = 0; b < kBytesPerCluster; ++b)
        {
            const u32 off = base_off + b;
            if (off < kNonResFileLen)
                clus[b] = NonResPatternByte(off);
        }
        if (drivers::storage::BlockDeviceWrite(handle, cluster_lcns[c] * kSectorsPerCluster, kSectorsPerCluster,
                                               clus) != 0)
            return false;
    }
    return true;
}

// Build record 30 ("sparse.bin") with 4 mixed non-resident runs:
//   Run 1 (real):   1 cluster  @ LCN 122 (+122)
//   Run 2 (sparse): 2 clusters (header 0x01, lcn_bytes=0 -> zero-filled)
//   Run 3 (real):   1 cluster  @ LCN 116 (-6 from prev_lcn=122 across sparse!)
//   Run 4 (sparse): 1 cluster  (header 0x01, lcn_bytes=0 -> zero-filled)
bool PutSparseFileAndData(u32 handle)
{
    u8* rec = g_st_rec;
    Zero(rec, kRecordSize);
    StoreLe32(rec + 0, kFileRecordMagic);
    StoreLe16(rec + 0x16, u16(0x0001));
    constexpr u16 kFirstAttr = 0x38;
    StoreLe16(rec + 0x14, kFirstAttr);

    const u32 attr = kFirstAttr;
    constexpr u64 kTotalClusters =
        kSparseRun1Clusters + kSparseRun2Clusters + kSparseRun3Clusters + kSparseRun4Clusters;
    constexpr u64 kAllocBytes = kTotalClusters * kBytesPerCluster;
    StoreLe64(rec + attr + 0x10, 0);
    StoreLe64(rec + attr + 0x18, kTotalClusters - 1);
    StoreLe16(rec + attr + 0x20, 0x40);
    StoreLe64(rec + attr + 0x28, kAllocBytes);
    StoreLe64(rec + attr + 0x30, kSparseFileLen);
    StoreLe64(rec + attr + 0x38, kSparseFileLen);

    u32 mp = attr + 0x40;
    // Run 1: real, 1 cluster @ LCN 122.
    rec[mp++] = 0x11;
    rec[mp++] = u8(kSparseRun1Clusters);
    rec[mp++] = u8(kSparseRun1Lcn);
    // Run 2: sparse, 2 clusters (lcn_bytes = 0, len_bytes = 1 -> header 0x01).
    rec[mp++] = 0x01;
    rec[mp++] = u8(kSparseRun2Clusters);
    // Run 3: real, 1 cluster @ LCN 116 (delta -6 from Run 1's LCN 122).
    rec[mp++] = 0x11;
    rec[mp++] = u8(kSparseRun3Clusters);
    rec[mp++] = u8(i8(i64(kSparseRun3Lcn) - i64(kSparseRun1Lcn)));
    // Run 4: sparse, 1 cluster.
    rec[mp++] = 0x01;
    rec[mp++] = u8(kSparseRun4Clusters);
    // Terminator.
    rec[mp++] = 0x00;

    const u32 attr_len_aligned = ((mp - attr) + 7u) & ~7u;
    StoreLe32(rec + attr + 0x00, kAttrTypeData);
    StoreLe32(rec + attr + 0x04, attr_len_aligned);
    rec[attr + 0x08] = 1;
    rec[attr + 0x09] = 0;
    StoreLe32(rec + attr + attr_len_aligned, kAttrTypeEnd);

    if (!PutRecord(handle, kSparseFileRecordNum, rec))
        return false;

    // Populate the two real backing clusters (VCN 0 -> LCN 122; VCN 3 -> LCN 116).
    u8* clus = g_st_clus;
    for (u32 b = 0; b < kBytesPerCluster; ++b)
        clus[b] = SparsePatternByte(b);
    if (drivers::storage::BlockDeviceWrite(handle, kSparseRun1Lcn * kSectorsPerCluster, kSectorsPerCluster, clus) != 0)
        return false;

    const u32 run3_byte_off = u32((kSparseRun1Clusters + kSparseRun2Clusters) * kBytesPerCluster); // 1536
    for (u32 b = 0; b < kBytesPerCluster; ++b)
        clus[b] = SparsePatternByte(run3_byte_off + b);
    if (drivers::storage::BlockDeviceWrite(handle, kSparseRun3Lcn * kSectorsPerCluster, kSectorsPerCluster, clus) != 0)
        return false;

    return true;
}

bool BuildSyntheticVolume(u32 handle)
{
    return PutBootSector(handle) && PutRootRecord(handle) &&
           PutResidentDataRecord(handle, kFileRecordNum, kFileBody, kFileBodyLen) && PutSubDirRecord(handle) &&
           PutResidentDataRecord(handle, kDeepFileRecordNum, kDeepBody, kDeepBodyLen) && PutBigDirRecord(handle) &&
           PutResidentDataRecord(handle, kBigFileRecordNum, kBigBody, kBigBodyLen) && PutBigDirIndexBlocks(handle) &&
           PutNestedIndxDirAndLeaf(handle) && PutNonResFileAndData(handle) && PutSparseFileAndData(handle);
}

void Fail(const char* phase)
{
    using arch::SerialWrite;
    SerialWrite("[ntfs-selftest] FAIL (");
    SerialWrite(phase);
    SerialWrite(")\n");
    KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x47F5u);
}

bool VerifyNonResMultiRun(const Volume& v)
{
    DirEntry nrde{};
    if (!NtfsFindInRoot(v, kNonResFileName, &nrde) || nrde.is_directory || nrde.mft_reference != kNonResFileRecordNum)
    {
        Fail("nonres-find");
        return false;
    }
    if (!NtfsReadMftRecord(v, nrde.mft_reference, g_st_rec) || !NtfsResolveData(v, g_st_rec, &g_st_data) ||
        !g_st_data.valid || g_st_data.resident || g_st_data.size_bytes != kNonResFileLen ||
        g_st_data.initialized_size != kNonResFileLen || g_st_data.run_count != 3 ||
        g_st_data.runs[0].lcn != kNonResRun1Lcn || g_st_data.runs[0].clusters != kNonResRun1Clusters ||
        g_st_data.runs[1].lcn != kNonResRun2Lcn || g_st_data.runs[1].clusters != kNonResRun2Clusters ||
        g_st_data.runs[2].lcn != kNonResRun3Lcn || g_st_data.runs[2].clusters != kNonResRun3Clusters)
    {
        Fail("nonres-resolve-extents");
        return false;
    }
    // Cross-run read across negative-delta boundary Run 1 (LCN 114) -> Run 2 (LCN 108) @ byte 1024.
    u64 nread = 0;
    FillByte(g_st_readbuf, 64, 0xCC);
    if (!NtfsReadFile(v, g_st_rec, g_st_data, 1000, g_st_readbuf, 64, &nread) || nread != 64)
    {
        Fail("nonres-neg-delta-read");
        return false;
    }
    for (u32 i = 0; i < 64u; ++i)
    {
        if (g_st_readbuf[i] != NonResPatternByte(1000u + i))
        {
            Fail("nonres-neg-delta-content");
            return false;
        }
    }
    // Cross-run read across positive-delta boundary Run 2 (LCN 108) -> Run 3 (LCN 120) @ byte 2048.
    FillByte(g_st_readbuf, 64, 0xCC);
    if (!NtfsReadFile(v, g_st_rec, g_st_data, 2020, g_st_readbuf, 64, &nread) || nread != 64)
    {
        Fail("nonres-pos-delta-read");
        return false;
    }
    for (u32 i = 0; i < 64u; ++i)
    {
        if (g_st_readbuf[i] != NonResPatternByte(2020u + i))
        {
            Fail("nonres-pos-delta-content");
            return false;
        }
    }
    // Tail read clamped cleanly at logical EOF (2300 - 2250 = 50 bytes).
    FillByte(g_st_readbuf, 128, 0xCC);
    if (!NtfsReadFile(v, g_st_rec, g_st_data, 2250, g_st_readbuf, 128, &nread) || nread != 50)
    {
        Fail("nonres-eof-clamp");
        return false;
    }
    for (u32 i = 0; i < 50u; ++i)
    {
        if (g_st_readbuf[i] != NonResPatternByte(2250u + i))
        {
            Fail("nonres-eof-content");
            return false;
        }
    }
    // Past-EOF read must return 0 bytes without error.
    nread = 99;
    if (!NtfsReadFile(v, g_st_rec, g_st_data, kNonResFileLen, g_st_readbuf, 16, &nread) || nread != 0)
    {
        Fail("nonres-past-eof");
        return false;
    }
    g_st_vfsnode = VfsResolve(RamfsTrustedRoot(), "/mnt/ntfs-selftest/nonres.bin", 256);
    if (g_st_vfsnode.backend != VfsBackend::Ntfs || !VfsNodeIsFile(g_st_vfsnode) ||
        g_st_vfsnode.ntfs_mft_reference != kNonResFileRecordNum || VfsNodeSize(g_st_vfsnode) != kNonResFileLen)
    {
        Fail("nonres-vfs");
        return false;
    }
    return true;
}

bool VerifySparseMultiRun(const Volume& v)
{
    DirEntry spde{};
    if (!NtfsFindInRoot(v, kSparseFileName, &spde) || spde.is_directory || spde.mft_reference != kSparseFileRecordNum)
    {
        Fail("sparse-find");
        return false;
    }
    if (!NtfsReadMftRecord(v, spde.mft_reference, g_st_rec) || !NtfsResolveData(v, g_st_rec, &g_st_data) ||
        !g_st_data.valid || g_st_data.resident || g_st_data.size_bytes != kSparseFileLen ||
        g_st_data.initialized_size != kSparseFileLen || g_st_data.run_count != 4 ||
        g_st_data.runs[0].lcn != kSparseRun1Lcn || g_st_data.runs[0].clusters != kSparseRun1Clusters ||
        g_st_data.runs[1].lcn != kSparseLcn || g_st_data.runs[1].clusters != kSparseRun2Clusters ||
        g_st_data.runs[2].lcn != kSparseRun3Lcn || g_st_data.runs[2].clusters != kSparseRun3Clusters ||
        g_st_data.runs[3].lcn != kSparseLcn || g_st_data.runs[3].clusters != kSparseRun4Clusters)
    {
        Fail("sparse-resolve-extents");
        return false;
    }
    // Real Run 1 -> Sparse Run 2 boundary @ byte 512.
    u64 nread = 0;
    FillByte(g_st_readbuf, 64, 0xCC);
    if (!NtfsReadFile(v, g_st_rec, g_st_data, 480, g_st_readbuf, 64, &nread) || nread != 64)
    {
        Fail("sparse-real-to-zero-read");
        return false;
    }
    for (u32 i = 0; i < 32u; ++i)
    {
        if (g_st_readbuf[i] != SparsePatternByte(480u + i))
        {
            Fail("sparse-real1-content");
            return false;
        }
    }
    for (u32 i = 32u; i < 64u; ++i)
    {
        if (g_st_readbuf[i] != 0u)
        {
            Fail("sparse-run2-nonzero");
            return false;
        }
    }
    // Strictly inside Sparse Run 2 (must actively zero-fill over 0xCC).
    FillByte(g_st_readbuf, 128, 0xCC);
    if (!NtfsReadFile(v, g_st_rec, g_st_data, 700, g_st_readbuf, 128, &nread) || nread != 128)
    {
        Fail("sparse-mid-read");
        return false;
    }
    for (u32 i = 0; i < 128u; ++i)
    {
        if (g_st_readbuf[i] != 0u)
        {
            Fail("sparse-mid-nonzero");
            return false;
        }
    }
    // Sparse Run 2 -> Real Run 3 (LCN 116, negative delta -6 across sparse) @ byte 1536.
    FillByte(g_st_readbuf, 64, 0xCC);
    if (!NtfsReadFile(v, g_st_rec, g_st_data, 1504, g_st_readbuf, 64, &nread) || nread != 64)
    {
        Fail("sparse-zero-to-real-read");
        return false;
    }
    for (u32 i = 0; i < 32u; ++i)
    {
        if (g_st_readbuf[i] != 0u)
        {
            Fail("sparse-pre-real3-nonzero");
            return false;
        }
    }
    for (u32 i = 32u; i < 64u; ++i)
    {
        if (g_st_readbuf[i] != SparsePatternByte(1504u + i))
        {
            Fail("sparse-real3-content");
            return false;
        }
    }
    // Real Run 3 -> Sparse Run 4 -> EOF clamp @ 2400 (2400 - 2016 = 384 bytes).
    FillByte(g_st_readbuf, 512, 0xCC);
    if (!NtfsReadFile(v, g_st_rec, g_st_data, 2016, g_st_readbuf, 512, &nread) || nread != 384)
    {
        Fail("sparse-tail-read");
        return false;
    }
    for (u32 i = 0; i < 32u; ++i)
    {
        if (g_st_readbuf[i] != SparsePatternByte(2016u + i))
        {
            Fail("sparse-tail-real-content");
            return false;
        }
    }
    for (u32 i = 32u; i < 384u; ++i)
    {
        if (g_st_readbuf[i] != 0u)
        {
            Fail("sparse-tail-nonzero");
            return false;
        }
    }
    g_st_vfsnode = VfsResolve(RamfsTrustedRoot(), "/mnt/ntfs-selftest/sparse.bin", 256);
    if (g_st_vfsnode.backend != VfsBackend::Ntfs || !VfsNodeIsFile(g_st_vfsnode) ||
        g_st_vfsnode.ntfs_mft_reference != kSparseFileRecordNum || VfsNodeSize(g_st_vfsnode) != kSparseFileLen)
    {
        Fail("sparse-vfs");
        return false;
    }
    return true;
}

bool VerifyIndxMultiComponentDescent(const Volume& v)
{
    DirEntry nested{};
    if (!NtfsLookupPath(v, "/big/nested", &nested) || !nested.is_directory ||
        nested.mft_reference != kNestedDirRecordNum)
    {
        Fail("indx-descent-dir");
        return false;
    }
    DirEntry leaf{};
    if (!NtfsLookupPath(v, "/big/nested/leaf.txt", &leaf) || leaf.is_directory ||
        leaf.mft_reference != kNestedLeafRecordNum)
    {
        Fail("indx-descent-leaf");
        return false;
    }
    DirEntry absent{};
    if (NtfsLookupPath(v, "/big/nested/absent.txt", &absent))
    {
        Fail("indx-descent-absent");
        return false;
    }
    g_st_vfsnode = VfsResolve(RamfsTrustedRoot(), "/mnt/ntfs-selftest/big/nested/leaf.txt", 256);
    if (g_st_vfsnode.backend != VfsBackend::Ntfs || !VfsNodeIsFile(g_st_vfsnode) ||
        g_st_vfsnode.ntfs_mft_reference != kNestedLeafRecordNum || VfsNodeSize(g_st_vfsnode) != kNestedLeafBodyLen)
    {
        Fail("indx-descent-vfs");
        return false;
    }
    u64 nread = 0;
    if (!NtfsReadMftRecord(v, g_st_vfsnode.ntfs_mft_reference, g_st_rec) || !NtfsResolveData(v, g_st_rec, &g_st_data) ||
        !g_st_data.valid || !NtfsReadFile(v, g_st_rec, g_st_data, 0, g_st_readbuf, 64, &nread) ||
        nread != kNestedLeafBodyLen)
    {
        Fail("indx-descent-read");
        return false;
    }
    for (u32 i = 0; i < kNestedLeafBodyLen; ++i)
    {
        if (g_st_readbuf[i] != u8(kNestedLeafBody[i]))
        {
            Fail("indx-descent-content");
            return false;
        }
    }
    return true;
}

bool VerifyOwnedWritableVolume()
{
    auto rw_res = NtfsCreateOwnedVolumeInRam("ntfs-rw-selftest", 1024, 512, 1, 1024, 1024);
    if (!rw_res)
    {
        Fail("rw-create-vol");
        return false;
    }
    const u32 rw_handle = rw_res.value();
    Volume* rw = NtfsVolumeByHandleMutable(rw_handle);
    if (rw == nullptr || !NtfsVolumeIsDuetOsOwned(rw) || !NtfsVolumeIsWritable(rw))
    {
        Fail("rw-ownership");
        return false;
    }
    if (VfsMount("/mnt/ntfs-rw-selftest", FsType::Ntfs, rw_handle) == kInvalidMountId)
    {
        Fail("rw-vfs-mount");
        return false;
    }

    u64 sub_ref = 0;
    u64 file_ref = 0;
    if (!NtfsCreateFile(*rw, "/sub", true, &sub_ref) || !NtfsCreateFile(*rw, "/sub/notes.txt", false, &file_ref))
    {
        Fail("rw-create");
        return false;
    }

    static constexpr char kInitMsg[] = "DuetOS NTFS write path!";
    u64 written = 0;
    if (!NtfsWriteFile(*rw, file_ref, 0, kInitMsg, sizeof(kInitMsg) - 1, &written) || written != sizeof(kInitMsg) - 1)
    {
        Fail("rw-write-res");
        return false;
    }
    g_st_vfsnode = VfsResolve(RamfsTrustedRoot(), "/mnt/ntfs-rw-selftest/sub/notes.txt", 256);
    if (g_st_vfsnode.backend != VfsBackend::Ntfs || VfsNodeSize(g_st_vfsnode) != sizeof(kInitMsg) - 1)
    {
        Fail("rw-vfs-res");
        return false;
    }

    u8 chunk_pat[128];
    for (u32 i = 0; i < sizeof(chunk_pat); ++i)
        chunk_pat[i] = u8(0x40u + (i & 0x3Fu));
    for (u64 off = 0; off < 1536; off += sizeof(chunk_pat))
    {
        if (!NtfsWriteFile(*rw, file_ref, off, chunk_pat, sizeof(chunk_pat), &written) || written != sizeof(chunk_pat))
        {
            Fail("rw-write-nonres");
            return false;
        }
    }
    if (!NtfsWriteFile(*rw, file_ref, 2200, kInitMsg, sizeof(kInitMsg) - 1, &written) ||
        written != sizeof(kInitMsg) - 1)
    {
        Fail("rw-write-gap");
        return false;
    }

    const u64 expected_gap_size = 2200 + (sizeof(kInitMsg) - 1);
    g_st_vfsnode = VfsResolve(RamfsTrustedRoot(), "/mnt/ntfs-rw-selftest/sub/notes.txt", 256);
    if (g_st_vfsnode.backend != VfsBackend::Ntfs || VfsNodeSize(g_st_vfsnode) != expected_gap_size)
    {
        Fail("rw-vfs-nonres");
        return false;
    }
    if (!NtfsReadMftRecord(*rw, file_ref, g_st_rec) || !NtfsResolveData(*rw, g_st_rec, &g_st_data) ||
        g_st_data.resident || g_st_data.size_bytes != expected_gap_size)
    {
        Fail("rw-resolve-nonres");
        return false;
    }
    u64 chk_read = 0;
    if (!NtfsReadFile(*rw, g_st_rec, g_st_data, 1600, g_st_readbuf, 64, &chk_read) || chk_read != 64)
    {
        Fail("rw-read-gap");
        return false;
    }
    for (u32 i = 0; i < 64; ++i)
    {
        if (g_st_readbuf[i] != 0)
        {
            Fail("rw-gap-nonzero");
            return false;
        }
    }
    if (!NtfsReadFile(*rw, g_st_rec, g_st_data, 2200, g_st_readbuf, sizeof(kInitMsg) - 1, &chk_read) ||
        chk_read != sizeof(kInitMsg) - 1)
    {
        Fail("rw-read-tail");
        return false;
    }
    for (u32 i = 0; i < sizeof(kInitMsg) - 1; ++i)
    {
        if (g_st_readbuf[i] != u8(kInitMsg[i]))
        {
            Fail("rw-tail-content");
            return false;
        }
    }

    if (!NtfsTruncateFile(*rw, file_ref, 3000) || !NtfsTruncateFile(*rw, file_ref, 12))
    {
        Fail("rw-truncate");
        return false;
    }
    if (!NtfsReadMftRecord(*rw, file_ref, g_st_rec) || !NtfsResolveData(*rw, g_st_rec, &g_st_data) ||
        !g_st_data.resident || g_st_data.size_bytes != 12)
    {
        Fail("rw-demote");
        return false;
    }
    if (!NtfsRename(*rw, "/sub/notes.txt", "/moved.bin"))
    {
        Fail("rw-rename");
        return false;
    }
    DirEntry miss_de{};
    DirEntry moved_de{};
    if (NtfsLookupPath(*rw, "/sub/notes.txt", &miss_de) || !NtfsLookupPath(*rw, "/moved.bin", &moved_de) ||
        moved_de.mft_reference != file_ref)
    {
        Fail("rw-rename-verify");
        return false;
    }
    if (!NtfsDeleteFile(*rw, "/sub") || !NtfsDeleteFile(*rw, "/moved.bin"))
    {
        Fail("rw-delete");
        return false;
    }

    if (!NtfsCreateFile(*rw, "/bigrw", true, nullptr))
    {
        Fail("rw-bigdir-create");
        return false;
    }
    for (u32 i = 0; i < 14; ++i)
    {
        char fpath[32] = "/bigrw/f00.txt";
        fpath[8] = char('0' + (i / 10));
        fpath[9] = char('0' + (i % 10));
        if (!NtfsCreateFile(*rw, fpath, false, nullptr))
        {
            Fail("rw-bigdir-file");
            return false;
        }
    }
    u32 spill_count = 0;
    DirEntry spill_dir{};
    if (!NtfsLookupPath(*rw, "/bigrw", &spill_dir) ||
        !NtfsEnumerateDir(*rw, spill_dir.mft_reference, g_st_entries, 16, &spill_count) || spill_count != 14)
    {
        Fail("rw-bigdir-enum");
        return false;
    }
    for (u32 i = 0; i < 14; ++i)
    {
        char fpath[32] = "/bigrw/f00.txt";
        fpath[8] = char('0' + (i / 10));
        fpath[9] = char('0' + (i % 10));
        if (!NtfsDeleteFile(*rw, fpath))
        {
            Fail("rw-bigdir-rm-file");
            return false;
        }
    }
    if (!NtfsDeleteFile(*rw, "/bigrw"))
    {
        Fail("rw-bigdir-rm-dir");
        return false;
    }
    return true;
}

} // namespace

void NtfsSelfTest()
{
    KLOG_TRACE_SCOPE("fs/ntfs", "NtfsSelfTest");
    using arch::SerialWrite;

    const u32 handle = drivers::storage::RamBlockDeviceCreate("ramntfs", kSectorSize, kTotalSectors);
    if (handle == drivers::storage::kBlockHandleInvalid)
    {
        Fail("ramdisk-create");
        return;
    }
    if (!BuildSyntheticVolume(handle))
    {
        Fail("build-volume");
        return;
    }

    // ---- Phase 1: probe parses the boot sector + walks system records.
    auto probed = NtfsProbe(handle);
    if (!probed)
    {
        Fail("probe");
        return;
    }
    const Volume* v = NtfsVolumeByIndex(probed.value());
    if (v == nullptr || v->mft_record_size != kRecordSize || v->bytes_per_sector != kSectorSize)
    {
        Fail("geometry");
        return;
    }

    // ---- Phase 2: read the root MFT record directly (exercises USA fixup).
    if (!NtfsReadMftRecord(*v, kRootRecordNum, g_st_rec))
    {
        Fail("read-root-record");
        return;
    }

    // ---- Phase 3: enumerate the root dir; the $I30 index has our files.
    u32 count = 0;
    if (!NtfsEnumerateRoot(*v, g_st_entries, kMaxDirEntries, &count) || count < 5)
    {
        Fail("enumerate-root");
        return;
    }
    DirEntry found{};
    if (!NtfsFindInRoot(*v, kFileName, &found))
    {
        Fail("find-in-root");
        return;
    }
    if (found.mft_reference != kFileRecordNum)
    {
        Fail("dirent-reference");
        return;
    }

    // ---- Phase 4: read the file's MFT record, resolve resident $DATA.
    if (!NtfsReadMftRecord(*v, found.mft_reference, g_st_rec))
    {
        Fail("read-file-record");
        return;
    }
    if (!NtfsResolveData(*v, g_st_rec, &g_st_data) || !g_st_data.valid || !g_st_data.resident)
    {
        Fail("resolve-data");
        return;
    }
    if (g_st_data.size_bytes != kFileBodyLen)
    {
        Fail("data-size");
        return;
    }

    // ---- Phase 5: read the body back and compare.
    u64 nread = 0;
    if (!NtfsReadFile(*v, g_st_rec, g_st_data, 0, g_st_readbuf, 64, &nread) || nread != kFileBodyLen)
    {
        Fail("read-file");
        return;
    }
    for (u32 i = 0; i < kFileBodyLen; ++i)
    {
        if (g_st_readbuf[i] != u8(kFileBody[i]))
        {
            Fail("content");
            return;
        }
    }

    // ---- Phase 6: a mid-file read (offset 6, len 5) returns "from ".
    u64 nread2 = 0;
    if (!NtfsReadFile(*v, g_st_rec, g_st_data, 6, g_st_readbuf, 5, &nread2) || nread2 != 5)
    {
        Fail("partial-read");
        return;
    }
    const char* expect = "from ";
    for (u32 i = 0; i < 5; ++i)
    {
        if (g_st_readbuf[i] != u8(expect[i]))
        {
            Fail("partial-content");
            return;
        }
    }

    // ---- Phase 7: VFS integration.
    const MountId mid = VfsMount("/mnt/ntfs-selftest", FsType::Ntfs, handle);
    if (mid == kInvalidMountId)
    {
        Fail("vfs-mount");
        return;
    }
    g_st_vfsnode = VfsResolve(RamfsTrustedRoot(), "/mnt/ntfs-selftest/hello.txt", 256);
    if (g_st_vfsnode.backend != VfsBackend::Ntfs || !VfsNodeIsFile(g_st_vfsnode) || VfsNodeIsDir(g_st_vfsnode))
    {
        Fail("vfs-resolve");
        return;
    }
    if (VfsNodeSize(g_st_vfsnode) != kFileBodyLen || g_st_vfsnode.ntfs_mft_reference != kFileRecordNum)
    {
        Fail("vfs-node-fields");
        return;
    }
    const Volume* vvol = NtfsVolumeByHandle(g_st_vfsnode.ntfs_block_handle);
    u64 vread = 0;
    if (vvol == nullptr || !NtfsReadMftRecord(*vvol, g_st_vfsnode.ntfs_mft_reference, g_st_rec) ||
        !NtfsResolveData(*vvol, g_st_rec, &g_st_data) || !g_st_data.valid ||
        !NtfsReadFile(*vvol, g_st_rec, g_st_data, 0, g_st_readbuf, 64, &vread) || vread != kFileBodyLen)
    {
        Fail("vfs-read");
        return;
    }
    for (u32 i = 0; i < kFileBodyLen; ++i)
    {
        if (g_st_readbuf[i] != u8(kFileBody[i]))
        {
            Fail("vfs-content");
            return;
        }
    }
    g_st_vfsnode = VfsResolve(RamfsTrustedRoot(), "/mnt/ntfs-selftest/_NOPE_.X", 256);
    if (VfsNodeIsValid(g_st_vfsnode) || g_st_vfsnode.backend != VfsBackend::Invalid)
    {
        Fail("vfs-miss");
        return;
    }

    // ---- Phase 8: multi-component resolve ("/sub/deep.txt").
    DirEntry sub{};
    if (!NtfsFindInDir(*v, kRootRecordNum, kSubDirName, &sub) || !sub.is_directory ||
        sub.mft_reference != kSubDirRecordNum)
    {
        Fail("find-sub");
        return;
    }
    DirEntry deep{};
    if (!NtfsFindInDir(*v, kSubDirRecordNum, kDeepFileName, &deep) || deep.mft_reference != kDeepFileRecordNum)
    {
        Fail("find-deep");
        return;
    }
    g_st_vfsnode = VfsResolve(RamfsTrustedRoot(), "/mnt/ntfs-selftest/sub", 256);
    if (g_st_vfsnode.backend != VfsBackend::Ntfs || !VfsNodeIsDir(g_st_vfsnode) || VfsNodeIsFile(g_st_vfsnode))
    {
        Fail("vfs-subdir");
        return;
    }
    g_st_vfsnode = VfsResolve(RamfsTrustedRoot(), "/mnt/ntfs-selftest/sub/deep.txt", 256);
    if (g_st_vfsnode.backend != VfsBackend::Ntfs || !VfsNodeIsFile(g_st_vfsnode) ||
        VfsNodeSize(g_st_vfsnode) != kDeepBodyLen || g_st_vfsnode.ntfs_mft_reference != kDeepFileRecordNum)
    {
        Fail("vfs-deep-resolve");
        return;
    }
    const Volume* dvol = NtfsVolumeByHandle(g_st_vfsnode.ntfs_block_handle);
    u64 dread = 0;
    if (dvol == nullptr || !NtfsReadMftRecord(*dvol, g_st_vfsnode.ntfs_mft_reference, g_st_rec) ||
        !NtfsResolveData(*dvol, g_st_rec, &g_st_data) || !g_st_data.valid ||
        !NtfsReadFile(*dvol, g_st_rec, g_st_data, 0, g_st_readbuf, 64, &dread) || dread != kDeepBodyLen)
    {
        Fail("vfs-deep-read");
        return;
    }
    for (u32 i = 0; i < kDeepBodyLen; ++i)
    {
        if (g_st_readbuf[i] != u8(kDeepBody[i]))
        {
            Fail("vfs-deep-content");
            return;
        }
    }

    // ---- Phase 9: large directory ($INDEX_ALLOCATION) + ghost block gating.
    DirEntry bigde{};
    if (!NtfsFindInDir(*v, kRootRecordNum, kBigDirName, &bigde) || !bigde.is_directory ||
        bigde.mft_reference != kBigDirRecordNum)
    {
        Fail("find-big");
        return;
    }
    u32 bigcount = 0;
    if (!NtfsEnumerateDir(*v, kBigDirRecordNum, g_st_entries, kMaxDirEntries, &bigcount) || bigcount != kMaxDirEntries)
    {
        Fail("enumerate-big");
        return;
    }
    char bigname[12];
    FormatBigName(0, bigname);
    DirEntry bigfile{};
    if (!NtfsFindInDir(*v, kBigDirRecordNum, bigname, &bigfile) || bigfile.mft_reference != kBigFileRecordNum)
    {
        Fail("find-big-first");
        return;
    }
    FormatBigName(kBigEntryCount - 1, bigname);
    if (!NtfsFindInDir(*v, kBigDirRecordNum, bigname, &bigfile) || bigfile.mft_reference != kBigFileRecordNum)
    {
        Fail("find-big-last");
        return;
    }
    DirEntry bigmiss{};
    if (NtfsFindInDir(*v, kBigDirRecordNum, kGhostName, &bigmiss))
    {
        Fail("big-ghost-found");
        return;
    }
    if (NtfsFindInDir(*v, kBigDirRecordNum, "nope.txt", &bigmiss))
    {
        Fail("big-nope-found");
        return;
    }
    g_st_vfsnode = VfsResolve(RamfsTrustedRoot(), "/mnt/ntfs-selftest/big", 256);
    if (g_st_vfsnode.backend != VfsBackend::Ntfs || !VfsNodeIsDir(g_st_vfsnode))
    {
        Fail("vfs-big-dir");
        return;
    }
    g_st_vfsnode = VfsResolve(RamfsTrustedRoot(), "/mnt/ntfs-selftest/big/file099.txt", 256);
    if (g_st_vfsnode.backend != VfsBackend::Ntfs || !VfsNodeIsFile(g_st_vfsnode) ||
        g_st_vfsnode.ntfs_mft_reference != kBigFileRecordNum || VfsNodeSize(g_st_vfsnode) != kBigBodyLen)
    {
        Fail("vfs-big-resolve");
        return;
    }
    const Volume* bvol = NtfsVolumeByHandle(g_st_vfsnode.ntfs_block_handle);
    u64 bread = 0;
    if (bvol == nullptr || !NtfsReadMftRecord(*bvol, g_st_vfsnode.ntfs_mft_reference, g_st_rec) ||
        !NtfsResolveData(*bvol, g_st_rec, &g_st_data) || !g_st_data.valid ||
        !NtfsReadFile(*bvol, g_st_rec, g_st_data, 0, g_st_readbuf, 64, &bread) || bread != kBigBodyLen)
    {
        Fail("vfs-big-read");
        return;
    }
    for (u32 i = 0; i < kBigBodyLen; ++i)
    {
        if (g_st_readbuf[i] != u8(kBigBody[i]))
        {
            Fail("vfs-big-content");
            return;
        }
    }

    // ---- Phase 9b: non-resident 3-run $DATA (+114, -6, +12 LCN deltas).
    if (!VerifyNonResMultiRun(*v))
        return;

    // ---- Phase 9c: non-resident sparse $DATA mixed with real runs + negative delta.
    if (!VerifySparseMultiRun(*v))
        return;

    // ---- Phase 9d: multi-component directory descent through $INDEX_ALLOCATION INDX blocks.
    if (!VerifyIndxMultiComponentDescent(*v))
        return;

    // ---- Phase 10: Foreign NTFS write refusal gate (read-only guarantee).
    Volume* foreign_mut = NtfsVolumeByHandleMutable(handle);
    if (foreign_mut == nullptr || NtfsVolumeIsDuetOsOwned(foreign_mut) || NtfsVolumeIsWritable(foreign_mut))
    {
        Fail("foreign-ownership-gate");
        return;
    }
    {
        u64 dummy_ref = 0;
        auto cr = NtfsCreateFile(*foreign_mut, "/forbid.txt", false, &dummy_ref);
        auto wr = NtfsWriteFile(*foreign_mut, kFileRecordNum, 0, "X", 1, &dummy_ref);
        auto tr = NtfsTruncateFile(*foreign_mut, kFileRecordNum, 0);
        auto dl = NtfsDeleteFile(*foreign_mut, "/hello.txt");
        auto rn = NtfsRename(*foreign_mut, "/hello.txt", "/moved.txt");
        if (cr || cr.error() != ::duetos::core::ErrorCode::PermissionDenied || wr ||
            wr.error() != ::duetos::core::ErrorCode::PermissionDenied || tr ||
            tr.error() != ::duetos::core::ErrorCode::PermissionDenied || dl ||
            dl.error() != ::duetos::core::ErrorCode::PermissionDenied || rn ||
            rn.error() != ::duetos::core::ErrorCode::PermissionDenied)
        {
            Fail("foreign-write-refusal");
            return;
        }
    }

    // ---- Phase 11: DuetOS-owned writable RAM NTFS volume end-to-end (T7-04).
    if (!VerifyOwnedWritableVolume())
        return;

    SerialWrite("[ntfs-selftest] PASS (foreign RO + non-resident +/- delta multi-run & sparse $DATA + "
                "multi-component INDX B-tree descent + refusal; DuetOS-owned RW: "
                "probe+create+write+promote+gap-zero+truncate/demote+rename+delete+$I30-INDX-spill+$LogFile+VFS "
                "verified)\n");
}

} // namespace duetos::fs::ntfs
