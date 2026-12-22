// DuetOS - exFAT volume fuzz harness (parser, reader and writer).
//
// An SD card or USB stick chooses every byte of the boot region, the FAT, the
// allocation bitmap, the up-case table and the directory sets. The image is
// mounted as the kernel would: ExfatProbe for a volume with the DuetOS
// serial, otherwise the foreign read-only mount. The harness then lists,
// looks up and reads, and runs the input's operation script
// (host_shim/fuzz_disk.h) through the write paths. Byte parsing lives in the
// `duetos_exfat` Rust crate, which is instrumented like the C++ side.
//
// The boot region carries a checksum over 11 sectors and every directory set
// one of its own; the mutator repairs both, or nothing behind them is reached.
// ExfatResetRegistry() empties the registry: it holds eight volumes, and a
// harness that never empties it stops testing after the eighth valid one.

#include "fs/exfat.h"
#include "fuzz_disk.h"
#include "fuzz_fixup.h"
#include "fuzz_input.h"

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace duetos::fuzz
{
const duetos::u8* g_fuzz_block_img = nullptr;
duetos::u64 g_fuzz_block_len = 0;
} // namespace duetos::fuzz

namespace
{
using namespace duetos::fs::exfat;
using duetos::i32;
using duetos::i64;
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;

constexpr u32 kList = 8;
constexpr u32 kMaxOps = 12;
constexpr size_t kSector = 512;
u8 g_buf[8192];

// Main Boot Checksum (exFAT spec 3.4) into sector 11, SetChecksum (6.3.3)
// into every File entry set found on a 32-byte boundary after it.
void FixChecksums(u8* p, size_t n)
{
    if (n < 12 * kSector || std::memcmp(p + 3, "EXFAT   ", 8) != 0)
        return;
    u32 sum = 0;
    for (size_t i = 0; i < 11 * kSector; ++i)
    {
        if (i != 106 && i != 107 && i != 112)
            sum = ((sum << 31) | (sum >> 1)) + p[i];
    }
    for (size_t i = 0; i < kSector; i += 4)
        fuzzfix::PutLe32(p + 11 * kSector + i, sum);
    for (size_t off = 12 * kSector; off + 96 <= n; off += 32)
    {
        const u32 slots = u32(p[off + 1]) + 1u;
        if (p[off] != 0x85 || slots > kMaxDirentSetSlots || off + slots * 32u > n)
            continue;
        const u16 set = ExfatComputeSetChecksum(p + off, slots);
        p[off + 2] = u8(set);
        p[off + 3] = u8(set >> 8);
    }
}

void ReadSide(const Volume* v)
{
    static DirEntry root[kList];
    const i32 n = ExfatListDir(v, "/", root, kList);
    FUZZ_ASSERT(n <= static_cast<i32>(kList));
    for (i32 i = 0; i < n; ++i)
    {
        DirEntry hit{};
        (void)ExfatFindByPath(v, root[i].name, &hit);
        if ((root[i].attributes & kAttrDirectory) != 0)
        {
            static DirEntry sub[kList];
            FUZZ_ASSERT(ExfatListDir(v, root[i].name, sub, kList) <= static_cast<i32>(kList));
            continue;
        }
        const i64 r = ExfatReadAt(v, &root[i], 0, g_buf, sizeof(g_buf));
        FUZZ_ASSERT(r <= static_cast<i64>(sizeof(g_buf)));
        FUZZ_ASSERT(ExfatReadAt(v, &root[i], root[i].size_bytes / 2u, g_buf, 700) <= 700);
    }
}

void RunScript(u32 slot, fuzzin::Cursor& ops)
{
    // The registry owns the Volume; the write API takes it mutable.
    Volume* v = const_cast<Volume*>(ExfatVolumeByIndex(slot));
    char path[fuzzdisk::kPathCap];
    for (u32 i = 0; i < kMaxOps && ops.n != 0; ++i)
    {
        const u8 op = ops.U8();
        fuzzdisk::PickPath(ops, v->root_entries, v->root_entry_count, path);
        const u64 len = ops.U16() % sizeof(g_buf);
        switch (op % 5u)
        {
        case 0:
            (void)ExfatCreateAtPath(v, path, g_buf, len);
            break;
        case 1:
            (void)ExfatAppendAtPath(v, path, g_buf, len);
            break;
        case 2:
            (void)ExfatTruncateAtPath(v, path, len * 3u);
            break;
        case 3:
            (void)ExfatMkdir(v, path);
            break;
        default:
        {
            DirEntry e{};
            if (ExfatFindByPath(v, path, &e))
                (void)ExfatWriteInPlace(v, &e, ops.U8(), g_buf, len % 1500u);
            break;
        }
        }
    }
}
} // namespace

extern "C" size_t LLVMFuzzerCustomMutator(uint8_t* data, size_t size, size_t max_size, unsigned int seed)
{
    const size_t n = LLVMFuzzerMutate(data, size, max_size);
    if ((seed & 15u) != 0)
        FixChecksums(data, n);
    return n;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 512 || size > (1u << 20))
        return 0;

    fuzzdisk::Disk disk(data, size);
    u32 slot = 0;
    bool mounted = false;
    const auto probed = ExfatProbe(0);
    if (probed)
    {
        slot = probed.value();
        mounted = true;
    }
    else
    {
        mounted = ExfatMountForeignReadOnly(0, &slot);
    }
    const Volume* v = mounted ? ExfatVolumeByIndex(slot) : nullptr;
    if (v != nullptr)
    {
        ReadSide(v);
        RunScript(slot, disk.Ops());
        ReadSide(v);
    }
    ExfatResetRegistry();
    return 0;
}
