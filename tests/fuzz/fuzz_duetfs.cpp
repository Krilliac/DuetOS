// DuetOS - DuetFS (native filesystem) fuzz harness.
//
// A DuetFS volume is mounted from whatever GPT partition carries its magic,
// so every byte of it can come from a foreign disk. The parser and the write
// side are the no_std `duetfs` crate; the kernel reaches it only through the
// C ABI in kernel/fs/duetfs/include/duetfs.h, and so does this harness.
//
// Every metadata block and every data block carries a CRC, and an image is at
// least 92 KiB of mostly zeros. Mutating raw images would stop at the first
// checksum, so an input is not an image but a script. Byte 0 picks a volume
// the crate formatted and filled itself; the records behind it damage chosen
// fields (with the checksums repaired, or not), call the C ABI, cut the power
// after N writes, or make the kernel heap run dry.
//
// Checked besides ASan, UBSan and Rust panics (a panic halts the kernel):
//   - block callbacks only ever see LBAs inside the device, no writes on a
//     read-only one, and the metadata lock is released by every call;
//   - counts and names handed back stay inside the caller's buffers;
//   - on a volume the script never damaged, fsck stays clean and a file reads
//     back what was written, and after a power cut no two owners share a block
//     and no block in use is marked free.

#include "fs/duetfs/include/duetfs.h"
#include "fuzz_fixup.h"
#include "fuzz_input.h"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <vector>

using namespace duetos;
using namespace duetos::fs::duetfs;

namespace
{

// Allocation budget: < 0 is unlimited; otherwise the call after it reaches 0
// fails, and so do all later ones until the script lifts it.
i64 g_alloc_budget = -1;
i32 g_lock_depth = 0;

constexpr u32 kSbBytes = 144;
constexpr u32 kSbCrcOff = 56;
constexpr u32 kJournalDescBytes = 88;
constexpr u32 kJournalOps = 7;
constexpr u32 kNodeTableBlocks = 4;
constexpr u32 kMaxOps = 40;

} // namespace

extern "C" void* duetos_rust_alloc(usize bytes)
{
    if (g_alloc_budget == 0)
        return nullptr;
    if (g_alloc_budget > 0)
        --g_alloc_budget;
    return std::malloc(bytes);
}
extern "C" void duetos_rust_free(void* p)
{
    std::free(p);
}
extern "C" u32 duetos_duetfs_meta_lock()
{
    FUZZ_ASSERT(g_lock_depth == 0);
    ++g_lock_depth;
    return 1;
}
extern "C" void duetos_duetfs_meta_unlock(u32 taken)
{
    FUZZ_ASSERT(taken == 1 && g_lock_depth == 1);
    --g_lock_depth;
}
extern "C" void rust_eh_personality() {}

namespace
{

// One prepared volume. `img` is an exact-size heap block, so an LBA or length
// error in a callback is an ASan report; `base` is its pristine copy and
// `touched` lists the blocks to copy back before the next input.
struct Volume
{
    u32 blocks = 0;
    std::unique_ptr<u8[]> img;
    std::unique_ptr<u8[]> base;
    std::vector<u8> dirty;
    std::vector<u32> touched;
    bool read_only = false;
    i64 write_budget = -1; // as g_alloc_budget; running out is a power cut
    bool power_lost = false;
    u8* Block(u32 lba) { return img.get() + usize(lba) * kBlockSize; }
    void Mark(u32 lba)
    {
        if (dirty[lba] == 0)
        {
            dirty[lba] = 1;
            touched.push_back(lba);
        }
    }
};

i32 ReadCb(void* cookie, u32 lba, u8* dst)
{
    auto* v = static_cast<Volume*>(cookie);
    FUZZ_ASSERT(lba < v->blocks);
    if (v->power_lost)
        return -1;
    std::memcpy(dst, v->Block(lba), kBlockSize);
    return 0;
}
i32 WriteCb(void* cookie, u32 lba, const u8* src)
{
    auto* v = static_cast<Volume*>(cookie);
    FUZZ_ASSERT(lba < v->blocks && !v->read_only);
    if (v->write_budget == 0)
        v->power_lost = true;
    if (v->power_lost)
        return -1;
    if (v->write_budget > 0)
        --v->write_budget;
    v->Mark(lba);
    std::memcpy(v->Block(lba), src, kBlockSize);
    return 0;
}
i32 FlushCb(void* cookie)
{
    return static_cast<Volume*>(cookie)->power_lost ? -1 : 0;
}

// FUZZ_ASSERT that says what was seen, for the promises a stack trace alone
// does not explain.
void Expect(bool ok, const char* what, u64 value)
{
    if (!ok)
    {
        std::fprintf(stderr, "fuzz_duetfs: %s (%llu)\n", what, static_cast<unsigned long long>(value));
        __builtin_trap();
    }
}

Device Dev(Volume& v)
{
    Device d{};
    d.cookie = &v;
    d.block_count = v.blocks;
    d.read_only = v.read_only ? 1u : 0u;
    d.read = ReadCb;
    d.write = WriteCb;
    d.flush = FlushCb;
    return d;
}

// Paths live in an exact-size block so a read past `len` is an ASan report.
struct Path
{
    std::unique_ptr<u8[]> p;
    usize len = 0;
};
Path MakePath(const char* s, usize n)
{
    Path out;
    out.len = n + 1;
    out.p.reset(new u8[out.len]);
    std::memcpy(out.p.get(), s, n);
    out.p[n] = 0;
    return out;
}
Path MakePath(const char* s)
{
    return MakePath(s, std::strlen(s));
}

constexpr const char* kPaths[16] = {
    "/",           "/etc",
    "/etc/motd",   "/data.bin",
    "/link",       "/etc/hard",
    "/loop",       "/new",
    "/new/deep",   "/etc/frag",
    "/many",       "/many/f3",
    "/link/x",     "/sixty-four-byte-name-0123456789-0123456789-0123456789-0123456789",
    "/etc//./new", "/etc/../x",
};

// Layout of the regions, as the header comment of format.rs gives it.
struct Regions
{
    u32 crc_blocks, node_lba, journal_lba, snap_lba, data_lba;
};
Regions RegionsOf(u32 blocks)
{
    Regions r{};
    r.crc_blocks = (blocks + 1023u) / 1024u;
    r.node_lba = 2 + r.crc_blocks;
    r.journal_lba = r.node_lba + kNodeTableBlocks;
    r.snap_lba = r.journal_lba + kJournalOps + 1;
    r.data_lba = r.snap_lba + 2 + r.crc_blocks + kNodeTableBlocks;
    return r;
}

void Must(u32 status)
{
    if (status != kStatusOk)
    {
        std::fprintf(stderr, "fuzz_duetfs: building a base volume failed: %u\n", status);
        std::abort();
    }
}

// Volume `which`: 0 blank, 1 small and filled, 2 the same with a snapshot,
// 3 fragmented beyond the inline extents, 4 larger than one CRC-table block.
void BuildBase(Volume& v, u32 which)
{
    static constexpr u32 kSizes[5] = {40, 64, 96, 200, 1100};
    v.blocks = kSizes[which];
    const usize bytes = usize(v.blocks) * kBlockSize;
    v.img.reset(new u8[bytes]());
    v.base.reset(new u8[bytes]);
    v.dirty.assign(v.blocks, 0);
    const Device d = Dev(v);
    Must(duetfs_mkfs(&d));
    if (which != 0)
    {
        u32 id = 0;
        usize n = 0;
        static u8 buf[3 * kBlockSize];
        for (usize i = 0; i < sizeof(buf); ++i)
            buf[i] = u8(i * 7 + (i >> 8));
        const auto create = [&](const char* s, u32 kind)
        {
            const Path p = MakePath(s);
            Must(duetfs_create_path(&d, p.p.get(), p.len, kind, &id));
        };
        const auto symlink = [&](const char* s, const char* target)
        {
            const Path p = MakePath(s);
            Must(duetfs_create_symlink(&d, p.p.get(), p.len, reinterpret_cast<const u8*>(target), std::strlen(target),
                                       &id));
        };
        create("/etc", kKindDir);
        create("/etc/motd", kKindFile);
        Must(duetfs_write_at(&d, id, 0, buf, 100, &n));
        create("/data.bin", kKindFile);
        Must(duetfs_write_at(&d, id, 0, buf, sizeof(buf), &n));
        symlink("/link", "/etc");
        symlink("/loop", "loop");
        const Path motd = MakePath("/etc/motd");
        const Path hard = MakePath("/etc/hard");
        Must(duetfs_link(&d, motd.p.get(), motd.len, hard.p.get(), hard.len));
        Must(duetfs_xattr_set(&d, motd.p.get(), motd.len, buf + 1, 9, buf, 40));
        create("/many", kKindDir);
        for (char c = '0'; c <= '9'; ++c)
        {
            char name[] = "/many/f?";
            name[7] = c;
            create(name, kKindFile);
        }
        if (which == 3)
        {
            // Two files grown in turns: neither can extend its last extent.
            u32 a = 0;
            u32 b = 0;
            create("/etc/frag", kKindFile);
            a = id;
            create("/other", kKindFile);
            b = id;
            for (u32 i = 0; i < 24; ++i)
            {
                Must(duetfs_write_at(&d, a, i * kBlockSize, buf, kBlockSize, &n));
                Must(duetfs_write_at(&d, b, i * kBlockSize, buf, kBlockSize, &n));
            }
        }
        if (which == 2)
        {
            Must(duetfs_snapshot_create(&d, 12345));
            Must(duetfs_write_at(&d, id, 0, buf, 5000, &n));
        }
    }
    std::memcpy(v.base.get(), v.img.get(), bytes);
    v.touched.clear();
    v.dirty.assign(v.blocks, 0);
}

Volume& Acquire(u32 which)
{
    static Volume volumes[5];
    Volume& v = volumes[which];
    if (!v.img)
        BuildBase(v, which);
    for (u32 lba : v.touched)
    {
        std::memcpy(v.Block(lba), v.base.get() + usize(lba) * kBlockSize, kBlockSize);
        v.dirty[lba] = 0;
    }
    v.touched.clear();
    v.read_only = false;
    v.write_budget = -1;
    v.power_lost = false;
    return v;
}

void FixSb(u8* sb)
{
    fuzzfix::PutLe32(sb + kSbCrcOff, 0);
    fuzzfix::PutLe32(sb + kSbCrcOff, fuzzfix::Crc32(sb, kSbBytes));
}

class Script
{
  public:
    Script(Volume& v, fuzzin::Cursor c, bool fix) : m_v(v), m_c(c), m_r(RegionsOf(v.blocks)), m_fix(fix) {}
    void Run()
    {
        for (u32 i = 0; i < kMaxOps && m_c.n != 0; ++i)
        {
            Step();
            FUZZ_ASSERT(g_lock_depth == 0);
        }
        g_alloc_budget = -1;
        m_v.write_budget = -1;
        m_v.power_lost = false;
        Fsck(false);
    }

  private:
    // What the script has done to the volume so far decides which promises
    // still hold.
    enum class State : u8
    {
        Sound,   // only complete calls
        Cut,     // a call lost its device or its memory half way
        Damaged, // bytes changed behind the filesystem's back
    };

    void Weaken(State s)
    {
        if (u8(s) > u8(m_state))
            m_state = s;
    }

    Path AnyPath()
    {
        const u8 sel = m_c.U8();
        if ((sel & 0xC0u) != 0xC0u)
            return MakePath(kPaths[sel & 15u]);
        const u8* raw = nullptr;
        const usize n = m_c.Take(sel & 0x3Fu, &raw);
        return MakePath(reinterpret_cast<const char*>(raw), n);
    }
    u32 AnyNode() { return m_c.U8() % 66u; }
    u32 AnyOffset()
    {
        const u8 sel = m_c.U8();
        const u32 v = m_c.U16();
        switch (sel & 7u)
        {
        case 0:
            return 0;
        case 1:
            return v * kBlockSize;
        case 2:
            return 0xFFFFFFFFu - v;
        case 3:
            return (v & 63u) * kBlockSize + (v >> 6);
        case 4:
            return kMaxHoleFillBytes + v;
        default:
            return v;
        }
    }
    u32 AnyWord()
    {
        const u8 sel = m_c.U8();
        switch (sel >> 5)
        {
        case 0:
            return sel & 31u;
        case 1:
            return m_r.data_lba + (sel & 31u);
        case 2:
            return m_v.blocks - 1u + (sel & 3u);
        case 3:
            return 0xFFFFFFFFu - (sel & 31u);
        case 4:
            return (sel & 31u) * 72u;
        case 5:
            return 1u << (sel & 31u);
        default:
            return u32(m_c.U16()) | (u32(m_c.U16()) << 16);
        }
    }

    // Change up to 4 bytes of the medium and bring the checksums that cover
    // the block up to date, so the parser behind them sees the change.
    void Damage()
    {
        const u8 where = m_c.U8();
        u32 lba = 0;
        u32 at = 0;
        switch (where & 7u)
        {
        case 0: // superblock
            at = m_c.U8() % kSbBytes;
            break;
        case 1:
            lba = 1;
            at = m_c.U16();
            break;
        case 2: // a field of a node record
        case 3:
            lba = m_r.node_lba + ((where >> 3) & 3u);
            at = (m_c.U8() & 15u) * kNodeSize + (m_c.U8() % 172u);
            break;
        case 4: // journal descriptor or payload
            lba = m_r.journal_lba + (((where & 0x80u) != 0) ? ((where >> 3) & 7u) : 0u);
            at = m_c.U8() % kJournalDescBytes;
            break;
        case 5: // snapshot slot
            lba = m_r.snap_lba + ((where >> 3) % (2u + m_r.crc_blocks + kNodeTableBlocks));
            at = m_c.U16();
            break;
        case 6: // directory, extent-list, symlink, xattr or file block
            lba = m_r.data_lba + (m_c.U8() % (m_v.blocks - m_r.data_lba));
            at = m_c.U8();
            break;
        default:
            lba = m_r.data_lba + (m_c.U8() % (m_v.blocks - m_r.data_lba));
            at = m_c.U16();
            break;
        }
        at %= kBlockSize - 3u;
        const u32 word = AnyWord();
        m_v.Mark(lba);
        u8* b = m_v.Block(lba);
        if ((where & 0x40u) != 0)
            b[at] = u8(word);
        else
            fuzzfix::PutLe32(b + at, word);
        Weaken(State::Damaged);
        if (m_fix)
            Fix(lba);
    }

    void Fix(u32 lba)
    {
        u8* b = m_v.Block(lba);
        if (lba >= m_r.journal_lba && lba < m_r.snap_lba)
        {
            u8* d = m_v.Block(m_r.journal_lba);
            m_v.Mark(m_r.journal_lba);
            const u32 ops = fuzzfix::Le32(d + 12);
            for (u32 i = 0; i < ops && i < kJournalOps; ++i)
                fuzzfix::PutLe32(d + 60 + i * 4, fuzzfix::Crc32(m_v.Block(m_r.journal_lba + 1 + i), kBlockSize));
            fuzzfix::PutLe32(d + 16, 0);
            fuzzfix::PutLe32(d + 16, fuzzfix::Crc32(d, kJournalDescBytes));
            return;
        }
        if (lba >= m_r.snap_lba && lba < m_r.data_lba)
        {
            u8* crc = m_v.Block(m_r.snap_lba + 2);
            m_v.Mark(m_r.snap_lba + 2);
            const u32 slot = lba - m_r.snap_lba;
            if (slot == 0)
                FixSb(b);
            if (slot < 2)
                fuzzfix::PutLe32(crc + slot * 4, fuzzfix::Crc32(b, kBlockSize));
            else if (slot >= 2 + m_r.crc_blocks)
                fuzzfix::PutLe32(crc + (m_r.node_lba + slot - 2 - m_r.crc_blocks) * 4, fuzzfix::Crc32(b, kBlockSize));
            return;
        }
        if (lba == 0)
            FixSb(b);
        m_v.Mark(2 + lba / 1024u);
        fuzzfix::PutLe32(m_v.Block(2 + lba / 1024u) + (lba % 1024u) * 4, fuzzfix::Crc32(b, kBlockSize));
    }

    void Fsck(bool repair)
    {
        const Device d = Dev(m_v);
        FsckReport r{};
        const State before = m_state;
        const u32 st = duetfs_fsck(&d, repair ? 1u : 0u, &r);
        if (Interrupted())
            return;
        if (before == State::Damaged || (repair && m_v.read_only))
            return;
        Expect(st == kStatusOk, "fsck failed on an undamaged volume", st);
        Expect(r.bad_extents == 0, "fsck: bad extents", r.bad_extents);
        Expect(r.missing_blocks == 0, "fsck: blocks in use are marked free", r.missing_blocks);
        if (before != State::Sound)
            return;
        Expect(r.leaked_blocks == 0, "fsck: leaked blocks", r.leaked_blocks);
        Expect(r.orphan_nodes == 0, "fsck: orphan nodes", r.orphan_nodes);
        Expect(r.block_crc_mismatch == 0, "fsck: block CRC mismatches", r.block_crc_mismatch);
        Expect(r.link_count_mismatch == 0, "fsck: link count mismatches", r.link_count_mismatch);
    }

    // Did the call just made run into the power cut or the empty heap?
    bool Interrupted()
    {
        const bool hit = m_v.power_lost || g_alloc_budget == 0;
        if (hit)
            Weaken(State::Cut);
        return hit;
    }

    void Write()
    {
        const Device d = Dev(m_v);
        const u32 node = AnyNode();
        const u8 mode = m_c.U8();
        const u32 off = AnyOffset();
        const usize len = (mode & 0x80u) != 0 ? usize(mode & 0x7Fu) * 256u : mode;
        std::unique_ptr<u8[]> src(new u8[len]);
        for (usize i = 0; i < len; ++i)
            src[i] = u8(i + mode + off);
        usize wrote = 0;
        const u8 kind = m_c.U8() % 3u;
        const u32 st = kind == 0   ? duetfs_write_at(&d, node, off, src.get(), len, &wrote)
                       : kind == 1 ? duetfs_write_at_no_hole(&d, node, off, src.get(), len, &wrote)
                                   : duetfs_write_in_place(&d, node, off, src.get(), len, &wrote);
        FUZZ_ASSERT(wrote <= len);
        if (Interrupted() || st != kStatusOk || wrote == 0 || m_state == State::Damaged)
            return;
        std::unique_ptr<u8[]> back(new u8[wrote]);
        usize got = 0;
        const u32 rst = duetfs_read_file(&d, node, off, back.get(), wrote, &got);
        if (Interrupted())
            return;
        Expect(rst == kStatusOk, "reading back a write failed", rst);
        Expect(got == wrote && std::memcmp(back.get(), src.get(), wrote) == 0,
               "a file does not read back what was written", got);
    }

    void ReadSide(u8 op)
    {
        const Device d = Dev(m_v);
        if (op < 3)
        {
            const Path p = AnyPath();
            LookupResult r{};
            const u32 st = (op & 1u) != 0 ? duetfs_lookup_follow(&d, p.p.get(), p.len, &r)
                                          : duetfs_lookup(&d, p.p.get(), p.len, &r);
            FUZZ_ASSERT(st == kStatusOk ? (r.kind >= kKindFile && r.kind <= kKindSymlink && r.mode <= kModePermMask)
                                        : r.kind == kKindMiss);
            return;
        }
        const u32 node = AnyNode();
        if (op == 3)
        {
            const usize cap = usize(m_c.U8()) * 40u;
            std::unique_ptr<u8[]> out(new u8[cap]);
            usize got = 0;
            (void)duetfs_read_file(&d, node, AnyOffset(), out.get(), cap, &got);
            FUZZ_ASSERT(got <= cap);
        }
        else if (op == 4)
        {
            const usize cap = m_c.U8() & 31u;
            std::unique_ptr<DirEntry[]> out(new DirEntry[cap]);
            usize got = 0;
            (void)duetfs_readdir(&d, node, m_c.U8(), out.get(), cap, &got);
            FUZZ_ASSERT(got <= cap);
            for (usize i = 0; i < got; ++i)
                FUZZ_ASSERT(out[i].name_len >= 1 && out[i].name_len <= kNameMax && out[i].kind >= kKindFile &&
                            out[i].kind <= kKindSymlink);
        }
        else if (op == 5)
        {
            const usize cap = m_c.U8();
            std::unique_ptr<u8[]> out(new u8[cap]);
            usize got = 0;
            (void)duetfs_readlink(&d, node, out.get(), cap, &got);
            FUZZ_ASSERT(got <= cap);
        }
        else
        {
            u32 v = 0;
            (void)duetfs_node_mode(&d, node, &v);
            (void)duetfs_node_link_count(&d, node, &v);
            (void)duetfs_node_size(&d, node, &v);
            (void)duetfs_probe(&d);
            (void)duetfs_snapshot_present(&d);
            (void)duetfs_journal_state(&d);
        }
    }

    void Names(u8 op)
    {
        const Device d = Dev(m_v);
        const Path a = AnyPath();
        u32 id = 0;
        switch (op)
        {
        case 0:
        case 1:
            (void)duetfs_create_path(&d, a.p.get(), a.len, op + 1u, &id);
            break;
        case 2:
            (void)duetfs_create_path_mode(&d, a.p.get(), a.len, 1u + (m_c.U8() & 1u), m_c.U16(), &id);
            break;
        case 3:
        case 4:
            (void)duetfs_unlink_path(&d, a.p.get(), a.len);
            break;
        case 5:
        {
            const Path t = AnyPath();
            (void)duetfs_create_symlink(&d, a.p.get(), a.len, t.p.get(), t.len - 1, &id);
            break;
        }
        case 6:
        {
            const Path t = AnyPath();
            (void)duetfs_link(&d, a.p.get(), a.len, t.p.get(), t.len);
            break;
        }
        case 7:
        case 8:
        {
            const Path t = AnyPath();
            (void)(op == 7 ? duetfs_rename(&d, a.p.get(), a.len, t.p.get(), t.len)
                           : duetfs_rename_noreplace(&d, a.p.get(), a.len, t.p.get(), t.len));
            break;
        }
        default:
            (void)duetfs_set_mode_path(&d, a.p.get(), a.len, m_c.U16());
            (void)duetfs_update_mode_path(&d, a.p.get(), a.len, m_c.U8(), m_c.U8());
            break;
        }
        (void)Interrupted();
    }

    void Xattr()
    {
        const Device d = Dev(m_v);
        const Path p = AnyPath();
        const u8 op = m_c.U8();
        const u8* raw = nullptr;
        const usize name_len = m_c.Take(op >> 3, &raw);
        std::unique_ptr<u8[]> name(new u8[name_len]);
        std::memcpy(name.get(), raw, name_len);
        const usize cap = usize(m_c.U8()) * 4u;
        std::unique_ptr<u8[]> buf(new u8[cap]());
        usize got = 0;
        switch (op & 3u)
        {
        case 0:
            (void)duetfs_xattr_set(&d, p.p.get(), p.len, name.get(), name_len, buf.get(), cap);
            break;
        case 1:
            (void)duetfs_xattr_get(&d, p.p.get(), p.len, name.get(), name_len, buf.get(), cap, &got);
            break;
        case 2:
            (void)duetfs_xattr_list(&d, p.p.get(), p.len, buf.get(), cap, &got);
            break;
        default:
            (void)duetfs_xattr_remove(&d, p.p.get(), p.len, name.get(), name_len);
            break;
        }
        (void)Interrupted();
    }

    void Volumes(u8 op)
    {
        const Device d = Dev(m_v);
        switch (op)
        {
        case 0:
            Fsck(false);
            break;
        case 1:
            Fsck(true);
            break;
        case 2:
            (void)duetfs_snapshot_create(&d, m_c.U8());
            (void)Interrupted();
            break;
        case 3:
            (void)duetfs_snapshot_restore(&d);
            (void)Interrupted();
            break;
        case 4:
            m_v.read_only = !m_v.read_only;
            break;
        case 5: // the machine loses power after N more writes
            m_v.write_budget = m_c.U8() & 63u;
            break;
        case 6: // the kernel heap refuses everything after N more allocations
            g_alloc_budget = m_c.U8();
            break;
        case 7: // reboot
        case 8:
            m_v.write_budget = -1;
            m_v.power_lost = false;
            g_alloc_budget = -1;
            break;
        default:
        {
            // A committed transaction the last boot did not get to apply.
            std::unique_ptr<u8[]> payload(new u8[kBlockSize]);
            const u32 from = m_c.U8() % m_v.blocks;
            const u32 to = m_c.U8() % m_v.blocks;
            std::memcpy(payload.get(), m_v.Block(from), kBlockSize);
            payload[m_c.U16() % kBlockSize] ^= m_c.U8();
            Weaken(State::Damaged);
            (void)((op & 1u) != 0 ? duetfs_journal_inject_for_test(&d, to, payload.get())
                                  : duetfs_journal_apply(&d, to, payload.get()));
            break;
        }
        }
    }

    void Step()
    {
        const u8 op = m_c.U8();
        const u8 arg = op >> 3;
        switch (op & 7u)
        {
        case 0:
        case 1:
            Damage();
            break;
        case 2:
            Write();
            break;
        case 3:
        case 4:
            ReadSide(arg % 7u);
            break;
        case 5:
            Names(arg % 10u);
            break;
        case 6:
            if ((arg & 1u) != 0)
            {
                const Device d = Dev(m_v);
                const u32 node = AnyNode();
                if ((arg & 2u) != 0)
                    (void)duetfs_truncate(&d, node, AnyOffset());
                else
                    (void)duetfs_set_mode(&d, node, m_c.U16());
                (void)Interrupted();
            }
            else
                Xattr();
            break;
        default:
            Volumes(arg % 11u);
            break;
        }
    }

    Volume& m_v;
    fuzzin::Cursor m_c;
    Regions m_r;
    bool m_fix;
    State m_state = State::Sound;
};

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 2 || size > 4096)
        return 0;
    g_alloc_budget = -1;
    Volume& v = Acquire((data[0] & 0x0Fu) % 5u);
    // One input in eight keeps the stale checksums, so the checks themselves
    // stay under test.
    Script(v, fuzzin::Cursor{data + 1, size - 1}, (data[0] >> 5) != 7u).Run();
    return 0;
}
