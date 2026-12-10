#include "arch/aarch64/hw/vfs.h"

#include "arch/aarch64/hw/spinlock.h"

/*
 * DuetOS - AArch64 minimal VFS (see vfs.h).
 */

namespace duetos::arch::aarch64::hw
{

struct OpenFile
{
    u32 refs; // 0: free pool slot
    FileKind kind;
    u32 flags; // open(2) flags
    u32 node;  // ramfs node index
    u64 off;
};

namespace
{

constexpr i64 kENoent = -2;
constexpr i64 kEBadf = -9;
constexpr i64 kEAcces = -13;
constexpr i64 kEInval = -22;
constexpr i64 kENfile = -23;
constexpr i64 kENospc = -28;

constexpr char kMotdName[] = "/etc/motd";
constexpr char kMotd[] = "Welcome to DuetOS on aarch64 (in-memory /etc/motd)\n";

struct Node
{
    bool used;
    bool read_only;
    char name[kVfsNameMax];
    u64 size;
    u8 data[kVfsMaxFileBytes];
};

IrqSpinLock g_lock;
bool g_seeded = false;
Node g_nodes[kVfsMaxNodes];
OpenFile g_open[kVfsMaxOpen];
u32 g_open_count = 0;

bool NameEq(const char* a, const char* b)
{
    u32 i = 0;
    for (; i < kVfsNameMax && a[i] != '\0' && a[i] == b[i]; ++i)
    {
    }
    return i < kVfsNameMax && a[i] == b[i];
}

// g_lock held.
void SeedLocked()
{
    if (g_seeded)
    {
        return;
    }
    g_seeded = true;
    Node& n = g_nodes[0];
    n.used = true;
    n.read_only = true;
    for (u32 i = 0; i < sizeof(kMotdName); ++i)
    {
        n.name[i] = kMotdName[i];
    }
    n.size = sizeof(kMotd) - 1;
    for (u64 i = 0; i < n.size; ++i)
    {
        n.data[i] = static_cast<u8>(kMotd[i]);
    }
}

// g_lock held. A free description slot with one reference, or nullptr.
OpenFile* AllocOpenLocked()
{
    for (auto& f : g_open)
    {
        if (f.refs == 0)
        {
            f = OpenFile{};
            f.refs = 1;
            __atomic_fetch_add(&g_open_count, 1u, __ATOMIC_RELAXED);
            return &f;
        }
    }
    return nullptr;
}

} // namespace

i64 VfsOpen(const char* path, u32 flags, OpenFile** out)
{
    const u32 acc = flags & kOpenAccMode;
    if (path == nullptr || path[0] != '/' || acc > kOpenRdWr ||
        (flags & ~(kOpenAccMode | kOpenCreat | kOpenTrunc | kOpenAppend)) != 0)
    {
        return kEInval;
    }
    u32 len = 0;
    while (len < kVfsNameMax && path[len] != '\0')
    {
        ++len;
    }
    if (len == kVfsNameMax)
    {
        return kEInval;
    }
    IrqSpinGuard guard(g_lock);
    SeedLocked();
    u32 idx = kVfsMaxNodes;
    u32 free_idx = kVfsMaxNodes;
    for (u32 i = 0; i < kVfsMaxNodes; ++i)
    {
        if (g_nodes[i].used && NameEq(g_nodes[i].name, path))
        {
            idx = i;
            break;
        }
        if (!g_nodes[i].used && free_idx == kVfsMaxNodes)
        {
            free_idx = i;
        }
    }
    if (idx == kVfsMaxNodes)
    {
        if ((flags & kOpenCreat) == 0)
        {
            return kENoent;
        }
        if (free_idx == kVfsMaxNodes)
        {
            return kENospc;
        }
        idx = free_idx;
        Node& n = g_nodes[idx];
        n.used = true;
        n.read_only = false;
        n.size = 0;
        for (u32 i = 0; i <= len; ++i)
        {
            n.name[i] = path[i];
        }
    }
    Node& n = g_nodes[idx];
    if (acc != kOpenRdOnly && n.read_only)
    {
        return kEAcces;
    }
    OpenFile* f = AllocOpenLocked();
    if (f == nullptr)
    {
        return kENfile;
    }
    if ((flags & kOpenTrunc) != 0 && acc != kOpenRdOnly)
    {
        n.size = 0;
    }
    f->kind = FileKind::kRamfs;
    f->flags = flags;
    f->node = idx;
    f->off = 0;
    *out = f;
    return 0;
}

OpenFile* VfsOpenConsole()
{
    IrqSpinGuard guard(g_lock);
    OpenFile* f = AllocOpenLocked();
    if (f != nullptr)
    {
        f->kind = FileKind::kConsole;
        f->flags = kOpenRdWr;
    }
    return f;
}

void VfsRef(OpenFile* f)
{
    IrqSpinGuard guard(g_lock);
    ++f->refs;
}

void VfsUnref(OpenFile* f)
{
    IrqSpinGuard guard(g_lock);
    if (f->refs != 0 && --f->refs == 0)
    {
        __atomic_fetch_sub(&g_open_count, 1u, __ATOMIC_RELAXED);
    }
}

FileKind VfsKind(const OpenFile* f)
{
    return f->kind; // immutable while referenced
}

bool VfsReadable(const OpenFile* f)
{
    return (f->flags & kOpenAccMode) != kOpenWrOnly;
}

bool VfsWritable(const OpenFile* f)
{
    return (f->flags & kOpenAccMode) != kOpenRdOnly;
}

i64 VfsRead(OpenFile* f, void* kbuf, u64 len)
{
    if (!VfsReadable(f))
    {
        return kEBadf;
    }
    if (f->kind == FileKind::kConsole)
    {
        return 0; // no console input in this tier
    }
    IrqSpinGuard guard(g_lock);
    const Node& n = g_nodes[f->node];
    const u64 off = f->off;
    const u64 avail = (off >= n.size) ? 0 : n.size - off;
    const u64 cnt = (avail < len) ? avail : len;
    auto* d = static_cast<u8*>(kbuf);
    for (u64 i = 0; i < cnt; ++i)
    {
        d[i] = n.data[off + i];
    }
    f->off = off + cnt;
    return static_cast<i64>(cnt);
}

i64 VfsWrite(OpenFile* f, const void* kbuf, u64 len)
{
    if (!VfsWritable(f) || f->kind != FileKind::kRamfs)
    {
        return kEBadf;
    }
    IrqSpinGuard guard(g_lock);
    Node& n = g_nodes[f->node];
    const u64 off = ((f->flags & kOpenAppend) != 0) ? n.size : f->off;
    if (off >= kVfsMaxFileBytes)
    {
        return (len == 0) ? 0 : kENospc;
    }
    const u64 room = kVfsMaxFileBytes - off;
    const u64 cnt = (room < len) ? room : len;
    const auto* s = static_cast<const u8*>(kbuf);
    for (u64 i = n.size; i < off; ++i)
    {
        n.data[i] = 0; // a hole left by an offset past the end reads as zeros
    }
    for (u64 i = 0; i < cnt; ++i)
    {
        n.data[off + i] = s[i];
    }
    if (off + cnt > n.size)
    {
        n.size = off + cnt;
    }
    f->off = off + cnt;
    return static_cast<i64>(cnt);
}

u32 VfsOpenCount()
{
    return __atomic_load_n(&g_open_count, __ATOMIC_RELAXED);
}

} // namespace duetos::arch::aarch64::hw
