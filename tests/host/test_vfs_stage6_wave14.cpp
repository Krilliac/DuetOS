// tests/host/test_vfs_stage6_wave14.cpp
//
// Hosted unit tests for Wave 14 Stage 6 per-process non-ramfs VfsNode
// namespace roots and global DuetFS root-pivot support.
//
// Directly exercises the freestanding primitives in `kernel/fs/vfs.h`
// (`VfsJoinSubtreePath`, `VfsPathIsRootOrDotOnly`, `VfsPathHasTraversal`,
// `VfsPathComponentsWithinMax`, `VfsCanonicalizePath`,
// `VfsIsEmbeddedFallbackPath`, `VfsNodeFromRamfs`) and verifies the complete
// Stage 6 contract across all 7 VFS backends (`Ramfs`, `RamVol`, `Fat32`,
// `DuetFs`, `Exfat`, `Ext4`, `Ntfs`):
//
//   1. Subtree path joining, normalization, length caps, and `..` rejection
//   2. `ProcessSetVfsRoot` validation (directory-only, fail-closed on invalid/file,
//      legacy `Process::root` sandbox downgrade) + `ProcessInheritRoot`
//   3. `VfsResolveFromNode` / `VfsResolveForProcess` across all 7 backends
//   4. Strict jail containment: `/` relative to subtree root, `..` clamped/rejected,
//      zero escape into global `/etc`, `/disk/0`, `/duetfs`, `/run`, or sibling mounts
//   5. Open / stat / readdir / create / mkdir / unlink / rename inside a non-ramfs
//      jail and fail-closed rejection outside
//   6. Global root pivot (`VfsPivotGlobalRoot`, `VfsHasGlobalRootOverride`,
//      `VfsResetGlobalRoot`) for DuetFS root-boot: strict mode, explicit
//      embedded-prefix fallback, preserved submounts, and sandbox non-interference

#include "fs/vfs.h"
#include "host_test_helper.h"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <map>
#include <string>
#include <vector>

namespace
{

using duetos::u32;
using duetos::u64;
using duetos::u8;
using duetos::fs::kVfsNameMax;
using duetos::fs::RamfsNode;
using duetos::fs::RamfsNodeType;
using duetos::fs::VfsBackend;
using duetos::fs::VfsBackendTarget;
using duetos::fs::VfsCanonicalizePath;
using duetos::fs::VfsIsEmbeddedFallbackPath;
using duetos::fs::VfsJoinSubtreePath;
using duetos::fs::VfsNode;
using duetos::fs::VfsNodeFromRamfs;
using duetos::fs::VfsPathComponentsWithinMax;
using duetos::fs::VfsPathHasTraversal;
using duetos::fs::VfsPathIsRootOrDotOnly;

void CopyStr(char* dst, size_t cap, const char* src)
{
    if (dst == nullptr || cap == 0)
    {
        return;
    }
    size_t i = 0;
    if (src != nullptr)
    {
        while (src[i] != '\0' && i + 1 < cap)
        {
            dst[i] = src[i];
            ++i;
        }
    }
    dst[i] = '\0';
}

// =========================================================================
// Synthetic multi-backend VFS model mirroring kernel/fs/{vfs,mount}.cpp
// and kernel/proc/process.cpp Stage 6 contracts.
// =========================================================================

struct MockEntry
{
    bool is_dir = false;
    u32 id = 0;
    std::string data;
    bool is_symlink = false;
};

struct MockVolume
{
    VfsBackend backend = VfsBackend::Invalid;
    u32 handle = 0;
    bool read_only = false;
    std::map<std::string, MockEntry> entries; // canonical volume-relative paths
};

struct MockMount
{
    std::string mount_point;
    VfsBackend backend = VfsBackend::Invalid;
    u32 handle = 0;
    bool read_only = false;
};

struct MockProcess
{
    const RamfsNode* root = nullptr;
    VfsNode root_node{};
    bool has_custom_vfs_root = false;
};

// Constinit ramfs fixtures (trusted + sandbox).
constexpr u8 kRamfsVersionBytes[] = "ramfs-version";
constexpr u8 kRamfsBinBytes[] = "ELF-EMBED";
constexpr u8 kRamfsOnlyBytes[] = "ramfs-only-secret";
constexpr u8 kSandboxWelcomeBytes[] = "welcome-sandbox";

constexpr RamfsNode kRamfsVersionFile{"version", RamfsNodeType::kFile, nullptr, kRamfsVersionBytes,
                                      sizeof(kRamfsVersionBytes) - 1};
constexpr RamfsNode kRamfsOnlyFile{"ramfs_only", RamfsNodeType::kFile, nullptr, kRamfsOnlyBytes,
                                   sizeof(kRamfsOnlyBytes) - 1};
constexpr const RamfsNode* kRamfsEtcChildren[] = {&kRamfsVersionFile, &kRamfsOnlyFile, nullptr};
constexpr RamfsNode kRamfsEtcDir{"etc", RamfsNodeType::kDir, kRamfsEtcChildren, nullptr, 0};

constexpr RamfsNode kRamfsBinHello{"hello", RamfsNodeType::kFile, nullptr, kRamfsBinBytes, sizeof(kRamfsBinBytes) - 1};
constexpr const RamfsNode* kRamfsBinChildren[] = {&kRamfsBinHello, nullptr};
constexpr RamfsNode kRamfsBinDir{"bin", RamfsNodeType::kDir, kRamfsBinChildren, nullptr, 0};

constexpr const RamfsNode* kTrustedChildren[] = {&kRamfsEtcDir, &kRamfsBinDir, nullptr};
constexpr RamfsNode kTrustedRoot{"", RamfsNodeType::kDir, kTrustedChildren, nullptr, 0};

constexpr RamfsNode kSandboxWelcome{"welcome.txt", RamfsNodeType::kFile, nullptr, kSandboxWelcomeBytes,
                                    sizeof(kSandboxWelcomeBytes) - 1};
constexpr const RamfsNode* kSandboxChildren[] = {&kSandboxWelcome, nullptr};
constexpr RamfsNode kSandboxRoot{"", RamfsNodeType::kDir, kSandboxChildren, nullptr, 0};

const RamfsNode* MockRamfsLookup(const RamfsNode* root, const char* path, u64 path_max)
{
    if (root == nullptr || path == nullptr || path_max == 0 || VfsPathHasTraversal(path, path_max))
    {
        return nullptr;
    }
    const RamfsNode* cur = root;
    u64 i = 0;
    while (i < path_max && path[i] != '\0')
    {
        while (i < path_max && path[i] == '/')
        {
            ++i;
        }
        if (i >= path_max || path[i] == '\0')
        {
            break;
        }
        u64 j = i;
        while (j < path_max && path[j] != '/' && path[j] != '\0')
        {
            ++j;
        }
        const u64 len = j - i;
        if (len > kVfsNameMax)
        {
            return nullptr;
        }
        if (len == 1 && path[i] == '.')
        {
            i = j;
            continue;
        }
        if (len == 2 && path[i] == '.' && path[i + 1] == '.')
        {
            return nullptr;
        }
        if (cur->type != RamfsNodeType::kDir || cur->children == nullptr)
        {
            return nullptr;
        }
        const RamfsNode* next = nullptr;
        for (u64 k = 0; cur->children[k] != nullptr; ++k)
        {
            const RamfsNode* c = cur->children[k];
            if (std::strlen(c->name) == len && std::memcmp(c->name, path + i, static_cast<size_t>(len)) == 0)
            {
                next = c;
                break;
            }
        }
        if (next == nullptr)
        {
            return nullptr;
        }
        cur = next;
        i = j;
    }
    return cur;
}

class Stage6Model
{
  public:
    std::vector<MockVolume> volumes;
    std::vector<MockMount> mounts;
    VfsNode global_root_override{};
    bool has_global_root_override = false;
    bool global_root_embedded_fallback = false;
    u32 next_id = 100;

    MockVolume* FindVolume(VfsBackend b, u32 handle)
    {
        for (auto& v : volumes)
        {
            if (v.backend == b && (b == VfsBackend::RamVol || v.handle == handle))
            {
                return &v;
            }
        }
        return nullptr;
    }

    const MockVolume* FindVolume(VfsBackend b, u32 handle) const
    {
        for (const auto& v : volumes)
        {
            if (v.backend == b && (b == VfsBackend::RamVol || v.handle == handle))
            {
                return &v;
            }
        }
        return nullptr;
    }

    bool NodeIsValid(const VfsNode& n) const { return n.backend != VfsBackend::Invalid; }

    bool NodeIsDir(const VfsNode& n) const
    {
        switch (n.backend)
        {
        case VfsBackend::Ramfs:
            return n.ramfs != nullptr && n.ramfs->type == RamfsNodeType::kDir;
        case VfsBackend::Fat32:
            return (n.fat32_entry.attributes & 0x10u) != 0;
        case VfsBackend::DuetFs:
            return n.duetfs_kind == 2u;
        case VfsBackend::RamVol:
        {
            const auto* vol = FindVolume(VfsBackend::RamVol, 0);
            if (vol == nullptr)
            {
                return false;
            }
            const auto it = vol->entries.find(n.ramvol_path);
            return it != vol->entries.end() && it->second.is_dir;
        }
        case VfsBackend::Ext4:
            return n.ext4_is_dir;
        case VfsBackend::Ntfs:
            return n.ntfs_is_dir;
        case VfsBackend::Exfat:
            return (n.exfat_entry.attributes & 0x10u) != 0;
        case VfsBackend::Invalid:
        default:
            return false;
        }
    }

    bool NodeIsFile(const VfsNode& n) const { return NodeIsValid(n) && !NodeIsDir(n); }

    u64 NodeSize(const VfsNode& n) const
    {
        switch (n.backend)
        {
        case VfsBackend::Ramfs:
            return (n.ramfs != nullptr && n.ramfs->type == RamfsNodeType::kFile) ? n.ramfs->file_size : 0;
        case VfsBackend::Fat32:
            return (n.fat32_entry.attributes & 0x10u) ? 0 : n.fat32_entry.size_bytes;
        case VfsBackend::DuetFs:
            return (n.duetfs_kind == 2u) ? 0 : n.duetfs_size_bytes;
        case VfsBackend::RamVol:
        {
            const auto* vol = FindVolume(VfsBackend::RamVol, 0);
            if (vol == nullptr)
            {
                return 0;
            }
            const auto it = vol->entries.find(n.ramvol_path);
            return (it != vol->entries.end() && !it->second.is_dir) ? static_cast<u64>(it->second.data.size()) : 0;
        }
        case VfsBackend::Ext4:
            return n.ext4_is_dir ? 0 : n.ext4_size_bytes;
        case VfsBackend::Ntfs:
            return n.ntfs_is_dir ? 0 : n.ntfs_size_bytes;
        case VfsBackend::Exfat:
            return (n.exfat_entry.attributes & 0x10u) ? 0 : n.exfat_entry.size_bytes;
        case VfsBackend::Invalid:
        default:
            return 0;
        }
    }

    VfsNode MakeNodeFromVolume(const MockVolume& vol, const std::string& path, const MockEntry& e) const
    {
        VfsNode n{};
        n.backend = vol.backend;
        CopyStr(n.backend_path, sizeof(n.backend_path), path.c_str());
        switch (vol.backend)
        {
        case VfsBackend::Fat32:
            n.fat32_volume_idx = vol.handle;
            n.fat32_entry.attributes = e.is_dir ? 0x10u : 0x20u;
            n.fat32_entry.first_cluster = e.id;
            n.fat32_entry.size_bytes = e.is_dir ? 0u : static_cast<u32>(e.data.size());
            break;
        case VfsBackend::DuetFs:
            n.duetfs_block_handle = vol.handle;
            n.duetfs_node_id = e.id;
            n.duetfs_kind = e.is_dir ? 2u : (e.is_symlink ? 3u : 1u);
            n.duetfs_size_bytes = e.is_dir ? 0u : static_cast<u32>(e.data.size());
            break;
        case VfsBackend::RamVol:
            CopyStr(n.ramvol_path, sizeof(n.ramvol_path), path.c_str());
            break;
        case VfsBackend::Ext4:
            n.ext4_block_handle = vol.handle;
            n.ext4_inode = e.id;
            n.ext4_is_dir = e.is_dir;
            n.ext4_size_bytes = e.is_dir ? 0u : static_cast<u64>(e.data.size());
            break;
        case VfsBackend::Ntfs:
            n.ntfs_block_handle = vol.handle;
            n.ntfs_mft_reference = e.id;
            n.ntfs_is_dir = e.is_dir;
            n.ntfs_size_bytes = e.is_dir ? 0u : static_cast<u64>(e.data.size());
            break;
        case VfsBackend::Exfat:
            n.exfat_volume_idx = vol.handle;
            n.exfat_entry.attributes = e.is_dir ? 0x10u : 0x20u;
            n.exfat_entry.first_cluster = e.id;
            n.exfat_entry.size_bytes = e.is_dir ? 0u : static_cast<u64>(e.data.size());
            break;
        case VfsBackend::Ramfs:
        case VfsBackend::Invalid:
        default:
            n.backend = VfsBackend::Invalid;
            break;
        }
        return n;
    }

    const MockMount* ResolveVisibleMount(const RamfsNode* root, const char* path, u64 path_max,
                                         std::string* out_sub) const
    {
        if (root != &kTrustedRoot || path == nullptr || path[0] != '/' || path_max == 0 ||
            VfsPathHasTraversal(path, path_max))
        {
            return nullptr;
        }
        const size_t path_len = strnlen(path, static_cast<size_t>(path_max));
        const MockMount* best = nullptr;
        size_t best_len = 0;
        for (const auto& m : mounts)
        {
            const size_t mlen = m.mount_point.size();
            if (mlen <= best_len || mlen > path_len)
            {
                continue;
            }
            if (std::memcmp(path, m.mount_point.c_str(), mlen) != 0)
            {
                continue;
            }
            if (mlen < path_len && path[mlen] != '/')
            {
                continue;
            }
            best = &m;
            best_len = mlen;
        }
        if (best != nullptr && out_sub != nullptr)
        {
            if (best_len == path_len)
            {
                *out_sub = "/";
            }
            else
            {
                *out_sub = std::string(path + best_len, path_len - best_len);
            }
        }
        return best;
    }

    bool PivotGlobalRoot(const VfsNode& new_root, bool allow_embedded_fallback = false)
    {
        if (!NodeIsValid(new_root) || !NodeIsDir(new_root))
        {
            return false;
        }
        if (new_root.backend == VfsBackend::Ramfs && new_root.ramfs == &kSandboxRoot)
        {
            return false;
        }
        if (new_root.backend == VfsBackend::Ramfs && new_root.ramfs == &kTrustedRoot)
        {
            ResetGlobalRoot();
            return true;
        }
        global_root_override = new_root;
        has_global_root_override = true;
        global_root_embedded_fallback = allow_embedded_fallback;
        return true;
    }

    void ResetGlobalRoot()
    {
        global_root_override = VfsNode{};
        has_global_root_override = false;
        global_root_embedded_fallback = false;
    }

    bool HasGlobalRootOverride() const { return has_global_root_override && NodeIsValid(global_root_override); }

    bool ProcessSetVfsRoot(MockProcess* proc, const VfsNode& node) const
    {
        if (proc == nullptr || !NodeIsValid(node) || !NodeIsDir(node))
        {
            return false;
        }
        if (node.backend == VfsBackend::Ramfs && node.ramfs == nullptr)
        {
            return false;
        }
        if (node.backend == VfsBackend::RamVol && node.ramvol_path[0] != '/')
        {
            return false;
        }
        proc->root_node = node;
        proc->has_custom_vfs_root = true;
        proc->root = (node.backend == VfsBackend::Ramfs) ? node.ramfs : &kSandboxRoot;
        return true;
    }

    bool ProcessInheritRoot(MockProcess* dst, const MockProcess* src) const
    {
        if (dst == nullptr || src == nullptr)
        {
            return false;
        }
        if (dst == src)
        {
            return true;
        }
        if (!src->has_custom_vfs_root && src->root == nullptr)
        {
            return false;
        }
        dst->root = src->root != nullptr ? src->root : &kSandboxRoot;
        dst->has_custom_vfs_root = src->has_custom_vfs_root;
        dst->root_node = src->has_custom_vfs_root ? src->root_node : VfsNode{};
        return true;
    }

    VfsNode Resolve(const RamfsNode* root, const char* path, u64 path_max) const
    {
        VfsNode inv{};
        inv.backend = VfsBackend::Invalid;
        if (root == nullptr || path == nullptr || path_max == 0 || VfsPathHasTraversal(path, path_max) ||
            !VfsPathComponentsWithinMax(path, path_max))
        {
            return inv;
        }
        if (path[0] == '/')
        {
            std::string sub;
            const MockMount* me = ResolveVisibleMount(root, path, path_max, &sub);
            if (me != nullptr)
            {
                const MockVolume* vol = FindVolume(me->backend, me->handle);
                if (vol == nullptr)
                {
                    return inv;
                }
                char joined[256];
                const char* base = (me->backend == VfsBackend::RamVol) ? me->mount_point.c_str() : "/";
                if (!VfsJoinSubtreePath(base, sub.c_str(), sub.size() + 1, joined, sizeof(joined)))
                {
                    return inv;
                }
                const auto it = vol->entries.find(joined);
                if (it == vol->entries.end())
                {
                    return inv;
                }
                return MakeNodeFromVolume(*vol, joined, it->second);
            }
        }
        if (root == &kTrustedRoot && HasGlobalRootOverride())
        {
            VfsNode piv = ResolveFromNode(global_root_override, path, path_max);
            if (NodeIsValid(piv))
            {
                return piv;
            }
            if (!(global_root_embedded_fallback && VfsIsEmbeddedFallbackPath(path, path_max)))
            {
                return inv;
            }
        }
        const RamfsNode* rn = MockRamfsLookup(root, path, path_max);
        return (rn != nullptr) ? VfsNodeFromRamfs(rn) : inv;
    }

    VfsNode ResolveFromNode(const VfsNode& root_node, const char* path, u64 path_max) const
    {
        VfsNode inv{};
        inv.backend = VfsBackend::Invalid;
        if (!NodeIsValid(root_node) || !NodeIsDir(root_node) || path == nullptr || path_max == 0 ||
            VfsPathHasTraversal(path, path_max) || !VfsPathComponentsWithinMax(path, path_max))
        {
            return inv;
        }
        if (root_node.backend == VfsBackend::Ramfs)
        {
            if (root_node.ramfs == &kTrustedRoot)
            {
                return Resolve(root_node.ramfs, path, path_max);
            }
            const RamfsNode* rn = MockRamfsLookup(root_node.ramfs, path, path_max);
            return (rn != nullptr) ? VfsNodeFromRamfs(rn) : inv;
        }
        if (VfsPathIsRootOrDotOnly(path, path_max))
        {
            return root_node;
        }
        const char* base = nullptr;
        if (root_node.backend == VfsBackend::RamVol)
        {
            base = (root_node.ramvol_path[0] == '/') ? root_node.ramvol_path : nullptr;
        }
        else if (root_node.backend_path[0] == '/')
        {
            base = root_node.backend_path;
        }
        else if ((root_node.backend == VfsBackend::Fat32 && root_node.fat32_entry.first_cluster == 2u) ||
                 (root_node.backend == VfsBackend::DuetFs && root_node.duetfs_node_id == 0u) ||
                 (root_node.backend == VfsBackend::Exfat && root_node.exfat_entry.first_cluster == 2u) ||
                 (root_node.backend == VfsBackend::Ext4 && root_node.ext4_inode == 2u) ||
                 (root_node.backend == VfsBackend::Ntfs && root_node.ntfs_mft_reference == 5ull))
        {
            base = "/";
        }
        if (base == nullptr)
        {
            return inv;
        }
        char joined[256];
        if (!VfsJoinSubtreePath(base, path, path_max, joined, sizeof(joined)))
        {
            return inv;
        }
        u32 handle = 0;
        switch (root_node.backend)
        {
        case VfsBackend::Fat32:
            handle = root_node.fat32_volume_idx;
            break;
        case VfsBackend::DuetFs:
            handle = root_node.duetfs_block_handle;
            break;
        case VfsBackend::Ext4:
            handle = root_node.ext4_block_handle;
            break;
        case VfsBackend::Ntfs:
            handle = root_node.ntfs_block_handle;
            break;
        case VfsBackend::Exfat:
            handle = root_node.exfat_volume_idx;
            break;
        case VfsBackend::RamVol:
        case VfsBackend::Ramfs:
        case VfsBackend::Invalid:
        default:
            handle = 0;
            break;
        }
        const MockVolume* vol = FindVolume(root_node.backend, handle);
        if (vol == nullptr)
        {
            return inv;
        }
        // Verify intermediate components are directories (cannot walk through a regular file).
        const std::string jstr(joined);
        size_t pos = 1;
        while ((pos = jstr.find('/', pos)) != std::string::npos)
        {
            const std::string prefix = jstr.substr(0, pos);
            const auto pit = vol->entries.find(prefix);
            if (pit == vol->entries.end() || !pit->second.is_dir)
            {
                return inv;
            }
            ++pos;
        }
        const auto it = vol->entries.find(jstr);
        if (it == vol->entries.end())
        {
            return inv;
        }
        return MakeNodeFromVolume(*vol, jstr, it->second);
    }

    VfsNode ResolveForProcess(const MockProcess* proc, const char* path, u64 path_max) const
    {
        if (proc == nullptr)
        {
            return VfsNode{};
        }
        if (proc->has_custom_vfs_root)
        {
            return ResolveFromNode(proc->root_node, path, path_max);
        }
        return Resolve(proc->root, path, path_max);
    }

    bool MapPathForProcess(const MockProcess* proc, const char* path, u64 path_max, VfsBackendTarget* out) const
    {
        if (proc == nullptr || path == nullptr || path_max == 0 || out == nullptr)
        {
            return false;
        }
        *out = VfsBackendTarget{};
        if (VfsPathHasTraversal(path, path_max) || !VfsPathComponentsWithinMax(path, path_max))
        {
            return false;
        }
        if (proc->has_custom_vfs_root)
        {
            const VfsNode& rn = proc->root_node;
            if (!NodeIsValid(rn) || !NodeIsDir(rn))
            {
                return false;
            }
            out->backend = rn.backend;
            out->custom_root = !(rn.backend == VfsBackend::Ramfs && rn.ramfs == &kTrustedRoot);
            if (rn.backend == VfsBackend::RamVol)
            {
                return VfsJoinSubtreePath(rn.ramvol_path, path, path_max, out->backend_path, sizeof(out->backend_path));
            }
            if (rn.backend == VfsBackend::Fat32)
            {
                out->handle = rn.fat32_volume_idx;
            }
            else if (rn.backend == VfsBackend::DuetFs)
            {
                out->handle = rn.duetfs_block_handle;
            }
            else if (rn.backend == VfsBackend::Ext4)
            {
                out->handle = rn.ext4_block_handle;
            }
            else if (rn.backend == VfsBackend::Ntfs)
            {
                out->handle = rn.ntfs_block_handle;
            }
            else if (rn.backend == VfsBackend::Exfat)
            {
                out->handle = rn.exfat_volume_idx;
            }
            const char* base = nullptr;
            if (rn.backend_path[0] == '/')
            {
                base = rn.backend_path;
            }
            else if ((rn.backend == VfsBackend::Fat32 && rn.fat32_entry.first_cluster == 2u) ||
                     (rn.backend == VfsBackend::DuetFs && rn.duetfs_node_id == 0u) ||
                     (rn.backend == VfsBackend::Exfat && rn.exfat_entry.first_cluster == 2u) ||
                     (rn.backend == VfsBackend::Ext4 && rn.ext4_inode == 2u) ||
                     (rn.backend == VfsBackend::Ntfs && rn.ntfs_mft_reference == 5ull))
            {
                base = "/";
            }
            if (base == nullptr)
            {
                return false;
            }
            return VfsJoinSubtreePath(base, path, path_max, out->backend_path, sizeof(out->backend_path));
        }
        if (path[0] == '/')
        {
            std::string sub;
            const MockMount* me = ResolveVisibleMount(proc->root, path, path_max, &sub);
            if (me != nullptr)
            {
                out->backend = me->backend;
                out->handle = me->handle;
                out->read_only = me->read_only;
                out->custom_root = false;
                const char* base = (me->backend == VfsBackend::RamVol) ? me->mount_point.c_str() : "/";
                return VfsJoinSubtreePath(base, sub.c_str(), sub.size() + 1, out->backend_path,
                                          sizeof(out->backend_path));
            }
        }
        if (proc->root == &kTrustedRoot && HasGlobalRootOverride())
        {
            MockProcess tmp{};
            tmp.root_node = global_root_override;
            tmp.has_custom_vfs_root = true;
            if (!MapPathForProcess(&tmp, path, path_max, out))
            {
                return false;
            }
            out->custom_root = false;
            return true;
        }
        out->backend = VfsBackend::Ramfs;
        out->read_only = true;
        return VfsJoinSubtreePath("/", path, path_max, out->backend_path, sizeof(out->backend_path));
    }

    static bool IsKernelPrivateRamVolPath(const char* p)
    {
        return p != nullptr && std::strcmp(p, "/run/guard-allowed") == 0;
    }

    bool ResolvePathFollowingSymlinksForProcess(const MockProcess* proc, const char* cwd, const char* raw_path,
                                                char* out, u64 out_cap, bool follow_final, u32 max_depth,
                                                bool* out_loop) const
    {
        if (out_loop != nullptr)
            *out_loop = false;
        if (proc == nullptr || raw_path == nullptr || out == nullptr || out_cap < 2)
            return false;
        if (max_depth == 0 || max_depth > 8)
            max_depth = 8;

        char cur[512];
        if (!VfsCanonicalizePath(cwd, raw_path, cur, sizeof(cur)))
            return false;

        auto probe_symlink = [&](const char* candidate, std::string* target_out) -> bool
        {
            const VfsNode n = ResolveForProcess(proc, candidate, 256);
            if (n.backend != VfsBackend::DuetFs || n.duetfs_kind != 3u)
                return false;
            const MockVolume* vol = FindVolume(VfsBackend::DuetFs, n.duetfs_block_handle);
            if (vol == nullptr)
                return false;
            const auto it = vol->entries.find(n.backend_path);
            if (it == vol->entries.end() || !it->second.is_symlink)
                return false;
            *target_out = it->second.data;
            return true;
        };

        u32 hops = 0;
        while (true)
        {
            bool expanded = false;
            const size_t cur_len = std::strlen(cur);
            size_t pos = 1;
            while (pos < cur_len)
            {
                while (pos < cur_len && cur[pos] != '/')
                    ++pos;
                const bool is_final = (pos == cur_len);
                if (is_final && !follow_final)
                    break;
                std::string prefix(cur, pos);
                std::string target;
                if (probe_symlink(prefix.c_str(), &target))
                {
                    if (hops >= max_depth)
                    {
                        if (out_loop != nullptr)
                            *out_loop = true;
                        return false;
                    }
                    ++hops;
                    const size_t last_slash = prefix.rfind('/');
                    const std::string parent =
                        (last_slash == 0 || last_slash == std::string::npos) ? "/" : prefix.substr(0, last_slash);
                    const std::string combined = target + std::string(cur + pos, cur_len - pos);
                    char next[512];
                    if (!VfsCanonicalizePath((!target.empty() && target[0] == '/') ? "/" : parent.c_str(),
                                             combined.c_str(), next, sizeof(next)))
                    {
                        return false;
                    }
                    CopyStr(cur, sizeof(cur), next);
                    expanded = true;
                    break;
                }
                if (pos < cur_len && cur[pos] == '/')
                    ++pos;
            }
            if (!expanded)
                break;
        }
        if (std::strlen(cur) + 1 > out_cap)
            return false;
        CopyStr(out, static_cast<size_t>(out_cap), cur);
        return true;
    }

    bool ParseDuetFsPathForOp(const MockProcess* proc, const char* path, bool follow_final, VfsBackendTarget* out,
                              std::string* out_expanded = nullptr) const
    {
        if (proc == nullptr || path == nullptr || path[0] == '\0' || out == nullptr)
            return false;
        if (VfsPathHasTraversal(path, 256))
            return false;
        char expanded[256];
        bool sym_loop = false;
        if (!ResolvePathFollowingSymlinksForProcess(proc, "/", path, expanded, sizeof(expanded), follow_final, 8,
                                                    &sym_loop) ||
            sym_loop)
        {
            return false;
        }
        if (!MapPathForProcess(proc, expanded, 256, out) || out->backend != VfsBackend::DuetFs)
            return false;
        const std::string exp(expanded);
        size_t pos = 1;
        while ((pos = exp.find('/', pos)) != std::string::npos)
        {
            const std::string prefix = exp.substr(0, pos);
            const VfsNode anc = ResolveForProcess(proc, prefix.c_str(), 256);
            if (!NodeIsValid(anc))
                break;
            if (!NodeIsDir(anc))
                return false;
            ++pos;
        }
        if (out_expanded != nullptr)
            *out_expanded = exp;
        return true;
    }

    // Scoped mutations + readdir for process-root contract verification.
    bool CreateFileForProcess(const MockProcess* proc, const char* path, const std::string& content)
    {
        VfsBackendTarget t{};
        if (!ParseDuetFsPathForOp(proc, path, false, &t) && !MapPathForProcess(proc, path, 256, &t))
        {
            return false;
        }
        if (t.backend == VfsBackend::DuetFs && !ParseDuetFsPathForOp(proc, path, false, &t))
        {
            return false;
        }
        MockVolume* vol = FindVolume(t.backend, t.handle);
        if (vol == nullptr || vol->read_only)
        {
            return false;
        }
        const std::string full(t.backend_path);
        const size_t slash = full.rfind('/');
        if (slash == std::string::npos || full == "/")
        {
            return false;
        }
        const std::string parent = (slash == 0) ? "/" : full.substr(0, slash);
        const auto pit = vol->entries.find(parent);
        if (pit == vol->entries.end() || !pit->second.is_dir)
        {
            return false;
        }
        vol->entries[full] = MockEntry{false, next_id++, content, false};
        return true;
    }

    bool MkdirForProcess(const MockProcess* proc, const char* path)
    {
        VfsBackendTarget t{};
        if (!ParseDuetFsPathForOp(proc, path, false, &t) && !MapPathForProcess(proc, path, 256, &t))
        {
            return false;
        }
        if (t.backend == VfsBackend::DuetFs && !ParseDuetFsPathForOp(proc, path, false, &t))
        {
            return false;
        }
        MockVolume* vol = FindVolume(t.backend, t.handle);
        if (vol == nullptr || vol->read_only)
        {
            return false;
        }
        const std::string full(t.backend_path);
        if (full == "/" || vol->entries.count(full) != 0)
        {
            return false;
        }
        const size_t slash = full.rfind('/');
        const std::string parent = (slash == 0) ? "/" : full.substr(0, slash);
        const auto pit = vol->entries.find(parent);
        if (pit == vol->entries.end() || !pit->second.is_dir)
        {
            return false;
        }
        vol->entries[full] = MockEntry{true, next_id++, "", false};
        return true;
    }

    bool RmdirForProcess(const MockProcess* proc, const char* path)
    {
        VfsBackendTarget t{};
        if (!ParseDuetFsPathForOp(proc, path, false, &t) && !MapPathForProcess(proc, path, 256, &t))
        {
            return false;
        }
        if (t.backend == VfsBackend::DuetFs && !ParseDuetFsPathForOp(proc, path, false, &t))
        {
            return false;
        }
        MockVolume* vol = FindVolume(t.backend, t.handle);
        if (vol == nullptr || vol->read_only)
            return false;
        const auto it = vol->entries.find(t.backend_path);
        if (it == vol->entries.end() || !it->second.is_dir || std::string(t.backend_path) == "/")
            return false;
        vol->entries.erase(it);
        return true;
    }

    bool UnlinkForProcess(const MockProcess* proc, const char* path)
    {
        VfsBackendTarget t{};
        if (!ParseDuetFsPathForOp(proc, path, false, &t) && !MapPathForProcess(proc, path, 256, &t))
        {
            return false;
        }
        if (t.backend == VfsBackend::DuetFs && !ParseDuetFsPathForOp(proc, path, false, &t))
        {
            return false;
        }
        MockVolume* vol = FindVolume(t.backend, t.handle);
        if (vol == nullptr || vol->read_only)
        {
            return false;
        }
        const auto it = vol->entries.find(t.backend_path);
        if (it == vol->entries.end() || it->second.is_dir)
        {
            return false;
        }
        vol->entries.erase(it);
        return true;
    }

    bool RenameForProcess(const MockProcess* proc, const char* src, const char* dst)
    {
        VfsBackendTarget ts{};
        VfsBackendTarget td{};
        const bool duet_pair =
            ParseDuetFsPathForOp(proc, src, false, &ts) && ParseDuetFsPathForOp(proc, dst, false, &td);
        if (!duet_pair)
        {
            if (!MapPathForProcess(proc, src, 256, &ts) || !MapPathForProcess(proc, dst, 256, &td))
                return false;
            if (ts.backend == VfsBackend::DuetFs || td.backend == VfsBackend::DuetFs)
                return false;
        }
        if (ts.backend != td.backend || ts.handle != td.handle)
        {
            return false;
        }
        MockVolume* vol = FindVolume(ts.backend, ts.handle);
        if (vol == nullptr || vol->read_only)
        {
            return false;
        }
        const auto it = vol->entries.find(ts.backend_path);
        if (it == vol->entries.end())
        {
            return false;
        }
        const MockEntry moved = it->second;
        vol->entries.erase(it);
        vol->entries[td.backend_path] = moved;
        return true;
    }

    bool TruncateForProcess(const MockProcess* proc, const char* path, size_t new_size)
    {
        VfsBackendTarget t{};
        std::string exp;
        if (!ParseDuetFsPathForOp(proc, path, true, &t, &exp))
            return false;
        const VfsNode n = ResolveForProcess(proc, exp.c_str(), 256);
        if (n.backend != VfsBackend::DuetFs || n.duetfs_kind != 1u)
            return false;
        MockVolume* vol = FindVolume(VfsBackend::DuetFs, n.duetfs_block_handle);
        if (vol == nullptr || vol->read_only)
            return false;
        const auto it = vol->entries.find(n.backend_path);
        if (it == vol->entries.end() || it->second.is_dir || it->second.is_symlink)
            return false;
        it->second.data.resize(new_size, '\0');
        return true;
    }

    bool SymlinkForProcess(const MockProcess* proc, const char* path, const char* target)
    {
        VfsBackendTarget t{};
        if (!ParseDuetFsPathForOp(proc, path, false, &t) || target == nullptr || target[0] == '\0')
            return false;
        MockVolume* vol = FindVolume(VfsBackend::DuetFs, t.handle);
        if (vol == nullptr || vol->read_only)
            return false;
        const std::string full(t.backend_path);
        const size_t slash = full.rfind('/');
        if (slash == std::string::npos || full == "/" || vol->entries.count(full) != 0)
            return false;
        const std::string parent = (slash == 0) ? "/" : full.substr(0, slash);
        const auto pit = vol->entries.find(parent);
        if (pit == vol->entries.end() || !pit->second.is_dir)
            return false;
        vol->entries[full] = MockEntry{false, next_id++, target, true};
        return true;
    }

    bool LinkForProcess(const MockProcess* proc, const char* existing_path, const char* new_path)
    {
        VfsBackendTarget te{};
        VfsBackendTarget tn{};
        if (!ParseDuetFsPathForOp(proc, existing_path, false, &te) ||
            !ParseDuetFsPathForOp(proc, new_path, false, &tn) || te.handle != tn.handle)
            return false;
        MockVolume* vol = FindVolume(VfsBackend::DuetFs, te.handle);
        if (vol == nullptr || vol->read_only)
            return false;
        const auto eit = vol->entries.find(te.backend_path);
        if (eit == vol->entries.end() || eit->second.is_dir)
            return false;
        const std::string full(tn.backend_path);
        const size_t slash = full.rfind('/');
        if (slash == std::string::npos || full == "/" || vol->entries.count(full) != 0)
            return false;
        const std::string parent = (slash == 0) ? "/" : full.substr(0, slash);
        const auto pit = vol->entries.find(parent);
        if (pit == vol->entries.end() || !pit->second.is_dir)
            return false;
        vol->entries[full] = eit->second;
        return true;
    }

    bool StatPathForProcess(const MockProcess* proc, const char* path, u64* out_size) const
    {
        const VfsNode n = ResolveForProcess(proc, path, 256);
        if (!NodeIsValid(n))
            return false;
        if (n.backend == VfsBackend::RamVol && IsKernelPrivateRamVolPath(n.ramvol_path))
            return false;
        if (out_size != nullptr)
            *out_size = NodeIsFile(n) ? NodeSize(n) : 0;
        return true;
    }

    bool DirSnapshotOpenForProcess(const MockProcess* proc, const char* path, std::vector<std::string>* out_names) const
    {
        if (proc == nullptr || path == nullptr || out_names == nullptr)
            return false;
        out_names->clear();

        // Mirrors kernel/fs/dir_snapshot.cpp: StripDiskPrefix fast path MUST be gated on
        // !has_custom_vfs_root && !HasGlobalRootOverride() && !VfsPathHasTraversal && mount visibility.
        bool is_disk = false;
        if (!proc->has_custom_vfs_root && !HasGlobalRootOverride() && !VfsPathHasTraversal(path, 256) &&
            std::strncmp(path, "/disk/", 6) == 0 && path[6] >= '0' && path[6] <= '9' &&
            (path[7] == '\0' || path[7] == '/'))
        {
            const std::string mp = std::string("/disk/") + path[6];
            std::string sub;
            if (ResolveVisibleMount(proc->root, mp.c_str(), mp.size() + 1, &sub) != nullptr)
            {
                is_disk = true;
            }
        }
        (void)is_disk;

        const VfsNode dir = ResolveForProcess(proc, path, 256);
        if (!NodeIsValid(dir) || !NodeIsDir(dir))
            return false;
        if (dir.backend == VfsBackend::RamVol && IsKernelPrivateRamVolPath(dir.ramvol_path))
            return false;
        if (dir.backend == VfsBackend::Ramfs)
        {
            if (dir.ramfs != nullptr && dir.ramfs->children != nullptr)
            {
                for (u64 k = 0; dir.ramfs->children[k] != nullptr; ++k)
                    out_names->push_back(dir.ramfs->children[k]->name);
            }
            return true;
        }
        *out_names = ReaddirForProcess(proc, path);
        // Hide /run/guard-allowed from /run directory snapshots.
        if (dir.backend == VfsBackend::RamVol && std::strcmp(dir.ramvol_path, "/run") == 0)
        {
            std::vector<std::string> filtered;
            for (const auto& name : *out_names)
            {
                if (name != "guard-allowed")
                    filtered.push_back(name);
            }
            *out_names = filtered;
        }
        return true;
    }

    // Mirrors Linux openat(..., O_DIRECTORY) passing `canon` (NOT `mapped.backend_path`
    // or `/disk/<idx>/<leaf>`) into DirSnapshotOpen.
    bool LinuxOpenDirForProcess(const MockProcess* proc, const char* raw_path,
                                std::vector<std::string>* out_names) const
    {
        char canon[256];
        if (!VfsCanonicalizePath("/", raw_path, canon, sizeof(canon)))
            return false;
        return DirSnapshotOpenForProcess(proc, canon, out_names);
    }

    std::vector<std::string> ReaddirForProcess(const MockProcess* proc, const char* path) const
    {
        std::vector<std::string> names;
        const VfsNode dir = ResolveForProcess(proc, path, 256);
        if (!NodeIsValid(dir) || !NodeIsDir(dir) || dir.backend == VfsBackend::Ramfs)
        {
            return names;
        }
        u32 handle = 0;
        if (dir.backend == VfsBackend::Fat32)
            handle = dir.fat32_volume_idx;
        else if (dir.backend == VfsBackend::DuetFs)
            handle = dir.duetfs_block_handle;
        else if (dir.backend == VfsBackend::Ext4)
            handle = dir.ext4_block_handle;
        else if (dir.backend == VfsBackend::Ntfs)
            handle = dir.ntfs_block_handle;
        else if (dir.backend == VfsBackend::Exfat)
            handle = dir.exfat_volume_idx;
        const MockVolume* vol = FindVolume(dir.backend, handle);
        if (vol == nullptr)
        {
            return names;
        }
        const std::string base = (dir.backend == VfsBackend::RamVol) ? dir.ramvol_path : dir.backend_path;
        const std::string prefix = (base == "/") ? "/" : (base + "/");
        for (const auto& kv : vol->entries)
        {
            if (kv.first.size() <= prefix.size() || kv.first.compare(0, prefix.size(), prefix) != 0)
            {
                continue;
            }
            const std::string rest = kv.first.substr(prefix.size());
            if (rest.find('/') == std::string::npos)
            {
                names.push_back(rest);
            }
        }
        return names;
    }
};

Stage6Model BuildFixture()
{
    Stage6Model m;

    // 1. DuetFS boot volume (/duetfs)
    MockVolume duetfs{VfsBackend::DuetFs, 0xFFFFFFFFu, false, {}};
    duetfs.entries["/"] = MockEntry{true, 0, ""};
    duetfs.entries["/etc"] = MockEntry{true, 1, ""};
    duetfs.entries["/etc/version"] = MockEntry{false, 2, "DuetOS-DuetFS-Root"};
    duetfs.entries["/bin"] = MockEntry{true, 3, ""};
    duetfs.entries["/bin/shell"] = MockEntry{false, 4, "DUETFS-ELF"};
    duetfs.entries["/secret.key"] = MockEntry{false, 5, "TOP-SECRET"};
    duetfs.entries["/sandbox"] = MockEntry{true, 6, ""};
    duetfs.entries["/sandbox/note.txt"] = MockEntry{false, 7, "hello-jail"};
    duetfs.entries["/sandbox/sub"] = MockEntry{true, 8, ""};
    duetfs.entries["/sandbox/sub/deep.txt"] = MockEntry{false, 9, "deep-value"};
    m.volumes.push_back(duetfs);
    m.mounts.push_back({"/duetfs", VfsBackend::DuetFs, 0xFFFFFFFFu, false});

    // 2. FAT32 volume 0 (/disk/0)
    MockVolume fat32{VfsBackend::Fat32, 0u, false, {}};
    fat32.entries["/"] = MockEntry{true, 2, ""};
    fat32.entries["/HELLO.TXT"] = MockEntry{false, 3, "hello from fat32\n"};
    fat32.entries["/JAIL"] = MockEntry{true, 4, ""};
    fat32.entries["/JAIL/APP.TXT"] = MockEntry{false, 5, "fat32-jailed"};
    fat32.entries["/JAIL/SUB"] = MockEntry{true, 6, ""};
    fat32.entries["/JAIL/SUB/INNER.TXT"] = MockEntry{false, 7, "inner"};
    m.volumes.push_back(fat32);
    m.mounts.push_back({"/disk/0", VfsBackend::Fat32, 0u, false});

    // 3. RamVol (/run, /tmp)
    MockVolume ramvol{VfsBackend::RamVol, 0u, false, {}};
    ramvol.entries["/run"] = MockEntry{true, 10, ""};
    ramvol.entries["/run/lock"] = MockEntry{true, 11, ""};
    ramvol.entries["/run/secret"] = MockEntry{false, 12, "run-secret"};
    ramvol.entries["/run/guard-allowed"] = MockEntry{false, 16, "kernel-policy"};
    ramvol.entries["/tmp"] = MockEntry{true, 13, ""};
    ramvol.entries["/tmp/box"] = MockEntry{true, 14, ""};
    ramvol.entries["/tmp/box/scratch.txt"] = MockEntry{false, 15, "ramvol-jailed"};
    ramvol.entries["/tmp/box/nested"] = MockEntry{true, 17, ""};
    ramvol.entries["/tmp/box/nested/inside.txt"] = MockEntry{false, 18, "nested-val"};
    m.volumes.push_back(ramvol);
    m.mounts.push_back({"/run", VfsBackend::RamVol, 0u, false});
    m.mounts.push_back({"/tmp", VfsBackend::RamVol, 0u, false});

    // 4. ext4 volume (/mnt/ext4)
    MockVolume ext4{VfsBackend::Ext4, 10u, true, {}};
    ext4.entries["/"] = MockEntry{true, 2, ""};
    ext4.entries["/host.cfg"] = MockEntry{false, 12, "host-only"};
    ext4.entries["/jail"] = MockEntry{true, 13, ""};
    ext4.entries["/jail/data.bin"] = MockEntry{false, 14, "ext4-jailed-data"};
    m.volumes.push_back(ext4);
    m.mounts.push_back({"/mnt/ext4", VfsBackend::Ext4, 10u, true});

    // 5. NTFS volume (/mnt/ntfs)
    MockVolume ntfs{VfsBackend::Ntfs, 20u, false, {}};
    ntfs.entries["/"] = MockEntry{true, 5, ""};
    ntfs.entries["/windows.ini"] = MockEntry{false, 24, "outside"};
    ntfs.entries["/container"] = MockEntry{true, 25, ""};
    ntfs.entries["/container/readme.txt"] = MockEntry{false, 26, "ntfs-jailed"};
    m.volumes.push_back(ntfs);
    m.mounts.push_back({"/mnt/ntfs", VfsBackend::Ntfs, 20u, false});

    // 6. exFAT volume (/mnt/exfat)
    MockVolume exfat{VfsBackend::Exfat, 1u, true, {}};
    exfat.entries["/"] = MockEntry{true, 2, ""};
    exfat.entries["/outside.dat"] = MockEntry{false, 3, "outside"};
    exfat.entries["/media"] = MockEntry{true, 4, ""};
    exfat.entries["/media/clip.txt"] = MockEntry{false, 5, "exfat-jailed"};
    m.volumes.push_back(exfat);
    m.mounts.push_back({"/mnt/exfat", VfsBackend::Exfat, 1u, true});

    return m;
}

void TestSubtreePathJoinAndPrimitives()
{
    using namespace duetos_host_test;
    char out[256];

    // Basic joins from root "/" and subtree "/sandbox".
    EXPECT_TRUE(VfsJoinSubtreePath("/", "/", 64, out, sizeof(out)));
    EXPECT_STREQ(out, "/");
    EXPECT_TRUE(VfsJoinSubtreePath("/", "/etc/version", 64, out, sizeof(out)));
    EXPECT_STREQ(out, "/etc/version");
    EXPECT_TRUE(VfsJoinSubtreePath("/sandbox", "/", 64, out, sizeof(out)));
    EXPECT_STREQ(out, "/sandbox");
    EXPECT_TRUE(VfsJoinSubtreePath("/sandbox", "", 64, out, sizeof(out)));
    EXPECT_STREQ(out, "/sandbox");
    EXPECT_TRUE(VfsJoinSubtreePath("/sandbox", ".", 64, out, sizeof(out)));
    EXPECT_STREQ(out, "/sandbox");
    EXPECT_TRUE(VfsJoinSubtreePath("/sandbox", "/./", 64, out, sizeof(out)));
    EXPECT_STREQ(out, "/sandbox");
    EXPECT_TRUE(VfsJoinSubtreePath("/sandbox", "/sub//./file.txt/", 64, out, sizeof(out)));
    EXPECT_STREQ(out, "/sandbox/sub/file.txt");
    EXPECT_TRUE(VfsJoinSubtreePath("/sandbox/", "a/b", 64, out, sizeof(out)));
    EXPECT_STREQ(out, "/sandbox/a/b");

    // Global-looking paths stay strictly inside subtree!
    EXPECT_TRUE(VfsJoinSubtreePath("/sandbox", "/disk/0/HELLO.TXT", 64, out, sizeof(out)));
    EXPECT_STREQ(out, "/sandbox/disk/0/HELLO.TXT");
    EXPECT_TRUE(VfsJoinSubtreePath("/JAIL", "/etc/version", 64, out, sizeof(out)));
    EXPECT_STREQ(out, "/JAIL/etc/version");

    // Strict ".." rejection at every position (both root_rel and rel_path).
    EXPECT_FALSE(VfsJoinSubtreePath("/sandbox", "..", 64, out, sizeof(out)));
    EXPECT_FALSE(VfsJoinSubtreePath("/sandbox", "/..", 64, out, sizeof(out)));
    EXPECT_FALSE(VfsJoinSubtreePath("/sandbox", "../secret", 64, out, sizeof(out)));
    EXPECT_FALSE(VfsJoinSubtreePath("/sandbox", "/sub/../../secret", 64, out, sizeof(out)));
    EXPECT_FALSE(VfsJoinSubtreePath("/sandbox", "sub/..", 64, out, sizeof(out)));
    EXPECT_FALSE(VfsJoinSubtreePath("/sandbox/../etc", "/ok", 64, out, sizeof(out)));
    EXPECT_FALSE(VfsJoinSubtreePath("relative_root", "/ok", 64, out, sizeof(out)));
    EXPECT_FALSE(VfsJoinSubtreePath(nullptr, "/ok", 64, out, sizeof(out)));
    EXPECT_FALSE(VfsJoinSubtreePath("/sandbox", nullptr, 64, out, sizeof(out)));
    EXPECT_FALSE(VfsJoinSubtreePath("/sandbox", "/ok", 0, out, sizeof(out)));

    // path_max truncation boundary.
    EXPECT_TRUE(VfsJoinSubtreePath("/sandbox", "/sub/deep.txt", 4, out, sizeof(out)));
    EXPECT_STREQ(out, "/sandbox/sub");

    // Exact buffer capacity vs overflow (no silent truncation).
    char tiny[12]; // "/sandbox/ab" = 11 chars + NUL = 12 bytes
    EXPECT_TRUE(VfsJoinSubtreePath("/sandbox", "/ab", 64, tiny, sizeof(tiny)));
    EXPECT_STREQ(tiny, "/sandbox/ab");
    EXPECT_FALSE(VfsJoinSubtreePath("/sandbox", "/abc", 64, tiny, sizeof(tiny)));

    // NAME_MAX (255) component cap: 255 passes, 256 fails.
    std::string max_name(kVfsNameMax, 'a');
    std::string over_name(kVfsNameMax + 1, 'a');
    char big[512];
    EXPECT_TRUE(VfsJoinSubtreePath("/", max_name.c_str(), max_name.size() + 1, big, sizeof(big)));
    EXPECT_FALSE(VfsJoinSubtreePath("/", over_name.c_str(), over_name.size() + 1, big, sizeof(big)));

    // Root/dot-only predicate.
    EXPECT_TRUE(VfsPathIsRootOrDotOnly("", 16));
    EXPECT_TRUE(VfsPathIsRootOrDotOnly("/", 16));
    EXPECT_TRUE(VfsPathIsRootOrDotOnly("///././", 16));
    EXPECT_FALSE(VfsPathIsRootOrDotOnly("..", 16));
    EXPECT_FALSE(VfsPathIsRootOrDotOnly("/a", 16));
    EXPECT_FALSE(VfsPathIsRootOrDotOnly(nullptr, 16));

    // Canonicalizer clamps `..` at `/` so Linux paths inside a jail stay jailed.
    EXPECT_TRUE(VfsCanonicalizePath("/sub", "../../../../etc/version", out, sizeof(out)));
    EXPECT_STREQ(out, "/etc/version");
    EXPECT_TRUE(VfsCanonicalizePath("/sub", "../../..", out, sizeof(out)));
    EXPECT_STREQ(out, "/");

    // Embedded fallback prefix predicate (bounded by path_max).
    EXPECT_TRUE(VfsIsEmbeddedFallbackPath("/bin", 16));
    EXPECT_TRUE(VfsIsEmbeddedFallbackPath("/bin/hello", 16));
    EXPECT_TRUE(VfsIsEmbeddedFallbackPath("/lib/kernel32.dll", 32));
    EXPECT_TRUE(VfsIsEmbeddedFallbackPath("/efi/boot/bootx64.efi", 32));
    EXPECT_TRUE(VfsIsEmbeddedFallbackPath("/proc/kstat", 16));
    EXPECT_TRUE(VfsIsEmbeddedFallbackPath("/sys/info", 16));
    EXPECT_FALSE(VfsIsEmbeddedFallbackPath("/bin2/hello", 16));
    EXPECT_FALSE(VfsIsEmbeddedFallbackPath("/etc/version", 16));
    EXPECT_FALSE(VfsIsEmbeddedFallbackPath("/disk/0/HELLO.TXT", 32));
    EXPECT_FALSE(VfsIsEmbeddedFallbackPath("bin/hello", 16));
    EXPECT_FALSE(VfsIsEmbeddedFallbackPath(nullptr, 16));
    // Non-NUL-terminated buffer bounded by path_max must not overread.
    const char non_nul_bin[4] = {'/', 'b', 'i', 'n'};
    EXPECT_TRUE(VfsIsEmbeddedFallbackPath(non_nul_bin, 4));
    EXPECT_FALSE(VfsIsEmbeddedFallbackPath(non_nul_bin, 3));
    EXPECT_FALSE(VfsIsEmbeddedFallbackPath(non_nul_bin, 0));
}

void TestProcessRootValidationAndInheritance()
{
    using namespace duetos_host_test;
    Stage6Model m = BuildFixture();

    MockProcess proc{};
    proc.root = &kTrustedRoot;

    // Invalid node rejected.
    VfsNode invalid{};
    EXPECT_FALSE(m.ProcessSetVfsRoot(&proc, invalid));
    EXPECT_FALSE(proc.has_custom_vfs_root);
    EXPECT_EQ(proc.root, &kTrustedRoot);

    // Regular file nodes across backends MUST be rejected.
    VfsNode duet_file = m.Resolve(&kTrustedRoot, "/duetfs/sandbox/note.txt", 64);
    EXPECT_TRUE(m.NodeIsValid(duet_file) && m.NodeIsFile(duet_file));
    EXPECT_FALSE(m.ProcessSetVfsRoot(&proc, duet_file));
    EXPECT_FALSE(proc.has_custom_vfs_root);

    VfsNode fat_file = m.Resolve(&kTrustedRoot, "/disk/0/JAIL/APP.TXT", 64);
    EXPECT_TRUE(m.NodeIsValid(fat_file) && m.NodeIsFile(fat_file));
    EXPECT_FALSE(m.ProcessSetVfsRoot(&proc, fat_file));

    VfsNode ramfs_file = m.Resolve(&kTrustedRoot, "/etc/version", 64);
    EXPECT_TRUE(m.NodeIsValid(ramfs_file) && m.NodeIsFile(ramfs_file));
    EXPECT_FALSE(m.ProcessSetVfsRoot(&proc, ramfs_file));

    // Valid directory node accepted + downgrades legacy proc->root to sandbox!
    VfsNode duet_dir = m.Resolve(&kTrustedRoot, "/duetfs/sandbox", 64);
    EXPECT_TRUE(m.NodeIsValid(duet_dir) && m.NodeIsDir(duet_dir));
    EXPECT_TRUE(m.ProcessSetVfsRoot(&proc, duet_dir));
    EXPECT_TRUE(proc.has_custom_vfs_root);
    EXPECT_EQ(proc.root_node.backend, VfsBackend::DuetFs);
    EXPECT_EQ(proc.root, &kSandboxRoot);

    // ProcessInheritRoot preserves non-ramfs custom VfsNode root across fork/spawn.
    MockProcess child{};
    EXPECT_TRUE(m.ProcessInheritRoot(&child, &proc));
    EXPECT_TRUE(child.has_custom_vfs_root);
    EXPECT_EQ(child.root_node.backend, VfsBackend::DuetFs);
    EXPECT_STREQ(child.root_node.backend_path, "/sandbox");
    EXPECT_EQ(child.root, &kSandboxRoot);

    // Self-inheritance is a clean no-op.
    EXPECT_TRUE(m.ProcessInheritRoot(&child, &child));
    EXPECT_TRUE(child.has_custom_vfs_root);
}

void TestAllSevenBackendsSubtreeContainment()
{
    using namespace duetos_host_test;
    Stage6Model m = BuildFixture();

    // 1. DuetFS subtree root: /duetfs/sandbox
    {
        MockProcess p{};
        p.root = &kTrustedRoot;
        VfsNode root = m.Resolve(&kTrustedRoot, "/duetfs/sandbox", 64);
        EXPECT_TRUE(m.ProcessSetVfsRoot(&p, root));

        VfsNode self = m.ResolveForProcess(&p, "/", 64);
        EXPECT_TRUE(m.NodeIsValid(self) && m.NodeIsDir(self));
        VfsNode note = m.ResolveForProcess(&p, "/note.txt", 64);
        EXPECT_TRUE(m.NodeIsValid(note) && m.NodeIsFile(note) && note.backend == VfsBackend::DuetFs);
        EXPECT_EQ(m.NodeSize(note), 10ULL);
        VfsNode deep = m.ResolveForProcess(&p, "sub/deep.txt", 64);
        EXPECT_TRUE(m.NodeIsValid(deep) && m.NodeSize(deep) == 10ULL);

        // Escape attempts MUST fail closed.
        EXPECT_FALSE(m.NodeIsValid(m.ResolveForProcess(&p, "/../secret.key", 64)));
        EXPECT_FALSE(m.NodeIsValid(m.ResolveForProcess(&p, "../etc/version", 64)));
        EXPECT_FALSE(m.NodeIsValid(m.ResolveForProcess(&p, "/sub/../../secret.key", 64)));
        EXPECT_FALSE(m.NodeIsValid(m.ResolveForProcess(&p, "/etc/version", 64)));
        EXPECT_FALSE(m.NodeIsValid(m.ResolveForProcess(&p, "/disk/0/HELLO.TXT", 64)));
        EXPECT_FALSE(m.NodeIsValid(m.ResolveForProcess(&p, "/duetfs/secret.key", 64)));
        EXPECT_FALSE(m.NodeIsValid(m.ResolveForProcess(&p, "/run/secret", 64)));
        EXPECT_FALSE(m.NodeIsValid(m.ResolveForProcess(&p, "/note.txt/child", 64)));
    }

    // 2. FAT32 subtree root: /disk/0/JAIL
    {
        MockProcess p{};
        p.root = &kTrustedRoot;
        VfsNode root = m.Resolve(&kTrustedRoot, "/disk/0/JAIL", 64);
        EXPECT_TRUE(m.ProcessSetVfsRoot(&p, root));

        VfsNode app = m.ResolveForProcess(&p, "/APP.TXT", 64);
        EXPECT_TRUE(m.NodeIsValid(app) && app.backend == VfsBackend::Fat32 && m.NodeSize(app) == 12ULL);
        VfsNode inner = m.ResolveForProcess(&p, "/SUB/INNER.TXT", 64);
        EXPECT_TRUE(m.NodeIsValid(inner) && m.NodeSize(inner) == 5ULL);

        // Cannot escape to /HELLO.TXT or global /disk/0/HELLO.TXT or /etc/version.
        EXPECT_FALSE(m.NodeIsValid(m.ResolveForProcess(&p, "/HELLO.TXT", 64)));
        EXPECT_FALSE(m.NodeIsValid(m.ResolveForProcess(&p, "/../HELLO.TXT", 64)));
        EXPECT_FALSE(m.NodeIsValid(m.ResolveForProcess(&p, "/disk/0/HELLO.TXT", 64)));
        EXPECT_FALSE(m.NodeIsValid(m.ResolveForProcess(&p, "/etc/version", 64)));
    }

    // 3. RamVol subtree root: /tmp/box
    {
        MockProcess p{};
        p.root = &kTrustedRoot;
        VfsNode root = m.Resolve(&kTrustedRoot, "/tmp/box", 64);
        EXPECT_TRUE(m.ProcessSetVfsRoot(&p, root));

        VfsNode f = m.ResolveForProcess(&p, "/scratch.txt", 64);
        EXPECT_TRUE(m.NodeIsValid(f) && f.backend == VfsBackend::RamVol && m.NodeSize(f) == 13ULL);
        EXPECT_FALSE(m.NodeIsValid(m.ResolveForProcess(&p, "/../box/scratch.txt", 64)));
        EXPECT_FALSE(m.NodeIsValid(m.ResolveForProcess(&p, "/run/secret", 64)));
        EXPECT_FALSE(m.NodeIsValid(m.ResolveForProcess(&p, "/etc/version", 64)));
    }

    // 4. ext4 subtree root: /mnt/ext4/jail
    {
        MockProcess p{};
        p.root = &kTrustedRoot;
        VfsNode root = m.Resolve(&kTrustedRoot, "/mnt/ext4/jail", 64);
        EXPECT_TRUE(m.ProcessSetVfsRoot(&p, root));

        VfsNode f = m.ResolveForProcess(&p, "/data.bin", 64);
        EXPECT_TRUE(m.NodeIsValid(f) && f.backend == VfsBackend::Ext4 && m.NodeSize(f) == 16ULL);
        EXPECT_FALSE(m.NodeIsValid(m.ResolveForProcess(&p, "/host.cfg", 64)));
        EXPECT_FALSE(m.NodeIsValid(m.ResolveForProcess(&p, "/../host.cfg", 64)));
        EXPECT_FALSE(m.NodeIsValid(m.ResolveForProcess(&p, "/disk/0/HELLO.TXT", 64)));
    }

    // 5. NTFS subtree root: /mnt/ntfs/container
    {
        MockProcess p{};
        p.root = &kTrustedRoot;
        VfsNode root = m.Resolve(&kTrustedRoot, "/mnt/ntfs/container", 64);
        EXPECT_TRUE(m.ProcessSetVfsRoot(&p, root));

        VfsNode f = m.ResolveForProcess(&p, "/readme.txt", 64);
        EXPECT_TRUE(m.NodeIsValid(f) && f.backend == VfsBackend::Ntfs && m.NodeSize(f) == 11ULL);
        EXPECT_FALSE(m.NodeIsValid(m.ResolveForProcess(&p, "/windows.ini", 64)));
        EXPECT_FALSE(m.NodeIsValid(m.ResolveForProcess(&p, "/../windows.ini", 64)));
    }

    // 6. exFAT subtree root: /mnt/exfat/media
    {
        MockProcess p{};
        p.root = &kTrustedRoot;
        VfsNode root = m.Resolve(&kTrustedRoot, "/mnt/exfat/media", 64);
        EXPECT_TRUE(m.ProcessSetVfsRoot(&p, root));

        VfsNode f = m.ResolveForProcess(&p, "/clip.txt", 64);
        EXPECT_TRUE(m.NodeIsValid(f) && f.backend == VfsBackend::Exfat && m.NodeSize(f) == 12ULL);
        EXPECT_FALSE(m.NodeIsValid(m.ResolveForProcess(&p, "/outside.dat", 64)));
        EXPECT_FALSE(m.NodeIsValid(m.ResolveForProcess(&p, "/../outside.dat", 64)));
    }

    // 7. Custom Ramfs subtree root: /etc (must NOT see global mounts or /bin!)
    {
        MockProcess p{};
        p.root = &kTrustedRoot;
        VfsNode etc_dir = m.Resolve(&kTrustedRoot, "/etc", 64);
        EXPECT_TRUE(m.ProcessSetVfsRoot(&p, etc_dir));

        VfsNode ver = m.ResolveForProcess(&p, "/version", 64);
        EXPECT_TRUE(m.NodeIsValid(ver) && ver.backend == VfsBackend::Ramfs);
        EXPECT_FALSE(m.NodeIsValid(m.ResolveForProcess(&p, "/bin/hello", 64)));
        EXPECT_FALSE(m.NodeIsValid(m.ResolveForProcess(&p, "/disk/0/HELLO.TXT", 64)));
    }
}

void TestScopedOpenStatReaddirAndMutations()
{
    using namespace duetos_host_test;
    Stage6Model m = BuildFixture();

    MockProcess jailed{};
    jailed.root = &kTrustedRoot;
    VfsNode duet_jail = m.Resolve(&kTrustedRoot, "/duetfs/sandbox", 64);
    EXPECT_TRUE(m.ProcessSetVfsRoot(&jailed, duet_jail));

    // Readdir on "/" sees ONLY sandbox children ("note.txt", "sub"), NOT "/secret.key" or "/etc"!
    auto entries = m.ReaddirForProcess(&jailed, "/");
    EXPECT_EQ(entries.size(), 2ULL);
    EXPECT_EQ(entries[0], "note.txt");
    EXPECT_EQ(entries[1], "sub");

    // Create + mkdir + rename + unlink inside jail land under "/sandbox/...".
    EXPECT_TRUE(m.MkdirForProcess(&jailed, "/work"));
    EXPECT_TRUE(m.CreateFileForProcess(&jailed, "/work/a.txt", "payload-123"));
    VfsNode created = m.ResolveForProcess(&jailed, "/work/a.txt", 64);
    EXPECT_TRUE(m.NodeIsValid(created) && m.NodeSize(created) == 11ULL);
    EXPECT_STREQ(created.backend_path, "/sandbox/work/a.txt");

    // Verify trusted global view sees it strictly inside /duetfs/sandbox/work/a.txt, NOT at /duetfs/work/a.txt.
    MockProcess trusted{};
    trusted.root = &kTrustedRoot;
    EXPECT_TRUE(m.NodeIsValid(m.ResolveForProcess(&trusted, "/duetfs/sandbox/work/a.txt", 64)));
    EXPECT_FALSE(m.NodeIsValid(m.ResolveForProcess(&trusted, "/duetfs/work/a.txt", 64)));

    // Rename inside jail succeeds; rename escaping via ".." fails closed.
    EXPECT_TRUE(m.RenameForProcess(&jailed, "/work/a.txt", "/work/b.txt"));
    EXPECT_FALSE(m.NodeIsValid(m.ResolveForProcess(&jailed, "/work/a.txt", 64)));
    EXPECT_TRUE(m.NodeIsValid(m.ResolveForProcess(&jailed, "/work/b.txt", 64)));
    EXPECT_FALSE(m.RenameForProcess(&jailed, "/work/b.txt", "/../escaped.txt"));

    // Unlink inside jail succeeds; attempting to unlink global "/secret.key" fails closed.
    EXPECT_TRUE(m.UnlinkForProcess(&jailed, "/work/b.txt"));
    EXPECT_FALSE(m.UnlinkForProcess(&jailed, "/../secret.key"));
    EXPECT_FALSE(m.UnlinkForProcess(&jailed, "/secret.key"));
    EXPECT_TRUE(m.NodeIsValid(m.ResolveForProcess(&trusted, "/duetfs/secret.key", 64)));
}

void TestGlobalDuetFsRootPivot()
{
    using namespace duetos_host_test;
    Stage6Model m = BuildFixture();

    MockProcess trusted{};
    trusted.root = &kTrustedRoot;
    MockProcess sandbox{};
    sandbox.root = &kSandboxRoot;
    MockProcess fat_jailed{};
    fat_jailed.root = &kTrustedRoot;
    EXPECT_TRUE(m.ProcessSetVfsRoot(&fat_jailed, m.Resolve(&kTrustedRoot, "/disk/0/JAIL", 64)));

    // Before pivot: /etc/version comes from ramfs.
    EXPECT_FALSE(m.HasGlobalRootOverride());
    VfsNode pre_ver = m.ResolveForProcess(&trusted, "/etc/version", 64);
    EXPECT_TRUE(m.NodeIsValid(pre_ver) && pre_ver.backend == VfsBackend::Ramfs);

    // Invalid / file / sandbox pivot targets MUST be rejected.
    EXPECT_FALSE(m.PivotGlobalRoot(VfsNode{}));
    EXPECT_FALSE(m.PivotGlobalRoot(pre_ver));
    EXPECT_FALSE(m.PivotGlobalRoot(VfsNodeFromRamfs(&kSandboxRoot)));
    EXPECT_FALSE(m.HasGlobalRootOverride());

    // Strict pivot to DuetFS volume root ("/duetfs").
    VfsNode duet_root = m.Resolve(&kTrustedRoot, "/duetfs", 64);
    EXPECT_TRUE(m.NodeIsValid(duet_root) && m.NodeIsDir(duet_root));
    EXPECT_TRUE(m.PivotGlobalRoot(duet_root, /*allow_embedded_fallback=*/false));
    EXPECT_TRUE(m.HasGlobalRootOverride());

    // /etc/version and /bin/shell now resolve directly on DuetFS!
    VfsNode piv_ver = m.ResolveForProcess(&trusted, "/etc/version", 64);
    EXPECT_TRUE(m.NodeIsValid(piv_ver) && piv_ver.backend == VfsBackend::DuetFs);
    EXPECT_EQ(m.NodeSize(piv_ver), 18ULL); // "DuetOS-DuetFS-Root"
    VfsNode piv_bin = m.ResolveForProcess(&trusted, "/bin/shell", 64);
    EXPECT_TRUE(m.NodeIsValid(piv_bin) && piv_bin.backend == VfsBackend::DuetFs);

    // Strict pivot: ramfs-only /etc/ramfs_only and /bin/hello do NOT pierce through.
    EXPECT_FALSE(m.NodeIsValid(m.ResolveForProcess(&trusted, "/etc/ramfs_only", 64)));
    EXPECT_FALSE(m.NodeIsValid(m.ResolveForProcess(&trusted, "/bin/hello", 64)));

    // Child mounts (/run, /disk/0) remain reachable on top of the pivoted root.
    VfsNode sub_run = m.ResolveForProcess(&trusted, "/run/lock", 64);
    EXPECT_TRUE(m.NodeIsValid(sub_run) && sub_run.backend == VfsBackend::RamVol);
    VfsNode sub_disk = m.ResolveForProcess(&trusted, "/disk/0/HELLO.TXT", 64);
    EXPECT_TRUE(m.NodeIsValid(sub_disk) && sub_disk.backend == VfsBackend::Fat32);

    // Sandbox ramfs process AND custom-rooted process are NEVER affected by global pivot!
    VfsNode sb_wel = m.ResolveForProcess(&sandbox, "/welcome.txt", 64);
    EXPECT_TRUE(m.NodeIsValid(sb_wel) && sb_wel.backend == VfsBackend::Ramfs);
    EXPECT_FALSE(m.NodeIsValid(m.ResolveForProcess(&sandbox, "/etc/version", 64)));
    VfsNode fj_app = m.ResolveForProcess(&fat_jailed, "/APP.TXT", 64);
    EXPECT_TRUE(m.NodeIsValid(fj_app) && fj_app.backend == VfsBackend::Fat32);
    EXPECT_FALSE(m.NodeIsValid(m.ResolveForProcess(&fat_jailed, "/etc/version", 64)));

    // Explicit embedded-fallback pivot: /bin/hello falls back to ramfs, /etc/ramfs_only STILL blocked.
    EXPECT_TRUE(m.PivotGlobalRoot(duet_root, /*allow_embedded_fallback=*/true));
    VfsNode emb_bin = m.ResolveForProcess(&trusted, "/bin/hello", 64);
    EXPECT_TRUE(m.NodeIsValid(emb_bin) && emb_bin.backend == VfsBackend::Ramfs);
    EXPECT_FALSE(m.NodeIsValid(m.ResolveForProcess(&trusted, "/etc/ramfs_only", 64)));
    // DuetFS /etc/version and /bin/shell still win over ramfs!
    VfsNode duet_ver2 = m.ResolveForProcess(&trusted, "/etc/version", 64);
    EXPECT_TRUE(m.NodeIsValid(duet_ver2) && duet_ver2.backend == VfsBackend::DuetFs);

    // Reset restores default ramfs root.
    m.ResetGlobalRoot();
    EXPECT_FALSE(m.HasGlobalRootOverride());
    VfsNode post_ver = m.ResolveForProcess(&trusted, "/etc/version", 64);
    EXPECT_TRUE(m.NodeIsValid(post_ver) && post_ver.backend == VfsBackend::Ramfs);
}

void TestEmptyAndOverflowBackendPathFailClosed()
{
    using namespace duetos_host_test;
    Stage6Model m = BuildFixture();

    // Multi-component path >= 256 bytes MUST fail VfsJoinSubtreePath (never silently collapse to "/").
    std::string deep = "/a";
    while (deep.size() < 260)
    {
        deep += "/dir123456";
    }
    char out[sizeof(VfsNode::backend_path)];
    EXPECT_FALSE(VfsJoinSubtreePath("/", deep.c_str(), deep.size() + 1, out, sizeof(out)));

    // Synthetic non-root subdir nodes with empty backend_path (as after an overflow)
    // MUST fail closed and NEVER resolve or map against volume root "/".
    auto verify_non_root_empty_path_rejected = [&](VfsNode node, const char* root_file)
    {
        node.backend_path[0] = '\0';
        MockProcess p{};
        p.root = &kTrustedRoot;
        EXPECT_TRUE(m.ProcessSetVfsRoot(&p, node));
        EXPECT_FALSE(m.NodeIsValid(m.ResolveForProcess(&p, root_file, 64)));
        VfsBackendTarget t{};
        EXPECT_FALSE(m.MapPathForProcess(&p, root_file, 64, &t));
    };

    verify_non_root_empty_path_rejected(m.Resolve(&kTrustedRoot, "/mnt/ext4/jail", 64), "/host.cfg");
    verify_non_root_empty_path_rejected(m.Resolve(&kTrustedRoot, "/mnt/ntfs/container", 64), "/windows.ini");
    verify_non_root_empty_path_rejected(m.Resolve(&kTrustedRoot, "/disk/0/JAIL", 64), "/HELLO.TXT");
    verify_non_root_empty_path_rejected(m.Resolve(&kTrustedRoot, "/duetfs/sandbox", 64), "/secret.key");
    verify_non_root_empty_path_rejected(m.Resolve(&kTrustedRoot, "/mnt/exfat/media", 64), "/outside.dat");

    // Legitimate volume roots (ext4 inode 2, ntfs MFT ref 5, duetfs node 0) with empty backend_path
    // still map cleanly to "/".
    VfsNode ext4_root = m.Resolve(&kTrustedRoot, "/mnt/ext4", 64);
    ext4_root.backend_path[0] = '\0';
    MockProcess p_ext4{};
    p_ext4.root = &kTrustedRoot;
    EXPECT_TRUE(m.ProcessSetVfsRoot(&p_ext4, ext4_root));
    EXPECT_TRUE(m.NodeIsValid(m.ResolveForProcess(&p_ext4, "/host.cfg", 64)));

    VfsNode ntfs_root = m.Resolve(&kTrustedRoot, "/mnt/ntfs", 64);
    ntfs_root.backend_path[0] = '\0';
    MockProcess p_ntfs{};
    p_ntfs.root = &kTrustedRoot;
    EXPECT_TRUE(m.ProcessSetVfsRoot(&p_ntfs, ntfs_root));
    EXPECT_TRUE(m.NodeIsValid(m.ResolveForProcess(&p_ntfs, "/windows.ini", 64)));
}

void TestDuetFsIntermediateSymlinkJailContainment()
{
    using namespace duetos_host_test;
    Stage6Model m = BuildFixture();

    MockProcess trusted{};
    trusted.root = &kTrustedRoot;
    MockProcess jailed{};
    jailed.root = &kTrustedRoot;
    EXPECT_TRUE(m.ProcessSetVfsRoot(&jailed, m.Resolve(&kTrustedRoot, "/duetfs/sandbox", 64)));

    // Jailed process creates escape symlinks pointing to "/etc" (absolute) and "../../etc" (relative).
    EXPECT_TRUE(m.SymlinkForProcess(&jailed, "/esc", "/etc"));
    EXPECT_TRUE(m.SymlinkForProcess(&jailed, "/sub/rel_esc", "../../etc"));

    // EVERY mutation through "/esc/..." or "/sub/rel_esc/..." MUST fail closed (no /sandbox/etc dir)
    // and NEVER touch volume-root "/etc/version"!
    EXPECT_FALSE(m.CreateFileForProcess(&jailed, "/esc/pwn", "bad"));
    EXPECT_FALSE(m.UnlinkForProcess(&jailed, "/esc/version"));
    EXPECT_FALSE(m.RenameForProcess(&jailed, "/esc/version", "/stolen"));
    EXPECT_FALSE(m.MkdirForProcess(&jailed, "/esc/evil"));
    EXPECT_FALSE(m.RmdirForProcess(&jailed, "/esc"));
    EXPECT_FALSE(m.TruncateForProcess(&jailed, "/esc/version", 0));
    EXPECT_FALSE(m.SymlinkForProcess(&jailed, "/esc/l2", "/x"));
    EXPECT_FALSE(m.LinkForProcess(&jailed, "/esc/version", "/hard"));
    EXPECT_FALSE(m.UnlinkForProcess(&jailed, "/sub/rel_esc/version"));
    EXPECT_FALSE(m.TruncateForProcess(&jailed, "/sub/rel_esc/version", 0));

    // Verify volume-root /etc/version is 100% intact.
    VfsNode host_ver = m.ResolveForProcess(&trusted, "/duetfs/etc/version", 64);
    EXPECT_TRUE(m.NodeIsValid(host_ver) && m.NodeSize(host_ver) == 18ULL);

    // Legitimate relative symlink strictly inside /sandbox still works and lands under /sandbox/sub/.
    EXPECT_TRUE(m.SymlinkForProcess(&jailed, "/to_sub", "sub"));
    EXPECT_TRUE(m.CreateFileForProcess(&jailed, "/to_sub/ok.txt", "safe-in-jail"));
    VfsNode ok_node = m.ResolveForProcess(&trusted, "/duetfs/sandbox/sub/ok.txt", 64);
    EXPECT_TRUE(m.NodeIsValid(ok_node) && m.NodeSize(ok_node) == 12ULL);
    EXPECT_TRUE(m.TruncateForProcess(&jailed, "/to_sub/ok.txt", 4));
    EXPECT_EQ(m.NodeSize(m.ResolveForProcess(&trusted, "/duetfs/sandbox/sub/ok.txt", 64)), 4ULL);

    // Symlink loop rejects traversal through "/loop/child", while unlink("/loop") removes the symlink itself.
    EXPECT_TRUE(m.SymlinkForProcess(&jailed, "/loop", "/loop"));
    EXPECT_FALSE(m.CreateFileForProcess(&jailed, "/loop/child", "x"));
    EXPECT_TRUE(m.UnlinkForProcess(&jailed, "/loop"));
}

void TestSandboxDiskBypassAndPrivateRamVolHidden()
{
    using namespace duetos_host_test;
    Stage6Model m = BuildFixture();

    MockProcess trusted{};
    trusted.root = &kTrustedRoot;
    MockProcess sandbox{};
    sandbox.root = &kSandboxRoot;

    // Sandbox process MUST NOT bypass mount visibility via "/disk/0" in DirSnapshotOpen!
    std::vector<std::string> entries;
    EXPECT_FALSE(m.DirSnapshotOpenForProcess(&sandbox, "/disk/0", &entries));
    EXPECT_FALSE(m.DirSnapshotOpenForProcess(&sandbox, "/disk/0/JAIL", &entries));

    // Trusted process CAN enumerate "/disk/0", while traversal "/disk/0/../etc" is rejected.
    EXPECT_TRUE(m.DirSnapshotOpenForProcess(&trusted, "/disk/0", &entries));
    EXPECT_EQ(entries.size(), 2ULL);
    EXPECT_FALSE(m.DirSnapshotOpenForProcess(&trusted, "/disk/0/../etc", &entries));

    // Kernel-private "/run/guard-allowed" is hidden from StatPathForProcess and "/run" dir snapshots.
    u64 sz = 999;
    EXPECT_FALSE(m.StatPathForProcess(&trusted, "/run/guard-allowed", &sz));
    EXPECT_TRUE(m.StatPathForProcess(&trusted, "/run/secret", &sz));
    EXPECT_EQ(sz, 10ULL);
    EXPECT_TRUE(m.DirSnapshotOpenForProcess(&trusted, "/run", &entries));
    for (const auto& name : entries)
    {
        EXPECT_TRUE(name != "guard-allowed");
    }
}

void TestCustomRootOpenDirSnapshotNoDoublePrepend()
{
    using namespace duetos_host_test;
    Stage6Model m = BuildFixture();
    std::vector<std::string> entries;

    // RamVol custom jail (/tmp/box): Linux openat(O_DIRECTORY) passes canon ("/" or "/nested"),
    // NEVER "/tmp/box/nested" which would double-prepend to "/tmp/box/tmp/box/nested".
    {
        MockProcess p{};
        p.root = &kTrustedRoot;
        EXPECT_TRUE(m.ProcessSetVfsRoot(&p, m.Resolve(&kTrustedRoot, "/tmp/box", 64)));
        EXPECT_TRUE(m.LinuxOpenDirForProcess(&p, "/", &entries));
        EXPECT_EQ(entries.size(), 2ULL);
        EXPECT_TRUE(m.LinuxOpenDirForProcess(&p, "/nested", &entries));
        EXPECT_EQ(entries.size(), 1ULL);
        EXPECT_EQ(entries[0], "inside.txt");
    }

    // FAT32 custom jail (/disk/0/JAIL): openat(O_DIRECTORY) on "/SUB" lists INNER.TXT cleanly.
    {
        MockProcess p{};
        p.root = &kTrustedRoot;
        EXPECT_TRUE(m.ProcessSetVfsRoot(&p, m.Resolve(&kTrustedRoot, "/disk/0/JAIL", 64)));
        EXPECT_TRUE(m.LinuxOpenDirForProcess(&p, "/", &entries));
        EXPECT_EQ(entries.size(), 2ULL);
        EXPECT_TRUE(m.LinuxOpenDirForProcess(&p, "/SUB", &entries));
        EXPECT_EQ(entries.size(), 1ULL);
        EXPECT_EQ(entries[0], "INNER.TXT");
    }

    // DuetFS custom jail (/duetfs/sandbox): openat(O_DIRECTORY) on "/sub" lists deep.txt cleanly.
    {
        MockProcess p{};
        p.root = &kTrustedRoot;
        EXPECT_TRUE(m.ProcessSetVfsRoot(&p, m.Resolve(&kTrustedRoot, "/duetfs/sandbox", 64)));
        EXPECT_TRUE(m.LinuxOpenDirForProcess(&p, "/sub", &entries));
        EXPECT_EQ(entries.size(), 1ULL);
        EXPECT_EQ(entries[0], "deep.txt");
    }
}

} // namespace

int main()
{
    TestSubtreePathJoinAndPrimitives();
    TestProcessRootValidationAndInheritance();
    TestAllSevenBackendsSubtreeContainment();
    TestScopedOpenStatReaddirAndMutations();
    TestGlobalDuetFsRootPivot();
    TestEmptyAndOverflowBackendPathFailClosed();
    TestDuetFsIntermediateSymlinkJailContainment();
    TestSandboxDiskBypassAndPrivateRamVolHidden();
    TestCustomRootOpenDirSnapshotNoDoublePrepend();
    return duetos_host_test::finish_main(__FILE__);
}
