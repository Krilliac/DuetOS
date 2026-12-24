#include "drivers/video/drive_index.h"

#include "apps/files_path.h"
#include "drivers/video/widget.h"
#include "fs/duetfs.h"
#include "fs/duetfs_dir_page.h"
#include "log/klog.h"

/*
 * Kernel half of the main-drive name index (drive_index.h).
 *
 * Ownership: g_scratch and g_walked belong to the UI-ticker task (the only
 * caller of DriveIndexRefresh); g_published is compositor-lock state. Neither is
 * allocated: two fixed tables of about 1.8 KiB each. A walk takes one heap block
 * for a page of names (20 KiB) and gives it back.
 * Lock order: DuetFS takes its own metadata lock inside duetfs_readdir; the
 * walk holds no other lock, and the compositor lock is taken only after it,
 * for the copy.
 */

namespace duetos::drivers::video
{

namespace
{

static_assert(kDriveIndexNameCap == duetos::fs::duetfs::kNameMax, "one DuetFS name fits a walk child");
static_assert(kDriveIndexMaxDepth == duetos::apps::files::path::kDuetFsMaxFolders,
              "the index lists nothing deeper than FilesOpenPath walks");

constinit DriveIndex g_scratch{};
constinit DriveIndex g_published{};

// What the published table was built from. The ticker calls once a second for
// as long as the system runs, so an unchanged drive is not walked again.
struct WalkedState
{
    bool valid; // false after a walk that could not read the drive
    bool mounted;
    u64 medium; // Device::cache_id
    u64 writes; // DeviceWriteCount() before the walk
};
constinit WalkedState g_walked{};

} // namespace

void DriveIndexRefresh()
{
    namespace df = duetos::fs::duetfs;
    WalkedState now{.valid = true, .mounted = df::IsBootMounted(), .medium = 0u, .writes = df::DeviceWriteCount()};
    df::Device dev{};
    if (now.mounted)
    {
        dev = df::DeviceForMountHandle(df::BootHandle());
        now.medium = dev.cache_id;
    }
    if (g_walked.valid && g_walked.mounted == now.mounted && g_walked.medium == now.medium &&
        g_walked.writes == now.writes)
    {
        return;
    }

    g_scratch.count = 0u;
    g_scratch.complete = true;
    if (now.mounted)
    {
        const df::DirPage page(kDriveIndexMaxChildrenPerDir);
        const auto read_dir = [&dev, &now, &page](u32 dir_node, u32 max, const auto& visit) -> bool
        {
            // One call, unless memory was too short for a page of `max`.
            u32 start = 0u;
            while (start < max)
            {
                const u32 want = (page.Capacity() < max - start) ? page.Capacity() : max - start;
                usize produced = 0;
                if (want == 0u ||
                    df::duetfs_readdir(&dev, dir_node, start, page.Entries(), want, &produced) != df::kStatusOk)
                {
                    now.valid = false;
                    return false;
                }
                for (usize i = 0; i < produced && i < want; ++i)
                {
                    const df::DirEntry& entry = page.Entries()[i];
                    DriveDirChild c{};
                    c.node = entry.node_id;
                    c.is_dir = entry.kind == df::kKindDir;
                    // A symlink (or any other kind) has no name the walk lists,
                    // which marks the index as incomplete.
                    const bool listed = entry.kind == df::kKindDir || entry.kind == df::kKindFile;
                    if (listed && entry.name_len < kDriveIndexNameCap)
                    {
                        c.name_len = entry.name_len;
                        for (u32 k = 0; k < c.name_len; ++k)
                        {
                            c.name[k] = static_cast<char>(entry.name[k]);
                        }
                    }
                    if (!visit(c))
                    {
                        return true;
                    }
                }
                if (produced < want)
                {
                    break; // the end of the directory
                }
                start += want;
            }
            return true;
        };
        BuildDriveIndex("/duetfs", df::kRootNodeId, read_dir, &g_scratch);
    }
    g_walked = now;

    CompositorLock();
    const bool newly_partial = g_published.complete && !g_scratch.complete;
    g_published = g_scratch;
    CompositorUnlock();
    if (newly_partial)
    {
        // The search shows the first kDriveIndexMaxEntries names only.
        KLOG_DEBUG_V("drive-index", "main drive has names the search index does not list; listed", g_scratch.count);
    }
}

const DriveIndex& DriveIndexPublished()
{
    return g_published;
}

} // namespace duetos::drivers::video
