#include "drivers/video/drive_index.h"

#include "apps/files_path.h"
#include "drivers/video/widget.h"
#include "fs/duetfs.h"
#include "log/klog.h"

/*
 * Kernel half of the main-drive name index (drive_index.h).
 *
 * Ownership: g_scratch belongs to the UI-ticker task (the only caller of
 * DriveIndexRefresh); g_published is compositor-lock state. Neither is
 * allocated: two fixed tables of about 1.8 KiB each.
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

} // namespace

void DriveIndexRefresh()
{
    namespace df = duetos::fs::duetfs;
    g_scratch.count = 0u;
    g_scratch.complete = true;
    if (df::IsBootMounted())
    {
        const df::Device dev = df::DeviceForMountHandle(df::BootHandle());
        const auto read_dir = [&dev](u32 dir_node, u32 start, DriveDirChild* out, u32 max, u32* got) -> bool
        {
            df::DirEntry batch[4];
            const usize want = (max < 4u) ? max : 4u;
            usize produced = 0;
            *got = 0u;
            if (df::duetfs_readdir(&dev, dir_node, start, batch, want, &produced) != df::kStatusOk)
            {
                return false;
            }
            for (usize i = 0; i < produced && i < want; ++i)
            {
                DriveDirChild& c = out[i];
                c = {};
                c.node = batch[i].node_id;
                c.is_dir = batch[i].kind == df::kKindDir;
                // A symlink (or any other kind) keeps its slot, so the
                // paging stays in step, but has no name the walk lists.
                const bool listed = batch[i].kind == df::kKindDir || batch[i].kind == df::kKindFile;
                if (listed && batch[i].name_len < kDriveIndexNameCap)
                {
                    c.name_len = batch[i].name_len;
                    for (u32 k = 0; k < c.name_len; ++k)
                    {
                        c.name[k] = static_cast<char>(batch[i].name[k]);
                    }
                }
            }
            *got = static_cast<u32>((produced < want) ? produced : want);
            return true;
        };
        BuildDriveIndex("/duetfs", df::kRootNodeId, read_dir, &g_scratch);
    }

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
