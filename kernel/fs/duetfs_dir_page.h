#pragma once

#include "fs/duetfs.h"
#include "mm/kheap.h"

/*
 * Heap buffer for the pages of a DuetFS directory listing.
 *
 * Every duetfs_readdir call reads and checks the whole directory before it
 * returns a page, so a listing costs the number of pages times the size of the
 * directory. Walkers ask for large pages, which do not fit on a kernel stack.
 *
 * Context: a task that may sleep, as for duetfs_readdir itself.
 */

namespace duetos::fs::duetfs
{

class DirPage
{
  public:
    /// Room for `want` entries (at least 1). When the heap has no block that
    /// large, half as many, and so on down to about one block: a page that is
    /// smaller costs time, a listing that fails tells the caller that a file is
    /// not there. Below that size the filesystem itself has no buffer left.
    explicit DirPage(u32 want = kReaddirMaxEntries)
    {
        for (u32 n = want;; n /= 2u)
        {
            m_entries = static_cast<DirEntry*>(mm::KMalloc(sizeof(DirEntry) * n));
            if (m_entries != nullptr)
            {
                m_capacity = n;
                return;
            }
            if (n <= kMinEntries)
            {
                return;
            }
        }
    }
    ~DirPage()
    {
        if (m_entries != nullptr)
        {
            mm::KFree(m_entries);
        }
    }
    DirPage(const DirPage&) = delete;
    DirPage& operator=(const DirPage&) = delete;

    /// nullptr when there was no memory.
    [[nodiscard]] DirEntry* Entries() const { return m_entries; }
    [[nodiscard]] u32 Capacity() const { return m_capacity; }

  private:
    static constexpr u32 kMinEntries = kBlockSize / sizeof(DirEntry); // 51

    DirEntry* m_entries = nullptr;
    u32 m_capacity = 0;
};

} // namespace duetos::fs::duetfs
