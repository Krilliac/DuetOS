#pragma once

#include "apps/browser/tab_strip.h"
#include "crypto/wipe.h"
#include "util/types.h"

/*
 * DuetOS browser -- PageStore: what each tab is showing, keyed by tab id.
 *
 * A record holds the tab's committed URL (never the URL bar's edit buffer) and
 * the page source that URL produced, so the Assistant, Save and the favicon
 * lookup read the same page the tab displays, including after a tab switch.
 *
 * Ownership: the store owns every `bytes` allocation and wipes it before
 * freeing. A `PageSource*` from Find() is borrowed: it is invalidated by the
 * next SetUrl / SetSource / Drop / Clear.
 * Thread affinity: none of its own; the browser calls it under CompositorLock.
 * No destructor (the kernel instance is a global): call Clear().
 */

namespace duetos::apps::browser
{

struct PageSource
{
    duetos::u32 tabId = 0;
    bool used = false; // tab id 0 is a valid tab (the default JS DOM tab)
    char url[kTabUrlCap] = {};
    char* bytes = nullptr; // `len` bytes, not NUL-terminated
    duetos::u32 len = 0;
    duetos::u32 truncatedKib = 0; // > 0: the download limit cut the page here
};

class PageStore
{
  public:
    using AllocFn = void* (*)(duetos::u64 bytes);
    using FreeFn = void (*)(void* ptr);

    constexpr PageStore(AllocFn alloc, FreeFn release) : m_alloc(alloc), m_free(release) {}
    PageStore(const PageStore&) = delete;
    PageStore& operator=(const PageStore&) = delete;

    // Commit a new address for the tab and drop the source of the previous one.
    void SetUrl(duetos::u32 tabId, const char* url)
    {
        PageSource* rec = Slot(tabId);
        if (rec == nullptr)
            return;
        ReleaseBytes(*rec);
        duetos::u32 n = 0;
        for (; url != nullptr && url[n] != '\0' && n + 1 < kTabUrlCap; ++n)
            rec->url[n] = url[n];
        for (; n < kTabUrlCap; ++n)
            rec->url[n] = '\0';
    }

    // Copy the source of the tab's committed URL. One allocation of `len` bytes.
    // False (and the tab has no source) when out of memory or out of slots.
    bool SetSource(duetos::u32 tabId, const void* data, duetos::u32 len, duetos::u32 truncatedKib)
    {
        PageSource* rec = Slot(tabId);
        if (rec == nullptr)
            return false;
        ReleaseBytes(*rec);
        if (data == nullptr || len == 0)
            return true;
        char* copy = static_cast<char*>(m_alloc(len));
        if (copy == nullptr)
            return false;
        const char* src = static_cast<const char*>(data);
        for (duetos::u32 i = 0; i < len; ++i)
            copy[i] = src[i];
        rec->bytes = copy;
        rec->len = len;
        rec->truncatedKib = truncatedKib;
        return true;
    }

    const PageSource* Find(duetos::u32 tabId) const
    {
        for (const PageSource& rec : m_records)
        {
            if (rec.used && rec.tabId == tabId)
                return &rec;
        }
        return nullptr;
    }

    void Drop(duetos::u32 tabId)
    {
        for (PageSource& rec : m_records)
        {
            if (rec.used && rec.tabId == tabId)
                Release(rec);
        }
    }

    // Forget every tab (logout / user switch).
    void Clear()
    {
        for (PageSource& rec : m_records)
            Release(rec);
    }

  private:
    PageSource* Slot(duetos::u32 tabId)
    {
        PageSource* empty = nullptr;
        for (PageSource& rec : m_records)
        {
            if (rec.used && rec.tabId == tabId)
                return &rec;
            if (!rec.used && empty == nullptr)
                empty = &rec;
        }
        if (empty != nullptr)
        {
            empty->used = true;
            empty->tabId = tabId;
        }
        return empty;
    }

    void ReleaseBytes(PageSource& rec)
    {
        if (rec.bytes != nullptr)
        {
            duetos::crypto::VolatileZero(rec.bytes, rec.len);
            m_free(rec.bytes);
        }
        rec.bytes = nullptr;
        rec.len = 0;
        rec.truncatedKib = 0;
    }

    void Release(PageSource& rec)
    {
        ReleaseBytes(rec);
        duetos::crypto::VolatileZero(rec.url, sizeof(rec.url));
        rec.tabId = 0;
        rec.used = false;
    }

    AllocFn m_alloc;
    FreeFn m_free;
    PageSource m_records[kMaxTabs] = {};
};

} // namespace duetos::apps::browser
