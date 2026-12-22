// Tests for the per-tab page record the browser feeds to the Assistant, Save and
// the favicon lookup (kernel/apps/browser/page_source.h; review BA-1, BA-14).

#include "apps/browser/page_source.h"
#include "host_test_helper.h"

#include <cstdlib>
#include <cstring>

namespace
{

using duetos::u32;
using duetos::u64;
using duetos::apps::browser::kMaxTabs;
using duetos::apps::browser::PageSource;
using duetos::apps::browser::PageStore;

int g_live = 0; // allocations not yet freed
bool g_failAlloc = false;
bool g_freedWiped = true; // every freed block was zero

struct Header
{
    u64 bytes;
};

void* TestAlloc(u64 bytes)
{
    if (g_failAlloc)
        return nullptr;
    auto* h = static_cast<Header*>(std::malloc(sizeof(Header) + bytes));
    h->bytes = bytes;
    ++g_live;
    return h + 1;
}

void TestFree(void* ptr)
{
    Header* h = static_cast<Header*>(ptr) - 1;
    const auto* bytes = static_cast<const unsigned char*>(ptr);
    for (u64 i = 0; i < h->bytes; ++i)
    {
        if (bytes[i] != 0u)
            g_freedWiped = false;
    }
    --g_live;
    std::free(h);
}

bool Holds(const PageSource* rec, const char* url, const char* body)
{
    return rec != nullptr && std::strcmp(rec->url, url) == 0 && rec->len == std::strlen(body) &&
           (rec->len == 0 || std::memcmp(rec->bytes, body, rec->len) == 0);
}

void Load(PageStore& store, u32 tab, const char* url, const char* body, u32 truncatedKib = 0)
{
    store.SetUrl(tab, url);
    EXPECT_TRUE(store.SetSource(tab, body, static_cast<u32>(std::strlen(body)), truncatedKib));
}

// Switching back to a tab gives that tab's page, not the last one fetched.
void TestEachTabKeepsItsOwnPage()
{
    PageStore store(TestAlloc, TestFree);
    Load(store, 1, "https://a.example/", "<p>alpha</p>");
    Load(store, 2, "https://b.example/", "<p>bravo bravo</p>", 384);
    EXPECT_TRUE(Holds(store.Find(1), "https://a.example/", "<p>alpha</p>"));
    EXPECT_TRUE(Holds(store.Find(2), "https://b.example/", "<p>bravo bravo</p>"));
    EXPECT_EQ(store.Find(1)->truncatedKib, 0u);
    EXPECT_EQ(store.Find(2)->truncatedKib, 384u);
    // Tab id 0 is the default tab, not "no tab".
    EXPECT_TRUE(store.Find(0) == nullptr);
    Load(store, 0, "duet://welcome", "hi");
    EXPECT_TRUE(Holds(store.Find(0), "duet://welcome", "hi"));
    EXPECT_EQ(g_live, 3);

    // A navigation drops the old source at once (a failed load has none).
    store.SetUrl(1, "https://nope.example/");
    EXPECT_TRUE(Holds(store.Find(1), "https://nope.example/", ""));
    EXPECT_EQ(g_live, 2);

    store.Drop(2);
    EXPECT_TRUE(store.Find(2) == nullptr);
    store.Clear();
    EXPECT_TRUE(store.Find(0) == nullptr);
    EXPECT_TRUE(store.Find(1) == nullptr);
    EXPECT_EQ(g_live, 0);
    EXPECT_TRUE(g_freedWiped);
}

void TestLimits()
{
    PageStore store(TestAlloc, TestFree);
    for (u32 tab = 1; tab <= kMaxTabs; ++tab)
        Load(store, tab, "https://x.example/", "x");
    // No slot left for one more; a dropped tab frees its slot.
    EXPECT_FALSE(store.SetSource(kMaxTabs + 1, "y", 1, 0));
    store.Drop(3);
    EXPECT_TRUE(store.SetSource(kMaxTabs + 1, "y", 1, 0));

    // Out of memory leaves the tab with its address and no source.
    g_failAlloc = true;
    EXPECT_FALSE(store.SetSource(1, "zz", 2, 0));
    g_failAlloc = false;
    EXPECT_TRUE(Holds(store.Find(1), "https://x.example/", ""));

    // An over-long address is cut, still terminated.
    char longUrl[600];
    std::memset(longUrl, 'u', sizeof(longUrl) - 1);
    longUrl[sizeof(longUrl) - 1] = '\0';
    store.SetUrl(2, longUrl);
    EXPECT_EQ(std::strlen(store.Find(2)->url), sizeof(PageSource::url) - 1);
    store.Clear();
    EXPECT_EQ(g_live, 0);
    EXPECT_TRUE(g_freedWiped);
}

} // namespace

int main()
{
    TestEachTabKeepsItsOwnPage();
    TestLimits();
    return ::duetos_host_test::finish_main("browser_page_store");
}
