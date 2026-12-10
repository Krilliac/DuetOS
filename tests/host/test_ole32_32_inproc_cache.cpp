// test_ole32_32_inproc_cache.cpp - InprocServer32 resolution cache of the
// PE32 ole32 (userland/libs/ole32_32/ole32_32_clsreg.h):
//   * ThreadingModel parsing (case-insensitive; absent / unknown -> Single);
//   * per-CLSID caching with one shared module record per DLL;
//   * CoFreeUnusedLibraries bookkeeping: unload candidates are only the
//     modules exporting DllCanUnloadNow, and dropping a module forgets
//     every class cached against it (and nothing else);
//   * full tables: classes evict round robin, modules stop caching.

#include "host_test_helper.h"

#include <cstring>

#include "../../userland/libs/ole32_32/ole32_32_clsreg.h"

using namespace duetos_host_test;

namespace
{
Ole32Guid guid(unsigned n)
{
    Ole32Guid g = {0x10000000u + n, 0x2222, 0x3333, {1, 2, 3, 4, 5, 6, 7, static_cast<unsigned char>(n)}};
    return g;
}

int gco_a;
int gco_b;
int cuo_a;
} // namespace

int main()
{
    EXPECT_EQ(Ole32ParseThreadingModel(nullptr), OLE32_THREADING_SINGLE);
    EXPECT_EQ(Ole32ParseThreadingModel(""), OLE32_THREADING_SINGLE);
    EXPECT_EQ(Ole32ParseThreadingModel("Apartment"), OLE32_THREADING_APARTMENT);
    EXPECT_EQ(Ole32ParseThreadingModel("apartment"), OLE32_THREADING_APARTMENT);
    EXPECT_EQ(Ole32ParseThreadingModel("FREE"), OLE32_THREADING_FREE);
    EXPECT_EQ(Ole32ParseThreadingModel("Both"), OLE32_THREADING_BOTH);
    EXPECT_EQ(Ole32ParseThreadingModel("Neutral"), OLE32_THREADING_NEUTRAL);
    EXPECT_EQ(Ole32ParseThreadingModel("Apartmentx"), OLE32_THREADING_SINGLE);
    EXPECT_EQ(Ole32ParseThreadingModel("Single"), OLE32_THREADING_SINGLE);

    static Ole32InprocCache c;
    std::memset(&c, 0, sizeof(c));
    const Ole32Guid g1 = guid(1);
    const Ole32Guid g2 = guid(2);
    const Ole32Guid g3 = guid(3);
    void* got = nullptr;
    unsigned tm = 99;
    EXPECT_EQ(Ole32InprocLookup(&c, &g1, &got, &tm), 0);

    // Two classes from one DLL share a module record; a third from another DLL.
    const int m1 = Ole32InprocInsert(&c, &g1, "Server.dll", 0x10400000u, &gco_a, &cuo_a, OLE32_THREADING_BOTH);
    const int m2 = Ole32InprocInsert(&c, &g2, "SERVER.DLL", 0x10400000u, &gco_a, &cuo_a, OLE32_THREADING_APARTMENT);
    const int m3 = Ole32InprocInsert(&c, &g3, "other.dll", 0x10500000u, &gco_b, nullptr, OLE32_THREADING_SINGLE);
    EXPECT_TRUE(m1 >= 0);
    EXPECT_EQ(m1, m2);
    EXPECT_TRUE(m3 >= 0 && m3 != m1);
    EXPECT_EQ(Ole32InprocLookup(&c, &g1, &got, &tm), 1);
    EXPECT_TRUE(got == &gco_a);
    EXPECT_EQ(tm, OLE32_THREADING_BOTH);
    EXPECT_EQ(Ole32InprocLookup(&c, &g2, &got, &tm), 1);
    EXPECT_EQ(tm, OLE32_THREADING_APARTMENT);
    EXPECT_EQ(Ole32InprocLookup(&c, &g3, &got, nullptr), 1);
    EXPECT_TRUE(got == &gco_b);

    // Re-inserting a cached CLSID updates in place (no duplicate entries).
    EXPECT_EQ(Ole32InprocInsert(&c, &g1, "Server.dll", 0x10400000u, &gco_a, &cuo_a, OLE32_THREADING_FREE), m1);
    EXPECT_EQ(Ole32InprocLookup(&c, &g1, &got, &tm), 1);
    EXPECT_EQ(tm, OLE32_THREADING_FREE);
    unsigned cls_entries = 0;
    for (unsigned i = 0; i < OLE32_INPROC_MAX; ++i)
        cls_entries += (c.cls[i].module != 0) ? 1u : 0u;
    EXPECT_EQ(cls_entries, 3u);

    // Only the module exporting DllCanUnloadNow is a candidate.
    unsigned idx[OLE32_INPROC_MAX];
    unsigned base[OLE32_INPROC_MAX];
    void* cuo[OLE32_INPROC_MAX];
    EXPECT_EQ(Ole32InprocUnloadCandidates(&c, idx, base, cuo, OLE32_INPROC_MAX), 1u);
    EXPECT_EQ(idx[0], static_cast<unsigned>(m1));
    EXPECT_EQ(base[0], 0x10400000u);
    EXPECT_TRUE(cuo[0] == &cuo_a);

    // A stale base (module re-resolved meanwhile) is not dropped.
    EXPECT_EQ(Ole32InprocDropModule(&c, idx[0], 0x10600000u), 0);
    EXPECT_EQ(Ole32InprocDropModule(&c, idx[0], base[0]), 1);
    EXPECT_EQ(Ole32InprocLookup(&c, &g1, &got, &tm), 0);
    EXPECT_EQ(Ole32InprocLookup(&c, &g2, &got, &tm), 0);
    EXPECT_EQ(Ole32InprocLookup(&c, &g3, &got, &tm), 1);
    EXPECT_EQ(Ole32InprocDropModule(&c, idx[0], base[0]), 0);
    EXPECT_EQ(Ole32InprocDropModule(&c, OLE32_INPROC_MAX, 0), 0);

    // Bad inputs are not cached.
    EXPECT_EQ(Ole32InprocInsert(&c, &g1, "", 1, &gco_a, nullptr, 0), -1);
    EXPECT_EQ(Ole32InprocInsert(&c, &g1, "x.dll", 1, nullptr, nullptr, 0), -1);
    char longname[OLE32_INPROC_NAME_MAX + 1];
    std::memset(longname, 'a', sizeof(longname) - 1);
    longname[sizeof(longname) - 1] = '\0';
    EXPECT_EQ(Ole32InprocInsert(&c, &g1, longname, 1, &gco_a, nullptr, 0), -1);

    // Class table full: round-robin eviction keeps the newest entry.
    std::memset(&c, 0, sizeof(c));
    for (unsigned i = 0; i < OLE32_INPROC_MAX; ++i)
    {
        const Ole32Guid g = guid(100 + i);
        EXPECT_TRUE(Ole32InprocInsert(&c, &g, "s.dll", 0x10400000u, &gco_a, nullptr, 0) >= 0);
    }
    const Ole32Guid extra = guid(200);
    EXPECT_TRUE(Ole32InprocInsert(&c, &extra, "s.dll", 0x10400000u, &gco_a, nullptr, 0) >= 0);
    EXPECT_EQ(Ole32InprocLookup(&c, &extra, &got, nullptr), 1);
    const Ole32Guid first = guid(100);
    EXPECT_EQ(Ole32InprocLookup(&c, &first, &got, nullptr), 0);

    // Module table full: a new DLL is simply not cached.
    std::memset(&c, 0, sizeof(c));
    char name[16];
    for (unsigned i = 0; i < OLE32_INPROC_MAX; ++i)
    {
        std::memset(name, 0, sizeof(name));
        name[0] = 'm';
        name[1] = static_cast<char>('a' + i);
        const Ole32Guid g = guid(300 + i);
        EXPECT_TRUE(Ole32InprocInsert(&c, &g, name, 0x10000000u + i, &gco_a, nullptr, 0) >= 0);
    }
    const Ole32Guid late = guid(400);
    EXPECT_EQ(Ole32InprocInsert(&c, &late, "late.dll", 0x20000000u, &gco_b, nullptr, 0), -1);
    EXPECT_EQ(Ole32InprocLookup(&c, &late, &got, nullptr), 0);

    return finish_main("ole32_32_inproc_cache");
}
