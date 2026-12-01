// test_named_kobj_isolation.cpp — hosted unit test for scoped named KObject
// namespace isolation, capability gates, and per-domain eviction quotas
// (kernel/ipc/named_kobject_policy.h).

#include "host_test_helper.h"

#include <cstdint>

#include "ipc/named_kobject_policy.h"

using namespace duetos_host_test;
namespace ipc = duetos::ipc;

using duetos::u32;

namespace
{

void* TagPtr(u32 id)
{
    return reinterpret_cast<void*>(static_cast<std::uintptr_t>(0x1000u + id));
}

void TestPrefixParsingAndCapabilities()
{
    const ipc::NamedKObjectScope domain1 = ipc::MakeDomainNamedScope(1u, 10u);

    // Reject empty, null, oversize, bare prefixes, and nested separators.
    EXPECT_EQ(ipc::ParseAndAuthorizeNamedKObject(nullptr, domain1, false, false, false, true, true).status,
              ipc::NamedKObjectAuthStatus::InvalidName);
    EXPECT_EQ(ipc::ParseAndAuthorizeNamedKObject("", domain1, false, false, false, true, true).status,
              ipc::NamedKObjectAuthStatus::InvalidName);
    EXPECT_EQ(ipc::ParseAndAuthorizeNamedKObject("Global\\", domain1, false, false, false, true, true).status,
              ipc::NamedKObjectAuthStatus::InvalidName);
    EXPECT_EQ(ipc::ParseAndAuthorizeNamedKObject("Local\\", domain1, false, false, false, true, true).status,
              ipc::NamedKObjectAuthStatus::InvalidName);
    EXPECT_EQ(ipc::ParseAndAuthorizeNamedKObject("Global\\a\\b", domain1, false, false, false, true, true).status,
              ipc::NamedKObjectAuthStatus::InvalidName);
    EXPECT_EQ(ipc::ParseAndAuthorizeNamedKObject("bad/name", domain1, false, false, false, true, true).status,
              ipc::NamedKObjectAuthStatus::InvalidName);

    char max_len_name[ipc::kNamedKObjectMaxNameLen + 1]{};
    for (u32 i = 0u; i < ipc::kNamedKObjectMaxNameLen; ++i)
        max_len_name[i] = 'x';
    EXPECT_EQ(ipc::ParseAndAuthorizeNamedKObject(max_len_name, domain1, false, false, false, true, true).status,
              ipc::NamedKObjectAuthStatus::InvalidName);

    // Unprefixed and case-insensitive Local\ names canonicalize to the same
    // domain-scoped leaf name even for zero-cap processes.
    const auto unprefixed = ipc::ParseAndAuthorizeNamedKObject("AppLock", domain1, true, false, false, false, false);
    EXPECT_EQ(unprefixed.status, ipc::NamedKObjectAuthStatus::Allowed);
    EXPECT_TRUE(unprefixed.effective_scope == domain1);
    EXPECT_STREQ(unprefixed.canonical_name, "AppLock");

    const auto local_prefixed =
        ipc::ParseAndAuthorizeNamedKObject("lOcAl\\AppLock", domain1, true, false, false, false, false);
    EXPECT_EQ(local_prefixed.status, ipc::NamedKObjectAuthStatus::Allowed);
    EXPECT_TRUE(local_prefixed.effective_scope == unprefixed.effective_scope);
    EXPECT_STREQ(local_prefixed.canonical_name, "AppLock");

    // Global\ names require kCapDebug (`has_global_cap`).
    const auto global_denied =
        ipc::ParseAndAuthorizeNamedKObject("Global\\AppLock", domain1, false, false, false, false, true);
    EXPECT_EQ(global_denied.status, ipc::NamedKObjectAuthStatus::DeniedGlobalCap);

    const auto global_allowed =
        ipc::ParseAndAuthorizeNamedKObject("gLoBaL\\AppLock", domain1, false, false, false, true, true);
    EXPECT_EQ(global_allowed.status, ipc::NamedKObjectAuthStatus::Allowed);
    EXPECT_TRUE(global_allowed.effective_scope == ipc::MakeGlobalNamedScope());
    EXPECT_STREQ(global_allowed.canonical_name, "AppLock");

    // CreateMutex(..., bInitialOwner=1) requires kCapSpawnThread (`has_signal_cap`),
    // whereas OpenMutex (open_only=true) and Event/Semaphore do not trigger it.
    EXPECT_EQ(ipc::ParseAndAuthorizeNamedKObject("M", domain1, true, false, true, false, false).status,
              ipc::NamedKObjectAuthStatus::DeniedInitialOwnerCap);
    EXPECT_EQ(ipc::ParseAndAuthorizeNamedKObject("M", domain1, true, false, true, false, true).status,
              ipc::NamedKObjectAuthStatus::Allowed);
    EXPECT_EQ(ipc::ParseAndAuthorizeNamedKObject("M", domain1, true, true, true, false, false).status,
              ipc::NamedKObjectAuthStatus::Allowed);
    EXPECT_EQ(ipc::ParseAndAuthorizeNamedKObject("E", domain1, false, false, true, false, false).status,
              ipc::NamedKObjectAuthStatus::Allowed);
}

void TestScopedTableIsolationAndQuotas()
{
    ipc::NamedKObjectTable<void*, 8u, 2u> table{};
    const ipc::NamedKObjectScope domainA = ipc::MakeDomainNamedScope(1u, 10u);
    const ipc::NamedKObjectScope domainA_recycled = ipc::MakeDomainNamedScope(1u, 11u);
    const ipc::NamedKObjectScope domainB = ipc::MakeDomainNamedScope(2u, 10u);
    const ipc::NamedKObjectScope proc99 = ipc::MakeProcessFallbackNamedScope(99u);
    const ipc::NamedKObjectScope global_scope = ipc::MakeGlobalNamedScope();
    constexpr duetos::u8 kMutex = 0u;

    // 1. Register Global\ and Domain B entries first.
    const u32 g_slot = table.PickSlotForScope(global_scope);
    EXPECT_TRUE(g_slot < 8u);
    if (g_slot >= 8u)
        return;
    table.CommitSlot(g_slot, global_scope, kMutex, "SharedLock", TagPtr(1u));

    const u32 b_slot = table.PickSlotForScope(domainB);
    EXPECT_TRUE(b_slot < 8u);
    if (b_slot >= 8u)
        return;
    table.CommitSlot(b_slot, domainB, kMutex, "SharedLock", TagPtr(2u));

    // 2. Domain A registers its own "SharedLock" — must not collide with
    //    Domain B, Global\, recycled generation of slot 1, or proc fallback.
    const u32 a0 = table.PickSlotForScope(domainA);
    EXPECT_TRUE(a0 < 8u);
    if (a0 >= 8u)
        return;
    table.CommitSlot(a0, domainA, kMutex, "SharedLock", TagPtr(3u));

    const u32 hit_a = table.FindSlotIndex(domainA, kMutex, "SharedLock");
    const u32 hit_b = table.FindSlotIndex(domainB, kMutex, "SharedLock");
    const u32 hit_g = table.FindSlotIndex(global_scope, kMutex, "SharedLock");
    EXPECT_TRUE(hit_a < 8u && hit_b < 8u && hit_g < 8u);
    if (hit_a >= 8u || hit_b >= 8u || hit_g >= 8u)
        return;
    EXPECT_EQ(table.entries[hit_a].obj, TagPtr(3u));
    EXPECT_EQ(table.entries[hit_b].obj, TagPtr(2u));
    EXPECT_EQ(table.entries[hit_g].obj, TagPtr(1u));
    EXPECT_EQ(table.FindSlotIndex(domainA_recycled, kMutex, "SharedLock"), 8u);
    EXPECT_EQ(table.FindSlotIndex(proc99, kMutex, "SharedLock"), 8u);

    // 3. Per-domain quota enforcement: Domain A spams 5 more names; PerDomainCap=2
    //    must recycle only Domain A's own slots and leave Global\ and Domain B intact.
    for (u32 i = 0u; i < 5u; ++i)
    {
        char nm[16] = {'A', '_', static_cast<char>('0' + i), '\0'};
        const u32 s = table.PickSlotForScope(domainA);
        EXPECT_TRUE(s < 8u);
        if (s >= 8u)
            return;
        table.CommitSlot(s, domainA, kMutex, nm, TagPtr(10u + i));
    }
    EXPECT_EQ(table.FindSlotIndex(global_scope, kMutex, "SharedLock"), hit_g);
    EXPECT_EQ(table.FindSlotIndex(domainB, kMutex, "SharedLock"), hit_b);
    u32 domainA_count = 0u;
    for (u32 i = 0u; i < 8u; ++i)
    {
        if (table.entries[i].valid && table.entries[i].scope == domainA)
            ++domainA_count;
    }
    EXPECT_EQ(domainA_count, 2u);

    // 4. Exhaust remaining empty slots with distinct domains (C, D, E, F) so
    //    all 8 slots are occupied, then verify a brand-new unprivileged domain Z
    //    fails closed instead of evicting Global\ or sibling domains.
    for (u32 d = 3u; d <= 6u; ++d)
    {
        const ipc::NamedKObjectScope dom = ipc::MakeDomainNamedScope(d, 1u);
        const u32 s = table.PickSlotForScope(dom);
        EXPECT_TRUE(s < 8u);
        if (s >= 8u)
            return;
        table.CommitSlot(s, dom, kMutex, "Pinned", TagPtr(100u + d));
    }
    const ipc::NamedKObjectScope domainZ = ipc::MakeDomainNamedScope(7u, 1u);
    EXPECT_EQ(table.PickSlotForScope(domainZ), 8u);

    // 5. Meanwhile a privileged Global\ registration can reclaim the LRU non-global
    //    slot without clobbering existing Global\ entries.
    const u32 g2 = table.PickSlotForScope(global_scope);
    EXPECT_TRUE(g2 < 8u);
    if (g2 >= 8u)
        return;
    EXPECT_FALSE(table.entries[g2].scope.is_global);
    table.CommitSlot(g2, global_scope, kMutex, "KernelShared", TagPtr(999u));
    EXPECT_EQ(table.FindSlotIndex(global_scope, kMutex, "SharedLock"), hit_g);
}

} // namespace

int main()
{
    TestPrefixParsingAndCapabilities();
    TestScopedTableIsolationAndQuotas();
    return finish_main("named_kobj_isolation");
}
