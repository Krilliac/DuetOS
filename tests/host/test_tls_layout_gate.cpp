// Hosted model test for the Win32 static-TLS layout gate
// (kernel/proc/tls_layout_gate.h).
//
// The kernel protocol (pe_loader.cpp PeSetupRuntimeDllTls /
// PeRollbackRuntimeDllTls vs thread_syscall.cpp SetupPerThreadTlsCommitted)
// is modelled as atomic steps, each one lock section of the real code, and
// EVERY interleaving of one loader with two creating threads is enumerated.
// `published` stands for tls_modules[slot].active, `block[t]` for thread t's
// private TLS block + array pointer, `committed[t]` for
// win32_thread_tls_commit_gen[t] == generation.
//
// Ungated mode is the pre-gate protocol: a creator commits unconditionally
// and the loader fixes up the threads that were live (committed) when it
// scanned. It must show a violation — the race the old GAP in
// PeSetupRuntimeDllTls described. Gated mode must show none.

#include "host_test_helper.h"
#include "proc/tls_layout_gate.h"

#include <cstdio>
#include <string>
#include <unordered_set>

using duetos::u64;
using duetos::core::TlsLayoutBegin;
using duetos::core::TlsLayoutCanCommit;
using duetos::core::TlsLayoutEnd;
using duetos::core::TlsLayoutGate;
using duetos::core::TlsLayoutSnapshotAllowed;

namespace
{

constexpr unsigned kThreads = 2;
// Retry bound per creator. Paths that exceed it are pruned (not terminals).
constexpr unsigned kMaxRetries = 4;

enum class LoaderPlan
{
    Install,         // LoadLibrary of a static-TLS DLL
    Rollback,        // PeRollbackRuntimeDllTls of a published slot
    InstallRollback, // install, then the caller's batch rolls it back
};

struct Creator
{
    unsigned pc; // 0 snapshot gen, 1 snapshot layout, 2 commit, 3 done
    u64 gen;
    bool snap;
    unsigned retries;
};

struct State
{
    TlsLayoutGate gate;
    bool published;
    bool committed[kThreads];
    bool block[kThreads];
    bool fixup_set[kThreads]; // threads the loader captured for this change
    unsigned loader_pc;
    Creator c[kThreads];
};

struct Result
{
    unsigned terminals; // distinct terminal states
    unsigned violations;
    unsigned pruned;
    unsigned states; // distinct states visited
    std::unordered_set<std::string> seen;
};

// Every field that influences a future step, so two states with the same key
// have identical futures and need exploring once (a violation is reachable
// iff a violating terminal state is).
std::string Key(const State& s)
{
    std::string k;
    auto put = [&k](u64 v)
    {
        for (unsigned b = 0; b < 8; ++b)
            k.push_back(static_cast<char>((v >> (b * 8)) & 0xFF));
    };
    put(s.gate.gen);
    put(s.gate.busy);
    put(s.published);
    put(s.loader_pc);
    for (unsigned t = 0; t < kThreads; ++t)
    {
        put(s.committed[t]);
        put(s.block[t]);
        put(s.fixup_set[t]);
        put(s.c[t].pc);
        put(s.c[t].gen);
        put(s.c[t].snap);
        put(s.c[t].retries);
    }
    return k;
}

bool g_gated = true;

// Loader program, one atomic step per pc. Returns false when finished.
// Install:  Begin | capture | fixup t0 | fixup t1 | publish | End
// Rollback: Begin | capture | unpublish | fixup t0 | fixup t1 | End
bool LoaderStep(State& s, LoaderPlan plan)
{
    // InstallRollback runs the install program (pcs 0..5), then the
    // rollback program (pcs 6..11).
    unsigned pc = s.loader_pc;
    bool install = plan == LoaderPlan::Install || (plan == LoaderPlan::InstallRollback && pc < 6);
    if (plan == LoaderPlan::InstallRollback && pc >= 6)
        pc -= 6;
    if (plan != LoaderPlan::InstallRollback && pc >= 6)
        return false;
    if (plan == LoaderPlan::InstallRollback && s.loader_pc >= 12)
        return false;
    switch (pc)
    {
    case 0:
        if (g_gated)
            TlsLayoutBegin(s.gate);
        break;
    case 1:
        for (unsigned t = 0; t < kThreads; ++t)
            s.fixup_set[t] = s.committed[t];
        break;
    case 2:
        if (install)
        {
            if (s.fixup_set[0])
                s.block[0] = true;
        }
        else
        {
            s.published = false;
        }
        break;
    case 3:
        if (install)
        {
            if (s.fixup_set[1])
                s.block[1] = true;
        }
        else if (s.fixup_set[0])
        {
            s.block[0] = false;
        }
        break;
    case 4:
        if (install)
            s.published = true;
        else if (s.fixup_set[1])
            s.block[1] = false;
        break;
    case 5:
        if (g_gated)
            TlsLayoutEnd(s.gate);
        break;
    default:
        return false;
    }
    ++s.loader_pc;
    return true;
}

// Creator program (SetupPerThreadTlsCommitted). Returns false when finished
// or when the retry bound prunes the path.
bool CreatorStep(State& s, unsigned t, bool& pruned)
{
    Creator& c = s.c[t];
    switch (c.pc)
    {
    case 0:
        if (g_gated && !TlsLayoutSnapshotAllowed(s.gate))
        {
            if (++c.retries > kMaxRetries)
            {
                pruned = true;
                return false;
            }
            return true; // yield and retry
        }
        c.gen = s.gate.gen;
        c.pc = 1;
        return true;
    case 1:
        c.snap = s.published; // SnapshotTlsModules + build from it
        c.pc = 2;
        return true;
    case 2:
        if (!g_gated || TlsLayoutCanCommit(s.gate, c.gen))
        {
            s.block[t] = c.snap;
            s.committed[t] = true;
            c.pc = 3;
            return true;
        }
        if (++c.retries > kMaxRetries)
        {
            pruned = true;
            return false;
        }
        c.pc = 0; // discard the stale build, rebuild
        return true;
    default:
        return false;
    }
}

bool LoaderDone(const State& s, LoaderPlan plan)
{
    return s.loader_pc >= (plan == LoaderPlan::InstallRollback ? 12u : 6u);
}

void Explore(const State& s, LoaderPlan plan, Result& r)
{
    if (!r.seen.insert(Key(s)).second)
        return;
    ++r.states;
    bool any = false;
    if (!LoaderDone(s, plan))
    {
        State n = s;
        if (LoaderStep(n, plan))
        {
            any = true;
            Explore(n, plan, r);
        }
    }
    for (unsigned t = 0; t < kThreads; ++t)
    {
        if (s.c[t].pc == 3)
            continue;
        State n = s;
        bool pruned = false;
        if (CreatorStep(n, t, pruned))
        {
            any = true;
            Explore(n, plan, r);
        }
        else if (pruned)
        {
            any = true;
            ++r.pruned;
        }
    }
    if (any)
        return;
    // Terminal: every committed thread must agree with the final layout.
    ++r.terminals;
    for (unsigned t = 0; t < kThreads; ++t)
    {
        if (s.committed[t] && s.block[t] != s.published)
        {
            ++r.violations;
            return;
        }
    }
}

Result Run(LoaderPlan plan, bool gated)
{
    g_gated = gated;
    State s{};
    // A rollback starts from a published slot that every (no) committed
    // thread already carries.
    s.published = plan == LoaderPlan::Rollback;
    Result r{0, 0, 0, 0, {}};
    Explore(s, plan, r);
    return r;
}

void TestDocumentedInterleaving()
{
    TlsLayoutGate g{};
    const u64 creator_gen = g.gen; // creator snapshot: slot not published
    TlsLayoutBegin(g);             // loader scan skips the uncommitted creator
    EXPECT_FALSE(TlsLayoutSnapshotAllowed(g));
    EXPECT_FALSE(TlsLayoutCanCommit(g, creator_gen)); // no commit mid-change
    TlsLayoutEnd(g);                                  // loader published
    EXPECT_FALSE(TlsLayoutCanCommit(g, creator_gen)); // stale snapshot refused
    EXPECT_TRUE(TlsLayoutCanCommit(g, g.gen));        // rebuild commits
}

void TestNesting()
{
    TlsLayoutGate g{};
    TlsLayoutBegin(g);
    TlsLayoutBegin(g);
    TlsLayoutEnd(g);
    EXPECT_EQ(g.busy, 1u);
    EXPECT_FALSE(TlsLayoutSnapshotAllowed(g));
    TlsLayoutEnd(g);
    EXPECT_TRUE(TlsLayoutSnapshotAllowed(g));
    TlsLayoutEnd(g); // unbalanced End never underflows
    EXPECT_EQ(g.busy, 0u);
}

void TestExhaustive()
{
    const LoaderPlan plans[] = {LoaderPlan::Install, LoaderPlan::Rollback, LoaderPlan::InstallRollback};
    const char* names[] = {"install", "rollback", "install+rollback"};
    for (unsigned i = 0; i < 3; ++i)
    {
        const Result ungated = Run(plans[i], false);
        const Result gated = Run(plans[i], true);
        std::printf("tls_layout_gate %s: ungated states=%u terminals=%u violations=%u | gated states=%u "
                    "terminals=%u violations=%u pruned=%u\n",
                    names[i], ungated.states, ungated.terminals, ungated.violations, gated.states, gated.terminals,
                    gated.violations, gated.pruned);
        // The model must actually explore (a broken enumerator passes nothing).
        EXPECT_TRUE(ungated.states > 100u);
        EXPECT_TRUE(gated.states > 100u);
        EXPECT_TRUE(gated.terminals > 1u);
        // Pre-gate protocol: the race exists.
        EXPECT_TRUE(ungated.violations > 0u);
        // Gated protocol: no interleaving leaves a committed thread with a
        // layout that disagrees with the published one.
        EXPECT_EQ(gated.violations, 0u);
    }
}

} // namespace

int main()
{
    TestDocumentedInterleaving();
    TestNesting();
    TestExhaustive();
    return duetos_host_test::finish_main("tls_layout_gate");
}
