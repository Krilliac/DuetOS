// The remote-assistant worker writes its reply into the browser only while it
// holds CompositorLock, and only after checking, under that same hold, that no
// logout replaced the session while the query was on the network.
//
// Compiled verbatim from kernel/apps/browser.cpp: AssistantJob and
// AssistantWorker. The transport and the session are stand-ins that record the
// lock state they were called in. The session stand-in offers CommitRemoteReply
// only, so a worker that reaches into the reply any other way no longer compiles
// here.

#include "host_test_helper.h"

#include "apps/browser/assistant_backend.h"
#include "crypto/wipe.h"
#include "util/types.h"

#include <cstdlib>
#include <cstring>
#include <string>

namespace
{
int g_lock_depth = 0;
int g_lock_errors = 0;
int g_hold = 0; // one per CompositorLock(), to tie the check to the write

duetos::u32 g_session_epoch = 0;
int g_checked_in_hold = -1;
bool g_check_passed = false;

bool g_use_remote = true;
bool g_logout_during_query = false;
int g_queries = 0;
bool g_query_unlocked = false;

int g_commits = 0;
bool g_commit_locked = false;
bool g_commit_after_check = false;
bool g_commit_from_remote = false;
bool g_commit_null = false; // no text: the session shows its on-device answer
std::string g_commit_text;

void* g_job = nullptr;
int g_job_frees = 0;
bool g_job_scrubbed = false;
duetos::u64 g_job_size = 0;
int g_exits = 0;
} // namespace

namespace duetos::drivers::video
{
void CompositorLock()
{
    if (g_lock_depth != 0)
        ++g_lock_errors;
    ++g_lock_depth;
    ++g_hold;
}
void CompositorUnlock()
{
    if (g_lock_depth != 1)
        ++g_lock_errors;
    --g_lock_depth;
}
} // namespace duetos::drivers::video

namespace duetos::mm
{
void KFree(void* p)
{
    if (p == g_job)
    {
        ++g_job_frees;
        const auto* b = static_cast<const unsigned char*>(p);
        g_job_scrubbed = true;
        for (duetos::u64 i = 0; i < g_job_size; ++i)
            g_job_scrubbed = g_job_scrubbed && (b[i] == 0u);
    }
    std::free(p);
}
} // namespace duetos::mm

namespace duetos::sched
{
void SchedExit()
{
    ++g_exits;
}
} // namespace duetos::sched

namespace duetos::apps::browser
{
// Declared by assistant_backend.h.
bool AssistantRemoteQuery(const char*, char* out, u32 cap)
{
    ++g_queries;
    g_query_unlocked = (g_lock_depth == 0);
    if (g_logout_during_query)
        ++g_session_epoch; // BrowserResetForLogout ran meanwhile
    if (!g_use_remote)
        return false;
    std::strncpy(out, "remote reply", cap - 1u);
    return true;
}
} // namespace duetos::apps::browser

namespace duetos::apps::browser
{
namespace
{
struct BrowserState
{
    bool assistant_in_flight;
};
BrowserState g_state{};

struct SessionStandIn
{
    void CommitRemoteReply(const char* text, bool fromRemote)
    {
        ++g_commits;
        g_commit_locked = (g_lock_depth == 1);
        g_commit_after_check = g_check_passed && g_checked_in_hold == g_hold;
        g_commit_from_remote = fromRemote;
        g_commit_null = (text == nullptr);
        g_commit_text = (text != nullptr) ? text : "";
    }
};
SessionStandIn g_assist_session{};

bool FetchEpochCurrentLocked(u32 epoch)
{
    const bool ok = (epoch == g_session_epoch);
    if (g_lock_depth == 1)
    {
        g_checked_in_hold = g_hold;
        g_check_passed = ok;
    }
    else
    {
        ++g_lock_errors;
    }
    return ok;
}
#include "browser_assistant_worker.inc"

void Run(bool use_remote, bool logout_during_query)
{
    g_lock_depth = 0;
    g_lock_errors = 0;
    g_session_epoch = 9;
    g_checked_in_hold = -1;
    g_check_passed = false;
    g_use_remote = use_remote;
    g_logout_during_query = logout_during_query;
    g_queries = 0;
    g_query_unlocked = false;
    g_commits = 0;
    g_commit_locked = false;
    g_commit_after_check = false;
    g_commit_null = false;
    g_commit_text.clear();
    g_job_frees = 0;
    g_job_scrubbed = false;
    g_exits = 0;
    g_state.assistant_in_flight = true;

    AssistantJob* job = static_cast<AssistantJob*>(std::malloc(sizeof(AssistantJob)));
    std::memset(job, 'q', sizeof(*job));
    job->remotePrompt[sizeof(job->remotePrompt) - 1] = '\0';
    job->epoch = 9;
    g_job = job;
    g_job_size = sizeof(*job);
    AssistantWorker(job);

    // Every run: balanced lock, prompt wiped before its one free, worker exits.
    EXPECT_EQ(g_lock_errors, 0);
    EXPECT_EQ(g_lock_depth, 0);
    EXPECT_EQ(g_job_frees, 1);
    EXPECT_TRUE(g_job_scrubbed);
    EXPECT_EQ(g_exits, 1);
    EXPECT_EQ(g_queries, 1);
    EXPECT_TRUE(g_query_unlocked); // DNS / TLS never under CompositorLock
}

void TestRemoteReplyCommittedUnderLockAfterEpochCheck()
{
    Run(true, false);
    EXPECT_EQ(g_commits, 1);
    EXPECT_TRUE(g_commit_locked);
    EXPECT_TRUE(g_commit_after_check);
    EXPECT_TRUE(g_commit_from_remote);
    EXPECT_TRUE(g_commit_text == "remote reply");
    EXPECT_FALSE(g_state.assistant_in_flight);
}

// The session prepared its on-device answer when the question was submitted; no
// text asks it to show that, and nothing may be labelled as a remote reply.
void TestFailedQueryAsksForTheOnDeviceAnswer()
{
    Run(false, false);
    EXPECT_EQ(g_commits, 1);
    EXPECT_TRUE(g_commit_locked);
    EXPECT_TRUE(g_commit_after_check);
    EXPECT_FALSE(g_commit_from_remote);
    EXPECT_TRUE(g_commit_null);
    EXPECT_FALSE(g_state.assistant_in_flight);
}

void TestLogoutDuringQueryDropsTheReply()
{
    for (const bool use_remote : {true, false})
    {
        Run(use_remote, true);
        EXPECT_EQ(g_commits, 0);
        // The next session's flag is not the old worker's to clear.
        EXPECT_TRUE(g_state.assistant_in_flight);
    }
}

} // namespace
} // namespace duetos::apps::browser

int main()
{
    using namespace duetos::apps::browser;
    TestRemoteReplyCommittedUnderLockAfterEpochCheck();
    TestFailedQueryAsksForTheOnDeviceAnswer();
    TestLogoutDuringQueryDropsTheReply();
    return duetos_host_test::finish_main("browser_assistant_commit");
}
