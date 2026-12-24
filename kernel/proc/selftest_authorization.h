#pragma once

#include "core/panic.h"
#include "proc/process.h"

namespace duetos::core
{

/// A boot self-test that hands a hand-made Process to the file routes gives it
/// a live authorization context first, as every spawned process has. Without
/// one RecordFsChange reads a stale owner, fails closed and reports a kill.
/// The context holds no capability, so cap checks answer as for no context.
class ScopedSelfTestAuthorization final
{
  public:
    explicit ScopedSelfTestAuthorization(Process& process) : m_process(process)
    {
        if (!AuthorizationCreateTrusted(CapSetEmpty(), CapSetEmpty(), kTickBudgetTrusted, &m_process.authorization))
            Panic("proc/selftest", "no authorization context for a self-test process");
    }
    ~ScopedSelfTestAuthorization() { (void)AuthorizationRelease(&m_process.authorization); }

    ScopedSelfTestAuthorization(const ScopedSelfTestAuthorization&) = delete;
    ScopedSelfTestAuthorization& operator=(const ScopedSelfTestAuthorization&) = delete;

  private:
    Process& m_process;
};

} // namespace duetos::core
