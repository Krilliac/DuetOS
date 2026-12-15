// Shared host-test stub for duetos::core::TraceScope (kernel/log/klog.h).
//
// Compiled once into the `host_trace_scope_stub` static library linked via
// `host_test_helper`, so any host test linking kernel TUs that use
// KLOG_TRACE_SCOPE resolves TraceScope without duplicating stubs. Referencing
// all four private members keeps Clang 22+ `-Werror,-Wunused-private-field`
// clean without modifying kernel/log/klog.h.

#include "log/klog.h"

namespace duetos::core
{

TraceScope::TraceScope(const char* subsystem, const char* name)
    : m_subsystem(subsystem), m_name(name), m_enter_us(0), m_slot(-1)
{
    (void)m_subsystem;
    (void)m_name;
    (void)m_enter_us;
    (void)m_slot;
}

TraceScope::~TraceScope()
{
    (void)m_subsystem;
    (void)m_name;
    (void)m_enter_us;
    (void)m_slot;
}

} // namespace duetos::core
