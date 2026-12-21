#pragma once

#include "util/types.h"

/*
 * DuetOS — Win32 static-TLS layout gate.
 *
 * Orders a runtime static-TLS layout change (a LoadLibrary install of a
 * module with a TLS directory, or its rollback) against a new Win32
 * thread's TLS snapshot. The gate lives in Process (`tls_layout`) and both
 * fields are guarded by Process::static_tls_lock.
 *
 *   - A layout change calls TlsLayoutBegin on entry and TlsLayoutEnd on
 *     every exit (`busy` is a counter so changes may nest).
 *   - A creating thread reads `gen` while busy == 0, builds its TEB / TLS
 *     array / blocks from a snapshot of the published descriptors, and may
 *     mark itself committed only if TlsLayoutCanCommit(gate, gen) still
 *     holds under the lock; otherwise it discards the build and rebuilds.
 *
 * Consequence: no thread can commit while a change is in flight, and a
 * thread that commits after a change ended snapshotted after it. So the set
 * of committed threads a change must fix up (backfill on install, unwind on
 * rollback) is exactly the set committed before its TlsLayoutBegin, and the
 * loader can read it once under the lock.
 *
 * Ownership: plain value embedded in Process (zeroed with it). No locking of
 * its own; every call happens with static_tls_lock held. Pure and
 * freestanding, so tests/host/test_tls_layout_gate.cpp drives it directly.
 */

namespace duetos::core
{

struct TlsLayoutGate
{
    u64 gen;  // bumped on every Begin and End
    u32 busy; // layout changes in flight
    u32 _pad;
};

constexpr void TlsLayoutBegin(TlsLayoutGate& gate)
{
    ++gate.busy;
    ++gate.gen;
}

constexpr void TlsLayoutEnd(TlsLayoutGate& gate)
{
    if (gate.busy != 0)
        --gate.busy;
    ++gate.gen;
}

constexpr bool TlsLayoutSnapshotAllowed(const TlsLayoutGate& gate)
{
    return gate.busy == 0;
}

constexpr bool TlsLayoutCanCommit(const TlsLayoutGate& gate, u64 snapshot_gen)
{
    return gate.busy == 0 && gate.gen == snapshot_gen;
}

} // namespace duetos::core
