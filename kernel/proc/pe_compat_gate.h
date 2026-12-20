#pragma once

#include "util/types.h"

/*
 * DuetOS - PE-compat smoke battery: row gating.
 *
 * Split out of proc/ring3_smoke.cpp so the policy is a pure function the
 * hosted tests can pin (tests/host/test_pe_compat_gate.cpp).
 *
 * Two classes of row:
 *   - Embedded rows: the image bytes are compiled into the kernel, so the
 *     build vouches for them. Their PeCompatGate decides when they run.
 *   - Disk-sourced rows (PE_COMPAT_DISK): the image is read off whatever
 *     FAT32 volume is attached. Those bytes are unauthenticated, so the row
 *     runs ONLY when the operator explicitly asked for the ring3 smoke
 *     harness (smoke=ring3) AND the boot is under an emulator. It never runs
 *     on a default (profile=None) boot and never on bare metal, whatever its
 *     PeCompatGate says. Otherwise anyone who can attach a USB stick gets
 *     pre-login code execution (opus-sec-authz:2).
 *
 * Context: pure, no state; callable from any context.
 */

namespace duetos::core
{

/// When an embedded battery row is allowed to spawn.
enum class PeCompatGate : u8
{
    Always,      // every battery run (emulator and bare metal)
    BareMetal,   // !arch::IsEmulator() only - the surface-coverage zoo
    ProfileNone, // smoke-profile None only (screenshot-harness boots)
};

struct PeCompatRunContext
{
    bool emulator;               // arch::IsEmulator()
    bool profile_none;           // SmokeProfileGet() == SmokeProfile::None
    bool explicit_ring3_profile; // SmokeProfileGet() == SmokeProfile::Ring3 (smoke=ring3)
};

constexpr bool PeCompatRowEnabled(PeCompatGate gate, bool disk_sourced, const PeCompatRunContext& ctx)
{
    if (disk_sourced)
    {
        return ctx.emulator && ctx.explicit_ring3_profile;
    }
    switch (gate)
    {
    case PeCompatGate::Always:
        return true;
    case PeCompatGate::BareMetal:
        return !ctx.emulator;
    case PeCompatGate::ProfileNone:
        return ctx.profile_none;
    }
    return false;
}

} // namespace duetos::core
