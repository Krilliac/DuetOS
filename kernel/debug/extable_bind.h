#pragma once

#include "debug/extable.h"
#include "util/types.h"

/*
 * DuetOS - bind a code region to a fault domain via the kernel
 * exception table.
 *
 * The bare `KernelExtableRegisterWithDomain(start, end, fixup, tag,
 * domain_id)` API takes raw VAs. This header resolves them from asm
 * labels.
 *
 * The fixup is a RESUME LABEL, not a function. On a kernel-mode #PF /
 * #GP whose RIP lands inside [begin, end) the trap dispatcher only
 * rewrites RIP to the fixup and iretq's: no call frame is synthesised,
 * so execution continues on the bound function's own RSP / RBP. A C++
 * function used as the fixup would run its prologue and then `ret`
 * through the bound function's frame (into a saved RBP or a local).
 * And a compiled access placed between two separate asm statements is
 * not pinned between them: the compiler may schedule it outside the
 * region. So the begin label, the faulting instruction(s), the end
 * label and the fixup label are emitted from ONE asm statement, the
 * shape mm/user_copy.S uses for `__copy_user_fault_fixup`:
 *
 *     [[gnu::noinline]] u64 ReadGuarded(const u64* p)
 *     {
 *         u64 v = 0;
 *         asm volatile(".local _extbind_my_region_begin, _extbind_my_region_end, _extbind_my_region_fixup\n"
 *                      "_extbind_my_region_begin:\n"
 *                      "movq (%1), %0\n"
 *                      "_extbind_my_region_end:\n"
 *                      "jmp 1f\n"
 *                      "_extbind_my_region_fixup:\n"
 *                      "xorl %k0, %k0\n"   // fixup: report "failed" in-frame
 *                      "1:\n"
 *                      : "=&r"(v) : "r"(p) : "memory");
 *         return v;
 *     }
 *
 *     bool InitMyDomain()
 *     {
 *         const auto dom = duetos::security::RegisterDriverDomain("my", &MyInit, &MyTeardown);
 *         return dom != duetos::core::kFaultDomainInvalid &&
 *                EXTABLE_BIND_REGISTER_LABEL(my_region, dom, "my.region");
 *     }
 *
 * The labels must be named `_extbind_<name>_begin` / `_end` / `_fixup`.
 * The function hosting them must not be inlined or cloned (a duplicate
 * label is an assembler error, never a silent bug). A caller MUST NOT
 * execute a bound region whose registration returned false: the fault
 * would then be an unrecoverable kernel trap.
 *
 * After the fixup the domain is marked for restart; the heartbeat drains
 * it (FaultReactDrainPending dumps the domain, FaultDomainTick runs
 * teardown + init) on its next beat. Reference user:
 * kernel/test/inject_domain_fault.cpp (smoke=domain-fault).
 *
 * Context: kernel. Register at subsystem init time, AFTER the domain is
 * registered so domain_id is valid.
 */

namespace duetos::debug
{

/// Register a region [rip_start, rip_end) with `domain_id`. Thin
/// wrapper around `KernelExtableRegisterWithDomain` so call sites
/// can pass label-derived addresses without knowing the longer
/// API name. Returns false if the table is full or the args
/// malformed.
inline bool ExtableBindRegion(u64 rip_start, u64 rip_end, u64 fixup_rip, const char* tag, u32 domain_id)
{
    return ::duetos::debug::KernelExtableRegisterWithDomain(rip_start, rip_end, fixup_rip, tag, domain_id);
}

} // namespace duetos::debug

// Resolve `_extbind_<name>_begin` / `_end` / `_fixup` (labels emitted by
// one asm statement, see above) and register the region with `domain_id`.
// Evaluates to the bool from ExtableBindRegion: false when the extable is
// full or the arguments are malformed, in which case the region must not run.
#define EXTABLE_BIND_REGISTER_LABEL(name, domain_id, tag)                                                              \
    (                                                                                                                  \
        [&]() -> bool                                                                                                  \
        {                                                                                                              \
            ::duetos::u64 _b = 0;                                                                                      \
            ::duetos::u64 _e = 0;                                                                                      \
            ::duetos::u64 _f = 0;                                                                                      \
            __asm__ volatile("leaq _extbind_" #name "_begin(%%rip), %0\n"                                              \
                             "leaq _extbind_" #name "_end(%%rip), %1\n"                                                \
                             "leaq _extbind_" #name "_fixup(%%rip), %2\n"                                              \
                             : "=r"(_b), "=r"(_e), "=r"(_f));                                                          \
            return ::duetos::debug::ExtableBindRegion(_b, _e, _f, (tag), static_cast<::duetos::u32>(domain_id));       \
        }())
