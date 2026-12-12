#pragma once

#include "security/guard.h"
#include "util/types.h"

/*
 * DuetOS security guard - boot mode resolution and the gate decision
 * table (deep-pass A-S8).
 *
 * Pure freestanding header (host-testable): no globals, no allocation,
 * no logging. guard.cpp calls these; tests/host exercises the same code.
 *
 * Boot mode. The guard used to boot in Advisory, where a Deny verdict is
 * logged and the image loads anyway. The default is now Enforce. The only
 * way to boot weaker is an explicit operator token on the kernel command
 * line, `guard=advisory`, which guard.cpp logs as an operator override.
 * `guard=enforce` is accepted for symmetry. Any other `guard=` value is
 * rejected (the default stays in force) and reported so a typo cannot
 * silently weaken or strengthen the boot. There is deliberately no
 * cmdline `guard=off`: Off stays a runtime-only operator choice (shell
 * `guard off`).
 *
 * Gate decision. In Enforce, Warn and Deny verdicts go to the prompt,
 * which default-denies on timeout. One narrow exception: a Warn verdict
 * on an image whose bytes lie entirely inside the kernel's own read-only
 * image (.rodata, i.e. a binary compiled into the kernel such as the
 * generated ramfs PEs) is allowed without a prompt. Those bytes have the
 * same provenance as the kernel itself, so a heuristic Warn on them (for
 * example PE_NO_IMPORTS on the freestanding hello PE) carries no
 * information the kernel image does not already. A Deny verdict on such
 * an image is still prompted and default-denied.
 *
 * Context: any. Thread-safety: all functions are pure.
 */

namespace duetos::security
{

enum class GuardBootModeSource : u8
{
    Default,         // no guard= token: Enforce
    OperatorCmdline, // a valid guard=advisory|enforce token
    RejectedCmdline, // guard=<unknown>; default kept
};

struct GuardBootModeResolution
{
    Mode mode = Mode::Enforce;
    GuardBootModeSource source = GuardBootModeSource::Default;
};

namespace detail
{

[[nodiscard]] constexpr bool GuardBootTokenEq(const char* a, u64 alen, const char* b) noexcept
{
    u64 i = 0;
    for (; i < alen; ++i)
    {
        if (b[i] == '\0' || a[i] != b[i])
            return false;
    }
    return b[i] == '\0';
}

} // namespace detail

/// Resolve the boot-time guard mode from the kernel command line.
/// `cmdline` may be null (treated as empty). Tokens are separated by
/// spaces or tabs; the last `guard=` token wins, matching the other
/// boot policy parsers.
[[nodiscard]] constexpr GuardBootModeResolution GuardResolveBootMode(const char* cmdline) noexcept
{
    GuardBootModeResolution res{};
    if (cmdline == nullptr)
        return res;
    constexpr const char kKey[] = "guard=";
    constexpr u64 kKeyLen = sizeof(kKey) - 1u;
    const char* p = cmdline;
    while (*p != '\0')
    {
        while (*p == ' ' || *p == '\t')
            ++p;
        if (*p == '\0')
            break;
        const char* tok = p;
        while (*p != '\0' && *p != ' ' && *p != '\t')
            ++p;
        const u64 len = static_cast<u64>(p - tok);
        bool key_match = len >= kKeyLen;
        for (u64 i = 0; key_match && i < kKeyLen; ++i)
        {
            if (tok[i] != kKey[i])
                key_match = false;
        }
        if (!key_match)
            continue;
        const char* val = tok + kKeyLen;
        const u64 vlen = len - kKeyLen;
        if (detail::GuardBootTokenEq(val, vlen, "advisory"))
        {
            res.mode = Mode::Advisory;
            res.source = GuardBootModeSource::OperatorCmdline;
        }
        else if (detail::GuardBootTokenEq(val, vlen, "enforce"))
        {
            res.mode = Mode::Enforce;
            res.source = GuardBootModeSource::OperatorCmdline;
        }
        else
        {
            res.mode = Mode::Enforce;
            res.source = GuardBootModeSource::RejectedCmdline;
        }
    }
    return res;
}

enum class GateAction : u8
{
    Allow,         // load proceeds
    AllowAdvisory, // load proceeds, but only because the operator chose Advisory: log "would DENY"
    Prompt,        // ask the operator; the prompt default-denies on timeout
    Deny,          // refuse without asking
};

/// The gate's decision table. `kernel_image_bytes` is true only when the
/// image bytes lie entirely inside the kernel's read-only image.
[[nodiscard]] constexpr GateAction GuardGateDecision(Verdict verdict, Mode mode, bool kernel_image_bytes) noexcept
{
    if (mode == Mode::Off)
        return GateAction::Allow;
    switch (verdict)
    {
    case Verdict::Allow:
        return GateAction::Allow;
    case Verdict::Warn:
        if (mode == Mode::Advisory)
            return GateAction::Allow;
        if (mode == Mode::Enforce)
            return kernel_image_bytes ? GateAction::Allow : GateAction::Prompt;
        return GateAction::Deny;
    case Verdict::Deny:
        if (mode == Mode::Advisory)
            return GateAction::AllowAdvisory;
        if (mode == Mode::Enforce)
            return GateAction::Prompt;
        return GateAction::Deny;
    default:
        // Unknown verdict or mode value: fail closed.
        return GateAction::Deny;
    }
}

/// Overflow-safe "is [bytes, bytes+size) inside [lo, hi)" check.
[[nodiscard]] inline bool GuardBytesWithin(const u8* bytes, u64 size, const u8* lo, const u8* hi) noexcept
{
    if (bytes == nullptr || size == 0 || lo == nullptr || hi == nullptr)
        return false;
    const u64 b = reinterpret_cast<u64>(bytes);
    const u64 l = reinterpret_cast<u64>(lo);
    const u64 h = reinterpret_cast<u64>(hi);
    if (h <= l || b < l || b >= h)
        return false;
    return size <= h - b;
}

/// Who may answer a guard prompt (deep-pass review): only an authenticated
/// admin session with the login gate / lock screen down. Anyone else gets a
/// default-deny without a prompt, so a non-admin cannot approve a Deny
/// verdict by pressing a key, and nothing can be approved at the login gate.
[[nodiscard]] constexpr bool GuardPromptAuthorized(bool authenticated, bool admin, bool login_gate_active) noexcept
{
    return authenticated && admin && !login_gate_active;
}

enum class PromptKeyResult : u8
{
    Pending,
    Deny,
    AllowOnce,
    AllowAlways,
};

/// Prompt key state machine. Allow needs an explicit two-key sequence
/// (`y` or `a`, then Enter); any other key disarms. `n` denies at once.
/// Keys arriving before the prompt has `settled` (typed-ahead or buffered
/// before the prompt appeared) are ignored, except `n`.
struct GuardPromptKeys
{
    u8 armed = 0; // 0 = nothing, 1 = allow once, 2 = allow always

    [[nodiscard]] constexpr PromptKeyResult Feed(char key, bool settled) noexcept
    {
        if (key == 'n' || key == 'N')
            return PromptKeyResult::Deny;
        if (key == 0 || !settled)
            return PromptKeyResult::Pending;
        if (key == 'y' || key == 'Y')
        {
            armed = 1;
            return PromptKeyResult::Pending;
        }
        if (key == 'a' || key == 'A')
        {
            armed = 2;
            return PromptKeyResult::Pending;
        }
        if (key == '\r' || key == '\n')
        {
            const u8 was = armed;
            armed = 0;
            if (was == 1)
                return PromptKeyResult::AllowOnce;
            if (was == 2)
                return PromptKeyResult::AllowAlways;
            return PromptKeyResult::Pending;
        }
        armed = 0;
        return PromptKeyResult::Pending;
    }
};

} // namespace duetos::security
