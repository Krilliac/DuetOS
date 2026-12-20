#pragma once

#include "util/types.h"

/*
 * DuetOS - elevation-prompt origin formatting.
 *
 * Renders "pid <N>: <image name>" into `out` (always NUL-terminated when
 * cap > 0). The pid comes first so that truncation into the broker's
 * fixed deferred-origin slot (security/broker.h kBrokerOriginMax) keeps the
 * one field that identifies the requester. Bytes outside printable ASCII in
 * the name are shown as '?' so a crafted image name cannot inject control
 * characters into the prompt. Pure function, no locks, kernel- and
 * host-safe (opus-sec-authz:6).
 */

namespace duetos::security
{

inline void BrokerFormatOrigin(char* out, u32 cap, u64 pid, const char* name)
{
    if (out == nullptr || cap == 0)
        return;
    u32 o = 0;
    auto put = [&](char c)
    {
        if (o + 1 < cap)
            out[o++] = c;
    };
    put('p');
    put('i');
    put('d');
    put(' ');
    char digits[20];
    u32 nd = 0;
    do
    {
        digits[nd++] = static_cast<char>('0' + (pid % 10));
        pid /= 10;
    } while (pid != 0 && nd < sizeof(digits));
    while (nd > 0)
        put(digits[--nd]);
    put(':');
    put(' ');
    const char* n = (name != nullptr && name[0] != '\0') ? name : "(unnamed)";
    for (u32 i = 0; n[i] != '\0'; ++i)
    {
        const char c = n[i];
        put((c >= 0x20 && c <= 0x7E) ? c : '?');
    }
    out[o] = '\0';
}

} // namespace duetos::security
