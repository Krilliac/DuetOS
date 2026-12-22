#pragma once

#include "util/types.h"

/*
 * DuetOS browser: the part of an address that may go into a log line.
 *
 * A path, query or fragment can carry a session token or a password-reset
 * code, and "user:password@" is a credential outright; dmesg and the serial
 * log are readable long after the page is gone. A log line therefore names
 * the site only: scheme, host and port.
 *
 * Pure: no state, no allocation, any context. `out` is always NUL-terminated
 * when `cap` > 0; a host longer than the buffer is cut, never overrun.
 */

namespace duetos::apps::browser
{

// "https://user:pw@host:8443/reset?code=1#x" -> "https://host:8443".
// An address without "://" is taken to start at the host.
constexpr void UrlOriginForLog(const char* url, char* out, duetos::u32 cap)
{
    if (out == nullptr || cap == 0)
        return;
    out[0] = '\0';
    if (url == nullptr)
        return;

    // The scheme, if there is one: letters, digits, '+', '-', '.' up to "://".
    duetos::u32 host = 0;
    for (duetos::u32 i = 0; url[i] != '\0'; ++i)
    {
        const char c = url[i];
        if (c == ':' && url[i + 1] == '/' && url[i + 2] == '/')
        {
            host = i + 3;
            break;
        }
        const bool schemeChar = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                                c == '+' || c == '-' || c == '.';
        if (!schemeChar)
            break;
    }

    // The authority ends at the first '/', '?', '#' or '\'. Credentials end at
    // its last '@'; everything before that is dropped.
    duetos::u32 end = host;
    duetos::u32 afterUserinfo = host;
    for (; url[end] != '\0' && url[end] != '/' && url[end] != '?' && url[end] != '#' && url[end] != '\\'; ++end)
    {
        if (url[end] == '@')
            afterUserinfo = end + 1;
    }

    duetos::u32 n = 0;
    for (duetos::u32 i = 0; i < host && n + 1 < cap; ++i)
        out[n++] = url[i];
    for (duetos::u32 i = afterUserinfo; i < end && n + 1 < cap; ++i)
        out[n++] = url[i];
    out[n] = '\0';
}

} // namespace duetos::apps::browser
