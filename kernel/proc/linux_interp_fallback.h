#pragma once

#include "util/types.h"

namespace duetos::core
{

/// Multiarch dynamic-linker fallback search lists for Debian/Ubuntu/Alpine
/// Linux sysroots hosted on disk. Used by `LoadLinuxInterpElf` in
/// `kernel/proc/spawn.cpp` when an ELF `PT_INTERP` path (for example
/// `/lib64/ld-linux-x86-64.so.2` or `/lib/ld-musl-x86_64.so.1`) is not found
/// directly at its literal path.
inline constexpr const char* kGlibcLdFallbacks[] = {
    "/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
    "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
    "/lib/ld-linux-x86-64.so.2",
    "/usr/lib64/ld-linux-x86-64.so.2",
};

inline constexpr const char* kMuslLdFallbacks[] = {
    "/lib64/ld-musl-x86_64.so.1",
    "/usr/lib/ld-musl-x86_64.so.1",
};

/// Return the fallback search list for a Linux ELF `PT_INTERP` path, or false
/// if `interp_path` does not match a known dynamic-linker basename.
inline bool LinuxInterpFallbacksFor(const char* interp_path, const char* const** out_list, u64* out_count)
{
    if (out_list != nullptr)
        *out_list = nullptr;
    if (out_count != nullptr)
        *out_count = 0;
    if (interp_path == nullptr)
        return false;

    auto ends_with = [](const char* s, const char* suffix) -> bool
    {
        u64 slen = 0;
        while (s[slen] != '\0')
            ++slen;
        u64 suflen = 0;
        while (suffix[suflen] != '\0')
            ++suflen;
        if (suflen > slen)
            return false;
        for (u64 i = 0; i < suflen; ++i)
        {
            if (s[slen - suflen + i] != suffix[i])
                return false;
        }
        return true;
    };

    if (ends_with(interp_path, "/ld-linux-x86-64.so.2"))
    {
        if (out_list != nullptr)
            *out_list = kGlibcLdFallbacks;
        if (out_count != nullptr)
            *out_count = sizeof(kGlibcLdFallbacks) / sizeof(kGlibcLdFallbacks[0]);
        return true;
    }
    if (ends_with(interp_path, "/ld-musl-x86_64.so.1"))
    {
        if (out_list != nullptr)
            *out_list = kMuslLdFallbacks;
        if (out_count != nullptr)
            *out_count = sizeof(kMuslLdFallbacks) / sizeof(kMuslLdFallbacks[0]);
        return true;
    }
    return false;
}

} // namespace duetos::core
