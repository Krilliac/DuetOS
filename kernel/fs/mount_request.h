#pragma once

#include "fs/mount.h"
#include "util/types.h"

/*
 * DuetOS - argument parser for the shell `mount` command's attach/detach forms.
 *
 *   mount -t fat32|vfat|exfat [-o ro] <block-handle> <mount-point>
 *   mount -t nfs [-o ro|rw] <a.b.c.d>:<export> <mount-point>
 *   mount -t smb2 [-o ro|rw] //[<domain>;]<user>@<a.b.c.d>/<share> <mount-point> <password>
 *   mount -u <mount-point>
 *
 * Foreign FAT32/exFAT volumes are read-only with no read-write option, and
 * NFS and SMB2 are read-only unless `-o rw` is given. Pure and freestanding
 * (no I/O, no allocation) so tests/host can drive it directly; it validates
 * syntax only. The VFS and the backends still validate everything again.
 *
 * Options come before operands: a -t or -o after the first operand is a
 * syntax error. With -t required, the first operand is at least word 3, so
 * the SMB2 password (the third operand) is word 5 or later in every order this
 * parser accepts. The shell's secret-verb table (shell_secret_line.h, the
 * `mount` row) masks every `mount` line from word 5 as it is typed, whatever
 * word 1 is, and keeps the line out of history. The dispatcher replaces a
 * `$NAME` word with one argv entry, so argv indices match typed word indices.
 * `MountRequest::password` points into `argv` (no copy); the shell wipes its
 * line buffers after the command.
 */

namespace duetos::fs
{

enum class MountRequestKind : u8
{
    Attach,
    Detach,
};

struct MountRequest
{
    MountRequestKind kind = MountRequestKind::Attach;
    FsType type = FsType::Ramfs;
    bool read_write = false;
    u32 block_handle = 0u; // fat32 / exfat
    u8 server_ip[4] = {};  // nfs, smb2
    char export_path[128] = {};
    char mount_point[64] = {};
    char user[64] = {};             // smb2
    char domain[64] = {};           // smb2 (empty: none given)
    char share[64] = {};            // smb2
    const char* password = nullptr; // smb2: points into argv, never copied
};

inline constexpr u32 kMountRequestMaxPasswordChars = 128u;

namespace mount_request_detail
{

inline bool StrEq(const char* a, const char* b)
{
    if (a == nullptr || b == nullptr)
    {
        return false;
    }
    u32 i = 0u;
    while (a[i] != '\0' && a[i] == b[i])
    {
        ++i;
    }
    return a[i] == b[i];
}

inline bool CopyBounded(char* dst, u32 cap, const char* src, u32 len)
{
    if (len + 1u > cap)
    {
        return false;
    }
    for (u32 i = 0u; i < len; ++i)
    {
        dst[i] = src[i];
    }
    dst[len] = '\0';
    return true;
}

inline u32 Len(const char* s)
{
    u32 n = 0u;
    while (s[n] != '\0' && n < 0xFFFFu)
    {
        ++n;
    }
    return n;
}

/// Absolute, not "/", no "." or ".." component, no backslash.
inline bool ValidAbsPath(const char* p, u32 len)
{
    if (len < 2u || p[0] != '/')
    {
        return false;
    }
    u32 comp_start = 1u;
    for (u32 i = 1u; i <= len; ++i)
    {
        if (i < len && p[i] == '\\')
        {
            return false;
        }
        if (i == len || p[i] == '/')
        {
            const u32 comp_len = i - comp_start;
            if (comp_len == 1u && p[comp_start] == '.')
            {
                return false;
            }
            if (comp_len == 2u && p[comp_start] == '.' && p[comp_start + 1u] == '.')
            {
                return false;
            }
            comp_start = i + 1u;
        }
    }
    return true;
}

/// Decimal or 0x-prefixed hex, non-zero, fits in u32.
inline bool ParseHandle(const char* s, u32* out)
{
    u64 v = 0u;
    u32 i = 0u;
    u32 base = 10u;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X'))
    {
        base = 16u;
        i = 2u;
    }
    if (s[i] == '\0')
    {
        return false;
    }
    for (; s[i] != '\0'; ++i)
    {
        u32 d = 0u;
        const char c = s[i];
        if (c >= '0' && c <= '9')
        {
            d = static_cast<u32>(c - '0');
        }
        else if (base == 16u && c >= 'a' && c <= 'f')
        {
            d = static_cast<u32>(c - 'a') + 10u;
        }
        else if (base == 16u && c >= 'A' && c <= 'F')
        {
            d = static_cast<u32>(c - 'A') + 10u;
        }
        else
        {
            return false;
        }
        v = v * base + d;
        if (v > 0xFFFFFFFFull)
        {
            return false;
        }
    }
    if (v == 0u)
    {
        return false;
    }
    *out = static_cast<u32>(v);
    return true;
}

/// Strict dotted quad in s[0, len): four decimal octets, no leading '+',
/// at most three digits each, value <= 255.
inline bool ParseIpv4(const char* s, u32 len, u8 out[4])
{
    u32 octet = 0u;
    u32 digits = 0u;
    u32 idx = 0u;
    for (u32 i = 0u; i <= len; ++i)
    {
        if (i == len || s[i] == '.')
        {
            if (digits == 0u || idx >= 4u)
            {
                return false;
            }
            out[idx++] = static_cast<u8>(octet);
            octet = 0u;
            digits = 0u;
            continue;
        }
        if (s[i] < '0' || s[i] > '9' || digits >= 3u)
        {
            return false;
        }
        octet = octet * 10u + static_cast<u32>(s[i] - '0');
        ++digits;
        if (octet > 255u)
        {
            return false;
        }
    }
    return idx == 4u;
}

/// A user or domain name: 1..63 bytes, none of '@' ';' ':' '/' '\\'.
inline bool CopyAccountPart(char* dst, u32 cap, const char* s, u32 len)
{
    if (len == 0u)
    {
        return false;
    }
    for (u32 i = 0u; i < len; ++i)
    {
        const char c = s[i];
        if (c == '@' || c == ';' || c == ':' || c == '/' || c == '\\')
        {
            return false;
        }
    }
    return CopyBounded(dst, cap, s, len);
}

/// `//[domain;]user@a.b.c.d/share`, with a single-component share name.
inline bool ParseSmb2Source(const char* src, MountRequest* out)
{
    const u32 len = Len(src);
    if (len < 2u || src[0] != '/' || src[1] != '/')
    {
        return false;
    }
    const char* auth = src + 2u;
    const u32 auth_len = len - 2u;
    u32 at = auth_len;
    for (u32 i = 0u; i < auth_len; ++i)
    {
        if (auth[i] == '@')
        {
            if (at != auth_len)
            {
                return false; // more than one '@'
            }
            at = i;
        }
    }
    if (at == auth_len)
    {
        return false; // no user
    }
    u32 semi = at;
    for (u32 i = 0u; i < at; ++i)
    {
        if (auth[i] == ';')
        {
            semi = i;
            break;
        }
    }
    if (semi != at)
    {
        if (!CopyAccountPart(out->domain, sizeof(out->domain), auth, semi) ||
            !CopyAccountPart(out->user, sizeof(out->user), auth + semi + 1u, at - semi - 1u))
        {
            return false;
        }
    }
    else if (!CopyAccountPart(out->user, sizeof(out->user), auth, at))
    {
        return false;
    }
    const char* host = auth + at + 1u;
    const u32 host_rest = auth_len - at - 1u;
    u32 slash = 0u;
    while (slash < host_rest && host[slash] != '/')
    {
        ++slash;
    }
    if (slash == host_rest || !ParseIpv4(host, slash, out->server_ip))
    {
        return false;
    }
    const char* share = host + slash + 1u;
    const u32 share_len = host_rest - slash - 1u;
    if (share_len == 0u)
    {
        return false;
    }
    for (u32 i = 0u; i < share_len; ++i)
    {
        if (share[i] == '/' || share[i] == '\\')
        {
            return false;
        }
    }
    return CopyBounded(out->share, sizeof(out->share), share, share_len);
}

} // namespace mount_request_detail

/// Parse `argv` (argv[0] is "mount"). Returns false, leaving `*out` in an
/// unspecified state, on any syntax error.
inline bool ParseMountRequest(u32 argc, const char* const* argv, MountRequest* out)
{
    using namespace mount_request_detail;
    if (out == nullptr || argv == nullptr || argc < 3u)
    {
        return false;
    }
    *out = MountRequest{};
    for (u32 i = 0u; i < argc; ++i)
    {
        if (argv[i] == nullptr)
        {
            return false;
        }
    }

    if (StrEq(argv[1], "-u"))
    {
        if (argc != 3u)
        {
            return false;
        }
        const u32 len = Len(argv[2]);
        out->kind = MountRequestKind::Detach;
        return ValidAbsPath(argv[2], len) && CopyBounded(out->mount_point, sizeof(out->mount_point), argv[2], len);
    }

    bool have_type = false;
    bool have_opts = false;
    const char* positional[3] = {nullptr, nullptr, nullptr};
    u32 npos = 0u;
    for (u32 i = 1u; i < argc; ++i)
    {
        if (StrEq(argv[i], "-t"))
        {
            // Options first: an option after an operand fails closed.
            if (have_type || npos != 0u || i + 1u >= argc)
            {
                return false;
            }
            const char* t = argv[++i];
            if (StrEq(t, "fat32") || StrEq(t, "vfat"))
            {
                out->type = FsType::Fat32;
            }
            else if (StrEq(t, "exfat"))
            {
                out->type = FsType::Exfat;
            }
            else if (StrEq(t, "nfs"))
            {
                out->type = FsType::Nfs3;
            }
            else if (StrEq(t, "smb2"))
            {
                out->type = FsType::Smb2;
            }
            else
            {
                return false;
            }
            have_type = true;
        }
        else if (StrEq(argv[i], "-o"))
        {
            // Options first: an option after an operand fails closed.
            if (have_opts || npos != 0u || i + 1u >= argc)
            {
                return false;
            }
            const char* o = argv[++i];
            if (StrEq(o, "rw"))
            {
                out->read_write = true;
            }
            else if (!StrEq(o, "ro"))
            {
                return false;
            }
            have_opts = true;
        }
        else
        {
            if (npos >= 3u)
            {
                return false;
            }
            positional[npos++] = argv[i];
        }
    }
    // SMB2 takes the password as a third positional; every other type two.
    if (!have_type || npos != ((out->type == FsType::Smb2) ? 3u : 2u))
    {
        return false;
    }
    // Foreign block volumes are interop mounts: never writable.
    if (out->read_write && (out->type == FsType::Fat32 || out->type == FsType::Exfat))
    {
        return false;
    }

    const u32 mp_len = Len(positional[1]);
    if (!ValidAbsPath(positional[1], mp_len) ||
        !CopyBounded(out->mount_point, sizeof(out->mount_point), positional[1], mp_len))
    {
        return false;
    }

    if (out->type == FsType::Smb2)
    {
        const u32 pw_len = Len(positional[2]);
        if (pw_len == 0u || pw_len > kMountRequestMaxPasswordChars || !ParseSmb2Source(positional[0], out))
        {
            return false;
        }
        out->password = positional[2];
        return true;
    }
    if (out->type == FsType::Nfs3)
    {
        const char* src = positional[0];
        const u32 src_len = Len(src);
        u32 colon = 0u;
        while (colon < src_len && src[colon] != ':')
        {
            ++colon;
        }
        if (colon == src_len || !ParseIpv4(src, colon, out->server_ip))
        {
            return false;
        }
        const char* exp = src + colon + 1u;
        const u32 exp_len = src_len - colon - 1u;
        return ValidAbsPath(exp, exp_len) && CopyBounded(out->export_path, sizeof(out->export_path), exp, exp_len);
    }
    return ParseHandle(positional[0], &out->block_handle);
}

} // namespace duetos::fs
