#include "drivers/tty/devpts_native.h"

/*
 * Native-ABI bridge onto devpts. See devpts_native.h for the contract.
 *
 * Everything here is a thin, non-blocking adapter: path classification, the
 * unprivileged open, reference bookkeeping for inherited rows, and the
 * mapping from the PTY core's negative errno results onto the handle-table
 * route's "byte count or u64(-1)" domain.
 */

namespace duetos::drivers::tty
{

namespace
{

constexpr char kPtmxPath[] = "/dev/ptmx";
constexpr char kPtsPrefix[] = "/dev/pts/";

bool StrEq(const char* a, const char* b)
{
    usize i = 0u;
    for (; a[i] != '\0' && b[i] != '\0'; ++i)
    {
        if (a[i] != b[i])
        {
            return false;
        }
    }
    return a[i] == b[i];
}

bool StartsWith(const char* s, const char* prefix)
{
    for (usize i = 0u; prefix[i] != '\0'; ++i)
    {
        if (s[i] != prefix[i])
        {
            return false;
        }
    }
    return true;
}

} // namespace

DevPtsNativePathKind DevPtsNativeMatchPath(const char* path, u32* out_pts_idx)
{
    if (path == nullptr)
    {
        return DevPtsNativePathKind::None;
    }
    if (StrEq(path, kPtmxPath))
    {
        return DevPtsNativePathKind::Ptmx;
    }
    if (!StartsWith(path, kPtsPrefix))
    {
        return DevPtsNativePathKind::None;
    }
    bool is_dir = false;
    u32 pts_idx = 0u;
    if (!DevPtsParsePath(path, &is_dir, &pts_idx) || is_dir)
    {
        return DevPtsNativePathKind::None;
    }
    if (out_pts_idx != nullptr)
    {
        *out_pts_idx = pts_idx;
    }
    return DevPtsNativePathKind::Pts;
}

i64 DevPtsNativeOpen(const char* path, u32 owner_pid, DevPtsHandle* out_handle)
{
    if (out_handle == nullptr)
    {
        return kDevPtsErrInval;
    }
    *out_handle = kInvalidDevPtsHandle;
    u32 pts_idx = 0u;
    switch (DevPtsNativeMatchPath(path, &pts_idx))
    {
    case DevPtsNativePathKind::Ptmx:
        return DevPtsOpenPtmx(owner_pid, out_handle, /*privileged=*/false);
    case DevPtsNativePathKind::Pts:
        return DevPtsOpenPts(pts_idx, owner_pid, out_handle, /*privileged=*/false);
    case DevPtsNativePathKind::None:
        break;
    }
    return kDevPtsErrNoent;
}

bool DevPtsNativeDup(DevPtsHandle handle)
{
    return DevPtsDupHandle(handle, nullptr) == kDevPtsOk;
}

void DevPtsNativeClose(DevPtsHandle handle)
{
    (void)DevPtsCloseHandle(handle);
}

u64 DevPtsNativeRead(DevPtsHandle handle, u8* out, u64 cap)
{
    if (out == nullptr || cap == 0u)
    {
        return u64(-1);
    }
    const i64 got = DevPtsRead(handle, out, static_cast<usize>(cap));
    if (got < 0 || static_cast<u64>(got) > cap)
    {
        return u64(-1);
    }
    return static_cast<u64>(got);
}

u64 DevPtsNativeWrite(DevPtsHandle handle, const u8* data, u64 len)
{
    if (data == nullptr || len == 0u)
    {
        return u64(-1);
    }
    const i64 wrote = DevPtsWrite(handle, data, static_cast<usize>(len));
    if (wrote == kDevPtsErrAgain)
    {
        return 0u; // peer ring full: the caller waits and retries
    }
    if (wrote < 0 || static_cast<u64>(wrote) > len)
    {
        return u64(-1);
    }
    return static_cast<u64>(wrote);
}

usize DevPtsNativeIoctlArgSize(u32 request, bool* out_in, bool* out_out)
{
    bool in = false;
    bool out = false;
    usize size = 0u;
    switch (request)
    {
    case kIoctlTiocgptn:
    case kIoctlFionread:
    case kIoctlDuetPtyPoll:
        size = sizeof(u32);
        out = true;
        break;
    case kIoctlTiocsptlck:
        size = sizeof(u32);
        in = true;
        break;
    case kIoctlTiocgwinsz:
        size = sizeof(DevPtsWinsize);
        out = true;
        break;
    case kIoctlTiocswinsz:
        size = sizeof(DevPtsWinsize);
        in = true;
        break;
    case kIoctlTcgets:
        size = sizeof(PtyTermios);
        out = true;
        break;
    case kIoctlTcsets:
    case kIoctlTcsetsw:
    case kIoctlTcsetsf:
        size = sizeof(PtyTermios);
        in = true;
        break;
    default:
        break;
    }
    if (out_in != nullptr)
    {
        *out_in = in;
    }
    if (out_out != nullptr)
    {
        *out_out = out;
    }
    return size;
}

i64 DevPtsNativeIoctl(DevPtsHandle handle, u32 request, void* arg, usize arg_len)
{
    const usize want = DevPtsNativeIoctlArgSize(request, nullptr, nullptr);
    if (want == 0u)
    {
        return kDevPtsErrNotty;
    }
    if (arg == nullptr || arg_len != want)
    {
        return kDevPtsErrInval;
    }
    if (request == kIoctlDuetPtyPoll)
    {
        DevPtsHandleInfo info{};
        if (!DevPtsGetHandleInfo(handle, &info))
        {
            return kDevPtsErrBadf;
        }
        const u32 mask = DevPtsPollEvents(handle);
        u8* dst = static_cast<u8*>(arg);
        for (usize i = 0u; i < sizeof(mask); ++i)
        {
            dst[i] = static_cast<u8>((mask >> (8u * i)) & 0xFFu);
        }
        return kDevPtsOk;
    }
    return DevPtsIoctl(handle, request, arg, arg_len);
}

} // namespace duetos::drivers::tty
