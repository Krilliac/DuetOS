#include "proc/user_launch.h"

#include "crypto/sha256.h"
#include "drivers/storage/block.h"
#include "fs/fat32.h"
#include "fs/vfs.h"
#include "log/klog.h"
#include "mm/address_space.h"
#include "proc/desktop_turn.h"
#include "proc/process.h"
#include "subsystems/win32/proc_env.h"

namespace duetos::core
{

namespace
{

constexpr char kDataRoot[] = "/APPDATA";
constexpr u32 kDataIdHex = 32; // 128 bits of the digest
constexpr u32 kDataPathCap = sizeof(kDataRoot) + 1 + kDataIdHex;

// "/APPDATA/<id>": the account, then the program's path in upper case (FAT32
// names have no case), each ended by a NUL so the two cannot run together.
void DataFolderPath(const char* user, const char* app_path, char (&out)[kDataPathCap])
{
    crypto::Sha256Ctx ctx;
    crypto::Sha256Init(ctx);
    const auto feed = [&ctx](const char* s)
    {
        u8 c = 0;
        do
        {
            c = static_cast<u8>(path_grant_detail::Upper(*s));
            crypto::Sha256Update(ctx, &c, 1);
        } while (*s++ != '\0');
    };
    // The account name keeps its case: "bob" and "BOB" are two accounts.
    crypto::Sha256Update(ctx, reinterpret_cast<const u8*>(user), path_grant_detail::Length(user) + 1);
    feed(app_path);
    u8 digest[crypto::kSha256DigestBytes] = {};
    crypto::Sha256Final(ctx, digest);

    constexpr char kHex[] = "0123456789ABCDEF";
    u32 o = 0;
    for (; kDataRoot[o] != '\0'; ++o)
        out[o] = kDataRoot[o];
    out[o++] = '/';
    for (u32 i = 0; i < kDataIdHex / 2; ++i)
    {
        out[o++] = kHex[digest[i] >> 4];
        out[o++] = kHex[digest[i] & 0xF];
    }
    out[o] = '\0';
}

bool EnsureFolder(const fs::fat32::Volume* vol, const char* path)
{
    fs::fat32::DirEntry entry{};
    if (fs::fat32::Fat32LookupPath(vol, path, &entry))
        return (entry.attributes & 0x10) != 0; // FAT ATTR_DIRECTORY; a file in the way is not a folder
    return fs::fat32::Fat32MkdirAtPath(vol, path);
}

// The data folder and the profile folders PathGrantRedirectProfile points into.
bool EnsureDataFolder(const fs::fat32::Volume* vol, const char* data)
{
    if (!EnsureFolder(vol, kDataRoot) || !EnsureFolder(vol, data))
        return false;
    constexpr const char* kProfileFolders[] = {"/Roaming", "/Local", "/LocalLow"};
    for (const char* name : kProfileFolders)
    {
        char sub[kDataPathCap + 12];
        u32 o = 0;
        for (; data[o] != '\0'; ++o)
            sub[o] = data[o];
        for (u32 i = 0; name[i] != '\0'; ++i)
            sub[o++] = name[i];
        sub[o] = '\0';
        if (!EnsureFolder(vol, sub))
            return false;
    }
    return true;
}

// "/DIR/APP.EXE" -> "X:\DIR\APP.EXE". Empty `out` when it does not fit.
void Win32Path(const char* path, char* out, u32 cap)
{
    const u32 len = path_grant_detail::Length(path);
    out[0] = '\0';
    if (len + 3 > cap)
        return;
    out[0] = 'X';
    out[1] = ':';
    for (u32 i = 0; i <= len; ++i)
        out[2 + i] = (path[i] == '/') ? '\\' : path[i];
}

} // namespace

void UserLaunchContextInit(UserLaunchContext* context, UserLaunchImage image, const char* user, u32 volume,
                           const char* path, u64 mount_incarnation)
{
    if (context == nullptr)
        return;
    *context = UserLaunchContext{};
    context->image = image;
    context->grants.epoch = PathGrantEpochNow();

    char app[kPathGrantPrefixCap];
    if (path == nullptr || !fs::VfsJoinSubtreePath("/", path, sizeof(app), app, sizeof(app)) ||
        !PathGrantPathIsCanonical(app))
        return;
    const fs::fat32::Volume* vol = fs::fat32::Fat32Volume(volume);
    if (vol == nullptr || mount_incarnation == 0)
        return;
    // Held to the end: the folders below are made on the volume checked here.
    fs::fat32::Fat32PinnedVolumeGuard pin(vol, drivers::storage::kBlockHandleInvalid, 0, mount_incarnation);
    const u64 incarnation = fs::fat32::Fat32VolumeMountIncarnation(vol);
    // Another volume in the slot than the one the program was found on: the
    // spawn refuses it, and this volume gets no data folder for it.
    if (!pin.Valid() || incarnation != mount_incarnation)
        return;

    char dir[kPathGrantPrefixCap];
    u32 cut = 0;
    for (u32 i = 0; app[i] != '\0'; ++i)
    {
        dir[i] = app[i];
        if (app[i] == '/')
            cut = i;
    }
    dir[cut] = '\0'; // "" for a program in the volume root, which is never granted
    const PathGrantAccess access = PathGrantAppFolderAccess(dir);
    const bool folder = PathGrantTableAdd(context->grants, volume, incarnation, dir, access);

    // Drive X: is volume 0, and so is the disk /APPDATA lives on. A removable
    // volume's index does not name the same disk tomorrow, so a program
    // started from one gets no data folder.
    char data[kDataPathCap] = {};
    bool has_data = false;
    if (volume == 0)
    {
        if (image == UserLaunchImage::Pe)
        {
            Win32Path(app, context->module_path, sizeof(context->module_path));
            if (folder)
                Win32Path(dir, context->cwd, sizeof(context->cwd));
        }
        if (user != nullptr && user[0] != '\0')
        {
            DataFolderPath(user, app, data);
            has_data = EnsureDataFolder(vol, data) &&
                       PathGrantTableAdd(context->grants, volume, incarnation, data, PathGrantAccess::Write);
            if (!has_data)
                KLOG_WARN_S("proc/user-launch", "no data folder: the app cannot save", "app", app);
        }
    }

    KLOG_DEBUG_S("proc/user-launch",
                 !folder ? "app may not read its folder"
                         : (access == PathGrantAccess::ReadFiles ? "app may read the files of its folder"
                                                                 : "app may read its folder tree"),
                 "app", app);
    KLOG_DEBUG_S("proc/user-launch", "app data folder", "data", has_data ? data : "none");
}

bool UserLaunchPrepareChild(Process* child, void* raw_context)
{
    const auto* context = static_cast<const UserLaunchContext*>(raw_context);
    if (child == nullptr || context == nullptr)
        return false;
    u64 turn = context->desktop_turn;
    (void)DesktopTurnPrepareChild(child, &turn);
    if (context->grants.count != 0 && !ProcessSetPathGrantsBeforePublish(child, context->grants))
    {
        // It holds others already (inherited from a granted launcher), or is no
        // sandboxed child: it would run with the wrong folders.
        KLOG_WARN("proc/user-launch", "path grants refused; the app is not started");
        return false;
    }

    if (context->image == UserLaunchImage::Pe && child->as != nullptr)
    {
        // Best effort: a PE without imports has no proc-env page.
        namespace env = duetos::win32;
        static_assert(sizeof(context->cwd) <= env::kProcEnvCwdCap);
        static_assert(sizeof(context->module_path) <= env::kProcEnvStringBudget);
        if (context->cwd[0] != '\0')
            (void)mm::AddressSpaceWriteUserMemory(child->as, env::kProcEnvVa + env::kProcEnvCwdAOff, context->cwd,
                                                  path_grant_detail::Length(context->cwd) + 1);
        if (context->module_path[0] != '\0')
            (void)mm::AddressSpaceWriteUserMemory(child->as, env::kProcEnvVa + env::kProcEnvStringOff,
                                                  context->module_path,
                                                  path_grant_detail::Length(context->module_path) + 1);
    }
    return true;
}

} // namespace duetos::core
