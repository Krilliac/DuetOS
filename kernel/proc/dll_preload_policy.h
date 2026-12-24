#pragma once

#include "loader/apiset_static.h"
#include "loader/pe_loader.h"
#include "proc/spawn.h"

/*
 * DuetOS -- which built-in DLLs a PE launch or a run-time load maps.
 *
 * Decisions over the preload table only, so tests/host runs the real code. The
 * mapping is done by proc/spawn.cpp and by SYS_DLL_LOAD_FROM_PATH.
 */

namespace duetos::core
{

/// True when a launch leaves out built-in DLLs that nothing imports. The
/// machine makes no difference: `full_list` (the `dll-preload=full` boot
/// option) is the only way to map the whole table.
inline constexpr bool DllPreloadTrims(bool full_list)
{
    return !full_list;
}

/// Mark the table rows that an import of `import_name` needs: the row of that
/// name, of its canonical alias, and of its API-set host. Returns how many
/// rows were newly marked. `wanted` holds `count` flags.
inline u32 MarkPreloadRowsForImport(const PreloadEntry* table, u64 count, const char* import_name, bool* wanted)
{
    if (table == nullptr || import_name == nullptr || wanted == nullptr)
        return 0;
    const char* host = nullptr;
    (void)::duetos::loader::ApiSetResolveStatic(import_name, &host);
    const char* const names[] = {import_name, CanonicalizeDllAlias(import_name), host};
    u32 marked = 0;
    for (u64 row = 0; row < count; ++row)
    {
        for (const char* name : names)
        {
            if (!wanted[row] && name != nullptr && detail::DllNameStemEqCi(name, table[row].name))
            {
                wanted[row] = true;
                ++marked;
            }
        }
    }
    return marked;
}

/// The table row LoadLibrary(`name`) means: the row of that name, else of its
/// canonical alias, else of its API-set host. Null when no built-in DLL answers
/// to the name. Names match without case and with or without `.dll`.
inline const PreloadEntry* FindBuiltinDll(const PreloadEntry* table, u64 count, const char* name)
{
    if (table == nullptr || name == nullptr)
        return nullptr;
    const char* host = nullptr;
    (void)::duetos::loader::ApiSetResolveStatic(name, &host);
    const char* const candidates[] = {name, CanonicalizeDllAlias(name), host};
    for (const char* candidate : candidates)
    {
        for (u64 row = 0; row < count; ++row)
        {
            if (candidate != nullptr && table[row].size != 0 && detail::DllNameStemEqCi(candidate, table[row].name))
                return &table[row];
        }
    }
    return nullptr;
}

/// The names `DllSet::built_in` asks about: one preload table and the
/// `steam_shim=1` setting.
struct BuiltinDllNames
{
    const PreloadEntry* table;
    u64 count;
    bool steam_shim_preferred;
};

/// True when an import of `name` means the built-in DLL even if the program's
/// folder holds a file of that name, as for the EXE's own imports and for
/// LoadLibrary. Not for a Steamworks DLL without `steam_shim=1`, and not for an
/// alias: a program's own xaudio2_9redist.dll comes before the DLL that stands
/// in for it. `names` is a BuiltinDllNames.
inline bool BuiltinDllComesFirst(const char* name, const void* names)
{
    const auto* n = static_cast<const BuiltinDllNames*>(names);
    if (name == nullptr || n == nullptr || n->table == nullptr)
        return false;
    for (u64 row = 0; row < n->count; ++row)
    {
        const PreloadEntry& entry = n->table[row];
        if (entry.size != 0 && detail::DllNameStemEqCi(name, entry.name))
            return n->steam_shim_preferred || !IsSteamShimDllName(entry.name);
    }
    return false;
}

/// Copy the module part of a forwarder string ("NTDLL.RtlFoo") into `out`.
/// The first '.' splits, as in the import resolver. False when there is no
/// module part or it does not fit.
inline constexpr bool ForwarderModule(const char* forwarder, char* out, u32 cap)
{
    if (forwarder == nullptr || out == nullptr || cap == 0)
        return false;
    u32 n = 0;
    while (forwarder[n] != '\0' && forwarder[n] != '.')
    {
        if (n + 1 >= cap)
            return false;
        out[n] = forwarder[n];
        ++n;
    }
    out[n] = '\0';
    return n != 0 && forwarder[n] == '.';
}

/// Upper bound of either preload table, for flag arrays on the stack.
inline constexpr u64 kPreloadRowCap = 96;

struct PreloadRows
{
    bool wanted[kPreloadRowCap];  // some image needs the row
    bool settled[kPreloadRowCap]; // mapped, already present, or declined
};

/// How many times the module name may change from one forwarder to the next.
/// Each new name is compared with every table row. Far above any real DLL.
inline constexpr u32 kMaxForwarderNames = 4096;

/// Mark the rows `image` needs: its imports (delay-load ones included) and the
/// modules its export forwarders name.
inline void MarkPreloadRowsForImage(const PreloadEntry* table, u64 count, const DllImage& image, PreloadRows& rows)
{
    struct Context
    {
        const PreloadEntry* table;
        u64 count;
        bool* wanted;
    } context{table, count, rows.wanted};
    if (image.file != nullptr && image.file_len != 0)
    {
        (void)PeEnumImportDlls(
            image.file, image.file_len,
            [](const char* dll_name, void* raw) -> bool
            {
                const auto* c = static_cast<const Context*>(raw);
                (void)MarkPreloadRowsForImport(c->table, c->count, dll_name, c->wanted);
                return true;
            },
            &context);
    }
    // Resolving a forwarder reads up to every section header. The bound is above
    // the largest export table times 96, the most sections Windows accepts, so
    // only a file built to be slow is cut short.
    constexpr u64 kMaxSectionReads = 8ULL * 1024 * 1024;
    static_assert(kMaxSectionReads >= u64{kPeExportsMax} * 96);
    u64 exports = image.has_exports ? image.exports.num_funcs : 0;
    if (exports * image.exports.section_count > kMaxSectionReads)
        exports = kMaxSectionReads / image.exports.section_count;
    char last[64] = {};
    u32 names = 0;
    for (u32 f = 0; f < exports; ++f)
    {
        PeExport entry{};
        char module[sizeof(last)];
        if (!PeExportLookupOrdinal(image.exports, image.exports.base_ordinal + f, entry) || !entry.is_forwarder ||
            !ForwarderModule(entry.forwarder, module, sizeof(module)) || detail::DllNameStemEqCi(module, last))
        {
            continue;
        }
        if (++names > kMaxForwarderNames)
            break;
        (void)MarkPreloadRowsForImport(table, count, module, rows.wanted);
        u32 i = 0;
        do
        {
            last[i] = module[i];
        } while (module[i++] != '\0');
    }
}

/// Follow what `images[first..]` need, and what that adds, until nothing new is
/// needed: UnityPlayer.dll -> opengl32/hid/imm32, 7z.dll -> oleaut32. For each
/// needed row that no image provides yet, calls `map_row(row)` once; it appends
/// the mapped image to `images` and advances `image_count`. `rows` may hold
/// rows wanted for another reason. Stops and returns false as soon as `map_row`
/// does; otherwise every need was handled. The caller binds afterwards: an
/// import bound before its DLL is mapped lands on a no-op stub.
template <typename MapRow>
inline bool MapNeededBuiltinDlls(const PreloadEntry* table, u64 count, const DllImage* images, const u64& image_count,
                                 u64 first, PreloadRows& rows, MapRow&& map_row)
{
    if (table == nullptr || images == nullptr || count > kPreloadRowCap)
        return false;
    for (u64 j = first; j < image_count; ++j)
    {
        MarkPreloadRowsForImage(table, count, images[j], rows);
        for (u64 row = 0; row < count; ++row)
        {
            if (!rows.wanted[row] || rows.settled[row])
                continue;
            rows.settled[row] = true;
            bool present = false;
            for (u64 k = 0; k < image_count && !present; ++k)
            {
                // The binder skips an image that is being unloaded (a load from
                // a DLL_PROCESS_DETACH), so it needs a fresh copy.
                if (images[k].state == DllLifecycleState::Unloading)
                    continue;
                const char* name = images[k].has_exports ? PeExportsDllName(images[k].exports) : nullptr;
                present = name != nullptr && detail::DllNameStemEqCi(name, table[row].name);
            }
            if (!present && !map_row(row))
                return false;
        }
    }
    return true;
}

} // namespace duetos::core
