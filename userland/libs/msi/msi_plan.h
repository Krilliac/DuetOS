/*
 * userland/libs/msi/msi_plan.h - turns a package into the list of files and
 * registry values an install would create, refusing anything it cannot do
 * completely and safely. Nothing on the system changes here.
 *
 * Rules (per-user installs only):
 *   - every destination is under the user's profile; a standard folder that is
 *     not per-user (System, Windows, ProgramData, ...) is refused, and
 *     ProgramFilesFolder maps to AppData\Local\Programs as Windows does for a
 *     per-user install;
 *   - every name from a table is one path component (no "..", separators,
 *     device names);
 *   - registry writes go to HKCU only (HKCR becomes HKCU\Software\Classes),
 *     but not to its Uninstall key, and no file goes into the package cache:
 *     those two say what is installed and what an uninstall removes;
 *   - only the tables listed in MsiPlanTables may have rows: custom actions
 *     and every other table with an effect refuse the package.
 */
#ifndef DUETOS_MSI_PLAN_H
#define DUETOS_MSI_PLAN_H

#include "msi_cab.h"
#include "msi_db.h"

#define MSI_ERR_ACCESS_DENIED 5u
#define MSI_ERR_OUTOFMEMORY 14u
#define MSI_ERR_INVALID_PARAMETER 87u
#define MSI_ERR_INSTALL_FAILURE 1603u
#define MSI_ERR_UNKNOWN_PRODUCT 1605u
#define MSI_ERR_PACKAGE_INVALID 1620u
#define MSI_ERR_PACKAGE_REJECTED 1625u
#define MSI_ERR_PRODUCT_VERSION 1638u

#define MSI_PATH 248u
#define MSI_VALUE 2048u
#define MSI_MAX_FILES 1024u
#define MSI_MAX_REGS 512u
#define MSI_MAX_SHORTCUTS 64u
#define MSI_MAX_TOTAL (64u * 1024u * 1024u)
#define MSI_CACHE_DIR "\\AppData\\Local\\Microsoft\\Installer\\"                     /* below the profile */
#define MSI_UNINSTALL_ROOT "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall" /* in HKCU */
#define MSI_REG_SZ 1u
#define MSI_REG_EXPAND_SZ 2u
#define MSI_REG_BINARY 3u
#define MSI_REG_DWORD 4u
#define MSI_REG_MULTI_SZ 7u
/* Component.Attributes bits. */
#define MSI_COMPONENT_SOURCE_ONLY 0x01
#define MSI_COMPONENT_PERMANENT 0x10

typedef struct MsiFileItem
{
    char path[MSI_PATH];
    u8* data; /* owned; null when planning an uninstall */
    u32 size;
    u8 permanent; /* uninstall leaves it */
    u8 kept;      /* set by the install: already there, so not ours to write */
} MsiFileItem;

typedef struct MsiRegItem
{
    char key[128]; /* HKCU subkey */
    char name[64]; /* "" is the default value */
    u8* data;      /* owned; null for a key with no value */
    u32 type, len;
    u8 permanent, kept; /* as for MsiFileItem */
    u8 had;             /* set by the install: length of the part of `key` that was there */
} MsiRegItem;

typedef struct MsiPlan
{
    MsiDb db;
    MsiTable props, dirs, comps, files, media, regs, links;
    const char* profile;
    const char* error; /* static text describing a refusal */
    u32 status;
    MsiFileItem* file_items;
    u32 nfiles;
    MsiRegItem* reg_items;
    u32 nregs;
    char (*made_dirs)[MSI_PATH]; /* directories named by the package */
    u32 ndirs;
    char product[39];
} MsiPlan;

static inline int MsiFail(MsiPlan* p, u32 status, const char* why)
{
    if (!p->status)
    {
        p->status = status;
        p->error = why;
    }
    return 0;
}

static inline int MsiIsGuid(const char* s)
{
    if (MsiLen(s) != 38 || s[0] != '{' || s[37] != '}')
        return 0;
    for (u32 i = 1; i < 37; ++i)
    {
        if (i == 9 || i == 14 || i == 19 || i == 24)
        {
            if (s[i] != '-')
                return 0;
            continue;
        }
        const char c = MsiLower(s[i]);
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            return 0;
    }
    return 1;
}

/* One path component that cannot leave or alias its directory. */
static inline int MsiSafeName(const char* s)
{
    static const char* const kDevices[] = {"con",  "prn",  "aux",  "nul",  "com1", "com2", "com3", "com4",
                                           "com5", "com6", "com7", "com8", "com9", "lpt1", "lpt2", "lpt3",
                                           "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9"};
    const u32 n = MsiLen(s);
    if (n == 0 || n > 100 || s[n - 1] == '.' || s[n - 1] == ' ') /* also "." and ".." */
        return 0;
    for (u32 i = 0; i < n; ++i)
    {
        const u8 c = (u8)s[i];
        if (c < 0x20 || c >= 0x7F || c == '\\' || c == '/' || c == ':' || c == '*' || c == '?' || c == '"' ||
            c == '<' || c == '>' || c == '|')
            return 0;
    }
    char stem[5] = {0};
    u32 k = 0;
    while (k < 4 && s[k] && s[k] != '.')
        stem[k] = MsiLower(s[k]), ++k;
    if (!s[k] || s[k] == '.')
        for (u32 i = 0; i < sizeof(kDevices) / sizeof(kDevices[0]); ++i)
            if (MsiEq(stem, kDevices[i]))
                return 0;
    return 1;
}

/* The long half of a "short|long" filename column. */
static inline const char* MsiLongName(const char* s)
{
    for (const char* p = s; *p; ++p)
        if (*p == '|')
            return p + 1;
    return s;
}

static inline int MsiJoin(MsiPlan* p, char* path, const char* name)
{
    if (MsiAppend(path, MSI_PATH, "\\") && MsiAppend(path, MSI_PATH, name))
        return 1;
    return MsiFail(p, MSI_ERR_PACKAGE_REJECTED, "a destination path is too long");
}

static inline int MsiFindRow(MsiPlan* p, const MsiTable* t, const char* key, u32* row)
{
    for (u32 r = 0; r < t->rows; ++r)
        if (MsiEq(MsiStr(&p->db, t, r, 0), key))
        {
            *row = r;
            return 1;
        }
    return 0;
}

static inline const char* MsiProperty(MsiPlan* p, const char* name)
{
    u32 row;
    return MsiFindRow(p, &p->props, name, &row) ? MsiStr(&p->db, &p->props, row, 1) : "";
}

/* Standard folder properties that exist inside a user profile. */
static inline const char* MsiUserFolder(const char* key)
{
#define MSI_PROGRAMS "AppData\\Roaming\\Microsoft\\Windows\\Start Menu"
    static const char* const kFolders[][2] = {
        {"ProgramFilesFolder", "AppData\\Local\\Programs"},
        {"ProgramFiles64Folder", "AppData\\Local\\Programs"},
        {"CommonFilesFolder", "AppData\\Local\\Programs\\Common"},
        {"CommonFiles64Folder", "AppData\\Local\\Programs\\Common"},
        {"LocalAppDataFolder", "AppData\\Local"},
        {"AppDataFolder", "AppData\\Roaming"},
        {"PersonalFolder", "Documents"},
        {"DesktopFolder", "Desktop"},
        {"ProgramMenuFolder", MSI_PROGRAMS "\\Programs"},
        {"StartMenuFolder", MSI_PROGRAMS},
        {"StartupFolder", MSI_PROGRAMS "\\Programs\\Startup"},
        {"TempFolder", "AppData\\Local\\Temp"},
    };
#undef MSI_PROGRAMS
    for (u32 i = 0; i < sizeof(kFolders) / sizeof(kFolders[0]); ++i)
        if (MsiEq(key, kFolders[i][0]))
            return kFolders[i][1];
    return 0;
}

static inline int MsiIsMachineFolder(const char* key)
{
    static const char* const kFolders[] = {
        "SystemFolder",        "System64Folder",    "System16Folder",   "WindowsFolder",   "FontsFolder",
        "CommonAppDataFolder", "WindowsVolume",     "AdminToolsFolder", "FavoritesFolder", "MyPicturesFolder",
        "NetHoodFolder",       "PrintHoodFolder",   "RecentFolder",     "SendToFolder",    "TemplateFolder",
        "PerUserProgramFiles", "PerUserCommonFiles"};
    for (u32 i = 0; i < sizeof(kFolders) / sizeof(kFolders[0]); ++i)
        if (MsiEq(key, kFolders[i]))
            return 1;
    return 0;
}

/* Remember a directory the package names, so uninstall can remove it. */
static inline void MsiNoteDir(MsiPlan* p, const char* path)
{
    for (u32 i = 0; i < p->ndirs; ++i)
        if (MsiEqNoCase(p->made_dirs[i], path))
            return;
    if (p->ndirs < 128)
        MsiCopy(p->made_dirs[p->ndirs++], path, MsiLen(path) + 1);
}

static inline int MsiResolveDir(MsiPlan* p, const char* key, char out[MSI_PATH], u32 depth)
{
    out[0] = 0;
    const char* rel = MsiUserFolder(key);
    if (rel)
    {
        if (!MsiAppend(out, MSI_PATH, p->profile))
            return MsiFail(p, MSI_ERR_PACKAGE_REJECTED, "a destination path is too long");
        return MsiJoin(p, out, rel);
    }
    u32 row;
    if (depth > 32 || MsiIsMachineFolder(key) || !MsiFindRow(p, &p->dirs, key, &row))
        return MsiFail(p, MSI_ERR_PACKAGE_REJECTED, "the package installs outside the user's folders");
    const char* parent = MsiStr(&p->db, &p->dirs, row, 1);
    if (!parent[0] || MsiEq(parent, key)) /* TARGETDIR itself: a drive root */
        return MsiFail(p, MSI_ERR_PACKAGE_REJECTED, "the package installs outside the user's folders");
    if (!MsiResolveDir(p, parent, out, depth + 1))
        return 0;
    /* DefaultDir is "target[:source]", each half "short|long". */
    const char* def = MsiStr(&p->db, &p->dirs, row, 2);
    char target[208];
    u32 n = 0;
    while (def[n] && def[n] != ':' && n < sizeof(target) - 1)
        target[n] = def[n], ++n;
    if (def[n] && def[n] != ':') /* a cut name would name another directory */
        return MsiFail(p, MSI_ERR_PACKAGE_REJECTED, "a directory name is too long");
    target[n] = 0;
    const char* name = MsiLongName(target);
    if (MsiEq(name, "."))
        return 1;
    if (!MsiSafeName(name))
        return MsiFail(p, MSI_ERR_PACKAGE_REJECTED, "the package has an unsafe directory name");
    if (!MsiJoin(p, out, name))
        return 0;
    MsiNoteDir(p, out);
    return 1;
}

static inline int MsiComponentDir(MsiPlan* p, const char* component, char out[MSI_PATH])
{
    u32 row;
    if (!MsiFindRow(p, &p->comps, component, &row))
        return MsiFail(p, MSI_ERR_PACKAGE_INVALID, "a table names a component that does not exist");
    return MsiResolveDir(p, MsiStr(&p->db, &p->comps, row, MsiColumn(&p->db, &p->comps, "Directory_")), out, 0);
}

static inline int MsiFilePath(MsiPlan* p, const char* file, char out[MSI_PATH])
{
    u32 row;
    if (!MsiFindRow(p, &p->files, file, &row))
        return MsiFail(p, MSI_ERR_PACKAGE_INVALID, "a table names a file that does not exist");
    const char* name = MsiLongName(MsiStr(&p->db, &p->files, row, MsiColumn(&p->db, &p->files, "FileName")));
    if (!MsiSafeName(name))
        return MsiFail(p, MSI_ERR_PACKAGE_REJECTED, "the package has an unsafe file name");
    return MsiComponentDir(p, MsiStr(&p->db, &p->files, row, MsiColumn(&p->db, &p->files, "Component_")), out) &&
           MsiJoin(p, out, name);
}

/* Expand [Property], [Directory], [#File], [$Component] and [\x] escapes. */
// GAP: [%environment], {optional [text]}, nested references and properties the
// package does not define (Windows sets some itself, the others are blank)
// refuse the package - when a wanted installer uses one.
static inline int MsiFormat(MsiPlan* p, const char* in, char* out, u32 cap)
{
    out[0] = 0;
    for (u32 i = 0; in[i];)
    {
        u32 end = i + 1;
        if (in[i] == '{') /* braces are literal unless they hold a reference */
        {
            u32 k = end;
            while (in[k] && in[k] != '}' && in[k] != '[')
                ++k;
            if (in[k] == '[')
                return MsiFail(p, MSI_ERR_PACKAGE_REJECTED, "a formatted value uses a form that is not supported");
        }
        if (in[i] == '[' && in[end] == '\\' && in[end + 1])
            end += 2;
        if (in[i] == '[')
            while (in[end] && in[end] != ']')
                ++end;
        if (in[i] != '[' || in[end] != ']')
        {
            if (!MsiAppendN(out, cap, in + i, 1))
                return MsiFail(p, MSI_ERR_PACKAGE_REJECTED, "a formatted value is too long");
            ++i;
            continue;
        }
        char token[100], path[MSI_PATH];
        const u32 n = end - i - 1;
        if (n >= sizeof(token))
            return MsiFail(p, MSI_ERR_PACKAGE_INVALID, "a property reference is too long");
        MsiCopy(token, in + i + 1, n);
        token[n] = 0;
        i = end + 1;
        const char* text = path;
        u32 row;
        if (token[0] == '\\')
        {
            path[0] = token[1];
            path[1] = 0;
        }
        else if (token[0] == '%' || MsiHasChar(token, '['))
        {
            return MsiFail(p, MSI_ERR_PACKAGE_REJECTED, "a formatted value uses a form that is not supported");
        }
        else if (token[0] == '#' || token[0] == '!')
        {
            if (!MsiFilePath(p, token + 1, path))
                return 0;
        }
        else if (token[0] == '$')
        {
            if (!MsiComponentDir(p, token + 1, path))
                return 0;
        }
        else if (MsiUserFolder(token) || MsiIsMachineFolder(token) || MsiFindRow(p, &p->dirs, token, &row))
        {
            if (!MsiResolveDir(p, token, path, 0))
                return 0;
            if (!MsiAppend(path, MSI_PATH, "\\"))
                return MsiFail(p, MSI_ERR_PACKAGE_REJECTED, "a formatted value is too long");
        }
        else
        {
            if (!MsiFindRow(p, &p->props, token, &row))
                return MsiFail(p, MSI_ERR_PACKAGE_REJECTED,
                               "a formatted value uses a property the package does not define");
            text = MsiStr(&p->db, &p->props, row, 1);
        }
        if (!MsiAppend(out, cap, text))
            return MsiFail(p, MSI_ERR_PACKAGE_REJECTED, "a formatted value is too long");
    }
    return 1;
}

/* Whether uninstall leaves what `component` installs. 0: no such component. */
static inline int MsiPermanent(MsiPlan* p, const char* component, u8* permanent)
{
    u32 row;
    if (!MsiFindRow(p, &p->comps, component, &row))
        return MsiFail(p, MSI_ERR_PACKAGE_INVALID, "a table names a component that does not exist");
    *permanent = (MsiInt(&p->comps, row, MsiColumn(&p->db, &p->comps, "Attributes"), 0) & MSI_COMPONENT_PERMANENT) != 0;
    return 1;
}

static inline int MsiAddFile(MsiPlan* p, const char* path, const u8* data, u32 size, const char* component)
{
    u8 permanent = 0;
    if (!MsiPermanent(p, component, &permanent))
        return 0;
    /* A cached package decides what an uninstall deletes. */
    const char* under = path + MsiLen(p->profile);
    if (MsiStartsNoCase(under, MSI_CACHE_DIR))
        return MsiFail(p, MSI_ERR_PACKAGE_REJECTED, "the package writes into the installer's own folder");
    for (u32 i = 0; i < p->nfiles; ++i)
        if (MsiEqNoCase(p->file_items[i].path, path))
            return MsiFail(p, MSI_ERR_PACKAGE_REJECTED, "two entries install the same file");
    MsiFileItem* f = &p->file_items[p->nfiles];
    MsiCopy(f->path, path, MsiLen(path) + 1);
    f->size = size;
    f->permanent = permanent;
    if (data)
    {
        f->data = (u8*)MSI_ALLOC((size_t)size + 1);
        if (!f->data)
            return MsiFail(p, MSI_ERR_OUTOFMEMORY, "out of memory");
        MsiCopy(f->data, data, size);
    }
    ++p->nfiles;
    return 1;
}

static inline int MsiPlanFiles(MsiPlan* p, int extract)
{
    const int name_col = MsiColumn(&p->db, &p->files, "FileName");
    const int cab_col = MsiColumn(&p->db, &p->media, "Cabinet");
    const int comp_col = MsiColumn(&p->db, &p->files, "Component_");
    const int size_col = MsiColumn(&p->db, &p->files, "FileSize");
    u8* cabs[8] = {0};
    MsiCab readers[8];
    u32 ncabs = 0, total = 0;
    int ok = 1;
    if (p->files.rows != 0 && name_col < 0)
        return MsiFail(p, MSI_ERR_PACKAGE_REJECTED, "the File table is malformed");
    for (u32 r = 0; extract && ok && r < p->media.rows; ++r)
    {
        const char* cabinet = MsiStr(&p->db, &p->media, r, cab_col);
        u32 len = 0;
        if (!cabinet[0])
            continue;
        if (cabinet[0] != '#' || ncabs == 8 || !MsiDbStream(&p->db, cabinet + 1, 0, &cabs[ncabs], &len) ||
            !MsiCabOpen(&readers[ncabs], cabs[ncabs], len))
            ok = MsiFail(p, MSI_ERR_PACKAGE_REJECTED, "only embedded cabinets are supported");
        else
            ++ncabs;
    }
    for (u32 r = 0; ok && r < p->files.rows; ++r)
    {
        const char* key = MsiStr(&p->db, &p->files, r, 0);
        char path[MSI_PATH];
        const u8* data = 0;
        u32 size = 0;
        ok = MsiFilePath(p, key, path);
        for (u32 c = 0; ok && c < ncabs && !data; ++c)
            if (!MsiCabExtract(&readers[c], key, &data, &size))
                data = 0;
        if (ok && extract)
        {
            if (!data || size > MSI_MAX_TOTAL - total)
                ok = MsiFail(p, MSI_ERR_PACKAGE_INVALID, "a file is missing from the cabinet, damaged or too large");
            else if (MsiInt(&p->files, r, size_col, -1) != (int)size)
                ok = MsiFail(p, MSI_ERR_PACKAGE_INVALID, "a file in the cabinet does not have the size it should");
            total += ok ? size : 0;
        }
        ok = ok && MsiAddFile(p, path, data, size, MsiStr(&p->db, &p->files, r, comp_col));
    }
    for (u32 c = 0; c < ncabs; ++c)
        MsiCabClose(&readers[c]);
    for (u32 c = 0; c < 8; ++c)
        MSI_FREE(cabs[c]);
    return ok;
}

static inline void MsiPut16(u8* p, u32 v)
{
    p[0] = (u8)v;
    p[1] = (u8)(v >> 8);
}

static inline void MsiPut32(u8* p, u32 v)
{
    MsiPut16(p, v);
    MsiPut16(p + 2, v >> 16);
}

// GAP: the Start menu reads /APPS manifests, not .lnk files - when it learns them.
typedef struct MsiLink
{
    char target[MSI_PATH], work_dir[MSI_PATH]; /* absolute; work_dir may be "" */
    char description[256], args[256];
    u32 show, hotkey;
} MsiLink;

#define MSI_LINK_MAX (0x4Cu + 3u * (2u + 2u * 256u) + 0x314u + 4u)

/* A [MS-SHLLINK] file: header, the optional strings in the order the format
 * fixes and an EnvironmentVariableDataBlock carrying the absolute target. */
static inline u32 MsiBuildLink(const MsiLink* link, u8 out[MSI_LINK_MAX])
{
    static const u8 kClsid[16] = {0x01, 0x14, 0x02, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46};
    const char* const strings[3] = {link->description, link->work_dir, link->args};
    const u32 has[3] = {0x04u, 0x10u, 0x20u}; /* HasName, HasWorkingDir, HasArguments */
    u32 flags = 0x80u | 0x200u;               /* IsUnicode | HasExpString */
    u32 at = 0x4C;
    MsiZero(out, MSI_LINK_MAX);
    MsiPut32(out, 0x4C);
    MsiCopy(out + 4, kClsid, 16);
    MsiPut32(out + 60, link->show);
    MsiPut16(out + 64, link->hotkey);
    for (u32 s = 0; s < 3; ++s)
    {
        const u32 n = MsiLen(strings[s]);
        if (!n)
            continue;
        flags |= has[s];
        MsiPut16(out + at, n);
        at += 2;
        for (u32 i = 0; i < n; ++i, at += 2)
            MsiPut16(out + at, (u8)strings[s][i]);
    }
    MsiPut32(out + 20, flags);
    MsiPut32(out + at, 0x314);
    MsiPut32(out + at + 4, 0xA0000001u);
    for (u32 i = 0; link->target[i]; ++i) /* shorter than the block's 260 */
    {
        out[at + 8 + i] = (u8)link->target[i];
        MsiPut16(out + at + 268 + i * 2, (u8)link->target[i]);
    }
    return at + 0x314 + 4; /* + TerminalBlock */
}

// GAP: Icon_ / IconIndex are not applied, the shortcut shows its target's icon -
// when something reads .lnk files.
static inline int MsiPlanShortcuts(MsiPlan* p)
{
    MsiTable* t = &p->links;
    const int dir = MsiColumn(&p->db, t, "Directory_"), name = MsiColumn(&p->db, t, "Name"),
              comp = MsiColumn(&p->db, t, "Component_"), target = MsiColumn(&p->db, t, "Target"),
              args = MsiColumn(&p->db, t, "Arguments"), about = MsiColumn(&p->db, t, "Description"),
              work = MsiColumn(&p->db, t, "WkDir"), show = MsiColumn(&p->db, t, "ShowCmd"),
              hotkey = MsiColumn(&p->db, t, "Hotkey");
    for (u32 r = 0; r < t->rows; ++r)
    {
        char path[MSI_PATH], reference[100] = "[";
        MsiLink link;
        MsiZero(&link, sizeof(link));
        const char* leaf = MsiLongName(MsiStr(&p->db, t, r, name));
        if (!MsiResolveDir(p, MsiStr(&p->db, t, r, dir), path, 0))
            return 0;
        if (!MsiSafeName(leaf))
            return MsiFail(p, MSI_ERR_PACKAGE_REJECTED, "the package has an unsafe file name");
        if (!MsiJoin(p, path, leaf))
            return 0;
        if (!MsiAppend(path, MSI_PATH, ".lnk"))
            return MsiFail(p, MSI_ERR_PACKAGE_REJECTED, "a destination path is too long");
        const char* wanted = MsiStr(&p->db, t, r, target);
        if (wanted[0] == '[')
        {
            if (!MsiFormat(p, wanted, link.target, sizeof(link.target)))
                return 0;
        }
        else /* an advertised shortcut: it opens the component's key file */
        {
            u32 row;
            if (!MsiFindRow(p, &p->comps, MsiStr(&p->db, t, r, comp), &row) ||
                !MsiFilePath(p, MsiStr(&p->db, &p->comps, row, MsiColumn(&p->db, &p->comps, "KeyPath")), link.target))
                return MsiFail(p, MSI_ERR_PACKAGE_INVALID, "a shortcut has no target file");
        }
        if (!MsiFormat(p, MsiStr(&p->db, t, r, args), link.args, sizeof(link.args)))
            return 0;
        if (!MsiAppend(link.description, sizeof(link.description), MsiStr(&p->db, t, r, about)))
            return MsiFail(p, MSI_ERR_PACKAGE_REJECTED, "a shortcut's description is too long");
        /* WkDir is the name of a directory or property, not a formatted text. */
        const char* place = MsiStr(&p->db, t, r, work);
        if (place[0])
        {
            if (!MsiAppend(reference, sizeof(reference), place) || !MsiAppend(reference, sizeof(reference), "]"))
                return MsiFail(p, MSI_ERR_PACKAGE_REJECTED, "a shortcut's working directory is too long");
            if (!MsiFormat(p, reference, link.work_dir, sizeof(link.work_dir)))
                return 0;
        }
        const int shown = MsiInt(t, r, show, 1);
        link.show = shown == 3 || shown == 7 ? (u32)shown : 1u; /* maximised, minimised, normal */
        link.hotkey = (u32)MsiInt(t, r, hotkey, 0) & 0xFFFFu;
        u8 bytes[MSI_LINK_MAX];
        const u32 len = MsiBuildLink(&link, bytes);
        if (!MsiAddFile(p, path, bytes, len, MsiStr(&p->db, t, r, comp)))
            return 0;
    }
    return 1;
}

static inline int MsiHexDigit(char c)
{
    c = MsiLower(c);
    return (c >= '0' && c <= '9') ? c - '0' : (c >= 'a' && c <= 'f') ? c - 'a' + 10 : -1;
}

/* Decode a Registry table Value column into typed data. */
static inline int MsiRegData(MsiPlan* p, const char* raw, MsiRegItem* item)
{
    char text[MSI_VALUE];
    int multi = 0;
    for (const char* s = raw; *s; ++s)
        if (s[0] == '[' && s[1] == '~' && s[2] == ']')
            multi = 1;
    u8* data = (u8*)MSI_ALLOC(MSI_VALUE + 4);
    if (!data)
        return MsiFail(p, MSI_ERR_OUTOFMEMORY, "out of memory");
    item->data = data;
    if (multi)
    {
        item->type = MSI_REG_MULTI_SZ;
        u32 used = 0;
        for (const char* s = raw;;)
        {
            char piece[MSI_VALUE];
            u32 n = 0;
            while (s[n] && !(s[n] == '[' && s[n + 1] == '~' && s[n + 2] == ']') && n < sizeof(piece) - 1)
                piece[n] = s[n], ++n;
            piece[n] = 0;
            /* A cut piece has no delimiter to step over. */
            if (s[n] && !(s[n] == '[' && s[n + 1] == '~' && s[n + 2] == ']'))
                return MsiFail(p, MSI_ERR_PACKAGE_REJECTED, "a registry value is too long");
            if (!MsiFormat(p, piece, text, sizeof(text)))
                return 0;
            const u32 len = MsiLen(text);
            if (len != 0)
            {
                if (len + 1 > MSI_VALUE - used)
                    return MsiFail(p, MSI_ERR_PACKAGE_REJECTED, "a registry value is too long");
                MsiCopy(data + used, text, len + 1);
                used += len + 1;
            }
            if (!s[n])
                break;
            s += n + 3;
        }
        /* [~] on one side only appends or prepends to what is already there. */
        const u32 all = MsiLen(raw);
        const int leads = raw[0] == '[' && raw[1] == '~' && raw[2] == ']';
        const int trails = all >= 3 && MsiEq(raw + all - 3, "[~]");
        if (leads != trails)
            return MsiFail(p, MSI_ERR_PACKAGE_REJECTED, "appending to a multi-string registry value is not supported");
        data[used++] = 0;
        item->len = used;
        return 1;
    }
    if (!MsiFormat(p, raw[0] == '#' ? raw + 1 : raw, text, sizeof(text)))
        return 0;
    item->type = MSI_REG_SZ;
    const char* s = text;
    if (raw[0] == '#' && raw[1] == '%')
    {
        item->type = MSI_REG_EXPAND_SZ;
        ++s;
    }
    else if (raw[0] == '#' && (raw[1] == 'x' || raw[1] == 'X'))
    {
        item->type = MSI_REG_BINARY;
        u32 n = 0;
        for (++s; s[0] && s[1] && MsiHexDigit(s[0]) >= 0 && MsiHexDigit(s[1]) >= 0 && n < MSI_VALUE; s += 2)
            data[n++] = (u8)(MsiHexDigit(s[0]) * 16 + MsiHexDigit(s[1]));
        item->len = n;
        return *s == 0 || MsiFail(p, MSI_ERR_PACKAGE_INVALID, "a binary registry value is malformed");
    }
    else if (raw[0] == '#' && raw[1] != '#')
    {
        item->type = MSI_REG_DWORD;
        const int minus = *s == '-';
        s += (*s == '-' || *s == '+');
        u64 v = 0;
        for (; *s >= '0' && *s <= '9' && v <= 0xFFFFFFFFull; ++s)
            v = v * 10 + (u64)(*s - '0');
        if (*s || v > 0xFFFFFFFFull)
            return MsiFail(p, MSI_ERR_PACKAGE_INVALID, "an integer registry value is malformed");
        MsiPut32(data, minus ? 0u - (u32)v : (u32)v);
        item->len = 4;
        return 1;
    }
    item->len = MsiLen(s) + 1;
    MsiCopy(data, s, item->len);
    return 1;
}

static inline int MsiSafeKey(const char* k)
{
    const u32 n = MsiLen(k);
    if (n == 0 || k[0] == '\\' || k[n - 1] == '\\')
        return 0;
    for (u32 i = 0; i < n; ++i)
        if ((u8)k[i] < 0x20 || (u8)k[i] >= 0x7F || (k[i] == '\\' && k[i + 1] == '\\'))
            return 0;
    return 1;
}

/* Whether `key` is the Uninstall key or below it: what is installed, and which
 * entries are ours, is read from there. */
static inline int MsiInUninstallRoot(const char* key)
{
    const u32 n = sizeof(MSI_UNINSTALL_ROOT) - 1;
    return MsiStartsNoCase(key, MSI_UNINSTALL_ROOT) && (key[n] == 0 || key[n] == '\\');
}

static inline int MsiPlanRegistry(MsiPlan* p)
{
    MsiTable* t = &p->regs;
    const int root = MsiColumn(&p->db, t, "Root"), key = MsiColumn(&p->db, t, "Key"),
              name = MsiColumn(&p->db, t, "Name"), value = MsiColumn(&p->db, t, "Value"),
              comp = MsiColumn(&p->db, t, "Component_");
    for (u32 r = 0; r < t->rows; ++r)
    {
        MsiRegItem* item = &p->reg_items[p->nregs];
        const int where = MsiInt(t, r, root, 99);
        if (where != -1 && where != 0 && where != 1)
            return MsiFail(p, MSI_ERR_PACKAGE_REJECTED, "the package writes machine-wide registry keys");
        char text[256];
        item->key[0] = 0;
        if (where == 0)
            (void)MsiAppend(item->key, sizeof(item->key), "Software\\Classes\\");
        if (!MsiFormat(p, MsiStr(&p->db, t, r, key), text, sizeof(text)))
            return 0;
        if (!MsiSafeKey(text) || !MsiAppend(item->key, sizeof(item->key), text))
            return MsiFail(p, MSI_ERR_PACKAGE_REJECTED, "a registry key is malformed or too long");
        if (MsiInUninstallRoot(item->key))
            return MsiFail(p, MSI_ERR_PACKAGE_REJECTED, "the package writes into the list of installed programs");
        const char* n = MsiStr(&p->db, t, r, name);
        const char* v = MsiStr(&p->db, t, r, value);
        const int key_only = !v[0] && (MsiEq(n, "+") || MsiEq(n, "-") || MsiEq(n, "*"));
        item->name[0] = 0;
        if (!MsiPermanent(p, MsiStr(&p->db, t, r, comp), &item->permanent))
            return 0;
        /* "-" and "*" delete the key with everything below it, whoever wrote it. */
        if (key_only && n[0] != '+')
            return MsiFail(p, MSI_ERR_PACKAGE_REJECTED, "deleting a whole registry key on uninstall is not supported");
        if (!key_only)
        {
            if (!MsiFormat(p, n, text, sizeof(text)) || !MsiAppend(item->name, sizeof(item->name), text))
                return MsiFail(p, MSI_ERR_PACKAGE_REJECTED, "a registry value name is too long");
            for (u32 i = 0; i < p->nregs; ++i)
                if (p->reg_items[i].data && MsiEqNoCase(p->reg_items[i].key, item->key) &&
                    MsiEqNoCase(p->reg_items[i].name, item->name))
                    return MsiFail(p, MSI_ERR_PACKAGE_REJECTED, "two rows write the same registry value");
            ++p->nregs; /* counted first so a failed decode still frees data */
            if (!MsiRegData(p, v, item))
                return 0;
        }
        else
        {
            ++p->nregs;
        }
    }
    return 1;
}

/* Only tables msi.dll applies, or that merely describe the package, may have
 * rows: any other one asks for an effect that would silently be missing. */
static inline int MsiPlanTables(MsiPlan* p)
{
    static const char* const kAllowed[] = {
        /* applied */
        "Property", "Directory", "Component", "File", "Media", "Registry", "Shortcut",
        /* schema, features (every component installs), action order, UI, data */
        "_Validation", "Feature", "FeatureComponents", "InstallExecuteSequence", "InstallUISequence",
        "AdminExecuteSequence", "AdminUISequence", "AdvtExecuteSequence", "AdvtUISequence", "ActionText", "Error",
        "UIText", "TextStyle", "Dialog", "Control", "ControlCondition", "ControlEvent", "EventMapping", "RadioButton",
        "ListBox", "ListView", "ComboBox", "CheckBox", "Billboard", "BBControl", "Binary", "Icon", "MsiFileHash",
        "MsiDigitalSignature", "MsiDigitalCertificate", "ReserveCost"};
    const u32 nallowed = sizeof(kAllowed) / sizeof(kAllowed[0]);
    u32 ids[MSI_MAX_TABLES], count = 0;
    if (!MsiTableIds(&p->db, ids, &count))
        return MsiFail(p, MSI_ERR_PACKAGE_INVALID, "the table list is malformed");
    for (u32 t = 0; t < count; ++t)
    {
        const char* name = MsiDbString(&p->db, ids[t]);
        u32 i = 0;
        while (i < nallowed && !MsiEq(name, kAllowed[i]))
            ++i;
        if (i < nallowed || !MsiTableHasData(&p->db, name))
            continue;
        return MsiFail(p, MSI_ERR_PACKAGE_REJECTED,
                       MsiEq(name, "CustomAction") ? "custom actions are not supported"
                                                   : "the package needs installer actions msi.dll does not support");
    }
    return 1;
}

/* Refuse what this installer would only half do. */
static inline int MsiPlanChecks(MsiPlan* p)
{
    if (!MsiPlanTables(p))
        return 0;
    const int condition = MsiColumn(&p->db, &p->comps, "Condition");
    const int attributes = MsiColumn(&p->db, &p->comps, "Attributes");
    for (u32 r = 0; r < p->comps.rows; ++r)
    {
        if (MsiStr(&p->db, &p->comps, r, condition)[0])
            return MsiFail(p, MSI_ERR_PACKAGE_REJECTED, "conditional components are not supported");
        if (MsiInt(&p->comps, r, attributes, 0) & MSI_COMPONENT_SOURCE_ONLY)
            return MsiFail(p, MSI_ERR_PACKAGE_REJECTED, "a component that must run from source is not supported");
    }
    /* A property named after a directory is where that directory goes, instead
     * of the place the Directory table gives it. */
    for (u32 r = 0; r < p->props.rows; ++r)
    {
        u32 row;
        const char* name = MsiStr(&p->db, &p->props, r, 0);
        if (MsiStr(&p->db, &p->props, r, 1)[0] && (MsiEq(name, "TARGETDIR") || MsiUserFolder(name) ||
                                                   MsiIsMachineFolder(name) || MsiFindRow(p, &p->dirs, name, &row)))
            return MsiFail(p, MSI_ERR_PACKAGE_REJECTED, "the package moves a directory with a property");
    }
    if (MsiEq(MsiProperty(p, "ALLUSERS"), "1"))
        return MsiFail(p, MSI_ERR_PACKAGE_REJECTED, "installing for all users is not supported");
    const char* product = MsiProperty(p, "ProductCode");
    if (!MsiIsGuid(product))
        return MsiFail(p, MSI_ERR_PACKAGE_INVALID, "the package has no valid ProductCode");
    MsiCopy(p->product, product, 39);
    return 1;
}

static inline void MsiPlanClose(MsiPlan* p)
{
    for (u32 i = 0; p->file_items && i < p->nfiles; ++i)
        MSI_FREE(p->file_items[i].data);
    for (u32 i = 0; p->reg_items && i < p->nregs; ++i)
        MSI_FREE(p->reg_items[i].data);
    MSI_FREE(p->file_items);
    MSI_FREE(p->reg_items);
    MSI_FREE(p->made_dirs);
    MsiTableClose(&p->props);
    MsiTableClose(&p->dirs);
    MsiTableClose(&p->comps);
    MsiTableClose(&p->files);
    MsiTableClose(&p->media);
    MsiTableClose(&p->regs);
    MsiTableClose(&p->links);
    MsiDbClose(&p->db);
}

/* "X:\..." or nothing: a relative destination would follow the caller's drive. */
static inline int MsiProfileKnown(const char* profile)
{
    return MsiLen(profile) >= 4 && profile[1] == ':' && profile[2] == '\\';
}

/* Build the plan. `extract` also decompresses the file contents (install).
 * Returns 0 and sets status (never 0 then) / error on refusal. Always
 * MsiPlanClose. */
static inline int MsiPlanBuild(MsiPlan* p, const u8* pkg, u32 len, const char* profile, int extract)
{
    MsiZero(p, sizeof(*p));
    p->profile = profile;
    if (!MsiProfileKnown(profile))
        return MsiFail(p, MSI_ERR_INSTALL_FAILURE, "the user's profile folder is not known");
    if (!MsiDbOpen(&p->db, pkg, len))
        return MsiFail(p, MSI_ERR_PACKAGE_INVALID, "not a Windows Installer package");
    if (MsiTableOpen(&p->db, "Property", &p->props) != 1 || MsiTableOpen(&p->db, "Directory", &p->dirs) < 0 ||
        MsiTableOpen(&p->db, "Component", &p->comps) < 0 || MsiTableOpen(&p->db, "File", &p->files) < 0 ||
        MsiTableOpen(&p->db, "Media", &p->media) < 0 || MsiTableOpen(&p->db, "Registry", &p->regs) < 0 ||
        MsiTableOpen(&p->db, "Shortcut", &p->links) < 0)
        return MsiFail(p, MSI_ERR_PACKAGE_INVALID, "a database table is missing or malformed");
    if (p->files.rows > MSI_MAX_FILES || p->links.rows > MSI_MAX_SHORTCUTS || p->regs.rows > MSI_MAX_REGS)
        return MsiFail(p, MSI_ERR_PACKAGE_REJECTED, "the package has too many files or registry rows");
    const size_t file_bytes = (size_t)(p->files.rows + p->links.rows + 1) * sizeof(MsiFileItem);
    const size_t reg_bytes = (size_t)(p->regs.rows + 1) * sizeof(MsiRegItem);
    p->file_items = (MsiFileItem*)MSI_ALLOC(file_bytes);
    p->reg_items = (MsiRegItem*)MSI_ALLOC(reg_bytes);
    p->made_dirs = (char(*)[MSI_PATH])MSI_ALLOC(128 * MSI_PATH);
    if (!p->file_items || !p->reg_items || !p->made_dirs)
        return MsiFail(p, MSI_ERR_OUTOFMEMORY, "out of memory");
    MsiZero(p->file_items, file_bytes);
    MsiZero(p->reg_items, reg_bytes);
    const int ok = MsiPlanChecks(p) && MsiPlanFiles(p, extract) && MsiPlanShortcuts(p) && MsiPlanRegistry(p);
    if (ok && p->db.corrupt)
        return MsiFail(p, MSI_ERR_PACKAGE_INVALID, "the string pool is corrupt");
    /* A refusal that named no reason must still not read as success. */
    if (!ok)
        return MsiFail(p, MSI_ERR_INSTALL_FAILURE, "the package could not be planned");
    return ok;
}

#endif /* DUETOS_MSI_PLAN_H */
