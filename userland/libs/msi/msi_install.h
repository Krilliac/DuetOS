/*
 * userland/libs/msi/msi_install.h - apply or remove a plan (msi_plan.h)
 * through host callbacks. msi.dll binds them to the ordinary kernel32 /
 * advapi32 calls, so a package can do nothing the calling user cannot; the
 * host test binds them to an in-memory system.
 *
 * Install never overwrites a file, a registry value or an Uninstall entry that
 * already exists, so rollback and uninstall only ever delete what the product
 * created. A copy of the package is cached under
 * AppData\Local\Microsoft\Installer for uninstall and re-validated when it is
 * read back.
 *
 * The cache and the Uninstall entry are written before anything else: the
 * entry's LocalPackage value first, which marks it as ours, and its
 * WindowsInstaller value last. An entry with the first but not the second is an
 * install or uninstall that stopped part way; the next run removes it from the
 * cache first. Removal reports success only when everything went.
 *
 * A lookup has three answers. One that failed (MSI_UNKNOWN) never counts as "not
 * there": the run stops with a failure instead of deleting or writing on a guess.
 *
 * Caller serialises installs and uninstalls of one product: they race.
 */
#ifndef DUETOS_MSI_INSTALL_H
#define DUETOS_MSI_INSTALL_H

#include "msi_plan.h"

#define MSI_UNINSTALL_KEY MSI_UNINSTALL_ROOT "\\"

/* What write_file returns when it did not create the file, for example because
 * another program just did (ERROR_FILE_EXISTS). */
#define MSI_NOT_CREATED 80u

/* What file_exists, reg_key_exists and reg_value_exists return. Compare with one
 * of these, never as a truth value. */
#define MSI_UNKNOWN (-1) /* could not look: no handle left, no right to read, an I/O error */
#define MSI_ABSENT 0     /* looked, and it is not there */
#define MSI_PRESENT 1

typedef struct MsiHost
{
    void* ctx;
    const char* profile;                 /* e.g. X:\Users\name, no trailing separator */
    u32 (*make_dir)(void*, const char*); /* 0 also when it already exists */
    void (*remove_dir)(void*, const char*);
    int (*file_exists)(void*, const char*);
    u32 (*write_file)(void*, const char*, const u8*, u32);    /* MSI_NOT_CREATED: nothing of ours is there */
    u32 (*read_file)(void*, const char*, u8** out, u32* len); /* MSI_ALLOC'd */
    u32 (*delete_file)(void*, const char*);                   /* 0 also when it is not there */
    int (*reg_key_exists)(void*, const char*);                /* all keys are under HKCU */
    int (*reg_value_exists)(void*, const char*, const char*);
    u32 (*reg_create_key)(void*, const char*);
    u32 (*reg_set)(void*, const char*, const char*, u32, const u8*, u32);
    u32 (*reg_delete_value)(void*, const char*, const char*); /* 0 also when it is not there */
    u32 (*reg_delete_key_if_empty)(void*, const char*);       /* 0 also when absent or not empty */
    /* Whatever is in it. The key itself goes last, values included, in one step. 0 also when absent. */
    u32 (*reg_delete_tree)(void*, const char*);
    void (*message)(void*, const char*);
} MsiHost;

static inline u32 MsiReport(const MsiHost* h, u32 status, const char* why)
{
    h->message(h->ctx, why ? why : "installation failed");
    return status;
}

static inline int MsiCachePath(const MsiHost* h, const char* product, char out[MSI_PATH])
{
    out[0] = 0;
    return MsiAppend(out, MSI_PATH, h->profile) && MsiAppend(out, MSI_PATH, MSI_CACHE_DIR) &&
           MsiAppend(out, MSI_PATH, product) && MsiAppend(out, MSI_PATH, ".msi");
}

static inline u32 MsiMakeParents(const MsiHost* h, const char* path)
{
    char prefix[MSI_PATH];
    const u32 base = MsiLen(h->profile);
    /* Every level below "X:\", including the profile's own ancestors. */
    for (u32 i = 3; path[i] && i < MSI_PATH - 1; ++i)
    {
        if (path[i] != '\\')
            continue;
        MsiCopy(prefix, path, i);
        prefix[i] = 0;
        const u32 rc = h->make_dir(h->ctx, prefix);
        if (rc != 0 && i > base)
            return rc;
    }
    return 0;
}

/* Removal carries on past a failure and reports the first one. */
static inline void MsiKeepFirst(u32* first, u32 rc)
{
    if (!*first)
        *first = rc;
}

/* Length of `key` without its last component; 0 when it has only one. */
static inline u32 MsiParentKey(const char* key, u32 n)
{
    while (n > 0 && key[n - 1] != '\\')
        --n;
    return n > 0 ? n - 1 : 0;
}

/* How much of `key` exists already, as a length in `*had`. Returns 0 when a
 * lookup failed: then nobody knows. */
static inline int MsiKeyHad(const MsiHost* h, const char* key, u32* had)
{
    char walk[128];
    *had = 0;
    for (u32 i = 0;; ++i)
    {
        walk[i] = key[i];
        if (key[i] && key[i] != '\\')
            continue;
        walk[i] = 0;
        const int there = h->reg_key_exists(h->ctx, walk);
        if (there != MSI_PRESENT)
            return there == MSI_ABSENT;
        *had = i;
        if (!key[i])
            return 1;
        walk[i] = '\\';
    }
}

/* Delete `key` and then its parents, as far as they are empty, down to the
 * first `keep` characters. Only the key itself counts as a failure: pruning a
 * parent is tidying, and a built-in key may refuse. */
static inline u32 MsiDeleteKeys(const MsiHost* h, const char* key, u32 keep)
{
    char walk[128];
    u32 failed = 0;
    const u32 own = MsiLen(key);
    MsiCopy(walk, key, own + 1);
    for (u32 n = own; n > keep; n = MsiParentKey(walk, n))
    {
        walk[n] = 0;
        const u32 rc = h->reg_delete_key_if_empty(h->ctx, walk);
        if (n == own)
            failed = rc;
    }
    return failed;
}

// GAP: an uninstall does not know which empty keys and directories were there
// before the install, so those it names go too - when the cache records what the
// install created; at the latest when RemoveDirectory does something.
/* What an uninstall leaves of `key`: none of the parents in the first two
 * levels ("Software\Vendor") is pruned. */
static inline u32 MsiUninstallKeeps(const char* key)
{
    const u32 parent = MsiParentKey(key, MsiLen(key));
    u32 separators = 0;
    for (u32 i = 0; i < parent; ++i)
        if (key[i] == '\\' && ++separators == 2)
            return i;
    return parent;
}

/* Remove the first `nfiles` files and `nregs` registry items. A rollback
 * removes what this install wrote; an uninstall leaves permanent components.
 * Returns the first failure. */
static inline u32 MsiRemove(const MsiPlan* p, const MsiHost* h, u32 nfiles, u32 nregs, int rollback)
{
    u32 failed = 0;
    for (u32 i = nfiles; i > 0; --i)
    {
        const MsiFileItem* f = &p->file_items[i - 1];
        if (rollback ? !f->kept : !f->permanent)
            MsiKeepFirst(&failed, h->delete_file(h->ctx, f->path));
    }
    for (u32 i = nregs; i > 0; --i)
    {
        const MsiRegItem* r = &p->reg_items[i - 1];
        if (rollback ? r->kept : r->permanent)
            continue;
        if (r->data)
            MsiKeepFirst(&failed, h->reg_delete_value(h->ctx, r->key, r->name));
        MsiKeepFirst(&failed, MsiDeleteKeys(h, r->key, rollback ? r->had : MsiUninstallKeeps(r->key)));
    }
    /* Longest first, so children go before their parents. */
    for (u32 len = MSI_PATH; len > 0; --len)
        for (u32 i = 0; i < p->ndirs; ++i)
            if (MsiLen(p->made_dirs[i]) == len)
                h->remove_dir(h->ctx, p->made_dirs[i]);
    return failed;
}

/* Whether the Uninstall entry `key` is one this file wrote (MSI_PRESENT etc.).
 * Its name alone says nothing: a package chooses its own product code. */
static inline int MsiOwnEntry(const MsiHost* h, const char* key, const char* cache)
{
    const int marked = h->reg_value_exists(h->ctx, key, "LocalPackage");
    return marked == MSI_PRESENT ? h->file_exists(h->ctx, cache) : marked;
}

static inline u32 MsiCannotLook(const MsiHost* h)
{
    return MsiReport(h, MSI_ERR_INSTALL_FAILURE, "could not find out what is installed; try again");
}

/* Remove an entry that holds nothing. One that is not empty stays: no failure. */
static inline u32 MsiDropEmptyEntry(const MsiHost* h, const char* key)
{
    const u32 rc = h->reg_delete_key_if_empty(h->ctx, key);
    return rc ? MsiReport(h, rc, "an empty Uninstall entry could not be checked or removed") : 0;
}

/* Uninstall: drop the entry and then the cache, once everything else is gone.
 * The entry is the product's, so what the program added to it goes as well: left
 * behind it would read as somebody else's and block the next install.
 * LocalPackage goes with the key itself, so a stop or a failure is resumed. */
static inline u32 MsiDropEntry(const MsiHost* h, const char* key, const char* cache)
{
    u32 failed = h->reg_delete_value(h->ctx, key, "WindowsInstaller");
    if (!failed)
        failed = h->reg_delete_tree(h->ctx, key);
    if (!failed && h->reg_key_exists(h->ctx, key) != MSI_ABSENT)
        failed = MSI_ERR_INSTALL_FAILURE;
    if (!failed) /* a cache left over is replaced by the next install */
        (void)h->delete_file(h->ctx, cache);
    return failed;
}

/* Rollback: the same for the values this install wrote and the keys it created
 * (`keep`: see MsiDeleteKeys). Anything else in there came from another program
 * a moment ago and stays. */
static inline u32 MsiForget(const MsiHost* h, const char* key, const char* cache, u32 keep)
{
    static const char* const kValues[] = {"WindowsInstaller", "DisplayName",     "DisplayVersion",
                                          "Publisher",        "UninstallString", "LocalPackage"};
    u32 failed = 0;
    for (u32 i = 0; !failed && i < sizeof(kValues) / sizeof(kValues[0]); ++i)
        failed = h->reg_delete_value(h->ctx, key, kValues[i]);
    if (!failed)
        failed = MsiDeleteKeys(h, key, keep);
    if (!failed) /* a cache left over is replaced by the next install */
        (void)h->delete_file(h->ctx, cache);
    return failed;
}

// GAP: after an interrupted install, a permanent file it cut short is kept, and
// a file somebody else put at a destination it had not reached is removed. The
// same goes for an item another program created during an install whose rollback
// then failed: the uninstall that finishes the job takes it for the product's -
// when the cache records which items the install had finished.
/* Remove a product as its cached package describes it. */
static inline u32 MsiRemoveCached(const char* product, const MsiHost* h, const char* key, const char* cache)
{
    u8* pkg = 0;
    u32 len = 0;
    MsiPlan* p = (MsiPlan*)MSI_ALLOC(sizeof(MsiPlan));
    if (!p || h->read_file(h->ctx, cache, &pkg, &len) != 0)
    {
        MSI_FREE(p);
        return MsiReport(h, MSI_ERR_INSTALL_FAILURE, "the cached package cannot be read");
    }
    u32 rc = 0;
    if (MsiPlanBuild(p, pkg, len, h->profile, 0) && MsiEqNoCase(p->product, product))
    {
        rc = MsiRemove(p, h, p->nfiles, p->nregs, 0);
        if (!rc)
            rc = MsiDropEntry(h, key, cache);
        if (rc)
            (void)MsiReport(h, rc,
                            rc == MSI_ERR_ACCESS_DENIED
                                ? "access denied: this user may not remove the product; it stays installed"
                                : "the product could not be removed completely (is it running?); uninstall it again");
    }
    else
    {
        rc = MsiReport(h, p->status ? p->status : MSI_ERR_PACKAGE_INVALID, "the cached package is not usable");
    }
    MsiPlanClose(p);
    MSI_FREE(p);
    MSI_FREE(pkg);
    return rc;
}

static inline u32 MsiSetString(const MsiHost* h, const char* key, const char* name, const char* value)
{
    return h->reg_set(h->ctx, key, name, MSI_REG_SZ, (const u8*)value, MsiLen(value) + 1);
}

static inline u32 MsiWriteUninstall(MsiPlan* p, const MsiHost* h, const char* cache)
{
    char key[128] = MSI_UNINSTALL_KEY;
    char command[64] = "msiexec.exe /x ";
    (void)MsiAppend(key, sizeof(key), p->product);
    (void)MsiAppend(command, sizeof(command), p->product);
    u32 rc = h->reg_create_key(h->ctx, key);
    if (!rc) /* first: see MsiOwnEntry */
        rc = MsiSetString(h, key, "LocalPackage", cache);
    if (!rc)
        rc = MsiSetString(h, key, "DisplayName", MsiProperty(p, "ProductName"));
    if (!rc)
        rc = MsiSetString(h, key, "DisplayVersion", MsiProperty(p, "ProductVersion"));
    if (!rc)
        rc = MsiSetString(h, key, "Publisher", MsiProperty(p, "Manufacturer"));
    if (!rc)
        rc = MsiSetString(h, key, "UninstallString", command);
    return rc;
}

// GAP: a NeverOverwrite component is refused, not skipped, when its target
// exists - when a wanted package ships one over a user's file.
/* Refuse what is already there; a permanent component's own leftovers are
 * kept as they are. */
static inline u32 MsiPreflight(MsiPlan* p, const MsiHost* h)
{
    for (u32 i = 0; i < p->nfiles; ++i)
    {
        MsiFileItem* f = &p->file_items[i];
        f->kept = 0;
        const int there = h->file_exists(h->ctx, f->path);
        if (there == MSI_ABSENT)
            continue;
        if (there != MSI_PRESENT)
            return MsiCannotLook(h);
        if (!f->permanent)
            return MsiReport(h, MSI_ERR_INSTALL_FAILURE, "a file the package installs already exists");
        f->kept = 1;
    }
    for (u32 i = 0; i < p->nregs; ++i)
    {
        MsiRegItem* r = &p->reg_items[i];
        r->kept = 0;
        const int there = r->data ? h->reg_value_exists(h->ctx, r->key, r->name) : MSI_ABSENT;
        if (there == MSI_ABSENT)
            continue;
        if (there != MSI_PRESENT)
            return MsiCannotLook(h);
        if (!r->permanent)
            return MsiReport(h, MSI_ERR_INSTALL_FAILURE, "a registry value the package writes already exists");
        r->kept = 1;
    }
    return 0;
}

static inline u32 MsiApply(MsiPlan* p, const MsiHost* h, const u8* pkg, u32 len)
{
    char key[128] = MSI_UNINSTALL_KEY;
    char cache[MSI_PATH];
    const u8 one[4] = {1, 0, 0, 0};
    (void)MsiAppend(key, sizeof(key), p->product);
    if (!MsiCachePath(h, p->product, cache))
        return MsiReport(h, MSI_ERR_INSTALL_FAILURE, "the profile path is too long");
    const int installed = h->reg_value_exists(h->ctx, key, "WindowsInstaller");
    if (installed == MSI_PRESENT)
        return MsiReport(h, MSI_ERR_PRODUCT_VERSION, "this product is already installed");
    const int own = MsiOwnEntry(h, key, cache);
    if (installed != MSI_ABSENT || own == MSI_UNKNOWN)
        return MsiCannotLook(h);
    u32 rc = 0;
    if (own == MSI_PRESENT)
        rc = MsiRemoveCached(p->product, h, key, cache); /* an earlier run stopped part way */
    else /* nobody's: a run that stopped between creating the key and its first or last value */
        rc = MsiDropEmptyEntry(h, key);
    const int left_over = rc ? MSI_ABSENT : h->reg_key_exists(h->ctx, key);
    if (left_over == MSI_PRESENT)
        rc = MsiReport(h, MSI_ERR_INSTALL_FAILURE, "an Uninstall entry for this product code already exists");
    else if (left_over != MSI_ABSENT)
        rc = MsiCannotLook(h);
    if (!rc)
        rc = MsiPreflight(p, h);
    u32 entry_had = 0;
    if (!rc && !MsiKeyHad(h, key, &entry_had))
        rc = MsiCannotLook(h);
    if (rc)
        return rc;

    u32 files = 0, regs = 0;
    int cached = 0, entry = 0;
    rc = MsiMakeParents(h, cache);
    if (!rc)
    {
        /* Ours by name, and the product was looked up and is not installed: a leftover. */
        (void)h->delete_file(h->ctx, cache);
        rc = h->write_file(h->ctx, cache, pkg, len);
        cached = rc != MSI_NOT_CREATED;
        if (!cached)
            rc = MSI_ERR_INSTALL_FAILURE;
    }
    if (!rc)
    {
        entry = 1;
        rc = MsiWriteUninstall(p, h, cache);
    }
    while (!rc && files < p->nfiles)
    {
        MsiFileItem* f = &p->file_items[files];
        if (!f->kept)
            rc = MsiMakeParents(h, f->path);
        if (rc)
            break;
        ++files; /* counted even on failure: a partial file is ours too */
        if (!f->kept)
            rc = h->write_file(h->ctx, f->path, f->data, f->size);
        if (rc == MSI_NOT_CREATED)
        {
            f->kept = 1; /* what is there now is somebody else's */
            rc = MSI_ERR_INSTALL_FAILURE;
        }
    }
    while (!rc && regs < p->nregs)
    {
        MsiRegItem* r = &p->reg_items[regs];
        ++regs;
        if (r->kept)
            continue;
        /* The files took a while: look again before writing over something. */
        u32 had = 0;
        if ((r->data && h->reg_value_exists(h->ctx, r->key, r->name) != MSI_ABSENT) || !MsiKeyHad(h, r->key, &had))
        {
            r->kept = 1; /* somebody else's, or it may be */
            rc = MSI_ERR_INSTALL_FAILURE;
            break;
        }
        r->had = (u8)had;
        rc = h->reg_create_key(h->ctx, r->key);
        if (!rc && r->data)
            rc = h->reg_set(h->ctx, r->key, r->name, r->type, r->data, r->len);
    }
    if (!rc) /* the commit: from here on the product is installed */
        rc = h->reg_set(h->ctx, key, "WindowsInstaller", MSI_REG_DWORD, one, 4);
    if (rc)
    {
        u32 left = MsiRemove(p, h, files, regs, 1);
        if (!left && entry)
            left = MsiForget(h, key, cache, entry_had);
        else if (!left && cached)
            (void)h->delete_file(h->ctx, cache);
        (void)MsiReport(h, rc,
                        left ? "installation failed and could not be undone completely; uninstall the product"
                        : rc == MSI_ERR_ACCESS_DENIED ? "access denied: this user may not write there"
                                                      : "installation failed and was rolled back");
    }
    return rc;
}

static inline u32 MsiInstallPackage(const u8* pkg, u32 len, const MsiHost* h)
{
    MsiPlan* p = (MsiPlan*)MSI_ALLOC(sizeof(MsiPlan));
    if (!p)
        return MsiReport(h, MSI_ERR_OUTOFMEMORY, "out of memory");
    const u32 rc =
        MsiPlanBuild(p, pkg, len, h->profile, 1) ? MsiApply(p, h, pkg, len) : MsiReport(h, p->status, p->error);
    MsiPlanClose(p);
    MSI_FREE(p);
    return rc;
}

static inline u32 MsiUninstallProduct(const char* product, const MsiHost* h)
{
    char key[128] = MSI_UNINSTALL_KEY;
    char cache[MSI_PATH];
    if (!MsiIsGuid(product))
        return MSI_ERR_INVALID_PARAMETER;
    (void)MsiAppend(key, sizeof(key), product);
    if (!MsiCachePath(h, product, cache))
        return MsiReport(h, MSI_ERR_INSTALL_FAILURE, "the profile path is too long");
    if (!MsiProfileKnown(h->profile)) /* and with it where the cached package is */
        return MsiReport(h, MSI_ERR_INSTALL_FAILURE, "the user's profile folder is not known");
    /* Ours, and installed or stopped part way. */
    int ours = h->reg_value_exists(h->ctx, key, "LocalPackage");
    if (ours == MSI_PRESENT)
        ours = h->reg_value_exists(h->ctx, key, "WindowsInstaller");
    if (ours == MSI_ABSENT)
        ours = MsiOwnEntry(h, key, cache);
    if (ours == MSI_PRESENT)
        return MsiRemoveCached(product, h, key, cache);
    if (ours != MSI_ABSENT)
        return MsiCannotLook(h);
    /* A run that stopped right before or after the entry left an empty key or the
     * cache. The cache goes only when there is positively no entry it belongs to. */
    const u32 rc = MsiDropEmptyEntry(h, key);
    if (rc)
        return rc;
    const int left_over = h->reg_key_exists(h->ctx, key);
    if (left_over == MSI_UNKNOWN)
        return MsiCannotLook(h);
    if (left_over == MSI_ABSENT)
        (void)h->delete_file(h->ctx, cache);
    return MsiReport(h, MSI_ERR_UNKNOWN_PRODUCT, "that product is not installed");
}

#endif /* DUETOS_MSI_INSTALL_H */
