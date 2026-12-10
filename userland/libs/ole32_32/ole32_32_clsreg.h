/*
 * userland/libs/ole32_32/ole32_32_clsreg.h
 *
 * Freestanding pure-logic core of the i386 (PE32) ole32 companion's COM
 * class registry: GUID equality / formatting, the CLSID -> registry
 * key spelling, the InprocServer32 value -> DLL base-name reduction,
 * and the fixed-capacity in-process class-object table behind
 * CoRegisterClassObject / CoRevokeClassObject / CoGetClassObject. No
 * syscalls, no globals, no allocation, and - critically - no COM
 * method calls: this header only stores and compares the opaque
 * factory pointers it is handed. The DLL (ole32_32.c) owns the single
 * table, its spinlock, and every __stdcall vtable call, so the hosted
 * unit test (tests/host/test_wow64_parity.cpp) can pin the table
 * semantics without a PE32 process.
 *
 * Plain C types only (unsigned / unsigned short / unsigned char) so a
 * 64-bit hosted compile sees the same layout as the i386 DLL: the
 * GUID is 16 bytes either way and the entry stores a pointer-sized
 * `void*`, whose width never reaches the registry.
 *
 * The HRESULT values are the real Windows ones.
 */

#ifndef DUETOS_OLE32_32_CLSREG_H
#define DUETOS_OLE32_32_CLSREG_H

#define OLE32_S_OK 0
#define OLE32_E_INVALIDARG ((int)0x80070057u)
#define OLE32_E_POINTER ((int)0x80004003u)
#define OLE32_E_OUTOFMEMORY ((int)0x8007000Eu)
#define OLE32_REGDB_E_CLASSNOTREG ((int)0x80040154u)
#define OLE32_CO_E_OBJISREG ((int)0x800401FCu)
#define OLE32_CO_S_NOTALLINTERFACES ((int)0x00080012)

#define OLE32_CLSCTX_INPROC_SERVER 0x1u
#define OLE32_CLSCTX_INPROC_HANDLER 0x2u
#define OLE32_CLSCTX_LOCAL_SERVER 0x4u
#define OLE32_CLSCTX_REMOTE_SERVER 0x10u
#define OLE32_CLSCTX_ALL 0x17u /* INPROC_SERVER | INPROC_HANDLER | LOCAL_SERVER | REMOTE_SERVER */

#define OLE32_REGCLS_SINGLEUSE 0x0u
#define OLE32_REGCLS_MULTIPLEUSE 0x1u
#define OLE32_REGCLS_MULTI_SEPARATE 0x2u
#define OLE32_REGCLS_SUSPENDED 0x4u

#define OLE32_CLASS_MAX 16 /* registered class objects per process */

typedef struct Ole32Guid
{
    unsigned Data1;
    unsigned short Data2;
    unsigned short Data3;
    unsigned char Data4[8];
} Ole32Guid;

static inline int Ole32GuidEq(const Ole32Guid* a, const Ole32Guid* b)
{
    if (a->Data1 != b->Data1 || a->Data2 != b->Data2 || a->Data3 != b->Data3)
        return 0;
    for (unsigned i = 0; i < 8; ++i)
    {
        if (a->Data4[i] != b->Data4[i])
            return 0;
    }
    return 1;
}

/* ------------------------------------------------------------------
 * GUID / registry-key spelling
 * ------------------------------------------------------------------ */

/* "{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}" (uppercase hex, the form
 * Windows writes under HKCR\CLSID) into out[0..38], NUL included.
 * Returns 38 (the character count) or 0 when cap < 39. */
static inline unsigned Ole32FormatGuidA(const Ole32Guid* g, char* out, unsigned cap)
{
    static const char kHex[] = "0123456789ABCDEF";
    if (cap < 39u)
        return 0;
    unsigned o = 0;
    out[o++] = '{';
    for (int s = 28; s >= 0; s -= 4)
        out[o++] = kHex[(g->Data1 >> (unsigned)s) & 0xFu];
    out[o++] = '-';
    for (int s = 12; s >= 0; s -= 4)
        out[o++] = kHex[((unsigned)g->Data2 >> (unsigned)s) & 0xFu];
    out[o++] = '-';
    for (int s = 12; s >= 0; s -= 4)
        out[o++] = kHex[((unsigned)g->Data3 >> (unsigned)s) & 0xFu];
    out[o++] = '-';
    for (unsigned i = 0; i < 2; ++i)
    {
        out[o++] = kHex[(g->Data4[i] >> 4) & 0xFu];
        out[o++] = kHex[g->Data4[i] & 0xFu];
    }
    out[o++] = '-';
    for (unsigned i = 2; i < 8; ++i)
    {
        out[o++] = kHex[(g->Data4[i] >> 4) & 0xFu];
        out[o++] = kHex[g->Data4[i] & 0xFu];
    }
    out[o++] = '}';
    out[o] = '\0';
    return o;
}

/* "CLSID\{...}\InprocServer32" - the key whose default value names the
 * in-process server DLL. Returns its length (59) or 0 when cap < 60.
 * The kernel registry copes with 128-char dynamic paths, so this is
 * comfortably inside it. */
static inline unsigned Ole32FormatInprocKey(const Ole32Guid* clsid, char* out, unsigned cap)
{
    static const char kPrefix[] = "CLSID\\";
    static const char kSuffix[] = "\\InprocServer32";
    if (cap < 60u)
        return 0;
    unsigned o = 0;
    for (unsigned i = 0; kPrefix[i] != '\0'; ++i)
        out[o++] = kPrefix[i];
    o += Ole32FormatGuidA(clsid, out + o, cap - o);
    for (unsigned i = 0; kSuffix[i] != '\0'; ++i)
        out[o++] = kSuffix[i];
    out[o] = '\0';
    return o;
}

/*
 * Reduce an InprocServer32 default value ("C:\dir\Server.dll",
 * "\"C:\dir\Server.dll\"", or a bare "Server.dll") to the bare file
 * name the DLL loader keys on. The loader resolves by base name - one
 * logical volume, no drive letters - so any directory prefix is
 * dropped. Returns the name length, or 0 for an empty / over-long
 * result. Never writes past cap.
 */
static inline unsigned Ole32InprocBaseName(const char* value, char* out, unsigned cap)
{
    if (value == 0 || out == 0 || cap < 2u)
        return 0;
    unsigned begin = 0;
    if (value[0] == '"')
        begin = 1;
    unsigned end = begin;
    while (value[end] != '\0' && value[end] != '"')
        ++end;
    unsigned base = begin;
    for (unsigned i = begin; i < end; ++i)
    {
        if (value[i] == '\\' || value[i] == '/')
            base = i + 1u;
    }
    const unsigned n = end - base;
    if (n == 0 || n + 1u > cap)
        return 0;
    for (unsigned i = 0; i < n; ++i)
        out[i] = value[base + i];
    out[n] = '\0';
    return n;
}

/* ------------------------------------------------------------------
 * In-process class-object table
 * ------------------------------------------------------------------ */

typedef struct Ole32ClassEntry
{
    Ole32Guid clsid;
    void* factory; /* opaque IClassFactory*; NULL == free slot */
    unsigned ctx;
    unsigned flags;
    unsigned cookie; /* 0 == free slot */
} Ole32ClassEntry;

/* A zero-initialised table is valid (next_cookie 0 means "start at 1"),
 * so the DLL needs no init call. */
typedef struct Ole32ClassTable
{
    Ole32ClassEntry e[OLE32_CLASS_MAX];
    unsigned next_cookie;
} Ole32ClassTable;

static inline int Ole32CookieInUse(const Ole32ClassTable* t, unsigned cookie)
{
    for (unsigned i = 0; i < OLE32_CLASS_MAX; ++i)
    {
        if (t->e[i].cookie == cookie)
            return 1;
    }
    return 0;
}

/*
 * CoRegisterClassObject bookkeeping. `ctx == 0` defaults to
 * CLSCTX_INPROC_SERVER. Re-registering a CLSID whose context overlaps
 * a live registration is CO_E_OBJISREG, as in real COM.
 *
 * `flags` follow REGCLS: the low two bits pick SINGLEUSE (0) /
 * MULTIPLEUSE (1) / MULTI_SEPARATE (2), and REGCLS_SUSPENDED (4) hides
 * the registration from Ole32ClassLookup / Ole32ClassActivate until
 * Ole32ClassResume (CoResumeClassObjects) releases it. A SINGLEUSE
 * registration is retired by its first Ole32ClassActivate; plain
 * Ole32ClassLookup is a non-consuming peek and never retires anything.
 */
static inline int Ole32ClassRegister(Ole32ClassTable* t, const Ole32Guid* clsid, void* factory, unsigned ctx,
                                     unsigned flags, unsigned* cookie_out)
{
    if (clsid == 0 || factory == 0 || cookie_out == 0)
        return OLE32_E_INVALIDARG;
    if (ctx == 0)
        ctx = OLE32_CLSCTX_INPROC_SERVER;
    int free_slot = -1;
    for (unsigned i = 0; i < OLE32_CLASS_MAX; ++i)
    {
        if (t->e[i].cookie == 0)
        {
            if (free_slot < 0)
                free_slot = (int)i;
            continue;
        }
        if (Ole32GuidEq(&t->e[i].clsid, clsid) && (t->e[i].ctx & ctx) != 0)
            return OLE32_CO_E_OBJISREG;
    }
    if (free_slot < 0)
        return OLE32_E_OUTOFMEMORY;
    unsigned cookie = t->next_cookie;
    do
    {
        if (cookie == 0)
            cookie = 1;
        if (!Ole32CookieInUse(t, cookie))
            break;
        ++cookie;
    } while (1);
    t->next_cookie = cookie + 1u;
    t->e[free_slot].clsid.Data1 = clsid->Data1;
    t->e[free_slot].clsid.Data2 = clsid->Data2;
    t->e[free_slot].clsid.Data3 = clsid->Data3;
    for (unsigned i = 0; i < 8; ++i)
        t->e[free_slot].clsid.Data4[i] = clsid->Data4[i];
    t->e[free_slot].factory = factory;
    t->e[free_slot].ctx = ctx;
    t->e[free_slot].flags = flags;
    t->e[free_slot].cookie = cookie;
    *cookie_out = cookie;
    return OLE32_S_OK;
}

/* Retire a registration. On success `*factory_out` receives the stored
 * factory pointer so the caller can Release the reference it took at
 * registration time (outside any lock). */
static inline int Ole32ClassRevoke(Ole32ClassTable* t, unsigned cookie, void** factory_out)
{
    if (cookie == 0)
        return OLE32_E_INVALIDARG;
    for (unsigned i = 0; i < OLE32_CLASS_MAX; ++i)
    {
        if (t->e[i].cookie != cookie)
            continue;
        if (factory_out != 0)
            *factory_out = t->e[i].factory;
        t->e[i].factory = 0;
        t->e[i].cookie = 0;
        t->e[i].ctx = 0;
        t->e[i].flags = 0;
        return OLE32_S_OK;
    }
    return OLE32_REGDB_E_CLASSNOTREG;
}

/* The factory registered for `clsid` in a context overlapping
 * `req_ctx` (0 means CLSCTX_ALL), or NULL. Suspended registrations are
 * not visible. Non-consuming: use Ole32ClassActivate for a real
 * CoGetClassObject so SINGLEUSE registrations are retired. */
static inline void* Ole32ClassLookup(const Ole32ClassTable* t, const Ole32Guid* clsid, unsigned req_ctx)
{
    if (clsid == 0)
        return 0;
    if (req_ctx == 0)
        req_ctx = OLE32_CLSCTX_ALL;
    for (unsigned i = 0; i < OLE32_CLASS_MAX; ++i)
    {
        if (t->e[i].cookie != 0 && (t->e[i].flags & OLE32_REGCLS_SUSPENDED) == 0 && (t->e[i].ctx & req_ctx) != 0 &&
            Ole32GuidEq(&t->e[i].clsid, clsid))
            return t->e[i].factory;
    }
    return 0;
}

/* Activation lookup behind CoGetClassObject. Finds the registration the
 * same way Ole32ClassLookup does and stores its factory in
 * `*factory_out`. When the registration is SINGLEUSE it is retired in
 * the same step (the cookie dies, so a later Ole32ClassRevoke of it
 * reports CLASSNOTREG, as COM does after a single-use class is
 * consumed) and `*retired_out` is set to 1: the registration-time
 * reference then belongs to the caller, who hands it to the client or
 * Releases it outside any lock. Returns OLE32_S_OK, or
 * OLE32_REGDB_E_CLASSNOTREG when nothing visible matches
 * (`*factory_out` is then NULL). */
static inline int Ole32ClassActivate(Ole32ClassTable* t, const Ole32Guid* clsid, unsigned req_ctx, void** factory_out,
                                     int* retired_out)
{
    if (factory_out == 0 || clsid == 0)
        return OLE32_E_INVALIDARG;
    *factory_out = 0;
    if (retired_out != 0)
        *retired_out = 0;
    if (req_ctx == 0)
        req_ctx = OLE32_CLSCTX_ALL;
    for (unsigned i = 0; i < OLE32_CLASS_MAX; ++i)
    {
        Ole32ClassEntry* e = &t->e[i];
        if (e->cookie == 0 || (e->flags & OLE32_REGCLS_SUSPENDED) != 0 || (e->ctx & req_ctx) == 0 ||
            !Ole32GuidEq(&e->clsid, clsid))
            continue;
        *factory_out = e->factory;
        if ((e->flags & 0x3u) == OLE32_REGCLS_SINGLEUSE)
        {
            e->factory = 0;
            e->cookie = 0;
            e->ctx = 0;
            e->flags = 0;
            if (retired_out != 0)
                *retired_out = 1;
        }
        return OLE32_S_OK;
    }
    return OLE32_REGDB_E_CLASSNOTREG;
}

/* CoResumeClassObjects: release every REGCLS_SUSPENDED registration so
 * lookups and activations can see it. Idempotent. */
static inline int Ole32ClassResume(Ole32ClassTable* t)
{
    for (unsigned i = 0; i < OLE32_CLASS_MAX; ++i)
    {
        if (t->e[i].cookie != 0)
            t->e[i].flags &= ~OLE32_REGCLS_SUSPENDED;
    }
    return OLE32_S_OK;
}

/* ------------------------------------------------------------------
 * In-process server cache (InprocServer32)
 *
 * CoGetClassObject resolves an in-proc CLSID once: registry ->
 * ThreadingModel -> DLL -> DllGetClassObject / DllCanUnloadNow, and
 * caches the result per CLSID (sharing one module record per DLL), so
 * later activations skip the registry and the loader. The class
 * objects themselves are not cached: holding a reference would keep
 * every server's DllCanUnloadNow at S_FALSE forever.
 * CoFreeUnusedLibraries asks each cached module's DllCanUnloadNow and
 * drops the modules that agree. Pure bookkeeping: the export pointers
 * are stored opaquely and the DLL makes every call outside its lock.
 * ------------------------------------------------------------------ */

/* ThreadingModel registry values. No value (or an unrecognised one) is
 * the legacy single-threaded model, as on Windows. */
#define OLE32_THREADING_SINGLE 0u
#define OLE32_THREADING_APARTMENT 1u
#define OLE32_THREADING_FREE 2u
#define OLE32_THREADING_BOTH 3u
#define OLE32_THREADING_NEUTRAL 4u

#define OLE32_INPROC_MAX 16
#define OLE32_INPROC_NAME_MAX 64

static inline int Ole32AsciiIEq(const char* a, const char* b)
{
    for (;; ++a, ++b)
    {
        char ca = *a;
        char cb = *b;
        if (ca >= 'A' && ca <= 'Z')
            ca = (char)(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z')
            cb = (char)(cb - 'A' + 'a');
        if (ca != cb)
            return 0;
        if (ca == '\0')
            return 1;
    }
}

static inline unsigned Ole32ParseThreadingModel(const char* v)
{
    if (v == 0)
        return OLE32_THREADING_SINGLE;
    if (Ole32AsciiIEq(v, "Apartment"))
        return OLE32_THREADING_APARTMENT;
    if (Ole32AsciiIEq(v, "Free"))
        return OLE32_THREADING_FREE;
    if (Ole32AsciiIEq(v, "Both"))
        return OLE32_THREADING_BOTH;
    if (Ole32AsciiIEq(v, "Neutral"))
        return OLE32_THREADING_NEUTRAL;
    return OLE32_THREADING_SINGLE;
}

typedef struct Ole32InprocModule
{
    char name[OLE32_INPROC_NAME_MAX]; /* loader base name; "" == free */
    unsigned base;                    /* image base VA */
    void* get_class_object;           /* DllGetClassObject */
    void* can_unload_now;             /* DllCanUnloadNow, or NULL */
} Ole32InprocModule;

typedef struct Ole32InprocClass
{
    Ole32Guid clsid;
    unsigned module; /* index + 1 into mod[]; 0 == free slot */
    unsigned threading;
} Ole32InprocClass;

/* Zero-initialised == empty. */
typedef struct Ole32InprocCache
{
    Ole32InprocModule mod[OLE32_INPROC_MAX];
    Ole32InprocClass cls[OLE32_INPROC_MAX];
    unsigned next_victim;
} Ole32InprocCache;

/* Cached DllGetClassObject for clsid. Returns 1 on a hit. */
static inline int Ole32InprocLookup(const Ole32InprocCache* c, const Ole32Guid* clsid, void** gco, unsigned* threading)
{
    for (unsigned i = 0; i < OLE32_INPROC_MAX; ++i)
    {
        const Ole32InprocClass* e = &c->cls[i];
        if (e->module == 0 || !Ole32GuidEq(&e->clsid, clsid))
            continue;
        *gco = c->mod[e->module - 1u].get_class_object;
        if (threading != 0)
            *threading = e->threading;
        return 1;
    }
    return 0;
}

/* Record clsid -> module. A module already cached under the same name
 * and base is shared. When the class table is full the next entry in
 * round-robin order is evicted; when the module table is full nothing
 * is cached (activation still works, uncached). Returns the module
 * index or -1. */
static inline int Ole32InprocInsert(Ole32InprocCache* c, const Ole32Guid* clsid, const char* name, unsigned base,
                                    void* gco, void* cuo, unsigned threading)
{
    if (clsid == 0 || name == 0 || name[0] == '\0' || gco == 0)
        return -1;
    unsigned nlen = 0;
    while (name[nlen] != '\0')
    {
        if (++nlen >= OLE32_INPROC_NAME_MAX)
            return -1;
    }
    int m = -1;
    int free_mod = -1;
    for (unsigned i = 0; i < OLE32_INPROC_MAX; ++i)
    {
        if (c->mod[i].name[0] == '\0')
        {
            if (free_mod < 0)
                free_mod = (int)i;
            continue;
        }
        if (c->mod[i].base == base && Ole32AsciiIEq(c->mod[i].name, name))
        {
            m = (int)i;
            break;
        }
    }
    if (m < 0)
    {
        if (free_mod < 0)
            return -1;
        m = free_mod;
        for (unsigned i = 0; i <= nlen; ++i)
            c->mod[m].name[i] = name[i];
        c->mod[m].base = base;
        c->mod[m].get_class_object = gco;
        c->mod[m].can_unload_now = cuo;
    }
    int slot = -1;
    int free_cls = -1;
    for (unsigned i = 0; i < OLE32_INPROC_MAX; ++i)
    {
        if (c->cls[i].module == 0)
        {
            if (free_cls < 0)
                free_cls = (int)i;
            continue;
        }
        if (Ole32GuidEq(&c->cls[i].clsid, clsid))
        {
            slot = (int)i;
            break;
        }
    }
    if (slot < 0)
        slot = free_cls;
    if (slot < 0)
    {
        slot = (int)(c->next_victim % OLE32_INPROC_MAX);
        c->next_victim = (unsigned)slot + 1u;
    }
    Ole32InprocClass* e = &c->cls[slot];
    e->clsid.Data1 = clsid->Data1;
    e->clsid.Data2 = clsid->Data2;
    e->clsid.Data3 = clsid->Data3;
    for (unsigned i = 0; i < 8; ++i)
        e->clsid.Data4[i] = clsid->Data4[i];
    e->module = (unsigned)m + 1u;
    e->threading = threading;
    return m;
}

/* Modules that export DllCanUnloadNow, for CoFreeUnusedLibraries to
 * poll outside the lock. Returns the count written (<= cap). */
static inline unsigned Ole32InprocUnloadCandidates(const Ole32InprocCache* c, unsigned* idx, unsigned* base, void** cuo,
                                                   unsigned cap)
{
    unsigned n = 0;
    for (unsigned i = 0; i < OLE32_INPROC_MAX && n < cap; ++i)
    {
        if (c->mod[i].name[0] == '\0' || c->mod[i].can_unload_now == 0)
            continue;
        idx[n] = i;
        base[n] = c->mod[i].base;
        cuo[n] = c->mod[i].can_unload_now;
        ++n;
    }
    return n;
}

/* Forget module `idx` (only while it is still the image at `base`)
 * and every class cached against it. Returns 1 if it was dropped. */
static inline int Ole32InprocDropModule(Ole32InprocCache* c, unsigned idx, unsigned base)
{
    if (idx >= OLE32_INPROC_MAX || c->mod[idx].name[0] == '\0' || c->mod[idx].base != base)
        return 0;
    for (unsigned i = 0; i < OLE32_INPROC_MAX; ++i)
    {
        if (c->cls[i].module == idx + 1u)
        {
            c->cls[i].module = 0;
            c->cls[i].threading = 0;
        }
    }
    c->mod[idx].name[0] = '\0';
    c->mod[idx].base = 0;
    c->mod[idx].get_class_object = 0;
    c->mod[idx].can_unload_now = 0;
    return 1;
}

#endif /* DUETOS_OLE32_32_CLSREG_H */
