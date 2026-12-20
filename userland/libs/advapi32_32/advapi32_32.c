/*
 * advapi32_32.c — i386 advapi32.dll: CryptoAPI + event-log tier.
 *
 * The Reg* family moved to advapi32_32_reg.c when it stopped being a
 * set of constant-returners and started driving the kernel-owned
 * registry over SYS_REGISTRY; the security / token / SID tier lives
 * in advapi32_32_sec.c. Here: CryptGenRandom (kernel CSPRNG), the CSP
 * handle, MD5 / SHA-1 / SHA-256 / HMAC hash objects and AES-128/256 CBC keys
 * (shared core with the 64-bit DLL), plus the remaining STUB tier (key export,
 * signing, provider enumeration, event log), each marked inline.
 */
#include "../common/duet32_syscall.h"
#define DUET_CAPI_HANDLE32 1
#include "../common/duet_capi_hash.h"

/* SYS_RANDOM_BYTES (kernel/syscall/syscall.h) — kernel CSPRNG, RDSEED/RDRAND
 * seeded. Returns the number of bytes written; a short count means the copy
 * faulted part-way and the buffer must NOT be treated as random. */
#define SYS_RANDOM_BYTES 212

typedef unsigned int DWORD;
typedef int BOOL;
typedef void* HANDLE;
typedef HANDLE HCRYPTPROV;
typedef HANDLE HCRYPTHASH;
typedef HANDLE HCRYPTKEY;
typedef unsigned char BYTE;


/*
 * Fill `buf` from the kernel CSPRNG. Returns 1 only on a full-length fill.
 *
 * These are security APIs. Returning success with predictable bytes is
 * strictly worse than failing: callers use them for session tokens, nonces,
 * key material and authentication challenges, and a caller that receives
 * FALSE takes its error path, whereas a caller handed LCG output ships a
 * broken secret. Both entry points below previously ran
 *   ctr = ctr * 1103515245u + 12345u
 * which is the textbook glibc LCG — trivially predictable from one output.
 *
 * The old comment here claimed a real RNG "needs the 32-bit syscall
 * trampoline"; that trampoline now exists in ../common/duet32_syscall.h and
 * every other _32 DLL already issues syscalls through it.
 */
#ifndef DUETOS_ADVAPI32_32_HOST_TEST
static BOOL duet32_csprng_fill(void* buf, unsigned len)
{
    if (buf == 0)
        return 0;
    if (len == 0)
        return 1;
    int wrote = duet_syscall2(SYS_RANDOM_BYTES, (unsigned)(unsigned long)buf, len);
    return (wrote >= 0 && (unsigned)wrote == len) ? 1 : 0;
}
#endif /* host tests (DUETOS_ADVAPI32_32_HOST_TEST) supply their own fill */

/* CryptoAPI. The provider handle, the MD5 / SHA-1 / SHA-256 / HMAC hash objects
 * and the symmetric key objects are real and shared with the 64-bit
 * advapi32.dll (common/duet_capi_hash.h, 32-bit handle encoding). Key export,
 * signing and provider enumeration are not implemented: those calls fail with
 * a last error instead of pretending. */
#define ADV32_SYS_SETLASTERROR 10
#define ADV32_ERROR_NOT_SUPPORTED 50u

#ifndef DUETOS_ADVAPI32_32_HOST_TEST
/* SetLastError via SYS_SETLASTERROR. Host tests (DUETOS_ADVAPI32_32_HOST_TEST)
 * supply their own recorder. */
static void adv32_set_last_error(unsigned err)
{
    (void)duet_syscall1(ADV32_SYS_SETLASTERROR, err);
}
#endif

static BOOL adv32_fail(unsigned err)
{
    adv32_set_last_error(err);
    return 0;
}

static BOOL adv32_capi_result(unsigned err)
{
    return err == 0 ? 1 : adv32_fail(err);
}

/* Both report the one in-process CSP (verify-context semantics: no key
 * containers), so CryptCreateHash / CryptGenRandom callers get a provider. */
__declspec(dllexport) BOOL __stdcall CryptAcquireContextA(HCRYPTPROV* h, const char* n, const char* p, DWORD type,
                                                          DWORD flags)
{
    (void)n;
    (void)p;
    (void)type;
    (void)flags;
    if (!h)
        return adv32_fail(DUET_CAPI_ERROR_INVALID_PARAMETER);
    *h = (HCRYPTPROV)(unsigned long)DUET_CAPI_PROV_HANDLE;
    return 1;
}
__declspec(dllexport) BOOL __stdcall CryptAcquireContextW(HCRYPTPROV* h, const void* n, const void* p, DWORD type,
                                                          DWORD flags)
{
    return CryptAcquireContextA(h, (const char*)n, (const char*)p, type, flags);
}
__declspec(dllexport) BOOL __stdcall CryptCreateHash(HCRYPTPROV p, DWORD algid, HCRYPTKEY k, DWORD flags,
                                                     HCRYPTHASH* out)
{
    if (out)
        *out = 0;
    if (out && (unsigned long)p != DUET_CAPI_PROV_HANDLE)
        return adv32_fail(DUET_CAPI_ERROR_INVALID_HANDLE);
    unsigned long long h = 0;
    const unsigned err = duet_capi_create(algid, (unsigned long long)(unsigned long)k, flags, out ? &h : 0);
    if (err == 0)
        *out = (HCRYPTHASH)(unsigned long)h;
    return adv32_capi_result(err);
}
__declspec(dllexport) BOOL __stdcall CryptDuplicateHash(HCRYPTHASH h, DWORD* reserved, DWORD flags, HCRYPTHASH* out)
{
    if (out)
        *out = 0;
    unsigned long long nh = 0;
    const unsigned err = duet_capi_duplicate((unsigned long long)(unsigned long)h, reserved != 0, flags, out ? &nh : 0);
    if (err == 0)
        *out = (HCRYPTHASH)(unsigned long)nh;
    return adv32_capi_result(err);
}
__declspec(dllexport) BOOL __stdcall CryptHashData(HCRYPTHASH h, const BYTE* data, DWORD len, DWORD flags)
{
    return adv32_capi_result(duet_capi_hash_data((unsigned long long)(unsigned long)h, data, len, flags));
}
__declspec(dllexport) BOOL __stdcall CryptGetHashParam(HCRYPTHASH h, DWORD p, BYTE* data, DWORD* len, DWORD flags)
{
    return adv32_capi_result(duet_capi_get_param((unsigned long long)(unsigned long)h, p, data, len, flags));
}
__declspec(dllexport) BOOL __stdcall CryptDestroyHash(HCRYPTHASH h)
{
    return adv32_capi_result(duet_capi_destroy((unsigned long long)(unsigned long)h));
}
/* HMAC_INFO as the i386 CryptSetHashParam(HP_HMAC_INFO) receives it. */
typedef struct Adv32HmacInfo
{
    DWORD HashAlgid;
    const BYTE* pbInnerString;
    DWORD cbInnerString;
    const BYTE* pbOuterString;
    DWORD cbOuterString;
} Adv32HmacInfo;
#ifndef DUETOS_ADVAPI32_32_HOST_TEST
_Static_assert(sizeof(Adv32HmacInfo) == 20, "i386 HMAC_INFO layout");
_Static_assert(__builtin_offsetof(Adv32HmacInfo, cbInnerString) == 8, "i386 HMAC_INFO layout");
#endif
__declspec(dllexport) BOOL __stdcall CryptSetHashParam(HCRYPTHASH h, DWORD param, const BYTE* data, DWORD flags)
{
    /* Read data as an HMAC_INFO only for HP_HMAC_INFO: any other parameter
     * may carry a buffer shorter than the struct. */
    const Adv32HmacInfo* info = param == 5u /* HP_HMAC_INFO */ ? (const Adv32HmacInfo*)data : (const Adv32HmacInfo*)0;
    const int pads = info && (info->cbInnerString != 0 || info->cbOuterString != 0);
    return adv32_capi_result(duet_capi_set_param((unsigned long long)(unsigned long)h, param, data != 0,
                                                 info ? info->HashAlgid : 0u, pads, flags));
}
/* Symmetric keys: PLAINTEXTKEYBLOB import, AES-128 / AES-256 generate and
 * derive, CBC encrypt / decrypt. RC2 / RC4 / DES keys import (for HMAC) but
 * never encrypt. */
__declspec(dllexport) BOOL __stdcall CryptImportKey(HCRYPTPROV p, const BYTE* data, DWORD len, HCRYPTKEY pub,
                                                    DWORD flags, HCRYPTKEY* out)
{
    if (out)
        *out = 0;
    if (out && (unsigned long)p != DUET_CAPI_PROV_HANDLE)
        return adv32_fail(DUET_CAPI_ERROR_INVALID_HANDLE);
    unsigned long long h = 0;
    const unsigned err = duet_capi_import_key(data, len, (unsigned long long)(unsigned long)pub, flags, out ? &h : 0);
    if (err == 0)
        *out = (HCRYPTKEY)(unsigned long)h;
    return adv32_capi_result(err);
}
__declspec(dllexport) BOOL __stdcall CryptGenKey(HCRYPTPROV p, DWORD alg, DWORD flags, HCRYPTKEY* out)
{
    if (out)
        *out = 0;
    if (out && (unsigned long)p != DUET_CAPI_PROV_HANDLE)
        return adv32_fail(DUET_CAPI_ERROR_INVALID_HANDLE);
    BYTE rnd[32] = {0};
    if (out && !duet32_csprng_fill(rnd, 32u))
        return adv32_fail(0x80090020u /* NTE_FAIL: no CSPRNG, no key */);
    unsigned long long h = 0;
    const unsigned err = duet_capi_gen_key(alg, flags, rnd, 32u, out ? &h : 0);
    duet_capi_wipe(rnd, sizeof(rnd));
    if (err == 0)
        *out = (HCRYPTKEY)(unsigned long)h;
    return adv32_capi_result(err);
}
__declspec(dllexport) BOOL __stdcall CryptDeriveKey(HCRYPTPROV p, DWORD alg, HCRYPTHASH base, DWORD flags,
                                                    HCRYPTKEY* out)
{
    if (out)
        *out = 0;
    if (out && (unsigned long)p != DUET_CAPI_PROV_HANDLE)
        return adv32_fail(DUET_CAPI_ERROR_INVALID_HANDLE);
    unsigned long long h = 0;
    const unsigned err = duet_capi_derive_key(alg, (unsigned long long)(unsigned long)base, flags, out ? &h : 0);
    if (err == 0)
        *out = (HCRYPTKEY)(unsigned long)h;
    return adv32_capi_result(err);
}
__declspec(dllexport) BOOL __stdcall CryptSetKeyParam(HCRYPTKEY k, DWORD param, const BYTE* data, DWORD flags)
{
    if (k == 0)
        return adv32_fail(DUET_CAPI_ERROR_INVALID_PARAMETER);
    return adv32_capi_result(duet_capi_set_key_param((unsigned long long)(unsigned long)k, param, data, flags));
}
__declspec(dllexport) BOOL __stdcall CryptEncrypt(HCRYPTKEY k, HCRYPTHASH h, BOOL final, DWORD flags, BYTE* data,
                                                  DWORD* len, DWORD buflen)
{
    unsigned n = len ? *len : 0u;
    const unsigned err = duet_capi_cipher((unsigned long long)(unsigned long)k, (unsigned long long)(unsigned long)h,
                                          final != 0, flags, 1, data, len ? &n : 0, buflen);
    if (len && (err == 0 || err == DUET_CAPI_ERROR_MORE_DATA))
        *len = n;
    return adv32_capi_result(err);
}
__declspec(dllexport) BOOL __stdcall CryptDecrypt(HCRYPTKEY k, HCRYPTHASH h, BOOL final, DWORD flags, BYTE* data,
                                                  DWORD* len)
{
    unsigned n = len ? *len : 0u;
    const unsigned err = duet_capi_cipher((unsigned long long)(unsigned long)k, (unsigned long long)(unsigned long)h,
                                          final != 0, flags, 0, data, len ? &n : 0, n);
    if (len && err == 0)
        *len = n;
    return adv32_capi_result(err);
}
__declspec(dllexport) BOOL __stdcall CryptDestroyKey(HCRYPTKEY k)
{
    if (k == 0)
        return adv32_fail(DUET_CAPI_ERROR_INVALID_PARAMETER);
    return adv32_capi_result(duet_capi_destroy_key((unsigned long long)(unsigned long)k));
}
// STUB: provider enumeration is not implemented; reports no providers.
__declspec(dllexport) BOOL __stdcall CryptEnumProvidersW(DWORD idx, DWORD* rsv, DWORD flags, DWORD* type, void* name,
                                                         DWORD* nlen)
{
    (void)idx;
    (void)rsv;
    (void)flags;
    (void)type;
    (void)name;
    (void)nlen;
    return adv32_fail(ADV32_ERROR_NOT_SUPPORTED);
}
// STUB: key export is not implemented (CryptExportKey); imported and generated keys cannot be read back.
__declspec(dllexport) BOOL __stdcall CryptExportKey(HCRYPTKEY k, HCRYPTKEY exp_k, DWORD type, DWORD flags, BYTE* data,
                                                    DWORD* len)
{
    (void)k;
    (void)exp_k;
    (void)type;
    (void)flags;
    (void)data;
    (void)len;
    return adv32_fail(ADV32_ERROR_NOT_SUPPORTED);
}
__declspec(dllexport) BOOL __stdcall CryptGenRandom(HCRYPTPROV p, DWORD len, BYTE* buf)
{
    (void)p;
    return duet32_csprng_fill(buf, len);
}
// STUB: provider parameters are not implemented.
__declspec(dllexport) BOOL __stdcall CryptGetProvParam(HCRYPTPROV p, DWORD param, BYTE* data, DWORD* len, DWORD flags)
{
    (void)p;
    (void)param;
    (void)data;
    (void)flags;
    if (len)
        *len = 0;
    return adv32_fail(ADV32_ERROR_NOT_SUPPORTED);
}
// STUB: no key containers (verify-context provider only).
__declspec(dllexport) BOOL __stdcall CryptGetUserKey(HCRYPTPROV p, DWORD spec, HCRYPTKEY* out)
{
    (void)p;
    (void)spec;
    if (out)
        *out = 0;
    return adv32_fail(ADV32_ERROR_NOT_SUPPORTED);
}
/* The verify-context CSP is one shared constant handle with no per-acquire
 * state, so release only validates its arguments.
 * A foreign handle reports ERROR_INVALID_HANDLE, matching CryptCreateHash;
 * the Win32 docs also list NTE_BAD_UID for an invalid hProv, the alternative
 * if a caller is found that tests for it. */
__declspec(dllexport) BOOL __stdcall CryptReleaseContext(HCRYPTPROV p, DWORD flags)
{
    if ((unsigned long)p != DUET_CAPI_PROV_HANDLE)
        return adv32_fail(DUET_CAPI_ERROR_INVALID_HANDLE);
    if (flags != 0)
        return adv32_fail(DUET_CAPI_NTE_BAD_FLAGS);
    // GAP: no per-acquire reference count; the handle stays usable after release - revisit with key containers.
    return 1;
}
// STUB: no signing keys exist.
__declspec(dllexport) BOOL __stdcall CryptSignHashW(HCRYPTHASH h, DWORD spec, const void* desc, DWORD flags, BYTE* sig,
                                                    DWORD* siglen)
{
    (void)h;
    (void)spec;
    (void)desc;
    (void)flags;
    (void)sig;
    if (siglen)
        *siglen = 0;
    return adv32_fail(ADV32_ERROR_NOT_SUPPORTED);
}

/* Event log stubs. */
__declspec(dllexport) BOOL __stdcall DeregisterEventSource(HANDLE h)
{
    (void)h;
    return 1;
}
__declspec(dllexport) HANDLE __stdcall RegisterEventSourceW(const void* unc, const void* src)
{
    (void)unc;
    (void)src;
    return (HANDLE)1;
}
__declspec(dllexport) BOOL __stdcall ReportEventW(HANDLE h, unsigned short type, unsigned short cat, DWORD eid,
                                                  void* sid, unsigned short n_str, DWORD bin_sz, const void* str,
                                                  void* bin)
{
    (void)h;
    (void)type;
    (void)cat;
    (void)eid;
    (void)sid;
    (void)n_str;
    (void)bin_sz;
    (void)str;
    (void)bin;
    return 1;
}

/* SystemFunction036 = RtlGenRandom — documented as cryptographically secure,
 * so it must come from the kernel CSPRNG or fail. */
__declspec(dllexport) BOOL __stdcall SystemFunction036(void* buf, unsigned len)
{
    return duet32_csprng_fill(buf, len);
}

/* IsTextUnicode — inspect byte buffer for UTF-16LE BOM or alternating-NUL
 * ASCII-in-UTF-16 pattern (used by Windows sort.exe to classify input). */
__declspec(dllexport) BOOL __stdcall IsTextUnicode(const void* lpv, int iSize, int* lpiResult)
{
    const int mask = (lpiResult != (int*)0 && *lpiResult != 0) ? *lpiResult : 0xFFFF;
    if (lpv == (const void*)0 || iSize < 2)
    {
        if (lpiResult != (int*)0)
            *lpiResult = 0;
        return 0;
    }
    const unsigned char* b = (const unsigned char*)lpv;
    int flags = 0;
    if (b[0] == 0xFFu && b[1] == 0xFEu)
        flags |= 0x0008; /* IS_TEXT_UNICODE_SIGNATURE */
    else if (b[0] == 0xFEu && b[1] == 0xFFu)
        flags |= 0x0080; /* IS_TEXT_UNICODE_REVERSE_SIGNATURE */
    else if ((iSize & 1) == 0)
    {
        int pairs = iSize / 2;
        if (pairs > 64)
            pairs = 64;
        int ascii_le = 0;
        for (int i = 0; i < pairs; ++i)
        {
            if (b[2 * i] >= 0x09u && b[2 * i] <= 0x7Eu && b[2 * i + 1] == 0u)
                ++ascii_le;
        }
        if (pairs > 0 && ascii_le * 4 >= pairs * 3)
            flags |= 0x0001; /* IS_TEXT_UNICODE_ASCII16 */
    }
    flags &= mask;
    if (lpiResult != (int*)0)
        *lpiResult = flags;
    return flags != 0 ? 1 : 0;
}
