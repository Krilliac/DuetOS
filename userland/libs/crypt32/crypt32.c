/*
 * userland/libs/crypt32/crypt32.c
 *
 * Freestanding DuetOS crypt32.dll (x64). What actually works:
 *
 *   REAL
 *     - CryptGenRandom: every byte comes from the kernel CSPRNG
 *       (SYS_RANDOM_BYTES, chunked to the kernel's 1 MiB cap). A short or
 *       negative count fails with NTE_FAIL; there is no fallback generator.
 *     - CryptStringToBinaryA / CryptBinaryToStringA: base64 (optionally
 *       wrapped in a PEM BEGIN/END pair) and hex / hexraw / hexascii.
 *     - CryptCreateHash / CryptHashData / CryptGetHashParam /
 *       CryptDestroyHash: CALG_MD5, CALG_SHA1 and CALG_SHA_256 objects from
 *       the shared core (common/duet_capi_hash.h, the same implementation
 *       advapi32 uses): 16 slots per process, generation-checked handles,
 *       failures return FALSE with SetLastError. Handles are per DLL, so a
 *       handle made here is not valid in advapi32.
 *
 *   FAIL CLOSED (FALSE / NULL plus SetLastError; nothing is ever reported
 *   valid or trusted)
 *     - X.509 verification: CertVerifyCertificateChainPolicy,
 *       CryptVerifyCertificateSignature, CryptVerifyCertificateSignatureEx,
 *       CertGetCertificateChain. There is no X.509 parser, trust store or
 *       signature verifier (see the GAP markers below).
 *     - Certificate stores and contexts: CertOpenStore,
 *       CertFindCertificateInStore, CertEnumCertificatesInStore,
 *       CertGetIssuerCertificateFromStore, CertCreateCertificateContext,
 *       CertAddCertificateContextToStore, CertAddEncodedCertificateToStore,
 *       the context-property calls and the PFX (PKCS#12) entry points.
 *     - ASN.1 CryptDecodeObject(Ex) / CryptEncodeObject(Ex), the CMS /
 *       PKCS#7 CryptMsg family and CryptSignAndEncryptMessage, DPAPI
 *       CryptProtectData / CryptUnprotectData, and the wide converters
 *       CryptStringToBinaryW / CryptBinaryToStringW.
 *
 *   BENIGN SUCCESS (no object of that kind can exist, so there is nothing
 *   to do)
 *     - CryptAcquireContextA/W hand out a sentinel CSP handle that
 *       CryptGenRandom and CryptCreateHash ignore. CryptReleaseContext,
 *       CertCloseStore, CertControlStore, CertFreeCertificateContext,
 *       CertDeleteCertificateFromStore and CryptMsgClose return TRUE.
 *       CertDuplicateCertificateContext returns its argument and
 *       CertFreeCertificateChain does nothing.
 *       CertGetNameStringA/W and CertNameToStrA/W return an empty string.
 */
typedef int BOOL;
typedef unsigned int DWORD;
typedef void* HANDLE;
typedef unsigned short wchar_t16;

#include "../common/duet_capi_hash.h"

#define CRYPT32_ERROR_INVALID_PARAMETER 87u
#define CRYPT32_NTE_FAIL 0x80090020u
#define CRYPT32_NTE_NOT_SUPPORTED 0x80090029u
#define CRYPT32_CERT_E_UNTRUSTEDROOT 0x800B0109u
#define CRYPT32_CRYPT_E_NOT_FOUND 0x80092004u

#ifndef DUETOS_CRYPT32_HOST_TEST
/* Per-thread last-error is kernel-owned (SYS_SETLASTERROR = 10), the
 * same slot kernel32!SetLastError writes; crypt32.dll has no import
 * table, so it issues the syscall itself. */
static void crypt32_set_last_error(DWORD err)
{
    long long discard;
    __asm__ volatile("int $0x80" : "=a"(discard) : "a"((long long)10), "D"((long long)err) : "memory");
    (void)discard;
}

/* SYS_RANDOM_BYTES (212): fill [buf, buf+len) from the kernel CSPRNG
 * (RDSEED/RDRAND-seeded). Returns the byte count written; a short count
 * means the kernel refused the buffer or faulted part-way. Host tests
 * (DUETOS_CRYPT32_HOST_TEST) supply their own definitions. */
static long long crypt32_random_bytes(void* buf, unsigned long long len)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)212), "D"((long long)(unsigned long long)buf), "S"((long long)len)
                     : "memory");
    return rv;
}
#endif /* DUETOS_CRYPT32_HOST_TEST */

__declspec(dllexport) HANDLE CertOpenStore(const void* prov, DWORD enc, HANDLE hcp, DWORD flags, const void* para)
{
    (void)prov;
    (void)enc;
    (void)hcp;
    (void)flags;
    (void)para;
    crypt32_set_last_error(CRYPT32_NTE_NOT_SUPPORTED);
    return (HANDLE)0;
}
__declspec(dllexport) BOOL CertCloseStore(HANDLE h, DWORD flags)
{
    (void)h;
    (void)flags;
    return 1;
}
__declspec(dllexport) const void* CertFindCertificateInStore(HANDLE h, DWORD enc, DWORD flags, DWORD find_type,
                                                             const void* p, const void* prev)
{
    (void)h;
    (void)enc;
    (void)flags;
    (void)find_type;
    (void)p;
    (void)prev;
    crypt32_set_last_error(CRYPT32_CRYPT_E_NOT_FOUND);
    return (void*)0;
}
__declspec(dllexport) BOOL CertFreeCertificateContext(const void* ctx)
{
    (void)ctx;
    return 1;
}
__declspec(dllexport) BOOL CryptAcquireContextA(unsigned long long* h, const char* ct, const char* prov, DWORD type,
                                                DWORD flags)
{
    (void)ct;
    (void)prov;
    (void)type;
    (void)flags;
    if (h)
        *h = DUET_CAPI_PROV_HANDLE; /* sentinel CSP handle */
    return 1;
}

__declspec(dllexport) BOOL CryptAcquireContextW(unsigned long long* h, const wchar_t16* ct, const wchar_t16* prov,
                                                DWORD type, DWORD flags)
{
    (void)ct;
    (void)prov;
    (void)type;
    (void)flags;
    if (h)
        *h = DUET_CAPI_PROV_HANDLE;
    return 1;
}
__declspec(dllexport) BOOL CryptReleaseContext(unsigned long long h, DWORD flags)
{
    (void)h;
    (void)flags;
    return 1;
}
/* The kernel caps one SYS_RANDOM_BYTES call at 1 MiB (kRandomBytesMax). */
#define CRYPT32_RANDOM_CHUNK_MAX (1ULL << 20)

/* CryptGenRandom: cryptographically strong bytes from the kernel CSPRNG.
 * Returns TRUE only when every byte came from the kernel; on any short or
 * negative count it fails with NTE_FAIL. There is deliberately no
 * fallback generator. */
__declspec(dllexport) BOOL CryptGenRandom(unsigned long long h, DWORD len, unsigned char* buf)
{
    (void)h;
    if (len == 0)
        return 1;
    if (!buf)
    {
        crypt32_set_last_error(CRYPT32_ERROR_INVALID_PARAMETER);
        return 0;
    }
    unsigned long long done = 0;
    while (done < (unsigned long long)len)
    {
        const unsigned long long room = (unsigned long long)len - done;
        const unsigned long long chunk = room < CRYPT32_RANDOM_CHUNK_MAX ? room : CRYPT32_RANDOM_CHUNK_MAX;
        const long long got = crypt32_random_bytes(buf + done, chunk);
        if (got < 0 || (unsigned long long)got != chunk)
        {
            crypt32_set_last_error(CRYPT32_NTE_FAIL);
            return 0;
        }
        done += chunk;
    }
    return 1;
}
/* DATA_BLOB (wincrypt.h): cbData at offset 0, pbData at offset 8 on x64. */
typedef struct
{
    DWORD cbData;
    unsigned char* pbData;
} Crypt32DataBlob;

/* GAP: DPAPI needs a per-user persisted master key - revisit with the user
 * profile key store. Until then both calls fail closed: the output blob is
 * emptied (never plaintext passed through) and the last error says why. A
 * per-boot key would silently break every caller that persists the blob
 * across reboots. */
__declspec(dllexport) BOOL CryptProtectData(void* in, const wchar_t16* desc, void* entropy, void* reserved,
                                            void* prompt, DWORD flags, void* out)
{
    (void)in;
    (void)desc;
    (void)entropy;
    (void)reserved;
    (void)prompt;
    (void)flags;
    if (out)
    {
        ((Crypt32DataBlob*)out)->cbData = 0;
        ((Crypt32DataBlob*)out)->pbData = (unsigned char*)0;
    }
    crypt32_set_last_error(CRYPT32_NTE_NOT_SUPPORTED);
    return 0;
}
__declspec(dllexport) BOOL CryptUnprotectData(void* in, wchar_t16** desc, void* entropy, void* reserved, void* prompt,
                                              DWORD flags, void* out)
{
    (void)in;
    (void)entropy;
    (void)reserved;
    (void)prompt;
    (void)flags;
    if (desc)
        *desc = (wchar_t16*)0;
    if (out)
    {
        ((Crypt32DataBlob*)out)->cbData = 0;
        ((Crypt32DataBlob*)out)->pbData = (unsigned char*)0;
    }
    crypt32_set_last_error(CRYPT32_NTE_NOT_SUPPORTED);
    return 0;
}

/* Format flags for CryptStringToBinaryA / CryptBinaryToStringA. */
#define CRYPT_STRING_BASE64HEADER 0x00000000
#define CRYPT_STRING_BASE64 0x00000001
#define CRYPT_STRING_BINARY 0x00000002
#define CRYPT_STRING_BASE64REQUESTHEADER 0x00000003
#define CRYPT_STRING_HEX 0x00000004
#define CRYPT_STRING_HEXASCII 0x00000005
#define CRYPT_STRING_BASE64_ANY 0x00000006
#define CRYPT_STRING_ANY 0x00000007
#define CRYPT_STRING_HEXRAW 0x0000000C
#define CRYPT_STRING_NOCRLF 0x40000000
#define CRYPT_STRING_NOCR 0x80000000

/* Base64 alphabet. */
static const char kB64Alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static int b64_value(char c)
{
    if (c >= 'A' && c <= 'Z')
        return (int)(c - 'A');
    if (c >= 'a' && c <= 'z')
        return (int)(c - 'a') + 26;
    if (c >= '0' && c <= '9')
        return (int)(c - '0') + 52;
    if (c == '+')
        return 62;
    if (c == '/')
        return 63;
    return -1;
}

static int hex_value(char c)
{
    if (c >= '0' && c <= '9')
        return (int)(c - '0');
    if (c >= 'a' && c <= 'f')
        return (int)(c - 'a') + 10;
    if (c >= 'A' && c <= 'F')
        return (int)(c - 'A') + 10;
    return -1;
}

/* CryptStringToBinaryA — decode str (str_len chars; 0 means strlen).
 * Recognises BASE64 / BASE64HEADER / HEX / HEXASCII / BASE64_ANY / ANY.
 * BASE64HEADER strips a "-----BEGIN ...-----" / "-----END ...-----"
 * pair if present; BASE64_ANY accepts both forms. The HEX variant
 * tolerates whitespace between byte pairs. */
__declspec(dllexport) BOOL CryptStringToBinaryA(const char* str, DWORD str_len, DWORD flags, unsigned char* binary,
                                                DWORD* binary_size, DWORD* skip, DWORD* used_flags)
{
    if (!str || !binary_size)
        return 0;
    if (str_len == 0)
        for (str_len = 0; str[str_len]; ++str_len)
            ;
    DWORD format = flags & 0x0000FFFFu;
    /* For ANY / BASE64_ANY, sniff: any non-base64 char that isn't
     * whitespace or '=' implies HEX. */
    DWORD probe = format;
    if (format == CRYPT_STRING_BASE64_ANY || format == CRYPT_STRING_ANY)
    {
        probe = CRYPT_STRING_BASE64;
        for (DWORD i = 0; i < str_len; ++i)
        {
            char c = str[i];
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '=')
                continue;
            if (b64_value(c) >= 0)
                continue;
            /* Could be HEX. */
            probe = (format == CRYPT_STRING_ANY) ? CRYPT_STRING_HEX : CRYPT_STRING_BASE64;
            break;
        }
    }
    if (used_flags)
        *used_flags = probe;
    DWORD start = 0;
    if (probe == CRYPT_STRING_BASE64HEADER || probe == CRYPT_STRING_BASE64)
    {
        /* Skip optional PEM header. */
        for (DWORD i = 0; i + 5 < str_len; ++i)
        {
            if (str[i] == '-' && str[i + 1] == '-' && str[i + 2] == '-' && str[i + 3] == '-' && str[i + 4] == '-')
            {
                /* Find newline after this header line. */
                DWORD j = i + 5;
                while (j < str_len && str[j] != '\n')
                    ++j;
                if (j < str_len)
                    start = j + 1;
                break;
            }
        }
    }
    if (skip)
        *skip = start;
    /* HEX / HEXASCII: pairs of nibbles, ignore whitespace. */
    if (probe == CRYPT_STRING_HEX || probe == CRYPT_STRING_HEXRAW || probe == CRYPT_STRING_HEXASCII)
    {
        DWORD out_idx = 0;
        int hi = -1;
        for (DWORD i = start; i < str_len; ++i)
        {
            char c = str[i];
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '-')
                continue;
            int v = hex_value(c);
            if (v < 0)
                break; /* HEXASCII has trailing ASCII text — stop. */
            if (hi < 0)
            {
                hi = v;
            }
            else
            {
                if (binary && out_idx < *binary_size)
                    binary[out_idx] = (unsigned char)((hi << 4) | v);
                ++out_idx;
                hi = -1;
            }
        }
        if (binary && out_idx > *binary_size)
            return 0;
        *binary_size = out_idx;
        return 1;
    }
    /* BASE64 / BASE64HEADER. */
    DWORD out_idx = 0;
    unsigned int accum = 0;
    int bits = 0;
    DWORD i = start;
    for (; i < str_len; ++i)
    {
        char c = str[i];
        if (c == '=')
            break;
        if (c == '-' && i + 4 < str_len && str[i + 1] == '-')
            break; /* PEM footer */
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n')
            continue;
        int v = b64_value(c);
        if (v < 0)
            return 0;
        accum = (accum << 6) | (unsigned int)v;
        bits += 6;
        if (bits >= 8)
        {
            bits -= 8;
            unsigned char b = (unsigned char)((accum >> bits) & 0xFFu);
            if (binary && out_idx < *binary_size)
                binary[out_idx] = b;
            ++out_idx;
        }
    }
    if (binary && out_idx > *binary_size)
        return 0;
    *binary_size = out_idx;
    return 1;
}

/* CryptBinaryToStringA — encode binary (binary_size bytes) into str.
 * Recognises BASE64 / BASE64HEADER / HEX / HEXASCII / HEXRAW. The
 * caller is expected to query the required size first by passing a
 * NULL str pointer; we return the inclusive-NUL char count via *str_len. */
__declspec(dllexport) BOOL CryptBinaryToStringA(const unsigned char* binary, DWORD binary_size, DWORD flags, char* str,
                                                DWORD* str_len)
{
    if (!str_len)
        return 0;
    DWORD format = flags & 0x0000FFFFu;
    int suppress_cr = (flags & CRYPT_STRING_NOCR) != 0;
    int suppress_crlf = (flags & CRYPT_STRING_NOCRLF) != 0;
    /* HEX / HEXRAW / HEXASCII. */
    if (format == CRYPT_STRING_HEX || format == CRYPT_STRING_HEXRAW || format == CRYPT_STRING_HEXASCII)
    {
        DWORD per_line = (format == CRYPT_STRING_HEXRAW) ? 0xFFFFFFFFu : 16;
        DWORD needed = 0;
        for (DWORD i = 0; i < binary_size; ++i)
        {
            needed += 2; /* xx */
            if (i + 1 < binary_size)
            {
                if ((i + 1) % per_line == 0 && !suppress_crlf)
                    needed += suppress_cr ? 1 : 2; /* line break */
                else if (format != CRYPT_STRING_HEXRAW)
                    needed += 1; /* space separator */
            }
        }
        ++needed; /* NUL */
        if (!str || *str_len < needed)
        {
            *str_len = needed;
            return str ? 0 : 1;
        }
        DWORD pos = 0;
        for (DWORD i = 0; i < binary_size; ++i)
        {
            const char* h = "0123456789abcdef";
            str[pos++] = h[(binary[i] >> 4) & 0xF];
            str[pos++] = h[binary[i] & 0xF];
            if (i + 1 < binary_size)
            {
                if ((i + 1) % per_line == 0 && !suppress_crlf)
                {
                    if (!suppress_cr)
                        str[pos++] = '\r';
                    str[pos++] = '\n';
                }
                else if (format != CRYPT_STRING_HEXRAW)
                {
                    str[pos++] = ' ';
                }
            }
        }
        str[pos++] = 0;
        *str_len = pos - 1; /* by Win32 contract: chars without NUL */
        return 1;
    }
    /* BASE64 / BASE64HEADER. */
    DWORD body_groups = (binary_size + 2) / 3;
    DWORD body_chars = body_groups * 4;
    DWORD line_breaks = 0;
    if (!suppress_crlf)
        line_breaks = (body_chars / 64) * (suppress_cr ? 1 : 2);
    DWORD header_chars = 0;
    if (format == CRYPT_STRING_BASE64HEADER || format == CRYPT_STRING_BASE64REQUESTHEADER)
    {
        /* "-----BEGIN CERTIFICATE-----\r\n...\r\n-----END CERTIFICATE-----\r\n" */
        const char* tag = (format == CRYPT_STRING_BASE64REQUESTHEADER) ? "CERTIFICATE REQUEST" : "CERTIFICATE";
        DWORD tag_len = 0;
        while (tag[tag_len])
            ++tag_len;
        header_chars = (5 + 6 + tag_len + 5 + 2) + (5 + 4 + tag_len + 5 + 2);
    }
    DWORD needed = body_chars + line_breaks + header_chars + 1;
    if (!str || *str_len < needed)
    {
        *str_len = needed;
        return str ? 0 : 1;
    }
    DWORD pos = 0;
    if (format == CRYPT_STRING_BASE64HEADER || format == CRYPT_STRING_BASE64REQUESTHEADER)
    {
        const char* tag = (format == CRYPT_STRING_BASE64REQUESTHEADER) ? "CERTIFICATE REQUEST" : "CERTIFICATE";
        const char* lead = "-----BEGIN ";
        for (DWORD i = 0; lead[i]; ++i)
            str[pos++] = lead[i];
        for (DWORD i = 0; tag[i]; ++i)
            str[pos++] = tag[i];
        str[pos++] = '-';
        str[pos++] = '-';
        str[pos++] = '-';
        str[pos++] = '-';
        str[pos++] = '-';
        str[pos++] = '\r';
        str[pos++] = '\n';
    }
    DWORD col = 0;
    for (DWORD i = 0; i < binary_size; i += 3)
    {
        unsigned int n = ((unsigned int)binary[i]) << 16;
        if (i + 1 < binary_size)
            n |= ((unsigned int)binary[i + 1]) << 8;
        if (i + 2 < binary_size)
            n |= (unsigned int)binary[i + 2];
        str[pos++] = kB64Alphabet[(n >> 18) & 0x3F];
        str[pos++] = kB64Alphabet[(n >> 12) & 0x3F];
        str[pos++] = (i + 1 < binary_size) ? kB64Alphabet[(n >> 6) & 0x3F] : '=';
        str[pos++] = (i + 2 < binary_size) ? kB64Alphabet[n & 0x3F] : '=';
        col += 4;
        if (!suppress_crlf && col >= 64 && i + 3 < binary_size)
        {
            if (!suppress_cr)
                str[pos++] = '\r';
            str[pos++] = '\n';
            col = 0;
        }
    }
    if (format == CRYPT_STRING_BASE64HEADER || format == CRYPT_STRING_BASE64REQUESTHEADER)
    {
        const char* tag = (format == CRYPT_STRING_BASE64REQUESTHEADER) ? "CERTIFICATE REQUEST" : "CERTIFICATE";
        if (!suppress_crlf)
        {
            if (!suppress_cr)
                str[pos++] = '\r';
            str[pos++] = '\n';
        }
        const char* lead = "-----END ";
        for (DWORD i = 0; lead[i]; ++i)
            str[pos++] = lead[i];
        for (DWORD i = 0; tag[i]; ++i)
            str[pos++] = tag[i];
        str[pos++] = '-';
        str[pos++] = '-';
        str[pos++] = '-';
        str[pos++] = '-';
        str[pos++] = '-';
        str[pos++] = '\r';
        str[pos++] = '\n';
    }
    str[pos++] = 0;
    *str_len = pos - 1;
    return 1;
}

/* Legacy CryptoAPI hashes: MD5 / SHA-1 / SHA-256 objects from the core shared
 * with advapi32.dll and advapi32_32.dll (common/duet_capi_hash.h). The exports
 * only validate the provider and turn a core error into SetLastError + FALSE.
 * This DLL keeps its own per-process slot table, so a handle made here is not
 * valid in advapi32's CryptHashData (Windows exports these from advapi32 only). */
static BOOL crypt32_capi_result(unsigned int err)
{
    if (err == 0)
        return 1;
    crypt32_set_last_error((DWORD)err);
    return 0;
}

__declspec(dllexport) BOOL CryptCreateHash(unsigned long long h, DWORD algid, unsigned long long key, DWORD flags,
                                           unsigned long long* hash)
{
    if (hash)
        *hash = 0;
    if (hash && h != DUET_CAPI_PROV_HANDLE)
        return crypt32_capi_result(DUET_CAPI_ERROR_INVALID_HANDLE); /* documented CryptCreateHash error */
    return crypt32_capi_result(duet_capi_create((unsigned int)algid, key, (unsigned int)flags, hash));
}

__declspec(dllexport) BOOL CryptHashData(unsigned long long h, const unsigned char* data, DWORD len, DWORD flags)
{
    return crypt32_capi_result(duet_capi_hash_data(h, data, (unsigned int)len, (unsigned int)flags));
}

__declspec(dllexport) BOOL CryptDestroyHash(unsigned long long h)
{
    return crypt32_capi_result(duet_capi_destroy(h));
}

__declspec(dllexport) BOOL CryptGetHashParam(unsigned long long h, DWORD param, unsigned char* buf, DWORD* len,
                                             DWORD flags)
{
    if (!len)
        return crypt32_capi_result(duet_capi_get_param(h, (unsigned int)param, buf, 0, (unsigned int)flags));
    unsigned int n = (unsigned int)*len;
    const unsigned int err = duet_capi_get_param(h, (unsigned int)param, buf, &n, (unsigned int)flags);
    *len = n;
    return crypt32_capi_result(err);
}

__declspec(dllexport) const void* CertEnumCertificatesInStore(HANDLE store, const void* prev)
{
    (void)store;
    (void)prev;
    crypt32_set_last_error(CRYPT32_CRYPT_E_NOT_FOUND);
    return (void*)0;
}

__declspec(dllexport) DWORD CertGetNameStringW(const void* ctx, DWORD type, DWORD flags, void* type_param,
                                               wchar_t16* name, DWORD name_len)
{
    (void)ctx;
    (void)type;
    (void)flags;
    (void)type_param;
    (void)name_len;
    if (name && name_len > 0)
        name[0] = 0;
    return 1; /* "" + NUL char count */
}

/* CERT_CHAIN_POLICY_STATUS (wincrypt.h). cbSize is caller-owned input. */
typedef struct
{
    DWORD cbSize;
    DWORD dwError;
    int lChainIndex;
    int lElementIndex;
    void* pvExtraPolicyStatus;
} Crypt32ChainPolicyStatus;

/* GAP: X.509 chain building, trust store and policy evaluation are
 * missing - revisit when an ASN.1 + RSA/ECDSA verifier lands.
 * CertVerifyCertificateChainPolicy fails closed. This DLL has no X.509
 * chain builder, trust store or signature verifier (CertGetCertificateChain
 * never produces a chain), so no policy can ever be shown to hold. The
 * status always reports CERT_E_UNTRUSTEDROOT and the call returns FALSE
 * with NTE_NOT_SUPPORTED, so callers that check either the return value
 * or pPolicyStatus->dwError reject the chain. */
__declspec(dllexport) BOOL CertVerifyCertificateChainPolicy(const void* policy, void* chain, void* params, void* status)
{
    (void)policy;
    (void)chain;
    (void)params;
    if (status)
    {
        Crypt32ChainPolicyStatus* st = (Crypt32ChainPolicyStatus*)status;
        /* dwError is written even when the caller forgot cbSize: every
         * CERT_CHAIN_POLICY_STATUS has it, and leaving stale zero there
         * would read as "trusted". */
        st->dwError = CRYPT32_CERT_E_UNTRUSTEDROOT;
        if (st->cbSize >= 16u)
        {
            st->lChainIndex = -1;
            st->lElementIndex = -1;
        }
    }
    crypt32_set_last_error(CRYPT32_NTE_NOT_SUPPORTED);
    return 0;
}

/* Wide-name & extended cert helpers. */
__declspec(dllexport) DWORD CertGetNameStringA(const void* ctx, DWORD type, DWORD flags, void* type_param, char* name,
                                               DWORD name_len)
{
    (void)ctx;
    (void)type;
    (void)flags;
    (void)type_param;
    (void)name_len;
    if (name && name_len > 0)
        name[0] = 0;
    return 1;
}

__declspec(dllexport) BOOL CertGetCertificateContextProperty(const void* ctx, DWORD prop_id, void* data,
                                                             DWORD* data_size)
{
    (void)ctx;
    (void)prop_id;
    (void)data;
    if (data_size)
        *data_size = 0;
    crypt32_set_last_error(CRYPT32_CRYPT_E_NOT_FOUND);
    return 0;
}

__declspec(dllexport) BOOL CertSetCertificateContextProperty(const void* ctx, DWORD prop_id, DWORD flags,
                                                             const void* data)
{
    (void)ctx;
    (void)prop_id;
    (void)flags;
    (void)data;
    crypt32_set_last_error(CRYPT32_NTE_NOT_SUPPORTED);
    return 0;
}

__declspec(dllexport) BOOL CertControlStore(HANDLE store, DWORD flags, DWORD ctrl_type, const void* ctrl_para)
{
    (void)store;
    (void)flags;
    (void)ctrl_type;
    (void)ctrl_para;
    return 1;
}

__declspec(dllexport) DWORD CertNameToStrA(DWORD enc, const void* name_blob, DWORD str_type, char* psz, DWORD csz)
{
    (void)enc;
    (void)name_blob;
    (void)str_type;
    if (psz && csz > 0)
        psz[0] = 0;
    return 1;
}

__declspec(dllexport) DWORD CertNameToStrW(DWORD enc, const void* name_blob, DWORD str_type, wchar_t16* psz, DWORD csz)
{
    (void)enc;
    (void)name_blob;
    (void)str_type;
    if (psz && csz > 0)
        psz[0] = 0;
    return 1;
}

/* PFXImportCertStore / PFXExportCertStore / PFXIsPFXBlob —
 * PKCS#12 envelope. v0 has no PFX engine. */
__declspec(dllexport) HANDLE PFXImportCertStore(const void* pfx_blob, const wchar_t16* password, DWORD flags)
{
    (void)pfx_blob;
    (void)password;
    (void)flags;
    crypt32_set_last_error(CRYPT32_NTE_NOT_SUPPORTED);
    return (HANDLE)0;
}

__declspec(dllexport) BOOL PFXExportCertStore(HANDLE store, void* pfx_blob, const wchar_t16* password, DWORD flags)
{
    (void)store;
    (void)pfx_blob;
    (void)password;
    (void)flags;
    crypt32_set_last_error(CRYPT32_NTE_NOT_SUPPORTED);
    return 0;
}

__declspec(dllexport) BOOL PFXIsPFXBlob(const void* pfx_blob)
{
    (void)pfx_blob;
    return 0;
}

/* CryptStringToBinaryW — wide variant. */
__declspec(dllexport) BOOL CryptStringToBinaryW(const wchar_t16* str, DWORD str_len, DWORD flags, unsigned char* binary,
                                                DWORD* binary_size, DWORD* skip, DWORD* used_flags)
{
    (void)str;
    (void)str_len;
    (void)flags;
    (void)binary;
    if (binary_size)
        *binary_size = 0;
    if (skip)
        *skip = 0;
    if (used_flags)
        *used_flags = 0;
    crypt32_set_last_error(CRYPT32_NTE_NOT_SUPPORTED);
    return 0;
}

__declspec(dllexport) BOOL CryptBinaryToStringW(const unsigned char* binary, DWORD binary_size, DWORD flags,
                                                wchar_t16* str, DWORD* str_len)
{
    (void)binary;
    (void)binary_size;
    (void)flags;
    (void)str;
    if (str_len)
        *str_len = 0;
    crypt32_set_last_error(CRYPT32_NTE_NOT_SUPPORTED);
    return 0;
}

/* CryptDecodeObject / Ex / CryptEncodeObject / Ex — ASN.1
 * decode/encode. v0 has no ASN.1 parser; report failure with
 * size = 0 so callers fall through. */
__declspec(dllexport) BOOL CryptDecodeObject(DWORD enc, const void* type, const unsigned char* data, DWORD data_size,
                                             DWORD flags, void* out, DWORD* out_size)
{
    (void)enc;
    (void)type;
    (void)data;
    (void)data_size;
    (void)flags;
    (void)out;
    if (out_size)
        *out_size = 0;
    crypt32_set_last_error(CRYPT32_NTE_NOT_SUPPORTED);
    return 0;
}

__declspec(dllexport) BOOL CryptDecodeObjectEx(DWORD enc, const void* type, const unsigned char* data, DWORD data_size,
                                               DWORD flags, void* p_decode_para, void* out, DWORD* out_size)
{
    (void)enc;
    (void)type;
    (void)data;
    (void)data_size;
    (void)flags;
    (void)p_decode_para;
    (void)out;
    if (out_size)
        *out_size = 0;
    crypt32_set_last_error(CRYPT32_NTE_NOT_SUPPORTED);
    return 0;
}

__declspec(dllexport) BOOL CryptEncodeObject(DWORD enc, const void* type, const void* data, unsigned char* out,
                                             DWORD* out_size)
{
    (void)enc;
    (void)type;
    (void)data;
    (void)out;
    if (out_size)
        *out_size = 0;
    crypt32_set_last_error(CRYPT32_NTE_NOT_SUPPORTED);
    return 0;
}

__declspec(dllexport) BOOL CryptEncodeObjectEx(DWORD enc, const void* type, const void* data, DWORD flags,
                                               void* p_encode_para, void* out, DWORD* out_size)
{
    (void)enc;
    (void)type;
    (void)data;
    (void)flags;
    (void)p_encode_para;
    (void)out;
    if (out_size)
        *out_size = 0;
    crypt32_set_last_error(CRYPT32_NTE_NOT_SUPPORTED);
    return 0;
}

/* CertAddCertificateContextToStore — accepts but does nothing
 * persistent. */
__declspec(dllexport) BOOL CertAddCertificateContextToStore(HANDLE store, const void* ctx, DWORD disposition,
                                                            const void** stored_ctx)
{
    (void)store;
    (void)ctx;
    (void)disposition;
    if (stored_ctx)
        *stored_ctx = (void*)0;
    crypt32_set_last_error(CRYPT32_NTE_NOT_SUPPORTED);
    return 0;
}

__declspec(dllexport) BOOL CertDeleteCertificateFromStore(const void* ctx)
{
    (void)ctx;
    return 1;
}

__declspec(dllexport) const void* CertCreateCertificateContext(DWORD enc, const unsigned char* der_bytes,
                                                               DWORD der_byte_count)
{
    (void)enc;
    (void)der_bytes;
    (void)der_byte_count;
    crypt32_set_last_error(CRYPT32_NTE_NOT_SUPPORTED);
    return (void*)0;
}

__declspec(dllexport) const void* CertDuplicateCertificateContext(const void* ctx)
{
    return ctx;
}

/* GAP: certificate signature verification is missing - revisit when an
 * ASN.1 + RSA/ECDSA verifier lands.
 * CryptVerifyCertificateSignature / Ex fail closed. This DLL has no
 * X.509 parser or public-key signature verifier, so a signature can never
 * be shown valid: both return FALSE with NTE_NOT_SUPPORTED for every
 * input. Reporting "valid" here would let any caller accept a forged
 * certificate. */
__declspec(dllexport) BOOL CryptVerifyCertificateSignature(unsigned long long crypt_provider, DWORD enc,
                                                           const unsigned char* der_bytes, DWORD der_size,
                                                           void* pub_key)
{
    (void)crypt_provider;
    (void)enc;
    (void)der_bytes;
    (void)der_size;
    (void)pub_key;
    crypt32_set_last_error(CRYPT32_NTE_NOT_SUPPORTED);
    return 0;
}

__declspec(dllexport) BOOL CryptVerifyCertificateSignatureEx(unsigned long long crypt_provider, DWORD enc,
                                                             DWORD subject_type, void* subject, DWORD issuer_type,
                                                             void* issuer, DWORD flags, void* extra)
{
    (void)crypt_provider;
    (void)enc;
    (void)subject_type;
    (void)subject;
    (void)issuer_type;
    (void)issuer;
    (void)flags;
    (void)extra;
    crypt32_set_last_error(CRYPT32_NTE_NOT_SUPPORTED);
    return 0;
}

/* CertGetIssuerCertificateFromStore — chain helper. v0 no-cert. */
__declspec(dllexport) const void* CertGetIssuerCertificateFromStore(HANDLE store, const void* subject, const void* prev,
                                                                    DWORD* flags)
{
    (void)store;
    (void)subject;
    (void)prev;
    if (flags)
        *flags = 0;
    crypt32_set_last_error(CRYPT32_CRYPT_E_NOT_FOUND);
    return (void*)0;
}

__declspec(dllexport) BOOL CertGetCertificateChain(HANDLE chain_engine, const void* leaf, void* time, HANDLE store,
                                                   void* pchain_para, DWORD flags, void* reserved, void** chain_ctx)
{
    (void)chain_engine;
    (void)leaf;
    (void)time;
    (void)store;
    (void)pchain_para;
    (void)flags;
    (void)reserved;
    if (chain_ctx)
        *chain_ctx = (void*)0;
    crypt32_set_last_error(CRYPT32_NTE_NOT_SUPPORTED);
    return 0;
}

__declspec(dllexport) void CertFreeCertificateChain(const void* chain)
{
    (void)chain;
}

/* CryptMsgOpenToDecode / CryptMsgUpdate / CryptMsgGetParam /
 * CryptMsgClose — PKCS#7 / CMS messages. */
__declspec(dllexport) HANDLE CryptMsgOpenToDecode(DWORD enc, DWORD flags, DWORD msg_type, unsigned long long crypt,
                                                  void* recipient_info, void* stream_info)
{
    (void)enc;
    (void)flags;
    (void)msg_type;
    (void)crypt;
    (void)recipient_info;
    (void)stream_info;
    crypt32_set_last_error(CRYPT32_NTE_NOT_SUPPORTED);
    return (HANDLE)0;
}

__declspec(dllexport) BOOL CryptMsgUpdate(HANDLE msg, const unsigned char* data, DWORD data_len, BOOL final)
{
    (void)msg;
    (void)data;
    (void)data_len;
    (void) final;
    crypt32_set_last_error(CRYPT32_NTE_NOT_SUPPORTED);
    return 0;
}

__declspec(dllexport) BOOL CryptMsgGetParam(HANDLE msg, DWORD param_type, DWORD index, void* data, DWORD* data_len)
{
    (void)msg;
    (void)param_type;
    (void)index;
    (void)data;
    if (data_len)
        *data_len = 0;
    crypt32_set_last_error(CRYPT32_NTE_NOT_SUPPORTED);
    return 0;
}

__declspec(dllexport) BOOL CryptMsgClose(HANDLE msg)
{
    (void)msg;
    return 1;
}

__declspec(dllexport) BOOL CryptSignAndEncryptMessage(void* sign_para, void* encrypt_para, DWORD num_recipients,
                                                      const void** recipient_certs, const unsigned char* in,
                                                      DWORD in_len, unsigned char* out, DWORD* out_len)
{
    (void)sign_para;
    (void)encrypt_para;
    (void)num_recipients;
    (void)recipient_certs;
    (void)in;
    (void)in_len;
    (void)out;
    if (out_len)
        *out_len = 0;
    crypt32_set_last_error(CRYPT32_NTE_NOT_SUPPORTED);
    return 0;
}

__declspec(dllexport) BOOL CertAddEncodedCertificateToStore(HANDLE hCertStore, DWORD dwCertEncodingType,
                                                            const unsigned char* pbCertEncoded, DWORD cbCertEncoded,
                                                            DWORD dwAddDisposition, const void** ppCertContext)
{
    (void)hCertStore;
    (void)dwCertEncodingType;
    (void)pbCertEncoded;
    (void)cbCertEncoded;
    (void)dwAddDisposition;
    if (ppCertContext)
        *ppCertContext = (const void*)0;
    crypt32_set_last_error(CRYPT32_NTE_NOT_SUPPORTED);
    return 0;
}
