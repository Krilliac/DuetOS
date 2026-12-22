/*
 * DuetOS — on-target package manager (v0.2 pinned verify & local install).
 *
 * `duet-pkg` runs as a ring-3 native ELF spawned from /bin/duet-pkg.
 * v0.2 adds SHA-256-pinned file verification and atomic local installation
 * on top of the FIPS 180-4 SHA-256 core (`duet_pkg_core.h`):
 *
 *   subcommands:
 *     selftest                      — NIST SHA-256 KATs, streaming parity,
 *                                     pin verify/tamper reject, and live
 *                                     /bin/duet-pkg-fixture.toml verify +
 *                                     atomic local install to /tmp.
 *     hash <string>                 — print SHA-256 of an argv string.
 *     verify <path> <sha256-hex>    — read a local file and verify its
 *                                     SHA-256 against an exact 64-hex pin.
 *     install <src> <sha256> <dest> — verify <src> against <sha256>, then
 *                                     write <dest>.<pid>.part and
 *                                     atomically rename it to <dest>.
 *                                     Never touches <dest> on pin or hash
 *                                     failure.
 *     version | --version | -V
 *     help    | --help | -h
 *
 * Remaining deferred surfaces (host `tools/pkg/` stays authoritative):
 *   - HTTP/HTTPS remote fetch (native sockets exist via `<duet/socket.h>`,
 *     but userland TLS/HTTP client + mirror trust policy are not yet ported).
 *   - Ed25519 detached signature verification (matching `tools/pkg/`'s
 *     `src/crypto/verifier`, which uses Ed25519 rather than RSA).
 *   - TOML manifest parsing, dependency resolution, and package DB registry.
 */

#ifndef DUETPKG_HOST_TEST
#include "duet/syscall.h"
#include "duet_pkg_fixture_pin.h"
#include "stdio.h"
#include "string.h"
#include "unistd.h"
#endif

#include "duet_pkg_core.h"

#define DUETPKG_VERSION "0.2.0-pinned"
#define DUETPKG_INITIAL_BUF_BYTES (64u * 1024u)
#define DUETPKG_PATH_BUF_CAP 256u

/* ----------------------------------------------------------------
 * Helpers.
 * ---------------------------------------------------------------- */

static size_t StrLenLocal(const char* s)
{
    size_t n = 0u;
    while (s[n] != '\0')
        ++n;
    return n;
}

static int StrEqLocal(const char* a, const char* b)
{
    while (*a != '\0' && *b != '\0' && *a == *b)
    {
        ++a;
        ++b;
    }
    return *a == '\0' && *b == '\0';
}

static void PrintHex32(const uint8_t d[DUETPKG_SHA256_BYTES])
{
    char out[DUETPKG_SHA256_HEX_LEN + 1u];
    DuetPkgDigestToHex(d, out);
    puts_str(out);
}

/* Read an entire file into `dst[0..cap)`.
 * Returns:
 *    0  -> EOF reached within `cap` bytes (`*out_len` set to exact size)
 *   -1  -> open or read error
 *   -2  -> file exceeds `cap` bytes (3-way overflow probe saw >= 1 more byte) */
static int ReadWholeFile(const char* path, uint8_t* dst, size_t cap, size_t* out_len)
{
    if (path == NULL || out_len == NULL || (dst == NULL && cap > 0u))
        return -1;
    const unsigned long h = duet_file_open(path);
    if (h == 0UL)
        return -1;

    size_t total = 0u;
    while (total < cap)
    {
        const long n = duet_handle_read(h, dst + total, cap - total);
        if (n < 0L)
        {
            (void)duet_handle_close(h);
            return -1;
        }
        if (n == 0L)
        {
            (void)duet_handle_close(h);
            *out_len = total;
            return 0;
        }
        total += (size_t)n;
    }

    uint8_t extra = 0u;
    const long probe = duet_handle_read(h, &extra, 1u);
    (void)duet_handle_close(h);
    if (probe > 0L)
        return -2;
    if (probe < 0L)
        return -1;
    *out_len = total;
    return 0;
}

/* Load `path` into a RW VM buffer and verify its SHA-256 against `expected_hex`.
 * Starts with a 64 KiB buffer and grows to `DUETPKG_MAX_PACKAGE_BYTES` (4 MiB)
 * only if the file exceeds 64 KiB.
 * Returns:
 *   0 -> verified OK (caller must free `*out_buf` via `duet_vm_free(*out_buf, *out_alloc_cap)`)
 *   1 -> malformed SHA-256 pin (neither file nor VM buffer touched)
 *   2 -> digest mismatch
 *   3 -> file open/read error
 *   4 -> file exceeds DUETPKG_MAX_PACKAGE_BYTES
 *   5 -> out of memory */
static int LoadVerified(const char* path, const char* expected_hex, uint8_t** out_buf, size_t* out_len,
                        size_t* out_alloc_cap, uint8_t out_digest[DUETPKG_SHA256_BYTES])
{
    if (path == NULL || expected_hex == NULL || out_buf == NULL || out_len == NULL || out_alloc_cap == NULL)
        return 1;
    *out_buf = NULL;
    *out_len = 0u;
    *out_alloc_cap = 0u;

    uint8_t parsed_pin[DUETPKG_SHA256_BYTES];
    if (!DuetPkgParseSha256Hex(expected_hex, parsed_pin))
        return 1;

    size_t cap = DUETPKG_INITIAL_BUF_BYTES;
    uint8_t* buf = (uint8_t*)duet_vm_alloc_rw((unsigned long)cap);
    if (buf == NULL)
        return 5;

    size_t len = 0u;
    int rrc = ReadWholeFile(path, buf, cap, &len);
    if (rrc == -2)
    {
        (void)duet_vm_free(buf, (unsigned long)cap);
        cap = DUETPKG_MAX_PACKAGE_BYTES;
        buf = (uint8_t*)duet_vm_alloc_rw((unsigned long)cap);
        if (buf == NULL)
            return 5;
        rrc = ReadWholeFile(path, buf, cap, &len);
        if (rrc == -2)
        {
            (void)duet_vm_free(buf, (unsigned long)cap);
            return 4;
        }
    }
    if (rrc != 0)
    {
        (void)duet_vm_free(buf, (unsigned long)cap);
        return 3;
    }

    const DuetPkgVerifyStatus vst = DuetPkgVerifyPinned(buf, len, expected_hex, out_digest);
    if (vst != DUETPKG_VERIFY_OK)
    {
        (void)duet_vm_free(buf, (unsigned long)cap);
        return (vst == DUETPKG_VERIFY_BAD_PIN) ? 1 : 2;
    }

    *out_buf = buf;
    *out_len = len;
    *out_alloc_cap = cap;
    return 0;
}

/* Build "<dest>.<pid>.part" into `out[0..DUETPKG_PATH_BUF_CAP)`. PID-scoped
 * so the leftover of a killed install cannot make CREATE fail, and so one
 * install never deletes or publishes another's half-written file.
 * GAP: a killed install's temp file stays on disk - remove it here once
 * libc wraps SYS_DIR_OPEN/SYS_DIR_NEXT. */
static int BuildTempPath(const char* dest_path, char* out)
{
    const size_t dest_len = StrLenLocal(dest_path);
    char digits[10];
    size_t n_digits = 0u;
    unsigned int pid = (unsigned int)getpid();
    do
    {
        digits[n_digits++] = (char)('0' + (pid % 10u));
        pid /= 10u;
    } while (pid != 0u);

    const char suffix[] = ".part";
    if (dest_len == 0u || dest_len + 1u + n_digits + sizeof(suffix) > DUETPKG_PATH_BUF_CAP)
        return -1;

    size_t o = 0u;
    for (; o < dest_len; ++o)
        out[o] = dest_path[o];
    out[o++] = '.';
    while (n_digits > 0u)
        out[o++] = digits[--n_digits];
    for (size_t i = 0u; i < sizeof(suffix); ++i)
        out[o + i] = suffix[i];
    return 0;
}

/* Atomically install `data[0..len)` at `dest_path` by creating a temp file,
 * writing all bytes, closing, and renaming it over `dest_path`.
 * Any failure unlinks the temp and leaves any existing `<dest>` untouched. */
static int WriteWholeFileAtomic(const char* dest_path, const uint8_t* data, size_t len)
{
    if (dest_path == NULL || (data == NULL && len > 0u))
        return -1;
    char tmp[DUETPKG_PATH_BUF_CAP];
    if (BuildTempPath(dest_path, tmp) != 0)
        return -1;

    /* PIDs restart after a reboot: a leftover under our own name is dead. */
    (void)duet_file_unlink(tmp);
    const unsigned long h = duet_file_create(tmp);
    if (h == 0UL)
        return -1;

    size_t off = 0u;
    while (off < len)
    {
        const long wrote = duet_handle_write(h, data + off, len - off);
        if (wrote <= 0L)
        {
            (void)duet_handle_close(h);
            (void)duet_file_unlink(tmp);
            return -1;
        }
        off += (size_t)wrote;
    }

    if (duet_handle_close(h) != 0)
    {
        (void)duet_file_unlink(tmp);
        return -1;
    }
    if (duet_file_rename(tmp, dest_path) != 0)
    {
        (void)duet_file_unlink(tmp);
        return -1;
    }
    return 0;
}

/* ----------------------------------------------------------------
 * Subcommands.
 * ---------------------------------------------------------------- */

static int CmdVersion(void)
{
    println("duet-pkg " DUETPKG_VERSION);
    println("DuetOS on-target package manager (v0.2 SHA-256-pinned verify + local install).");
    return 0;
}

static int CmdHelp(void)
{
    println("USAGE: duet-pkg <subcommand> [args...]");
    println("");
    println("Subcommands:");
    println("  selftest                      — run SHA-256, pin verify, and local-install selftest");
    println("  hash <string>                 — print SHA-256 of argv string");
    println("  verify <path> <sha256-hex>    — verify a local file against a 64-hex SHA-256 pin");
    println("  install <src> <sha256> <dest> — verify <src> and atomically install to <dest>");
    println("  version                       — print version + exit");
    println("  help                          — this message");
    println("");
    println("Deferred to follow-on slices: remote HTTP/HTTPS fetch, Ed25519");
    println("signature verification, TOML manifest/dep resolution, and registry DB.");
    println("Host `tools/pkg/` remains authoritative for those workflows.");
    return 0;
}

static int CmdHash(int argc, char** argv)
{
    if (argc < 3)
    {
        println("duet-pkg hash: USAGE: duet-pkg hash <string>");
        return 2;
    }
    const char* s = argv[2];
    uint8_t d[DUETPKG_SHA256_BYTES];
    DuetPkgSha256OneShot(s, StrLenLocal(s), d);
    puts_str("[duet-pkg] sha256=\"");
    PrintHex32(d);
    puts_str("\" input=\"");
    puts_str(s);
    println("\"");
    return 0;
}

static int CmdVerify(int argc, char** argv)
{
    if (argc != 4)
    {
        println("duet-pkg verify: USAGE: duet-pkg verify <path> <sha256-hex>");
        return 2;
    }
    const char* path = argv[2];
    const char* pin = argv[3];
    uint8_t* buf = NULL;
    size_t len = 0u;
    size_t alloc_cap = 0u;
    uint8_t got[DUETPKG_SHA256_BYTES];
    const int rc = LoadVerified(path, pin, &buf, &len, &alloc_cap, got);
    if (rc == 0)
    {
        (void)duet_vm_free(buf, (unsigned long)alloc_cap);
        puts_str("[duet-pkg] verify OK path=\"");
        puts_str(path);
        puts_str("\" sha256=");
        PrintHex32(got);
        println("");
        return 0;
    }
    if (rc == 1)
    {
        println("[duet-pkg] verify error: invalid 64-hex sha256 pin");
        return 2;
    }
    if (rc == 2)
    {
        puts_str("[duet-pkg] verify MISMATCH path=\"");
        puts_str(path);
        puts_str("\" got=");
        PrintHex32(got);
        println("");
        return 1;
    }
    if (rc == 4)
    {
        println("[duet-pkg] verify error: file exceeds 4 MiB limit");
        return 1;
    }
    if (rc == 5)
    {
        println("[duet-pkg] verify error: out of memory");
        return 1;
    }
    puts_str("[duet-pkg] verify error: cannot read path=\"");
    puts_str(path);
    println("\"");
    return 1;
}

static int CmdInstall(int argc, char** argv)
{
    if (argc != 5)
    {
        println("duet-pkg install: USAGE: duet-pkg install <src> <sha256-hex> <dest>");
        return 2;
    }
    const char* src = argv[2];
    const char* pin = argv[3];
    const char* dest = argv[4];
    uint8_t* buf = NULL;
    size_t len = 0u;
    size_t alloc_cap = 0u;
    uint8_t got[DUETPKG_SHA256_BYTES];
    const int rc = LoadVerified(src, pin, &buf, &len, &alloc_cap, got);
    if (rc != 0)
    {
        if (rc == 1)
        {
            println("[duet-pkg] install error: invalid 64-hex sha256 pin");
            return 2;
        }
        if (rc == 2)
        {
            puts_str("[duet-pkg] install MISMATCH src=\"");
            puts_str(src);
            puts_str("\" got=");
            PrintHex32(got);
            println("");
            return 1;
        }
        if (rc == 4)
        {
            println("[duet-pkg] install error: source exceeds 4 MiB limit");
            return 1;
        }
        puts_str("[duet-pkg] install error: cannot load src=\"");
        puts_str(src);
        println("\"");
        return 1;
    }

    const int wrc = WriteWholeFileAtomic(dest, buf, len);
    (void)duet_vm_free(buf, (unsigned long)alloc_cap);
    if (wrc != 0)
    {
        puts_str("[duet-pkg] install error: atomic write failed dest=\"");
        puts_str(dest);
        println("\"");
        return 1;
    }
    puts_str("[duet-pkg] installed dest=\"");
    puts_str(dest);
    puts_str("\" sha256=");
    PrintHex32(got);
    println("");
    return 0;
}

/* NIST FIPS 180-4 test vectors. */
static const struct
{
    const char* input;
    size_t input_len;
    uint8_t expected[DUETPKG_SHA256_BYTES];
} kSha256Vectors[] = {
    {
        /* "abc" */
        "abc",
        3u,
        {0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
         0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad},
    },
    {
        /* empty string */
        "",
        0u,
        {0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
         0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55},
    },
    {
        /* "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq" — 448 bits */
        "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
        56u,
        {0x24, 0x8d, 0x6a, 0x61, 0xd2, 0x06, 0x38, 0xb8, 0xe5, 0xc0, 0x26, 0x93, 0x0c, 0x3e, 0x60, 0x39,
         0xa3, 0x3c, 0xe4, 0x59, 0x64, 0xff, 0x21, 0x67, 0xf6, 0xec, 0xed, 0xd4, 0x19, 0xdb, 0x06, 0xc1},
    },
};

static int SelftestPinVerify(void)
{
    const char* abc_lo = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    const char* abc_hi = "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD";
    const char* abc_bad = "ca7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    const char* bad_hex = "zz7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    const char* short_pin = "ba7816bf";

    if (DuetPkgVerifyPinned("abc", 3u, abc_lo, NULL) != DUETPKG_VERIFY_OK)
        return 1;
    if (DuetPkgVerifyPinned("abc", 3u, abc_hi, NULL) != DUETPKG_VERIFY_OK)
        return 1;
    if (DuetPkgVerifyPinned("abc", 3u, abc_bad, NULL) != DUETPKG_VERIFY_HASH_MISMATCH)
        return 1;
    if (DuetPkgVerifyPinned("abc", 3u, bad_hex, NULL) != DUETPKG_VERIFY_BAD_PIN)
        return 1;
    if (DuetPkgVerifyPinned("abc", 3u, short_pin, NULL) != DUETPKG_VERIFY_BAD_PIN)
        return 1;
    return 0;
}

static int SelftestFileVerify(void)
{
    const char* fixture = DUETPKG_FIXTURE_PATH;
    const char* pin = DUETPKG_FIXTURE_PIN;
    const char* dst_ok = "/tmp/duet-pkg-selftest.toml";
    const char* dst_bad = "/tmp/duet-pkg-tamper.toml";

    char bad_pin[DUETPKG_SHA256_HEX_LEN + 1u];
    for (size_t i = 0u; i <= DUETPKG_SHA256_HEX_LEN; ++i)
        bad_pin[i] = pin[i];
    bad_pin[0] = (bad_pin[0] == '0') ? '1' : '0';

    /* 1. Verify embedded fixture against its configure-time SHA-256 pin. */
    uint8_t* buf = NULL;
    size_t len = 0u;
    size_t cap = 0u;
    uint8_t digest[DUETPKG_SHA256_BYTES];
    if (LoadVerified(fixture, pin, &buf, &len, &cap, digest) != 0 || len == 0u)
        return 1;
    (void)duet_vm_free(buf, (unsigned long)cap);

    /* 2. Tampered pin MUST be rejected before any write. */
    if (LoadVerified(fixture, bad_pin, &buf, &len, &cap, digest) != 2)
        return 1;

    /* 3. Atomic local install to /tmp + re-verify installed copy. */
    (void)duet_file_unlink(dst_ok);
    (void)duet_file_unlink(dst_bad);

    char sub_install[] = "install";
    char sub_verify[] = "verify";
    char prog[] = "duet-pkg";
    char src_arg[DUETPKG_PATH_BUF_CAP];
    char pin_arg[DUETPKG_SHA256_HEX_LEN + 1u];
    char dst_ok_arg[DUETPKG_PATH_BUF_CAP];
    char dst_bad_arg[DUETPKG_PATH_BUF_CAP];
    for (size_t i = 0u; i <= StrLenLocal(fixture); ++i)
        src_arg[i] = fixture[i];
    for (size_t i = 0u; i <= DUETPKG_SHA256_HEX_LEN; ++i)
        pin_arg[i] = pin[i];
    for (size_t i = 0u; i <= StrLenLocal(dst_ok); ++i)
        dst_ok_arg[i] = dst_ok[i];
    for (size_t i = 0u; i <= StrLenLocal(dst_bad); ++i)
        dst_bad_arg[i] = dst_bad[i];

    char* install_ok_argv[5] = {prog, sub_install, src_arg, pin_arg, dst_ok_arg};
    if (CmdInstall(5, install_ok_argv) != 0)
    {
        (void)duet_file_unlink(dst_ok);
        return 1;
    }

    char* verify_ok_argv[4] = {prog, sub_verify, dst_ok_arg, pin_arg};
    if (CmdVerify(4, verify_ok_argv) != 0)
    {
        (void)duet_file_unlink(dst_ok);
        return 1;
    }

    /* 4. Tampered install MUST fail and MUST NOT create destination file. */
    char* install_bad_argv[5] = {prog, sub_install, src_arg, bad_pin, dst_bad_arg};
    if (CmdInstall(5, install_bad_argv) == 0)
    {
        (void)duet_file_unlink(dst_ok);
        (void)duet_file_unlink(dst_bad);
        return 1;
    }
    const unsigned long leak_h = duet_file_open(dst_bad);
    if (leak_h != 0UL)
    {
        (void)duet_handle_close(leak_h);
        (void)duet_file_unlink(dst_ok);
        (void)duet_file_unlink(dst_bad);
        return 1;
    }

    if (duet_file_unlink(dst_ok) != 0)
        return 1;
    return 0;
}

static int CmdSelftest(void)
{
    println("[duet-pkg-selftest] starting");
    int failures = 0;
    const uint32_t n_vectors = (uint32_t)(sizeof(kSha256Vectors) / sizeof(kSha256Vectors[0]));
    for (uint32_t i = 0u; i < n_vectors; ++i)
    {
        uint8_t got[DUETPKG_SHA256_BYTES];
        DuetPkgSha256OneShot(kSha256Vectors[i].input, kSha256Vectors[i].input_len, got);
        if (!DuetPkgDigestEqual(got, kSha256Vectors[i].expected))
        {
            println("[duet-pkg-selftest] FAIL (sha256 vector mismatch)");
            ++failures;
        }
    }
    /* Streaming-update equivalence: hashing "abc" in one shot vs.
     * three single-byte updates must produce identical digests. */
    {
        uint8_t oneshot[DUETPKG_SHA256_BYTES];
        uint8_t streamed[DUETPKG_SHA256_BYTES];
        DuetPkgSha256OneShot("abc", 3u, oneshot);
        DuetPkgSha256Ctx c;
        DuetPkgSha256Init(&c);
        DuetPkgSha256Update(&c, "a", 1u);
        DuetPkgSha256Update(&c, "b", 1u);
        DuetPkgSha256Update(&c, "c", 1u);
        DuetPkgSha256Final(&c, streamed);
        if (!DuetPkgDigestEqual(oneshot, streamed))
        {
            println("[duet-pkg-selftest] FAIL (streaming-update parity)");
            ++failures;
        }
    }
    if (SelftestPinVerify() != 0)
    {
        println("[duet-pkg-selftest] FAIL (pin-verify)");
        ++failures;
    }
    if (SelftestFileVerify() != 0)
    {
        println("[duet-pkg-selftest] FAIL (file-verify-or-local-install)");
        ++failures;
    }
    if (failures == 0)
    {
        println("[duet-pkg-selftest] PASS (sha256 vectors + streaming parity + pin verify + tamper reject + file "
                "verify + local install)");
        return 0;
    }
    return 1;
}

/* ----------------------------------------------------------------
 * Entry point.
 * ---------------------------------------------------------------- */

// GAP: on-target duet-pkg handles SHA-256-pinned local verify/install only;
// remote HTTP/HTTPS fetch, Ed25519 signature verification, TOML manifest /
// dependency resolution, and installed-DB registry remain deferred to
// tools/pkg/ until userland Ed25519 and TLS/HTTP clients land.
#ifdef DUETPKG_HOST_TEST
static int duet_pkg_main(int argc, char** argv)
#else
int main(int argc, char** argv)
#endif
{
    /* No argv means a smoke-style "just spawn me and exit" boot
     * test. Run the selftest so the boot log carries a PASS line
     * — that's the live signal the on-target binary actually
     * functions, not just that the spawn worked. */
    if (argc < 2)
    {
        println("[duet-pkg] no subcommand — running selftest");
        return CmdSelftest();
    }
    const char* sub = argv[1];
    if (StrEqLocal(sub, "selftest"))
        return CmdSelftest();
    if (StrEqLocal(sub, "version") || StrEqLocal(sub, "--version") || StrEqLocal(sub, "-V"))
        return CmdVersion();
    if (StrEqLocal(sub, "help") || StrEqLocal(sub, "--help") || StrEqLocal(sub, "-h"))
        return CmdHelp();
    if (StrEqLocal(sub, "hash"))
        return CmdHash(argc, argv);
    if (StrEqLocal(sub, "verify"))
        return CmdVerify(argc, argv);
    if (StrEqLocal(sub, "install"))
        return CmdInstall(argc, argv);
    puts_str("[duet-pkg] unknown subcommand: ");
    println(sub);
    return CmdHelp();
}
