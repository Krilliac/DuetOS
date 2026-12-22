/*
 * DuetOS — on-target package manager (v0.3 pinned verify & local install).
 *
 * `duet-pkg` runs as a ring-3 native ELF from /bin/duet-pkg. The ring-3
 * shell starts it without write authority (hash, verify); `pkg install` in
 * the kernel shell, for an admin, starts it with console + fs read/write.
 * Files are streamed through one buffer, so the tool sets no size limit; the
 * file system does (wiki/tooling/Duet-Pkg.md, "Large files"):
 *
 *   subcommands:
 *     selftest                      — NIST SHA-256 KATs, streaming parity,
 *                                     pin verify/tamper reject, and live
 *                                     /bin/duet-pkg-fixture.toml verify +
 *                                     atomic local install to /tmp.
 *     hash <string>                 — print SHA-256 of an argv string.
 *     verify <path> <sha256-hex>    — read a local file and verify its
 *                                     SHA-256 against an exact 64-hex pin.
 *     install <src> <sha256> <dest> — copy <src> to <dest>.<task id>.part while
 *                                     hashing it, and rename that over
 *                                     <dest> only when the digest matches
 *                                     <sha256>. Any failure removes the
 *                                     .part file and leaves <dest> alone.
 *                                     Refused when <src> is that .part file.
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

#define DUETPKG_VERSION "0.3.0-pinned"
#define DUETPKG_IO_BUF_BYTES (64u * 1024u)
#define DUETPKG_PATH_BUF_CAP 256u
#define DUETPKG_PROGRESS_TICKS 500UL /* 5 s of duet_perf_counter() */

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

/* Build "<dest>.<task id>.part" into `out[0..DUETPKG_PATH_BUF_CAP)`. The
 * number is what getpid() returns here: the id of the calling task, not of
 * the process. It is unique among running tasks, so the leftover of a killed
 * install cannot make CREATE fail, and one install never deletes or publishes
 * another's half-written file.
 * GAP: a killed install's temp file stays on disk - remove it here once
 * libc wraps SYS_DIR_OPEN/SYS_DIR_NEXT. */
static int BuildTempPath(const char* dest_path, char* out)
{
    const size_t dest_len = StrLenLocal(dest_path);
    char digits[10];
    size_t n_digits = 0u;
    unsigned int task_id = (unsigned int)getpid();
    do
    {
        digits[n_digits++] = (char)('0' + (task_id % 10u));
        task_id /= 10u;
    } while (task_id != 0u);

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

/* Step `*path` to its next component and return the length, 0 at the end.
 * Repeated slashes and "." components are skipped, as the file systems do. */
static size_t NextComponent(const char** path)
{
    const char* p = *path;
    for (;;)
    {
        while (*p == '/')
            ++p;
        size_t len = 0u;
        while (p[len] != '\0' && p[len] != '/')
            ++len;
        if (len != 1u || p[0] != '.')
        {
            *path = p;
            return len;
        }
        ++p;
    }
}

static char AsciiUpper(char c)
{
    return (c >= 'a' && c <= 'z') ? (char)(c - 32) : c;
}

/* 1 when both paths can name the same file. FAT32 ignores ASCII case in names,
 * so it is ignored here for every file system.
 * GAP: a second way to the same file (another mount of the volume, a symbolic
 * link) is not seen - compare file identities once libc can ask for one. */
static int SamePath(const char* a, const char* b)
{
    for (;;)
    {
        const size_t len = NextComponent(&a);
        if (NextComponent(&b) != len)
            return 0;
        if (len == 0u)
            return 1;
        for (size_t i = 0u; i < len; ++i)
        {
            if (AsciiUpper(a[i]) != AsciiUpper(b[i]))
                return 0;
        }
        a += len;
        b += len;
    }
}

typedef enum PkgResult
{
    PKG_OK = 0,
    PKG_BAD_PIN = 1,      /* malformed pin: no file was opened */
    PKG_MISMATCH = 2,     /* digest differs from the pin */
    PKG_READ_ERROR = 3,   /* the source cannot be opened or read */
    PKG_NO_MEMORY = 4,    /* no I/O buffer */
    PKG_CREATE_ERROR = 5, /* the temp file cannot be created */
    PKG_WRITE_ERROR = 6,  /* the temp file cannot be written */
    PKG_RENAME_ERROR = 7, /* the finished copy cannot replace <dest> */
    PKG_SRC_IS_TEMP = 8   /* <src> has the temp file's name: nothing was touched */
} PkgResult;

static int WriteAll(unsigned long h, const uint8_t* data, size_t len)
{
    size_t off = 0u;
    while (off < len)
    {
        const long wrote = duet_handle_write(h, data + off, len - off);
        if (wrote <= 0L)
            return -1;
        off += (size_t)wrote;
    }
    return 0;
}

/* One line about a copy that takes long. `out_path` is the temp file, NULL
 * when nothing is written. */
static void PrintProgress(uint64_t bytes, const char* out_path)
{
    char digits[21];
    size_t at = sizeof(digits) - 1u;
    digits[at] = '\0';
    uint64_t mib = bytes >> 20;
    do
    {
        digits[--at] = (char)('0' + (mib % 10u));
        mib /= 10u;
    } while (mib != 0u);
    puts_str("[duet-pkg] ");
    puts_str(digits + at);
    if (out_path == NULL)
    {
        println(" MiB read");
        return;
    }
    puts_str(" MiB written to ");
    println(out_path);
}

/* Hash `path` and, when `out_h` is a handle, write to it (the file `out_path`)
 * exactly the bytes that were hashed: a source that changes meanwhile cannot
 * get unchecked bytes into the copy. `digest` is valid only on PKG_OK. */
static PkgResult HashAndCopy(const char* path, unsigned long out_h, const char* out_path,
                             uint8_t digest[DUETPKG_SHA256_BYTES])
{
    const unsigned long in_h = duet_file_open(path);
    if (in_h == 0UL)
        return PKG_READ_ERROR;
    uint8_t* buf = (uint8_t*)duet_vm_alloc_rw((unsigned long)DUETPKG_IO_BUF_BYTES);
    if (buf == NULL)
    {
        (void)duet_handle_close(in_h);
        return PKG_NO_MEMORY;
    }

    PkgResult result = PKG_OK;
    DuetPkgSha256Ctx sha;
    DuetPkgSha256Init(&sha);
    uint64_t done = 0u;
    unsigned long reported_at = duet_perf_counter();
    for (;;)
    {
        const long n = duet_handle_read(in_h, buf, DUETPKG_IO_BUF_BYTES);
        if (n < 0L)
        {
            result = PKG_READ_ERROR;
            break;
        }
        if (n == 0L)
            break;
        DuetPkgSha256Update(&sha, buf, (size_t)n);
        if (out_h != 0UL && WriteAll(out_h, buf, (size_t)n) != 0)
        {
            result = PKG_WRITE_ERROR;
            break;
        }
        done += (uint64_t)n;
        const unsigned long now = duet_perf_counter();
        if (now - reported_at >= DUETPKG_PROGRESS_TICKS)
        {
            PrintProgress(done, out_path);
            reported_at = now;
        }
    }
    (void)duet_vm_free(buf, (unsigned long)DUETPKG_IO_BUF_BYTES);
    (void)duet_handle_close(in_h);
    if (result == PKG_OK)
        DuetPkgSha256Final(&sha, digest);
    return result;
}

static PkgResult VerifyFile(const char* path, const char* pin_hex, uint8_t digest[DUETPKG_SHA256_BYTES])
{
    uint8_t pin[DUETPKG_SHA256_BYTES];
    if (!DuetPkgParseSha256Hex(pin_hex, pin))
        return PKG_BAD_PIN;
    const PkgResult rc = HashAndCopy(path, 0UL, NULL, digest);
    if (rc != PKG_OK)
        return rc;
    return DuetPkgDigestEqual(digest, pin) ? PKG_OK : PKG_MISMATCH;
}

/* Copy `src` to a temp file next to `dest`, and rename it over `dest` only
 * when the digest of the copied bytes matches the pin. Every failure removes
 * the temp file and leaves an existing `dest` untouched. */
static PkgResult InstallFile(const char* src, const char* pin_hex, const char* dest,
                             uint8_t digest[DUETPKG_SHA256_BYTES])
{
    uint8_t pin[DUETPKG_SHA256_BYTES];
    if (!DuetPkgParseSha256Hex(pin_hex, pin))
        return PKG_BAD_PIN;
    char tmp[DUETPKG_PATH_BUF_CAP];
    if (BuildTempPath(dest, tmp) != 0)
        return PKG_CREATE_ERROR;

    /* The unlink below would delete the only copy of the source. */
    if (SamePath(src, tmp))
        return PKG_SRC_IS_TEMP;

    /* Task ids restart after a reboot: a leftover under our own name is dead. */
    (void)duet_file_unlink(tmp);
    const unsigned long out_h = duet_file_create(tmp);
    if (out_h == 0UL)
        return PKG_CREATE_ERROR;
    /* Said before the copy: a tool that is killed cannot name what it leaves. */
    puts_str("[duet-pkg] writing ");
    println(tmp);

    PkgResult rc = HashAndCopy(src, out_h, tmp, digest);
    if (duet_handle_close(out_h) != 0 && rc == PKG_OK)
        rc = PKG_WRITE_ERROR;
    if (rc == PKG_OK && !DuetPkgDigestEqual(digest, pin))
        rc = PKG_MISMATCH;
    if (rc == PKG_OK && duet_file_rename(tmp, dest) != 0)
        rc = PKG_RENAME_ERROR;
    if (rc != PKG_OK)
        (void)duet_file_unlink(tmp);
    return rc;
}

/* Print why `verb` failed. Returns the exit code: 2 for a bad argument. */
static int ReportFailure(const char* verb, PkgResult rc, const char* path, const uint8_t got[DUETPKG_SHA256_BYTES])
{
    puts_str("[duet-pkg] ");
    puts_str(verb);
    if (rc == PKG_BAD_PIN)
    {
        println(" error: invalid 64-hex sha256 pin");
        return 2;
    }
    if (rc == PKG_MISMATCH)
    {
        puts_str(" MISMATCH path=\"");
        puts_str(path);
        puts_str("\" got=");
        PrintHex32(got);
        println("");
        return 1;
    }
    puts_str(rc == PKG_NO_MEMORY      ? " error: out of memory"
             : rc == PKG_CREATE_ERROR ? " error: cannot create the temporary file beside the destination"
             : rc == PKG_WRITE_ERROR  ? " error: cannot write the temporary file"
             : rc == PKG_RENAME_ERROR ? " error: cannot replace the destination"
             : rc == PKG_SRC_IS_TEMP  ? " error: the source has the name of the temporary file; rename it"
                                      : " error: cannot read the source");
    puts_str(" path=\"");
    puts_str(path);
    println("\"");
    return 1;
}

/* ----------------------------------------------------------------
 * Subcommands.
 * ---------------------------------------------------------------- */

static int CmdVersion(void)
{
    println("duet-pkg " DUETPKG_VERSION);
    println("DuetOS on-target package manager (v0.3 SHA-256-pinned verify + local install).");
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
    uint8_t got[DUETPKG_SHA256_BYTES];
    const PkgResult rc = VerifyFile(path, pin, got);
    if (rc != PKG_OK)
        return ReportFailure("verify", rc, path, got);
    puts_str("[duet-pkg] verify OK path=\"");
    puts_str(path);
    puts_str("\" sha256=");
    PrintHex32(got);
    println("");
    return 0;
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
    uint8_t got[DUETPKG_SHA256_BYTES];
    const PkgResult rc = InstallFile(src, pin, dest, got);
    if (rc != PKG_OK)
    {
        const int dest_failed = rc == PKG_CREATE_ERROR || rc == PKG_WRITE_ERROR || rc == PKG_RENAME_ERROR;
        return ReportFailure("install", rc, dest_failed ? dest : src, got);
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
    uint8_t digest[DUETPKG_SHA256_BYTES];
    if (VerifyFile(fixture, pin, digest) != PKG_OK)
        return 1;

    /* 2. A tampered pin MUST be rejected. */
    if (VerifyFile(fixture, bad_pin, digest) != PKG_MISMATCH)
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
