#include "security/privilege/audit.h"

#include "arch/x86_64/serial.h"
#include "crypto/wipe.h"
#include "fs/fat32.h"
#include "fs/system_reserved.h"
#include "mm/kheap.h"
#include "sync/adaptive_mutex.h"

namespace duetos::security::privilege
{
using duetos::i64;
using duetos::u32;
using duetos::u64;

// The Privilege Engine's own append-only audit trail on the boot volume.
// Deliberately at the volume root and deliberately OUTSIDE the fs scope:
// scope.cpp refuses the basename "audit.log" anywhere, so page JS can never
// reach this path through the broker. The engine writes it directly here.
namespace
{
constexpr const char* kAuditLogPath = "/AUDIT.LOG";
constexpr const char* kAuditLogRootName = "AUDIT.LOG";
constexpr const char* kAuditLogTmpPath = "/AUDIT.LOG.tmp";
// Bound the on-disk log so a long-running session can't grow it without
// limit on a small boot volume. When the existing log exceeds this, the
// oldest bytes are dropped (we keep the tail) before the new line is added.
constexpr u64 kAuditLogMaxBytes = 256u * 1024u;
constinit sync::AdaptiveMutex g_audit_file_lock{};
} // namespace

namespace
{
u32 PutRaw(char* out, u32 pos, u32 cap, const char* s)
{
    if (s == nullptr)
        return pos;
    for (; *s != '\0' && pos + 1 < cap; ++s)
        out[pos++] = *s;
    return pos;
}

// Append a JSON-escaped string value (escape '"' and '\\'; drop control bytes).
u32 PutEsc(char* out, u32 pos, u32 cap, const char* s)
{
    if (s == nullptr)
        return pos;
    for (; *s != '\0'; ++s)
    {
        const char c = *s;
        if (c == '"' || c == '\\')
        {
            if (pos + 2 >= cap)
                break;
            out[pos++] = '\\';
            out[pos++] = c;
        }
        else if (static_cast<unsigned char>(c) < 0x20)
        {
            // drop control bytes
        }
        else
        {
            if (pos + 1 >= cap)
                break;
            out[pos++] = c;
        }
    }
    return pos;
}

u32 PutU32(char* out, u32 pos, u32 cap, u32 v)
{
    char tmp[12];
    u32 n = 0;
    if (v == 0)
        tmp[n++] = '0';
    while (v != 0)
    {
        tmp[n++] = static_cast<char>('0' + (v % 10));
        v /= 10;
    }
    while (n != 0 && pos + 1 < cap)
        out[pos++] = tmp[--n];
    return pos;
}
} // namespace

u32 FormatAuditLine(const AuditEntry& e, char* out, u32 cap)
{
    if (out == nullptr || cap == 0)
        return 0;
    u32 p = 0;
    p = PutRaw(out, p, cap, "{\"ts\":\"");
    p = PutEsc(out, p, cap, e.iso8601);
    p = PutRaw(out, p, cap, "\",\"client\":\"");
    p = PutEsc(out, p, cap, e.client);
    p = PutRaw(out, p, cap, "\",\"origin\":\"");
    p = PutEsc(out, p, cap, e.origin);
    p = PutRaw(out, p, cap, "\",\"tab\":");
    p = PutU32(out, p, cap, e.tab);
    p = PutRaw(out, p, cap, ",\"cap\":\"");
    p = PutEsc(out, p, cap, e.cap);
    p = PutRaw(out, p, cap, "\",\"args\":\"");
    p = PutEsc(out, p, cap, e.argsSummary);
    p = PutRaw(out, p, cap, "\",\"ok\":");
    p = PutRaw(out, p, cap, e.ok ? "true" : "false");
    p = PutRaw(out, p, cap, "}");
    out[(p < cap) ? p : cap - 1] = '\0';
    return p;
}

namespace
{
// Append one already-formatted line (plus a trailing newline) to the engine's
// own AUDIT.LOG via a DIRECT fat32 call under fs::SystemFileWriteScope -- NOT
// through the broker. When the existing log is non-empty and still fits within
// kAuditLogMaxBytes, use Fat32AppendInRoot to avoid a 256 KiB rewrite per line.
// When creating the log or trimming on rollover, preserve the existing file via
// Fat32ReplaceAtPathPreservingOld and abort without touching /AUDIT.LOG if the
// tail read fails or comes up short.
void AuditLogFileAppend(const char* line, u32 lineLen)
{
    namespace fat = fs::fat32;
    const fat::Volume* v = fat::Fat32Volume(0);
    if (v == nullptr || line == nullptr || lineLen == 0)
        return; // early boot: volume not mounted yet -- serial mirror suffices.

    struct AuditFileLockGuard
    {
        AuditFileLockGuard() { sync::AdaptiveMutexLock(g_audit_file_lock); }
        ~AuditFileLockGuard() { sync::AdaptiveMutexUnlock(g_audit_file_lock); }
        AuditFileLockGuard(const AuditFileLockGuard&) = delete;
        AuditFileLockGuard& operator=(const AuditFileLockGuard&) = delete;
    };
    AuditFileLockGuard lock_guard;
    fs::SystemFileWriteScope write_scope(v);

    fat::DirEntry e{};
    bool exists = fat::Fat32LookupPath(v, kAuditLogPath, &e) && (e.attributes & 0x10) == 0;
    fat::DirEntry tmp_e{};
    const bool tmp_exists = fat::Fat32LookupPath(v, kAuditLogTmpPath, &tmp_e) && (tmp_e.attributes & 0x10) == 0;
    if (!exists && tmp_exists)
    {
        // Recover a prior crash-interrupted replace before appending.
        if (fat::Fat32RenameAtPath(v, kAuditLogTmpPath, kAuditLogPath))
            exists = fat::Fat32LookupPath(v, kAuditLogPath, &e) && (e.attributes & 0x10) == 0;
    }
    else if (exists && tmp_exists)
    {
        // Final file is intact; drop leftover staging file from a prior write.
        (void)fat::Fat32DeleteAtPath(v, kAuditLogTmpPath);
    }

    // Fast path: append directly in place when the file already has clusters
    // and the new line fits within the bounded log cap.
    const u64 append_len = static_cast<u64>(lineLen) + 1u;
    if (exists && e.size_bytes > 0 && append_len <= 512u && append_len <= kAuditLogMaxBytes &&
        static_cast<u64>(e.size_bytes) <= kAuditLogMaxBytes - append_len)
    {
        char line_nl[512];
        crypto::ScopeWipe wipe_line_nl{line_nl, sizeof(line_nl)};
        for (u32 i = 0; i < lineLen; ++i)
            line_nl[i] = line[i];
        line_nl[lineLen] = '\n';
        const i64 appended = fat::Fat32AppendInRoot(v, kAuditLogRootName, line_nl, append_len);
        if (appended != static_cast<i64>(append_len))
            arch::SerialWrite("[priv/audit] append AUDIT.LOG failed; preserving existing log\n");
        return;
    }

    // Slow path: initial creation, zero-size file, or rollover trim.
    // Buffer holds (kept tail of existing log) + new line + '\n'. Bounded.
    char* buf = static_cast<char*>(mm::KMalloc(kAuditLogMaxBytes));
    if (buf == nullptr)
        return;

    u64 used = 0;
    if (exists && e.size_bytes > 0)
    {
        // Reserve room for the new line + newline; keep the TAIL of the old log
        // so the total stays within kAuditLogMaxBytes.
        const u64 keepCap = (append_len < kAuditLogMaxBytes) ? (kAuditLogMaxBytes - append_len) : 0;
        const u64 oldSize = e.size_bytes;
        const u64 toRead = (oldSize < keepCap) ? oldSize : keepCap;
        if (toRead > 0)
        {
            const u64 skip = oldSize - toRead; // drop oldest bytes on overflow
            const i64 n = fat::Fat32ReadAt(v, &e, skip, buf, toRead);
            if (n < 0 || static_cast<u64>(n) != toRead)
            {
                arch::SerialWrite("[priv/audit] read AUDIT.LOG failed or short; preserving existing log\n");
                crypto::VolatileZero(buf, kAuditLogMaxBytes);
                mm::KFree(buf);
                return;
            }
            used = static_cast<u64>(n);
        }
    }

    for (u32 i = 0; i < lineLen && used + 1 < kAuditLogMaxBytes; ++i)
        buf[used++] = line[i];
    if (used < kAuditLogMaxBytes)
        buf[used++] = '\n';

    const fat::Fat32ReplaceStatus st =
        fat::Fat32ReplaceAtPathPreservingOld(v, kAuditLogPath, kAuditLogTmpPath, buf, used);
    if (st != fat::Fat32ReplaceStatus::Committed && st != fat::Fat32ReplaceStatus::CommittedStagingRetained)
        arch::SerialWrite("[priv/audit] replace AUDIT.LOG failed\n");
    crypto::VolatileZero(buf, kAuditLogMaxBytes);
    mm::KFree(buf);
}
} // namespace

void AuditAppend(const AuditEntry& e)
{
    char line[512];
    crypto::ScopeWipe wipe_line{line, sizeof(line)};
    const u32 lineLen = FormatAuditLine(e, line, sizeof(line));
    // Serial mirror FIRST — a security audit must ALWAYS be visible (the same
    // justification the structural sentinels carry), and it must survive even
    // if the file sink below fails or the volume isn't mounted.
    arch::SerialWrite("[priv/audit] ");
    arch::SerialWrite(line);
    arch::SerialWrite("\n");
    // Then the durable file sink. Directly to AUDIT.LOG (excluded from the fs
    // scope, so unreachable by page JS). No-ops gracefully if the volume is
    // absent; a failed append never crashes and never blocks the mirror above.
    AuditLogFileAppend(line, lineLen);
}

} // namespace duetos::security::privilege
