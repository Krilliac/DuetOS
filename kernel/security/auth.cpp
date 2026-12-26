#include "security/auth.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "debug/probes.h"
#if !defined(DUETOS_HOST_TEST)
#include "fs/ramfs.h"
#include "fs/tmpfs.h"
#include "fs/vfs.h"
#include "sched/sched.h"
#include "sync/adaptive_mutex.h"
#else
#include <mutex>
#endif
#include "log/klog.h"
#include "mm/kheap.h"
#include "proc/desktop_turn.h"
#include "proc/path_grants.h"
#include "security/event_ring.h"
#include "security/password_hash.h"
#include "security/rbac.h"
#include "security/auth_store_read.h"
#include "security/persistence.h"
#include "security/seal_key.h"
#include "sync/lockdep.h"
#include "sync/spinlock.h"
#include "time/timekeeper.h"
#include "util/build_config.h"
#include "util/random.h"
#include "util/string.h"

namespace duetos::core
{

namespace
{

struct Account
{
    bool in_use;
    bool has_password;
    AuthRole role;
    duetos::security::PasswordHashRecordV2 record;
    char name[kAuthNameMax];

    // Audit + lockout metadata. All zero-initialised when the slot
    // is allocated; updated on the relevant verify / login paths.
    u64 created_ns;
    u64 last_login_ns;
    u64 last_attempt_ns;
    u64 locked_until_ns;
    u32 failed_attempts;
    u32 total_logins;
    u32 password_gen;
    // In-RAM identity (AuthAccountIdentity), never sealed: a fresh value from
    // g_next_account_id each time a slot becomes an account (seed, create,
    // snapshot import), so a recreated name never shares it. password_gen is
    // not an identity: every password change and hash upgrade moves it.
    u64 account_id;
    u8 flags; // kAccountFlag*; sealed into the snapshot record
};

// Account flags (sealed in AccountSnapshotRecord byte +34).
// MustChange: the account holds a one-time password. It verifies only
//   through AuthVerifyOneTimePassword / AuthChangePassword; AuthVerify
//   and AuthLogin refuse it. Cleared by any password change.
// WeakSecret: that one-time password was drawn without hardware entropy.
constexpr u8 kAccountFlagMustChange = 0x01u;
constexpr u8 kAccountFlagWeakSecret = 0x02u;
constexpr u8 kAccountFlagsKnown = kAccountFlagMustChange | kAccountFlagWeakSecret;

// All accesses to `g_accounts`, `g_session`, `g_decoy_record`, `g_initialized`,
// `g_persist_suspended`, `g_persist_blocked`, `g_custom_backend`, `g_has_custom_backend`,
// `g_sealed_mode`, `g_sealed_store`, `g_restored_public_key`, and
// `g_fallback_sealed_*` are serialized by `g_auth_lock`.
//
// LOCKING CONTRACT: NEVER log (`KLOG_*`, `SerialWrite`), NEVER call
// `KMalloc`/`KFree`, NEVER invoke `Panic`/`KASSERT`, NEVER publish events,
// and NEVER perform Argon2id/PBKDF2/AEAD crypto or VFS/backend I/O while
// holding `g_auth_lock`.
constinit duetos::sync::SpinLock g_auth_lock = {
    .next_ticket = 0, .now_serving = 0, .owner_cpu = 0xFFFFFFFFu, .class_id = duetos::sync::kLockClassUnclassified};

constinit Account g_accounts[kAuthMaxAccounts] = {};

// Names an AuthAddUser has claimed but not yet inserted: it purges the name's
// RBAC rows between the claim and the insert, outside g_auth_lock. A reserved
// name is not an account: no lookup, login, export or save sees it, so nothing
// can use or persist it before its stale rows are gone. It does refuse a second
// create of the same name, and it holds a table slot (active accounts plus
// reservations never exceed kAuthMaxAccounts). The owning AuthAddUser always
// releases its entry before returning. Guarded by g_auth_lock.
constinit char g_reserved_names[kAuthMaxAccounts][kAuthNameMax] = {};
constinit u32 g_reserved_count = 0;

struct Session
{
    bool active;
    AuthRole role;
    char name[kAuthNameMax];
    AuthChannel channel; // console the session was opened from (zeroed = Local)
};

constinit Session g_session = {};

// Session generation (AuthSessionSnapshot::generation): bumped under
// g_auth_lock by every write to g_session, so a snapshot names one session in
// one state. Kept outside Session because the session writes SecureZero it.
constinit u64 g_session_generation = 0;

// Session-change hook (AuthSetSessionChangeHook) and its pending mark. Both
// guarded by g_auth_lock; the hook itself always runs outside it.
constinit AuthSessionChangeHook g_session_change_hook = nullptr;
constinit bool g_session_change_pending = false;

// Desktop-end hook (AuthSetDesktopEndHook) and its pending mark, as above.
constinit AuthDesktopEndHook g_desktop_end_hook = nullptr;
constinit bool g_desktop_end_pending = false;

// The account that last opened a session at the local console; empty until one
// did. It outlives the session. Guarded by g_auth_lock.
constinit char g_last_local_name[kAuthNameMax] = {};

// AuthLineMayPower inputs besides the session. Both guarded by g_auth_lock.
constinit bool g_autologin_desktop = false;
constinit bool g_power_admin_only = false;

// Caller holds g_auth_lock and has just written g_session. The caller's public
// entry point must call NotifySessionChange() after dropping g_auth_lock.
void SessionChangedLocked()
{
    ++g_session_generation;
    g_session_change_pending = true;
    g_autologin_desktop = false;
}

// Caller holds g_auth_lock. The desktop goes from the account that had it to
// nobody or to another one: the programs of turn `turn` are to be ended
// (proc/desktop_turn.h). No-op when that turn is over already. As above, the
// caller's public entry point then calls NotifySessionChange().
void DesktopTurnOverLocked(u64 turn)
{
    if (DesktopTurnEnd(turn))
    {
        g_desktop_end_pending = true;
    }
}

// Deliver a pending session change and a pending end of a turn at the desktop.
// Call with g_auth_lock NOT held, after every scope that may have run
// SessionChangedLocked / EndSessionLocked / DesktopTurnOverLocked.
void NotifySessionChange()
{
    AuthSessionChangeHook hook = nullptr;
    AuthDesktopEndHook desktop_hook = nullptr;
    u64 generation = 0;
    {
        duetos::sync::SpinLockGuard guard(g_auth_lock);
        if (g_session_change_pending)
        {
            g_session_change_pending = false;
            hook = g_session_change_hook;
            generation = g_session_generation;
        }
        if (g_desktop_end_pending)
        {
            g_desktop_end_pending = false;
            desktop_hook = g_desktop_end_hook;
        }
    }
    if (hook != nullptr)
    {
        hook(generation);
    }
    if (desktop_hook != nullptr)
    {
        desktop_hook();
    }
}

// Per-task input channels (AuthTaskChannelBind): drsh session tasks bind
// Remote around each shell line. Protected by g_auth_lock.
// Kernel build: a binding is also registered on the bound task's
// abandonable-ownership ledger (sched.h), so a task killed mid-line has its
// slot released by the reaper instead of leaking it (16 slots; a full table
// refuses serial / remote lines). `abandon` is the first member, so the
// standard-layout struct and its node are pointer-interconvertible.
struct TaskChannel
{
#if !defined(DUETOS_HOST_TEST)
    duetos::sched::AbandonableOwnershipNode abandon; // on the bound task's ledger while used
#endif
    bool used;
    u64 task_id;
    AuthChannel channel;
};
constexpr u32 kMaxTaskChannels = 16;
constinit TaskChannel g_task_channels[kMaxTaskChannels] = {};

bool g_initialized = false;
bool g_persist_suspended = false;
// Set by AuthInit when a sealed store exists but cannot be read (wrong key,
// tampered, unknown format or flag bits, newer version). The store is kept
// untouched and nothing is saved this boot (AuthSavePersisted refuses), so a
// flipped byte or a downgrade never turns into a factory reset. Cleared by
// the next AuthInit or by an admin through AuthReplaceUnreadableStore.
// Guarded by g_auth_lock.
bool g_persist_blocked = false;
u32 g_next_password_gen = 1u;
// Next Account::account_id. 64-bit and never reset (not even by AuthInit), so
// it does not wrap and an id is never reused within a boot. Guarded by
// g_auth_lock.
u64 g_next_account_id = 1u;

// Serializes snapshot-capture + Argon2id/AEAD sealing + storage I/O strictly
// OUTSIDE g_auth_lock so older snapshots can never overwrite newer ones and
// concurrent RamVol temp-write/rename operations never interleave.
// Lock ordering: g_auth_persist_mutex -> g_auth_lock (never reversed).
#if !defined(DUETOS_HOST_TEST)
duetos::sync::AdaptiveMutex g_auth_persist_mutex = {};

struct AuthPersistMutexGuard
{
    AuthPersistMutexGuard() { duetos::sync::AdaptiveMutexLock(g_auth_persist_mutex); }
    ~AuthPersistMutexGuard() { duetos::sync::AdaptiveMutexUnlock(g_auth_persist_mutex); }

    AuthPersistMutexGuard(const AuthPersistMutexGuard&) = delete;
    AuthPersistMutexGuard& operator=(const AuthPersistMutexGuard&) = delete;
};
#else
std::mutex g_auth_persist_mutex;

struct AuthPersistMutexGuard
{
    AuthPersistMutexGuard() { g_auth_persist_mutex.lock(); }
    ~AuthPersistMutexGuard() { g_auth_persist_mutex.unlock(); }

    AuthPersistMutexGuard(const AuthPersistMutexGuard&) = delete;
    AuthPersistMutexGuard& operator=(const AuthPersistMutexGuard&) = delete;
};
#endif

u32 NextPasswordGenLocked()
{
    const u32 gen = g_next_password_gen;
    ++g_next_password_gen;
    if (g_next_password_gen == 0u)
    {
        g_next_password_gen = 1u;
    }
    return gen;
}

u64 NextAccountIdLocked()
{
    return g_next_account_id++;
}

constexpr u32 kAuthPersistedEnvelopeCap = 4096;
// Legacy PUBLIC seal key. Never used to write: a store sealed under it is forgeable by anyone who reads this
// source. It is still tried on the first load of a boot, only to adopt a store written before the per-boot
// key existed (the adopted table is then flagged forgeable: g_restored_public_key).
constexpr const char* kAuthDefaultBootSealKey = "duetos-auth-boot-seal-v1";

// Per-boot CSPRNG key for the RAM-only store when no custom backend supplies a key (the durable store is the
// sealed S4 store, whose key is K_auth). Hex text because the seal path takes a password string. Guarded by
// g_auth_lock.
constexpr u32 kAuthBootKeyRawBytes = 32;
constexpr u32 kAuthBootKeyHexChars = kAuthBootKeyRawBytes * 2;
char g_boot_seal_key[kAuthBootKeyHexChars + 1] = {};
bool g_boot_seal_key_ready = false;

AuthPersistenceBackend g_custom_backend{};
bool g_has_custom_backend = false;

// Durable sealed store (AuthAttachSealedStore). Attached: the only save /
// load target. Unavailable: a sealed store exists but is locked this boot,
// so nothing is saved anywhere. g_restored_public_key: the live table was
// adopted from the public-key store (forgeable), so a migration flags its
// admins must-change. All three guarded by g_auth_lock.
enum class SealedMode : u8
{
    None,
    Attached,
    Unavailable,
};
SealedMode g_sealed_mode = SealedMode::None;
AuthSealedStore g_sealed_store{};
// An attached AUTH.DUE exists but was not adopted this boot (AuthSealedAttach::
// Blocked: unreadable, rolled back, counter or I/O error), so durable accounts
// exist that the RAM table does not hold. Not set for MigrationFailed (no store
// yet). Cleared when an admin replaces the store. Guarded by g_auth_lock.
bool g_sealed_store_unusable = false;
bool g_restored_public_key = false;
// The latest AuthSavePersisted failed (cleared by the next success), and how many have failed this boot. A
// mutation's own caller cannot undo the RAM change, so the failure is recorded here and surfaced
// (AuthLastSaveFailed) instead of being discarded. Guarded by g_auth_lock.
// Hook run by AuthDeleteUser after it ends the deleted user's own session (AuthSetSessionWipeHook).
AuthSessionWipeHook g_session_wipe_hook = nullptr;
bool g_last_save_failed = false;
u32 g_save_failure_count = 0;

// In-kernel sealed snapshot fallback store (used when RamVol is unavailable
// or in host tests without a custom backend).
u8 g_fallback_sealed_blob[kAuthPersistedEnvelopeCap] = {};
u32 g_fallback_sealed_len = 0;

// A "decoy" V2 record kept for constant-time verifies against inputs that
// have no real account behind them (unknown user, locked account,
// password-less account). PasswordHashVerifyV2 always runs the full KDF
// chain then a constant-time compare, and the result is discarded; what
// matters is the cost.
//
// AuthInit fills it with PasswordHashCreateDecoyV2: Argon2id with exactly
// the cost parameters PasswordHashCreateV2 stamps on a new account, so an
// unknown or locked name answers in the time a wrong password against a
// real account does. A PBKDF2 decoy would answer ~100x slower and become a
// username / lockout timing oracle. Zero until AuthInit runs (fails the
// version check immediately; no account exists then, and g_initialized
// refuses calls). Re-drawn on every AuthInit. Guarded by g_auth_lock.
//
// GAP: an account whose stored record has a non-default cost (legacy PBKDF2,
// a PBKDF2 record from PasswordHashCreateV2's heap-pressure fallback -- both
// re-hashed only on the next successful login -- or Argon2id params sealed
// under an older profile) verifies at a different cost than the decoy.
// Revisit with a cost-equalising pad once the kheap allows a single larger
// Argon2id profile.
constinit duetos::security::PasswordHashRecordV2 g_decoy_record = {};

void SecureZero(void* ptr, usize len)
{
    if (ptr == nullptr || len == 0u)
    {
        return;
    }
    volatile u8* p = static_cast<volatile u8*>(ptr);
    for (usize i = 0u; i < len; ++i)
    {
        p[i] = 0u;
    }
}

struct ScopedZeroFree
{
    void* ptr = nullptr;
    usize bytes = 0u;

    ScopedZeroFree(void* p, usize b) : ptr(p), bytes(b) {}

    ~ScopedZeroFree()
    {
        if (ptr != nullptr)
        {
            SecureZero(ptr, bytes);
            duetos::mm::KFree(ptr);
        }
    }

    ScopedZeroFree(const ScopedZeroFree&) = delete;
    ScopedZeroFree& operator=(const ScopedZeroFree&) = delete;
};

// Zeroes a stack buffer on every exit path (no free).
struct ScopedStackZero
{
    void* ptr;
    usize bytes;

    ScopedStackZero(void* p, usize b) : ptr(p), bytes(b) {}
    ~ScopedStackZero() { SecureZero(ptr, bytes); }

    ScopedStackZero(const ScopedStackZero&) = delete;
    ScopedStackZero& operator=(const ScopedStackZero&) = delete;
};

void StrCopy(char* dst, const char* src, u32 cap)
{
    if (dst == nullptr || cap == 0)
    {
        return;
    }
    u32 i = 0;
    for (; i + 1 < cap && src != nullptr && src[i] != '\0'; ++i)
    {
        dst[i] = src[i];
    }
    dst[i] = '\0';
}

// Caller holds g_auth_lock. Ends the open session, if any: the slot is
// zeroed and the generation moves. Returns whether a session was open. The
// caller logs "session end" after dropping the lock (no logging under it).
bool EndSessionLocked()
{
    if (!g_session.active)
    {
        return false;
    }
    SecureZero(&g_session, sizeof(Session));
    g_session.role = AuthRole::Guest;
    SessionChangedLocked();
    return true;
}

// Caller holds g_auth_lock and has just opened a Local session for `name`.
// Programs of another account are to be ended (proc/desktop_turn.h); until they
// are gone they cannot use that account's data folders (proc/path_grants.h).
// Both moved before the lock is dropped, so a launcher that reads them and then
// the name never gives the account before a current grant or a current turn.
void LocalAccountOpenedLocked(const char* name)
{
    if (name[0] == '\0' || StrEqual(g_last_local_name, name))
    {
        return;
    }
    StrCopy(g_last_local_name, name, kAuthNameMax);
    PathGrantEpochAdvance();
    DesktopTurnOverLocked(DesktopTurnNow());
}

u32 BoundedStrLenU32(const char* s)
{
    const usize len = StrLen(s);
    constexpr usize kMaxU32 = static_cast<usize>(~u32{0});
    return len > kMaxU32 ? ~u32{0} : static_cast<u32>(len);
}

// Validate a username / password: printable ASCII, no spaces,
// length within cap. Returns false on any violation.
bool IsValidAuthString(const char* s, u32 cap, bool allow_empty)
{
    if (s == nullptr)
    {
        return false;
    }
    const usize raw_len = StrLen(s);
    if (raw_len == 0)
    {
        return allow_empty;
    }
    if (raw_len >= static_cast<usize>(cap))
    {
        return false;
    }
    const u32 n = static_cast<u32>(raw_len);
    for (u32 i = 0; i < n; ++i)
    {
        const char c = s[i];
        if (c <= 0x20 || c >= 0x7F)
        {
            return false;
        }
    }
    return true;
}

u64 NowNs()
{
    return duetos::time::MonotonicNs();
}

// Set the (possibly empty) password on an account slot. Empty
// password => has_password = false and the record is zeroed; the
// account can be logged into by supplying an empty password.
// Non-empty password => a fresh Argon2id record is derived (V2
// default; see password_hash.cpp's PasswordHashCreateV2). PBKDF2
// fallback fires only when Argon2id can't run (KMalloc exhaustion
// under heavy heap pressure).
//
// Must be called OUTSIDE g_auth_lock (PasswordHashCreateV2 allocates
// Argon2id scratch via KMalloc).
void SetAccountPassword(Account* a, const char* password)
{
    const u32 pw_len = BoundedStrLenU32(password);
    if (pw_len == 0)
    {
        a->has_password = false;
        a->record = duetos::security::PasswordHashRecordV2{};
        return;
    }
    duetos::security::PasswordHashCreateV2(password, pw_len, &a->record);
    a->has_password = true;
}

// Verify a supplied password against an account snapshot in
// constant-ish time. Always performs a full KDF derivation
// (against the account record if one exists, against the decoy
// otherwise) so "wrong password" and "no password set, caller
// supplied a non-empty password" take the same wall-clock.
//
// Must be called OUTSIDE g_auth_lock.
bool VerifyPasswordOnAccount(const Account* a, const char* password,
                             const duetos::security::PasswordHashRecordV2& decoy)
{
    const char* pw = password != nullptr ? password : "";
    const u32 pw_len = BoundedStrLenU32(pw);
    const bool kdf_match = duetos::security::PasswordHashVerifyV2(pw, pw_len, a->has_password ? a->record : decoy);
    if (a->has_password)
    {
        return kdf_match;
    }
    // The KDF result is intentionally discarded for no-password
    // accounts — only an empty supplied password authenticates.
    (void)kdf_match;
    return pw_len == 0;
}

Account* FindAccountLocked(const char* username)
{
    if (username == nullptr)
    {
        return nullptr;
    }
    for (u32 i = 0; i < kAuthMaxAccounts; ++i)
    {
        if (g_accounts[i].in_use && StrEqual(g_accounts[i].name, username))
        {
            return &g_accounts[i];
        }
    }
    return nullptr;
}

// ---------------------------------------------------------------
// First-boot admin provisioning (deep-pass A-S3).
//
// There is no well-known default credential. `admin` is seeded with a
// random one-time password written to the local console and shown on
// the local login screen; `guest` is seeded disabled (a record no password
// matches). Boot self-test builds seed `admin` with
// kAuthBootSelfTestPassword for the in-kernel self-tests and rotate it
// to a one-time password when AuthEndBootSelfTestWindow runs.
//
// g_first_boot_pw / g_first_boot_pw_active / g_first_boot_admin_gen and
// g_selftest_window_* / g_selftest_rotating are guarded by g_auth_lock.
//
// The must-change state lives in the account record (kAccountFlagMustChange,
// sealed with the store). g_first_boot_pw is only the plaintext for the local
// login screen, valid while admin is flagged and password_gen still equals
// g_first_boot_admin_gen. A store restored with a flagged admin gets a fresh
// one-time password on AuthInit: the old one (only ever on an earlier boot's
// COM1) is dead.
// ---------------------------------------------------------------
constexpr u32 kFirstBootPasswordChars = 16;
// 32 symbols (5 bits each, no 'l'/'1'/'0'/'8' look-alikes): 16 chars = 80 bits.
constexpr char kFirstBootAlphabet[] = "abcdefghijkmnopqrstuvwxyz2345679";
static_assert(sizeof(kFirstBootAlphabet) - 1u == 32u, "alphabet must be 32 symbols (5-bit mask)");

constinit char g_first_boot_pw[kFirstBootPasswordChars + 1] = {};
constinit bool g_first_boot_pw_active = false;
constinit u32 g_first_boot_admin_gen = 0u;
constinit bool g_selftest_window_open = false;
constinit bool g_selftest_window_closed = false;
constinit bool g_selftest_rotating = false;

// Make `a` a disabled account: it holds a record no password derives to (the
// decoy's shape: random salt and tag, the same algorithm and cost as a real
// record). A refused login costs the same as any other, and creating it runs
// no KDF. It also does not depend on the RNG's quality: a predicted tag
// still cannot be turned into a password, while a predicted random password
// could simply be typed. Call OUTSIDE g_auth_lock.
void SetDisabledAccountRecord(Account* a)
{
    duetos::security::PasswordHashCreateDecoyV2(&a->record);
    a->has_password = true;
}

// Fill `out[0..n)` with random alphabet symbols and NUL-terminate at out[n].
// Returns true when the pool is seeded from hardware (core::RandomIsSeeded:
// >= 32 credited RDSEED/RDRAND/TPM/virtio-rng bytes), the same predicate
// the persistence seal gate uses. Keyed on the DRBG, not the CPU tier: a
// CPU RNG that answers the probe but fails while seeding leaves only a
// TSC seed, which a local attacker can partly model, so the caller marks
// the credential weak. AuthInit runs before TPM / virtio-rng bring-up, so
// the only other source to wait for is the TSC-jitter collector, which the
// boot runs first (BootBringupDesktop); if that fails too we still draw the
// password and the forced change at first login replaces it.
bool RandomPasswordInto(char* out, u32 n)
{
    const bool hardware = duetos::core::RandomIsSeeded();
    u8 raw[kFirstBootPasswordChars];
    if (n > kFirstBootPasswordChars)
    {
        n = kFirstBootPasswordChars;
    }
    duetos::core::RandomFillBytes(raw, n);
    for (u32 i = 0; i < n; ++i)
    {
        out[i] = kFirstBootAlphabet[raw[i] & 31u];
    }
    out[n] = '\0';
    SecureZero(raw, sizeof(raw));
    return hardware;
}

// Write the one-time password to COM1 only. Deliberately NOT klog (klog
// is persisted and replayed into crash dumps) and NOT the framebuffer
// console (its grid and mux history are rendered later by the Terminal
// app for whoever sits at the desktop). The local login screen renders it
// from g_first_boot_pw until the forced change retires it. Must be called
// OUTSIDE g_auth_lock.
void AnnounceFirstBootPassword(const char* pw, bool weak)
{
    {
        duetos::arch::SerialLineGuard line;
        duetos::arch::SerialWrite("[auth] first-boot admin one-time password: ");
        duetos::arch::SerialWrite(pw);
        duetos::arch::SerialWrite("\n[auth] log in as admin with it; the login gate then requires a new password\n");
    }
    if (weak)
    {
        KLOG_WARN("auth", "first-boot admin password drawn WITHOUT hardware entropy (entropy pool not seeded): "
                          "treat it as weak and change it at first login");
    }
}

// True while admin holds a one-time password (flagged). Also wipes the
// displayable plaintext once it no longer matches admin's record. Caller
// holds g_auth_lock.
bool FirstBootPasswordInForceLocked()
{
    const Account* a = FindAccountLocked("admin");
    const bool must_change = a != nullptr && a->has_password && (a->flags & kAccountFlagMustChange) != 0;
    if (g_first_boot_pw_active && (!must_change || a->password_gen != g_first_boot_admin_gen))
    {
        SecureZero(g_first_boot_pw, sizeof(g_first_boot_pw));
        g_first_boot_pw_active = false;
    }
    return must_change;
}

bool AccountMustChangeLocked(const char* username)
{
    const Account* a = FindAccountLocked(username);
    return a != nullptr && a->has_password && (a->flags & kAccountFlagMustChange) != 0;
}

// Install `pw` (already hashed into `fresh`) as admin's one-time password.
// Caller holds g_auth_lock. Returns false if admin is missing.
bool InstallFirstBootPasswordLocked(const Account& fresh, const char* pw, bool weak)
{
    Account* a = FindAccountLocked("admin");
    if (a == nullptr || !fresh.has_password)
    {
        return false;
    }
    a->record = fresh.record;
    a->has_password = true;
    a->password_gen = NextPasswordGenLocked();
    a->failed_attempts = 0;
    a->locked_until_ns = 0;
    a->flags = static_cast<u8>(kAccountFlagMustChange | (weak ? kAccountFlagWeakSecret : 0u));
    for (u32 i = 0; i <= kFirstBootPasswordChars; ++i)
    {
        g_first_boot_pw[i] = pw[i];
    }
    g_first_boot_pw_active = true;
    g_first_boot_admin_gen = a->password_gen;
    return true;
}

// If `admin` still holds the boot self-test credential, or a one-time
// password from an earlier boot (flagged must-change; its plaintext is not
// known to this boot), replace it with a fresh one-time password. Runs up
// to two KDFs, so OUTSIDE g_auth_lock. The replacement installs only if the
// admin record did not change while the KDFs ran (password_gen unchanged).
void RotateAdminIfSelfTestCredential()
{
    Account snap{};
    bool found = false;
    duetos::security::PasswordHashRecordV2 decoy_copy{};
    {
        duetos::sync::SpinLockGuard guard(g_auth_lock);
        decoy_copy = g_decoy_record;
        const Account* a = FindAccountLocked("admin");
        if (a != nullptr && a->has_password)
        {
            snap = *a;
            found = true;
        }
    }
    if (!found)
    {
        return;
    }
    const bool stale_one_time = (snap.flags & kAccountFlagMustChange) != 0;
    const bool well_known = stale_one_time || VerifyPasswordOnAccount(&snap, kAuthBootSelfTestPassword, decoy_copy);
    const u32 snap_gen = snap.password_gen;
    SecureZero(&snap, sizeof(Account));
    if (!well_known)
    {
        return;
    }
    if (stale_one_time)
    {
        KLOG_WARN("auth", "restored admin still held an unchanged one-time password: issuing a fresh one");
    }

    char pw[kFirstBootPasswordChars + 1];
    const bool hardware = RandomPasswordInto(pw, kFirstBootPasswordChars);
    Account fresh{};
    SetAccountPassword(&fresh, pw);
    bool installed = false;
    {
        duetos::sync::SpinLockGuard guard(g_auth_lock);
        const Account* a = FindAccountLocked("admin");
        if (a != nullptr && a->password_gen == snap_gen)
        {
            installed = InstallFirstBootPasswordLocked(fresh, pw, !hardware);
        }
    }
    SecureZero(&fresh, sizeof(Account));
    if (installed)
    {
        (void)AuthSavePersisted();
        AnnounceFirstBootPassword(pw, !hardware);
    }
    SecureZero(pw, sizeof(pw));
}

// True when admin's current record verifies against the boot self-test
// credential. Runs one KDF, so OUTSIDE g_auth_lock.
bool AdminHoldsSelfTestCredential()
{
    Account snap{};
    bool found = false;
    duetos::security::PasswordHashRecordV2 decoy_copy{};
    {
        duetos::sync::SpinLockGuard guard(g_auth_lock);
        decoy_copy = g_decoy_record;
        const Account* a = FindAccountLocked("admin");
        if (a != nullptr && a->has_password)
        {
            snap = *a;
            found = true;
        }
    }
    const bool holds = found && VerifyPasswordOnAccount(&snap, kAuthBootSelfTestPassword, decoy_copy);
    SecureZero(&snap, sizeof(Account));
    return holds;
}

// A store written by an older build may carry a passwordless guest, which
// VerifyPasswordOnAccount would accept with an empty password. Disable it,
// like a freshly seeded guest.
void DisablePasswordlessGuest()
{
    bool passwordless = false;
    u32 gen = 0u;
    {
        duetos::sync::SpinLockGuard guard(g_auth_lock);
        const Account* g = FindAccountLocked("guest");
        if (g != nullptr && !g->has_password)
        {
            passwordless = true;
            gen = g->password_gen;
        }
    }
    if (!passwordless)
    {
        return;
    }
    Account fresh{};
    SetDisabledAccountRecord(&fresh);
    bool installed = false;
    {
        duetos::sync::SpinLockGuard guard(g_auth_lock);
        Account* g = FindAccountLocked("guest");
        if (g != nullptr && !g->has_password && g->password_gen == gen && fresh.has_password)
        {
            g->record = fresh.record;
            g->has_password = true;
            g->password_gen = NextPasswordGenLocked();
            installed = true;
        }
    }
    SecureZero(&fresh, sizeof(Account));
    if (installed)
    {
        (void)AuthSavePersisted();
        KLOG_WARN("auth", "restored store had a passwordless guest: disabled it");
    }
}

// The admin password the in-kernel self-tests may use right now: the
// boot self-test credential while its window is open, otherwise the
// still-unused first-boot one-time password (hosted tests run without a
// window). Returns false when neither is known.
bool SelfTestAdminPassword(char* out, u32 cap)
{
    if (out == nullptr || cap <= kFirstBootPasswordChars)
    {
        return false;
    }
    {
        duetos::sync::SpinLockGuard guard(g_auth_lock);
        if (g_selftest_window_open)
        {
            StrCopy(out, kAuthBootSelfTestPassword, cap);
            return true;
        }
    }
    return AuthFirstBootAdminPassword(out, cap);
}

// Verify admin against the self-test password through the path its kind
// needs: a one-time password only verifies via AuthVerifyOneTimePassword.
bool SelfTestVerifyAdmin(const char* pw)
{
    return AuthPasswordChangeRequired("admin") ? AuthVerifyOneTimePassword("admin", pw) : AuthVerify("admin", pw);
}

Account* AllocAccountLocked()
{
    for (u32 i = 0; i < kAuthMaxAccounts; ++i)
    {
        if (!g_accounts[i].in_use)
        {
            return &g_accounts[i];
        }
    }
    return nullptr;
}

u32 CountAdminsLocked()
{
    u32 n = 0;
    for (u32 i = 0; i < kAuthMaxAccounts; ++i)
    {
        if (g_accounts[i].in_use && g_accounts[i].role == AuthRole::Admin)
        {
            ++n;
        }
    }
    return n;
}

u32 CountActiveAccountsLocked()
{
    u32 n = 0;
    for (u32 i = 0; i < kAuthMaxAccounts; ++i)
    {
        if (g_accounts[i].in_use)
        {
            ++n;
        }
    }
    return n;
}

bool NameReservedLocked(const char* username)
{
    for (u32 i = 0; i < g_reserved_count; ++i)
    {
        if (StrEqual(g_reserved_names[i], username))
        {
            return true;
        }
    }
    return false;
}

// The live table is not the durable account table: a sealed AUTH.DUE exists
// and is attached but unusable this boot (it does not authenticate, is rolled
// back, or the counter / volume errors), so the RAM table holds seeded defaults
// and nothing is saved. RBAC.DUE may still be live, and its rows are keyed by
// name: a RAM-only account named like a durable one would purge that account's
// stored rows, and roles granted to it would be saved and apply to the durable
// account at the next boot. Mirrors rbac_internal::DurableStoreBlocked.
// Not this case: an Unavailable (locked) store, where RBAC is locked with it,
// and MigrationFailed, where no AUTH.DUE exists, so no durable account does.
bool DurableAccountTableBlockedLocked()
{
    return g_sealed_mode == SealedMode::Attached && g_persist_blocked && g_sealed_store_unusable;
}

// Claim `username` for an AuthAddUser: false when it is an account, already
// claimed, or no slot is left for it.
bool ReserveNameLocked(const char* username)
{
    if (FindAccountLocked(username) != nullptr || NameReservedLocked(username) ||
        CountActiveAccountsLocked() + g_reserved_count >= kAuthMaxAccounts)
    {
        return false;
    }
    StrCopy(g_reserved_names[g_reserved_count], username, kAuthNameMax);
    ++g_reserved_count;
    return true;
}

void ReleaseNameLocked(const char* username)
{
    for (u32 i = 0; i < g_reserved_count; ++i)
    {
        if (StrEqual(g_reserved_names[i], username))
        {
            const u32 last = g_reserved_count - 1u;
            if (i != last)
            {
                StrCopy(g_reserved_names[i], g_reserved_names[last], kAuthNameMax);
            }
            SecureZero(g_reserved_names[last], kAuthNameMax);
            g_reserved_count = last;
            return;
        }
    }
}

void PopulateViewLocked(const Account* a, u64 now_ns, AccountView* view)
{
    view->username = a->name;
    view->role = a->role;
    view->has_password = a->has_password;
    view->locked = a->locked_until_ns != 0 && now_ns < a->locked_until_ns;
    view->created_ns = a->created_ns;
    view->last_login_ns = a->last_login_ns;
    view->last_attempt_ns = a->last_attempt_ns;
    view->locked_until_ns = a->locked_until_ns;
    view->failed_attempts = a->failed_attempts;
    view->total_logins = a->total_logins;
}

void SnapshotBackend(bool* out_has_custom, AuthPersistenceBackend* out_backend)
{
    duetos::sync::SpinLockGuard guard(g_auth_lock);
    *out_has_custom = g_has_custom_backend;
    *out_backend = g_custom_backend;
}

// Copy the per-boot key out when one exists. False on a fresh boot (nothing written yet).
bool CopyBootSealKeyIfReady(char out_key[kAuthBootKeyHexChars + 1])
{
    duetos::sync::SpinLockGuard guard(g_auth_lock);
    if (!g_boot_seal_key_ready)
    {
        return false;
    }
    for (u32 i = 0; i <= kAuthBootKeyHexChars; ++i)
    {
        out_key[i] = g_boot_seal_key[i];
    }
    return true;
}

// Create (once per boot) and copy out the per-boot key. Fails closed, returning false, while the kernel RNG is
// unseeded: a key drawn from an unseeded pool is guessable. Never called under g_auth_lock (RNG work).
bool EnsureBootSealKey(char out_key[kAuthBootKeyHexChars + 1])
{
    if (CopyBootSealKeyIfReady(out_key))
    {
        return true;
    }
    if (!duetos::core::RandomIsSeeded())
    {
        duetos::security::PersistenceArmDeferredSeal();
        if (!duetos::core::RandomIsSeeded())
        {
            return false;
        }
    }
    u8 raw[kAuthBootKeyRawBytes];
    duetos::core::RandomFillBytes(raw, sizeof(raw));
    static constexpr char kHex[] = "0123456789abcdef";
    char hex[kAuthBootKeyHexChars + 1];
    for (u32 i = 0; i < kAuthBootKeyRawBytes; ++i)
    {
        hex[i * 2] = kHex[(raw[i] >> 4) & 0x0Fu];
        hex[i * 2 + 1] = kHex[raw[i] & 0x0Fu];
    }
    hex[kAuthBootKeyHexChars] = '\0';
    SecureZero(raw, sizeof(raw));
    {
        duetos::sync::SpinLockGuard guard(g_auth_lock);
        if (!g_boot_seal_key_ready)
        {
            for (u32 i = 0; i <= kAuthBootKeyHexChars; ++i)
            {
                g_boot_seal_key[i] = hex[i];
            }
            g_boot_seal_key_ready = true;
        }
        for (u32 i = 0; i <= kAuthBootKeyHexChars; ++i)
        {
            out_key[i] = g_boot_seal_key[i];
        }
    }
    SecureZero(hex, sizeof(hex));
    return true;
}

// Key for WRITING the RAM-only store: the custom backend's key, else the per-boot key. nullptr (fail closed)
// when neither exists. `buf` backs the per-boot key text; the caller zeroes it.
const char* ResolveWriteSealKey(bool has_custom, const AuthPersistenceBackend& backend,
                                char buf[kAuthBootKeyHexChars + 1])
{
    if (has_custom && backend.seal_key != nullptr)
    {
        const char* k = backend.seal_key(backend.ctx);
        if (k != nullptr && k[0] != '\0')
        {
            return k;
        }
    }
    return EnsureBootSealKey(buf) ? buf : nullptr;
}

// Key for READING the RAM-only store: the custom key, else this boot's key once one exists. On a fresh boot
// (no key yet) any store found was not written by this boot, so the legacy public key is the only one it can
// carry; `*out_public` then says the adopted table is forgeable.
const char* ResolveReadSealKey(bool has_custom, const AuthPersistenceBackend& backend,
                               char buf[kAuthBootKeyHexChars + 1], bool* out_public)
{
    *out_public = false;
    if (has_custom && backend.seal_key != nullptr)
    {
        const char* k = backend.seal_key(backend.ctx);
        if (k != nullptr && k[0] != '\0')
        {
            // A backend that still supplies the public literal gets the same forgeable-source treatment.
            *out_public = StrEqual(k, kAuthDefaultBootSealKey);
            return k;
        }
    }
    if (CopyBootSealKeyIfReady(buf))
    {
        return buf;
    }
    *out_public = true;
    return kAuthDefaultBootSealKey;
}

// Read the sealed store from the default backend. NotFound only when no
// store exists anywhere; an existing store that cannot be read whole is
// Unreadable (auth_store_read.h), never mistaken for "no store".
AuthStoreRead DefaultBackendRead(const char* path, u8* out, u32 cap, u32* out_len)
{
    if (out == nullptr || out_len == nullptr || cap == 0)
    {
        return AuthStoreRead::Unreadable;
    }
#if !defined(DUETOS_HOST_TEST)
    if (path != nullptr)
    {
        u64 sz = 0;
        bool is_dir = false;
        if (duetos::fs::RamVolStat(path, &sz, &is_dir, nullptr))
        {
            // Persisted file exists on RamVol: never fall back to an older
            // mirror, and never call an unreadable one "absent".
            const AuthStoreRead node = AuthStoreClassifyNode(true, is_dir, sz, cap);
            if (node != AuthStoreRead::Ok)
            {
                return node;
            }
            const i64 got = duetos::fs::RamVolRead(path, 0, out, sz);
            if (AuthStoreClassifyRead(sz, got) != AuthStoreRead::Ok)
            {
                return AuthStoreRead::Unreadable;
            }
            *out_len = static_cast<u32>(sz);
            return AuthStoreRead::Ok;
        }
        const duetos::fs::RamfsNode* node = duetos::fs::VfsLookup(duetos::fs::RamfsTrustedRoot(), path, 64);
        if (node != nullptr)
        {
            const bool is_file = node->type == duetos::fs::RamfsNodeType::kFile;
            const u64 fsz = is_file ? duetos::fs::RamfsFileSize(node) : 0u;
            const AuthStoreRead cls = AuthStoreClassifyNode(true, !is_file, fsz, cap);
            if (cls != AuthStoreRead::Ok)
            {
                return cls;
            }
            const u64 copied = duetos::fs::RamfsCopyFileBytes(node, 0, out, fsz);
            if (AuthStoreClassifyRead(fsz, static_cast<i64>(copied)) != AuthStoreRead::Ok)
            {
                return AuthStoreRead::Unreadable;
            }
            *out_len = static_cast<u32>(fsz);
            return AuthStoreRead::Ok;
        }
    }
#else
    (void)path;
#endif
    // In-memory fallback (no RamVol yet, or host tests).
    duetos::sync::SpinLockGuard guard(g_auth_lock);
    const AuthStoreRead cls = AuthStoreClassifyNode(g_fallback_sealed_len != 0, false, g_fallback_sealed_len, cap);
    if (cls != AuthStoreRead::Ok)
    {
        return cls;
    }
    for (u32 i = 0; i < g_fallback_sealed_len; ++i)
    {
        out[i] = g_fallback_sealed_blob[i];
    }
    *out_len = g_fallback_sealed_len;
    return AuthStoreRead::Ok;
}

bool DefaultBackendWrite(const char* path, const u8* data, u32 len)
{
    if (data == nullptr || len == 0 || len > kAuthPersistedEnvelopeCap)
    {
        return false;
    }
#if !defined(DUETOS_HOST_TEST)
    if (path == nullptr)
    {
        return false;
    }
    const usize raw_path_len = StrLen(path);
    char tmp_path[128] = {};
    if (raw_path_len == 0u || raw_path_len + 5u > sizeof(tmp_path))
    {
        return false;
    }
    const u32 path_len = static_cast<u32>(raw_path_len);
    for (u32 i = 0u; i < path_len; ++i)
    {
        tmp_path[i] = path[i];
    }
    tmp_path[path_len + 0u] = '.';
    tmp_path[path_len + 1u] = 't';
    tmp_path[path_len + 2u] = 'm';
    tmp_path[path_len + 3u] = 'p';
    tmp_path[path_len + 4u] = '\0';

    // During early boot (`BootBringupDesktop`), `AuthInit` and `AuthPersistSelfTest`
    // run before `BootBringupKernelServices` initializes RamVol (`g_ram_root == nullptr`).
    // Once RamVol is online, enforce strict atomic temp-file + `RamVolRename` writes
    // and fail closed on any error; prior to `RamVolInit`, persist into the in-kernel
    // sealed mirror (`g_fallback_sealed_blob`) which `boot_bringup.cpp` flushes onto
    // RamVol as soon as `RamVolInit` completes.
    u64 root_sz = 0;
    bool root_dir = false;
    bool root_sealed = false;
    if (duetos::fs::RamVolStat("/", &root_sz, &root_dir, &root_sealed) && root_dir)
    {
        // Ensure /system and /system/secrets exist on writable RamVol, then write
        // into a sibling temp file and atomically swap via RamVolRename so the
        // live persisted file is never truncated or half-written on OOM/quota error.
        (void)duetos::fs::RamVolMkdir("/system");
        (void)duetos::fs::RamVolMkdir("/system/secrets");
        (void)duetos::fs::RamVolUnlink(tmp_path);
        if (!duetos::fs::RamVolCreate(tmp_path))
        {
            return false;
        }
        const i64 wrote = duetos::fs::RamVolWrite(tmp_path, 0, data, len);
        if (wrote != static_cast<i64>(len))
        {
            (void)duetos::fs::RamVolUnlink(tmp_path);
            return false;
        }
        if (!duetos::fs::RamVolRename(tmp_path, path))
        {
            (void)duetos::fs::RamVolUnlink(tmp_path);
            return false;
        }
    }
#else
    (void)path;
#endif
    // Keep the in-kernel sealed mirror in sync only after durable write succeeds.
    {
        duetos::sync::SpinLockGuard guard(g_auth_lock);
        for (u32 i = 0; i < len; ++i)
        {
            g_fallback_sealed_blob[i] = data[i];
        }
        g_fallback_sealed_len = len;
    }
    return true;
}

enum class PersistLoad : u8
{
    NoStore,    // nothing stored (or the backend could not read anything)
    Restored,   // adopted
    Unreadable, // a store exists but failed authentication or parsing
};

// What AuthReplaceUnreadableStore re-checks inside SavePersistedImpl's
// first locked step (under the persist mutex): the same admin session on
// the same console. `refusal` receives NotBlocked / SessionChanged when the
// check fails (left untouched otherwise).
struct ReplaceAuthority
{
    const char* admin_name;
    AuthChannel channel;
    AuthReplaceResult* refusal;
};

// Defined with the persistence bridge below.
PersistLoad LoadPersistedImpl();
bool SavePersistedImpl(bool replace_unreadable, const ReplaceAuthority* authority = nullptr);
bool SavePersistedHeld(bool replace_unreadable, const ReplaceAuthority* authority);

} // namespace

void AuthInit()
{
    // Decoy with the same algorithm + cost as a new account record (see
    // g_decoy_record). Drawn outside g_auth_lock (RandomFillBytes).
    duetos::security::PasswordHashRecordV2 decoy{};
    duetos::security::PasswordHashCreateDecoyV2(&decoy);

    // Boot self-test builds seed the self-test credential until the window
    // closes; everything else gets a random one-time password (A-S3).
    bool selftest_window = false;
    {
        duetos::sync::SpinLockGuard guard(g_auth_lock);
        selftest_window = kBootSelfTests && !g_selftest_window_closed;
    }
    char admin_pw[kFirstBootPasswordChars + 1];
    bool admin_pw_weak = false;
    if (selftest_window)
    {
        StrCopy(admin_pw, kAuthBootSelfTestPassword, sizeof(admin_pw));
    }
    else
    {
        admin_pw_weak = !RandomPasswordInto(admin_pw, kFirstBootPasswordChars);
    }
    // Prepare the built-in admin/guest seeds OUTSIDE g_auth_lock because
    // PasswordHashCreateV2 allocates Argon2id scratch via KMalloc.
    Account default_admin{};
    default_admin.in_use = true;
    default_admin.role = AuthRole::Admin;
    SetAccountPassword(&default_admin, admin_pw);
    if (!selftest_window)
    {
        default_admin.flags = static_cast<u8>(kAccountFlagMustChange | (admin_pw_weak ? kAccountFlagWeakSecret : 0u));
    }
    StrCopy(default_admin.name, "admin", kAuthNameMax);
    default_admin.created_ns = NowNs();

    Account default_guest{};
    default_guest.in_use = true;
    default_guest.role = AuthRole::Guest;
    SetDisabledAccountRecord(&default_guest);
    StrCopy(default_guest.name, "guest", kAuthNameMax);
    default_guest.created_ns = NowNs();

    // Seed default admin/guest FIRST so the live table always starts from a
    // clean fail-closed baseline before probing persisted sealed storage.
    {
        duetos::sync::SpinLockGuard guard(g_auth_lock);
        g_decoy_record = decoy;
        for (u32 i = 0; i < kAuthMaxAccounts; ++i)
        {
            SecureZero(&g_accounts[i], sizeof(Account));
        }
        SecureZero(&g_session, sizeof(Session));
        SessionChangedLocked();
        g_accounts[0] = default_admin;
        g_accounts[0].password_gen = NextPasswordGenLocked();
        g_accounts[0].account_id = NextAccountIdLocked();
        g_accounts[1] = default_guest;
        g_accounts[1].password_gen = NextPasswordGenLocked();
        g_accounts[1].account_id = NextAccountIdLocked();
        g_initialized = true;
        g_persist_suspended = true;
        g_persist_blocked = false;
        g_restored_public_key = false;
        SecureZero(g_first_boot_pw, sizeof(g_first_boot_pw));
        g_first_boot_pw_active = false;
        g_first_boot_admin_gen = 0u;
        if (selftest_window)
        {
            g_selftest_window_open = true;
        }
        else
        {
            for (u32 i = 0; i <= kFirstBootPasswordChars; ++i)
            {
                g_first_boot_pw[i] = admin_pw[i];
            }
            g_first_boot_pw_active = true;
            g_first_boot_admin_gen = g_accounts[0].password_gen;
        }
    }
    NotifySessionChange();
    SecureZero(&default_admin, sizeof(Account));
    SecureZero(&default_guest, sizeof(Account));
    SecureZero(&decoy, sizeof(decoy));

    // Attempt to load and authenticate any persisted sealed account snapshot
    // (/system/secrets/auth.duet or an installed custom backend). If valid and
    // non-empty, adopt it cleanly; otherwise persist and keep the seeded defaults.
    const PersistLoad load = LoadPersistedImpl();
    const bool restored = load == PersistLoad::Restored;
    {
        duetos::sync::SpinLockGuard guard(g_auth_lock);
        g_persist_suspended = false;
        g_persist_blocked = load == PersistLoad::Unreadable;
    }
    if (load == PersistLoad::Unreadable)
    {
        // Never overwrite a store that failed to parse: run this boot on the
        // RAM-only defaults below (AuthSavePersisted refuses), loudly.
        KLOG_WARN("auth", "auth store unreadable; changes will not be saved (admin: unlock --auth-store)");
        duetos::arch::SerialWrite(
            "[auth] auth store unreadable; changes will not be saved this boot (admin: unlock --auth-store)\n");
    }
    if (restored)
    {
        // The adopted store has its own admin record: the seeded one-time
        // password is gone, so stop offering it.
        {
            duetos::sync::SpinLockGuard guard(g_auth_lock);
            SecureZero(g_first_boot_pw, sizeof(g_first_boot_pw));
            g_first_boot_pw_active = false;
            g_first_boot_admin_gen = 0u;
        }
        SecureZero(admin_pw, sizeof(admin_pw));
        KLOG_INFO("auth", "restored persisted sealed account snapshot");
        DisablePasswordlessGuest();
        // Inside a boot self-test window the window credential is usable only
        // if the adopted admin still holds it (a store sealed inside this
        // window); then the window rotation replaces it later. Otherwise
        // close the window (the self-tests skip instead of failing against
        // an operator password) and replace a self-test credential or an
        // unchanged one-time password from an earlier boot with a fresh
        // one-time password that this boot announces and displays.
        if (!(selftest_window && AdminHoldsSelfTestCredential()))
        {
            if (selftest_window)
            {
                duetos::sync::SpinLockGuard guard(g_auth_lock);
                g_selftest_window_open = false;
            }
            RotateAdminIfSelfTestCredential();
        }
        return;
    }

    (void)AuthSavePersisted();
    if (selftest_window)
    {
        KLOG_INFO("auth", "seeded accounts: admin holds the boot self-test credential until the window closes");
    }
    else
    {
        AnnounceFirstBootPassword(admin_pw, admin_pw_weak);
        KLOG_INFO("auth", "seeded accounts: admin one-time password on the local console, guest disabled");
    }
    SecureZero(admin_pw, sizeof(admin_pw));
}

void AuthEndBootSelfTestWindow()
{
    {
        duetos::sync::SpinLockGuard guard(g_auth_lock);
        if (g_selftest_window_closed || g_selftest_rotating)
        {
            return;
        }
        if (!g_selftest_window_open)
        {
            g_selftest_window_closed = true;
            return;
        }
        // AuthLogin refuses every login from here until the new record is
        // installed, so no session can open on the window credential while
        // the KDF below runs.
        g_selftest_rotating = true;
    }

    // Unconditional replacement: everything admin held inside the window
    // was set by a boot self-test, so none of it is a secret worth keeping.
    char pw[kFirstBootPasswordChars + 1];
    const bool hardware = RandomPasswordInto(pw, kFirstBootPasswordChars);
    Account fresh{};
    SetAccountPassword(&fresh, pw);
    bool installed = false;
    bool dropped_session = false;
    {
        duetos::sync::SpinLockGuard guard(g_auth_lock);
        installed = InstallFirstBootPasswordLocked(fresh, pw, !hardware);
        g_selftest_window_open = false;
        g_selftest_window_closed = true;
        g_selftest_rotating = false;
        if (g_session.active)
        {
            SecureZero(&g_session, sizeof(Session));
            g_session.role = AuthRole::Guest;
            SessionChangedLocked();
            dropped_session = true;
        }
    }
    NotifySessionChange();
    SecureZero(&fresh, sizeof(Account));
    if (installed)
    {
        (void)AuthSavePersisted();
        AnnounceFirstBootPassword(pw, !hardware);
    }
    else
    {
        KLOG_WARN("auth", "boot self-test window closed with no admin account: no one-time password installed");
    }
    SecureZero(pw, sizeof(pw));
    if (dropped_session)
    {
        KLOG_WARN("auth", "ended a session opened during the boot self-test window");
    }
    KLOG_INFO("auth", "boot self-test credential window closed");
}

bool AuthPasswordChangeRequired(const char* username)
{
    if (username == nullptr)
    {
        return false;
    }
    duetos::sync::SpinLockGuard guard(g_auth_lock);
    (void)FirstBootPasswordInForceLocked(); // retire a stale display copy
    return AccountMustChangeLocked(username);
}

bool AuthFirstBootPasswordWeak()
{
    duetos::sync::SpinLockGuard guard(g_auth_lock);
    if (!FirstBootPasswordInForceLocked())
    {
        return false;
    }
    const Account* a = FindAccountLocked("admin");
    return a != nullptr && (a->flags & kAccountFlagWeakSecret) != 0;
}

bool AuthFirstBootAdminPassword(char* out, u32 cap)
{
    if (out == nullptr || cap == 0u)
    {
        return false;
    }
    out[0] = '\0';
    duetos::sync::SpinLockGuard guard(g_auth_lock);
    // Retires (and wipes) the password once admin changed it.
    if (!FirstBootPasswordInForceLocked() || !g_first_boot_pw_active || cap <= kFirstBootPasswordChars)
    {
        return false;
    }
    for (u32 i = 0; i <= kFirstBootPasswordChars; ++i)
    {
        out[i] = g_first_boot_pw[i];
    }
    return true;
}

bool AuthSelfTestAdminPassword(char* out, u32 cap)
{
    if (out != nullptr && cap > 0u)
    {
        out[0] = '\0';
    }
    return SelfTestAdminPassword(out, cap);
}

bool AuthIsAuthenticated()
{
    duetos::sync::SpinLockGuard guard(g_auth_lock);
    return g_session.active;
}

const char* AuthCurrentUserName()
{
    duetos::sync::SpinLockGuard guard(g_auth_lock);
    return g_session.active ? g_session.name : "";
}

AuthRole AuthCurrentRole()
{
    duetos::sync::SpinLockGuard guard(g_auth_lock);
    return g_session.active ? g_session.role : AuthRole::Guest;
}

bool AuthIsAdmin()
{
    duetos::sync::SpinLockGuard guard(g_auth_lock);
    return g_session.active && g_session.role == AuthRole::Admin;
}

#if defined(DUETOS_HOST_TEST)
// Host tests only: a copy of the constant-cost decoy record. Declared in the
// test TU; not part of the kernel image.
duetos::security::PasswordHashRecordV2 AuthDecoyRecordForTest()
{
    duetos::sync::SpinLockGuard guard(g_auth_lock);
    return g_decoy_record;
}
#endif

namespace
{

// End a lockout whose time is over: the deadline and the failure counter go
// together, so the next kAuthLockoutThreshold failures lock again. Every path
// that reads the deadline calls this first; one that does not leaves a stale
// deadline behind, and CountFailedAttempt then never arms a new one. True when
// a lockout ended here. Caller holds g_auth_lock.
bool ExpireLockoutLocked(Account* a, u64 now_ns)
{
    if (a->locked_until_ns == 0 || now_ns < a->locked_until_ns)
    {
        return false;
    }
    a->locked_until_ns = 0;
    a->failed_attempts = 0;
    return true;
}

// Count one failed password check against `name` and lock the account at
// the threshold. Takes g_auth_lock itself; logs and publishes outside it.
void CountFailedAttempt(const char* name, u64 now_ns)
{
    namespace sec = duetos::security;
    bool just_locked = false;
    u32 fails = 0;
    {
        duetos::sync::SpinLockGuard guard(g_auth_lock);
        Account* a = FindAccountLocked(name);
        if (a != nullptr)
        {
            (void)ExpireLockoutLocked(a, now_ns);
            if (a->failed_attempts < 0xFFFFFFFFu)
            {
                ++a->failed_attempts;
            }
            fails = a->failed_attempts;
            if (a->failed_attempts >= kAuthLockoutThreshold && a->locked_until_ns == 0)
            {
                a->locked_until_ns = now_ns + kAuthLockoutDurationNs;
                just_locked = true;
            }
        }
    }
    if (just_locked)
    {
        sec::EventRingPublishKind(sec::EventKind::AuthAccountLocked, 0u, static_cast<u64>(fails),
                                  kAuthLockoutDurationNs, name);
        KLOG_WARN("auth", "account locked (consecutive failures)");
    }
    sec::EventRingPublishKind(sec::EventKind::AuthLoginFailure, 0u, 0ULL, static_cast<u64>(fails), name);
}

// Shared verify path. `one_time_only` selects which accounts may succeed:
// false = ordinary passwords only (a flagged one-time password is refused
// after the full KDF and counted as a failure); true = only an account
// that holds a one-time password (the forced-change pre-check).
bool VerifyImpl(const char* username, const char* password, bool one_time_only)
{
    namespace sec = duetos::security;
    const u64 now_ns = NowNs();
    const char* pw = password != nullptr ? password : "";
    const u32 pw_len = BoundedStrLenU32(pw);

    Account snap{};
    bool found = false;
    bool locked = false;
    bool auto_unlocked = false;
    AuthRole auto_unlock_role = AuthRole::Guest;
    u32 snapshot_gen = 0u;
    char name_buf[kAuthNameMax] = {};
    sec::PasswordHashRecordV2 decoy_copy{};

    {
        duetos::sync::SpinLockGuard guard(g_auth_lock);
        decoy_copy = g_decoy_record;
        Account* a = FindAccountLocked(username);
        if (a != nullptr)
        {
            found = true;
            a->last_attempt_ns = now_ns;
            auto_unlocked = ExpireLockoutLocked(a, now_ns);
            auto_unlock_role = a->role;
            locked = a->locked_until_ns != 0;
            snap = *a;
            snapshot_gen = a->password_gen;
            StrCopy(name_buf, a->name, kAuthNameMax);
        }
    }

    if (auto_unlocked)
    {
        sec::EventRingPublishKind(sec::EventKind::AuthAccountUnlocked, 0u, 0ULL, static_cast<u64>(auto_unlock_role),
                                  name_buf);
    }

    if (!found)
    {
        // Burn an equivalent KDF cycle against the decoy record so
        // an unknown user doesn't respond faster than a bad password
        // against a real user.
        (void)sec::PasswordHashVerifyV2(pw, pw_len, decoy_copy);
        // Never the submitted text: the sign-in form starts in the user-name
        // field, so it can be a password. Not a hash either: a short password
        // can be guessed from one.
        sec::EventRingPublishKind(sec::EventKind::AuthLoginFailure, 0u, 2ULL /*unknown user*/, 0ULL, "<unknown>");
        return false;
    }

    // Locked-out account: still burn a KDF cycle so the wall clock
    // doesn't betray the lock state, then refuse.
    if (locked)
    {
        (void)sec::PasswordHashVerifyV2(pw, pw_len, decoy_copy);
        SecureZero(&snap, sizeof(Account));
        sec::EventRingPublishKind(sec::EventKind::AuthLoginFailure, 0u, 1ULL /*locked*/, 0ULL, name_buf);
        return false;
    }

    // Right password through the wrong path counts as a failure too: a
    // one-time password never authenticates through AuthVerify (broker,
    // login, lazy users), and AuthVerifyOneTimePassword never accepts an
    // ordinary one. Counting it keeps the failure counter from becoming an
    // oracle for a correct one-time password guess.
    const bool one_time_account = (snap.flags & kAccountFlagMustChange) != 0;
    if (!VerifyPasswordOnAccount(&snap, pw, decoy_copy) || one_time_account != one_time_only)
    {
        SecureZero(&snap, sizeof(Account));
        CountFailedAttempt(name_buf, now_ns);
        return false;
    }

    // Successful verify. Lazy-migration outside g_auth_lock: a record below
    // the current KDF defaults (PBKDF2, or Argon2id with memory / time below
    // today's defaults) is re-hashed and installed under lock. Only a result
    // that meets the defaults is installed: an Argon2id derive that fell back
    // to PBKDF2 under heap pressure must not replace a memory-hard record.
    bool upgraded = false;
    sec::PasswordHashRecordV2 upgraded_rec{};
    if (snap.has_password && sec::PasswordHashBelowDefaults(snap.record) && pw_len > 0)
    {
        sec::PasswordHashCreateV2(pw, pw_len, &upgraded_rec);
        upgraded = !sec::PasswordHashBelowDefaults(upgraded_rec);
    }
    SecureZero(&snap, sizeof(Account));

    AuthRole success_role = AuthRole::Guest;
    u32 total_logins = 0;
    bool still_exists = false;
    bool should_persist_upgrade = false;
    {
        duetos::sync::SpinLockGuard guard(g_auth_lock);
        Account* a = FindAccountLocked(name_buf);
        if (a != nullptr && a->in_use && StrEqual(a->name, name_buf))
        {
            still_exists = true;
            // Only install the lazily upgraded Argon2id hash if the account's
            // password_gen still matches the pre-KDF snapshot. A concurrent
            // AuthChangePassword increments password_gen so we never revert a
            // newly rotated password back to the old password.
            if (upgraded && a->has_password && a->password_gen == snapshot_gen)
            {
                a->record = upgraded_rec;
                a->password_gen = NextPasswordGenLocked();
                // Same password, new hash: the one-time password stays in force.
                if (g_first_boot_pw_active && g_first_boot_admin_gen == snapshot_gen && StrEqual(a->name, "admin"))
                {
                    g_first_boot_admin_gen = a->password_gen;
                }
                should_persist_upgrade = g_initialized && !g_persist_suspended;
            }
            a->failed_attempts = 0;
            a->last_login_ns = now_ns;
            if (a->total_logins < 0xFFFFFFFFu)
            {
                ++a->total_logins;
            }
            success_role = a->role;
            total_logins = a->total_logins;
        }
    }
    SecureZero(&upgraded_rec, sizeof(upgraded_rec));
    if (!still_exists)
    {
        return false;
    }

    if (should_persist_upgrade)
    {
        (void)AuthSavePersisted();
    }

    sec::EventRingPublishKind(sec::EventKind::AuthLoginSuccess, 0u, static_cast<u64>(success_role),
                              static_cast<u64>(total_logins), name_buf);
    return true;
}

} // namespace

bool AuthVerify(const char* username, const char* password)
{
    return VerifyImpl(username, password, false);
}

void AuthMarkSessionSerialConsole()
{
    {
        duetos::sync::SpinLockGuard guard(g_auth_lock);
        if (g_session.active)
        {
            g_session.channel = AuthChannel::Serial;
            SessionChangedLocked();
        }
    }
    NotifySessionChange();
}

AuthSessionSnapshot AuthCurrentSession()
{
    duetos::sync::SpinLockGuard guard(g_auth_lock);
    AuthSessionSnapshot snapshot{};
    snapshot.active = g_session.active;
    snapshot.role = g_session.active ? g_session.role : AuthRole::Guest;
    snapshot.channel = g_session.active ? g_session.channel : AuthChannel::Local;
    snapshot.generation = g_session_generation;
    return snapshot;
}

AuthSessionSnapshot AuthCurrentSessionUser(char* out_user, u32 out_cap)
{
    duetos::sync::SpinLockGuard guard(g_auth_lock);
    AuthSessionSnapshot snapshot{};
    snapshot.active = g_session.active;
    snapshot.role = g_session.active ? g_session.role : AuthRole::Guest;
    snapshot.channel = g_session.active ? g_session.channel : AuthChannel::Local;
    snapshot.generation = g_session_generation;
    if (out_user != nullptr && out_cap != 0)
    {
        StrCopy(out_user, g_session.active ? g_session.name : "", out_cap);
    }
    return snapshot;
}

bool AuthLocalConsoleIsAdmin()
{
#if defined(DUETOS_HOST_TEST)
    return AuthSnapshotAdminOnLine(AuthCurrentSession(), AuthChannel::Local);
#else
    // The line this desktop event arrived on: the kbd / mouse reader binds
    // its task to the Remote line while it dispatches an event the drsh
    // desktop channel injected (login.h DesktopInputLine), so a drsh client
    // is not the local admin. Every other task is Local, as before.
    return AuthSnapshotAdminOnLine(AuthCurrentSession(),
                                   AuthTaskChannelOr(duetos::sched::CurrentTaskId(), AuthChannel::Local));
#endif
}

bool AuthLineMayPower(AuthChannel line)
{
    duetos::sync::SpinLockGuard guard(g_auth_lock);
    AuthSessionSnapshot snapshot{};
    snapshot.active = g_session.active;
    snapshot.role = g_session.active ? g_session.role : AuthRole::Guest;
    snapshot.channel = g_session.active ? g_session.channel : AuthChannel::Local;
    snapshot.generation = g_session_generation;
    return AuthSnapshotMayPowerOnLine(snapshot, line, g_autologin_desktop, g_power_admin_only);
}

bool AuthLocalConsoleMayPower()
{
#if defined(DUETOS_HOST_TEST)
    return AuthLineMayPower(AuthChannel::Local);
#else
    return AuthLineMayPower(AuthTaskChannelOr(duetos::sched::CurrentTaskId(), AuthChannel::Local));
#endif
}

void AuthMarkAutologinDesktop()
{
    if constexpr (kLabBuild)
    {
        duetos::sync::SpinLockGuard guard(g_auth_lock);
        g_autologin_desktop = !g_session.active;
    }
}

void AuthEndAutologinDesktop()
{
    duetos::sync::SpinLockGuard guard(g_auth_lock);
    g_autologin_desktop = false;
}

void AuthRestrictPowerToAdmin()
{
    duetos::sync::SpinLockGuard guard(g_auth_lock);
    g_power_admin_only = true;
}

#if !defined(DUETOS_HOST_TEST)
namespace
{

// Reaper callback (sched.h): the bound task died with its binding held. Runs
// outside g_sched_lock after the node was detached, so the slot is free to
// clear. Task ids are never reused, so no live task can match it meanwhile.
void ReleaseAbandonedTaskChannel(duetos::sched::AbandonableOwnershipNode* node)
{
    auto* tc = reinterpret_cast<TaskChannel*>(node);
    duetos::sync::SpinLockGuard guard(g_auth_lock);
    *tc = TaskChannel{};
}

} // namespace
#endif

bool AuthTaskChannelBind(u64 task_id, AuthChannel channel)
{
#if !defined(DUETOS_HOST_TEST)
    // Only the current task binds itself: the reaper ledger is per task.
    if (task_id != duetos::sched::CurrentTaskId())
        return false;
    // Claim and ledger registration are one step: no cancellation can
    // finalise between them (sched.h; kernel-only tasks are never cancelled
    // outside their own explicit boundaries, and this makes the same hold
    // for a process-backed caller), so a claimed slot is always on the
    // ledger or rolled back.
    duetos::sched::ScopedTaskCancellationDeferral no_cancel;
#endif
    TaskChannel* claimed = nullptr;
    {
        duetos::sync::SpinLockGuard guard(g_auth_lock);
        TaskChannel* free_slot = nullptr;
        for (TaskChannel& tc : g_task_channels)
        {
            if (tc.used && tc.task_id == task_id)
            {
                tc.channel = channel;
                return true;
            }
            if (!tc.used && free_slot == nullptr)
                free_slot = &tc;
        }
        if (free_slot == nullptr)
            return false;
        free_slot->used = true;
        free_slot->task_id = task_id;
        free_slot->channel = channel;
        claimed = free_slot;
    }
#if !defined(DUETOS_HOST_TEST)
    // Outside g_auth_lock (the ledger takes g_sched_lock). Only this task
    // touches its own claimed slot until it is tracked.
    claimed->abandon = duetos::sched::AbandonableOwnershipNode{nullptr, nullptr, nullptr, &ReleaseAbandonedTaskChannel};
    if (!duetos::sched::SchedTrackCurrentAbandonableOwnership(&claimed->abandon))
    {
        duetos::sync::SpinLockGuard guard(g_auth_lock);
        *claimed = TaskChannel{};
        return false;
    }
#else
    (void)claimed;
#endif
    return true;
}

void AuthTaskChannelUnbind(u64 task_id)
{
#if !defined(DUETOS_HOST_TEST)
    // Untrack and free are one step (see AuthTaskChannelBind): a slot is
    // never left off the ledger yet still claimed.
    duetos::sched::ScopedTaskCancellationDeferral no_cancel;
#endif
    TaskChannel* bound = nullptr;
    {
        duetos::sync::SpinLockGuard guard(g_auth_lock);
        for (TaskChannel& tc : g_task_channels)
        {
            if (tc.used && tc.task_id == task_id)
                bound = &tc;
        }
        if (bound == nullptr)
            return; // idempotent
#if defined(DUETOS_HOST_TEST)
        *bound = TaskChannel{};
        return;
#endif
    }
#if !defined(DUETOS_HOST_TEST)
    // Leave the reaper ledger first (outside g_auth_lock), then free the
    // slot. Untrack fails only when the caller is not the bound task; then
    // the slot stays until that task unbinds or the reaper releases it.
    if (!duetos::sched::SchedUntrackCurrentAbandonableOwnership(&bound->abandon))
        return;
    duetos::sync::SpinLockGuard guard(g_auth_lock);
    *bound = TaskChannel{};
#endif
}

AuthChannel AuthTaskChannelOr(u64 task_id, AuthChannel fallback)
{
    duetos::sync::SpinLockGuard guard(g_auth_lock);
    for (const TaskChannel& tc : g_task_channels)
    {
        if (tc.used && tc.task_id == task_id)
            return tc.channel;
    }
    return fallback;
}

bool AuthVerifyOneTimePassword(const char* username, const char* password)
{
    return VerifyImpl(username, password, true);
}

bool AuthLogin(const char* username, const char* password)
{
    return AuthLoginOn(username, password, AuthChannel::Local);
}

bool AuthLoginOn(const char* username, const char* password, AuthChannel channel)
{
    // Refuse while the boot self-test credential is being rotated, and
    // refuse admin while it holds the one-time password (the caller must
    // run AuthChangePassword first: forced change at first login).
    bool window_era = false;
    {
        duetos::sync::SpinLockGuard guard(g_auth_lock);
        if (g_selftest_rotating)
        {
            return false;
        }
        if (username != nullptr && AccountMustChangeLocked(username))
        {
            return false;
        }
        window_era = g_selftest_window_open;
    }
    if (!AuthVerify(username, password))
    {
        return false;
    }
    bool ok = false;
    {
        duetos::sync::SpinLockGuard guard(g_auth_lock);
        // A verify against the window credential must not open a session
        // once the window closed (or started closing) during the KDF.
        const bool stale_window = g_selftest_rotating || (window_era && !g_selftest_window_open);
        const Account* a = FindAccountLocked(username);
        if (a != nullptr && !stale_window && (a->flags & kAccountFlagMustChange) == 0)
        {
            g_session.active = true;
            g_session.role = a->role;
            g_session.channel = channel; // the COM1 login gate marks Serial afterwards
            StrCopy(g_session.name, a->name, kAuthNameMax);
            SessionChangedLocked();
            if (channel == AuthChannel::Local)
            {
                LocalAccountOpenedLocked(a->name);
            }
            ok = true;
        }
    }
    NotifySessionChange();
    if (!ok)
    {
        return false;
    }
    KLOG_INFO("auth", "session begin");
    return true;
}

void AuthLogout()
{
    bool was_active = false;
    {
        duetos::sync::SpinLockGuard guard(g_auth_lock);
        was_active = EndSessionLocked();
    }
    NotifySessionChange();
    if (was_active)
    {
        KLOG_INFO("auth", "session end");
    }
}

bool AuthLogoutIfGeneration(u64 generation, char* ended_user, u32 ended_user_cap)
{
    bool ended = false;
    {
        duetos::sync::SpinLockGuard guard(g_auth_lock);
        if (g_session_generation == generation && g_session.active)
        {
            // Unchanged generation: the slot was not written since the
            // caller's snapshot, so this is the session it checked.
            StrCopy(ended_user, g_session.name, ended_user_cap);
            ended = EndSessionLocked();
        }
    }
    NotifySessionChange();
    if (ended)
    {
        KLOG_INFO("auth", "session end");
    }
    return ended;
}

bool AuthAccountExists(const char* username)
{
    if (username == nullptr || username[0] == '\0')
    {
        return false;
    }
    duetos::sync::SpinLockGuard guard(g_auth_lock);
    return FindAccountLocked(username) != nullptr;
}

bool AuthAccountIdentity(const char* username, u64* out_id)
{
    if (username == nullptr || username[0] == '\0' || out_id == nullptr)
    {
        return false;
    }
    duetos::sync::SpinLockGuard guard(g_auth_lock);
    const Account* a = FindAccountLocked(username);
    if (a == nullptr)
    {
        return false;
    }
    *out_id = a->account_id;
    return true;
}

bool AuthAddUser(const char* username, const char* password, AuthRole role)
{
    if (static_cast<u8>(role) > static_cast<u8>(AuthRole::Admin))
    {
        return false;
    }
    if (!IsValidAuthString(username, kAuthNameMax, false))
    {
        return false;
    }
    if (!IsValidAuthString(password, kAuthPasswordMax, true))
    {
        return false;
    }

    char name_copy[kAuthNameMax] = {};
    StrCopy(name_copy, username, kAuthNameMax);

    // Claim the name first: a duplicate, a second create of the same name or a
    // full table is refused before any RBAC write or Argon2id work, and so is
    // every create while the durable account table is blocked this boot.
    bool table_blocked = false;
    bool claimed = false;
    {
        duetos::sync::SpinLockGuard guard(g_auth_lock);
        table_blocked = DurableAccountTableBlockedLocked();
        claimed = !table_blocked && ReserveNameLocked(name_copy);
    }
    if (table_blocked)
    {
        KLOG_WARN("auth", "account not created: the auth store is attached but blocked this boot (RAM-only table)");
        return false;
    }
    if (!claimed)
    {
        return false;
    }

    // RBAC memberships are keyed by name. A new account never inherits rows
    // left by an earlier account with this name, an older sealed RBAC store,
    // or a delete whose purge did not persist. The purge runs before the
    // account exists (g_auth_lock released; order: never g_auth_lock ->
    // g_rbac_lock): no login, save or export sees the name meanwhile and
    // RbacAddMembership refuses a name that is not an account, so nothing can
    // persist the account before its rows are gone, and a purge that cannot be
    // persisted leaves nothing to roll back.
    if (duetos::security::RbacRemoveAllMemberships(name_copy) == duetos::security::RbacPurgeResult::PersistFailed)
    {
        {
            duetos::sync::SpinLockGuard guard(g_auth_lock);
            ReleaseNameLocked(name_copy);
        }
        KLOG_WARN("auth", "account not created: stale RBAC memberships could not be purged from the store");
        return false;
    }

    // Derive password hash OUTSIDE g_auth_lock.
    Account staged{};
    staged.in_use = true;
    staged.role = role;
    SetAccountPassword(&staged, password);
    StrCopy(staged.name, name_copy, kAuthNameMax);
    staged.created_ns = NowNs();

    bool inserted = false;
    const bool has_password = staged.has_password;
    bool should_persist = false;
    {
        duetos::sync::SpinLockGuard guard(g_auth_lock);
        // Publish: the claim becomes the account in one hold.
        ReleaseNameLocked(name_copy);
        if (!DurableAccountTableBlockedLocked() && FindAccountLocked(name_copy) == nullptr)
        {
            Account* a = AllocAccountLocked();
            if (a != nullptr)
            {
                *a = staged;
                a->password_gen = NextPasswordGenLocked();
                a->account_id = NextAccountIdLocked();
                inserted = true;
                should_persist = g_initialized && !g_persist_suspended;
            }
        }
    }
    SecureZero(&staged, sizeof(Account));

    if (!inserted)
    {
        return false;
    }

    duetos::security::EventRingPublishKind(duetos::security::EventKind::AuthAccountCreated, 0u, static_cast<u64>(role),
                                           has_password ? 1ULL : 0ULL, name_copy);
    if (should_persist)
    {
        (void)AuthSavePersisted();
    }
    return true;
}

bool AuthDeleteUser(const char* username)
{
    bool deleted = false;
    bool was_session_user = false;
    bool should_persist = false;
    AuthRole role = AuthRole::Guest;
    char name_copy[kAuthNameMax] = {};

    {
        duetos::sync::SpinLockGuard guard(g_auth_lock);
        Account* a = FindAccountLocked(username);
        if (a == nullptr)
        {
            return false;
        }
        if (a->role == AuthRole::Admin && CountAdminsLocked() <= 1)
        {
            return false;
        }
        // The deleted user's session ends in this same hold: a logout after
        // the lock drops could instead end a session another console opened
        // in between.
        was_session_user = g_session.active && StrEqual(g_session.name, a->name);
        if (was_session_user)
        {
            (void)EndSessionLocked();
        }
        // Its programs at the desktop as well, also when a COM1 or drsh login
        // has replaced the session since.
        if (StrEqual(g_last_local_name, a->name))
        {
            DesktopTurnOverLocked(DesktopTurnNow());
        }
        StrCopy(name_copy, a->name, kAuthNameMax);
        role = a->role;
        SecureZero(a, sizeof(Account));
        deleted = true;
        should_persist = g_initialized && !g_persist_suspended;
    }
    NotifySessionChange();

    if (!deleted)
    {
        return false;
    }

    if (was_session_user)
    {
        // The deleted user's session ended without a logout: its shell history, line buffers and console
        // output must not reach the next user. Outside g_auth_lock; the hook takes shell/console locks.
        AuthSessionWipeHook wipe = nullptr;
        {
            duetos::sync::SpinLockGuard guard(g_auth_lock);
            wipe = g_session_wipe_hook;
        }
        if (wipe != nullptr)
        {
            wipe();
        }
    }

    // RBAC memberships are keyed by name: they go with the account, or the
    // next account created under this name would inherit its roles. Runs
    // after g_auth_lock is dropped (order: never g_auth_lock -> g_rbac_lock);
    // RbacAddMembership re-checks existence after adding, so a concurrent
    // roleadd cannot leave a row behind. The account is gone either way; a
    // purge the store did not take stays marked pending in RBAC (retried on the
    // next save, and AuthAddUser refuses this name until it lands).
    if (duetos::security::RbacRemoveAllMemberships(name_copy) == duetos::security::RbacPurgeResult::PersistFailed)
    {
        KLOG_WARN("auth", "account deleted but its RBAC memberships could not be purged from the store; purge pending");
    }

    duetos::security::EventRingPublishKind(duetos::security::EventKind::AuthAccountDeleted, 0u, static_cast<u64>(role),
                                           0ULL, name_copy);
    if (was_session_user)
    {
        KLOG_INFO("auth", "session end");
    }
    if (should_persist)
    {
        (void)AuthSavePersisted();
    }
    return true;
}

bool AuthChangePassword(const char* username, const char* old_password, const char* new_password)
{
    if (!IsValidAuthString(new_password, kAuthPasswordMax, true))
    {
        return false;
    }

    // A change must change something: refuse new == old before any KDF.
    if (old_password != nullptr && StrEqual(old_password, new_password))
    {
        return false;
    }

    const u64 now_ns = NowNs();
    Account snap{};
    duetos::security::PasswordHashRecordV2 decoy_copy{};
    bool found = false;
    bool locked = false;
    bool auto_unlocked = false;
    u32 snapshot_gen = 0u;
    char name_buf[kAuthNameMax] = {};
    {
        duetos::sync::SpinLockGuard guard(g_auth_lock);
        decoy_copy = g_decoy_record;
        Account* a = FindAccountLocked(username);
        if (a != nullptr)
        {
            auto_unlocked = ExpireLockoutLocked(a, now_ns);
            locked = a->locked_until_ns != 0;
            snap = *a;
            snapshot_gen = a->password_gen;
            found = true;
            StrCopy(name_buf, a->name, kAuthNameMax);
        }
    }
    if (auto_unlocked)
    {
        duetos::security::EventRingPublishKind(duetos::security::EventKind::AuthAccountUnlocked, 0u, 0ULL,
                                               static_cast<u64>(snap.role), name_buf);
    }
    if (!found)
    {
        return false;
    }

    if (old_password != nullptr)
    {
        // Same failure accounting and lockout as AuthVerify: a locked
        // account refuses (after the KDF, so timing does not reveal the
        // lock), and a wrong old password counts toward the lockout.
        const bool old_ok = VerifyPasswordOnAccount(&snap, old_password, decoy_copy);
        if (!old_ok || locked)
        {
            SecureZero(&snap, sizeof(Account));
            if (!old_ok)
            {
                CountFailedAttempt(name_buf, now_ns);
            }
            return false;
        }
    }
    SecureZero(&snap, sizeof(Account));

    // Derive the new password hash OUTSIDE g_auth_lock.
    Account staged{};
    SetAccountPassword(&staged, new_password);
    const bool new_has_pw = staged.has_password;

    bool updated = false;
    bool should_persist = false;
    char name_copy[kAuthNameMax] = {};
    {
        duetos::sync::SpinLockGuard guard(g_auth_lock);
        Account* a = FindAccountLocked(username);
        if (a != nullptr && (old_password == nullptr || a->password_gen == snapshot_gen))
        {
            a->has_password = staged.has_password;
            a->record = staged.record;
            a->password_gen = NextPasswordGenLocked();
            a->flags = 0u;                          // a changed password is never one-time
            (void)FirstBootPasswordInForceLocked(); // wipes the retired one-time password now
            // Password change is a clean slate: zero the failure counter
            // and lift any standing lockout.
            a->failed_attempts = 0;
            a->locked_until_ns = 0;
            StrCopy(name_copy, a->name, kAuthNameMax);
            updated = true;
            should_persist = g_initialized && !g_persist_suspended;
        }
    }
    SecureZero(&staged, sizeof(Account));

    if (!updated)
    {
        return false;
    }

    duetos::security::EventRingPublishKind(duetos::security::EventKind::AuthPasswordChanged, 0u,
                                           old_password != nullptr ? 0ULL : 1ULL /*forced*/, new_has_pw ? 1ULL : 0ULL,
                                           name_copy);
    if (should_persist)
    {
        (void)AuthSavePersisted();
    }
    return true;
}

bool AuthSetRole(const char* username, AuthRole role)
{
    if (username == nullptr || static_cast<u8>(role) > static_cast<u8>(AuthRole::Admin))
    {
        return false;
    }

    bool should_persist = false;
    {
        duetos::sync::SpinLockGuard guard(g_auth_lock);
        Account* a = FindAccountLocked(username);
        if (a == nullptr)
        {
            return false;
        }
        if (a->role == AuthRole::Admin && role != AuthRole::Admin && CountAdminsLocked() <= 1)
        {
            return false;
        }
        const bool changed = (a->role != role);
        a->role = role;
        if (g_session.active && StrEqual(g_session.name, a->name))
        {
            g_session.role = role;
            SessionChangedLocked();
        }
        should_persist = changed && g_initialized && !g_persist_suspended;
    }
    NotifySessionChange();

    if (should_persist)
    {
        (void)AuthSavePersisted();
    }
    return true;
}

bool AuthUnlockUser(const char* username)
{
    bool found = false;
    bool was_locked = false;
    AuthRole role = AuthRole::Guest;
    char name_copy[kAuthNameMax] = {};

    {
        duetos::sync::SpinLockGuard guard(g_auth_lock);
        Account* a = FindAccountLocked(username);
        if (a == nullptr)
        {
            return false;
        }
        found = true;
        was_locked = a->locked_until_ns != 0;
        role = a->role;
        StrCopy(name_copy, a->name, kAuthNameMax);
        a->failed_attempts = 0;
        a->locked_until_ns = 0;
    }

    if (found && was_locked)
    {
        duetos::security::EventRingPublishKind(duetos::security::EventKind::AuthAccountUnlocked, 0u, 1ULL /*manual*/,
                                               static_cast<u64>(role), name_copy);
    }
    return found;
}

bool AuthIsLocked(const char* username)
{
    const u64 now_ns = NowNs();
    bool locked = false;
    bool auto_unlocked = false;
    AuthRole role = AuthRole::Guest;
    char name_copy[kAuthNameMax] = {};

    {
        duetos::sync::SpinLockGuard guard(g_auth_lock);
        Account* a = FindAccountLocked(username);
        if (a == nullptr)
        {
            return false;
        }
        auto_unlocked = ExpireLockoutLocked(a, now_ns);
        locked = a->locked_until_ns != 0;
        role = a->role;
        StrCopy(name_copy, a->name, kAuthNameMax);
    }

    if (auto_unlocked)
    {
        duetos::security::EventRingPublishKind(duetos::security::EventKind::AuthAccountUnlocked, 0u, 0ULL,
                                               static_cast<u64>(role), name_copy);
    }
    return locked;
}

u32 AuthAccountCount()
{
    duetos::sync::SpinLockGuard guard(g_auth_lock);
    return CountActiveAccountsLocked();
}

bool AuthAccountAt(u32 idx, AccountView* view)
{
    if (view == nullptr)
    {
        return false;
    }
    const u64 now_ns = NowNs();
    duetos::sync::SpinLockGuard guard(g_auth_lock);
    u32 seen = 0;
    for (u32 i = 0; i < kAuthMaxAccounts; ++i)
    {
        if (!g_accounts[i].in_use)
        {
            continue;
        }
        if (seen == idx)
        {
            PopulateViewLocked(&g_accounts[i], now_ns, view);
            return true;
        }
        ++seen;
    }
    return false;
}

bool AuthAccountByName(const char* username, AccountView* view)
{
    if (view == nullptr)
    {
        return false;
    }
    const u64 now_ns = NowNs();
    duetos::sync::SpinLockGuard guard(g_auth_lock);
    const Account* a = FindAccountLocked(username);
    if (a == nullptr)
    {
        return false;
    }
    PopulateViewLocked(a, now_ns, view);
    return true;
}

// ---------------------------------------------------------------------
// Persistence bridge — see auth.h header comments and
// wiki/security/Persistence.md.
//
// On-disk plaintext payload (encoded as 1 logical record inside the
// DuetSecretsFile Argon2id + ChaCha20-Poly1305 envelope):
//
//   struct AuthSnapshotPayload {
//     u8  magic[4];                   // 'D','A','U','T'
//     u32 format_version;             // = 2 (1 still loads, see below)
//     u32 account_count;              // 1..kAuthMaxAccounts
//     u32 record_size;                // = kAccountSnapshotRecordBytes (148)
//     u32 reserved[2];                // zero
//     AccountSnapshotRecord accounts[account_count];
//   };
//
//   struct AccountSnapshotRecord {
//     u8  name[kAuthNameMax];        // 32, NUL-padded
//     u8  role;                       //  1, AuthRole
//     u8  has_password;               //  1, 0/1
//     u8  flags;                      //  1, kAccountFlag* (MustChange, WeakSecret);
//                                     //     v1: reserved, must be zero
//     u8  reserved;                   //  1, zero
//     PasswordHashRecordV2 record;    // 72, algorithm-tagged KDF record
//     u64 created_ns;                 //  8
//     u64 last_login_ns;              //  8
//     u64 last_attempt_ns;            //  8
//     u64 locked_until_ns;            //  8
//     u32 failed_attempts;            //  4
//     u32 total_logins;               //  4
//   };  // 32 + 1 + 1 + 2 + 72 + 8*4 + 4*2 = 148 bytes
//
// All plaintext and scratch buffers are heap-allocated via KMalloc
// outside g_auth_lock and zero-wiped via ScopedZeroFree on every exit
// path so kernel task stack frames stay well below 2 KiB and no
// plaintext material lingers in freed heap memory.
// ---------------------------------------------------------------------

namespace
{

constexpr u8 kAuthSnapshotMagic[4] = {'D', 'A', 'U', 'T'};
// v2 seals kAccountFlag* in record byte +34. A v1 store (byte +34 reserved
// zero) predates the sealed one-time state and has no "password changed
// since install" marker, so loading it flags EVERY admin with a password
// MustChange: one forced change (for `admin`, a fresh one-time password on
// AuthInit) is the safe default, since any of them may still hold an
// earlier build's one-time password as an ordinary password.
constexpr u32 kAuthSnapshotFormatVersion = 2;
constexpr u32 kAuthSnapshotFormatVersionV1 = 1;
constexpr u32 kAuthSubHeaderBytes = 24; // magic(4) + ver(4) + count(4) + rec_size(4) + reserved(8)
constexpr u32 kAccountSnapshotRecordBytes = 148;
constexpr u32 kAuthMaxPayloadBytes = kAuthSubHeaderBytes + kAuthMaxAccounts * kAccountSnapshotRecordBytes;

static_assert(kAuthNameMax == 32, "AccountSnapshotRecord layout assumes name=32");
static_assert(sizeof(duetos::security::PasswordHashRecordV2) == 72,
              "AccountSnapshotRecord layout assumes V2 record=72");
// Every sealed save must fit AUTH.DUE's payload, or SealStoreEncode refuses it.
static_assert(kAuthMaxPayloadBytes <= duetos::security::seal::kStoreMaxPayloadBytes,
              "the account table outgrows the sealed AUTH.DUE payload");
static_assert(kAuthMaxPayloadBytes + duetos::security::kPersistenceHeaderBytes +
                      duetos::security::kPersistenceMacBytes <=
                  kAuthPersistedEnvelopeCap,
              "kAuthPersistedEnvelopeCap too small for max account table");

void StoreU32LE(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v);
    p[1] = static_cast<u8>(v >> 8);
    p[2] = static_cast<u8>(v >> 16);
    p[3] = static_cast<u8>(v >> 24);
}

void StoreU64LE(u8* p, u64 v)
{
    for (u32 i = 0; i < 8; ++i)
    {
        p[i] = static_cast<u8>(v >> (8u * i));
    }
}

u32 LoadU32LE(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8) | (static_cast<u32>(p[2]) << 16) |
           (static_cast<u32>(p[3]) << 24);
}

u64 LoadU64LE(const u8* p)
{
    u64 v = 0;
    for (u32 i = 0; i < 8; ++i)
    {
        v |= static_cast<u64>(p[i]) << (8u * i);
    }
    return v;
}

u32 ComputePayloadBytes(u32 account_count)
{
    return kAuthSubHeaderBytes + account_count * kAccountSnapshotRecordBytes;
}

bool EncodeAccount(const Account& a, u64 now_ns, u8 out[kAccountSnapshotRecordBytes])
{
    for (u32 i = 0; i < kAccountSnapshotRecordBytes; ++i)
    {
        out[i] = 0;
    }
    for (u32 i = 0; i < kAuthNameMax; ++i)
    {
        out[i] = static_cast<u8>(a.name[i]);
    }
    out[kAuthNameMax + 0] = static_cast<u8>(a.role);
    out[kAuthNameMax + 1] = a.has_password ? 1u : 0u;
    out[kAuthNameMax + 2] = a.flags;
    // [+3] reserved (already zero).
    u32 off = kAuthNameMax + 4;
    // PasswordHashRecordV2: version(4) + algorithm(4) + salt(16) + hash(32) + params(16) = 72.
    StoreU32LE(out + off, a.record.version);
    off += 4;
    StoreU32LE(out + off, static_cast<u32>(a.record.algorithm));
    off += 4;
    for (u32 i = 0; i < duetos::security::kPasswordSaltBytes; ++i)
    {
        out[off + i] = a.record.salt[i];
    }
    off += duetos::security::kPasswordSaltBytes;
    for (u32 i = 0; i < duetos::security::kPasswordHashBytes; ++i)
    {
        out[off + i] = a.record.hash[i];
    }
    off += duetos::security::kPasswordHashBytes;
    // Union: 16 bytes serialized as 4 explicit little-endian u32 words so
    // the on-disk format does not depend on host struct layout/endianness.
    if (a.record.algorithm == duetos::security::PasswordAlgorithm::Argon2id)
    {
        StoreU32LE(out + off + 0, a.record.params.argon2id.memory_kib);
        StoreU32LE(out + off + 4, a.record.params.argon2id.time_cost);
        StoreU32LE(out + off + 8, a.record.params.argon2id.parallelism);
        StoreU32LE(out + off + 12, a.record.params.argon2id.reserved);
    }
    else
    {
        StoreU32LE(out + off + 0, a.record.params.pbkdf2.iterations);
        StoreU32LE(out + off + 4, a.record.params.pbkdf2.reserved[0]);
        StoreU32LE(out + off + 8, a.record.params.pbkdf2.reserved[1]);
        StoreU32LE(out + off + 12, a.record.params.pbkdf2.reserved[2]);
    }
    off += 16;
    // Metadata.
    StoreU64LE(out + off, a.created_ns);
    off += 8;
    StoreU64LE(out + off, a.last_login_ns);
    off += 8;
    StoreU64LE(out + off, a.last_attempt_ns);
    off += 8;
    // The deadline is a time on this boot's clock (ImportPlainPayload
    // bounds it on the way in). A lockout that is over is stored as none, so it does
    // not start again on a later boot.
    const bool lock_over = a.locked_until_ns != 0 && now_ns >= a.locked_until_ns;
    StoreU64LE(out + off, lock_over ? 0u : a.locked_until_ns);
    off += 8;
    StoreU32LE(out + off, lock_over ? 0u : a.failed_attempts);
    off += 4;
    StoreU32LE(out + off, a.total_logins);
    off += 4;
    return off == kAccountSnapshotRecordBytes;
}

bool DecodeAccount(const u8 in[kAccountSnapshotRecordBytes], Account& a, u32 format_version)
{
    a = Account{};
    a.in_use = true;
    for (u32 i = 0; i < kAuthNameMax; ++i)
    {
        a.name[i] = static_cast<char>(in[i]);
    }
    a.name[kAuthNameMax - 1] = '\0';
    if (!IsValidAuthString(a.name, kAuthNameMax, false))
    {
        return false;
    }
    const u8 raw_role = in[kAuthNameMax + 0];
    if (raw_role > static_cast<u8>(AuthRole::Admin))
    {
        return false;
    }
    a.role = static_cast<AuthRole>(raw_role);
    const u8 raw_has_pw = in[kAuthNameMax + 1];
    if (raw_has_pw > 1u)
    {
        return false;
    }
    a.has_password = (raw_has_pw != 0u);
    const u8 raw_flags = in[kAuthNameMax + 2];
    if (format_version == kAuthSnapshotFormatVersionV1)
    {
        if (raw_flags != 0u)
        {
            return false; // reserved in v1
        }
        a.flags = (a.role == AuthRole::Admin && a.has_password) ? kAccountFlagMustChange : 0u;
    }
    else
    {
        if ((raw_flags & static_cast<u8>(~kAccountFlagsKnown)) != 0u)
        {
            return false; // unknown flag bits: fail closed
        }
        a.flags = raw_flags;
    }
    u32 off = kAuthNameMax + 4;
    a.record.version = LoadU32LE(in + off);
    off += 4;
    const u32 raw_alg = LoadU32LE(in + off);
    a.record.algorithm = static_cast<duetos::security::PasswordAlgorithm>(raw_alg);
    off += 4;
    for (u32 i = 0; i < duetos::security::kPasswordSaltBytes; ++i)
    {
        a.record.salt[i] = in[off + i];
    }
    off += duetos::security::kPasswordSaltBytes;
    for (u32 i = 0; i < duetos::security::kPasswordHashBytes; ++i)
    {
        a.record.hash[i] = in[off + i];
    }
    off += duetos::security::kPasswordHashBytes;
    if (a.record.algorithm == duetos::security::PasswordAlgorithm::Argon2id)
    {
        a.record.params.argon2id.memory_kib = LoadU32LE(in + off + 0);
        a.record.params.argon2id.time_cost = LoadU32LE(in + off + 4);
        a.record.params.argon2id.parallelism = LoadU32LE(in + off + 8);
        a.record.params.argon2id.reserved = LoadU32LE(in + off + 12);
    }
    else
    {
        a.record.params.pbkdf2.iterations = LoadU32LE(in + off + 0);
        a.record.params.pbkdf2.reserved[0] = LoadU32LE(in + off + 4);
        a.record.params.pbkdf2.reserved[1] = LoadU32LE(in + off + 8);
        a.record.params.pbkdf2.reserved[2] = LoadU32LE(in + off + 12);
    }
    off += 16;
    if (a.has_password)
    {
        if (a.record.version != duetos::security::kPasswordRecordV2Version)
        {
            return false;
        }
        if (a.record.algorithm != duetos::security::PasswordAlgorithm::Pbkdf2HmacSha256 &&
            a.record.algorithm != duetos::security::PasswordAlgorithm::Argon2id)
        {
            return false;
        }
    }
    else
    {
        a.record = duetos::security::PasswordHashRecordV2{};
    }
    a.created_ns = LoadU64LE(in + off);
    off += 8;
    a.last_login_ns = LoadU64LE(in + off);
    off += 8;
    a.last_attempt_ns = LoadU64LE(in + off);
    off += 8;
    a.locked_until_ns = LoadU64LE(in + off);
    off += 8;
    a.failed_attempts = LoadU32LE(in + off);
    off += 4;
    a.total_logins = LoadU32LE(in + off);
    off += 4;
    return off == kAccountSnapshotRecordBytes;
}

void EmitAuthPersistPass(const char* detail)
{
    duetos::arch::SerialWrite("[auth-persist-selftest] PASS (");
    duetos::arch::SerialWrite(detail);
    duetos::arch::SerialWrite(")\n");
}

void EmitAuthPersistFail(const char* detail)
{
    duetos::arch::SerialWrite("[auth-persist-selftest] FAIL (");
    duetos::arch::SerialWrite(detail);
    duetos::arch::SerialWrite(")\n");
    KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x2209u);
}

struct SelfTestBackendStore
{
    u8 blob[kAuthPersistedEnvelopeCap];
    u32 len;
    u32 writes;
    u32 reads;
    const char* key;
};

bool SelfTestBackendRead(const char*, u8* out, u32 cap, u32* out_len, void* ctx)
{
    auto* s = static_cast<SelfTestBackendStore*>(ctx);
    ++s->reads;
    if (s->len == 0 || s->len > cap)
    {
        return false;
    }
    for (u32 i = 0; i < s->len; ++i)
    {
        out[i] = s->blob[i];
    }
    *out_len = s->len;
    return true;
}

bool SelfTestBackendWrite(const char*, const u8* data, u32 len, void* ctx)
{
    auto* s = static_cast<SelfTestBackendStore*>(ctx);
    if (len == 0 || len > kAuthPersistedEnvelopeCap)
    {
        return false;
    }
    ++s->writes;
    for (u32 i = 0; i < len; ++i)
    {
        s->blob[i] = data[i];
    }
    s->len = len;
    return true;
}

const char* SelfTestBackendKey(void* ctx)
{
    return static_cast<SelfTestBackendStore*>(ctx)->key;
}

} // namespace

u32 AuthSnapshotEncodedSize()
{
    u32 n = 0;
    {
        duetos::sync::SpinLockGuard guard(g_auth_lock);
        n = CountActiveAccountsLocked();
    }
    if (n == 0)
    {
        return 0;
    }
    const u32 payload = ComputePayloadBytes(n);
    return duetos::security::PersistenceEncodedSize(1, payload);
}

namespace
{

// Encode the account table into `plain` (kAuthMaxPayloadBytes). Caller holds
// g_auth_lock, so the table the caller checked is the table encoded.
bool EncodeSnapshotPlainLocked(u8* plain, u32* payload_out)
{
    const u32 n = CountActiveAccountsLocked();
    if (n == 0)
    {
        return false;
    }
    const u32 payload_bytes = ComputePayloadBytes(n);
    if (payload_bytes > kAuthMaxPayloadBytes || payload_bytes > 0xFFFFu)
    {
        return false;
    }

    u32 off = 0;
    for (u32 i = 0; i < 4; ++i)
    {
        plain[off++] = kAuthSnapshotMagic[i];
    }
    StoreU32LE(plain + off, kAuthSnapshotFormatVersion);
    off += 4;
    StoreU32LE(plain + off, n);
    off += 4;
    StoreU32LE(plain + off, kAccountSnapshotRecordBytes);
    off += 4;
    StoreU32LE(plain + off, 0);
    off += 4;
    StoreU32LE(plain + off, 0);
    off += 4;

    const u64 now_ns = NowNs();
    bool encode_ok = true;
    for (u32 i = 0; i < kAuthMaxAccounts; ++i)
    {
        if (!g_accounts[i].in_use)
        {
            continue;
        }
        if (!EncodeAccount(g_accounts[i], now_ns, plain + off))
        {
            encode_ok = false;
            break;
        }
        off += kAccountSnapshotRecordBytes;
    }
    KASSERT(encode_ok && off == payload_bytes, "auth/persist", "payload encoder size drift");
    *payload_out = payload_bytes;
    return true;
}

// Defined after AuthImportSnapshot.
bool ImportPlainPayload(const u8* plain, u32 record_size);

// Seal an encoded payload (Argon2id; never under g_auth_lock).
bool SealSnapshotPlain(const u8* plain, u32 payload_bytes, const char* password, const AuthSnapshotParams& params,
                       u8* out, u32 out_capacity, u32* out_len)
{
    const usize raw_pw_len = StrLen(password);
    if (raw_pw_len == 0 || raw_pw_len > static_cast<usize>(~u32{0}))
    {
        return false;
    }
    duetos::security::PersistenceParams pp{};
    pp.memory_kib = params.memory_kib;
    pp.time_cost = params.time_cost;
    pp.parallelism = params.parallelism;
    return duetos::security::PersistenceEncode(plain, 1, payload_bytes, password, static_cast<u32>(raw_pw_len), pp, out,
                                               out_capacity, out_len);
}

} // namespace

bool AuthExportSnapshot(const char* password, const AuthSnapshotParams& params, u8* out, u32 out_capacity, u32* out_len)
{
    if (password == nullptr || out == nullptr || password[0] == '\0')
    {
        return false;
    }

    // Heap-allocate plaintext staging buffer outside g_auth_lock so stack
    // frames stay well below 2 KiB and Argon2id scratch never crowds the stack.
    u8* plain = static_cast<u8*>(duetos::mm::KMalloc(kAuthMaxPayloadBytes));
    if (plain == nullptr)
    {
        return false;
    }
    ScopedZeroFree plain_guard{plain, kAuthMaxPayloadBytes};

    u32 payload_bytes = 0;
    {
        duetos::sync::SpinLockGuard guard(g_auth_lock);
        if (!EncodeSnapshotPlainLocked(plain, &payload_bytes))
        {
            return false;
        }
    }
    return SealSnapshotPlain(plain, payload_bytes, password, params, out, out_capacity, out_len);
}

bool AuthImportSnapshot(const char* password, const u8* in, u32 in_len)
{
    if (password == nullptr || in == nullptr)
    {
        return false;
    }
    const usize raw_pw_len = StrLen(password);
    if (raw_pw_len == 0 || raw_pw_len > static_cast<usize>(~u32{0}))
    {
        return false;
    }
    const u32 pw_len = static_cast<u32>(raw_pw_len);

    // Heap-allocate both plaintext payload and scratch account table outside
    // g_auth_lock, with automatic SecureZero + KFree on every exit path.
    u8* plain = static_cast<u8*>(duetos::mm::KMalloc(kAuthMaxPayloadBytes));
    if (plain == nullptr)
    {
        return false;
    }
    ScopedZeroFree plain_guard{plain, kAuthMaxPayloadBytes};

    u32 record_count = 0;
    u32 record_size = 0;
    if (!duetos::security::PersistenceDecode(in, in_len, password, pw_len, plain, kAuthMaxPayloadBytes, &record_count,
                                             &record_size))
    {
        return false;
    }
    if (record_count != 1)
    {
        return false;
    }
    return ImportPlainPayload(plain, record_size);
}

namespace
{

// Validate a decrypted account payload and, only if every record decodes,
// replace the live table with it (the session ends). Shared by the
// public-key envelope and the sealed store.
bool ImportPlainPayload(const u8* plain, u32 record_size)
{
    if (record_size < kAuthSubHeaderBytes || record_size > kAuthMaxPayloadBytes)
    {
        return false;
    }

    for (u32 i = 0; i < 4; ++i)
    {
        if (plain[i] != kAuthSnapshotMagic[i])
        {
            return false;
        }
    }
    const u32 ver = LoadU32LE(plain + 4);
    if (ver != kAuthSnapshotFormatVersion && ver != kAuthSnapshotFormatVersionV1)
    {
        return false;
    }
    const u32 account_count = LoadU32LE(plain + 8);
    const u32 rec_size = LoadU32LE(plain + 12);
    if (account_count == 0 || account_count > kAuthMaxAccounts)
    {
        return false;
    }
    if (rec_size != kAccountSnapshotRecordBytes)
    {
        return false;
    }
    if (ComputePayloadBytes(account_count) != record_size)
    {
        return false;
    }

    const usize scratch_bytes = sizeof(Account) * kAuthMaxAccounts;
    Account* scratch = static_cast<Account*>(duetos::mm::KMalloc(scratch_bytes));
    if (scratch == nullptr)
    {
        return false;
    }
    ScopedZeroFree scratch_guard{scratch, scratch_bytes};
    SecureZero(scratch, scratch_bytes);

    u32 admin_count = 0;
    u32 off = kAuthSubHeaderBytes;
    for (u32 i = 0; i < account_count; ++i)
    {
        if (!DecodeAccount(plain + off, scratch[i], ver))
        {
            return false;
        }
        // Reject duplicate usernames inside a crafted snapshot.
        for (u32 prev = 0; prev < i; ++prev)
        {
            if (StrEqual(scratch[prev].name, scratch[i].name))
            {
                return false;
            }
        }
        if (scratch[i].role == AuthRole::Admin)
        {
            ++admin_count;
        }
        off += kAccountSnapshotRecordBytes;
    }
    if (admin_count == 0)
    {
        return false;
    }

    // A stored lockout deadline is a since-boot time of the boot that saved
    // it; this boot's clock started again at zero. Taken as it is, it could
    // refuse the right password for as long as that boot had been up. No
    // lockout lasts longer than kAuthLockoutDurationNs from now.
    const u64 latest_deadline = NowNs() + kAuthLockoutDurationNs;

    // Atomic commit under g_auth_lock after full authentication & validation.
    {
        duetos::sync::SpinLockGuard guard(g_auth_lock);
        for (u32 i = 0; i < kAuthMaxAccounts; ++i)
        {
            g_accounts[i] = scratch[i];
            if (g_accounts[i].in_use)
            {
                if (g_accounts[i].locked_until_ns > latest_deadline)
                {
                    g_accounts[i].locked_until_ns = latest_deadline;
                }
                g_accounts[i].password_gen = NextPasswordGenLocked();
                // The table was replaced: a name may now be another account.
                g_accounts[i].account_id = NextAccountIdLocked();
            }
        }
        SecureZero(&g_session, sizeof(Session));
        SessionChangedLocked();
        // The account whose programs are on the desktop may not exist any more.
        DesktopTurnOverLocked(DesktopTurnNow());
    }
    NotifySessionChange();
    return true;
}

} // namespace

void AuthSetSessionChangeHook(AuthSessionChangeHook hook)
{
    duetos::sync::SpinLockGuard guard(g_auth_lock);
    g_session_change_hook = hook;
}

void AuthSetDesktopEndHook(AuthDesktopEndHook hook)
{
    duetos::sync::SpinLockGuard guard(g_auth_lock);
    g_desktop_end_hook = hook;
}

void AuthEndDesktopTurn(u64 turn)
{
    {
        duetos::sync::SpinLockGuard guard(g_auth_lock);
        DesktopTurnOverLocked(turn);
    }
    NotifySessionChange();
}

void AuthSetSessionWipeHook(AuthSessionWipeHook hook)
{
    duetos::sync::SpinLockGuard guard(g_auth_lock);
    g_session_wipe_hook = hook;
}

void AuthSetPersistenceBackend(const AuthPersistenceBackend* backend)
{
    duetos::sync::SpinLockGuard guard(g_auth_lock);
    if (backend == nullptr)
    {
        g_has_custom_backend = false;
        g_custom_backend = AuthPersistenceBackend{};
        return;
    }
    g_custom_backend = *backend;
    g_has_custom_backend = true;
}

bool AuthSavePersisted()
{
    const bool ok = SavePersistedImpl(false);
    bool newly_failed = false;
    {
        duetos::sync::SpinLockGuard guard(g_auth_lock);
        newly_failed = !ok && !g_last_save_failed;
        g_last_save_failed = !ok;
        if (!ok)
        {
            ++g_save_failure_count;
        }
    }
    if (newly_failed)
    {
        KLOG_WARN("auth", "account store save failed; the change is in RAM only until a save succeeds");
    }
    return ok;
}

bool AuthLastSaveFailed()
{
    duetos::sync::SpinLockGuard guard(g_auth_lock);
    return g_last_save_failed;
}

u32 AuthSaveFailureCount()
{
    duetos::sync::SpinLockGuard guard(g_auth_lock);
    return g_save_failure_count;
}

namespace
{

// `replace_unreadable`: the admin recovery path. Writes over a blocked
// (unreadable) store and lifts the block only once the write succeeded,
// all under the persist mutex so no other save interleaves.
bool SavePersistedImpl(bool replace_unreadable, const ReplaceAuthority* authority)
{
    AuthPersistMutexGuard persist_guard;
    return SavePersistedHeld(replace_unreadable, authority);
}

// SavePersistedImpl's body; the caller holds g_auth_persist_mutex.
bool SavePersistedHeld(bool replace_unreadable, const ReplaceAuthority* authority)
{
    // Allocations first: nothing may allocate under g_auth_lock.
    u8* plain = static_cast<u8*>(duetos::mm::KMalloc(kAuthMaxPayloadBytes));
    if (plain == nullptr)
    {
        return false;
    }
    ScopedZeroFree plain_guard{plain, kAuthMaxPayloadBytes};
    // Heap-allocate the envelope buffer outside g_auth_lock so Argon2id's
    // scratch chain never crowds the kernel task stack.
    u8* envelope = static_cast<u8*>(duetos::mm::KMalloc(kAuthPersistedEnvelopeCap));
    if (envelope == nullptr)
    {
        return false;
    }
    ScopedZeroFree env_guard{envelope, kAuthPersistedEnvelopeCap};

    u32 payload_bytes = 0;
    SealedMode sealed_mode = SealedMode::None;
    AuthSealedStore sealed{};
    {
        duetos::sync::SpinLockGuard guard(g_auth_lock);
        if (g_persist_blocked && !replace_unreadable)
        {
            return false; // keep the unreadable store as it is
        }
        // Replacement: the deciding check, made under the persist mutex so no
        // other save interleaves between it and the write, and under the same
        // g_auth_lock hold as the account-table snapshot, so the table
        // written is exactly the table present when the admin's authority
        // was confirmed (no account change slips in between).
        if (authority != nullptr && !g_persist_blocked)
        {
            *authority->refusal = AuthReplaceResult::NotBlocked;
            return false;
        }
        if (authority != nullptr &&
            (!g_session.active || g_session.role != AuthRole::Admin || g_session.channel != authority->channel ||
             !StrEqual(g_session.name, authority->admin_name)))
        {
            *authority->refusal = AuthReplaceResult::SessionChanged;
            return false;
        }
        if (g_sealed_mode == SealedMode::Unavailable)
        {
            return false; // a locked sealed store: never write anywhere else
        }
        sealed_mode = g_sealed_mode;
        sealed = g_sealed_store;
        if (!EncodeSnapshotPlainLocked(plain, &payload_bytes))
        {
            return false;
        }
    }

    if (sealed_mode == SealedMode::Attached)
    {
        // The durable sealed store is the only target once attached.
        const bool sealed_ok = sealed.save != nullptr && sealed.save(sealed.ctx, plain, payload_bytes);
        if (sealed_ok && replace_unreadable)
        {
            duetos::sync::SpinLockGuard guard(g_auth_lock);
            g_persist_blocked = false;
            g_sealed_store_unusable = false; // the RAM table is now the durable one
        }
        return sealed_ok;
    }

    const u32 needed = duetos::security::PersistenceEncodedSize(1, payload_bytes);
    if (needed == 0 || needed > kAuthPersistedEnvelopeCap)
    {
        return false;
    }

    bool has_custom = false;
    AuthPersistenceBackend backend{};
    SnapshotBackend(&has_custom, &backend);
    char boot_key_buf[kAuthBootKeyHexChars + 1] = {};
    const char* seal_key = ResolveWriteSealKey(has_custom, backend, boot_key_buf);
    if (seal_key == nullptr)
    {
        return false; // unseeded RNG and no custom key: never seal under a constant
    }

    AuthSnapshotParams params{};
    params.memory_kib = 16;
    params.time_cost = 1;
    params.parallelism = 1;
    u32 written = 0;
    bool ok = SealSnapshotPlain(plain, payload_bytes, seal_key, params, envelope, kAuthPersistedEnvelopeCap, &written);
    SecureZero(boot_key_buf, sizeof(boot_key_buf));
    if (ok && written > 0 && written <= kAuthPersistedEnvelopeCap)
    {
        if (has_custom)
        {
            ok = (backend.write != nullptr) && backend.write(kAuthPersistedPath, envelope, written, backend.ctx);
        }
        else
        {
            ok = DefaultBackendWrite(kAuthPersistedPath, envelope, written);
        }
    }
    else
    {
        ok = false;
    }
    if (ok && replace_unreadable)
    {
        duetos::sync::SpinLockGuard guard(g_auth_lock);
        g_persist_blocked = false;
    }
    return ok;
}

} // namespace

bool AuthSyncPersisted()
{
    return AuthSavePersisted();
}

namespace
{

PersistLoad LoadPersistedImpl()
{
    AuthPersistMutexGuard persist_guard;

    SealedMode sealed_mode = SealedMode::None;
    AuthSealedStore sealed{};
    {
        duetos::sync::SpinLockGuard guard(g_auth_lock);
        sealed_mode = g_sealed_mode;
        sealed = g_sealed_store;
    }
    if (sealed_mode == SealedMode::Unavailable)
    {
        return PersistLoad::Unreadable; // locked: never read the public-key store instead
    }
    if (sealed_mode == SealedMode::Attached)
    {
        u8* plain = static_cast<u8*>(duetos::mm::KMalloc(kAuthMaxPayloadBytes));
        if (plain == nullptr)
        {
            return PersistLoad::Unreadable;
        }
        ScopedZeroFree plain_guard{plain, kAuthMaxPayloadBytes};
        u32 len = 0;
        const AuthSealedLoad r = (sealed.load != nullptr) ? sealed.load(sealed.ctx, plain, kAuthMaxPayloadBytes, &len)
                                                          : AuthSealedLoad::IoError;
        if (r == AuthSealedLoad::NoStore)
        {
            return PersistLoad::NoStore;
        }
        return (r == AuthSealedLoad::Ok && ImportPlainPayload(plain, len)) ? PersistLoad::Restored
                                                                           : PersistLoad::Unreadable;
    }

    bool has_custom = false;
    AuthPersistenceBackend backend{};
    SnapshotBackend(&has_custom, &backend);
    char boot_key_buf[kAuthBootKeyHexChars + 1] = {};
    bool key_is_public = false;
    const char* seal_key = ResolveReadSealKey(has_custom, backend, boot_key_buf, &key_is_public);
    ScopedStackZero key_guard{boot_key_buf, sizeof(boot_key_buf)};

    u8* envelope = static_cast<u8*>(duetos::mm::KMalloc(kAuthPersistedEnvelopeCap));
    if (envelope == nullptr)
    {
        return PersistLoad::Unreadable; // could not look: never overwrite blindly
    }
    ScopedZeroFree env_guard{envelope, kAuthPersistedEnvelopeCap};

    u32 read_len = 0;
    AuthStoreRead read = AuthStoreRead::NotFound;
    if (has_custom)
    {
        // GAP: the custom backend's bool read cannot say "exists but unreadable", so false counts as
        // absent - revisit when a real custom backend (TPM-sealed store) defines a tri-state read.
        const bool got = (backend.read != nullptr) &&
                         backend.read(kAuthPersistedPath, envelope, kAuthPersistedEnvelopeCap, &read_len, backend.ctx);
        read = !got ? AuthStoreRead::NotFound : AuthStoreClassifyNode(true, false, read_len, kAuthPersistedEnvelopeCap);
    }
    else
    {
        read = DefaultBackendRead(kAuthPersistedPath, envelope, kAuthPersistedEnvelopeCap, &read_len);
    }
    if (read == AuthStoreRead::NotFound)
    {
        return PersistLoad::NoStore;
    }
    if (read == AuthStoreRead::Unreadable)
    {
        return PersistLoad::Unreadable;
    }
    if (!AuthImportSnapshot(seal_key, envelope, read_len))
    {
        return PersistLoad::Unreadable;
    }
    if (key_is_public)
    {
        // Adopted under the public constant: anyone could have written it.
        duetos::sync::SpinLockGuard guard(g_auth_lock);
        g_restored_public_key = true;
    }
    return PersistLoad::Restored;
}

} // namespace

bool AuthLoadPersisted()
{
    return LoadPersistedImpl() == PersistLoad::Restored;
}

bool AuthPersistenceBlocked()
{
    duetos::sync::SpinLockGuard guard(g_auth_lock);
    return g_persist_blocked;
}

bool AuthAccountTableBlocked()
{
    duetos::sync::SpinLockGuard guard(g_auth_lock);
    return DurableAccountTableBlockedLocked();
}

AuthReplaceResult AuthReplaceUnreadableStore(AuthChannel from, const char* password)
{
    char admin_name[kAuthNameMax] = {};
    bool table_was_blocked = false;
    {
        duetos::sync::SpinLockGuard guard(g_auth_lock);
        if (!g_persist_blocked)
            return AuthReplaceResult::NotBlocked;
        table_was_blocked = DurableAccountTableBlockedLocked();
        if (!g_session.active || g_session.role != AuthRole::Admin)
            return AuthReplaceResult::NotAdmin;
        // A network shell never destroys the kept store, whoever is logged in.
        if (from == AuthChannel::Remote || g_session.channel == AuthChannel::Remote)
            return AuthReplaceResult::RemoteRefused;
        // Same rule as the guard prompt (GuardPromptAcceptsChannel): only the
        // console that owns the admin session may destroy the kept store.
        if (g_session.channel != from)
            return AuthReplaceResult::WrongChannel;
        StrCopy(admin_name, g_session.name, kAuthNameMax);
    }
    // Re-authenticate the session's own admin. A wrong password counts
    // toward that account's lockout like any failed login.
    if (password == nullptr || !VerifyImpl(admin_name, password, false))
    {
        KLOG_WARN("auth", "unreadable auth store NOT replaced: admin password re-entry failed");
        return AuthReplaceResult::BadPassword;
    }
    // The session may have ended, switched user or moved console while the
    // (slow) password hash ran: SavePersistedImpl re-checks it under the
    // persist mutex before writing. The block is lifted inside it only after
    // the write.
    AuthReplaceResult refusal = AuthReplaceResult::SaveFailed;
    const ReplaceAuthority authority{admin_name, from, &refusal};
    if (!SavePersistedImpl(true, &authority))
    {
        if (refusal == AuthReplaceResult::SaveFailed)
            KLOG_WARN("auth", "replacing the unreadable auth store failed; persistence stays blocked");
        return refusal;
    }
    KLOG_WARN("auth", "admin replaced the unreadable auth store with the current accounts");
    // aux1 = 1: auth store replaced and persistence resumed (tag = admin).
    duetos::security::EventRingPublishKind(duetos::security::EventKind::PersistenceModeChanged, 0u, 1ULL, 0ULL,
                                           admin_name);
    // RBAC saves were refused while the account table was blocked, so RBAC.DUE
    // lacks this boot's role changes (a roledel / userdel would be undone by the
    // next boot). The RAM tables are now the durable ones: write the live RBAC
    // table, which also retires the purge marks it covers. On failure the marks
    // stay, and the next RBAC change or create of a marked name retries; the
    // caller is told, since RBAC.DUE still holds the pre-block roles.
    if (table_was_blocked && !duetos::security::RbacSyncPersisted())
    {
        KLOG_WARN("auth", "auth store replaced but the RBAC store could not be rewritten; retried on the next change");
        return AuthReplaceResult::ReplacedRbacUnsaved;
    }
    return AuthReplaceResult::Replaced;
}

AuthSealedAttach AuthAttachSealedStore(const AuthSealedStore& store)
{
    AuthSealedAttach result = AuthSealedAttach::Blocked;
    bool flagged_admins = false;
    {
        AuthPersistMutexGuard persist_guard;
        u8* plain = static_cast<u8*>(duetos::mm::KMalloc(kAuthMaxPayloadBytes));
        ScopedZeroFree plain_guard{plain, kAuthMaxPayloadBytes};
        u32 len = 0;
        AuthSealedLoad load = AuthSealedLoad::IoError;
        if (plain != nullptr && store.load != nullptr && store.save != nullptr)
        {
            load = store.load(store.ctx, plain, kAuthMaxPayloadBytes, &len);
        }
        {
            duetos::sync::SpinLockGuard guard(g_auth_lock);
            g_sealed_store = store;
            g_sealed_mode = SealedMode::Attached;
        }
        if (load == AuthSealedLoad::Ok && ImportPlainPayload(plain, len))
        {
            // A block set by AuthInit protected the public-key store, which
            // the sealed store supersedes.
            duetos::sync::SpinLockGuard guard(g_auth_lock);
            g_persist_blocked = false;
            result = AuthSealedAttach::Restored;
        }
        else if (load == AuthSealedLoad::NoStore)
        {
            {
                duetos::sync::SpinLockGuard guard(g_auth_lock);
                if (g_restored_public_key)
                {
                    // Same rule as the v1 decode: a forgeable source never
                    // carries an admin password over unchanged.
                    for (u32 i = 0; i < kAuthMaxAccounts; ++i)
                    {
                        Account& a = g_accounts[i];
                        if (a.in_use && a.role == AuthRole::Admin && a.has_password)
                        {
                            a.flags = static_cast<u8>(a.flags | kAccountFlagMustChange);
                            flagged_admins = true;
                        }
                    }
                }
                // The block protected the public-key store, which the sealed
                // store supersedes; this write does not touch it.
                g_persist_blocked = false;
            }
            result = SavePersistedHeld(false, nullptr) ? AuthSealedAttach::Migrated : AuthSealedAttach::MigrationFailed;
        }
        {
            duetos::sync::SpinLockGuard guard(g_auth_lock);
            if (result != AuthSealedAttach::Restored && result != AuthSealedAttach::Migrated)
            {
                g_persist_blocked = true; // RAM-only; the store is kept as it is
            }
            g_sealed_store_unusable = result == AuthSealedAttach::Blocked;
        }
    }

    if (result == AuthSealedAttach::Restored)
    {
        // As AuthInit does for a restored store: the seeded one-time password
        // is void, a passwordless guest is disabled, and an admin still on a
        // one-time password from an earlier boot gets a fresh one (saved).
        {
            duetos::sync::SpinLockGuard guard(g_auth_lock);
            SecureZero(g_first_boot_pw, sizeof(g_first_boot_pw));
            g_first_boot_pw_active = false;
            g_first_boot_admin_gen = 0u;
        }
        DisablePasswordlessGuest();
        RotateAdminIfSelfTestCredential();
    }
    if (flagged_admins)
    {
        KLOG_WARN("auth", "migrated a public-key auth store into the sealed store: admin passwords must be changed");
    }
    return result;
}

void AuthSealedStoreUnavailable()
{
    AuthPersistMutexGuard persist_guard;
    duetos::sync::SpinLockGuard guard(g_auth_lock);
    g_sealed_mode = SealedMode::Unavailable;
    g_sealed_store = AuthSealedStore{};
    g_persist_blocked = true;
    g_sealed_store_unusable = false;
}

#if defined(DUETOS_HOST_TEST)
void AuthSealedResetForTest()
{
    AuthPersistMutexGuard persist_guard;
    duetos::sync::SpinLockGuard guard(g_auth_lock);
    g_sealed_mode = SealedMode::None;
    g_sealed_store = AuthSealedStore{};
    g_sealed_store_unusable = false;
}

u32 AuthRamStoreCopyForTest(u8* out, u32 cap)
{
    duetos::sync::SpinLockGuard guard(g_auth_lock);
    if (out == nullptr || g_fallback_sealed_len == 0 || g_fallback_sealed_len > cap)
    {
        return 0;
    }
    for (u32 i = 0; i < g_fallback_sealed_len; ++i)
    {
        out[i] = g_fallback_sealed_blob[i];
    }
    return g_fallback_sealed_len;
}

bool AuthRamStoreSetForTest(const u8* data, u32 len)
{
    if (data == nullptr || len == 0 || len > kAuthPersistedEnvelopeCap)
    {
        return false;
    }
    duetos::sync::SpinLockGuard guard(g_auth_lock);
    for (u32 i = 0; i < len; ++i)
    {
        g_fallback_sealed_blob[i] = data[i];
    }
    g_fallback_sealed_len = len;
    return true;
}
#endif

void AuthClearPersistedForTest()
{
    AuthPersistMutexGuard persist_guard;

    {
        duetos::sync::SpinLockGuard guard(g_auth_lock);
        g_fallback_sealed_len = 0;
        SecureZero(g_fallback_sealed_blob, kAuthPersistedEnvelopeCap);
        SecureZero(g_boot_seal_key, sizeof(g_boot_seal_key));
        g_boot_seal_key_ready = false;
    }
#if !defined(DUETOS_HOST_TEST)
    (void)duetos::fs::RamVolUnlink(kAuthPersistedPath);
    (void)duetos::fs::RamVolUnlink("/system/secrets/auth.duet.tmp");
#endif
}

void AuthPersistSelfTest()
{
    // The reload legs need a sealed /system/secrets/auth.duet, and sealing
    // fails closed on an unseeded entropy pool (persistence.cpp).
    if (!duetos::core::RandomIsSeeded())
    {
        duetos::arch::SerialWrite("[auth-persist-selftest] SKIP (entropy pool not seeded; sealing fails closed)\n");
        return;
    }
    char admin_pw[kFirstBootPasswordChars + 8];
    if (!SelfTestAdminPassword(admin_pw, sizeof(admin_pw)))
    {
        // Restored store holding an operator password: nothing to prove
        // against, and the probe must not disturb the operator's store.
        duetos::arch::SerialWrite("[auth-persist-selftest] SKIP (restored store, admin credential unknown)\n");
        return;
    }
    if (AuthAccountTableBlocked())
    {
        duetos::arch::SerialWrite("[auth-persist-selftest] SKIP (auth store unusable: no account can be created)\n");
        return;
    }
    auto cleanup_default = []()
    {
        AuthSetPersistenceBackend(nullptr);
        AccountView tmp{};
        if (AuthAccountByName("w22probe", &tmp))
        {
            (void)AuthDeleteUser("w22probe");
        }
        if (AuthAccountByName("w22cust", &tmp))
        {
            (void)AuthDeleteUser("w22cust");
        }
        (void)AuthUnlockUser("admin");
    };

    // Part A: Real default persistence path (/system/secrets/auth.duet).
    // Add user -> mutate role + password -> simulated reboot (AuthInit) ->
    // verify survival -> delete probe user cleanly.
    if (!AuthAddUser("w22probe", "w22-init-pw", AuthRole::User))
    {
        cleanup_default();
        EmitAuthPersistFail("add-probe");
        return;
    }
    if (!AuthSetRole("w22probe", AuthRole::Admin))
    {
        cleanup_default();
        EmitAuthPersistFail("set-role");
        return;
    }
    if (!AuthChangePassword("w22probe", "w22-init-pw", "w22-rot-pw"))
    {
        cleanup_default();
        EmitAuthPersistFail("change-pw");
        return;
    }

    // Simulated reboot: AuthInit wipes in-memory state, seeds defaults, and
    // reloads the sealed snapshot from /system/secrets/auth.duet.
    AuthInit();

    AccountView v{};
    if (!AuthAccountByName("w22probe", &v) || v.role != AuthRole::Admin || !v.has_password)
    {
        cleanup_default();
        EmitAuthPersistFail("reload-account");
        return;
    }
    if (AuthVerify("w22probe", "w22-init-pw"))
    {
        cleanup_default();
        EmitAuthPersistFail("old-pw-accepted");
        return;
    }
    if (!AuthVerify("w22probe", "w22-rot-pw"))
    {
        cleanup_default();
        EmitAuthPersistFail("rotated-pw-rejected");
        return;
    }
    if (AuthPasswordChangeRequired("admin"))
    {
        // Admin was sealed holding an unchanged one-time password: the
        // reboot must have retired it and issued a fresh one.
        if (SelfTestVerifyAdmin(admin_pw))
        {
            cleanup_default();
            EmitAuthPersistFail("stale-one-time-password-accepted");
            return;
        }
        (void)AuthUnlockUser("admin");
        if (!SelfTestAdminPassword(admin_pw, sizeof(admin_pw)))
        {
            cleanup_default();
            EmitAuthPersistFail("one-time-password-reissue");
            return;
        }
    }
    if (!SelfTestVerifyAdmin(admin_pw))
    {
        cleanup_default();
        EmitAuthPersistFail("admin-reload-verify");
        return;
    }
    if (!AuthDeleteUser("w22probe"))
    {
        cleanup_default();
        EmitAuthPersistFail("cleanup-delete");
        return;
    }

    // Part B: Custom backend wrong-key & tampered-ciphertext fail-closed check
    // (heap-allocated so stack frame remains tiny).
    auto* store = static_cast<SelfTestBackendStore*>(duetos::mm::KMalloc(sizeof(SelfTestBackendStore)));
    if (store == nullptr)
    {
        cleanup_default();
        EmitAuthPersistFail("store-alloc");
        return;
    }
    ScopedZeroFree store_guard{store, sizeof(SelfTestBackendStore)};
    SecureZero(store, sizeof(SelfTestBackendStore));
    store->key = "w22-auth-selftest-key-A";

    AuthPersistenceBackend backend{&SelfTestBackendRead, &SelfTestBackendWrite, &SelfTestBackendKey, store};
    AuthSetPersistenceBackend(&backend);

    if (!AuthAddUser("w22cust", "w22-cust-pw", AuthRole::User) || store->len < 64u || store->writes == 0u)
    {
        cleanup_default();
        EmitAuthPersistFail("custom-persist");
        return;
    }

    // Wrong key MUST fail closed without disturbing live table.
    store->key = "w22-auth-selftest-key-B";
    if (AuthLoadPersisted() || !AuthAccountByName("w22cust", &v))
    {
        cleanup_default();
        EmitAuthPersistFail("wrong-key");
        return;
    }

    // Tampered ciphertext MUST fail closed without disturbing live table.
    store->key = "w22-auth-selftest-key-A";
    store->blob[store->len - 20u] = static_cast<u8>(store->blob[store->len - 20u] ^ 0x80u);
    if (AuthLoadPersisted() || !AuthAccountByName("w22cust", &v))
    {
        cleanup_default();
        EmitAuthPersistFail("tamper-load");
        return;
    }

    // Simulated reboot against tampered blob MUST fail closed to clean
    // defaults, keep the bad store and save nothing (persistence blocked).
    duetos::arch::SerialWrite("[auth-persist-selftest] next 'auth store unreadable' WARN is the deliberate tamper\n");
    AuthInit();
    if (!AuthPersistenceBlocked() || AuthSavePersisted() || !SelfTestAdminPassword(admin_pw, sizeof(admin_pw)) ||
        AuthAccountByName("w22cust", &v) || AuthAccountCount() != 2u || !SelfTestVerifyAdmin(admin_pw))
    {
        cleanup_default();
        EmitAuthPersistFail("tamper-reboot-fallback");
        return;
    }

    // Restore default backend and reload clean default persisted store.
    AuthSetPersistenceBackend(nullptr);
    AuthInit();
    (void)AuthUnlockUser("admin");
    if (AuthPersistenceBlocked() || AuthAccountByName("w22probe", &v) || !AuthAccountByName("admin", &v) ||
        !AuthAccountByName("guest", &v))
    {
        EmitAuthPersistFail("post-restore");
        return;
    }

    SecureZero(admin_pw, sizeof(admin_pw));
    EmitAuthPersistPass("seal-reload-tamper-failclosed");
}

void AuthSnapshotSelfTest()
{
    // Sealing fails closed on an unseeded entropy pool (persistence.cpp);
    // PersistenceSelfTest covers that refusal, so there is nothing to
    // round-trip here until RDRAND/RDSEED or a credited hardware RNG.
    if (!duetos::core::RandomIsSeeded())
    {
        duetos::arch::SerialWrite("[auth-snapshot-selftest] SKIP (entropy pool not seeded; sealing fails closed)\n");
        return;
    }
    // Seed-state has admin/guest already (AuthInit ran). Add a
    // probe slot so we can tell whether import reverted a runtime
    // mutation.
    char admin_pw[kFirstBootPasswordChars + 8];
    if (!SelfTestAdminPassword(admin_pw, sizeof(admin_pw)))
    {
        duetos::arch::SerialWrite("[auth-snapshot-selftest] SKIP (restored store, admin credential unknown)\n");
        return;
    }
    if (AuthAccountTableBlocked())
    {
        duetos::arch::SerialWrite("[auth-snapshot-selftest] SKIP (auth store unusable: no account can be created)\n");
        return;
    }
    KASSERT(AuthAddUser("snapseed", "snapseed-pw", AuthRole::User), "auth/snapshot",
            "self-test: failed to seed snapseed");

    // Export.
    AuthSnapshotParams params{};
    params.memory_kib = 32;
    params.time_cost = 2;
    params.parallelism = 1;
    constexpr u32 kEnvelopeBytes = 4096;
    u8* envelope = static_cast<u8*>(duetos::mm::KMalloc(kEnvelopeBytes));
    KASSERT(envelope != nullptr, "auth/snapshot", "self-test: envelope alloc failed");
    ScopedZeroFree env_guard{envelope, kEnvelopeBytes};
    u32 written = 0;
    KASSERT(AuthExportSnapshot("snap-password", params, envelope, kEnvelopeBytes, &written), "auth/snapshot",
            "self-test: export failed");
    KASSERT(written > 0 && written <= kEnvelopeBytes, "auth/snapshot", "self-test: export wrote bogus length");

    // Mutate live table: delete snapseed, add a different account.
    KASSERT(AuthDeleteUser("snapseed"), "auth/snapshot", "self-test: failed to delete snapseed");
    KASSERT(AuthAddUser("postsnap", "postsnap-pw", AuthRole::User), "auth/snapshot",
            "self-test: failed to add postsnap");
    AccountView v{};
    KASSERT(AuthAccountByName("postsnap", &v), "auth/snapshot", "self-test: postsnap missing pre-import");
    KASSERT(!AuthAccountByName("snapseed", &v), "auth/snapshot", "self-test: snapseed should be gone pre-import");

    // Import — should restore the pre-mutation state.
    KASSERT(AuthImportSnapshot("snap-password", envelope, written), "auth/snapshot",
            "self-test: import rejected its own envelope");
    KASSERT(AuthAccountByName("snapseed", &v), "auth/snapshot", "self-test: snapseed missing post-import");
    KASSERT(!AuthAccountByName("postsnap", &v), "auth/snapshot",
            "self-test: postsnap survived import (mutation not reverted)");
    KASSERT(AuthVerify("snapseed", "snapseed-pw"), "auth/snapshot",
            "self-test: snapseed Argon2id record didn't round-trip through snapshot");
    KASSERT(SelfTestVerifyAdmin(admin_pw), "auth/snapshot", "self-test: admin record didn't round-trip");
    SecureZero(admin_pw, sizeof(admin_pw));

    // Wrong password rejects.
    KASSERT(!AuthImportSnapshot("wrong-password", envelope, written), "auth/snapshot",
            "self-test: wrong password accepted on import");

    // Tampered envelope rejects.
    {
        u8* bad = static_cast<u8*>(duetos::mm::KMalloc(kEnvelopeBytes));
        KASSERT(bad != nullptr, "auth/snapshot", "self-test: bad-buf alloc failed");
        ScopedZeroFree bad_guard{bad, kEnvelopeBytes};
        for (u32 i = 0; i < written; ++i)
        {
            bad[i] = envelope[i];
        }
        bad[written - 1u] = static_cast<u8>(bad[written - 1u] ^ 0x01u);
        KASSERT(!AuthImportSnapshot("snap-password", bad, written), "auth/snapshot",
                "self-test: tampered envelope accepted on import");
    }

    // Cleanup — restore the canonical seed state so subsequent
    // tests see what AuthInit produced.
    KASSERT(AuthDeleteUser("snapseed"), "auth/snapshot", "self-test: cleanup delete failed");

    KLOG_INFO("auth", "snapshot self-test OK");
}

void AuthLazyMigrationSelfTest()
{
    namespace sec = duetos::security;
    // Seed a probe with the default (Argon2id) path so the slot
    // and metadata exist, then surgically replace the record with
    // a PBKDF2-tagged V2 record that hashes the same plaintext
    // password. This simulates a record imported from a legacy
    // V1 / V2-PBKDF2 snapshot.
    if (AuthAccountTableBlocked())
    {
        duetos::arch::SerialWrite("[auth-lazy-selftest] SKIP (auth store unusable: no account can be created)\n");
        return;
    }
    const char* pw = "lazy-up-pw";
    const u32 pw_len = BoundedStrLenU32(pw);
    KASSERT(AuthAddUser("lazyprobe", pw, AuthRole::User), "auth/lazy-migrate", "self-test: failed to add lazyprobe");

    // Construct a PBKDF2 V2 record outside g_auth_lock.
    sec::PasswordHashRecordV2 legacy{};
    legacy.version = sec::kPasswordRecordV2Version;
    legacy.algorithm = sec::PasswordAlgorithm::Pbkdf2HmacSha256;
    for (u32 i = 0; i < sec::kPasswordSaltBytes; ++i)
    {
        legacy.salt[i] = static_cast<u8>(0xC0u ^ i);
    }
    legacy.params.pbkdf2.iterations = sec::PasswordDefaultIterations();
    for (u32 i = 0; i < 3; ++i)
    {
        legacy.params.pbkdf2.reserved[i] = 0;
    }
    sec::PasswordHashRecord v1{};
    v1.algorithm = sec::PasswordAlgorithm::Pbkdf2HmacSha256;
    v1.iterations = legacy.params.pbkdf2.iterations;
    for (u32 i = 0; i < sec::kPasswordSaltBytes; ++i)
    {
        v1.salt[i] = legacy.salt[i];
    }
    sec::PasswordHashCreateExplicit(pw, pw_len, legacy.salt, legacy.params.pbkdf2.iterations, &v1);
    for (u32 i = 0; i < sec::kPasswordHashBytes; ++i)
    {
        legacy.hash[i] = v1.hash[i];
    }

    Account snap{};
    sec::PasswordHashRecordV2 decoy_copy{};
    bool injected = false;
    {
        duetos::sync::SpinLockGuard guard(g_auth_lock);
        decoy_copy = g_decoy_record;
        Account* a = FindAccountLocked("lazyprobe");
        if (a != nullptr)
        {
            a->record = legacy;
            a->password_gen = NextPasswordGenLocked();
            snap = *a;
            injected = true;
        }
    }
    KASSERT(injected, "auth/lazy-migrate", "self-test: probe missing post-add");
    KASSERT(snap.record.algorithm == sec::PasswordAlgorithm::Pbkdf2HmacSha256, "auth/lazy-migrate",
            "self-test: failed to inject PBKDF2 record");

    // Sanity: the injected PBKDF2 record actually verifies against
    // the correct password.
    KASSERT(VerifyPasswordOnAccount(&snap, pw, decoy_copy), "auth/lazy-migrate",
            "self-test: injected PBKDF2 record failed direct verify");
    SecureZero(&snap, sizeof(Account));

    // Drive the upgrade through AuthVerify.
    KASSERT(AuthVerify("lazyprobe", pw), "auth/lazy-migrate", "self-test: AuthVerify rejected pre-upgrade record");
    sec::PasswordAlgorithm post_alg = sec::PasswordAlgorithm::Pbkdf2HmacSha256;
    {
        duetos::sync::SpinLockGuard guard(g_auth_lock);
        const Account* a = FindAccountLocked("lazyprobe");
        if (a != nullptr)
        {
            post_alg = a->record.algorithm;
        }
    }
    KASSERT(post_alg == sec::PasswordAlgorithm::Argon2id, "auth/lazy-migrate",
            "self-test: record algorithm did NOT flip to Argon2id after successful verify");

    // After the flip, the same password should still verify (now
    // through the Argon2id arm).
    KASSERT(AuthVerify("lazyprobe", pw), "auth/lazy-migrate", "self-test: post-upgrade Argon2id record didn't verify");
    // Wrong password still rejects.
    KASSERT(!AuthVerify("lazyprobe", "wrong"), "auth/lazy-migrate",
            "self-test: post-upgrade record accepted wrong password");

    // Cleanup.
    KASSERT(AuthDeleteUser("lazyprobe"), "auth/lazy-migrate", "self-test: cleanup delete failed");

    KLOG_INFO("auth", "lazy-migration self-test OK");
}

void AuthSelfTest()
{
    // Boot self-tests run inside the self-test credential window
    // (kBootSelfTests builds only); see AuthEndBootSelfTestWindow.
    // A restored store holding an operator password closes the window
    // (AuthInit): the positive admin check is then skipped, not failed.
    char admin_pw[kFirstBootPasswordChars + 8];
    if (SelfTestAdminPassword(admin_pw, sizeof(admin_pw)))
    {
        if (!SelfTestVerifyAdmin(admin_pw))
        {
            Panic("auth", "self-test: current admin credential rejected");
        }
    }
    else
    {
        duetos::arch::SerialWrite("[auth-selftest] admin positive check SKIP (restored store, credential unknown)\n");
    }
    SecureZero(admin_pw, sizeof(admin_pw));
    if (AuthVerify("admin", "wrong"))
    {
        Panic("auth", "self-test: wrong password for admin accepted");
    }
    if (AuthVerify("nobody", "x"))
    {
        Panic("auth", "self-test: unknown account accepted");
    }
    // Guest is seeded disabled (A-S3): no empty-password login.
    if (AuthVerify("guest", ""))
    {
        Panic("auth", "self-test: passwordless guest login accepted");
    }
    AccountView v{};
    if (!AuthAccountByName("admin", &v) || !v.has_password)
    {
        Panic("auth", "self-test: admin account view missing has_password");
    }
    if (!AuthAccountByName("guest", &v) || !v.has_password)
    {
        Panic("auth", "self-test: guest account is not disabled (no password record)");
    }
    // The guest probe above counted one failure; keep the seed state clean.
    (void)AuthUnlockUser("guest");

    if (AuthAccountTableBlocked())
    {
        duetos::arch::SerialWrite("[auth-selftest] lockout leg SKIP (auth store unusable: no account can be "
                                  "created)\n");
        KLOG_INFO("auth", "self-test OK");
        return;
    }
    // Lockout state machine: drive a probe account through the
    // threshold, confirm it locks, confirm AuthUnlockUser releases
    // it, confirm a successful verify after unlock zeros the
    // failure counter.
    if (!AuthAddUser("probe", "p4ss", AuthRole::User))
    {
        Panic("auth", "self-test: failed to seed probe account");
    }
    for (u32 i = 0; i < kAuthLockoutThreshold; ++i)
    {
        if (AuthVerify("probe", "wrong"))
        {
            Panic("auth", "self-test: probe accepted wrong password during lockout drive");
        }
    }
    if (!AuthIsLocked("probe"))
    {
        Panic("auth", "self-test: probe failed to lock after threshold");
    }
    if (AuthVerify("probe", "p4ss"))
    {
        Panic("auth", "self-test: locked probe accepted correct password");
    }
    if (!AuthUnlockUser("probe"))
    {
        Panic("auth", "self-test: AuthUnlockUser refused known account");
    }
    if (AuthIsLocked("probe"))
    {
        Panic("auth", "self-test: probe still reports locked after unlock");
    }
    if (!AuthVerify("probe", "p4ss"))
    {
        Panic("auth", "self-test: unlocked probe rejected correct password");
    }
    if (!AuthAccountByName("probe", &v) || v.failed_attempts != 0 || v.total_logins == 0)
    {
        Panic("auth", "self-test: probe metadata wrong after success");
    }
    if (!AuthDeleteUser("probe"))
    {
        Panic("auth", "self-test: failed to delete probe account");
    }

    KLOG_INFO("auth", "self-test OK");
}

} // namespace duetos::core
