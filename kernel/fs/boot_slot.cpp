#include "fs/boot_slot.h"

#include "core/panic.h"
#include "log/klog.h"
#include "sync/spinlock.h"
#include "util/compiler.h"
#include "util/types.h"

namespace duetos::fs::boot_slot
{

namespace
{

bool IEqRange(const char* a, const u8* b, u64 len)
{
    u64 i = 0;
    for (; i < len; ++i)
    {
        char ca = a[i];
        if (ca == '\0')
            return false;
        char cb = static_cast<char>(b[i]);
        if (ca >= 'A' && ca <= 'Z')
            ca = char(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z')
            cb = char(cb - 'A' + 'a');
        if (ca != cb)
            return false;
    }
    return a[i] == '\0';
}

bool ParseSlotStrict(const u8* val, u64 len, bool allow_invalid, Slot* out_slot)
{
    if (len == 1)
    {
        char c = static_cast<char>(val[0]);
        if (c >= 'A' && c <= 'Z')
            c = char(c - 'A' + 'a');
        if (c == 'a')
        {
            *out_slot = Slot::kA;
            return true;
        }
        if (c == 'b')
        {
            *out_slot = Slot::kB;
            return true;
        }
        if (c == '?' && allow_invalid)
        {
            *out_slot = Slot::kInvalid;
            return true;
        }
        return false;
    }
    if (allow_invalid && (IEqRange("invalid", val, len) || IEqRange("none", val, len)))
    {
        *out_slot = Slot::kInvalid;
        return true;
    }
    return false;
}

void SecureWipe(u8* p, u64 n)
{
    volatile u8* vp = p;
    for (u64 i = 0; i < n; ++i)
        vp[i] = 0u;
}

DUETOS_NO_SANITIZE_WRAP inline u32 Rotr32(u32 x, u32 n)
{
    return (x >> n) | (x << (32u - n));
}

// Self-contained freestanding SHA-256 (FIPS 180-4) and HMAC-SHA256 (RFC 2104)
// so boot_slot.cpp carries zero extra link dependencies for minimal host tests.
constexpr u32 kSha256K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

struct Sha256Ctx
{
    u32 h[8];
    u8 block[64];
    u32 block_len;
    u64 total_len;
};

DUETOS_NO_SANITIZE_WRAP void Sha256Compress(Sha256Ctx* ctx, const u8 blk[64])
{
    u32 w[64];
    for (u32 i = 0; i < 16; ++i)
    {
        w[i] = (static_cast<u32>(blk[i * 4u + 0u]) << 24u) | (static_cast<u32>(blk[i * 4u + 1u]) << 16u) |
               (static_cast<u32>(blk[i * 4u + 2u]) << 8u) | static_cast<u32>(blk[i * 4u + 3u]);
    }
    for (u32 i = 16; i < 64; ++i)
    {
        const u32 s0 = Rotr32(w[i - 15], 7u) ^ Rotr32(w[i - 15], 18u) ^ (w[i - 15] >> 3u);
        const u32 s1 = Rotr32(w[i - 2], 17u) ^ Rotr32(w[i - 2], 19u) ^ (w[i - 2] >> 10u);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    u32 a = ctx->h[0];
    u32 b = ctx->h[1];
    u32 c = ctx->h[2];
    u32 d = ctx->h[3];
    u32 e = ctx->h[4];
    u32 f = ctx->h[5];
    u32 g = ctx->h[6];
    u32 h = ctx->h[7];
    for (u32 i = 0; i < 64; ++i)
    {
        const u32 s1 = Rotr32(e, 6u) ^ Rotr32(e, 11u) ^ Rotr32(e, 25u);
        const u32 ch = (e & f) ^ ((~e) & g);
        const u32 t1 = h + s1 + ch + kSha256K[i] + w[i];
        const u32 s0 = Rotr32(a, 2u) ^ Rotr32(a, 13u) ^ Rotr32(a, 22u);
        const u32 maj = (a & b) ^ (a & c) ^ (b & c);
        const u32 t2 = s0 + maj;
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }
    ctx->h[0] += a;
    ctx->h[1] += b;
    ctx->h[2] += c;
    ctx->h[3] += d;
    ctx->h[4] += e;
    ctx->h[5] += f;
    ctx->h[6] += g;
    ctx->h[7] += h;
}

void Sha256Init(Sha256Ctx* ctx)
{
    ctx->h[0] = 0x6a09e667u;
    ctx->h[1] = 0xbb67ae85u;
    ctx->h[2] = 0x3c6ef372u;
    ctx->h[3] = 0xa54ff53au;
    ctx->h[4] = 0x510e527fu;
    ctx->h[5] = 0x9b05688cu;
    ctx->h[6] = 0x1f83d9abu;
    ctx->h[7] = 0x5be0cd19u;
    ctx->block_len = 0u;
    ctx->total_len = 0u;
}

void Sha256Update(Sha256Ctx* ctx, const u8* data, u64 len)
{
    for (u64 i = 0; i < len; ++i)
    {
        ctx->block[ctx->block_len++] = data[i];
        ++ctx->total_len;
        if (ctx->block_len == 64u)
        {
            Sha256Compress(ctx, ctx->block);
            ctx->block_len = 0u;
        }
    }
}

void Sha256Final(Sha256Ctx* ctx, u8 out[kAuthMacBytes])
{
    const u64 bit_len = ctx->total_len * 8u;
    ctx->block[ctx->block_len++] = 0x80u;
    if (ctx->block_len > 56u)
    {
        while (ctx->block_len < 64u)
            ctx->block[ctx->block_len++] = 0u;
        Sha256Compress(ctx, ctx->block);
        ctx->block_len = 0u;
    }
    while (ctx->block_len < 56u)
        ctx->block[ctx->block_len++] = 0u;
    for (u32 i = 0; i < 8u; ++i)
        ctx->block[56u + i] = static_cast<u8>((bit_len >> ((7u - i) * 8u)) & 0xFFu);
    Sha256Compress(ctx, ctx->block);
    for (u32 i = 0; i < 8u; ++i)
    {
        out[i * 4u + 0u] = static_cast<u8>((ctx->h[i] >> 24u) & 0xFFu);
        out[i * 4u + 1u] = static_cast<u8>((ctx->h[i] >> 16u) & 0xFFu);
        out[i * 4u + 2u] = static_cast<u8>((ctx->h[i] >> 8u) & 0xFFu);
        out[i * 4u + 3u] = static_cast<u8>(ctx->h[i] & 0xFFu);
    }
    SecureWipe(ctx->block, sizeof(ctx->block));
}

constexpr char kBootSlotMacDomain[] = "duetos-boot-slot-v1\n";

void ComputeSlotMac(const u8* key, u64 key_len, const u8* body, u64 body_len, u8 out[kAuthMacBytes])
{
    u8 k_block[64] = {};
    if (key_len > 64u)
    {
        Sha256Ctx kctx{};
        Sha256Init(&kctx);
        Sha256Update(&kctx, key, key_len);
        Sha256Final(&kctx, k_block);
    }
    else
    {
        for (u64 i = 0; i < key_len; ++i)
            k_block[i] = key[i];
    }

    u8 ipad[64];
    u8 opad[64];
    for (u32 i = 0; i < 64u; ++i)
    {
        ipad[i] = static_cast<u8>(k_block[i] ^ 0x36u);
        opad[i] = static_cast<u8>(k_block[i] ^ 0x5cu);
    }

    u8 inner[kAuthMacBytes];
    Sha256Ctx ictx{};
    Sha256Init(&ictx);
    Sha256Update(&ictx, ipad, sizeof(ipad));
    Sha256Update(&ictx, reinterpret_cast<const u8*>(kBootSlotMacDomain), sizeof(kBootSlotMacDomain) - 1u);
    Sha256Update(&ictx, body, body_len);
    Sha256Final(&ictx, inner);

    Sha256Ctx octx{};
    Sha256Init(&octx);
    Sha256Update(&octx, opad, sizeof(opad));
    Sha256Update(&octx, inner, sizeof(inner));
    Sha256Final(&octx, out);

    SecureWipe(k_block, sizeof(k_block));
    SecureWipe(ipad, sizeof(ipad));
    SecureWipe(opad, sizeof(opad));
    SecureWipe(inner, sizeof(inner));
}

bool DecodeHexByte(u8 hi, u8 lo, u8* out)
{
    auto nibble = [](u8 c, u8* v) -> bool
    {
        if (c >= '0' && c <= '9')
        {
            *v = static_cast<u8>(c - '0');
            return true;
        }
        if (c >= 'a' && c <= 'f')
        {
            *v = static_cast<u8>(c - 'a' + 10u);
            return true;
        }
        if (c >= 'A' && c <= 'F')
        {
            *v = static_cast<u8>(c - 'A' + 10u);
            return true;
        }
        return false;
    };
    u8 a = 0;
    u8 b = 0;
    if (!nibble(hi, &a) || !nibble(lo, &b))
        return false;
    *out = static_cast<u8>((a << 4u) | b);
    return true;
}

bool ParseUint(const u8* val, u64 len, u64* out)
{
    if (len == 0)
        return false;
    u64 v = 0;
    for (u64 i = 0; i < len; ++i)
    {
        if (val[i] < '0' || val[i] > '9')
            return false;
        const u64 d = static_cast<u64>(val[i] - '0');
        if (v > (0xFFFFFFFFFFFFFFFFull - d) / 10ull)
            return false;
        v = v * 10ull + d;
    }
    *out = v;
    return true;
}

bool IsSafeGrubHint(const char* s)
{
    if (s == nullptr || s[0] == '\0')
        return false;
    u64 len = 0;
    for (; s[len] != '\0'; ++len)
    {
        if (len >= 64)
            return false;
        const char c = s[len];
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '(' ||
                        c == ')' || c == ',' || c == '-' || c == '_';
        if (!ok)
            return false;
    }
    return true;
}

bool IsSafeGrubUuid(const char* s)
{
    if (s == nullptr || s[0] == '\0')
        return false;
    u64 len = 0;
    for (; s[len] != '\0'; ++len)
    {
        if (len >= 64)
            return false;
        const char c = s[len];
        const bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') || c == '-';
        if (!ok)
            return false;
    }
    return true;
}

u64 AppendStr(u8* buf, u64 cap, u64 pos, const char* s)
{
    while (*s != '\0')
    {
        if (pos >= cap)
            return cap;
        buf[pos++] = static_cast<u8>(*s++);
    }
    return pos;
}

u64 AppendU64(u8* buf, u64 cap, u64 pos, u64 v)
{
    char tmp[24];
    u32 n = 0;
    if (v == 0)
    {
        tmp[n++] = '0';
    }
    else
    {
        char rev[24];
        u32 r = 0;
        while (v > 0)
        {
            rev[r++] = static_cast<char>('0' + v % 10);
            v /= 10;
        }
        while (r > 0)
            tmp[n++] = rev[--r];
    }
    for (u32 i = 0; i < n; ++i)
    {
        if (pos >= cap)
            return cap;
        buf[pos++] = static_cast<u8>(tmp[i]);
    }
    return pos;
}

u64 AppendCh(u8* buf, u64 cap, u64 pos, char c)
{
    if (pos >= cap)
        return cap;
    buf[pos++] = static_cast<u8>(c);
    return pos;
}

} // namespace

State Default()
{
    State s;
    s.active = Slot::kA;
    s.pending = Slot::kInvalid;
    s.last_healthy = Slot::kA;
    s.tries_remaining = 3;
    s.valid = true;
    for (u32 i = 0; i < sizeof(s._pad); ++i)
        s._pad[i] = 0;
    s.installed_epoch = 0;
    s.pending_epoch = 0;
    return s;
}

Slot Other(Slot s)
{
    if (s == Slot::kA)
        return Slot::kB;
    if (s == Slot::kB)
        return Slot::kA;
    return Slot::kInvalid;
}

const char* Name(Slot s)
{
    switch (s)
    {
    case Slot::kA:
        return "a";
    case Slot::kB:
        return "b";
    case Slot::kInvalid:
    default:
        return "?";
    }
}

bool Parse(const u8* buf, u64 buf_len, State* out)
{
    if (out == nullptr)
        return false;
    *out = Default();
    if (buf == nullptr || buf_len == 0)
    {
        out->valid = false;
        return false;
    }

    bool saw_active = false;
    bool saw_pending = false;
    bool saw_last_healthy = false;
    bool saw_tries = false;
    bool saw_epoch = false;
    bool saw_pending_epoch = false;
    const u8* p = buf;
    const u8* end = buf + buf_len;
    auto fail = [&]() -> bool
    {
        *out = Default();
        out->valid = false;
        return false;
    };
    while (p < end)
    {
        const u8* line_start = p;
        while (p < end && *p != '\n')
            ++p;
        const u8* line_end = p;
        if (p < end)
            ++p;
        // Trim trailing whitespace + CR.
        while (line_end > line_start && (line_end[-1] == ' ' || line_end[-1] == '\t' || line_end[-1] == '\r'))
            --line_end;
        // Skip leading whitespace + comments + blanks.
        while (line_start < line_end && (*line_start == ' ' || *line_start == '\t'))
            ++line_start;
        if (line_start >= line_end || *line_start == '#')
            continue;
        // Find '='.
        const u8* eq = nullptr;
        for (const u8* q = line_start; q < line_end; ++q)
        {
            if (*q == '=')
            {
                eq = q;
                break;
            }
        }
        if (eq == nullptr)
            continue;
        const u8* k_end = eq;
        while (k_end > line_start && (k_end[-1] == ' ' || k_end[-1] == '\t'))
            --k_end;
        const u8* v_start = eq + 1;
        while (v_start < line_end && (*v_start == ' ' || *v_start == '\t'))
            ++v_start;
        const u64 k_len = static_cast<u64>(k_end - line_start);
        const u64 v_len = static_cast<u64>(line_end - v_start);

        if (IEqRange("active", line_start, k_len))
        {
            if (saw_active || !ParseSlotStrict(v_start, v_len, /*allow_invalid=*/false, &out->active))
                return fail();
            saw_active = true;
        }
        else if (IEqRange("pending", line_start, k_len))
        {
            if (saw_pending || !ParseSlotStrict(v_start, v_len, /*allow_invalid=*/true, &out->pending))
                return fail();
            saw_pending = true;
        }
        else if (IEqRange("last_healthy", line_start, k_len))
        {
            if (saw_last_healthy || !ParseSlotStrict(v_start, v_len, /*allow_invalid=*/true, &out->last_healthy))
                return fail();
            saw_last_healthy = true;
        }
        else if (IEqRange("tries_remaining", line_start, k_len))
        {
            u64 v = 0;
            if (saw_tries || !ParseUint(v_start, v_len, &v))
                return fail();
            out->tries_remaining = (v > 255) ? 255 : static_cast<u8>(v);
            saw_tries = true;
        }
        else if (IEqRange("epoch", line_start, k_len))
        {
            u64 v = 0;
            if (saw_epoch || !ParseUint(v_start, v_len, &v))
                return fail();
            out->installed_epoch = v;
            saw_epoch = true;
        }
        else if (IEqRange("pending_epoch", line_start, k_len))
        {
            u64 v = 0;
            if (saw_pending_epoch || !ParseUint(v_start, v_len, &v))
                return fail();
            out->pending_epoch = v;
            saw_pending_epoch = true;
        }
        // Unknown keys are ignored — forward-compatible with
        // future fields a future installer might add.
    }
    if (!saw_active || out->active == Slot::kInvalid)
        return fail();
    out->valid = true;
    return true;
}

u64 Serialise(const State& state, u8* buf, u64 buf_cap)
{
    if (buf == nullptr || buf_cap < 64)
        return 0;
    if (state.active == Slot::kInvalid)
        return 0;
    u64 pos = 0;
    pos = AppendStr(buf, buf_cap, pos, "# duetos boot-slot state v1\n");
    pos = AppendStr(buf, buf_cap, pos, "active=");
    pos = AppendStr(buf, buf_cap, pos, Name(state.active));
    pos = AppendStr(buf, buf_cap, pos, "\npending=");
    pos = AppendStr(buf, buf_cap, pos, Name(state.pending));
    pos = AppendStr(buf, buf_cap, pos, "\ntries_remaining=");
    pos = AppendU64(buf, buf_cap, pos, static_cast<u64>(state.tries_remaining));
    pos = AppendStr(buf, buf_cap, pos, "\nlast_healthy=");
    pos = AppendStr(buf, buf_cap, pos, Name(state.last_healthy));
    if (state.installed_epoch != 0)
    {
        pos = AppendStr(buf, buf_cap, pos, "\nepoch=");
        pos = AppendU64(buf, buf_cap, pos, state.installed_epoch);
    }
    if (state.pending_epoch != 0)
    {
        pos = AppendStr(buf, buf_cap, pos, "\npending_epoch=");
        pos = AppendU64(buf, buf_cap, pos, state.pending_epoch);
    }
    pos = AppendStr(buf, buf_cap, pos, "\n");
    return (pos >= buf_cap) ? 0 : pos;
}

State BeginInstall(const State& cur, Slot target)
{
    State next = cur;
    next.pending = target;
    next.tries_remaining = 3;
    // A new install starts without an epoch (BeginInstallWithEpoch sets
    // one); inheriting a superseded install's pending_epoch would let
    // MarkHealthy advance installed_epoch to a value nobody staged.
    next.pending_epoch = 0;
    // `last_healthy` stays as the previous active — if `target`
    // fails, that's the slot we roll back to.
    next.valid = (target == Slot::kA || target == Slot::kB);
    return next;
}

State BeginInstallWithEpoch(const State& cur, Slot target, u64 target_epoch)
{
    State next = BeginInstall(cur, target);
    if (target_epoch != 0u && cur.installed_epoch != 0u && target_epoch < cur.installed_epoch)
    {
        next.pending = Slot::kInvalid;
        next.pending_epoch = 0u;
        next.valid = false;
        return next;
    }
    next.pending_epoch = target_epoch;
    return next;
}

State MarkHealthy(const State& cur, Slot running)
{
    State next = cur;
    if (cur.pending == running)
    {
        // The pending install just booted clean — promote it.
        next.active = running;
        next.pending = Slot::kInvalid;
        next.last_healthy = running;
        next.tries_remaining = 3;
        if (cur.pending_epoch > next.installed_epoch)
            next.installed_epoch = cur.pending_epoch;
        next.pending_epoch = 0;
    }
    else if (cur.active == running)
    {
        // Steady-state boot of the active slot.
        next.last_healthy = running;
    }
    // If `running` is neither active nor pending, do nothing —
    // probably a stale state file; caller decides whether to
    // refresh.
    return next;
}

State Rollback(const State& cur)
{
    State next = cur;
    if (cur.last_healthy != Slot::kInvalid)
        next.active = cur.last_healthy;
    next.pending = Slot::kInvalid;
    next.pending_epoch = 0;
    next.tries_remaining = 3;
    return next;
}

State BeginBootAttempt(const State& cur, Slot running)
{
    const bool has_pending = (cur.pending == Slot::kA || cur.pending == Slot::kB);
    if (!has_pending || (running != Slot::kA && running != Slot::kB))
        return cur;
    State next = cur;
    if (running == cur.pending)
    {
        // Booting the pending image: spend one attempt before it can hang.
        // An exhausted budget (manual pick from the GRUB menu) is left
        // alone; MarkHealthy still promotes it if it comes up healthy.
        if (cur.tries_remaining > 0)
            next.tries_remaining = static_cast<u8>(cur.tries_remaining - 1u);
        return next;
    }
    // Running the other slot while an install is pending: the pending
    // image failed to come up this boot.
    if (cur.tries_remaining <= 1)
        return Rollback(cur);
    next.tries_remaining = static_cast<u8>(cur.tries_remaining - 1u);
    return next;
}

State BeginBootAttemptWithLoaderTries(const State& cur, Slot running, i32 loader_tries)
{
    State next = BeginBootAttempt(cur, running);
    const bool has_pending = (cur.pending == Slot::kA || cur.pending == Slot::kB);
    // Nothing to fold: no grubenv count, no install in flight, or the charge
    // above already rolled it back. GRUB's count only ever lowers the
    // record's (min), so this attempt is charged once whichever counter
    // saw it, and pre-storage deaths GRUB counted become visible here.
    if (loader_tries < 0 || !has_pending || next.pending != cur.pending)
        return next;
    if (static_cast<u32>(loader_tries) >= next.tries_remaining)
        return next;
    const bool running_other = (running == Slot::kA || running == Slot::kB) && running != cur.pending;
    if (running_other && loader_tries == 0)
        return Rollback(cur); // GRUB spent the pending budget and fell back
    next.tries_remaining = static_cast<u8>(loader_tries);
    return next;
}

namespace
{
// In-RAM current state. Default at boot; SetCurrentState replaces
// it when the bootloader hand-off lands the parsed on-disk
// state. Boot, heartbeat and shell threads read and replace this;
// g_current_lock (leaf, irqsave) makes every snapshot a whole State,
// never one torn between two writers. Nothing is called under it.
constinit State g_current = {};
constinit bool g_current_initialised = false;
constinit sync::SpinLock g_current_lock = {};
// Slot the bootloader booted (cmdline `slot=`); written once on the boot
// thread, read by the heartbeat and shell threads, so accessed atomically.
constinit u8 g_boot_running_slot = static_cast<u8>(Slot::kInvalid);

// Caller holds g_current_lock.
void EnsureInitialisedLocked()
{
    if (!g_current_initialised)
    {
        g_current = Default();
        g_current_initialised = true;
    }
}
} // namespace

State CurrentState()
{
    sync::SpinLockGuard guard(g_current_lock);
    EnsureInitialisedLocked();
    return g_current;
}

void SetCurrentState(const State& state)
{
    sync::SpinLockGuard guard(g_current_lock);
    g_current = state;
    g_current_initialised = true;
}

Slot BootRunningSlot()
{
    const u8 raw = __atomic_load_n(&g_boot_running_slot, __ATOMIC_ACQUIRE);
    return (raw == static_cast<u8>(Slot::kA) || raw == static_cast<u8>(Slot::kB)) ? static_cast<Slot>(raw)
                                                                                  : Slot::kInvalid;
}

void SetBootRunningSlot(Slot running)
{
    const Slot s = (running == Slot::kA || running == Slot::kB) ? running : Slot::kInvalid;
    __atomic_store_n(&g_boot_running_slot, static_cast<u8>(s), __ATOMIC_RELEASE);
}

const char* SlotKernelPath(Slot s)
{
    switch (s)
    {
    case Slot::kA:
        return "/boot/duetos-kernel-a.elf";
    case Slot::kB:
        return "/boot/duetos-kernel-b.elf";
    case Slot::kInvalid:
    default:
        return nullptr;
    }
}

namespace
{

// The function every menuentry calls after `multiboot2`, the same text as
// boot/grub/grub.cfg (see the comment there and
// tools/test/test-grub-heap-headroom-contract.py). Two jobs:
//
// Video mode. GRUB's `multiboot2` command overwrites `gfxpayload` with the
// kernel's Multiboot2 framebuffer request (1024x768x32, boot.S), so the
// default mode list has to be assigned after it; this is the only place that
// runs there. The list ends with GRUB's own value for that request
// ("1024x768x32,1024x768,auto"): a PC-BIOS GRUB appends ";text" at `boot`, so
// without the generic tail a VBE that has none of the 32-bpp modes would leave
// the kernel without a framebuffer.
//
// GRUB 2.12 x86_64-efi heap headroom. The multiboot2 `boot` path calls
// ExitBootServices (OVMF clears SystemTable->BootServices) and only then
// allocates the relocator's scratch arrays; with no free heap block left GRUB
// calls through the NULL pointer and OVMF reports #UD at RIP ~0x2129 before
// the kernel banner. Building and freeing a 1 MiB string after `multiboot2`
// leaves a free block big enough; it stays the last statement so that block is
// still free at `boot`. Every installed disk boots this generated file, so it
// must carry both.
constexpr const char kGrubHeapHeadroomFn[] =
    "function duetos_heap_headroom {\n"
    "    set gfxpayload=1280x800x32,1280x720x32,1024x768x32,1024x768,auto\n"
    "    set duetos_heap_pad=\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"; "
    "for duetos_heap_i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14; "
    "do set duetos_heap_pad=\"${duetos_heap_pad}${duetos_heap_pad}\"; done; "
    "unset duetos_heap_pad; unset duetos_heap_i\n"
    "}\n";

// Video setup, the same statements as boot/grub/grub.cfg: load every video
// driver and name the mode list (it sizes GRUB's menu when a graphical
// terminal is in use). The kernel's mode comes from kGrubHeapHeadroomFn; a
// `set gfxpayload=` here would be overwritten by `multiboot2`.
// tests/host/test_grub_video_mode.cpp runs this generator's output and the ISO
// file through the same model of GRUB's statement order and compares them.
constexpr const char kGrubVideoSetup[] = "insmod all_video\n"
                                         "set gfxmode=1280x800x32,1280x720x32,1024x768x32,1024x768,auto\n";

// Every generated menuentry ends with this tail: reserve the heap headroom
// after `multiboot2`, then boot. The contract test requires that no other
// literal in the generator ends an entry with a bare `boot`.
constexpr const char kGrubEntryTail[] = "\n    duetos_heap_headroom\n    boot\n}\n";

// menuentry index inside the generated grub.cfg. Slot A is always
// entry 0, slot B entry 1; the legacy single-kernel entry is 2.
char EntryIndexChar(Slot s)
{
    return (s == Slot::kB) ? '1' : '0';
}

} // namespace

// Loader-side try budget. The kernel can only charge an attempt once storage
// mounts, so a pending kernel that dies earlier (PCI, GPU, USB, storage init)
// would never spend one; GRUB therefore counts attempts itself in
// /boot/grub/grubenv (`duetos_tries`): the pending entry decrements it and
// `save_env`s it BEFORE `multiboot2`, and the top level boots the pending
// slot only while it reads 1..budget. Anything else, including no or an
// unreadable grubenv, boots the active slot (fail safe: that boot's charge
// re-persists the counter). Both commands name one fixed file on the device
// grub.cfg came from, so an entry's `set root` cannot split them.
//
// grubenv is rewritten by GRUB, so it carries no kernel MAC: its only
// authority is the try budget. It is consulted only to pick between the two
// slots the record names (pending vs active) and the kernel folds it in with
// min() (BeginBootAttemptWithLoaderTries), so a forged value can at most
// end an install early; it can never select a slot outside the record.
//
// save_env constraints. GRUB manual, "Environment block": the block is only
// writable "on a plain disk (no LVM or RAID), using a non-checksumming
// filesystem (no ZFS), and using BIOS or EFI functions (no ATA, USB or
// IEEE1275)". grub-core/commands/loadenv.c (GRUB 2.12, the loadenv.mod
// error strings checked on the dev host) rewrites the file in place through
// the disk extents it was read from and never resizes it: it refuses a
// non-disk device ("disk device required"), overlapping extents ("malformed
// file") and extents that do not cover the whole file ("sparse file not
// allowed"); several disjoint extents are accepted, so a fragmented file is
// still writable. The DuetOS ESP is plain-GPT FAT read through the
// firmware's block I/O, and the installer always writes the block at
// exactly kGrubEnvBytes (at most two 512 B clusters).
u64 GrubCfgGenerateWithRoot(const State& state, const GrubRootConfig* root_cfg, u8* buf, u64 buf_cap)
{
    if (buf == nullptr || buf_cap < 512)
        return 0;
    if (state.active != Slot::kA && state.active != Slot::kB)
        return 0;

    const char* esp_hint = "(hd0,gpt1)";
    const char* sys_hint = "(hd0,gpt2)";
    const char* esp_uuid = nullptr;
    const char* sys_uuid = nullptr;
    bool use_search = false;

    if (root_cfg != nullptr)
    {
        if (root_cfg->esp_root_hint != nullptr && root_cfg->esp_root_hint[0] != '\0')
        {
            if (!IsSafeGrubHint(root_cfg->esp_root_hint))
                return 0;
            esp_hint = root_cfg->esp_root_hint;
        }
        if (root_cfg->system_root_hint != nullptr && root_cfg->system_root_hint[0] != '\0')
        {
            if (!IsSafeGrubHint(root_cfg->system_root_hint))
                return 0;
            sys_hint = root_cfg->system_root_hint;
        }
        if (root_cfg->esp_fs_uuid != nullptr && root_cfg->esp_fs_uuid[0] != '\0')
        {
            if (!IsSafeGrubUuid(root_cfg->esp_fs_uuid))
                return 0;
            esp_uuid = root_cfg->esp_fs_uuid;
        }
        if (root_cfg->system_fs_uuid != nullptr && root_cfg->system_fs_uuid[0] != '\0')
        {
            if (!IsSafeGrubUuid(root_cfg->system_fs_uuid))
                return 0;
            sys_uuid = root_cfg->system_fs_uuid;
        }
        use_search = root_cfg->use_search_fallback || esp_uuid != nullptr || sys_uuid != nullptr;
    }

    // The slot GRUB should try first: a pending install with tries
    // left wins; otherwise the active slot. `pending` with
    // tries_remaining == 0 means the install exhausted its attempts
    // (`bootslot force-fail` writes exactly this shape) — boot the
    // active slot instead.
    Slot first = state.active;
    if ((state.pending == Slot::kA || state.pending == Slot::kB) && state.tries_remaining > 0)
        first = state.pending;

    auto append_root_clause = [&](u64 p, const char* hint, const char* uuid, const char* sentinel_file) -> u64
    {
        p = AppendStr(buf, buf_cap, p, "    set root=");
        p = AppendStr(buf, buf_cap, p, hint);
        p = AppendStr(buf, buf_cap, p, "\n");
        if (uuid != nullptr)
        {
            p = AppendStr(buf, buf_cap, p,
                          "    insmod search\n"
                          "    insmod search_fs_uuid\n"
                          "    search --no-floppy --fs-uuid --set=root --hint-bios=");
            p = AppendStr(buf, buf_cap, p, hint);
            p = AppendStr(buf, buf_cap, p, " --hint-efi=");
            p = AppendStr(buf, buf_cap, p, hint);
            p = AppendStr(buf, buf_cap, p, " ");
            p = AppendStr(buf, buf_cap, p, uuid);
            p = AppendStr(buf, buf_cap, p, "\n");
        }
        else if (use_search && sentinel_file != nullptr)
        {
            p = AppendStr(buf, buf_cap, p,
                          "    insmod search\n"
                          "    insmod search_fs_file\n"
                          "    search --no-floppy --file --set=root --hint-bios=");
            p = AppendStr(buf, buf_cap, p, hint);
            p = AppendStr(buf, buf_cap, p, " --hint-efi=");
            p = AppendStr(buf, buf_cap, p, hint);
            p = AppendStr(buf, buf_cap, p, " ");
            p = AppendStr(buf, buf_cap, p, sentinel_file);
            p = AppendStr(buf, buf_cap, p, "\n");
        }
        return p;
    };

    u64 pos = 0;
    pos = AppendStr(buf, buf_cap, pos,
                    "# DuetOS GRUB configuration — generated from the boot-slot state\n"
                    "# (/boot/duetos-slot.cfg). Regenerated on every slot-state change;\n"
                    "# do not hand-edit.\n");
    pos = AppendStr(buf, buf_cap, pos, kGrubVideoSetup);
    pos = AppendStr(buf, buf_cap, pos, kGrubHeapHeadroomFn);
    pos = AppendStr(buf, buf_cap, pos,
                    "set timeout=3\n"
                    "set default=");
    // With a pending install that has budget left, GRUB's own counter
    // decides: the static default is the ACTIVE slot and only a counter of
    // 1..budget switches to the pending one. A missing or unreadable
    // counter (no grubenv, or a crash between the grub.cfg and grubenv
    // writes of a persist) therefore boots the active slot, whose charge
    // re-persists the counter; it can never loop on the pending slot.
    //
    // The static fallback is the legacy entry alone: the other slot never
    // holds an image the record authorises without a try. While an install
    // is pending it is that install (in flight or spent), and booting it
    // after the active entry fails inside GRUB (missing kernel, bad ELF)
    // would boot it uncharged on every boot. With no install in flight it is
    // either the image a rollback rejected or the one a promotion superseded
    // (below installed_epoch); the record cannot tell which, and the kernel
    // treats a boot of it as an unknown running slot (nothing charged or
    // confirmed). Only the counter branch below, which just granted a try,
    // may put the pending slot first.
    const bool loader_counts = (first != state.active);
    const u8 loader_budget = (state.tries_remaining > kGrubEnvTriesMax) ? kGrubEnvTriesMax : state.tries_remaining;
    pos = AppendCh(buf, buf_cap, pos, EntryIndexChar(state.active));
    pos = AppendStr(buf, buf_cap, pos, "\nset fallback=\"2\"\n");
    if (loader_counts)
    {
        // One fixed file for load_env and save_env: the device grub.cfg was
        // read from ($root at the top level), captured before any entry's
        // `set root` / search can move $root elsewhere.
        pos = AppendStr(buf, buf_cap, pos, "set duetos_env=\"(${root})");
        pos = AppendStr(buf, buf_cap, pos, kGrubEnvPath);
        pos = AppendStr(buf, buf_cap, pos,
                        "\"\n"
                        "load_env -f \"${duetos_env}\" duetos_tries\n");
        for (u8 t = 1; t <= loader_budget; ++t)
        {
            pos = AppendStr(buf, buf_cap, pos, "if [ \"${duetos_tries}\" = \"");
            pos = AppendU64(buf, buf_cap, pos, t);
            pos = AppendStr(buf, buf_cap, pos, "\" ]; then set default=");
            pos = AppendCh(buf, buf_cap, pos, EntryIndexChar(first));
            pos = AppendStr(buf, buf_cap, pos, "; set fallback=\"");
            pos = AppendCh(buf, buf_cap, pos, EntryIndexChar(state.active));
            pos = AppendStr(buf, buf_cap, pos, " 2\"; fi\n");
        }
    }

    const Slot order[2] = {Slot::kA, Slot::kB};
    for (u32 i = 0; i < 2; ++i)
    {
        const Slot s = order[i];
        pos = AppendStr(buf, buf_cap, pos, "menuentry \"DuetOS (slot ");
        pos = AppendStr(buf, buf_cap, pos, Name(s));
        pos = AppendStr(buf, buf_cap, pos,
                        ")\" {\n"
                        "    insmod part_gpt\n"
                        "    insmod fat\n");
        pos = append_root_clause(pos, esp_hint, esp_uuid, kSlotStateFilePath);
        if (loader_counts && s == first)
        {
            // Spend one loader try (in the file load_env read) before
            // the kernel can die. Ascending order: each `if` sees the value
            // the previous one left, so exactly one decrement fires.
            for (u8 t = 1; t <= loader_budget; ++t)
            {
                pos = AppendStr(buf, buf_cap, pos, "    if [ \"${duetos_tries}\" = \"");
                pos = AppendU64(buf, buf_cap, pos, t);
                pos = AppendStr(buf, buf_cap, pos, "\" ]; then set duetos_tries=");
                pos = AppendU64(buf, buf_cap, pos, static_cast<u64>(t - 1u));
                pos = AppendStr(buf, buf_cap, pos, "; save_env -f \"${duetos_env}\" duetos_tries; fi\n");
            }
        }
        pos = AppendStr(buf, buf_cap, pos, "    multiboot2 ");
        pos = AppendStr(buf, buf_cap, pos, SlotKernelPath(s));
        pos = AppendStr(buf, buf_cap, pos, " slot=");
        pos = AppendStr(buf, buf_cap, pos, Name(s));
        pos = AppendStr(buf, buf_cap, pos, kGrubEntryTail);
    }
    // Legacy single-kernel entry — the system partition's
    // /boot/duetos-kernel.elf staged by the installer's sentinel
    // step. Last-resort fallback when both slot images are absent.
    // Supports configurable root hint + UUID/file search fallback
    // for multi-disk installations.
    pos = AppendStr(buf, buf_cap, pos,
                    "menuentry \"DuetOS (legacy single-kernel, system partition)\" {\n"
                    "    insmod part_gpt\n"
                    "    insmod fat\n");
    pos = append_root_clause(pos, sys_hint, sys_uuid, "/boot/duetos-kernel.elf");
    pos = AppendStr(buf, buf_cap, pos, "    multiboot2 /boot/duetos-kernel.elf");
    pos = AppendStr(buf, buf_cap, pos, kGrubEntryTail);
    return (pos >= buf_cap) ? 0 : pos;
}

u64 GrubCfgGenerate(const State& state, u8* buf, u64 buf_cap)
{
    return GrubCfgGenerateWithRoot(state, nullptr, buf, buf_cap);
}

bool GrubCfgLooksComplete(const u8* buf, u64 len)
{
    constexpr char kHeader[] = "# DuetOS GRUB configuration";
    constexpr u64 kHeaderLen = sizeof(kHeader) - 1;
    constexpr u64 kTailLen = sizeof(kGrubEntryTail) - 1;
    if (buf == nullptr || len < kHeaderLen + kTailLen || len > kGrubCfgWithRootCapacity)
        return false;
    for (u64 i = 0; i < kHeaderLen; ++i)
    {
        if (buf[i] != static_cast<u8>(kHeader[i]))
            return false;
    }
    // Every generated config ends with the last entry's tail, and a cut-off
    // copy that happens to stop at an earlier entry's tail has too few entries.
    for (u64 i = 0; i < kTailLen; ++i)
    {
        if (buf[len - kTailLen + i] != static_cast<u8>(kGrubEntryTail[i]))
            return false;
    }
    constexpr char kEntry[] = "\nmenuentry ";
    constexpr u64 kEntryLen = sizeof(kEntry) - 1;
    u32 entries = 0;
    for (u64 i = 0; i + kEntryLen <= len; ++i)
    {
        u64 k = 0;
        while (k < kEntryLen && buf[i + k] == static_cast<u8>(kEntry[k]))
            ++k;
        entries += (k == kEntryLen) ? 1u : 0u;
    }
    return entries == 3;
}

namespace
{
// GRUB's environment-block signature (grub-core/lib/envblk.c,
// GRUB_ENVBLK_SIGNATURE); the rest of the block is `name=value\n` lines and
// '#' padding up to the fixed file size.
constexpr char kGrubEnvSignature[] = "# GRUB Environment Block\n";
constexpr char kGrubEnvTriesKey[] = "duetos_tries=";

// GRUB variable names and the signature are case-sensitive (unlike the
// slot-state keys IEqRange matches).
bool BytesEqual(const char* a, const u8* b, u64 len)
{
    for (u64 i = 0; i < len; ++i)
    {
        if (static_cast<u8>(a[i]) != b[i])
            return false;
    }
    return true;
}
} // namespace

u64 GrubEnvGenerate(const State& state, u8* buf, u64 buf_cap)
{
    if (buf == nullptr || buf_cap < kGrubEnvBytes)
        return 0;
    u64 pos = AppendStr(buf, kGrubEnvBytes, 0, kGrubEnvSignature);
    if (state.pending == Slot::kA || state.pending == Slot::kB)
    {
        const u8 budget = (state.tries_remaining > kGrubEnvTriesMax) ? kGrubEnvTriesMax : state.tries_remaining;
        pos = AppendStr(buf, kGrubEnvBytes, pos, kGrubEnvTriesKey);
        pos = AppendU64(buf, kGrubEnvBytes, pos, budget);
        pos = AppendCh(buf, kGrubEnvBytes, pos, '\n');
    }
    while (pos < kGrubEnvBytes)
        buf[pos++] = '#';
    return kGrubEnvBytes;
}

i32 GrubEnvLoaderTries(const u8* buf, u64 buf_len)
{
    constexpr u64 kSigLen = sizeof(kGrubEnvSignature) - 1;
    constexpr u64 kKeyLen = sizeof(kGrubEnvTriesKey) - 1;
    if (buf == nullptr || buf_len < kSigLen || !BytesEqual(kGrubEnvSignature, buf, kSigLen))
        return -1;
    u64 p = kSigLen;
    while (p < buf_len)
    {
        u64 line_end = p;
        while (line_end < buf_len && buf[line_end] != '\n')
            ++line_end;
        if (line_end - p > kKeyLen && BytesEqual(kGrubEnvTriesKey, buf + p, kKeyLen))
        {
            u64 v = 0;
            if (line_end < buf_len && ParseUint(buf + p + kKeyLen, line_end - p - kKeyLen, &v) && v <= 255)
                return static_cast<i32>(v);
            return -1;
        }
        p = line_end + 1;
    }
    return -1;
}

u64 SerialiseAuthenticated(const State& state, const u8* key, u64 key_len, u8* buf, u64 buf_cap)
{
    if (key == nullptr || key_len < kAuthKeyBytes || buf == nullptr || buf_cap < 128u)
        return 0u;
    const u64 body_len = Serialise(state, buf, buf_cap);
    if (body_len == 0u)
        return 0u;
    constexpr u64 kMacFooterLen = 4u + (kAuthMacBytes * 2u) + 1u; // "mac=" + 64 hex + "\n"
    if (body_len > buf_cap || buf_cap - body_len < kMacFooterLen)
        return 0u;

    u8 tag[kAuthMacBytes];
    ComputeSlotMac(key, key_len, buf, body_len, tag);

    static constexpr char kHex[] = "0123456789abcdef";
    u64 pos = body_len;
    pos = AppendStr(buf, buf_cap, pos, "mac=");
    for (u32 i = 0; i < kAuthMacBytes; ++i)
    {
        pos = AppendCh(buf, buf_cap, pos, kHex[(tag[i] >> 4u) & 0xFu]);
        pos = AppendCh(buf, buf_cap, pos, kHex[tag[i] & 0xFu]);
    }
    pos = AppendCh(buf, buf_cap, pos, '\n');
    SecureWipe(tag, sizeof(tag));
    return (pos > buf_cap || pos != body_len + kMacFooterLen) ? 0u : pos;
}

bool ParseAuthenticated(const u8* buf, u64 buf_len, const u8* key, u64 key_len, State* out)
{
    if (out == nullptr)
        return false;
    *out = Default();
    out->valid = false;
    constexpr u64 kMacFooterLen = 4u + (kAuthMacBytes * 2u) + 1u; // "mac=" + 64 hex + "\n"
    if (buf == nullptr || key == nullptr || key_len < kAuthKeyBytes || buf_len <= kMacFooterLen ||
        buf_len > kAuthRecordCapacity)
        return false;

    const u64 mac_start = buf_len - kMacFooterLen;
    if (buf[mac_start - 1u] != '\n' || buf[mac_start + 0u] != 'm' || buf[mac_start + 1u] != 'a' ||
        buf[mac_start + 2u] != 'c' || buf[mac_start + 3u] != '=' || buf[buf_len - 1u] != '\n')
        return false;

    u8 expected[kAuthMacBytes];
    for (u32 i = 0; i < kAuthMacBytes; ++i)
    {
        if (!DecodeHexByte(buf[mac_start + 4u + i * 2u], buf[mac_start + 4u + i * 2u + 1u], &expected[i]))
        {
            SecureWipe(expected, sizeof(expected));
            return false;
        }
    }

    u8 computed[kAuthMacBytes];
    ComputeSlotMac(key, key_len, buf, mac_start, computed);
    u8 diff = 0u;
    for (u32 i = 0; i < kAuthMacBytes; ++i)
        diff = static_cast<u8>(diff | (computed[i] ^ expected[i]));
    SecureWipe(expected, sizeof(expected));
    SecureWipe(computed, sizeof(computed));
    if (diff != 0u)
        return false;

    return Parse(buf, mac_start, out);
}

bool LoadAuthenticatedVia(LoadFn fn, void* ctx, const u8* key, u64 key_len, State* out)
{
    if (out == nullptr)
        return false;
    *out = Default();
    out->valid = false;
    if (fn == nullptr || key == nullptr || key_len < kAuthKeyBytes)
        return false;
    u8 buf[kAuthRecordCapacity];
    const i64 n = fn(ctx, buf, sizeof(buf));
    if (n <= 0)
        return false;
    return ParseAuthenticated(buf, static_cast<u64>(n), key, key_len, out);
}

bool SaveAuthenticatedVia(SaveFn fn, void* ctx, const u8* key, u64 key_len, const State& state)
{
    if (fn == nullptr || key == nullptr || key_len < kAuthKeyBytes || state.active == Slot::kInvalid)
        return false;
    u8 buf[kAuthRecordCapacity];
    const u64 n = SerialiseAuthenticated(state, key, key_len, buf, sizeof(buf));
    if (n == 0u)
        return false;
    return fn(ctx, buf, n);
}

bool LoadVia(LoadFn fn, void* ctx, State* out)
{
    if (out == nullptr)
        return false;
    *out = Default();
    out->valid = false;
    if (fn == nullptr)
        return false;
    u8 buf[256];
    const i64 n = fn(ctx, buf, sizeof(buf));
    if (n <= 0)
        return false;
    return Parse(buf, static_cast<u64>(n), out);
}

bool SaveVia(SaveFn fn, void* ctx, const State& state)
{
    if (fn == nullptr || state.active == Slot::kInvalid)
        return false;
    u8 buf[256];
    const u64 n = Serialise(state, buf, sizeof(buf));
    if (n == 0)
        return false;
    return fn(ctx, buf, n);
}

namespace
{

// Substring scan for the self-test's cfg-content assertions.
bool Contains(const u8* hay, u64 hay_len, const char* needle)
{
    u64 needle_len = 0;
    while (needle[needle_len] != '\0')
        ++needle_len;
    if (needle_len == 0 || needle_len > hay_len)
        return false;
    for (u64 i = 0; i + needle_len <= hay_len; ++i)
    {
        u64 j = 0;
        while (j < needle_len && hay[i + j] == static_cast<u8>(needle[j]))
            ++j;
        if (j == needle_len)
            return true;
    }
    return false;
}

} // namespace

void SelfTest()
{
    // 1. Default state is self-consistent.
    State s = Default();
    if (!s.valid || s.active != Slot::kA || s.last_healthy != Slot::kA || s.pending != Slot::kInvalid)
        ::duetos::core::Panic("fs/boot_slot", "self-test: Default state wrong");
    if (Other(Slot::kA) != Slot::kB || Other(Slot::kB) != Slot::kA)
        ::duetos::core::Panic("fs/boot_slot", "self-test: Other() wrong");

    // 2. BeginInstall promotes pending.
    State after_install = BeginInstall(s, Slot::kB);
    if (after_install.active != Slot::kA || after_install.pending != Slot::kB)
        ::duetos::core::Panic("fs/boot_slot", "self-test: BeginInstall didn't set pending");

    // 3. MarkHealthy on pending → active.
    State after_healthy = MarkHealthy(after_install, Slot::kB);
    if (after_healthy.active != Slot::kB || after_healthy.pending != Slot::kInvalid ||
        after_healthy.last_healthy != Slot::kB)
        ::duetos::core::Panic("fs/boot_slot", "self-test: MarkHealthy didn't promote");

    // 4. Rollback restores last_healthy.
    State after_install_a = BeginInstall(after_healthy, Slot::kA);
    State after_rollback = Rollback(after_install_a);
    if (after_rollback.active != Slot::kB || after_rollback.pending != Slot::kInvalid)
        ::duetos::core::Panic("fs/boot_slot", "self-test: Rollback didn't restore");

    // 5. Serialise + Parse round-trip.
    u8 buf[256];
    const u64 n = Serialise(after_healthy, buf, sizeof(buf));
    if (n == 0)
        ::duetos::core::Panic("fs/boot_slot", "self-test: Serialise returned 0");
    State parsed;
    if (!Parse(buf, n, &parsed) || !parsed.valid)
        ::duetos::core::Panic("fs/boot_slot", "self-test: Parse rejected our own output");
    if (parsed.active != after_healthy.active || parsed.pending != after_healthy.pending ||
        parsed.last_healthy != after_healthy.last_healthy || parsed.tries_remaining != after_healthy.tries_remaining)
        ::duetos::core::Panic("fs/boot_slot", "self-test: round-trip lost fields");

    // 6. Parse rejects empty / bogus input cleanly.
    State junk;
    if (Parse(nullptr, 0, &junk))
        ::duetos::core::Panic("fs/boot_slot", "self-test: Parse accepted null buffer");
    if (junk.valid)
        ::duetos::core::Panic("fs/boot_slot", "self-test: Parse left junk.valid set");

    // 7. CurrentState defaults; SetCurrentState round-trips; path helpers.
    State cur = CurrentState();
    if (!cur.valid || cur.active != Slot::kA)
        ::duetos::core::Panic("fs/boot_slot", "self-test: CurrentState default wrong");
    SetCurrentState(after_healthy);
    if (CurrentState().active != Slot::kB)
        ::duetos::core::Panic("fs/boot_slot", "self-test: SetCurrentState didn't take");
    const char* path_b = SlotKernelPath(Slot::kB);
    if (path_b == nullptr || path_b[0] != '/' || SlotKernelPath(Slot::kInvalid) != nullptr)
        ::duetos::core::Panic("fs/boot_slot", "self-test: SlotKernelPath wrong");
    // Restore default for any subsequent boot consumer.
    SetCurrentState(Default());

    // 8. LoadVia + SaveVia round-trip via in-memory buffer
    //    callbacks — same shape the real FAT32 / ramfs / DuetFS
    //    integrations will use, exercised with no external FS
    //    dependency.
    struct MemBuf
    {
        u8 bytes[256];
        u64 len;
    };
    MemBuf mem = {};
    SaveFn save_fn = +[](void* c, const u8* b, u64 ln) -> bool
    {
        auto* m = static_cast<MemBuf*>(c);
        if (ln > sizeof(m->bytes))
            return false;
        for (u64 i = 0; i < ln; ++i)
            m->bytes[i] = b[i];
        m->len = ln;
        return true;
    };
    LoadFn load_fn = +[](void* c, u8* b, u64 cap) -> i64
    {
        auto* m = static_cast<MemBuf*>(c);
        const u64 want = (m->len < cap) ? m->len : cap;
        for (u64 i = 0; i < want; ++i)
            b[i] = m->bytes[i];
        return static_cast<i64>(want);
    };
    State to_save = Default();
    to_save.active = Slot::kB;
    to_save.last_healthy = Slot::kA;
    if (!SaveVia(save_fn, &mem, to_save))
        ::duetos::core::Panic("fs/boot_slot", "self-test: SaveVia failed");
    State loaded;
    if (!LoadVia(load_fn, &mem, &loaded) || !loaded.valid)
        ::duetos::core::Panic("fs/boot_slot", "self-test: LoadVia rejected round-trip");
    if (loaded.active != Slot::kB || loaded.last_healthy != Slot::kA)
        ::duetos::core::Panic("fs/boot_slot", "self-test: LoadVia lost fields");

    // 9. GrubCfgGenerate: default tracks pending-else-active, both
    //    slot entries carry their slot= cmdline, invalid input and
    //    undersized buffers are refused.
    u8 cfg[kGrubCfgCapacity];
    const u64 cfg_n = GrubCfgGenerate(Default(), cfg, sizeof(cfg));
    if (cfg_n == 0)
        ::duetos::core::Panic("fs/boot_slot", "self-test: GrubCfgGenerate(Default) returned 0");
    if (!Contains(cfg, cfg_n, "set default=0\nset fallback=\"2\"\n"))
        ::duetos::core::Panic("fs/boot_slot", "self-test: cfg default/fallback wrong for Default state");
    if (!Contains(cfg, cfg_n, "/boot/duetos-kernel-a.elf slot=a") ||
        !Contains(cfg, cfg_n, "/boot/duetos-kernel-b.elf slot=b"))
        ::duetos::core::Panic("fs/boot_slot", "self-test: cfg slot entries malformed");
    {
        // GRUB 2.12 EFI heap headroom (boot/grub/grub.cfg): the function is
        // defined once and every one of the three entries calls it between
        // `multiboot2` and `boot`.
        constexpr char kCall[] = "\n    duetos_heap_headroom\n    boot\n";
        constexpr char kDef[] = "function duetos_heap_headroom {\n";
        auto match_at = [&](u64 i, const char* needle) -> bool
        {
            for (u64 k = 0; needle[k] != '\0'; ++k)
            {
                if (i + k >= cfg_n || cfg[i + k] != static_cast<u8>(needle[k]))
                    return false;
            }
            return true;
        };
        u32 calls = 0;
        u32 defs = 0;
        for (u64 i = 0; i < cfg_n; ++i)
        {
            calls += match_at(i, kCall) ? 1u : 0u;
            defs += match_at(i, kDef) ? 1u : 0u;
        }
        if (defs != 1 || calls != 3)
            ::duetos::core::Panic("fs/boot_slot", "self-test: grub.cfg lacks GRUB EFI heap headroom");
    }
    State pending_b = BeginInstall(Default(), Slot::kB);
    const u64 cfg_pb = GrubCfgGenerate(pending_b, cfg, sizeof(cfg));
    // Pending B: active A by default, legacy only as the static fallback;
    // the counter branch moves B (then A, then legacy) to the front.
    if (cfg_pb == 0 || !Contains(cfg, cfg_pb, "set default=0\nset fallback=\"2\"\n") ||
        !Contains(cfg, cfg_pb, "then set default=1; set fallback=\"0 2\"; fi"))
        ::duetos::core::Panic("fs/boot_slot", "self-test: cfg default didn't follow pending");
    pending_b.tries_remaining = 0; // exhausted install — boot active again
    const u64 cfg_exhausted = GrubCfgGenerate(pending_b, cfg, sizeof(cfg));
    if (cfg_exhausted == 0 || !Contains(cfg, cfg_exhausted, "set default=0\nset fallback=\"2\"\n"))
        ::duetos::core::Panic("fs/boot_slot", "self-test: cfg default ignored exhausted tries");
    State invalid_active = Default();
    invalid_active.active = Slot::kInvalid;
    if (GrubCfgGenerate(invalid_active, cfg, sizeof(cfg)) != 0)
        ::duetos::core::Panic("fs/boot_slot", "self-test: cfg accepted invalid active");
    if (GrubCfgGenerate(Default(), cfg, 64) != 0)
        ::duetos::core::Panic("fs/boot_slot", "self-test: cfg accepted undersized buffer");

    // 10. GrubCfgGenerateWithRoot: UUID search, file-search fallback,
    //     custom hints, and unsafe-character rejection.
    {
        u8 root_cfg_buf[kGrubCfgWithRootCapacity];
        GrubRootConfig rcfg{};
        rcfg.esp_root_hint = "(hd1,gpt1)";
        rcfg.system_root_hint = "(hd1,gpt2)";
        rcfg.esp_fs_uuid = "CAFE-BABE";
        rcfg.system_fs_uuid = nullptr;
        rcfg.use_search_fallback = true;
        const u64 rn = GrubCfgGenerateWithRoot(Default(), &rcfg, root_cfg_buf, sizeof(root_cfg_buf));
        if (rn == 0 || !Contains(root_cfg_buf, rn, "search --no-floppy --fs-uuid --set=root") ||
            !Contains(root_cfg_buf, rn, "CAFE-BABE") || !Contains(root_cfg_buf, rn, "(hd1,gpt1)") ||
            !Contains(root_cfg_buf, rn, "search --no-floppy --file --set=root"))
            ::duetos::core::Panic("fs/boot_slot", "self-test: GrubCfgGenerateWithRoot output malformed");

        GrubRootConfig bad_cfg{};
        bad_cfg.esp_fs_uuid = "CAFE;reboot";
        if (GrubCfgGenerateWithRoot(Default(), &bad_cfg, root_cfg_buf, sizeof(root_cfg_buf)) != 0)
            ::duetos::core::Panic("fs/boot_slot", "self-test: GrubCfgGenerateWithRoot accepted injected UUID");
    }

    // 11. BeginBootAttempt: pending boots spend tries until GRUB stops
    //     selecting the pending slot; a fallback boot on the active slot
    //     with the budget spent rolls back; steady state is untouched.
    {
        State pend = BeginInstallWithEpoch(Default(), Slot::kB, 7);
        for (u32 boot = 0; boot < 3; ++boot)
            pend = BeginBootAttempt(pend, Slot::kB);
        if (pend.pending != Slot::kB || pend.tries_remaining != 0)
            ::duetos::core::Panic("fs/boot_slot", "self-test: BeginBootAttempt didn't spend pending tries");
        const u64 cfg_spent = GrubCfgGenerate(pend, cfg, sizeof(cfg));
        if (cfg_spent == 0 || !Contains(cfg, cfg_spent, "set default=0"))
            ::duetos::core::Panic("fs/boot_slot", "self-test: spent pending slot still GRUB default");
        const State rolled = BeginBootAttempt(pend, Slot::kA);
        if (rolled.active != Slot::kA || rolled.pending != Slot::kInvalid || rolled.pending_epoch != 0)
            ::duetos::core::Panic("fs/boot_slot", "self-test: BeginBootAttempt didn't roll back spent install");
        const State steady = BeginBootAttempt(Default(), Slot::kA);
        if (steady.tries_remaining != Default().tries_remaining || steady.active != Slot::kA)
            ::duetos::core::Panic("fs/boot_slot", "self-test: BeginBootAttempt touched steady state");
    }

    // 12. Authenticated HMAC-SHA256 round-trip and tamper rejection.
    {
        static constexpr u8 kTestKey[kAuthKeyBytes] = {
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe,
            0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00,
        };
        u8 auth_buf[kAuthRecordCapacity];
        const State src = BeginInstallWithEpoch(Default(), Slot::kB, 42u);
        const u64 an = SerialiseAuthenticated(src, kTestKey, sizeof(kTestKey), auth_buf, sizeof(auth_buf));
        State dst{};
        if (an == 0u || !ParseAuthenticated(auth_buf, an, kTestKey, sizeof(kTestKey), &dst) || !dst.valid ||
            dst.pending != Slot::kB || dst.pending_epoch != 42u)
            ::duetos::core::Panic("fs/boot_slot", "self-test: authenticated boot-slot round-trip failed");
        auth_buf[0] ^= 0x01u;
        if (ParseAuthenticated(auth_buf, an, kTestKey, sizeof(kTestKey), &dst) || dst.valid)
            ::duetos::core::Panic("fs/boot_slot", "self-test: authenticated boot-slot accepted tampered payload");
    }

    KLOG_INFO("fs/boot_slot", "self-test PASS");
}

} // namespace duetos::fs::boot_slot
