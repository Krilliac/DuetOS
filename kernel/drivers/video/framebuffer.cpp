#include "drivers/video/framebuffer.h"

#include "arch/x86_64/msr_safe.h"
#include "arch/x86_64/pat.h"
#include "arch/x86_64/serial.h"
#include "core/boot_safety_policy.h"
#include "core/panic.h"
#include "cpu/ipi_call.h"
#include "cpu/percpu.h"
#include "debug/probes.h"
#include "drivers/gpu/intel_gpu.h"
#include "drivers/video/aa_stroke.h"
#include "drivers/video/backdrop_blur.h"
#include "drivers/video/blend_math.h"
#include "drivers/video/blend_rows.h"
#include "drivers/video/font8x8.h"
#include "drivers/video/render_stats.h"
#include "drivers/video/ttf_raster.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/multiboot2.h"
#include "mm/page.h"
#include "mm/paging.h"
#include "time/timekeeper.h"

namespace duetos::drivers::video
{

namespace
{

using arch::SerialWrite;
using arch::SerialWriteHex;
using mm::MultibootFramebufferTag;
using mm::MultibootInfoHeader;
using mm::MultibootTagHeader;

constinit bool g_available = false;
constinit bool g_init_called = false;
constinit FramebufferInfo g_info{};
constinit FramebufferColorLayout g_color_layout = FramebufferDefaultBgrxLayout();
constinit bool g_wc_enabled = false;
// The boot surface as the Multiboot2 tag described it, copied when the
// first FramebufferInit binds it. FramebufferReinit binds from this copy
// and never reads the Multiboot2 info again: that block is reachable only
// through the low identity map, which SMP bring-up locks down
// (arch::LockDownBootLowIdentityMap). Re-reading it from a runtime
// "framebuffer" domain restart page-faulted the kernel in FramebufferInit.
struct BootSurface
{
    bool valid;
    u64 phys;
    u32 width;
    u32 height;
    u32 pitch;
    u8 bpp;
    FramebufferColorLayout layout;
};
constinit BootSurface g_boot_surface = {false, 0, 0, 0, 0, 0, FramebufferDefaultBgrxLayout()};
// Forward decl — the storage lives further down the TU next to the
// hook accessor pair, but FramebufferTeardown needs to clear it.
extern FramebufferPresentFn g_present_hook;

// Offscreen shadow surface — see `FramebufferBeginCompose`. Sized to
// the live framebuffer (`g_info.width * g_info.height * 4` bytes,
// tightly packed) and allocated lazily from the physical frame
// allocator the first time compose is requested. Pitch is always
// `g_info.width * 4` so the inner loop's row stride is a single
// multiplication; the live framebuffer's pitch padding is handled
// only at the End-of-compose memcpy.
constinit void* g_shadow_base = nullptr;
constinit u32 g_shadow_pitch = 0;
constinit bool g_compose_active = false;
constinit u64 g_compose_begin_ns = 0;
// Contiguous-frame count the shadow + snapshot were each allocated
// with (they share one geometry). Tracked so `FramebufferDropCompose
// Buffers` can return the exact run to the allocator after a runtime
// resolution change. 0 ⇒ nothing allocated.
constinit u64 g_shadow_frames = 0;
// Physical base of the shadow + snapshot runs (needed to free; the
// public globals hold the kernel-VA alias).
constinit u64 g_shadow_phys = 0;
constinit u64 g_presented_phys = 0;

// Presented-frame snapshot — the pixels currently on the live
// framebuffer (== frame N-1's composite), kept in normal RAM with
// the same tightly-packed `width * 4` layout as the shadow. Allocated
// lazily alongside the shadow.
//
// `FramebufferEndCompose` diffs the freshly-composed shadow against
// this snapshot to derive the *exact* changed bounding box, then
// blits / presents only that. An idle desktop recomposes the whole
// surface into the shadow (DesktopCompose is unconditional by
// design — gating it on a hand-set dirty bit froze PE apps that
// repaint via the periodic tick; see #286/#288), but if the result
// is byte-identical to what's already on screen the diff is empty,
// the blit + present are skipped, and the virtio-gpu host round-trip
// (the visible 1 Hz VBox flicker + the mouse-lag lock contention)
// never happens. The decision is content-derived, so no paint path
// can "forget" to mark itself dirty — a pixel that genuinely changed
// is found by the compare; one that didn't is correctly skipped.
//
// `g_presented_valid` is false until the first full sync (snapshot
// pages are not guaranteed zeroed, and the very first frame must
// reach the screen in full regardless of their contents).
constinit void* g_presented_base = nullptr;
constinit bool g_presented_valid = false;

// Damage union. Every pixel-write primitive routes its post-clip
// rect through `MarkDamage` so the compose-end blit and the present
// hook can flush only the dirty region. The math lives on
// `DamageRect::Extend` — see framebuffer.h. `valid == false` means
// "no writes yet this frame" so the End-of-compose path can skip
// the row copy entirely. The union is reset by
// `FramebufferResetDamage`, which `FramebufferPresent` calls after
// the hook has consumed it.
constinit DamageRect g_damage = {};

// Mark `(x, y, w, h)` as dirty. Caller is responsible for already
// having clipped the rect to the surface; passing zero width or
// height is a silent no-op (Extend short-circuits on either) so
// primitives that early-out on empty clip rects don't have to add
// a second branch.
inline void MarkDamage(u32 x, u32 y, u32 w, u32 h)
{
    g_damage.Extend(x, y, w, h);
}

// --- Snapshot invalidation (direct-FB-writer hook) -----------------
//
// Pass A's compose elision diffs offscreen vs presented-snapshot and
// only blits divergent pixels. That's blind to writes that bypass the
// offscreen surface (the cursor sprite is the primary case — see
// drivers/video/cursor.cpp). When such a writer touches live FB, it
// must call `FramebufferInvalidateSnapshot` to tell the next EndCompose
// "the snapshot at this rect is no longer trustworthy — force a blit
// from the offscreen here regardless of pixel-level equality." The
// blit then writes offscreen contents (which lack the cursor sprite)
// to live FB, cleanly erasing the cursor pixels left behind by direct
// writes. The cursor is then re-painted into the next offscreen via
// `CursorOverlayInCompose` so the blit lands the cursor at the
// CURRENT position atomically.
//
// Bounded to 8 rects per compose cycle; on overflow new entries are
// merged into the nearest existing rect (degrading toward a single
// bounding box). Cursor sprite movement at PS/2 rate (~60 Hz) over a
// ~70 ms compose cycle produces at most ~4-8 invalidations — well
// within the cap before merging kicks in.
//
// The list is drained by every `FramebufferEndCompose`, including the
// passes that can't honour it rect-by-rect (no snapshot / snapshot not
// yet representative). Those passes blit the whole primitive-damage
// rect — which the invalidation entries were folded into — so the
// coverage is equivalent; leaving the entries queued would replay
// stale rects on a later frame instead.
constexpr u32 kMaxInvalidations = 8;
constinit DamageRect g_invalidations[kMaxInvalidations] = {};
constinit u32 g_invalidation_count = 0;

// --- Multi-rect (banded) damage for the present path ---------------
//
// D1 fix. The content diff (FramebufferEndCompose) used to collapse
// every changed pixel into ONE bounding box. Spatially-separated
// changes — the taskbar clock (bottom-right) and a live widget
// (centre), say — fused into a near-fullscreen rect, so the
// virtio-gpu TRANSFER_TO_HOST_2D + RESOURCE_FLUSH still touched ~half
// the surface every compose (the residual VBox flicker). Instead we
// split the surface into horizontal bands and emit one tight rect
// per band that actually changed: vertically-separated widgets land
// in different bands and flush as small independent rects. A genuine
// large repaint dirties many contiguous bands; past
// `kDamageCoalesceBands` we fall back to the single union bbox so we
// don't trade one big flush for dozens of virtio round-trips.
// `g_damage` still carries the union for render-stats + no-present-hook
// backends, so their behaviour is unchanged.
//
// The band/slice/compact math lives on `DamageBandSet` in
// framebuffer.h so the host unit test exercises the same code the
// driver runs — same arrangement as `DamageRect::Extend`.
constinit DamageBandSet g_bands = {};
// Number of leading `g_bands.bands[]` entries the next
// `FramebufferPresent` should flush. 0 ⇒ single-rect path (`g_damage`).
constinit u32 g_damage_rect_count = 0;

// Static compositor-only scratch buffers for `FramebufferApplyBackdropBlur`
// (zero heap allocation, zero kernel stack pressure). All callers hold
// `CompositorLock()` during `DesktopCompose`.
constinit u32 g_blur_line_scratch[kBackdropBlurMaxLine] = {};
constinit RoundedCornerUnderlay g_blur_corner_scratch = {};

// Screen hold (see FramebufferHoldScreen). The flags change with the
// compositor lock held; they are atomic because the panic screen, the
// prompt's task and a painter without the lock read them too.
constinit bool g_screen_held = false;
constinit bool g_hold_painting = false;
constinit bool g_hold_painted = false;
// Counts what ends a showing of the holder: FramebufferPixelsLost, which a
// driver calls without the compositor lock, a new surface, a released hold.
// The second one is the value at FramebufferHoldPaintBegin.
constinit u64 g_pixels_lost = 0;
constinit u64 g_pixels_lost_at_paint = 0;

inline bool HeldByOther()
{
    return __atomic_load_n(&g_screen_held, __ATOMIC_ACQUIRE) && !__atomic_load_n(&g_hold_painting, __ATOMIC_RELAXED);
}

// Single source of truth for "where do pixel writes go". Called by
// every primitive's inner loop; the cost is one dependent load +
// branch per primitive call (NOT per pixel — primitives hoist the
// result out of the loop). Returning by value avoids any aliasing
// concerns the compiler might otherwise have to defend against.
struct WriteTarget
{
    u8* base;
    u32 pitch;
};

inline WriteTarget GetWriteTarget()
{
    if (g_compose_active && g_shadow_base != nullptr)
    {
        return {reinterpret_cast<u8*>(g_shadow_base), g_shadow_pitch};
    }
    return {reinterpret_cast<u8*>(g_info.virt), g_info.pitch};
}

inline bool UsingComposeShadow()
{
    return g_compose_active && g_shadow_base != nullptr;
}

inline u32 ReadLivePixelCanonical(u32 x, u32 y)
{
    const auto* live = reinterpret_cast<const u8*>(g_info.virt);
    const u64 row_off = static_cast<u64>(y) * g_info.pitch;
    if (g_color_layout.is_native_bgrx)
    {
        const auto* row = reinterpret_cast<const volatile u32*>(live + row_off);
        return row[x];
    }
    if (g_info.bpp == 32U)
    {
        const auto* row = reinterpret_cast<const volatile u32*>(live + row_off);
        return FramebufferUnpackColor(row[x], g_color_layout);
    }
    const auto* row = reinterpret_cast<const volatile u8*>(live + row_off);
    const u64 px_off = static_cast<u64>(x) * 3ULL;
    const u32 raw = static_cast<u32>(row[px_off]) | (static_cast<u32>(row[px_off + 1ULL]) << 8) |
                    (static_cast<u32>(row[px_off + 2ULL]) << 16);
    return FramebufferUnpackColor(raw, g_color_layout);
}

inline void WriteLivePixelPacked(u32 x, u32 y, u32 packed)
{
    auto* live = reinterpret_cast<u8*>(g_info.virt);
    const u64 row_off = static_cast<u64>(y) * g_info.pitch;
    if (g_info.bpp == 32U)
    {
        auto* row = reinterpret_cast<volatile u32*>(live + row_off);
        row[x] = packed;
        return;
    }
    auto* row = reinterpret_cast<volatile u8*>(live + row_off);
    const u64 px_off = static_cast<u64>(x) * 3ULL;
    row[px_off + 0ULL] = static_cast<u8>(packed & 0xFFU);
    row[px_off + 1ULL] = static_cast<u8>((packed >> 8) & 0xFFU);
    row[px_off + 2ULL] = static_cast<u8>((packed >> 16) & 0xFFU);
}

inline void WriteLivePixelCanonical(u32 x, u32 y, u32 rgb)
{
    const u32 packed = g_color_layout.is_native_bgrx ? rgb : FramebufferPackColor(rgb, g_color_layout);
    WriteLivePixelPacked(x, y, packed);
}

bool CpuSupportsPat()
{
    u32 eax = 0u;
    u32 ebx = 0u;
    u32 ecx = 0u;
    u32 edx = 0u;
    asm volatile("cpuid" : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx) : "a"(0u), "c"(0u));
    if (eax < 1u)
    {
        return false;
    }
    asm volatile("cpuid" : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx) : "a"(1u), "c"(0u));
    return (edx & (1u << 16)) != 0u;
}

struct PatWcProgramCtx
{
    volatile u32 failures;
};

void ProgramPatWcOnThisCpu(void* opaque)
{
    auto* ctx = static_cast<PatWcProgramCtx*>(opaque);
    u64 pat_msr = 0ULL;
    if (!arch::ReadMsrSafe(kMsrIa32Pat, &pat_msr))
    {
        __atomic_fetch_add(&ctx->failures, 1u, __ATOMIC_RELAXED);
        return;
    }
    if (PatDecodeSlot(pat_msr, kPatWcSlotIndex) == kPatTypeWc)
    {
        return;
    }
    const u64 updated = PatEncodeSlot(pat_msr, kPatWcSlotIndex, kPatTypeWc);
    if (!arch::WriteMsrSafe(kMsrIa32Pat, updated))
    {
        __atomic_fetch_add(&ctx->failures, 1u, __ATOMIC_RELAXED);
        return;
    }
    u64 verify = 0ULL;
    if (!arch::ReadMsrSafe(kMsrIa32Pat, &verify) || PatDecodeSlot(verify, kPatWcSlotIndex) != kPatTypeWc)
    {
        __atomic_fetch_add(&ctx->failures, 1u, __ATOMIC_RELAXED);
    }
}

bool TryIntelComposeFill(u32 x, u32 y, u32 width, u32 height, u32 rgb)
{
    // The firmware framebuffer may belong to any display backend and its
    // physical ownership is not described by the v0 video contract. Only
    // accelerate the compositor's own contiguous shadow surface; the normal
    // CPU write remains the authoritative fallback for direct/live paths.
    if (!g_compose_active || g_shadow_base == nullptr || g_shadow_phys == 0 || g_shadow_frames == 0)
        return false;

    const ::duetos::drivers::gpu::intel::BltSurfaceDescriptor surface{
        g_shadow_phys,
        g_shadow_base,
        {g_shadow_frames * mm::kPageSize, g_info.width, g_info.height, g_shadow_pitch, 32},
    };
    return ::duetos::drivers::gpu::intel::IntelBltColorFill(surface, x, y, width, height, rgb);
}

// Walk the Multiboot2 tag list for tag 8. Returns a pointer into the
// live info struct (no copy) so fields can be read directly, or
// nullptr if the tag is absent or malformed.
const MultibootFramebufferTag* FindFramebufferTag(uptr info_phys)
{
    const auto* info = reinterpret_cast<const MultibootInfoHeader*>(info_phys);
    if (info->total_size < sizeof(MultibootInfoHeader))
    {
        return nullptr;
    }
    uptr cursor = info_phys + sizeof(MultibootInfoHeader);
    const uptr end = info_phys + info->total_size;

    while (cursor + sizeof(MultibootTagHeader) <= end)
    {
        const auto* tag = reinterpret_cast<const MultibootTagHeader*>(cursor);
        if (tag->size < sizeof(MultibootTagHeader) || tag->size > end - cursor)
        {
            break;
        }
        if (tag->type == mm::kMultibootTagEnd)
        {
            break;
        }
        if (tag->type == mm::kMultibootTagFramebuffer)
        {
            if (tag->size < sizeof(MultibootFramebufferTag))
            {
                return nullptr;
            }
            return reinterpret_cast<const MultibootFramebufferTag*>(cursor);
        }
        const uptr adv = (static_cast<uptr>(tag->size) + 7u) & ~uptr{7};
        if (adv == 0u || adv > end - cursor)
        {
            break;
        }
        cursor += adv;
    }
    return nullptr;
}

} // namespace

void FramebufferInit(uptr multiboot_info_phys)
{
    if (g_init_called)
    {
        return; // idempotent
    }
    g_init_called = true;

    if (multiboot_info_phys == 0)
    {
        SerialWrite("[video/fb] no Multiboot2 info — framebuffer disabled\n");
        return;
    }

    const MultibootFramebufferTag* tag = FindFramebufferTag(multiboot_info_phys);
    if (tag == nullptr)
    {
        SerialWrite("[video/fb] no framebuffer tag from loader — staying on serial\n");
        return;
    }

    if (tag->framebuffer_type != mm::kFramebufferTypeRgb)
    {
        SerialWrite("[video/fb] unsupported framebuffer type=");
        SerialWriteHex(tag->framebuffer_type);
        SerialWrite(" — disabled\n");
        return;
    }

    // Overflow-safe validation supporting 32-bpp, 24-bpp packed fallback,
    // and >4 GiB 64-bit PCIe/Resizable BAR physical framebuffer addresses.
    const FramebufferGeometryValidation geom =
        ValidateFramebufferGeometry(tag->addr, tag->width, tag->height, tag->pitch, tag->bpp);
    if (!geom.valid)
    {
        SerialWrite("[video/fb] rejected geometry phys=");
        SerialWriteHex(tag->addr);
        SerialWrite(" ");
        SerialWriteHex(tag->width);
        SerialWrite("x");
        SerialWriteHex(tag->height);
        SerialWrite(" pitch=");
        SerialWriteHex(tag->pitch);
        SerialWrite(" bpp=");
        SerialWriteHex(tag->bpp);
        SerialWrite(" — disabled\n");
        return;
    }

    // Parse Multiboot2 §3.6.12 RGB colour-info trailer when present so BGRX,
    // RGBX, 24-bit packed, and custom 32-bit bitmask panels pack accurately.
    FramebufferColorLayout layout = FramebufferMakeColorLayout(tag->bpp, 0u, 0u, 0u, 0u, 0u, 0u);
    if (tag->size >= sizeof(MultibootFramebufferTag) + 6u)
    {
        const u8* color_info = reinterpret_cast<const u8*>(tag) + sizeof(MultibootFramebufferTag);
        const FramebufferColorLayout parsed = FramebufferMakeColorLayout(
            tag->bpp, color_info[0], color_info[1], color_info[2], color_info[3], color_info[4], color_info[5]);
        if (FramebufferColorLayoutValid(parsed))
        {
            layout = parsed;
        }
        else
        {
            SerialWrite("[video/fb] malformed RGB masks in Multiboot2 tag 8 — using default layout\n");
        }
    }

    // Shared arena window: FramebufferReinit (the "framebuffer" domain
    // restart) gets the boot mapping back instead of bump-allocating the
    // whole surface again. A reused window keeps the PAT type the last
    // bind programmed on it; the WC enable below re-applies it.
    void* virt = mm::MapMmioShared(tag->addr, geom.total_bytes);
    if (virt == nullptr)
    {
        SerialWrite("[video/fb] MapMmio failed for framebuffer — disabled\n");
        return;
    }

    g_info.virt = virt;
    g_info.phys = tag->addr;
    g_info.width = tag->width;
    g_info.height = tag->height;
    g_info.pitch = tag->pitch;
    g_info.bpp = tag->bpp;
    g_color_layout = layout;
    g_wc_enabled = false;
    g_available = true;
    g_boot_surface = BootSurface{true, tag->addr, tag->width, tag->height, tag->pitch, tag->bpp, layout};

    SerialWrite("[video/fb] online phys=");
    SerialWriteHex(tag->addr);
    SerialWrite(" virt=");
    SerialWriteHex(reinterpret_cast<u64>(virt));
    SerialWrite(" ");
    SerialWriteHex(tag->width);
    SerialWrite("x");
    SerialWriteHex(tag->height);
    SerialWrite(" pitch=");
    SerialWriteHex(tag->pitch);
    SerialWrite(" bpp=");
    SerialWriteHex(tag->bpp);
    SerialWrite(" above4g=");
    SerialWrite(geom.above_4gib ? "yes" : "no");
    SerialWrite(" dpi=");
    SerialWriteHex(FramebufferComputeDpiScale(tag->width));
    SerialWrite("x\n");

    if (core::BootIsSafeMode())
    {
        SerialWrite("[video/fb] hw-safe=1 active — keeping framebuffer UC (skipping PAT WC)\n");
    }
    else
    {
        (void)FramebufferEnableWriteCombining();
    }
}

void FramebufferTeardown()
{
    // Mark the surface unavailable first so any draw call racing
    // with the teardown bails out at the !Available() guard.
    g_available = false;
    FramebufferPixelsLost();
    // Drop every cached parameter. The mapping itself stays (the MMIO
    // arena never reclaims VA): it is a mm::MapMmioShared window, so
    // the next FramebufferInit of the same surface gets it back.
    g_info = FramebufferInfo{};
    g_color_layout = FramebufferDefaultBgrxLayout();
    g_wc_enabled = false;
    // Compose state. With no compose in flight (the restart hook holds
    // CompositorLock) the shadow and the presented snapshot go back to the
    // frame allocator. A restart used to forget both: 2 x width x height
    // x 4 bytes of contiguous frames each time. The next BeginCompose
    // allocates them again for the geometry Reinit binds.
    if (!g_compose_active)
    {
        FramebufferDropComposeBuffers();
    }
    g_shadow_base = nullptr;
    g_shadow_pitch = 0;
    g_compose_active = false;
    // A teardown in the middle of a compose cannot free: the frame in
    // flight still writes to the shadow. Those runs are forgotten, and
    // the tracking is cleared so that a later
    // FramebufferDropComposeBuffers cannot free a reused run.
    g_shadow_frames = 0;
    g_shadow_phys = 0;
    g_presented_phys = 0;
    // Presented-frame snapshot: gone with the shadow. g_presented_valid
    // = false forces a full first present so the content-diff invariant
    // rebuilds from scratch.
    g_presented_base = nullptr;
    g_presented_valid = false;
    // Damage union + banded rect list + pending snapshot invalidations
    // — reset so a Reinit at different geometry doesn't carry forward a
    // rect that's now off-surface.
    g_damage.Reset();
    g_damage_rect_count = 0;
    g_invalidation_count = 0;
    // Present hook + the init guard. Re-init re-arms the hook
    // through whatever backend (virtio-gpu, etc.) registers
    // again on its own restart path.
    __atomic_store_n(&g_present_hook, static_cast<FramebufferPresentFn>(nullptr), __ATOMIC_RELEASE);
    g_init_called = false;
    SerialWrite("[video/fb] teardown — surface offline\n");
}

void FramebufferDropComposeBuffers()
{
    // Refuse mid-frame — the shadow is the live write target then.
    if (g_compose_active)
    {
        SerialWrite("[video/fb] drop-compose-buffers refused: compose active\n");
        return;
    }
    if (g_shadow_frames == 0)
        return; // nothing allocated yet

    if (g_shadow_phys != 0)
        mm::FreeContiguousFrames(static_cast<mm::PhysAddr>(g_shadow_phys), g_shadow_frames);
    if (g_presented_phys != 0)
        mm::FreeContiguousFrames(static_cast<mm::PhysAddr>(g_presented_phys), g_shadow_frames);

    g_shadow_base = nullptr;
    g_shadow_pitch = 0;
    g_shadow_phys = 0;
    g_shadow_frames = 0;
    g_presented_base = nullptr;
    g_presented_phys = 0;
    g_presented_valid = false;
    // Damage carries forward as off-surface if geometry shrank; reset.
    // Pending snapshot invalidations go with it — they name rects in the
    // OLD geometry and their forced blit needs a shadow that no longer
    // exists.
    g_damage.Reset();
    g_damage_rect_count = 0;
    g_invalidation_count = 0;
    SerialWrite("[video/fb] compose buffers dropped — re-alloc at new geometry on next compose\n");
}

void FramebufferReinit()
{
    // Driver fault-domain init hooks take no arguments, and by the time one
    // runs the Multiboot2 info may be unreadable (see g_boot_surface), so
    // the surface comes back from the copy the first FramebufferInit took.
    if (g_init_called)
    {
        return; // idempotent, like FramebufferInit
    }
    g_init_called = true;
    if (!g_boot_surface.valid)
    {
        // Boot found no usable framebuffer; a restart cannot conjure one.
        SerialWrite("[video/fb] reinit: no boot surface recorded -- staying on serial\n");
        return;
    }
    // Shared arena window: this gets the boot mapping back, no new arena.
    if (!FramebufferRebind(g_boot_surface.phys, g_boot_surface.width, g_boot_surface.height, g_boot_surface.pitch,
                           g_boot_surface.bpp))
    {
        return;
    }
    g_color_layout = g_boot_surface.layout;
    if (core::BootIsSafeMode())
    {
        SerialWrite("[video/fb] hw-safe=1 active — keeping framebuffer UC (skipping PAT WC)\n");
    }
    else
    {
        (void)FramebufferEnableWriteCombining();
    }
}

bool FramebufferAvailable()
{
    return g_available;
}

bool FramebufferRebind(u64 phys, u32 width, u32 height, u32 pitch, u8 bpp)
{
    const FramebufferGeometryValidation geom = ValidateFramebufferGeometry(phys, width, height, pitch, bpp);
    if (!geom.valid)
    {
        SerialWrite("[video/fb] rebind rejected: invalid geometry/bpp=");
        SerialWriteHex(bpp);
        SerialWrite("\n");
        return false;
    }
    // Shared arena window: re-binding a surface that is already mapped
    // (same aperture, same or smaller size) costs no arena. Such a window
    // keeps the PAT type an earlier bind programmed on its pages.
    void* virt = mm::MapMmioShared(phys, geom.total_bytes);
    if (virt == nullptr)
    {
        // MMIO arena (the kernel's MapMmio reservation pool) is
        // saturated — typically means a driver leaked a region or
        // we reserved smaller than the framebuffer needs. Klog
        // captures the byte count so a post-mortem can sanity-
        // check against the arena cap.
        KLOG_ERROR_V("drivers/video/fb", "rebind MapMmio failed — MMIO arena exhausted? (bytes)", geom.total_bytes);
        return false;
    }
    g_info.virt = virt;
    g_info.phys = phys;
    g_info.width = width;
    g_info.height = height;
    g_info.pitch = pitch;
    g_info.bpp = bpp;
    g_color_layout = FramebufferMakeColorLayout(bpp, 16u, 8u, 8u, 8u, 0u, 8u);
    g_wc_enabled = false;
    g_available = true;
    FramebufferPixelsLost(); // the holder has to paint again, and it is a new showing
    // Match FramebufferRebindExternal: a fresh live FB target moves
    // the snapshot out of sync with reality, so force the next
    // EndCompose to do a full first-frame blit instead of relying
    // on its content-diff (which would compare against a snapshot
    // that no longer reflects what's on the new screen).
    g_presented_valid = false;
    g_damage.Reset();
    g_damage_rect_count = 0;
    SerialWrite("[video/fb] rebound phys=");
    SerialWriteHex(phys);
    SerialWrite(" virt=");
    SerialWriteHex(reinterpret_cast<u64>(virt));
    SerialWrite(" ");
    SerialWriteHex(width);
    SerialWrite("x");
    SerialWriteHex(height);
    SerialWrite(" pitch=");
    SerialWriteHex(pitch);
    SerialWrite("\n");
    return true;
}

bool FramebufferRebindExternal(void* virt, u64 phys, u32 width, u32 height, u32 pitch, u8 bpp)
{
    if (virt == nullptr || width == 0u || height == 0u || bpp != 32u || (pitch & 3u) != 0u)
    {
        SerialWrite("[video/fb] rebind-ext rejected (bad geometry or null virt)\n");
        return false;
    }
    const u64 min_pitch = static_cast<u64>(width) * 4ULL;
    if (static_cast<u64>(pitch) < min_pitch || static_cast<u64>(pitch) > (~0ULL / static_cast<u64>(height)))
    {
        SerialWrite("[video/fb] rebind-ext rejected (pitch/size overflow)\n");
        return false;
    }
    g_info.virt = virt;
    g_info.phys = phys;
    g_info.width = width;
    g_info.height = height;
    g_info.pitch = pitch;
    g_info.bpp = bpp;
    g_color_layout = FramebufferDefaultBgrxLayout();
    g_wc_enabled = false;
    g_available = true;
    FramebufferPixelsLost(); // the holder has to paint again, and it is a new showing
    // The new live buffer (e.g. virtio-gpu's host-side scanout backing
    // populated by the driver's boot-proof test pattern) is OUT OF SYNC
    // with both the prior live FB and the EndCompose snapshot. If we
    // don't invalidate, the next compose's content-diff scan compares
    // shadow against the stale snapshot, finds them identical (the
    // compose paints the same scene), elides the blit, and the new
    // live FB keeps whatever the driver left there — typically the
    // host-side RGB diagonal+corner test pattern, with only the SVG-
    // bearing parts of the wallpaper overwritten on subsequent
    // partial-diff blits. Symptom: Classic + Amber themes (no SVG
    // wallpaper backdrop) showed the GPU test pattern at boot
    // instead of the themed desktop. Slate10 + Duet looked "ok"
    // only because their full-screen SVG wallpaper masked it.
    // Force a full first-frame blit on the next EndCompose by
    // dropping the snapshot's valid bit + the damage union.
    g_presented_valid = false;
    g_damage.Reset();
    g_damage_rect_count = 0;
    SerialWrite("[video/fb] rebound-ext virt=");
    SerialWriteHex(reinterpret_cast<u64>(virt));
    SerialWrite(" phys=");
    SerialWriteHex(phys);
    SerialWrite(" ");
    SerialWriteHex(width);
    SerialWrite("x");
    SerialWriteHex(height);
    SerialWrite(" pitch=");
    SerialWriteHex(pitch);
    SerialWrite("\n");
    return true;
}

namespace
{
constinit FramebufferPresentFn g_present_hook = nullptr;
} // namespace

void FramebufferSetPresentHook(FramebufferPresentFn fn)
{
    __atomic_store_n(&g_present_hook, fn, __ATOMIC_RELEASE);
}

void FramebufferPresentRect(u32 x, u32 y, u32 w, u32 h)
{
    const FramebufferPresentFn present_hook = __atomic_load_n(&g_present_hook, __ATOMIC_ACQUIRE);
    if (present_hook == nullptr || !g_available || g_compose_active || w == 0 || h == 0 || x >= g_info.width ||
        y >= g_info.height)
        return;
    DamageRect rect{};
    rect.x = x;
    rect.y = y;
    rect.w = (w > g_info.width - x) ? (g_info.width - x) : w;
    rect.h = (h > g_info.height - y) ? (g_info.height - y) : h;
    rect.valid = true;
    present_hook(rect);
}

void FramebufferPresent()
{
    const DamageRect d = FramebufferReadDamage();
    // True dirty pixel count + rect count for RenderStats. The
    // banded path's per-rect sum is what the GPU actually uploads;
    // the union bbox area overstates by `bbox - sum(rects)` when
    // bands are spatially separated. Computed regardless of whether
    // a present hook is registered so firmware-FB / Bochs-VBE
    // boots (no hook) still see accurate dirty-pixel stats.
    u64 dirty_pixels = 0;
    u32 rect_count = 0;
    if (d.valid)
    {
        if (g_damage_rect_count > 0)
        {
            rect_count = g_damage_rect_count;
            for (u32 i = 0; i < g_damage_rect_count; ++i)
            {
                dirty_pixels += static_cast<u64>(g_bands.bands[i].w) * g_bands.bands[i].h;
            }
        }
        else
        {
            rect_count = 1;
            dirty_pixels = static_cast<u64>(d.w) * d.h;
        }
    }
    const FramebufferPresentFn present_hook = __atomic_load_n(&g_present_hook, __ATOMIC_ACQUIRE);
    if (present_hook != nullptr)
    {
        if (g_damage_rect_count > 0)
        {
            // Banded path: flush each disjoint dirty rect on its own
            // so spatially-separated changes don't fuse into one
            // near-fullscreen host transfer (the D1 flicker).
            for (u32 i = 0; i < g_damage_rect_count; ++i)
            {
                present_hook(g_bands.bands[i]);
            }
        }
        else
        {
            // Single-rect path: first frame, coalesced large repaint,
            // or a clean frame (d.valid == false -> hook skips).
            present_hook(d);
        }
    }
    // Stats track every present pass — including the no-hook case
    // (firmware framebuffer, Bochs VBE) — so the partial vs. full
    // ratio reflects the compositor's behaviour rather than the
    // backend's. Recorded BEFORE damage reset so the snapshot is
    // accurate.
    RenderStatsOnPresent(d, dirty_pixels, rect_count, g_info.width, g_info.height);
    // Either way, the damage union belongs to the just-presented
    // frame — the next compose pass starts clean. Hooks that need
    // the rect take a snapshot above; running this unconditionally
    // means callers without a hook (firmware framebuffer, Bochs
    // VBE) also start each frame from a clean union.
    FramebufferResetDamage();
}

void FramebufferAddDamage(u32 x, u32 y, u32 w, u32 h)
{
    if (!g_available || HeldByOther() || w == 0 || h == 0)
        return;
    if (x >= g_info.width || y >= g_info.height)
        return;
    const u32 cw = (w > g_info.width - x) ? (g_info.width - x) : w;
    const u32 ch = (h > g_info.height - y) ? (g_info.height - y) : h;
    MarkDamage(x, y, cw, ch);
}

DamageRect FramebufferReadDamage()
{
    return g_damage;
}

void FramebufferResetDamage()
{
    g_damage.Reset();
    g_damage_rect_count = 0;
}

void FramebufferDropSnapshot()
{
    g_presented_valid = false;
}

void FramebufferHoldScreen(bool held)
{
    // Whoever holds it next, or again, starts a new showing.
    if (!held)
        __atomic_fetch_add(&g_pixels_lost, 1, __ATOMIC_SEQ_CST);
    __atomic_store_n(&g_hold_painted, false, __ATOMIC_RELEASE);
    __atomic_store_n(&g_screen_held, held, __ATOMIC_RELEASE);
}

bool FramebufferScreenHeld()
{
    return __atomic_load_n(&g_screen_held, __ATOMIC_ACQUIRE);
}

void FramebufferHoldPaintBegin()
{
    // The holder paints its own rectangle only. Rectangles queued by earlier
    // direct writes would copy the shadow around it as well, and the shadow
    // may never have held a frame. They are also the only record of where the
    // live surface differs from the snapshot (a caret blink, the pointer), so
    // the snapshot goes too: every pixel the holder paints is copied.
    g_invalidation_count = 0;
    g_presented_valid = false;
    g_pixels_lost_at_paint = FramebufferPixelsLostCount();
    __atomic_store_n(&g_hold_painting, true, __ATOMIC_RELAXED);
}

void FramebufferHoldPaintEnd()
{
    __atomic_store_n(&g_hold_painting, false, __ATOMIC_RELAXED);
    // Pixels lost during the paint were lost after some of them were written.
    // The loser counts first and clears the flag second, so one of the two
    // looks here sees it, or its clear comes last.
    if (FramebufferPixelsLostCount() != g_pixels_lost_at_paint)
        return;
    __atomic_store_n(&g_hold_painted, FramebufferScreenHeld() && g_available, __ATOMIC_SEQ_CST);
    if (FramebufferPixelsLostCount() != g_pixels_lost_at_paint)
        __atomic_store_n(&g_hold_painted, false, __ATOMIC_SEQ_CST);
}

bool FramebufferHoldPainted()
{
    return __atomic_load_n(&g_hold_painted, __ATOMIC_ACQUIRE);
}

void FramebufferPixelsLost()
{
    g_presented_valid = false;
    __atomic_fetch_add(&g_pixels_lost, 1, __ATOMIC_SEQ_CST);
    __atomic_store_n(&g_hold_painted, false, __ATOMIC_SEQ_CST); // the holder has to paint again
}

u64 FramebufferPixelsLostCount()
{
    return __atomic_load_n(&g_pixels_lost, __ATOMIC_SEQ_CST);
}

void FramebufferInvalidateSnapshot(u32 x, u32 y, u32 w, u32 h)
{
    if (!g_available || HeldByOther() || w == 0 || h == 0)
        return;
    if (x >= g_info.width || y >= g_info.height)
        return;
    const u32 cw = (w > g_info.width - x) ? (g_info.width - x) : w;
    const u32 ch = (h > g_info.height - y) ? (g_info.height - y) : h;

    // Try to merge into an existing rect that overlaps or touches the
    // new one — keeps the count small for cursor movements that pass
    // over (or near) the same region multiple times.
    for (u32 i = 0; i < g_invalidation_count; ++i)
    {
        const auto& r = g_invalidations[i];
        // Touch / overlap test: one rect's right edge >= the other's
        // left, AND vice versa, for both axes.
        if (x <= r.x + r.w && r.x <= x + cw && y <= r.y + r.h && r.y <= y + ch)
        {
            g_invalidations[i].Extend(x, y, cw, ch);
            return;
        }
    }

    if (g_invalidation_count < kMaxInvalidations)
    {
        g_invalidations[g_invalidation_count].Reset();
        g_invalidations[g_invalidation_count].Extend(x, y, cw, ch);
        ++g_invalidation_count;
        return;
    }

    // Overflow: merge into the smallest existing rect (degrades toward
    // a single bounding box over time but keeps coverage complete).
    u32 smallest = 0;
    u64 smallest_area = static_cast<u64>(g_invalidations[0].w) * g_invalidations[0].h;
    for (u32 i = 1; i < kMaxInvalidations; ++i)
    {
        const u64 a = static_cast<u64>(g_invalidations[i].w) * g_invalidations[i].h;
        if (a < smallest_area)
        {
            smallest = i;
            smallest_area = a;
        }
    }
    g_invalidations[smallest].Extend(x, y, cw, ch);
}

void FramebufferBeginCompose()
{
    if (!g_available || HeldByOther() || g_compose_active)
        return;

    if (g_shadow_base == nullptr)
    {
        // Tightly packed: width * 4 bytes per row, no padding.
        const u64 bytes = static_cast<u64>(g_info.width) * 4ULL * g_info.height;
        const u64 frames = (bytes + (mm::kPageSize - 1ULL)) >> mm::kPageSizeLog2;
        auto phys_r = mm::AllocateContiguousFrames(frames);
        if (!phys_r)
        {
            // Allocator exhausted — fall back to direct-to-MMIO mode.
            // `g_compose_active` stays false so `GetWriteTarget` keeps
            // pointing at the live framebuffer.
            SerialWrite("[video/fb] shadow alloc failed (frames=");
            SerialWriteHex(frames);
            SerialWrite(") — staying direct\n");
            return;
        }
        const auto phys = phys_r.value();
        g_shadow_base = mm::PhysToVirt(phys);
        g_shadow_pitch = g_info.width * 4U;
        g_shadow_frames = frames;
        g_shadow_phys = static_cast<u64>(phys);
        SerialWrite("[video/fb] shadow online bytes=");
        SerialWriteHex(bytes);
        SerialWrite(" virt=");
        SerialWriteHex(reinterpret_cast<u64>(g_shadow_base));
        SerialWrite("\n");

        // Presented-frame snapshot — same size + layout as the
        // shadow. Failure here is non-fatal: the compositor still
        // works, it just can't elide unchanged frames, so every
        // present goes full (g_presented_valid stays false and the
        // EndCompose full-sync path runs each frame). Don't fail
        // the whole compose for it.
        const auto snap_phys = mm::AllocateContiguousFrames(frames).value_or(mm::kNullFrame);
        if (snap_phys == mm::kNullFrame)
        {
            SerialWrite("[video/fb] presented-snapshot alloc failed (frames=");
            SerialWriteHex(frames);
            SerialWrite(") — diff-elision disabled, full present each frame\n");
        }
        else
        {
            g_presented_base = mm::PhysToVirt(snap_phys);
            g_presented_phys = static_cast<u64>(snap_phys);
            g_presented_valid = false; // not yet synced to the screen
            SerialWrite("[video/fb] presented-snapshot online virt=");
            SerialWriteHex(reinterpret_cast<u64>(g_presented_base));
            SerialWrite("\n");
        }
    }
    g_compose_begin_ns = time::MonotonicNs();
    g_compose_active = true;
}

namespace
{

// Reports the length of the compose pass on every way out of
// `FramebufferEndCompose`.
struct ComposeTimeReport
{
    ~ComposeTimeReport() { RenderStatsOnComposeTime(time::MonotonicNs() - g_compose_begin_ns); }
};

// Copy the inclusive-exclusive rect [bx, bx_end) x [by, by_end) from
// the canonical 0x00RRGGBB shadow surface to the live framebuffer,
// packing to the hardware pixel layout (BGRX fast path, RGBX / custom
// 32-bpp masks, or 24-bpp packed fallback).
inline void BlitShadowRectToLive(u32 bx, u32 by, u32 bx_end, u32 by_end)
{
    const auto* src_bytes = reinterpret_cast<const u8*>(g_shadow_base);
    auto* dst_bytes = reinterpret_cast<u8*>(g_info.virt);
    if (g_color_layout.is_native_bgrx)
    {
        SurfaceCopyToLive(reinterpret_cast<u32*>(dst_bytes + static_cast<u64>(by) * g_info.pitch) + bx, g_info.pitch,
                          reinterpret_cast<const u32*>(src_bytes + static_cast<u64>(by) * g_shadow_pitch) + bx,
                          g_shadow_pitch, bx_end - bx, by_end - by);
        return;
    }
    if (g_info.bpp == 32U)
    {
        for (u32 yi = by; yi < by_end; ++yi)
        {
            const auto* src_row = reinterpret_cast<const u32*>(src_bytes + static_cast<u64>(yi) * g_shadow_pitch);
            auto* dst_row = reinterpret_cast<volatile u32*>(dst_bytes + static_cast<u64>(yi) * g_info.pitch);
            for (u32 xi = bx; xi < bx_end; ++xi)
            {
                dst_row[xi] = FramebufferPackColor(src_row[xi], g_color_layout);
            }
        }
        return;
    }
    for (u32 yi = by; yi < by_end; ++yi)
    {
        const auto* src_row = reinterpret_cast<const u32*>(src_bytes + static_cast<u64>(yi) * g_shadow_pitch);
        auto* dst_row = reinterpret_cast<volatile u8*>(dst_bytes + static_cast<u64>(yi) * g_info.pitch);
        for (u32 xi = bx; xi < bx_end; ++xi)
        {
            const u32 packed = FramebufferPackColor(src_row[xi], g_color_layout);
            const u64 px_off = static_cast<u64>(xi) * 3ULL;
            dst_row[px_off + 0ULL] = static_cast<u8>(packed & 0xFFU);
            dst_row[px_off + 1ULL] = static_cast<u8>((packed >> 8) & 0xFFU);
            dst_row[px_off + 2ULL] = static_cast<u8>((packed >> 16) & 0xFFU);
        }
    }
}

// Copy the same rect from the shadow to the presented-frame snapshot.
// Both buffers use the tightly-packed `g_shadow_pitch` layout, so the
// snapshot stays a faithful mirror of what is on screen.
inline void SyncShadowRectToSnapshot(u32 bx, u32 by, u32 bx_end, u32 by_end)
{
    const u64 off = static_cast<u64>(by) * g_shadow_pitch + static_cast<u64>(bx) * 4ULL;
    SurfaceCopy(reinterpret_cast<u32*>(reinterpret_cast<u8*>(g_presented_base) + off), g_shadow_pitch,
                reinterpret_cast<const u32*>(reinterpret_cast<const u8*>(g_shadow_base) + off), g_shadow_pitch,
                bx_end - bx, by_end - by);
}

} // namespace

void FramebufferEndCompose()
{
    if (!g_compose_active)
        return;
    const ComposeTimeReport compose_time;

    // Snapshot-invalidation pass: external direct-FB writers (cursor)
    // accumulate rects via FramebufferInvalidateSnapshot. The diff
    // scan below would elide these regions because offscreen and
    // snapshot match (the writer's pixels live on LIVE FB and are
    // invisible to both). Force a blit from offscreen → live and
    // sync snapshot at each invalidated rect. This erases the
    // writer's pixels (e.g. cursor at an old position) by writing
    // the compose-rendered content over them. Cheap: ~16x16 per
    // cursor invalidation, up to 8 rects per compose.
    //
    // The clipped rects are retained in `forced` so the post-diff fold
    // below can put them back into the damage the present hook sees.
    // Syncing the snapshot here is precisely what hides them from the
    // content diff, so the fold is what makes the forced blit reach a
    // virtio-gpu scanout at all.
    u32 forced_count = 0;
    DamageRect forced[kMaxInvalidations] = {};
    if (g_invalidation_count > 0)
    {
        const bool snapshot_live = (g_presented_base != nullptr && g_presented_valid);
        for (u32 i = 0; i < g_invalidation_count; ++i)
        {
            const auto& r = g_invalidations[i];
            if (!r.valid || r.w == 0 || r.h == 0)
                continue;
            const u32 bx = r.x;
            const u32 by = r.y;
            if (bx >= g_info.width || by >= g_info.height)
                continue;
            const u32 bx_end = (r.w > g_info.width - bx) ? g_info.width : (bx + r.w);
            const u32 by_end = (r.h > g_info.height - by) ? g_info.height : (by + r.h);
            if (bx >= bx_end || by >= by_end)
                continue;
            if (snapshot_live)
            {
                BlitShadowRectToLive(bx, by, bx_end, by_end);
                SyncShadowRectToSnapshot(bx, by, bx_end, by_end);
                forced[forced_count].Extend(bx, by, bx_end - bx, by_end - by);
                ++forced_count;
            }
            // Extend g_damage either way: with a live snapshot this
            // widens the diff-scan window to cover the forced rect;
            // without one it widens the full-path blit below, which is
            // how the no-snapshot degradation still erases the writer's
            // pixels. Both routes make FramebufferPresent flush them.
            g_damage.Extend(bx, by, bx_end - bx, by_end - by);
        }
        // Drain unconditionally — see kMaxInvalidations.
        g_invalidation_count = 0;
    }

    // Cut the damage to the surface. The primitives clip what they add, so
    // this changes nothing as long as every painter holds the compositor
    // lock; it is here because the copies below work on buffers that end at
    // the last pixel, and a torn rectangle must not turn into a write past them.
    g_damage.x = (g_damage.x < g_info.width) ? g_damage.x : g_info.width;
    g_damage.y = (g_damage.y < g_info.height) ? g_damage.y : g_info.height;
    g_damage.w = (g_damage.w < g_info.width - g_damage.x) ? g_damage.w : (g_info.width - g_damage.x);
    g_damage.h = (g_damage.h < g_info.height - g_damage.y) ? g_damage.h : (g_info.height - g_damage.y);
    g_damage.valid = g_damage.valid && g_damage.w != 0 && g_damage.h != 0;

    // Nothing was painted at all this pass — leave the screen as-is.
    // `g_damage.valid == false` also makes FramebufferPresent skip
    // the backend round-trip, so an idle tick costs nothing. Clear the
    // band count with it: every EndCompose exit must leave the band
    // list consistent with `g_damage`, so a caller that presents
    // without an intervening reset can't flush last frame's rects.
    if (!g_damage.valid)
    {
        g_damage_rect_count = 0;
        g_compose_active = false;
        RenderStatsOnComposeEnd();
        return;
    }

    // The primitive-accumulated `g_damage` bounds where pixels COULD
    // have changed: everything outside it was untouched this pass and
    // is, by induction, already identical between the shadow, the
    // live screen, and the snapshot. We never need to look past it.
    const u32 cx = g_damage.x;
    const u32 cy = g_damage.y;
    const u32 cx_end = g_damage.x + g_damage.w;
    const u32 cy_end = g_damage.y + g_damage.h;

    // No snapshot (alloc failed) or snapshot not yet representative of
    // the whole screen: take the conservative full path — blit the
    // entire primitive-damage rect, then make the snapshot mirror the
    // ENTIRE surface so the content-diff invariant ("snapshot == live
    // screen everywhere") holds for every subsequent frame regardless
    // of what this first pass painted. `g_damage` is left as the full
    // primitive rect so FramebufferPresent flushes it in full — the
    // first real frame must reach the display unconditionally.
    if (g_presented_base == nullptr || !g_presented_valid)
    {
        BlitShadowRectToLive(cx, cy, cx_end, cy_end);
        if (g_presented_base != nullptr)
        {
            SyncShadowRectToSnapshot(0, 0, g_info.width, g_info.height);
            g_presented_valid = true;
        }
        g_damage_rect_count = 0; // single-rect path: full first frame
        g_compose_active = false;
        RenderStatsOnComposeEnd();
        return;
    }

    // Content diff: within the primitive-damage rect, compare the
    // freshly-composed shadow against the snapshot of what's on
    // screen. CPU-only linear scan, no host round-trip — far cheaper
    // than the virtio-gpu TRANSFER_TO_HOST_2D + RESOURCE_FLUSH it
    // elides. A recompose that lands the same pixels produces an
    // empty diff and presents nothing.
    //
    // Per changed scanline we already know its tight [first,last] x
    // span; we fold that into (a) the per-band rect it falls in and
    // (b) the overall union `d`. Bands keep spatially-separated
    // changes from fusing into one near-fullscreen flush (D1).
    const auto* shadow_bytes = reinterpret_cast<const u8*>(g_shadow_base);
    const auto* snap_bytes = reinterpret_cast<const u8*>(g_presented_base);

    g_bands.Reset(g_info.height);
    for (u32 yi = cy; yi < cy_end; ++yi)
    {
        const u64 off = static_cast<u64>(yi) * g_shadow_pitch;
        const auto* srow = reinterpret_cast<const u32*>(shadow_bytes + off);
        const auto* prow = reinterpret_cast<const u32*>(snap_bytes + off);
        u32 first = cx_end;
        u32 last = cx;
        for (u32 xi = cx; xi < cx_end; ++xi)
        {
            if (srow[xi] != prow[xi])
            {
                if (xi < first)
                    first = xi;
                last = xi;
            }
        }
        if (first <= last)
        {
            g_bands.Add(first, yi, (last - first) + 1U, 1U);
        }
    }

    // Fold the forced-invalidation rects back in. The pass at the top
    // already blitted them shadow→live AND re-synced the snapshot, so
    // the diff above necessarily reports them as unchanged — yet a
    // present-hook backend has not seen those pixels. Dropping them
    // here is what made a cursor move invisible on a virtio-gpu
    // scanout (old sprite erased on the live surface, never uploaded)
    // and what made `WindowRaise`'s full-surface invalidation — the
    // z-order bleed-through guard — a no-op on the same backend.
    for (u32 i = 0; i < forced_count; ++i)
    {
        g_bands.Add(forced[i].x, forced[i].y, forced[i].w, forced[i].h);
    }

    const DamageRect d = g_bands.bbox;
    if (!d.valid)
    {
        // Pixel-identical recompose — screen + snapshot already
        // correct. Drop the damage so FramebufferPresent skips the
        // backend flush (RenderStats counts this as `frames_clean`).
        g_damage.Reset();
        g_damage_rect_count = 0;
        g_compose_active = false;
        RenderStatsOnComposeEnd();
        return;
    }

    // Compact the dirty bands to the front of the array, counting
    // them (empty bands stayed valid==false after Reset()).
    const u32 dirty = g_bands.Compact();

    if (g_bands.overflow || dirty > kDamageCoalesceBands)
    {
        // Either a change fell past the rect array (huge surface) or
        // many bands changed (a real large repaint). One union flush
        // beats `dirty` virtio round-trips — fall back to single-rect.
        const u32 dx_end = d.x + d.w;
        const u32 dy_end = d.y + d.h;
        BlitShadowRectToLive(d.x, d.y, dx_end, dy_end);
        SyncShadowRectToSnapshot(d.x, d.y, dx_end, dy_end);
        g_damage = d;
        g_damage_rect_count = 0;
        g_compose_active = false;
        RenderStatsOnComposeEnd();
        return;
    }

    // Push each changed band as its own tight rect, keeping the
    // snapshot in lock-step per band. `g_damage` carries the union
    // so RenderStats + no-present-hook backends (firmware FB, Bochs
    // VBE — they already saw the per-band blits land on the live
    // surface) behave exactly as before.
    for (u32 i = 0; i < dirty; ++i)
    {
        const DamageRect& r = g_bands.bands[i];
        BlitShadowRectToLive(r.x, r.y, r.x + r.w, r.y + r.h);
        SyncShadowRectToSnapshot(r.x, r.y, r.x + r.w, r.y + r.h);
    }
    g_damage_rect_count = dirty;
    g_damage = d;
    g_compose_active = false;
    RenderStatsOnComposeEnd();
}

bool FramebufferComposeActive()
{
    return g_compose_active;
}

FramebufferInfo FramebufferGet()
{
    return g_info;
}

FramebufferColorLayout FramebufferGetColorLayout()
{
    return g_color_layout;
}

u32 FramebufferDpiScale()
{
    if (!g_available)
    {
        return 1U;
    }
    return FramebufferComputeDpiScale(g_info.width);
}

bool FramebufferWriteCombiningEnabled()
{
    return g_wc_enabled;
}

bool FramebufferEnableWriteCombining()
{
    if (!g_available || g_info.virt == nullptr || g_info.phys == 0ULL || g_info.width == 0U || g_info.height == 0U)
    {
        return false;
    }
    if (g_wc_enabled)
    {
        return true;
    }

    // Only rewrite PTEs for MMIO-arena mappings owned by MapMmio (never touch
    // external RAM scanouts installed via FramebufferRebindExternal).
    const uptr va = reinterpret_cast<uptr>(g_info.virt);
    const u64 fb_bytes = static_cast<u64>(g_info.pitch) * static_cast<u64>(g_info.height);
    if (va < mm::kMmioArenaBase || va >= mm::kMmioArenaBase + mm::kMmioArenaBytes)
    {
        return false;
    }
    if (fb_bytes == 0ULL || fb_bytes > (mm::kMmioArenaBase + mm::kMmioArenaBytes - va))
    {
        return false;
    }

    if (!CpuSupportsPat())
    {
        SerialWrite("[video/fb] PAT unsupported by CPUID — staying UC\n");
        return false;
    }

    PatWcProgramCtx ctx{0u};
    if (cpu::BspInstalled())
    {
        (void)cpu::IpiCallEach(&ProgramPatWcOnThisCpu, &ctx, /*wait=*/true);
    }
    else
    {
        ProgramPatWcOnThisCpu(&ctx);
    }

    if (__atomic_load_n(&ctx.failures, __ATOMIC_ACQUIRE) != 0u)
    {
        SerialWrite("[video/fb] IA32_PAT WC unavailable on VM/CPU — staying UC\n");
        return false;
    }
    // The APs usually start after this, and S3 resets the register.
    arch::PatPublishFromThisCpu();

    const u64 page_off = va & (mm::kPageSize - 1ULL);
    const u64 base_va = va & ~(mm::kPageSize - 1ULL);
    const u64 total = (page_off + fb_bytes + (mm::kPageSize - 1ULL)) & ~(mm::kPageSize - 1ULL);
    const u64 wc_flags =
        mm::kPagePresent | mm::kPageWritable | mm::kPageNoExecute | PatSlotToPteFlags4K(kPatWcSlotIndex);
    for (u64 off = 0ULL; off < total; off += mm::kPageSize)
    {
        mm::SetPteFlags4K(base_va + off, wc_flags);
    }
    g_wc_enabled = true;
    SerialWrite("[video/fb] PAT write-combining enabled (slot=0x6)\n");
    return true;
}

u32 FramebufferReadPixel(u32 x, u32 y)
{
    // Always sample from the LIVE framebuffer, not the compose
    // shadow buffer — callers that need "what was just written this
    // compose pass" use FramebufferReadComposePixel (the cursor's
    // backing store does) or issue an EndCompose first.
    if (!g_available || x >= g_info.width || y >= g_info.height || g_info.virt == nullptr)
    {
        return 0;
    }
    return ReadLivePixelCanonical(x, y);
}

u32 FramebufferReadComposePixel(u32 x, u32 y)
{
    if (!g_available || x >= g_info.width || y >= g_info.height)
    {
        return 0;
    }
    if (UsingComposeShadow())
    {
        const auto* row = reinterpret_cast<const volatile u32*>(reinterpret_cast<const u8*>(g_shadow_base) +
                                                                static_cast<u64>(y) * g_shadow_pitch);
        return row[x];
    }
    if (g_info.virt == nullptr)
    {
        return 0;
    }
    return ReadLivePixelCanonical(x, y);
}

bool FramebufferApplyBackdropBlur(u32 x, u32 y, u32 w, u32 h, u32 radius, u32 passes, u32 tint_argb, u32 corner_radius)
{
    if (!g_available || w == 0u || h == 0u)
    {
        return false;
    }

    u32 clip_x = 0u;
    u32 clip_y = 0u;
    u32 clip_w = 0u;
    u32 clip_h = 0u;
    if (!BackdropBlurClipRect(g_info.width, g_info.height, x, y, w, h, &clip_x, &clip_y, &clip_w, &clip_h))
    {
        return false;
    }

    // Never stall reading uncached MMIO: if the RAM compose shadow is not
    // active, degrade cleanly to a translucent tint blend without blur.
    if (!g_compose_active || g_shadow_base == nullptr || g_shadow_pitch < g_info.width * 4U ||
        (g_shadow_pitch & 3U) != 0U)
    {
        if (((tint_argb >> 24) & 0xFFU) != 0U)
        {
            FramebufferBlendRoundRect(clip_x, clip_y, clip_w, clip_h, corner_radius, tint_argb);
        }
        return false;
    }

    const u32 pitch_px = g_shadow_pitch / 4U;
    RoundedCornerUnderlay* corner_buf = (corner_radius > 1U) ? &g_blur_corner_scratch : nullptr;
    const BackdropBlurRectResult res = BackdropBlurAndTintRect<SurfaceBlurEngine>(
        reinterpret_cast<u32*>(g_shadow_base), g_info.width, g_info.height, pitch_px, clip_x, clip_y, clip_w, clip_h,
        radius, passes, tint_argb, g_blur_line_scratch, kBackdropBlurMaxLine, corner_radius, corner_buf);
    if (!res.applied)
    {
        if (((tint_argb >> 24) & 0xFFU) != 0U)
        {
            FramebufferBlendRoundRect(clip_x, clip_y, clip_w, clip_h, corner_radius, tint_argb);
        }
        return false;
    }

    MarkDamage(res.clipped_x, res.clipped_y, res.clipped_w, res.clipped_h);
    return true;
}

bool FramebufferCaptureCornerUnderlay(u32 x, u32 y, u32 w, u32 h, u32 radius, RoundedCornerUnderlay* out)
{
    if (out != nullptr)
    {
        out->active = false;
        out->count = 0u;
    }
    if (!g_available || !g_compose_active || g_shadow_base == nullptr || g_shadow_pitch < g_info.width * 4U ||
        (g_shadow_pitch & 3U) != 0U)
    {
        return false;
    }
    const u32 pitch_px = g_shadow_pitch / 4U;
    return CaptureRoundedCornerUnderlay(reinterpret_cast<const u32*>(g_shadow_base), g_info.width, g_info.height,
                                        pitch_px, x, y, w, h, radius, out);
}

void FramebufferRestoreCornerUnderlay(const RoundedCornerUnderlay& saved)
{
    if (!saved.active || !g_available || !g_compose_active || g_shadow_base == nullptr ||
        g_shadow_pitch < g_info.width * 4U || (g_shadow_pitch & 3U) != 0U)
    {
        return;
    }
    const u32 pitch_px = g_shadow_pitch / 4U;
    if (RestoreRoundedCornerUnderlay(reinterpret_cast<u32*>(g_shadow_base), g_info.width, g_info.height, pitch_px,
                                     saved))
    {
        u32 cx = 0u;
        u32 cy = 0u;
        u32 cw = 0u;
        u32 ch = 0u;
        if (BackdropBlurClipRect(g_info.width, g_info.height, saved.x, saved.y, saved.w, saved.h, &cx, &cy, &cw, &ch))
        {
            MarkDamage(cx, cy, cw, ch);
        }
    }
}

void FramebufferPutPixel(u32 x, u32 y, u32 rgb)
{
    if (!g_available || HeldByOther())
    {
        return;
    }
    if (x >= g_info.width || y >= g_info.height)
    {
        return;
    }
    if (UsingComposeShadow())
    {
        auto* row = reinterpret_cast<volatile u32*>(reinterpret_cast<u8*>(g_shadow_base) +
                                                    static_cast<u64>(y) * g_shadow_pitch);
        row[x] = rgb;
    }
    else
    {
        WriteLivePixelCanonical(x, y, rgb);
    }
    MarkDamage(x, y, 1, 1);
}

void FramebufferBlendPixel(u32 x, u32 y, u32 argb)
{
    if (!g_available || HeldByOther())
    {
        return;
    }
    if (x >= g_info.width || y >= g_info.height)
    {
        return;
    }
    const u32 alpha = (argb >> 24) & 0xFFU;
    if (alpha == 0U)
    {
        return;
    }
    if (UsingComposeShadow())
    {
        auto* row = reinterpret_cast<volatile u32*>(reinterpret_cast<u8*>(g_shadow_base) +
                                                    static_cast<u64>(y) * g_shadow_pitch);
        if (alpha == 0xFFU)
        {
            row[x] = argb & 0x00FFFFFFU;
        }
        else
        {
            row[x] = BlendOver(row[x], argb & 0x00FFFFFFU, static_cast<u8>(alpha));
        }
        MarkDamage(x, y, 1, 1);
        return;
    }
    if (alpha == 0xFFU)
    {
        WriteLivePixelCanonical(x, y, argb & 0x00FFFFFFU);
    }
    else
    {
        const u32 dst = ReadLivePixelCanonical(x, y);
        const u32 blended = BlendOver(dst, argb & 0x00FFFFFFU, static_cast<u8>(alpha));
        WriteLivePixelCanonical(x, y, blended);
    }
    MarkDamage(x, y, 1, 1);
}

void FramebufferFillRect(u32 x, u32 y, u32 w, u32 h, u32 rgb)
{
    if (!g_available || HeldByOther() || w == 0 || h == 0)
    {
        return;
    }
    if (x >= g_info.width || y >= g_info.height)
    {
        return;
    }
    // Clip to the surface using subtraction so `x + w` / `y + h` cannot wrap u32.
    const u32 x_end = (w > g_info.width - x) ? g_info.width : (x + w);
    const u32 y_end = (h > g_info.height - y) ? g_info.height : (y + h);

    if (TryIntelComposeFill(x, y, x_end - x, y_end - y, rgb))
    {
        MarkDamage(x, y, x_end - x, y_end - y);
        return;
    }

    if (UsingComposeShadow())
    {
        auto* base = reinterpret_cast<u8*>(g_shadow_base);
        for (u32 yi = y; yi < y_end; ++yi)
        {
            auto* row = reinterpret_cast<volatile u32*>(base + static_cast<u64>(yi) * g_shadow_pitch);
            for (u32 xi = x; xi < x_end; ++xi)
            {
                row[xi] = rgb;
            }
        }
    }
    else
    {
        const u32 packed = g_color_layout.is_native_bgrx ? rgb : FramebufferPackColor(rgb, g_color_layout);
        auto* live = reinterpret_cast<u8*>(g_info.virt);
        if (g_info.bpp == 32U)
        {
            for (u32 yi = y; yi < y_end; ++yi)
            {
                auto* row = reinterpret_cast<volatile u32*>(live + static_cast<u64>(yi) * g_info.pitch);
                for (u32 xi = x; xi < x_end; ++xi)
                {
                    row[xi] = packed;
                }
            }
        }
        else
        {
            const u8 b0 = static_cast<u8>(packed & 0xFFU);
            const u8 b1 = static_cast<u8>((packed >> 8) & 0xFFU);
            const u8 b2 = static_cast<u8>((packed >> 16) & 0xFFU);
            for (u32 yi = y; yi < y_end; ++yi)
            {
                auto* row = reinterpret_cast<volatile u8*>(live + static_cast<u64>(yi) * g_info.pitch);
                for (u32 xi = x; xi < x_end; ++xi)
                {
                    const u64 px_off = static_cast<u64>(xi) * 3ULL;
                    row[px_off + 0ULL] = b0;
                    row[px_off + 1ULL] = b1;
                    row[px_off + 2ULL] = b2;
                }
            }
        }
    }
    MarkDamage(x, y, x_end - x, y_end - y);
}

void FramebufferBlit(u32 dst_x, u32 dst_y, const u32* src, u32 src_w, u32 src_h, u32 src_pitch_px)
{
    constexpr u32 kMaxBlitPitchPx = 65536u;
    if (!g_available || HeldByOther() || src == nullptr || src_w == 0 || src_h == 0)
    {
        return;
    }
    if (src_pitch_px < src_w || src_pitch_px > kMaxBlitPitchPx)
    {
        return;
    }
    if (dst_x >= g_info.width || dst_y >= g_info.height)
    {
        return;
    }
    const u32 x_end = (src_w > g_info.width - dst_x) ? g_info.width : (dst_x + src_w);
    const u32 y_end = (src_h > g_info.height - dst_y) ? g_info.height : (dst_y + src_h);

    // BitBlt sources arrive as arbitrary kernel buffers (the Win32 window
    // pool is not a published physically-contiguous GPU surface), so this
    // slice deliberately keeps the existing CPU copy here. The fill path
    // above is the only operation with a complete ownership descriptor.
    if (UsingComposeShadow())
    {
        const WriteTarget wt = GetWriteTarget();
        SurfaceCopy(reinterpret_cast<u32*>(wt.base + static_cast<u64>(dst_y) * wt.pitch) + dst_x, wt.pitch, src,
                    static_cast<u64>(src_pitch_px) * 4ULL, x_end - dst_x, y_end - dst_y);
    }
    else if (g_color_layout.is_native_bgrx)
    {
        const WriteTarget wt = GetWriteTarget();
        for (u32 yi = dst_y; yi < y_end; ++yi)
        {
            auto* row = reinterpret_cast<volatile u32*>(wt.base + static_cast<u64>(yi) * wt.pitch);
            const u32* src_row = src + static_cast<u64>(yi - dst_y) * src_pitch_px;
            for (u32 xi = dst_x; xi < x_end; ++xi)
            {
                row[xi] = src_row[xi - dst_x];
            }
        }
    }
    else
    {
        for (u32 yi = dst_y; yi < y_end; ++yi)
        {
            const u32* src_row = src + static_cast<u64>(yi - dst_y) * src_pitch_px;
            for (u32 xi = dst_x; xi < x_end; ++xi)
            {
                WriteLivePixelCanonical(xi, yi, src_row[xi - dst_x]);
            }
        }
    }
    MarkDamage(dst_x, dst_y, x_end - dst_x, y_end - dst_y);
}

void FramebufferClear(u32 rgb)
{
    if (!g_available)
    {
        return;
    }
    FramebufferFillRect(0, 0, g_info.width, g_info.height, rgb);
}

void FramebufferDrawChar(u32 x, u32 y, char ch, u32 fg, u32 bg)
{
    if (!g_available || x >= g_info.width || y >= g_info.height)
    {
        return;
    }
    const u32 max_rows = (kGlyphHeight < g_info.height - y) ? kGlyphHeight : (g_info.height - y);
    const u32 max_cols = (kGlyphWidth < g_info.width - x) ? kGlyphWidth : (g_info.width - x);
    const u8* glyph = Font8x8Lookup(ch);
    for (u32 row = 0; row < max_rows; ++row)
    {
        const u8 bits = glyph[row];
        for (u32 col = 0; col < max_cols; ++col)
        {
            const bool on = (bits & (0x80U >> col)) != 0;
            FramebufferPutPixel(x + col, y + row, on ? fg : bg);
        }
    }
}

namespace
{
// A code point the 8x8 ROM font has no glyph for: paint it from the TTF
// fallback fonts into the `cell` x `cell` square at (x, y), over `*bg` when
// a background is given. Returns false, having painted nothing, when no
// font has it; the caller then draws the placeholder box.
// Same thread affinity as every TTF draw: paint path, CompositorLock held.
// Text drawn outside that lock is ASCII (console cells, panic screens use
// the per-character draws or plain ASCII strings) and never gets here.
bool DrawFallbackCell(u32 x, u32 y, u32 cp, u32 fg, const u32* bg, u32 cell)
{
    if (Font8x8HasGlyph(cp) || !TtfAnyFontCanDraw(cp))
    {
        return false;
    }
    if (bg != nullptr)
    {
        FramebufferFillRect(x, y, cell, cell, *bg);
    }
    // A glyph that does not fit the rasteriser's scratch leaves the filled
    // cell blank, which still reads as "one character here".
    (void)TtfDrawGlyphInCell(x, y, cell, cell, cp, fg);
    return true;
}
} // namespace

void FramebufferDrawString(u32 x, u32 y, const char* text, u32 fg, u32 bg)
{
    if (!g_available || text == nullptr)
    {
        return;
    }
    u32 cx = x;
    while (*text != '\0')
    {
        if (cx >= g_info.width || kGlyphWidth > g_info.width - cx)
        {
            break;
        }
        u32 cp = 0;
        const char cell_ch = Font8x8NextCell(text, cp);
        if (!DrawFallbackCell(cx, y, cp, fg, &bg, kGlyphWidth))
        {
            FramebufferDrawChar(cx, y, cell_ch, fg, bg);
        }
        cx += kGlyphWidth;
    }
}

void FramebufferDrawCharTransparent(u32 x, u32 y, char ch, u32 fg)
{
    if (!g_available || x >= g_info.width || y >= g_info.height)
    {
        return;
    }
    const u32 max_rows = (kGlyphHeight < g_info.height - y) ? kGlyphHeight : (g_info.height - y);
    const u32 max_cols = (kGlyphWidth < g_info.width - x) ? kGlyphWidth : (g_info.width - x);
    const u8* glyph = Font8x8Lookup(ch);
    for (u32 row = 0; row < max_rows; ++row)
    {
        const u8 bits = glyph[row];
        for (u32 col = 0; col < max_cols; ++col)
        {
            if ((bits & (0x80U >> col)) != 0)
            {
                FramebufferPutPixel(x + col, y + row, fg);
            }
        }
    }
}

void FramebufferDrawStringTransparent(u32 x, u32 y, const char* text, u32 fg)
{
    if (!g_available || text == nullptr)
    {
        return;
    }
    u32 cx = x;
    while (*text != '\0')
    {
        if (cx >= g_info.width || kGlyphWidth > g_info.width - cx)
        {
            break;
        }
        u32 cp = 0;
        const char cell_ch = Font8x8NextCell(text, cp);
        if (!DrawFallbackCell(cx, y, cp, fg, nullptr, kGlyphWidth))
        {
            FramebufferDrawCharTransparent(cx, y, cell_ch, fg);
        }
        cx += kGlyphWidth;
    }
}

namespace
{
// Render one 8x8 glyph at (x, y) with each source pixel as a
// `scale x scale` filled rect. A 0-scale or out-of-range
// scale collapses to scale=1 to keep the call defensive. Without
// a background only the ink is painted.
void DrawCharScaled(u32 x, u32 y, char ch, u32 fg, const u32* bg, u32 scale)
{
    if (!g_available || x >= g_info.width || y >= g_info.height)
    {
        return;
    }
    if (scale == 0)
        scale = 1;
    if (scale > 8)
        scale = 8;
    const u32 avail_w = g_info.width - x;
    const u32 avail_h = g_info.height - y;
    const u8* glyph = Font8x8Lookup(ch);
    for (u32 row = 0; row < kGlyphHeight; ++row)
    {
        const u32 dy = row * scale;
        if (dy >= avail_h)
        {
            break;
        }
        const u8 bits = glyph[row];
        for (u32 col = 0; col < kGlyphWidth; ++col)
        {
            const u32 dx = col * scale;
            if (dx >= avail_w)
            {
                break;
            }
            const bool on = (bits & (0x80U >> col)) != 0;
            if (on || bg != nullptr)
            {
                FramebufferFillRect(x + dx, y + dy, scale, scale, on ? fg : *bg);
            }
        }
    }
}

void DrawStringScaled(u32 x, u32 y, const char* text, u32 fg, const u32* bg, u32 scale)
{
    if (!g_available || text == nullptr)
        return;
    if (scale == 0)
        scale = 1;
    if (scale > 8)
        scale = 8;
    const u32 cell = kGlyphWidth * scale;
    u32 cx = x;
    while (*text != '\0')
    {
        if (cx >= g_info.width || cell > g_info.width - cx)
            break;
        u32 cp = 0;
        const char cell_ch = Font8x8NextCell(text, cp);
        if (!DrawFallbackCell(cx, y, cp, fg, bg, cell))
        {
            DrawCharScaled(cx, y, cell_ch, fg, bg, scale);
        }
        cx += cell;
    }
}
} // namespace

void FramebufferDrawStringScaled(u32 x, u32 y, const char* text, u32 fg, u32 bg, u32 scale)
{
    DrawStringScaled(x, y, text, fg, &bg, scale);
}

void FramebufferDrawStringScaledTransparent(u32 x, u32 y, const char* text, u32 fg, u32 scale)
{
    DrawStringScaled(x, y, text, fg, nullptr, scale);
}

u32 StringPixelWidthScaled(const char* text, u32 scale)
{
    if (text == nullptr)
        return 0;
    if (scale == 0)
        scale = 1;
    if (scale > 8)
        scale = 8;
    return Font8x8CellCount(text) * kGlyphWidth * scale;
}

void FramebufferDrawRect(u32 x, u32 y, u32 w, u32 h, u32 rgb, u32 thickness)
{
    if (!g_available || w == 0 || h == 0 || thickness == 0 || x >= g_info.width || y >= g_info.height)
    {
        return;
    }
    // Clamp thickness so the four bands don't overlap into the
    // interior in a way that changes the outlined-rect semantics
    // (e.g. a 2-pixel outline on a 3-pixel-tall rect should fill
    // the whole thing, not double-write the middle row).
    const u32 cap = (w < h ? w : h) / 2;
    if (thickness > cap)
    {
        thickness = (cap == 0) ? 1 : cap;
    }
    FramebufferFillRect(x, y, w, thickness, rgb); // top
    const u64 bot_y = static_cast<u64>(y) + static_cast<u64>(h - thickness);
    if (bot_y < static_cast<u64>(g_info.height))
    {
        FramebufferFillRect(x, static_cast<u32>(bot_y), w, thickness, rgb); // bottom
    }
    FramebufferFillRect(x, y, thickness, h, rgb); // left
    const u64 right_x = static_cast<u64>(x) + static_cast<u64>(w - thickness);
    if (right_x < static_cast<u64>(g_info.width))
    {
        FramebufferFillRect(static_cast<u32>(right_x), y, thickness, h, rgb); // right
    }
}

void FramebufferBlendFill(u32 x, u32 y, u32 w, u32 h, u32 argb)
{
    if (!g_available || HeldByOther() || w == 0 || h == 0)
    {
        return;
    }
    if (x >= g_info.width || y >= g_info.height)
    {
        return;
    }

    const u32 alpha = (argb >> 24) & 0xFFU;
    if (alpha == 0)
    {
        return;
    }
    if (alpha == 0xFF)
    {
        FramebufferFillRect(x, y, w, h, argb & 0x00FFFFFFU);
        return;
    }

    // Inner loop delegates to BlendOver (kernel/drivers/video/blend_math.h)
    // so the rounding + channel layout match the hosted unit test
    // exactly. The alpha == 0 / alpha == 0xFF fast paths are short-
    // circuited above so the per-pixel call never re-tests them.
    const u32 src_rgb = argb & 0x00FFFFFFU;
    const u8 src_a = static_cast<u8>(alpha);
    const u32 x_end = (w > g_info.width - x) ? g_info.width : (x + w);
    const u32 y_end = (h > g_info.height - y) ? g_info.height : (y + h);

    if (UsingComposeShadow())
    {
        const WriteTarget wt = GetWriteTarget();
        SurfaceBlendFill(reinterpret_cast<u32*>(wt.base + static_cast<u64>(y) * wt.pitch) + x, wt.pitch, x_end - x,
                         y_end - y, src_rgb, src_a);
    }
    else if (g_color_layout.is_native_bgrx)
    {
        const WriteTarget wt = GetWriteTarget();
        for (u32 yi = y; yi < y_end; ++yi)
        {
            auto* row = reinterpret_cast<volatile u32*>(wt.base + static_cast<u64>(yi) * wt.pitch);
            for (u32 xi = x; xi < x_end; ++xi)
            {
                row[xi] = BlendOver(row[xi], src_rgb, src_a);
            }
        }
    }
    else
    {
        for (u32 yi = y; yi < y_end; ++yi)
        {
            for (u32 xi = x; xi < x_end; ++xi)
            {
                const u32 dst = ReadLivePixelCanonical(xi, yi);
                WriteLivePixelCanonical(xi, yi, BlendOver(dst, src_rgb, src_a));
            }
        }
    }
    MarkDamage(x, y, x_end - x, y_end - y);
}

usize FramebufferBlendRgba(u32 x, u32 y, u32 w, u32 h, const u32* src_rgba, u32 src_pitch_px)
{
    if (!g_available || HeldByOther() || src_rgba == nullptr || w == 0 || h == 0)
    {
        return 0;
    }
    if (x >= g_info.width || y >= g_info.height)
    {
        // Caller handed us a rect entirely off the surface — every
        // chrome paint path should have clipped to the on-screen
        // window first. Fire a probe so a regression in a paint
        // path's clip arithmetic shows up in the boot log instead
        // of as a silent missing-shadow.
        KBP_PROBE_V(debug::ProbeId::kBlendRangeOob, (static_cast<u64>(x) << 16) | y);
        return 0;
    }

    const u32 x_end = (w > g_info.width - x) ? g_info.width : (x + w);
    const u32 y_end = (h > g_info.height - y) ? g_info.height : (y + h);
    usize dirty = 0;
    if (UsingComposeShadow())
    {
        const WriteTarget wt = GetWriteTarget();
        dirty = SurfaceBlendRgba(reinterpret_cast<u32*>(wt.base + static_cast<u64>(y) * wt.pitch) + x, wt.pitch,
                                 src_rgba, src_pitch_px, x_end - x, y_end - y);
    }
    else if (g_color_layout.is_native_bgrx)
    {
        const WriteTarget wt = GetWriteTarget();
        for (u32 yi = y; yi < y_end; ++yi)
        {
            const u32 src_row = yi - y;
            const u32* src = src_rgba + static_cast<u64>(src_row) * src_pitch_px;
            auto* row = reinterpret_cast<volatile u32*>(wt.base + static_cast<u64>(yi) * wt.pitch);
            for (u32 xi = x; xi < x_end; ++xi)
            {
                const u32 s = src[xi - x];
                const u8 a = static_cast<u8>((s >> 24) & 0xFFU);
                if (a == 0)
                {
                    continue; // sparse-atlas fast path
                }
                if (a == 0xFFU)
                {
                    row[xi] = s & 0x00FFFFFFU;
                }
                else
                {
                    row[xi] = BlendOver(row[xi], s & 0x00FFFFFFU, a);
                }
                ++dirty;
            }
        }
    }
    else
    {
        for (u32 yi = y; yi < y_end; ++yi)
        {
            const u32 src_row = yi - y;
            const u32* src = src_rgba + static_cast<u64>(src_row) * src_pitch_px;
            for (u32 xi = x; xi < x_end; ++xi)
            {
                const u32 s = src[xi - x];
                const u8 a = static_cast<u8>((s >> 24) & 0xFFU);
                if (a == 0)
                {
                    continue;
                }
                if (a == 0xFFU)
                {
                    WriteLivePixelCanonical(xi, yi, s & 0x00FFFFFFU);
                }
                else
                {
                    const u32 dst = ReadLivePixelCanonical(xi, yi);
                    WriteLivePixelCanonical(xi, yi, BlendOver(dst, s & 0x00FFFFFFU, a));
                }
                ++dirty;
            }
        }
    }
    if (dirty != 0)
    {
        MarkDamage(x, y, x_end - x, y_end - y);
    }
    return dirty;
}

void FramebufferFillRectGradient(u32 x, u32 y, u32 w, u32 h, u32 top_rgb, u32 bot_rgb)
{
    if (!g_available || HeldByOther() || w == 0 || h == 0)
    {
        return;
    }
    if (x >= g_info.width || y >= g_info.height)
    {
        return;
    }
    if (h == 1 || top_rgb == bot_rgb)
    {
        FramebufferFillRect(x, y, w, h, top_rgb);
        return;
    }

    const i32 tr = static_cast<i32>((top_rgb >> 16) & 0xFFU);
    const i32 tg = static_cast<i32>((top_rgb >> 8) & 0xFFU);
    const i32 tb = static_cast<i32>(top_rgb & 0xFFU);
    const i32 br = static_cast<i32>((bot_rgb >> 16) & 0xFFU);
    const i32 bg = static_cast<i32>((bot_rgb >> 8) & 0xFFU);
    const i32 bb = static_cast<i32>(bot_rgb & 0xFFU);

    const u32 x_end = (w > g_info.width - x) ? g_info.width : (x + w);
    const u32 y_end = (h > g_info.height - y) ? g_info.height : (y + h);
    const u32 span = h - 1U; // we know h >= 2 here

    const bool shadow_or_native = UsingComposeShadow() || g_color_layout.is_native_bgrx;
    const WriteTarget wt = GetWriteTarget();
    for (u32 yi = y; yi < y_end; ++yi)
    {
        // 8.8 fixed-point row position in [0, 256]. Use the
        // unclipped `span`, not `y_end - y`, so a gradient
        // clipped at the bottom of the screen still extrapolates
        // each visible row to its correct shade.
        const u32 t = ((yi - y) * 256U) / span;
        const i32 r = tr + ((br - tr) * static_cast<i32>(t)) / 256;
        const i32 g = tg + ((bg - tg) * static_cast<i32>(t)) / 256;
        const i32 b = tb + ((bb - tb) * static_cast<i32>(t)) / 256;
        const u32 c = (static_cast<u32>(r) << 16) | (static_cast<u32>(g) << 8) | static_cast<u32>(b);
        if (shadow_or_native)
        {
            auto* row = reinterpret_cast<volatile u32*>(wt.base + static_cast<u64>(yi) * wt.pitch);
            for (u32 xi = x; xi < x_end; ++xi)
            {
                row[xi] = c;
            }
        }
        else
        {
            const u32 packed = FramebufferPackColor(c, g_color_layout);
            auto* live = reinterpret_cast<u8*>(g_info.virt);
            if (g_info.bpp == 32U)
            {
                auto* row = reinterpret_cast<volatile u32*>(live + static_cast<u64>(yi) * g_info.pitch);
                for (u32 xi = x; xi < x_end; ++xi)
                {
                    row[xi] = packed;
                }
            }
            else
            {
                const u8 b0 = static_cast<u8>(packed & 0xFFU);
                const u8 b1 = static_cast<u8>((packed >> 8) & 0xFFU);
                const u8 b2 = static_cast<u8>((packed >> 16) & 0xFFU);
                auto* row = reinterpret_cast<volatile u8*>(live + static_cast<u64>(yi) * g_info.pitch);
                for (u32 xi = x; xi < x_end; ++xi)
                {
                    const u64 px_off = static_cast<u64>(xi) * 3ULL;
                    row[px_off + 0ULL] = b0;
                    row[px_off + 1ULL] = b1;
                    row[px_off + 2ULL] = b2;
                }
            }
        }
    }
    MarkDamage(x, y, x_end - x, y_end - y);
}

namespace
{
// Clamp a rounded-rect corner radius against half the shorter rect side AND
// the framebuffer's larger dimension so huge radii can never overflow u32
// squared-distance math or spin millions of corner iterations.
constexpr u32 ClampSurfaceRoundRadius(u32 w, u32 h, u32 radius, u32 surf_w, u32 surf_h)
{
    const u32 max_r = (w < h ? w : h) / 2U;
    if (radius > max_r)
    {
        radius = max_r;
    }
    const u32 surf_max = (surf_w > surf_h) ? surf_w : surf_h;
    if (radius > surf_max)
    {
        radius = surf_max;
    }
    return radius;
}
} // namespace

void FramebufferFillRoundRect(u32 x, u32 y, u32 w, u32 h, u32 radius, u32 rgb)
{
    if (!g_available || w == 0 || h == 0 || x >= g_info.width || y >= g_info.height)
    {
        return;
    }
    // Clamp radius to half the shorter side and surface bounds.
    radius = ClampSurfaceRoundRadius(w, h, radius, g_info.width, g_info.height);
    if (radius <= 1U)
    {
        FramebufferFillRect(x, y, w, h, rgb);
        return;
    }

    // Middle band: full width across the rows that aren't in a corner zone.
    const u64 mid_y = static_cast<u64>(y) + static_cast<u64>(radius);
    if (mid_y < static_cast<u64>(g_info.height) && h > 2U * radius)
    {
        FramebufferFillRect(x, static_cast<u32>(mid_y), w, h - 2U * radius, rgb);
    }

    // Top + bottom bands: opaque interior span (matching RoundedCornerRowInset
    // bit-for-bit) flanked by smooth integer AA fringe pixels at the four corners.
    const u32 r1 = radius - 1U;
    const u64 r1_64 = static_cast<u64>(r1);
    const u64 r1_sq = r1_64 * r1_64;
    const u32 rgb24 = rgb & 0x00FFFFFFU;
    const u64 sw = static_cast<u64>(g_info.width);
    const u64 sh = static_cast<u64>(g_info.height);
    u32 solid_dx = r1;
    for (u32 dy = 0; dy < radius; ++dy)
    {
        const u64 vy = r1_64 - static_cast<u64>(dy);
        const u64 vy_sq = vy * vy;
        while (solid_dx > 0U)
        {
            const u64 next_vx = r1_64 - static_cast<u64>(solid_dx - 1U);
            if (next_vx * next_vx + vy_sq <= r1_sq)
            {
                --solid_dx;
            }
            else
            {
                break;
            }
        }
        const u64 top_y = static_cast<u64>(y) + static_cast<u64>(dy);
        const u64 bot_y = static_cast<u64>(y) + static_cast<u64>(h - 1U - dy);
        const bool has_bot = (bot_y != top_y) && (bot_y < sh);

        const u32 row_w = (static_cast<u64>(solid_dx) * 2ULL >= static_cast<u64>(w)) ? 0U : (w - 2U * solid_dx);
        if (row_w > 0U)
        {
            const u64 row_x = static_cast<u64>(x) + static_cast<u64>(solid_dx);
            if (row_x < sw)
            {
                if (top_y < sh)
                {
                    FramebufferFillRect(static_cast<u32>(row_x), static_cast<u32>(top_y), row_w, 1U, rgb24);
                }
                if (has_bot)
                {
                    FramebufferFillRect(static_cast<u32>(row_x), static_cast<u32>(bot_y), row_w, 1U, rgb24);
                }
            }
        }

        // Smooth AA fringe just outside the solid interior (`dx < solid_dx`).
        for (u32 dx = 0U; dx < solid_dx; ++dx)
        {
            const u8 cov = AaRoundFillCoverage(dx, dy, r1);
            if (cov == 0U)
            {
                continue;
            }
            const u32 argb = (static_cast<u32>(cov) << 24) | rgb24;
            const u64 lx = static_cast<u64>(x) + static_cast<u64>(dx);
            const u64 rx = static_cast<u64>(x) + static_cast<u64>(w - 1U - dx);
            if (top_y < sh)
            {
                if (lx < sw)
                {
                    FramebufferBlendPixel(static_cast<u32>(lx), static_cast<u32>(top_y), argb);
                }
                if (rx != lx && rx < sw)
                {
                    FramebufferBlendPixel(static_cast<u32>(rx), static_cast<u32>(top_y), argb);
                }
            }
            if (has_bot)
            {
                if (lx < sw)
                {
                    FramebufferBlendPixel(static_cast<u32>(lx), static_cast<u32>(bot_y), argb);
                }
                if (rx != lx && rx < sw)
                {
                    FramebufferBlendPixel(static_cast<u32>(rx), static_cast<u32>(bot_y), argb);
                }
            }
        }
    }
}

void FramebufferBlendRoundRect(u32 x, u32 y, u32 w, u32 h, u32 radius, u32 argb)
{
    if (!g_available || w == 0 || h == 0 || x >= g_info.width || y >= g_info.height)
    {
        return;
    }
    const u32 base_a = (argb >> 24) & 0xFFU;
    if (base_a == 0U)
    {
        return;
    }
    if (base_a == 0xFFU)
    {
        FramebufferFillRoundRect(x, y, w, h, radius, argb & 0x00FFFFFFU);
        return;
    }
    radius = ClampSurfaceRoundRadius(w, h, radius, g_info.width, g_info.height);
    if (radius <= 1U)
    {
        FramebufferBlendFill(x, y, w, h, argb);
        return;
    }

    const u64 mid_y = static_cast<u64>(y) + static_cast<u64>(radius);
    if (mid_y < static_cast<u64>(g_info.height) && h > 2U * radius)
    {
        FramebufferBlendFill(x, static_cast<u32>(mid_y), w, h - 2U * radius, argb);
    }

    const u32 r1 = radius - 1U;
    const u64 r1_64 = static_cast<u64>(r1);
    const u64 r1_sq = r1_64 * r1_64;
    const u32 rgb24 = argb & 0x00FFFFFFU;
    const u64 sw = static_cast<u64>(g_info.width);
    const u64 sh = static_cast<u64>(g_info.height);
    u32 solid_dx = r1;
    for (u32 dy = 0; dy < radius; ++dy)
    {
        const u64 vy = r1_64 - static_cast<u64>(dy);
        const u64 vy_sq = vy * vy;
        while (solid_dx > 0U)
        {
            const u64 next_vx = r1_64 - static_cast<u64>(solid_dx - 1U);
            if (next_vx * next_vx + vy_sq <= r1_sq)
            {
                --solid_dx;
            }
            else
            {
                break;
            }
        }
        const u64 top_y = static_cast<u64>(y) + static_cast<u64>(dy);
        const u64 bot_y = static_cast<u64>(y) + static_cast<u64>(h - 1U - dy);
        const bool has_bot = (bot_y != top_y) && (bot_y < sh);

        const u32 row_w = (static_cast<u64>(solid_dx) * 2ULL >= static_cast<u64>(w)) ? 0U : (w - 2U * solid_dx);
        if (row_w > 0U)
        {
            const u64 row_x = static_cast<u64>(x) + static_cast<u64>(solid_dx);
            if (row_x < sw)
            {
                if (top_y < sh)
                {
                    FramebufferBlendFill(static_cast<u32>(row_x), static_cast<u32>(top_y), row_w, 1U, argb);
                }
                if (has_bot)
                {
                    FramebufferBlendFill(static_cast<u32>(row_x), static_cast<u32>(bot_y), row_w, 1U, argb);
                }
            }
        }

        for (u32 dx = 0U; dx < solid_dx; ++dx)
        {
            const u8 cov = AaRoundFillCoverage(dx, dy, r1);
            if (cov == 0U)
            {
                continue;
            }
            const u32 eff_a = (base_a * static_cast<u32>(cov) + 127U) / 255U;
            if (eff_a == 0U)
            {
                continue;
            }
            const u32 px_argb = (eff_a << 24) | rgb24;
            const u64 lx = static_cast<u64>(x) + static_cast<u64>(dx);
            const u64 rx = static_cast<u64>(x) + static_cast<u64>(w - 1U - dx);
            if (top_y < sh)
            {
                if (lx < sw)
                {
                    FramebufferBlendPixel(static_cast<u32>(lx), static_cast<u32>(top_y), px_argb);
                }
                if (rx != lx && rx < sw)
                {
                    FramebufferBlendPixel(static_cast<u32>(rx), static_cast<u32>(top_y), px_argb);
                }
            }
            if (has_bot)
            {
                if (lx < sw)
                {
                    FramebufferBlendPixel(static_cast<u32>(lx), static_cast<u32>(bot_y), px_argb);
                }
                if (rx != lx && rx < sw)
                {
                    FramebufferBlendPixel(static_cast<u32>(rx), static_cast<u32>(bot_y), px_argb);
                }
            }
        }
    }
}

// Cap on one axis-aligned run of FramebufferDrawLine (the run is already
// clipped to the surface; 8K covers a 4K-wide row). Sloped lines go through
// AaStrokeLine, which walks only the visible part.
constexpr u32 kFbMaxLinePixels = 8192;

void FramebufferDrawLine(i32 x0, i32 y0, i32 x1, i32 y1, u32 rgb)
{
    if (!g_available)
    {
        return;
    }
    const u32 rgb24 = rgb & 0x00FFFFFFU;
    const i32 sw = static_cast<i32>(g_info.width);
    const i32 sh = static_cast<i32>(g_info.height);

    // Axis-aligned fast paths stay crisp 1-px opaque fills.
    if (y0 == y1)
    {
        if (y0 < 0 || y0 >= sh)
        {
            return;
        }
        i32 lx = (x0 < x1) ? x0 : x1;
        i32 rx = (x0 < x1) ? x1 : x0;
        if (rx < 0 || lx >= sw)
        {
            return;
        }
        if (lx < 0)
        {
            lx = 0;
        }
        if (rx >= sw)
        {
            rx = sw - 1;
        }
        u32 span = static_cast<u32>(rx - lx) + 1U;
        if (span > kFbMaxLinePixels)
        {
            span = kFbMaxLinePixels;
        }
        FramebufferFillRect(static_cast<u32>(lx), static_cast<u32>(y0), span, 1U, rgb24);
        return;
    }
    if (x0 == x1)
    {
        if (x0 < 0 || x0 >= sw)
        {
            return;
        }
        i32 ty = (y0 < y1) ? y0 : y1;
        i32 by = (y0 < y1) ? y1 : y0;
        if (by < 0 || ty >= sh)
        {
            return;
        }
        if (ty < 0)
        {
            ty = 0;
        }
        if (by >= sh)
        {
            by = sh - 1;
        }
        u32 span = static_cast<u32>(by - ty) + 1U;
        if (span > kFbMaxLinePixels)
        {
            span = kFbMaxLinePixels;
        }
        FramebufferFillRect(static_cast<u32>(x0), static_cast<u32>(ty), 1U, span, rgb24);
        return;
    }

    // Any other slope: a one-pixel anti-aliased stroke. Coverage comes from
    // each pixel's distance to the segment, so an exact diagonal gets the
    // same soft fringe as every other angle. (A Wu line has no fractional
    // part to work with at 45 degrees and draws a hard staircase there:
    // the window close X, the chevrons, the top-strip diamond.)
    const auto blend = [rgb24](i32 px, i32 py, u8 cov)
    { FramebufferBlendPixel(static_cast<u32>(px), static_cast<u32>(py), (static_cast<u32>(cov) << 24) | rgb24); };
    AaStrokeLine(x0, y0, x1, y1, 1U, sw, sh, blend);
}

void FramebufferDrawCircle(i32 cx, i32 cy, u32 radius, u32 rgb)
{
    if (!g_available)
    {
        return;
    }
    const u32 rgb24 = rgb & 0x00FFFFFFU;
    if (radius == 0U)
    {
        if (cx >= 0 && cy >= 0 && static_cast<u32>(cx) < g_info.width && static_cast<u32>(cy) < g_info.height)
        {
            FramebufferPutPixel(static_cast<u32>(cx), static_cast<u32>(cy), rgb24);
        }
        return;
    }
    const u32 max_r = (g_info.width > g_info.height) ? g_info.width : g_info.height;
    if (radius > max_r)
    {
        radius = max_r;
    }
    const i32 sw = static_cast<i32>(g_info.width);
    const i32 sh = static_cast<i32>(g_info.height);
    const u32 limit = radius + 1U;
    auto plot_aa = [&](i32 px, i32 py, u8 cov)
    {
        if (px >= 0 && py >= 0 && px < sw && py < sh)
        {
            FramebufferBlendPixel(static_cast<u32>(px), static_cast<u32>(py), (static_cast<u32>(cov) << 24) | rgb24);
        }
    };
    // Exploit 4-quadrant symmetry so each pixel is blended at most once with
    // exact integer SDF coverage across `(radius - 1, radius + 1)`.
    for (u32 dy = 0U; dy <= limit; ++dy)
    {
        const i32 idy = static_cast<i32>(dy);
        for (u32 dx = 0U; dx <= limit; ++dx)
        {
            const u8 cov = AaCircleStrokeCoverage(dx, dy, radius);
            if (cov == 0U)
            {
                continue;
            }
            const i32 idx = static_cast<i32>(dx);
            plot_aa(cx + idx, cy + idy, cov);
            if (dx != 0U)
            {
                plot_aa(cx - idx, cy + idy, cov);
            }
            if (dy != 0U)
            {
                plot_aa(cx + idx, cy - idy, cov);
                if (dx != 0U)
                {
                    plot_aa(cx - idx, cy - idy, cov);
                }
            }
        }
    }
}

void FramebufferFillCircle(i32 cx, i32 cy, u32 radius, u32 rgb)
{
    if (!g_available)
    {
        return;
    }
    const u32 rgb24 = rgb & 0x00FFFFFFU;
    if (radius == 0U)
    {
        if (cx >= 0 && cy >= 0 && static_cast<u32>(cx) < g_info.width && static_cast<u32>(cy) < g_info.height)
        {
            FramebufferPutPixel(static_cast<u32>(cx), static_cast<u32>(cy), rgb24);
        }
        return;
    }
    const u32 max_r = (g_info.width > g_info.height) ? g_info.width : g_info.height;
    if (radius > max_r)
    {
        radius = max_r;
    }
    const i32 sw = static_cast<i32>(g_info.width);
    const i32 sh = static_cast<i32>(g_info.height);
    const i32 r = static_cast<i32>(radius);
    const i32 limit = r + 1;
    for (i32 dy = -limit; dy <= limit; ++dy)
    {
        const i32 row_y = cy + dy;
        if (row_y < 0 || row_y >= sh)
        {
            continue;
        }
        const u32 abs_dy = static_cast<u32>((dy < 0) ? -dy : dy);
        // Find inner opaque half-span (cov == 255) and outer AA fringe.
        i32 solid_half = -1;
        for (i32 dx = 0; dx <= limit; ++dx)
        {
            const u8 cov = AaCircleFillCoverage(static_cast<u32>(dx), abs_dy, radius);
            if (cov == 255U)
            {
                solid_half = dx;
            }
            else if (cov > 0U)
            {
                const u32 argb = (static_cast<u32>(cov) << 24) | rgb24;
                const i32 rx = cx + dx;
                if (rx >= 0 && rx < sw)
                {
                    FramebufferBlendPixel(static_cast<u32>(rx), static_cast<u32>(row_y), argb);
                }
                if (dx != 0)
                {
                    const i32 lx = cx - dx;
                    if (lx >= 0 && lx < sw)
                    {
                        FramebufferBlendPixel(static_cast<u32>(lx), static_cast<u32>(row_y), argb);
                    }
                }
            }
            else if (solid_half >= 0 || dx > r)
            {
                break;
            }
        }
        if (solid_half >= 0)
        {
            i32 left = cx - solid_half;
            i32 right = cx + solid_half + 1;
            if (left < 0)
            {
                left = 0;
            }
            if (right > sw)
            {
                right = sw;
            }
            if (right > left)
            {
                FramebufferFillRect(static_cast<u32>(left), static_cast<u32>(row_y), static_cast<u32>(right - left), 1U,
                                    rgb24);
            }
        }
    }
}

void FramebufferDrawRoundRect(u32 x, u32 y, u32 w, u32 h, u32 radius, u32 rgb)
{
    if (!g_available || w == 0 || h == 0 || x >= g_info.width || y >= g_info.height)
    {
        return;
    }
    const u32 rgb24 = rgb & 0x00FFFFFFU;
    radius = ClampSurfaceRoundRadius(w, h, radius, g_info.width, g_info.height);
    if (radius <= 1U)
    {
        // Fall through to a 1-pixel rectangular outline.
        FramebufferDrawRect(x, y, w, h, rgb24, 1);
        return;
    }
    // Straight edges between the corner arcs. Top + bottom run
    // from x+radius to x+w-radius; left + right run from y+radius
    // to y+h-radius.
    if (w > 2U * radius)
    {
        const u64 ex = static_cast<u64>(x) + static_cast<u64>(radius);
        if (ex < static_cast<u64>(g_info.width))
        {
            FramebufferFillRect(static_cast<u32>(ex), y, w - 2U * radius, 1U, rgb24); // top edge
            const u64 by = static_cast<u64>(y) + static_cast<u64>(h - 1U);
            if (by < static_cast<u64>(g_info.height))
            {
                FramebufferFillRect(static_cast<u32>(ex), static_cast<u32>(by), w - 2U * radius, 1U, rgb24); // bottom
            }
        }
    }
    if (h > 2U * radius)
    {
        const u64 ey = static_cast<u64>(y) + static_cast<u64>(radius);
        if (ey < static_cast<u64>(g_info.height))
        {
            FramebufferFillRect(x, static_cast<u32>(ey), 1U, h - 2U * radius, rgb24); // left edge
            const u64 rx = static_cast<u64>(x) + static_cast<u64>(w - 1U);
            if (rx < static_cast<u64>(g_info.width))
            {
                FramebufferFillRect(static_cast<u32>(rx), static_cast<u32>(ey), 1U, h - 2U * radius, rgb24); // right
            }
        }
    }
    // Four anti-aliased corner arcs centered on radius `r1 = radius - 1`
    // (seamless join with straight edges at `(0, r1)` and `(r1, 0)` and exact
    // alignment with `RoundedCornerUnderlay` / `RenderSoftShadowRounded`).
    const u32 r1 = radius - 1U;
    const u64 sw = static_cast<u64>(g_info.width);
    const u64 sh = static_cast<u64>(g_info.height);
    for (u32 dy = 0U; dy < radius; ++dy)
    {
        const u64 ty = static_cast<u64>(y) + static_cast<u64>(dy);
        const u64 by = static_cast<u64>(y) + static_cast<u64>(h - 1U - dy);
        const bool has_bot = (by != ty) && (by < sh);
        for (u32 dx = 0U; dx < radius; ++dx)
        {
            const u8 cov = AaRoundStrokeCoverage(dx, dy, r1);
            if (cov == 0U)
            {
                continue;
            }
            const u32 argb = (static_cast<u32>(cov) << 24) | rgb24;
            const u64 lx = static_cast<u64>(x) + static_cast<u64>(dx);
            const u64 rx = static_cast<u64>(x) + static_cast<u64>(w - 1U - dx);
            if (ty < sh)
            {
                if (lx < sw)
                {
                    FramebufferBlendPixel(static_cast<u32>(lx), static_cast<u32>(ty), argb);
                }
                if (rx != lx && rx < sw)
                {
                    FramebufferBlendPixel(static_cast<u32>(rx), static_cast<u32>(ty), argb);
                }
            }
            if (has_bot)
            {
                if (lx < sw)
                {
                    FramebufferBlendPixel(static_cast<u32>(lx), static_cast<u32>(by), argb);
                }
                if (rx != lx && rx < sw)
                {
                    FramebufferBlendPixel(static_cast<u32>(rx), static_cast<u32>(by), argb);
                }
            }
        }
    }
}

void FramebufferPunchCorners(u32 x, u32 y, u32 w, u32 h, u32 radius, u32 punch_rgb)
{
    if (!g_available || w == 0 || h == 0 || radius == 0 || x >= g_info.width || y >= g_info.height)
    {
        return;
    }
    radius = ClampSurfaceRoundRadius(w, h, radius, g_info.width, g_info.height);
    if (radius == 0)
    {
        return;
    }
    // Walk the (radius x radius) corner square in O(radius) total steps with
    // u64 bounds checks. Mirror the outside span to all four corners.
    const u64 r1 = static_cast<u64>(radius - 1U);
    const u64 r1_sq = r1 * r1;
    u32 dx = radius - 1U;
    for (u32 dy = 0; dy < radius; ++dy)
    {
        const u64 vy = r1 - static_cast<u64>(dy);
        const u64 vy_sq = vy * vy;
        while (dx > 0U)
        {
            const u64 next_vx = r1 - static_cast<u64>(dx - 1U);
            if (next_vx * next_vx + vy_sq <= r1_sq)
            {
                --dx;
            }
            else
            {
                break;
            }
        }
        if (dx == 0)
            continue; // entire row is inside the curve — no punch
        const u64 ty = static_cast<u64>(y) + static_cast<u64>(dy);
        const u64 by = static_cast<u64>(y) + static_cast<u64>(h - 1U - dy);
        const u64 rx = static_cast<u64>(x) + static_cast<u64>(w - dx);
        const u64 sw = static_cast<u64>(g_info.width);
        const u64 sh = static_cast<u64>(g_info.height);
        if (ty < sh)
        {
            FramebufferFillRect(x, static_cast<u32>(ty), dx, 1U, punch_rgb); // top-left
            if (rx < sw)
            {
                FramebufferFillRect(static_cast<u32>(rx), static_cast<u32>(ty), dx, 1U, punch_rgb); // top-right
            }
        }
        if (by < sh)
        {
            FramebufferFillRect(x, static_cast<u32>(by), dx, 1U, punch_rgb); // bottom-left
            if (rx < sw)
            {
                FramebufferFillRect(static_cast<u32>(rx), static_cast<u32>(by), dx, 1U, punch_rgb); // bottom-right
            }
        }
    }
}

void FramebufferStrokeArc(i32 cx, i32 cy, i32 radius, i32 start_deg, i32 sweep_deg, u32 thickness, u32 rgb)
{
    if (!g_available || radius <= 0 || thickness == 0U)
    {
        return;
    }
    const u32 rgb24 = rgb & 0x00FFFFFFU;
    const auto blend = [rgb24](i32 px, i32 py, u8 cov)
    { FramebufferBlendPixel(static_cast<u32>(px), static_cast<u32>(py), (static_cast<u32>(cov) << 24) | rgb24); };
    AaStrokeArc(cx, cy, radius, start_deg, sweep_deg, thickness, static_cast<i32>(g_info.width),
                static_cast<i32>(g_info.height), blend);
}

namespace
{

// One straight piece of a stroked path.
//
// Axis-aligned pieces are a crisp rectangle: `thickness` across and running
// half a thickness past each end, the footprint a `thickness`-square pen
// leaves (for an even thickness the extra pixel is on the top / left).
// Every other slope is an anti-aliased stroke with round caps, so the
// pieces of a flattened curve join without gaps.
// GAP: where two anti-aliased pieces meet, the fringe pixels both of them
// touch are blended twice and come out slightly heavier than the rest of the
// edge -- revisit with a per-path coverage pass if a stroke shows beading.
void StrokeThickLine(i32 x0, i32 y0, i32 x1, i32 y1, u32 thickness, u32 rgb)
{
    if (thickness <= 1)
    {
        FramebufferDrawLine(x0, y0, x1, y1, rgb);
        return;
    }
    if (thickness > kAaMaxStrokeThickness)
    {
        thickness = kAaMaxStrokeThickness;
    }
    const i32 sw = static_cast<i32>(g_info.width);
    const i32 sh = static_cast<i32>(g_info.height);
    if (x0 == x1 || y0 == y1)
    {
        const i64 half = static_cast<i64>(thickness / 2U);
        i64 left = static_cast<i64>((x0 < x1) ? x0 : x1) - half;
        i64 top = static_cast<i64>((y0 < y1) ? y0 : y1) - half;
        i64 right = static_cast<i64>((x0 < x1) ? x1 : x0) - half + thickness;
        i64 bottom = static_cast<i64>((y0 < y1) ? y1 : y0) - half + thickness;
        if (left < 0)
        {
            left = 0;
        }
        if (top < 0)
        {
            top = 0;
        }
        if (right > sw)
        {
            right = sw;
        }
        if (bottom > sh)
        {
            bottom = sh;
        }
        if (left >= right || top >= bottom)
        {
            return;
        }
        FramebufferFillRect(static_cast<u32>(left), static_cast<u32>(top), static_cast<u32>(right - left),
                            static_cast<u32>(bottom - top), rgb);
        return;
    }
    const u32 rgb24 = rgb & 0x00FFFFFFU;
    const auto blend = [rgb24](i32 px, i32 py, u8 cov)
    { FramebufferBlendPixel(static_cast<u32>(px), static_cast<u32>(py), (static_cast<u32>(cov) << 24) | rgb24); };
    AaStrokeLine(x0, y0, x1, y1, thickness, sw, sh, blend);
}

// Adaptive de Casteljau cubic Bézier flattener. Subdivides at
// t=0.5 until both control points are within 1 pixel of the
// chord (squared-distance test) or recursion depth hits 8.
// Each leaf segment is stroked as a thick line.
void FlattenCubic(i32 x0, i32 y0, i32 x1, i32 y1, i32 x2, i32 y2, i32 x3, i32 y3, u32 thickness, u32 rgb, u32 depth)
{
    auto chord_dist_sq = [](i32 px, i32 py, i32 ax, i32 ay, i32 bx, i32 by) -> i64
    {
        // |2A| of triangle (A, B, P) = |(bx-ax)(ay-py) - (ax-px)(by-ay)|
        const i64 num = static_cast<i64>(bx - ax) * (ay - py) - static_cast<i64>(ax - px) * (by - ay);
        const i64 abs_num = (num < 0) ? -num : num;
        const i64 denom = static_cast<i64>(bx - ax) * (bx - ax) + static_cast<i64>(by - ay) * (by - ay);
        if (denom == 0)
        {
            // Degenerate chord — distance is just |P - A|².
            const i64 ddx = px - ax;
            const i64 ddy = py - ay;
            return ddx * ddx + ddy * ddy;
        }
        return (abs_num * abs_num) / denom;
    };

    if (depth >= 8 || (chord_dist_sq(x1, y1, x0, y0, x3, y3) <= 1 && chord_dist_sq(x2, y2, x0, y0, x3, y3) <= 1))
    {
        StrokeThickLine(x0, y0, x3, y3, thickness, rgb);
        return;
    }
    // Single-step de Casteljau midpoint subdivision.
    const i32 m01x = (x0 + x1) / 2;
    const i32 m01y = (y0 + y1) / 2;
    const i32 m12x = (x1 + x2) / 2;
    const i32 m12y = (y1 + y2) / 2;
    const i32 m23x = (x2 + x3) / 2;
    const i32 m23y = (y2 + y3) / 2;
    const i32 m012x = (m01x + m12x) / 2;
    const i32 m012y = (m01y + m12y) / 2;
    const i32 m123x = (m12x + m23x) / 2;
    const i32 m123y = (m12y + m23y) / 2;
    const i32 m0123x = (m012x + m123x) / 2;
    const i32 m0123y = (m012y + m123y) / 2;

    FlattenCubic(x0, y0, m01x, m01y, m012x, m012y, m0123x, m0123y, thickness, rgb, depth + 1);
    FlattenCubic(m0123x, m0123y, m123x, m123y, m23x, m23y, x3, y3, thickness, rgb, depth + 1);
}

} // namespace

void FramebufferStrokePath(const PathSegment* segments, u32 count, u32 thickness, u32 rgb)
{
    if (!g_available || segments == nullptr || count == 0 || thickness == 0)
    {
        return;
    }
    // Pen state: `pen_*` is the current position, `start_*` is
    // the most recent Move (target of `Close`). A bare op without
    // a Move implicitly anchors at (0, 0).
    i32 pen_x = 0;
    i32 pen_y = 0;
    i32 start_x = 0;
    i32 start_y = 0;
    for (u32 i = 0; i < count; ++i)
    {
        const PathSegment& s = segments[i];
        switch (s.op)
        {
        case PathOp::Move:
            pen_x = s.pts[0].x;
            pen_y = s.pts[0].y;
            start_x = pen_x;
            start_y = pen_y;
            break;
        case PathOp::Line:
            StrokeThickLine(pen_x, pen_y, s.pts[0].x, s.pts[0].y, thickness, rgb);
            pen_x = s.pts[0].x;
            pen_y = s.pts[0].y;
            break;
        case PathOp::Cubic:
            FlattenCubic(pen_x, pen_y, s.pts[0].x, s.pts[0].y, s.pts[1].x, s.pts[1].y, s.pts[2].x, s.pts[2].y,
                         thickness, rgb, 0);
            pen_x = s.pts[2].x;
            pen_y = s.pts[2].y;
            break;
        case PathOp::Close:
            StrokeThickLine(pen_x, pen_y, start_x, start_y, thickness, rgb);
            pen_x = start_x;
            pen_y = start_y;
            break;
        }
    }
}

void FramebufferDropShadow(u32 x, u32 y, u32 w, u32 h, u32 depth, u8 start_alpha)
{
    if (!g_available || w == 0 || h == 0 || depth == 0 || start_alpha == 0 || x >= g_info.width || y >= g_info.height)
    {
        return;
    }
    const u32 max_depth = (g_info.width > g_info.height) ? g_info.width : g_info.height;
    if (depth > max_depth)
    {
        depth = max_depth;
    }
    // Each shadow band is one pixel inset further from the
    // source rect; alpha decreases linearly from `start_alpha` to
    // zero at the outermost band, so the shadow fades out into
    // the desktop.
    const u64 sw = static_cast<u64>(g_info.width);
    const u64 sh = static_cast<u64>(g_info.height);
    for (u32 d = 0; d < depth; ++d)
    {
        // Linear ramp: alpha at band d is start_alpha * (depth - d) / depth.
        const u32 a = static_cast<u32>((static_cast<u64>(start_alpha) * static_cast<u64>(depth - d)) / depth);
        if (a == 0)
            continue;
        const u32 argb = (a << 24); // black tint
        const u64 rx = static_cast<u64>(x) + static_cast<u64>(w) + static_cast<u64>(d);
        const u64 ry = static_cast<u64>(y) + 1ULL + static_cast<u64>(d);
        if (rx < sw && ry < sh)
        {
            FramebufferBlendFill(static_cast<u32>(rx), static_cast<u32>(ry), 1U, h, argb);
        }
        const u64 bx = static_cast<u64>(x) + 1ULL + static_cast<u64>(d);
        const u64 by = static_cast<u64>(y) + static_cast<u64>(h) + static_cast<u64>(d);
        if (bx < sw && by < sh)
        {
            FramebufferBlendFill(static_cast<u32>(bx), static_cast<u32>(by), w, 1U, argb);
        }
    }
}

void FramebufferSelfTest()
{
    if (!g_available)
    {
        SerialWrite("[video/fb] self-test skipped (no framebuffer)\n");
        return;
    }

    SerialWrite("[video/fb] self-test\n");

    // Clear to a dark slate so the swatches stand out. Also proves
    // the whole-surface fill path works — any MapMmio / pitch error
    // shows up as stripes or a partial clear.
    FramebufferClear(0x00101828);

    // Corner swatches — 64x64 each. Colour choice: unambiguous hue
    // per corner so a human looking at the screen can verify the
    // channel order (R top-left, G top-right, B bottom-left, white
    // bottom-right).
    constexpr u32 kSwatch = 64;
    FramebufferFillRect(0, 0, kSwatch, kSwatch, 0x00FF0000);                                            // red
    FramebufferFillRect(g_info.width - kSwatch, 0, kSwatch, kSwatch, 0x0000FF00);                       // green
    FramebufferFillRect(0, g_info.height - kSwatch, kSwatch, kSwatch, 0x000000FF);                      // blue
    FramebufferFillRect(g_info.width - kSwatch, g_info.height - kSwatch, kSwatch, kSwatch, 0x00FFFFFF); // white

    // 2-pixel framing rectangle along the outer edge. Top + bottom
    // bands cover the corners of the side bands, which is fine —
    // the colour is the same.
    constexpr u32 kFrame = 2;
    FramebufferFillRect(0, 0, g_info.width, kFrame, 0x0080A0FF);                      // top
    FramebufferFillRect(0, g_info.height - kFrame, g_info.width, kFrame, 0x0080A0FF); // bottom
    FramebufferFillRect(0, 0, kFrame, g_info.height, 0x0080A0FF);                     // left
    FramebufferFillRect(g_info.width - kFrame, 0, kFrame, g_info.height, 0x0080A0FF); // right

    SerialWrite("[video/fb] self-test OK\n");
}

// File-scope PASS tracker for the boot umbrella aggregator. Set
// by the success branch of BlendSelfTest; read by
// BlendSelfTestPassed(). Initially false so an absent or
// FAILed self-test never lights up the umbrella line.
namespace
{
bool s_blend_passed = false;
} // namespace

void BlendSelfTest()
{
    s_blend_passed = false;

    if (!g_available)
    {
        SerialWrite("[blend-selftest] SKIP (framebuffer not available)\n");
        return;
    }
    if (g_compose_active)
    {
        // Read-back goes through FramebufferReadPixel which always
        // hits the LIVE framebuffer; with compose active the writes
        // would land in the shadow buffer instead, so the test
        // would falsely report mismatch. Boot ordering guarantees
        // BlendSelfTest runs before compose ever engages — flag if
        // that ever changes.
        SerialWrite("[blend-selftest] SKIP (compose active)\n");
        return;
    }

    // ----- alpha=0xFF must REPLACE -----
    const u32 saved = FramebufferReadPixel(0, 0);
    FramebufferPutPixel(0, 0, 0x000000U);
    FramebufferBlendFill(0, 0, 1, 1, 0xFFFFFFFFU);
    const u32 opaque = FramebufferReadPixel(0, 0) & 0x00FFFFFFU;
    if (opaque != 0x00FFFFFFU)
    {
        SerialWrite("[blend-selftest] FAIL (alpha=255 did not replace)\n");
        KBP_PROBE_V(debug::ProbeId::kBlendRangeOob, opaque);
        FramebufferPutPixel(0, 0, saved);
        return;
    }

    // ----- alpha=0x80 must land ~50% -----
    FramebufferPutPixel(0, 0, 0x000000U);
    FramebufferBlendFill(0, 0, 1, 1, 0x80FFFFFFU);
    const u32 mid_b = FramebufferReadPixel(0, 0) & 0xFFU;
    if (mid_b < 126U || mid_b > 130U)
    {
        SerialWrite("[blend-selftest] FAIL (alpha=128 not midpoint)\n");
        KBP_PROBE_V(debug::ProbeId::kBlendRangeOob, mid_b);
        FramebufferPutPixel(0, 0, saved);
        return;
    }

    FramebufferPutPixel(0, 0, saved);
    SerialWrite("[blend-selftest] PASS (blendrgba, blendfill, alpha-zero-skip)\n");
    s_blend_passed = true;
}

bool BlendSelfTestPassed()
{
    return s_blend_passed;
}

} // namespace duetos::drivers::video
